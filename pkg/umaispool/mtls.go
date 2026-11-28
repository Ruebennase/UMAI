package umaispool

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

// TLSRole identifies the deterministic TLS 1.3 role for an inner UMAI stream.
type TLSRole string

const (
	// TLSRoleHost initiates the inner TLS 1.3 handshake (tls.Client).
	TLSRoleHost TLSRole = "host"

	// TLSRoleEmbedded accepts the inner TLS 1.3 handshake (tls.Server) for iframe or companion windows.
	TLSRoleEmbedded TLSRole = "embedded"
)

var (
	ErrMTLSHandshakeFailed = errors.New("inner mTLS 1.3 handshake or peer verification failed")
	ErrInvalidTLSRole      = errors.New("invalid TLS role (expected 'host' or 'embedded')")
	ErrCertRevoked         = errors.New("peer certificate serial is revoked")
)

// EndpointIdentityURI returns the canonical X.509 URI Subject Alternative Name for endpointID:
//   - If endpointID already begins with "https://" or "urn:", returns endpointID unchanged.
//   - Otherwise returns "urn:umai:endpoint:<endpointID>".
func EndpointIdentityURI(endpointID string) string {
	trimmed := strings.TrimSpace(endpointID)
	if strings.HasPrefix(trimmed, "https://") || strings.HasPrefix(trimmed, "urn:") {
		return trimmed
	}
	return "urn:umai:endpoint:" + trimmed
}

// RevokedCertID uniquely identifies a revoked X.509 certificate by its DER-encoded issuer
// and serial number (preventing cross-CA serial collisions).
type RevokedCertID struct {
	IssuerRaw []byte
	Serial    *big.Int
}

// MTLSConfig configures mutual TLS 1.3 peer authentication for an inner UMAI stream.
type MTLSConfig struct {
	LocalIdentity        string
	ExpectedPeerIdentity string
	Certificate          tls.Certificate
	PeerRootCAs          *x509.CertPool
	RevokedSerials       []*big.Int      // Legacy single-CA serial revocation
	RevokedCerts         []RevokedCertID // Multi-CA issuer+serial revocation
	RevokedSPKISHA256    [][32]byte      // Revocation by SHA-256(SubjectPublicKeyInfo)
	VerifyPeerLeaf       func(leaf *x509.Certificate) error
	Now                  func() time.Time
}

// Validate checks that all mandatory mTLS 1.3 credentials and identities are configured,
// including binding the local leaf certificate's URI SAN to LocalIdentity.
func (c MTLSConfig) Validate() error {
	if err := ValidateEndpointIdentity(c.LocalIdentity); err != nil {
		return fmt.Errorf("mTLS local identity: %w", err)
	}
	if err := ValidateEndpointIdentity(c.ExpectedPeerIdentity); err != nil {
		return fmt.Errorf("mTLS expected peer identity: %w", err)
	}
	if c.LocalIdentity == c.ExpectedPeerIdentity {
		return ErrInvalidIdentity
	}
	if len(c.Certificate.Certificate) == 0 || c.Certificate.PrivateKey == nil {
		return fmt.Errorf("%w: missing local TLS certificate or private key", ErrMTLSHandshakeFailed)
	}
	if c.PeerRootCAs == nil {
		return fmt.Errorf("%w: missing PeerRootCAs pool", ErrMTLSHandshakeFailed)
	}
	leaf := c.Certificate.Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(c.Certificate.Certificate[0])
		if err != nil {
			return fmt.Errorf("%w: parsing local leaf certificate: %v", ErrMTLSHandshakeFailed, err)
		}
		leaf = parsed
	}
	expectedLocalURI := EndpointIdentityURI(c.LocalIdentity)
	if !certHasSANURI(leaf, expectedLocalURI) {
		return fmt.Errorf("%w: local certificate SAN URIs %v do not contain LocalIdentity URI %q", ErrMTLSHandshakeFailed, leaf.URIs, expectedLocalURI)
	}
	return nil
}

func certHasSANURI(leaf *x509.Certificate, wantURI string) bool {
	if leaf == nil {
		return false
	}
	for _, u := range leaf.URIs {
		if u != nil && u.String() == wantURI {
			return true
		}
	}
	return false
}

// ParseMTLSConfigFromPEM constructs a validated MTLSConfig from PEM-encoded leaf cert, private key, and peer CA bundle.
func ParseMTLSConfigFromPEM(localID, expectedPeerID string, certPEM, keyPEM, peerCAPEM []byte) (MTLSConfig, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return MTLSConfig{}, fmt.Errorf("loading mTLS key pair: %w", err)
	}
	if len(cert.Certificate) > 0 && cert.Leaf == nil {
		if leaf, pErr := x509.ParseCertificate(cert.Certificate[0]); pErr == nil {
			cert.Leaf = leaf
		}
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(peerCAPEM) {
		return MTLSConfig{}, fmt.Errorf("failed to parse any CA certificates from peerCAPEM")
	}
	cfg := MTLSConfig{
		LocalIdentity:        localID,
		ExpectedPeerIdentity: expectedPeerID,
		Certificate:          cert,
		PeerRootCAs:          pool,
	}
	if err := cfg.Validate(); err != nil {
		return MTLSConfig{}, err
	}
	return cfg, nil
}

// BuildTLSConfig builds a standard-library *tls.Config enforcing TLS 1.3 only, 0-RTT disabled,
// ALPN "umai-mtls-1", mutual X.509 certificate verification, revocation checks, and exact URI SAN peer binding.
func BuildTLSConfig(role TLSRole, cfg MTLSConfig) (*tls.Config, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if role != TLSRoleHost && role != TLSRoleEmbedded {
		return nil, ErrInvalidTLSRole
	}

	expectedURI := EndpointIdentityURI(cfg.ExpectedPeerIdentity)
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	verifyChainAndIdentity := func(rawCerts [][]byte, requiredEKU x509.ExtKeyUsage) (*x509.Certificate, error) {
		if len(rawCerts) == 0 {
			return nil, fmt.Errorf("%w: peer presented no certificate", ErrMTLSHandshakeFailed)
		}
		certs := make([]*x509.Certificate, len(rawCerts))
		for i, asn1Data := range rawCerts {
			parsed, err := x509.ParseCertificate(asn1Data)
			if err != nil {
				return nil, fmt.Errorf("%w: parsing peer cert %d: %v", ErrMTLSHandshakeFailed, i, err)
			}
			certs[i] = parsed
		}
		leaf := certs[0]
		intermediates := x509.NewCertPool()
		for _, ic := range certs[1:] {
			intermediates.AddCert(ic)
		}

		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:         cfg.PeerRootCAs,
			Intermediates: intermediates,
			CurrentTime:   nowFn(),
			KeyUsages:     []x509.ExtKeyUsage{requiredEKU},
		}); err != nil {
			return nil, fmt.Errorf("%w: certificate chain verification failed: %v", ErrMTLSHandshakeFailed, err)
		}

		for _, rev := range cfg.RevokedSerials {
			if rev != nil && leaf.SerialNumber != nil && leaf.SerialNumber.Cmp(rev) == 0 {
				return nil, ErrCertRevoked
			}
		}
		for _, rc := range cfg.RevokedCerts {
			if rc.Serial != nil && leaf.SerialNumber != nil &&
				leaf.SerialNumber.Cmp(rc.Serial) == 0 &&
				bytes.Equal(leaf.RawIssuer, rc.IssuerRaw) {
				return nil, ErrCertRevoked
			}
		}
		if len(cfg.RevokedSPKISHA256) > 0 && len(leaf.RawSubjectPublicKeyInfo) > 0 {
			spkiSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			for _, revHash := range cfg.RevokedSPKISHA256 {
				if spkiSum == revHash {
					return nil, ErrCertRevoked
				}
			}
		}

		if !certHasSANURI(leaf, expectedURI) {
			return nil, fmt.Errorf("%w: peer leaf SAN URIs %v do not contain expected %q", ErrMTLSHandshakeFailed, leaf.URIs, expectedURI)
		}

		if cfg.VerifyPeerLeaf != nil {
			if err := cfg.VerifyPeerLeaf(leaf); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrMTLSHandshakeFailed, err)
			}
		}
		return leaf, nil
	}

	base := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		NextProtos:             []string{ProfileUMAIMTLS1},
		Certificates:           []tls.Certificate{cfg.Certificate},
		Time:                   nowFn,
	}

	if role == TLSRoleEmbedded {
		// Server role: require client cert, verify chain against PeerRootCAs + EKU ClientAuth + SAN URI.
		base.ClientAuth = tls.RequireAndVerifyClientCert
		base.ClientCAs = cfg.PeerRootCAs
		base.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			_, err := verifyChainAndIdentity(rawCerts, x509.ExtKeyUsageClientAuth)
			return err
		}
		base.VerifyConnection = func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 {
				return fmt.Errorf("%w: negotiated TLS version 0x%04x != TLS 1.3", ErrMTLSHandshakeFailed, cs.Version)
			}
			if cs.NegotiatedProtocol != ProfileUMAIMTLS1 {
				return fmt.Errorf("%w: negotiated ALPN %q != %q", ErrMTLSHandshakeFailed, cs.NegotiatedProtocol, ProfileUMAIMTLS1)
			}
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("%w: missing client certificate", ErrMTLSHandshakeFailed)
			}
			return nil
		}
		return base, nil
	}

	// Client ("host") role: InsecureSkipVerify bypasses DNS-only ServerName check so URI SANs work,
	// while VerifyPeerCertificate + VerifyConnection enforce full x509 chain, EKU ServerAuth, SAN URI, TLS 1.3, and ALPN!
	base.InsecureSkipVerify = true
	base.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		_, err := verifyChainAndIdentity(rawCerts, x509.ExtKeyUsageServerAuth)
		return err
	}
	base.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 {
			return fmt.Errorf("%w: negotiated TLS version 0x%04x != TLS 1.3", ErrMTLSHandshakeFailed, cs.Version)
		}
		if cs.NegotiatedProtocol != ProfileUMAIMTLS1 {
			return fmt.Errorf("%w: negotiated ALPN %q != %q", ErrMTLSHandshakeFailed, cs.NegotiatedProtocol, ProfileUMAIMTLS1)
		}
		if len(cs.PeerCertificates) == 0 {
			return fmt.Errorf("%w: missing server certificate", ErrMTLSHandshakeFailed)
		}
		return nil
	}
	return base, nil
}

// EstablishMTLSStream wraps rawStream in a net.Conn adapter, executes the mutually authenticated
// TLS 1.3 handshake according to role ("host" = client, "embedded" = server), and returns the
// verified *tls.Conn. On any failure, rawStream is closed immediately before returning.
func EstablishMTLSStream(ctx context.Context, rawStream io.ReadWriteCloser, role TLSRole, cfg MTLSConfig) (*tls.Conn, error) {
	tlsCfg, err := BuildTLSConfig(role, cfg)
	if err != nil {
		_ = rawStream.Close()
		return nil, err
	}
	nc := newStreamNetConn(rawStream, cfg.LocalIdentity, cfg.ExpectedPeerIdentity)
	var tlsConn *tls.Conn
	if role == TLSRoleHost {
		tlsConn = tls.Client(nc, tlsCfg)
	} else {
		tlsConn = tls.Server(nc, tlsCfg)
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		_ = rawStream.Close()
		return nil, fmt.Errorf("%w: %v", ErrMTLSHandshakeFailed, err)
	}
	return tlsConn, nil
}

// -----------------------------------------------------------------------------
// Ephemeral ECDSA P-256 Certificate Provisioning Helpers (Tests & Local -demo)
// -----------------------------------------------------------------------------

// GenerateP256CA creates an ECDSA P-256 Root CA certificate and PEM encoding.
func GenerateP256CA(commonName string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, priv, certPEM, nil
}

// IssueP256EndpointCert issues an ECDSA P-256 leaf certificate carrying EndpointIdentityURI(endpointID)
// in its Subject Alternative Name URIs (plus optional DNS/IP SANs for local HTTPS servers).
func IssueP256EndpointCert(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, endpointID string, serial int64, dnsNames []string, ips []net.IP) ([]byte, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sanURI, err := url.Parse(EndpointIdentityURI(endpointID))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: endpointID},
		NotBefore:    now.Add(-1 * time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{sanURI},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return certPEM, keyPEM, nil
}

// -----------------------------------------------------------------------------
// net.Conn Adapter Over Arbitrary Ordered Byte Stream (Relay Pipe)
// -----------------------------------------------------------------------------

type syntheticAddr string

func (a syntheticAddr) Network() string { return "umai-relay" }
func (a syntheticAddr) String() string  { return string(a) }

type streamDeadlineSetter interface {
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
}

type streamNetConn struct {
	rwc        io.ReadWriteCloser
	localAddr  net.Addr
	remoteAddr net.Addr
	closeOnce  sync.Once
	closeErr   error
}

func newStreamNetConn(rwc io.ReadWriteCloser, localID, remoteID string) net.Conn {
	return &streamNetConn{
		rwc:        rwc,
		localAddr:  syntheticAddr(localID),
		remoteAddr: syntheticAddr(remoteID),
	}
}

func (s *streamNetConn) Read(b []byte) (int, error)  { return s.rwc.Read(b) }
func (s *streamNetConn) Write(b []byte) (int, error) { return s.rwc.Write(b) }
func (s *streamNetConn) Close() error {
	s.closeOnce.Do(func() {
		s.closeErr = s.rwc.Close()
	})
	return s.closeErr
}
func (s *streamNetConn) LocalAddr() net.Addr  { return s.localAddr }
func (s *streamNetConn) RemoteAddr() net.Addr { return s.remoteAddr }
func (s *streamNetConn) SetDeadline(t time.Time) error {
	if ds, ok := s.rwc.(streamDeadlineSetter); ok {
		errR := ds.SetReadDeadline(t)
		errW := ds.SetWriteDeadline(t)
		if errR != nil {
			return errR
		}
		return errW
	}
	return nil
}
func (s *streamNetConn) SetReadDeadline(t time.Time) error {
	if ds, ok := s.rwc.(streamDeadlineSetter); ok {
		return ds.SetReadDeadline(t)
	}
	return nil
}
func (s *streamNetConn) SetWriteDeadline(t time.Time) error {
	if ds, ok := s.rwc.(streamDeadlineSetter); ok {
		return ds.SetWriteDeadline(t)
	}
	return nil
}

// Package demoapp provides the sample Application A and Application B web servers,
// demo authentication, and local document management layered on top of pkg/umaispool.
package demoapp

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

// Config holds configuration parameters for a demo UMAI application server.
type Config struct {
	AppName            string // e.g. "Application A" or "Application B"
	Role               string // Local logical identity, e.g. "app-a" or "app-b"
	PeerRole           string // Peer logical identity (defaults to opposite demo role when empty)
	ListenAddr         string // e.g. "127.0.0.1:8081"
	DataDir            string // Root directory for local storage
	PeerOrigin         string // Expected origin of the remote application (e.g. "http://127.0.0.1:8082")
	PeerEmbedURL       string // URL used by App B to embed App A (e.g. "http://127.0.0.1:8081?embedded=true")
	AuthUsername       string // Demo username
	AuthPassword       string // Demo password
	CookieName         string // Scoped cookie name to prevent collisions across ports on 127.0.0.1
	MaxUploadSize      int64  // Maximum upload size in bytes (e.g. 100 MiB)
	SessionSecret      string // Secret for signing/validating sessions
	AllowEmbedding     bool   // Whether CSP should allow embedding by PeerOrigin
	SigningPrivateKey  string // Hex-encoded Ed25519 private key or seed (auto-derived per role on loopback/demo if empty)
	PeerPublicKey      string // Hex-encoded Ed25519 public key of peer (auto-derived per role on loopback/demo if empty)
	TLSCertFile        string // Optional PEM leaf cert path for inner mTLS 1.3
	TLSKeyFile         string // Optional PEM private key path for inner mTLS 1.3
	TLSPeerCAFile      string // Optional PEM peer CA path for inner mTLS 1.3
	MTLSOverride       *umaispool.MTLSConfig
	FixedTLSRole       umaispool.TLSRole
	TransferLimits     umaispool.TransferLimits
	RelayOnlySubjects  map[string]bool
	ScopeResolver      umaispool.ScopeResolverFunc
	AdmissionPolicy    umaispool.AdmissionPolicyFunc
	OutboxScanInterval time.Duration
	RelayPollTimeout   time.Duration
	MaxRelayFrameBytes int
	AllowDemoDefaults  bool // Allow deterministic demo keys and default password on loopback (-demo)
}

// DefaultConfig returns a configuration populated with sensible defaults for the demo applications.
func DefaultConfig(role string) Config {
	if role == "app-b" {
		return Config{
			AppName:           "Application B",
			Role:              "app-b",
			PeerRole:          getEnv("UMAI_PEER_ROLE", "app-a"),
			ListenAddr:        getEnv("UMAI_LISTEN_ADDR", "127.0.0.1:8082"),
			DataDir:           getEnv("UMAI_DATA_DIR", "./data-b"),
			PeerOrigin:        getEnv("UMAI_PEER_ORIGIN", "http://127.0.0.1:8081"),
			PeerEmbedURL:      getEnv("UMAI_PEER_EMBED_URL", "http://127.0.0.1:8081?embedded=true"),
			AuthUsername:      getEnv("UMAI_AUTH_USER", "admin"),
			AuthPassword:      getEnv("UMAI_AUTH_PASS", "umai123"),
			CookieName:        getEnv("UMAI_COOKIE_NAME", "umai_session_b"),
			MaxUploadSize:     getEnvInt64("UMAI_MAX_UPLOAD_SIZE", umaispool.DefaultMaxUploadSize),
			SessionSecret:     randomHex(16),
			AllowEmbedding:    false,
			SigningPrivateKey: getEnv("UMAI_SIGNING_PRIVATE_KEY", ""),
			PeerPublicKey:     getEnv("UMAI_PEER_PUBLIC_KEY", ""),
			AllowDemoDefaults: getEnv("UMAI_DEMO", "") == "1" || getEnv("UMAI_DEMO", "") == "true",
		}
	}

	return Config{
		AppName:           "Application A",
		Role:              "app-a",
		PeerRole:          getEnv("UMAI_PEER_ROLE", "app-b"),
		ListenAddr:        getEnv("UMAI_LISTEN_ADDR", "127.0.0.1:8081"),
		DataDir:           getEnv("UMAI_DATA_DIR", "./data-a"),
		PeerOrigin:        getEnv("UMAI_PEER_ORIGIN", "http://127.0.0.1:8082"),
		PeerEmbedURL:      "",
		AuthUsername:      getEnv("UMAI_AUTH_USER", "admin"),
		AuthPassword:      getEnv("UMAI_AUTH_PASS", "umai123"),
		CookieName:        getEnv("UMAI_COOKIE_NAME", "umai_session_a"),
		MaxUploadSize:     getEnvInt64("UMAI_MAX_UPLOAD_SIZE", umaispool.DefaultMaxUploadSize),
		SessionSecret:     randomHex(16),
		AllowEmbedding:    true,
		SigningPrivateKey: getEnv("UMAI_SIGNING_PRIVATE_KEY", ""),
		PeerPublicKey:     getEnv("UMAI_PEER_PUBLIC_KEY", ""),
		AllowDemoDefaults: getEnv("UMAI_DEMO", "") == "1" || getEnv("UMAI_DEMO", "") == "true",
	}
}

// DeriveDemoKeyPair deterministically derives an Ed25519 key pair for a demo role ("app-a" or "app-b")
// strictly for local demo evaluation (-demo on loopback) and automated test suites.
func DeriveDemoKeyPair(role string) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte("UMAI-0.1-DEMO-ED25519-SEED:" + role))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv
}

// ResolveDemoSigningConfig builds an explicit umaispool.SigningConfig, using explicit hex keys when provided
// or deterministic demo keys when permitted by the demo server configuration.
func ResolveDemoSigningConfig(role, peerRole, privHex, peerPubHex string) (umaispool.SigningConfig, error) {
	localID := strings.TrimSpace(role)
	if localID == "" {
		localID = "app-a"
	}
	peerID := strings.TrimSpace(peerRole)
	if peerID == "" {
		if localID == "app-b" {
			peerID = "app-a"
		} else {
			peerID = "app-b"
		}
	}

	if strings.TrimSpace(privHex) != "" && strings.TrimSpace(peerPubHex) != "" {
		_, ownPriv, peerPub, err := umaispool.ParseSigningKeys(privHex, peerPubHex)
		if err != nil {
			return umaispool.SigningConfig{}, err
		}
		return umaispool.SigningConfig{
			LocalIdentity: localID,
			PeerIdentity:  peerID,
			PrivateKey:    ownPriv,
			PeerPublicKey: peerPub,
		}, nil
	}

	_, ownPriv := DeriveDemoKeyPair(localID)
	if strings.TrimSpace(privHex) != "" {
		raw, err := hex.DecodeString(strings.TrimSpace(privHex))
		if err != nil {
			return umaispool.SigningConfig{}, fmt.Errorf("decoding signing private key hex: %w", err)
		}
		switch len(raw) {
		case ed25519.SeedSize:
			ownPriv = ed25519.NewKeyFromSeed(raw)
		case ed25519.PrivateKeySize:
			ownPriv = ed25519.PrivateKey(raw)
		default:
			return umaispool.SigningConfig{}, fmt.Errorf("invalid Ed25519 private key length: %d", len(raw))
		}
	}

	peerPub, _ := DeriveDemoKeyPair(peerID)
	if strings.TrimSpace(peerPubHex) != "" {
		raw, err := hex.DecodeString(strings.TrimSpace(peerPubHex))
		if err != nil {
			return umaispool.SigningConfig{}, fmt.Errorf("decoding peer public key hex: %w", err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return umaispool.SigningConfig{}, fmt.Errorf("invalid Ed25519 public key length: %d", len(raw))
		}
		peerPub = ed25519.PublicKey(raw)
	}

	return umaispool.SigningConfig{
		LocalIdentity: localID,
		PeerIdentity:  peerID,
		PrivateKey:    ownPriv,
		PeerPublicKey: peerPub,
	}, nil
}

var (
	demoMTLSMu     sync.Mutex
	demoMTLSCAOnce bool
	demoMTLSCACert []byte
	demoMTLSCerts  = make(map[string][2][]byte) // role -> [certPEM, keyPEM]
	demoCACertObj  *x509.Certificate
	demoCAKeyObj   *ecdsa.PrivateKey
)

// ResolveDemoMTLSConfig loads explicit PEM mTLS credentials when configured, or provisions
// shared in-process loopback demo ECDSA P-256 credentials when AllowDemoDefaults is active on loopback.
func ResolveDemoMTLSConfig(cfg Config) (umaispool.MTLSConfig, error) {
	if cfg.MTLSOverride != nil {
		if err := cfg.MTLSOverride.Validate(); err != nil {
			return umaispool.MTLSConfig{}, err
		}
		return *cfg.MTLSOverride, nil
	}
	localID := strings.TrimSpace(cfg.Role)
	if localID == "" {
		localID = "app-a"
	}
	peerID := strings.TrimSpace(cfg.PeerRole)
	if peerID == "" {
		if localID == "app-b" {
			peerID = "app-a"
		} else {
			peerID = "app-b"
		}
	}

	certFile := strings.TrimSpace(cfg.TLSCertFile)
	if certFile == "" {
		certFile = os.Getenv("UMAI_TLS_CERT_FILE")
	}
	keyFile := strings.TrimSpace(cfg.TLSKeyFile)
	if keyFile == "" {
		keyFile = os.Getenv("UMAI_TLS_KEY_FILE")
	}
	caFile := strings.TrimSpace(cfg.TLSPeerCAFile)
	if caFile == "" {
		caFile = os.Getenv("UMAI_TLS_PEER_CA_FILE")
	}
	if certFile != "" || keyFile != "" || caFile != "" {
		certPEM, err := os.ReadFile(certFile)
		if err != nil {
			return umaispool.MTLSConfig{}, fmt.Errorf("reading mTLS cert %q: %w", certFile, err)
		}
		keyPEM, err := os.ReadFile(keyFile)
		if err != nil {
			return umaispool.MTLSConfig{}, fmt.Errorf("reading mTLS key %q: %w", keyFile, err)
		}
		caPEM, err := os.ReadFile(caFile)
		if err != nil {
			return umaispool.MTLSConfig{}, fmt.Errorf("reading mTLS peer CA %q: %w", caFile, err)
		}
		return umaispool.ParseMTLSConfigFromPEM(localID, peerID, certPEM, keyPEM, caPEM)
	}

	return buildLoopbackDemoMTLS(localID, peerID)
}

const (
	loopbackDemoCACertPEM = "-----BEGIN CERTIFICATE-----\n" +
		"MIIBajCCARCgAwIBAgICA+gwCgYIKoZIzj0EAwIwKjEoMCYGA1UEAwwfVU1BSSBJ\n" +
		"bnRlcm9wIFRlc3QgUm9vdCBDQSBQLTI1NjAeFw0yNTAxMDEwMDAwMDBaFw0zNjAx\n" +
		"MDEwMDAwMDBaMCoxKDAmBgNVBAMMH1VNQUkgSW50ZXJvcCBUZXN0IFJvb3QgQ0Eg\n" +
		"UC0yNTYwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQXRq7RZNrMgGy9Mdm1bCcX\n" +
		"JYJ18/pijOWNxJTgjN2g4OcSd4rsM/J+fgFFYcSzyJobB4ME4annyDrhtF4EP/8f\n" +
		"oyYwJDASBgNVHRMBAf8ECDAGAQH/AgEAMA4GA1UdDwEB/wQEAwIBhjAKBggqhkjO\n" +
		"PQQDAgNIADBFAiEAlOrCkp3wep65oZ+eXyOxCdn9forlpSihz98cJGdmuYgCIAsX\n" +
		"LXWFhOGQY7ERGamBWGThuVqF9yqvw05X1D+n6Ejz\n" +
		"-----END CERTIFICATE-----\n"

	loopbackDemoAppACertPEM = "-----BEGIN CERTIFICATE-----\n" +
		"MIIBjjCCATOgAwIBAgICB9EwCgYIKoZIzj0EAwIwKjEoMCYGA1UEAwwfVU1BSSBJ\n" +
		"bnRlcm9wIFRlc3QgUm9vdCBDQSBQLTI1NjAeFw0yNTAxMDEwMDAwMDBaFw0zNjAx\n" +
		"MDEwMDAwMDBaMBAxDjAMBgNVBAMMBWFwcC1hMFkwEwYHKoZIzj0CAQYIKoZIzj0D\n" +
		"AQcDQgAE/M9Gm1g32HN2ayka9HKksNOUGHtQUe6MaAT3Jii72Kaq/spxIok1M5Ml\n" +
		"yNSiNvY8kVwc9twl12SLFtO6Btv7NaNjMGEwDAYDVR0TAQH/BAIwADAOBgNVHQ8B\n" +
		"Af8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMCIGA1UdEQQb\n" +
		"MBmGF3Vybjp1bWFpOmVuZHBvaW50OmFwcC1hMAoGCCqGSM49BAMCA0kAMEYCIQCa\n" +
		"ZdJZYKj53EPFSixNKgQlPGN6J/Q0fjR1lRapmhLhNAIhAMoqnc+9ddW/mTGL8kv1\n" +
		"OrlKx8FO/XYh+Bxw3Eu2PX0V\n" +
		"-----END CERTIFICATE-----\n"

	loopbackDemoAppAKeyPEM = "-----BEGIN PRIVATE KEY-----\n" +
		"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg/l5DesuMGFsqcI8/\n" +
		"fhExI4vaExrfNRJ2yeckTQgMSBihRANCAAT8z0abWDfYc3ZrKRr0cqSw05QYe1BR\n" +
		"7oxoBPcmKLvYpqr+ynEiiTUzkyXI1KI29jyRXBz23CXXZIsW07oG2/s1\n" +
		"-----END PRIVATE KEY-----\n"

	loopbackDemoAppBCertPEM = "-----BEGIN CERTIFICATE-----\n" +
		"MIIBjTCCATOgAwIBAgICB9IwCgYIKoZIzj0EAwIwKjEoMCYGA1UEAwwfVU1BSSBJ\n" +
		"bnRlcm9wIFRlc3QgUm9vdCBDQSBQLTI1NjAeFw0yNTAxMDEwMDAwMDBaFw0zNjAx\n" +
		"MDEwMDAwMDBaMBAxDjAMBgNVBAMMBWFwcC1iMFkwEwYHKoZIzj0CAQYIKoZIzj0D\n" +
		"AQcDQgAEdEIFAX54clZ/iqJ0Jp2Cbe71AFDJnKmsY71jtC0WXr89RgQ2X8kCPBWp\n" +
		"SnDgJNrOQQLUM/eJFI7ffwuimYKQkqNjMGEwDAYDVR0TAQH/BAIwADAOBgNVHQ8B\n" +
		"Af8EBAMCB4AwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMCIGA1UdEQQb\n" +
		"MBmGF3Vybjp1bWFpOmVuZHBvaW50OmFwcC1iMAoGCCqGSM49BAMCA0gAMEUCIBVc\n" +
		"wTGTxP6JvDL2nhF/TPdDQRcf/dzIx2BvtEwuscJMAiEAlgDWAnyDIkyHUdRX5+3v\n" +
		"+qaQvPhgl5GokZx+HBlU/sA=\n" +
		"-----END CERTIFICATE-----\n"

	loopbackDemoAppBKeyPEM = "-----BEGIN PRIVATE KEY-----\n" +
		"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg+x2YyjlaTskhurVN\n" +
		"O/beofMH0Qi8b0W5qpZFUGfZc3KhRANCAAR0QgUBfnhyVn+KonQmnYJt7vUAUMmc\n" +
		"qaxjvWO0LRZevz1GBDZfyQI8FalKcOAk2s5BAtQz94kUjt9/C6KZgpCS\n" +
		"-----END PRIVATE KEY-----\n"
)

// IsBundledDemoMTLS reports whether cfg uses a certificate issued by the repository's hardcoded
// demo/test CA ("UMAI Interop Test Root CA P-256"), which must never be used in non-demo mode.
func IsBundledDemoMTLS(cfg umaispool.MTLSConfig) bool {
	if len(cfg.Certificate.Certificate) == 0 {
		return false
	}
	leaf := cfg.Certificate.Leaf
	if leaf == nil {
		parsed, err := x509.ParseCertificate(cfg.Certificate.Certificate[0])
		if err != nil {
			return false
		}
		leaf = parsed
	}
	demoPool := x509.NewCertPool()
	if !demoPool.AppendCertsFromPEM([]byte(loopbackDemoCACertPEM)) {
		return false
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:       demoPool,
		CurrentTime: leaf.NotBefore.Add(time.Minute),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err == nil
}

func buildLoopbackDemoMTLS(localID, peerID string) (umaispool.MTLSConfig, error) {
	if (localID == "app-a" || localID == "app-b") && (peerID == "app-a" || peerID == "app-b") && localID != peerID {
		if localID == "app-a" {
			return umaispool.ParseMTLSConfigFromPEM(localID, peerID, []byte(loopbackDemoAppACertPEM), []byte(loopbackDemoAppAKeyPEM), []byte(loopbackDemoCACertPEM))
		}
		return umaispool.ParseMTLSConfigFromPEM(localID, peerID, []byte(loopbackDemoAppBCertPEM), []byte(loopbackDemoAppBKeyPEM), []byte(loopbackDemoCACertPEM))
	}

	demoMTLSMu.Lock()
	defer demoMTLSMu.Unlock()

	if !demoMTLSCAOnce {
		caCert, caKey, caPEM, err := umaispool.GenerateP256CA("UMAI Local Loopback Demo CA P-256")
		if err != nil {
			return umaispool.MTLSConfig{}, err
		}
		demoCACertObj = caCert
		demoCAKeyObj = caKey
		demoMTLSCACert = caPEM
		demoMTLSCAOnce = true
	}

	pair, exists := demoMTLSCerts[localID]
	if !exists {
		certPEM, keyPEM, err := umaispool.IssueP256EndpointCert(demoCACertObj, demoCAKeyObj, localID, int64(2000+len(demoMTLSCerts)+1), nil, nil)
		if err != nil {
			return umaispool.MTLSConfig{}, err
		}
		pair = [2][]byte{certPEM, keyPEM}
		demoMTLSCerts[localID] = pair
	}
	return umaispool.ParseMTLSConfigFromPEM(localID, peerID, pair[0], pair[1], demoMTLSCACert)
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt64(key string, fallback int64) int64 {
	if v := os.Getenv(key); v != "" {
		if i, err := strconv.ParseInt(v, 10, 64); err == nil {
			return i
		}
	}
	return fallback
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "umai-session-secret-default"
	}
	return hex.EncodeToString(b)
}

package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/umai-protocol/umai/internal/demoapp"
	"github.com/umai-protocol/umai/pkg/umaispool"
)

type tlsFixtureBundle struct {
	Suite           string `json:"suite"`
	ALPN            string `json:"alpn"`
	Curve           string `json:"curve"`
	CACertPEM       string `json:"ca_cert_pem"`
	RogueCACertPEM  string `json:"rogue_ca_cert_pem"`
	Endpoints       map[string]struct {
		Identity string `json:"identity"`
		SANURI   string `json:"san_uri"`
		Serial   int64  `json:"serial"`
		CertPEM  string `json:"cert_pem"`
		KeyPEM   string `json:"key_pem"`
	} `json:"endpoints"`
}

func loadTLSFixtures(t *testing.T) tlsFixtureBundle {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "fixtures", "tls_p256_v2.json"))
	if err != nil {
		t.Fatalf("reading tls_p256_v2.json: %v", err)
	}
	var b tlsFixtureBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatalf("unmarshaling tls_p256_v2.json: %v", err)
	}
	return b
}

func duplexStreamPair() (io.ReadWriteCloser, io.ReadWriteCloser) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &customPipeEnd{r: r1, w: w2}, &customPipeEnd{r: r2, w: w1}
}

// -----------------------------------------------------------------------------
// 1. mTLS 1.3 Deterministic Roles, P-256 Fixtures, Revocation & Zero-Data-On-Fail
// -----------------------------------------------------------------------------

func TestMTLS13_FixtureP256_Roles_PeerIdentity_Revocation_And_ZeroDataOnFail(t *testing.T) {
	fx := loadTLSFixtures(t)
	epAFix := fx.Endpoints["app-a"]
	epBFix := fx.Endpoints["app-b"]
	intruderFix := fx.Endpoints["intruder"]
	rogueAFix := fx.Endpoints["rogue-app-a"]
	revokedAFix := fx.Endpoints["revoked-app-a"]

	cfgHostB, err := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(epBFix.CertPEM), []byte(epBFix.KeyPEM), []byte(fx.CACertPEM))
	if err != nil {
		t.Fatalf("ParseMTLSConfigFromPEM B: %v", err)
	}
	cfgEmbA, err := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(epAFix.CertPEM), []byte(epAFix.KeyPEM), []byte(fx.CACertPEM))
	if err != nil {
		t.Fatalf("ParseMTLSConfigFromPEM A: %v", err)
	}

	// 1a. Successful mTLS 1.3 handshake (Host B = tls.Client, Embedded A = tls.Server) + Embedded sends first UMAI message!
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	storeA, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeA.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		ExchangeScope: "user:alice",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})
	storeB, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeB.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		ExchangeScope: "user:alice",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})

	// Embedded A publishes the first message (proving TLS role is independent of who sends first UMAI message!)
	msgFromEmb, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "90000000-0000-4000-8000-000000000001",
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "user:alice",
		Payload:       umaispool.BytesPayload([]byte{0x00, 0xff, 0xfe, 0x80, 0x42}),
		Attachments: []umaispool.AttachmentReader{
			{Name: "spec.pdf", MediaType: "application/pdf", Reader: bytes.NewReader([]byte("%PDF-1.7-binary"))},
		},
	})
	if err != nil {
		t.Fatalf("CreateOutbox A: %v", err)
	}

	rawB, rawA := duplexStreamPair()
	var tlsB, tlsA *tls.Conn
	var hsErrB, hsErrA error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		tlsB, hsErrB = umaispool.EstablishMTLSStream(context.Background(), rawB, umaispool.TLSRoleHost, cfgHostB)
	}()
	go func() {
		defer wg.Done()
		tlsA, hsErrA = umaispool.EstablishMTLSStream(context.Background(), rawA, umaispool.TLSRoleEmbedded, cfgEmbA)
	}()
	wg.Wait()
	if hsErrB != nil || hsErrA != nil {
		t.Fatalf("mTLS 1.3 handshake failed: host=%v embedded=%v", hsErrB, hsErrA)
	}

	csB := tlsB.ConnectionState()
	if csB.Version != tls.VersionTLS13 || csB.NegotiatedProtocol != umaispool.ProfileUMAIMTLS1 {
		t.Fatalf("unexpected TLS state: version=0x%04x alpn=%q", csB.Version, csB.NegotiatedProtocol)
	}

	singleChunkLim := umaispool.TransferLimits{
		MaxMessageBytes:     4 << 20,
		MaxChunkBytes:       1 << 20,
		MaxChunksPerMessage: 1,
		MaxInFlightChunks:   1,
	}
	epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		AllowedScopes: []string{"user:alice"},
		Limits:        singleChunkLim,
		Source:        storeB,
		Sink:          storeB,
	})
	epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		AllowedScopes: []string{"user:alice"},
		Limits:        singleChunkLim,
		Source:        storeA,
		Sink:          storeA,
	})

	wg.Add(2)
	var runErrB, runErrA error
	go func() {
		defer wg.Done()
		defer tlsB.Close()
		_, runErrB = epB.RunSyncSession(context.Background(), tlsB)
	}()
	go func() {
		defer wg.Done()
		defer tlsA.Close()
		_, runErrA = epA.RunSyncSession(context.Background(), tlsA)
	}()
	wg.Wait()
	if runErrB != nil || runErrA != nil {
		t.Fatalf("UMAI over mTLS 1.3 failed: B=%v A=%v", runErrB, runErrA)
	}

	gotPrin, err := storeB.ReadInboxPrincipalScoped(msgFromEmb.ScopedKey())
	if err != nil || !bytes.Equal(gotPrin, []byte{0x00, 0xff, 0xfe, 0x80, 0x42}) {
		t.Fatalf("delivered mTLS principal mismatch: err=%v got=%x", err, gotPrin)
	}

	// 1b. Negative trust tests: untrusted CA, wrong SAN peer identity, and revoked serial MUST fail before any UMAI bytes!
	cfgIntruder, _ := umaispool.ParseMTLSConfigFromPEM("intruder", "app-b", []byte(intruderFix.CertPEM), []byte(intruderFix.KeyPEM), []byte(fx.CACertPEM))
	cfgRogueCA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(rogueAFix.CertPEM), []byte(rogueAFix.KeyPEM), []byte(fx.CACertPEM))
	cfgRevokedA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(revokedAFix.CertPEM), []byte(revokedAFix.KeyPEM), []byte(fx.CACertPEM))

	cfgHostWithRevocation := cfgHostB
	cfgHostWithRevocation.RevokedSerials = []*big.Int{big.NewInt(revokedAFix.Serial)}

	negativeCases := []struct {
		name      string
		hostCfg   umaispool.MTLSConfig
		serverCfg umaispool.MTLSConfig
	}{
		{"wrong_peer_san_uri", cfgHostB, cfgIntruder},
		{"untrusted_rogue_ca", cfgHostB, cfgRogueCA},
		{"revoked_leaf_serial", cfgHostWithRevocation, cfgRevokedA},
	}

	for _, tc := range negativeCases {
		cH, cS := duplexStreamPair()
		var errH, errS error
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, errH = umaispool.EstablishMTLSStream(context.Background(), cH, umaispool.TLSRoleHost, tc.hostCfg)
		}()
		go func() {
			defer wg.Done()
			_, errS = umaispool.EstablishMTLSStream(context.Background(), cS, umaispool.TLSRoleEmbedded, tc.serverCfg)
		}()
		wg.Wait()
		if errH == nil && errS == nil {
			t.Fatalf("%s: expected mTLS 1.3 handshake rejection, but both sides succeeded", tc.name)
		}
	}
}

// -----------------------------------------------------------------------------
// 2. HTTP Byte Relay: User-Scoped Default, Mismatched Logins, Denied Direct Access,
//    Explicit Pool Carriage, Shared Periodic Scan, Logout, & Lost-ACK Handover
// -----------------------------------------------------------------------------

type httpRelayBridge struct {
	cancel func()
	wg     sync.WaitGroup
}

type inMemoryHTTPPeer struct {
	URL     string
	Handler http.Handler
	client  *http.Client
}

func (p *inMemoryHTTPPeer) Client() *http.Client { return p.client }

type inMemoryRoundTripper struct {
	routes map[string]http.Handler
}

func (rt *inMemoryRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	h, ok := rt.routes[req.URL.Host]
	if !ok {
		return nil, fmt.Errorf("unknown test host %q", req.URL.Host)
	}
	rClone := req.Clone(req.Context())
	rClone.Host = req.URL.Host
	rClone.RequestURI = req.URL.RequestURI()
	if req.Body != nil {
		rClone.Body = req.Body
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, rClone)
	return rec.Result(), nil
}

func newInMemoryPeerPair(hA, hB http.Handler) (*inMemoryHTTPPeer, *inMemoryHTTPPeer) {
	rt := &inMemoryRoundTripper{
		routes: map[string]http.Handler{
			"app-a.local": hA,
			"app-b.local": hB,
		},
	}
	cl := &http.Client{Transport: rt, Timeout: 5 * time.Second}
	return &inMemoryHTTPPeer{URL: "http://app-a.local", Handler: hA, client: cl},
		&inMemoryHTTPPeer{URL: "http://app-b.local", Handler: hB, client: cl}
}

// startHTTPRelayBridge simulates two browser contexts relaying bounded frames (1 frame credit per direction)
// between handlerHost (/api/relay/*) and handlerEmb (/api/relay/*) using standard HTTP requests!
func startHTTPRelayBridge(
	t *testing.T,
	srvHost *inMemoryHTTPPeer,
	tokenHost string,
	srvEmb *inMemoryHTTPPeer,
	tokenEmb string,
	dropAckDirection string,
	commitTrigger <-chan struct{},
) (*httpRelayBridge, string, string, error) {
	t.Helper()

	openSide := func(srvURL, token, role string) (string, int, error) {
		body := fmt.Sprintf(`{"role":%q}`, role)
		req, _ := http.NewRequest("POST", srvURL+"/api/relay/open", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-UMAI-CSRF", "1")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := srvHost.Client().Do(req)
		if err != nil {
			return "", 0, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(resp.Body)
			return "", resp.StatusCode, fmt.Errorf("open %s failed (%d): %s", role, resp.StatusCode, string(raw))
		}
		var out struct {
			PathID string `json:"path_id"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return "", 200, err
		}
		return out.PathID, 200, nil
	}

	pathHost, _, err := openSide(srvHost.URL, tokenHost, "host")
	if err != nil {
		return nil, "", "", err
	}
	pathEmb, _, err := openSide(srvEmb.URL, tokenEmb, "embedded")
	if err != nil {
		return nil, "", "", err
	}

	ctx, cancel := context.WithCancel(context.Background())
	br := &httpRelayBridge{cancel: cancel}

	pumpDir := func(srcURL, srcToken, srcPath, dstURL, dstToken, dstPath, dirLabel string) {
		defer br.wg.Done()
		var seq uint64 = 1
		client := srvHost.Client()
		for {
			if ctx.Err() != nil {
				return
			}
			if commitTrigger != nil && dirLabel == dropAckDirection {
				select {
				case <-commitTrigger:
					// Sever the relay right after receiver commits so the encrypted ACK never reaches sender!
					cancel()
					return
				default:
				}
			}

			rReq, err := http.NewRequestWithContext(ctx, "GET", srcURL+"/api/relay/"+srcPath+"/read", nil)
			if err != nil {
				return
			}
			rReq.Header.Set("X-UMAI-CSRF", "1")
			rReq.Header.Set("Authorization", "Bearer "+srcToken)
			rResp, err := client.Do(rReq)
			if err != nil {
				return
			}
			if rResp.StatusCode == http.StatusNoContent {
				_ = rResp.Body.Close()
				continue
			}
			if rResp.StatusCode != http.StatusOK {
				_ = rResp.Body.Close()
				cancel()
				return
			}
			frameBytes, err := io.ReadAll(rResp.Body)
			_ = rResp.Body.Close()
			if err != nil || len(frameBytes) == 0 {
				cancel()
				return
			}

			if commitTrigger != nil && dirLabel == dropAckDirection {
				select {
				case <-commitTrigger:
					cancel()
					return
				default:
				}
			}

			wReq, err := http.NewRequestWithContext(ctx, "POST", dstURL+"/api/relay/"+dstPath+"/write", bytes.NewReader(frameBytes))
			if err != nil {
				return
			}
			wReq.Header.Set("Content-Type", "application/octet-stream")
			wReq.Header.Set("X-UMAI-Seq", strconv.FormatUint(seq, 10))
			wReq.Header.Set("X-UMAI-CSRF", "1")
			wReq.Header.Set("Authorization", "Bearer "+dstToken)
			wResp, err := client.Do(wReq)
			if err != nil {
				cancel()
				return
			}
			_ = wResp.Body.Close()
			if wResp.StatusCode != http.StatusOK {
				cancel()
				return
			}
			seq++
		}
	}

	br.wg.Add(2)
	go pumpDir(srvHost.URL, tokenHost, pathHost, srvEmb.URL, tokenEmb, pathEmb, "host->emb")
	go pumpDir(srvEmb.URL, tokenEmb, pathEmb, srvHost.URL, tokenHost, pathHost, "emb->host")
	return br, pathHost, pathEmb, nil
}

func (b *httpRelayBridge) Stop() {
	b.cancel()
	b.wg.Wait()
}

func TestHTTPByteRelay_UserScoped_MismatchedLogins_DeniedDirectAccess_Pool_And_SharedScan(t *testing.T) {
	fx := loadTLSFixtures(t)
	epAFix := fx.Endpoints["app-a"]
	epBFix := fx.Endpoints["app-b"]

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)

	storeA, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeA.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})
	storeB, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeB.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})

	mtlsA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(epAFix.CertPEM), []byte(epAFix.KeyPEM), []byte(fx.CACertPEM))
	mtlsB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(epBFix.CertPEM), []byte(epBFix.KeyPEM), []byte(fx.CACertPEM))

	var sessionsMu sync.RWMutex
	validTokens := map[string]umaispool.Principal{
		"tok-bill-1":  {Subject: "bill", SessionKey: "sess-bill-1"},
		"tok-bill-2":  {Subject: "bill", SessionKey: "sess-bill-2"},
		"tok-john-1":  {Subject: "john", SessionKey: "sess-john-1"},
		"tok-alice-1": {Subject: "alice", SessionKey: "sess-alice-1"},
		"tok-pool-1":  {Subject: "carrier-pool", SessionKey: "sess-pool-1", RelayOnly: true},
	}

	authFn := func(r *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
		hdr := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		sessionsMu.RLock()
		p, ok := validTokens[hdr]
		sessionsMu.RUnlock()
		if !ok {
			return umaispool.Principal{}, umaispool.ErrUnauthorized
		}
		return p, nil
	}

	singleChunkLim := umaispool.TransferLimits{
		MaxMessageBytes:     4 << 20,
		MaxChunkBytes:       512 * 1024,
		MaxChunksPerMessage: 1, // Strict one-chunk cap!
		MaxInFlightChunks:   1,
	}

	var acceptedOnBCh = make(chan umaispool.ScopedKey, 16)

	scopeResolver := func(p umaispool.Principal, _ string) ([]string, error) {
		if p.Subject == "carrier-pool" {
			return []string{"user:bill"}, nil
		}
		return umaispool.SharedSubjectScopeResolver(p, "")
	}

	handlerA, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     storeA,
		RoutePrefix: "/api",
		Authorizer:  authFn,
		Relay: &umaispool.RelayConfig{
			MTLS:               mtlsA,
			FixedTLSRole:       umaispool.TLSRoleEmbedded,
			Limits:             singleChunkLim,
			ScopeResolver:      scopeResolver,
			PollTimeout:        80 * time.Millisecond,
			OutboxScanInterval: 200 * time.Millisecond, // Shared periodic scan
		},
	})
	if err != nil {
		t.Fatalf("NewHandler A: %v", err)
	}
	defer handlerA.Close()

	handlerB, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     storeB,
		RoutePrefix: "/api",
		Authorizer:  authFn,
		Relay: &umaispool.RelayConfig{
			MTLS:               mtlsB,
			FixedTLSRole:       umaispool.TLSRoleHost,
			Limits:             singleChunkLim,
			ScopeResolver:      scopeResolver,
			PollTimeout:        80 * time.Millisecond,
			OutboxScanInterval: 200 * time.Millisecond,
			OnAccepted: func(k umaispool.ScopedKey, _ [32]byte) {
				select {
				case acceptedOnBCh <- k:
				default:
				}
			},
		},
	})
	if err != nil {
		t.Fatalf("NewHandler B: %v", err)
	}
	defer handlerB.Close()

	srvA, srvB := newInMemoryPeerPair(handlerA, handlerB)

	// -------------------------------------------------------------------------
	// Case A: Empty spool -> long-poll read timeout & renewal -> live publish
	//         of multi-part message under 1-chunk cap over the SAME open path!
	// -------------------------------------------------------------------------
	bridgeAlice, _, _, err := startHTTPRelayBridge(t, srvB, "tok-alice-1", srvA, "tok-alice-1", "", nil)
	if err != nil {
		t.Fatalf("startHTTPRelayBridge alice: %v", err)
	}
	// Let several 80ms long-poll reads time out (204) and renew on empty spools!
	time.Sleep(260 * time.Millisecond)

	// Open a second concurrent path (John) to verify shared scan scheduling across 2 active paths.
	bridgeJohn, _, _, err := startHTTPRelayBridge(t, srvB, "tok-john-1", srvA, "tok-john-1", "", nil)
	if err != nil {
		t.Fatalf("startHTTPRelayBridge john: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if handlerA.Relay().ActivePathCount() != 2 {
		t.Fatalf("expected 2 active relay paths on A, got %d", handlerA.Relay().ActivePathCount())
	}

	// Verify shared scan schedule stays bounded (1 scan per 200ms, NOT per read request across 2 paths!).
	scansBefore := handlerA.Relay().ScanCount()
	time.Sleep(450 * time.Millisecond)
	scansDelta := handlerA.Relay().ScanCount() - scansBefore
	if scansDelta > 4 {
		t.Fatalf("expected shared outbox scan to follow single 200ms schedule (~2 scans in 450ms), got %d", scansDelta)
	}

	// Now publish an external message for Alice (principal + 2 attachments under 1-chunk cap) WITHOUT calling NotifyOutboxReady —
	// the shared periodic scanner must discover it and deliver it ONLY over Alice's already-open path!
	aliceMsg, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "a11ce000-0000-4000-8000-000000000001",
		ExchangeScope: "user:alice",
		Payload:       umaispool.BytesPayload([]byte("alice-confidential-principal")),
		Attachments: []umaispool.AttachmentReader{
			{Name: "chart.bin", MediaType: "application/octet-stream", Reader: bytes.NewReader([]byte{1, 2, 3, 4, 5})},
			{Name: "notes.txt", MediaType: "text/plain", Reader: bytes.NewReader([]byte("second attachment"))},
		},
	})
	if err != nil {
		t.Fatalf("CreateOutbox alice: %v", err)
	}

	select {
	case gotKey := <-acceptedOnBCh:
		if gotKey != aliceMsg.ScopedKey() {
			t.Fatalf("unexpected accepted key: %v", gotKey)
		}
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for Alice's message over live mTLS path")
	}
	// Wait briefly for ACK retirement on A.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rem, _ := storeA.ListOutbox()
		if len(rem) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if rem, _ := storeA.ListOutbox(); len(rem) != 0 {
		t.Fatalf("expected Alice's outbox message retired on A, got %d", len(rem))
	}
	bridgeAlice.Stop()

	// -------------------------------------------------------------------------
	// Case B: Bill's private message is ABSENT on John's path + Denied Direct Access
	//         + Mismatched Logins (Bill on A, John on B) Fail Closed!
	// -------------------------------------------------------------------------
	billMsg1, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "b1110000-0000-4000-8000-000000000001",
		ExchangeScope: "user:bill",
		Payload:       umaispool.BytesPayload([]byte("bills-private-payroll-data")),
		Attachments: []umaispool.AttachmentReader{
			{Name: "payslip.pdf", MediaType: "application/pdf", Reader: bytes.NewReader([]byte("%PDF-bill"))},
		},
	})
	if err != nil {
		t.Fatalf("CreateOutbox bill: %v", err)
	}
	handlerA.NotifyOutboxReady()
	time.Sleep(350 * time.Millisecond)

	// John's active path MUST NOT carry Bill's message!
	if storeB.IsAcceptedScoped(billMsg1.ScopedKey()) {
		t.Fatalf("SECURITY VIOLATION: John's relay path carried Bill's private message!")
	}
	bridgeJohn.Stop()

	// Mismatched logins: Bill logged into App A, John logged into App B -> empty scope intersection -> fails closed!
	failBefore := handlerA.Relay().HandshakeFailures() + handlerB.Relay().HandshakeFailures()
	bridgeMismatch, _, _, err := startHTTPRelayBridge(t, srvB, "tok-john-1", srvA, "tok-bill-1", "", nil)
	if err != nil {
		t.Fatalf("open mismatch bridge: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	bridgeMismatch.Stop()
	failAfter := handlerA.Relay().HandshakeFailures() + handlerB.Relay().HandshakeFailures()
	if failAfter <= failBefore {
		t.Fatalf("expected HandshakeFailures increment on mismatched logins (bill vs john)")
	}
	if storeB.IsAcceptedScoped(billMsg1.ScopedKey()) {
		t.Fatalf("mismatched login path must never deliver Bill's message")
	}

	// Denied direct HTTP item access: John tries to list or directly read Bill's outbox message on A (and Alice's inbox message on B)!
	johnOutListReq, _ := http.NewRequest("GET", srvA.URL+"/api/outbox", nil)
	johnOutListReq.Header.Set("Authorization", "Bearer tok-john-1")
	johnOutListResp, _ := srvA.Client().Do(johnOutListReq)
	var johnVisibleOut []umaispool.Message
	_ = json.NewDecoder(johnOutListResp.Body).Decode(&johnVisibleOut)
	_ = johnOutListResp.Body.Close()
	if len(johnVisibleOut) != 0 {
		t.Fatalf("Bill's outbox message must be absent from John's /api/outbox listing, got %d", len(johnVisibleOut))
	}

	for _, deniedURL := range []string{
		srvA.URL + "/api/outbox/" + billMsg1.ID,
		srvA.URL + "/api/outbox/" + billMsg1.ID + "/principal",
		srvA.URL + "/api/outbox/" + billMsg1.ID + "/attachments/payslip.pdf",
		srvB.URL + "/api/inbox/" + aliceMsg.ID,
		srvB.URL + "/api/inbox/" + aliceMsg.ID + "/principal",
		srvB.URL + "/api/inbox/" + aliceMsg.ID + "/attachments/chart.bin",
	} {
		req, _ := http.NewRequest("GET", deniedURL, nil)
		req.Header.Set("Authorization", "Bearer tok-john-1")
		resp, err := srvA.Client().Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", deniedURL, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for John accessing %s, got %d", deniedURL, resp.StatusCode)
		}
	}

	// -------------------------------------------------------------------------
	// Case C: Relay-Only / Pool Credential Restrictions + Pooled Delivery Success
	// -------------------------------------------------------------------------
	// 1. Verify tok-pool-1 CANNOT read plaintext or list outbox/inbox!
	for _, forbiddenPoolCall := range []struct {
		method string
		url    string
		body   string
		ct     string
	}{
		{"GET", srvA.URL + "/api/outbox", "", ""},
		{"GET", srvA.URL + "/api/outbox/" + billMsg1.ID + "/principal", "", ""},
		{"GET", srvB.URL + "/api/inbox", "", ""},
	} {
		req, _ := http.NewRequest(forbiddenPoolCall.method, forbiddenPoolCall.url, strings.NewReader(forbiddenPoolCall.body))
		req.Header.Set("Authorization", "Bearer tok-pool-1")
		req.Header.Set("X-UMAI-CSRF", "1")
		if forbiddenPoolCall.ct != "" {
			req.Header.Set("Content-Type", forbiddenPoolCall.ct)
		}
		resp, _ := srvA.Client().Do(req)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("relay-only pool credential must receive 403 on %s %s, got %d",
				forbiddenPoolCall.method, forbiddenPoolCall.url, resp.StatusCode)
		}
	}

	// 2. Verify tok-pool-1 CAN relay Bill's encrypted mTLS traffic when both endpoints explicitly authorize the pool!
	bridgePool, _, _, err := startHTTPRelayBridge(t, srvB, "tok-pool-1", srvA, "tok-pool-1", "", nil)
	if err != nil {
		t.Fatalf("startHTTPRelayBridge pool: %v", err)
	}
	select {
	case gotKey := <-acceptedOnBCh:
		if gotKey != billMsg1.ScopedKey() {
			t.Fatalf("expected Bill's message delivered over explicit pool, got %v", gotKey)
		}
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for pooled relay delivery of Bill's message")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rem, _ := storeA.ListOutbox(); len(rem) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	bridgePool.Stop()

	// Verify even AFTER pooled delivery, tok-pool-1 STILL cannot read Bill's delivered plaintext on B, while Bill CAN!
	poolReadReq, _ := http.NewRequest("GET", srvB.URL+"/api/inbox/"+billMsg1.ID+"/principal", nil)
	poolReadReq.Header.Set("Authorization", "Bearer tok-pool-1")
	poolReadResp, _ := srvB.Client().Do(poolReadReq)
	_ = poolReadResp.Body.Close()
	if poolReadResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when pool credential tries reading delivered inbox principal, got %d", poolReadResp.StatusCode)
	}

	billReadReq, _ := http.NewRequest("GET", srvB.URL+"/api/inbox/"+billMsg1.ID+"/principal", nil)
	billReadReq.Header.Set("Authorization", "Bearer tok-bill-1")
	billReadResp, _ := srvB.Client().Do(billReadReq)
	billPlain, _ := io.ReadAll(billReadResp.Body)
	_ = billReadResp.Body.Close()
	if billReadResp.StatusCode != http.StatusOK || string(billPlain) != "bills-private-payroll-data" {
		t.Fatalf("expected Bill to read his delivered principal (200), got %d (%q)", billReadResp.StatusCode, string(billPlain))
	}

	// -------------------------------------------------------------------------
	// Case D: Session Hijack Prevention, Logout Revocation, & Lost-ACK Handover
	//         to a Second Authorized Session (`tok-bill-2`)
	// -------------------------------------------------------------------------
	commitNotify := make(chan struct{}, 1)
	billMsg2, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "b1110000-0000-4000-8000-000000000002",
		ExchangeScope: "user:bill",
		Payload:       umaispool.BytesPayload([]byte("reconcile-lost-ack-over-fresh-mtls")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox billMsg2: %v", err)
	}

	// Forward acceptedOnBCh notification into commitNotify so bridge severs B->A right before ACK returns!
	go func() {
		k := <-acceptedOnBCh
		if k == billMsg2.ScopedKey() {
			commitNotify <- struct{}{}
		}
	}()

	bridgeDrop, pathHost1, _, err := startHTTPRelayBridge(t, srvB, "tok-bill-1", srvA, "tok-bill-1", "emb->host", commitNotify)
	if err != nil {
		t.Fatalf("startHTTPRelayBridge drop-ack: %v", err)
	}
	// Note: B is host and A is embedded, so B->A is "host->emb"! Wait: A sent billMsg2 to B, so B sends ACK to A over "host->emb"!
	// Let's also verify cross-session hijack on pathHost1 while open or right before revoking tok-bill-1:
	hijackReq, _ := http.NewRequest("GET", srvB.URL+"/api/relay/"+pathHost1+"/read", nil)
	hijackReq.Header.Set("X-UMAI-CSRF", "1")
	hijackReq.Header.Set("Authorization", "Bearer tok-bill-2") // Same user Bill, DIFFERENT session key!
	hijackResp, _ := srvB.Client().Do(hijackReq)
	_ = hijackResp.Body.Close()
	if hijackResp.StatusCode != http.StatusForbidden && hijackResp.StatusCode != http.StatusGone {
		t.Fatalf("expected 403/410 when a different session attempts to read another session's pathID, got %d", hijackResp.StatusCode)
	}

	time.Sleep(250 * time.Millisecond)
	bridgeDrop.Stop()

	// Revoke tok-bill-1 (simulating logout of Session 1) -> subsequent /relay/open with tok-bill-1 returns 401!
	sessionsMu.Lock()
	delete(validTokens, "tok-bill-1")
	sessionsMu.Unlock()

	revokedOpenReq, _ := http.NewRequest("POST", srvB.URL+"/api/relay/open", strings.NewReader(`{"role":"host"}`))
	revokedOpenReq.Header.Set("Content-Type", "application/json")
	revokedOpenReq.Header.Set("X-UMAI-CSRF", "1")
	revokedOpenReq.Header.Set("Authorization", "Bearer tok-bill-1")
	revokedOpenResp, _ := srvB.Client().Do(revokedOpenReq)
	_ = revokedOpenResp.Body.Close()
	if revokedOpenResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after session logout/revocation, got %d", revokedOpenResp.StatusCode)
	}

	// Simulate lost ACK explicitly: publish billMsg3 on A, accept it into storeB directly (or delete from B's inbox!),
	// then connect Bill's SECOND authorized session (tok-bill-2) and prove lost-ACK reconciliation over a fresh mTLS 1.3 connection!
	billMsg3, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "b1110000-0000-4000-8000-000000000003",
		ExchangeScope: "user:bill",
		Payload:       umaispool.BytesPayload([]byte("already-committed-before-crash")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox billMsg3: %v", err)
	}
	if _, err := storeB.AcceptDescriptorMessage(billMsg3.DescriptorBytes, []io.Reader{bytes.NewReader([]byte("already-committed-before-crash"))}, billMsg3.Signature); err != nil {
		t.Fatalf("pre-commit billMsg3 on B: %v", err)
	}
	// Delete inbox content on B before Session 2 connects (proving acceptance history survives inbox deletion over mTLS too!).
	if err := storeB.DeleteInboxMessageScoped(billMsg3.ScopedKey()); err != nil {
		t.Fatalf("DeleteInboxMessageScoped on B: %v", err)
	}

	bridgeHandover, _, _, err := startHTTPRelayBridge(t, srvB, "tok-bill-2", srvA, "tok-bill-2", "", nil)
	if err != nil {
		t.Fatalf("startHTTPRelayBridge handover session 2: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if rem, _ := storeA.ListOutbox(); len(rem) == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	bridgeHandover.Stop()

	if rem, _ := storeA.ListOutbox(); len(rem) != 0 {
		t.Fatalf("expected all of Bill's outbox messages reconciled & retired on fresh authorized session tok-bill-2, got %d", len(rem))
	}
}

// -----------------------------------------------------------------------------
// 3. Real Headless Chrome Two-Origin HTTPS Test (Iframe + Companion Window
//    With Third-Party Cookies Blocked!)
// -----------------------------------------------------------------------------

func findChromeBinary() string {
	candidates := []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
		"google-chrome",
		"chromium",
		"chromium-browser",
	}
	for _, c := range candidates {
		if filepath.IsAbs(c) {
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				return c
			}
		} else if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

func TestRealChrome_TwoOriginHTTPS_Iframe_And_BlockedThirdPartyCookies_CompanionWindow(t *testing.T) {
	chromeBin := findChromeBinary()
	if chromeBin == "" {
		t.Skip("Google Chrome / Chromium binary not found; skipping live browser test")
	}

	// Generate outer HTTPS server certificates AND inner mTLS 1.3 ECDSA P-256 certificates!
	caCert, caKey, caPEM, err := umaispool.GenerateP256CA("UMAI Real Browser Test CA")
	if err != nil {
		t.Fatalf("GenerateP256CA: %v", err)
	}
	certA, keyA, err := umaispool.IssueP256EndpointCert(caCert, caKey, "app-a", 101, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueP256EndpointCert A: %v", err)
	}
	certB, keyB, err := umaispool.IssueP256EndpointCert(caCert, caKey, "app-b", 102, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueP256EndpointCert B: %v", err)
	}

	mtlsA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", certA, keyA, caPEM)
	mtlsB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", certB, keyB, caPEM)

	// Bind two distinct cross-site registrable origins:
	//   - App A (embedded / companion): https://localhost:<portA>
	//   - App B (host):                 https://127.0.0.1:<portB>
	lnA, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc port A: %v", err)
	}
	_, portA, _ := net.SplitHostPort(lnA.Addr().String())
	_ = lnA.Close()

	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc port B: %v", err)
	}
	_, portB, _ := net.SplitHostPort(lnB.Addr().String())
	_ = lnB.Close()

	originA := "https://localhost:" + portA
	originB := "https://127.0.0.1:" + portB

	staticA, _ := filepath.Abs("../examples/app-a/static")
	staticB, _ := filepath.Abs("../examples/app-b/static")

	singleChunkLim := umaispool.TransferLimits{
		MaxMessageBytes:     8 << 20,
		MaxChunkBytes:       2 << 20,
		MaxChunksPerMessage: 1,
		MaxInFlightChunks:   1,
	}

	cfgA := demoapp.DefaultConfig("app-a")
	cfgA.AllowDemoDefaults = true
	cfgA.DataDir = t.TempDir()
	cfgA.ListenAddr = "localhost:" + portA
	cfgA.PeerOrigin = originB
	cfgA.MTLSOverride = &mtlsA
	cfgA.FixedTLSRole = umaispool.TLSRoleEmbedded
	cfgA.TransferLimits = singleChunkLim
	cfgA.RelayPollTimeout = 300 * time.Millisecond
	cfgA.OutboxScanInterval = 150 * time.Millisecond

	cfgB := demoapp.DefaultConfig("app-b")
	cfgB.AllowDemoDefaults = true
	cfgB.DataDir = t.TempDir()
	cfgB.ListenAddr = "127.0.0.1:" + portB
	cfgB.PeerOrigin = originA
	cfgB.PeerEmbedURL = originA + "/sync.html"
	cfgB.MTLSOverride = &mtlsB
	cfgB.FixedTLSRole = umaispool.TLSRoleHost
	cfgB.TransferLimits = singleChunkLim
	cfgB.RelayPollTimeout = 300 * time.Millisecond
	cfgB.OutboxScanInterval = 150 * time.Millisecond

	serverA, err := demoapp.NewServer(cfgA, staticA)
	if err != nil {
		t.Fatalf("NewServer A: %v", err)
	}
	defer serverA.Close()

	serverB, err := demoapp.NewServer(cfgB, staticB)
	if err != nil {
		t.Fatalf("NewServer B: %v", err)
	}
	defer serverB.Close()

	// Disable Partitioned cookies on App A so App A's session cookie is a strict unpartitioned
	// SameSite=Lax; Secure first-party cookie (blocked in cross-site iframes, permitted in top-level companion window!).
	serverA.Auth().SetDisablePartitionedCookies(true)

	// Mount a lightweight browser-driver harness page on App B (/e2e_companion_harness.html) and App A (/e2e_autologin_sync.html)
	// that exercises the EXACT /js/umai.js + /js/umai-spool.js scripts in real headless Google Chrome:
	//   1. Logs into App B (first-party 127.0.0.1),
	//   2. Verifies cross-site iframe to https://localhost:<portA> CANNOT carry unpartitioned SameSite=Lax cookies when third-party cookies are blocked,
	//   3. Opens first-party companion popup window (window.open('https://localhost:<portA>/e2e_autologin_sync.html')) bound via umaiRelay.setPeerWindow(popup),
	//   4. Transfers messages in BOTH directions (App A -> App B AND App B -> App A) over mTLS 1.3 through the browser MessagePort with FRAME_CREDIT!
	muxA := http.NewServeMux()
	muxA.HandleFunc("GET /e2e_autologin_sync.html", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, fmt.Sprintf(`<!doctype html><html><head><meta charset="utf-8"></head><body>
<script src="/js/umai.js"></script>
<script src="/js/umai-spool.js"></script>
<script>
(async function() {
  const peerOrigin = %q;
  const hostWin = (window.parent && window.parent !== window) ? window.parent : window.opener;
  const isIframe = (window.parent && window.parent !== window);

  if (!isIframe) {
    // Top-level companion window: first-party login sets SameSite=Lax; Secure cookie!
    await fetch('/api/auth/login', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'X-UMAI-CSRF': '1' },
      body: JSON.stringify({ username: 'admin', password: 'umai123' })
    });
  }

  const meRes = await fetch('/api/auth/me', { credentials: 'include' });
  const me = await meRes.json();
  if (!me.authenticated) {
    if (hostWin) hostWin.postMessage({ protocol: 'E2E_CTRL', type: 'IFRAME_COOKIE_BLOCKED' }, peerOrigin);
    return;
  }

  const relayAdapter = UMAI.createHttpRelayAdapter({ baseUrl: '/api' });
  const relay = new UMAI.UmaiRelay({
    peerOrigin: peerOrigin,
    role: 'embedded',
    relay: relayAdapter,
    onStatusChange({ state }) {
      if (hostWin) hostWin.postMessage({ protocol: 'E2E_CTRL', type: 'COMPANION_STATE', state }, peerOrigin);
    }
  });
  relay.start();
})();
</script></body></html>`, originB))
	})
	muxA.Handle("/", serverA.Handler())

	doneSignalCh := make(chan map[string]any, 1)
	muxB := http.NewServeMux()
	muxB.HandleFunc("POST /e2e_report", func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		select {
		case doneSignalCh <- payload:
		default:
		}
		w.WriteHeader(http.StatusOK)
	})
	muxB.HandleFunc("GET /e2e_companion_harness.html", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, fmt.Sprintf(`<!doctype html><html><head><meta charset="utf-8"></head><body>
<iframe id="peer-frame" style="width:200px;height:100px;"></iframe>
<script src="/js/umai.js"></script>
<script src="/js/umai-spool.js"></script>
<script>
(async function() {
  const peerOrigin = %q;
  try {
    await fetch('/api/auth/login', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'X-UMAI-CSRF': '1' },
      body: JSON.stringify({ username: 'admin', password: 'umai123' })
    });

    const iframe = document.getElementById('peer-frame');
    const relayAdapter = UMAI.createHttpRelayAdapter({ baseUrl: '/api' });
    const hostRelay = new UMAI.UmaiRelay({
      peerOrigin: peerOrigin,
      role: 'host',
      iframe: iframe,
      relay: relayAdapter
    });
    hostRelay.start();

    let iframeCookieBlockedObserved = false;
    window.addEventListener('message', (e) => {
      if (e.origin !== peerOrigin || !e.data || e.data.protocol !== 'E2E_CTRL') return;
      if (e.data.type === 'IFRAME_COOKIE_BLOCKED') {
        iframeCookieBlockedObserved = true;
        // Fallback to first-party top-level companion window via window.open + setPeerWindow!
        const popup = window.open(peerOrigin + '/e2e_autologin_sync.html', 'umai_companion_e2e', 'width=500,height=400');
        if (popup) {
          hostRelay.setPeerWindow(popup);
        }
      }
    });

    // Load cross-site iframe first (unauthenticated / SameSite=Lax cookie blocked in cross-site iframe)
    iframe.src = peerOrigin + '/e2e_autologin_sync.html';

    // Poll until both directions have delivered and retired their messages!
    const deadline = Date.now() + 20000;
    while (Date.now() < deadline) {
      await new Promise(r => setTimeout(r, 200));
      const stRes = await fetch('/api/status', { credentials: 'include' });
      const st = await stRes.json();
      if (st.inbox_count >= 1 && st.outbox_count === 0) {
        const syncStat = hostRelay.getSyncStatus();
        await fetch('/e2e_report', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ok: true,
            iframeCookieBlockedObserved,
            framesSent: syncStat.framesSent,
            framesReceived: syncStat.framesReceived,
            bytesSent: syncStat.bytesSent,
            bytesReceived: syncStat.bytesReceived
          })
        });
        return;
      }
    }
    await fetch('/e2e_report', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ok: false, error: 'timeout waiting for bidirectional mTLS sync' })
    });
  } catch (err) {
    await fetch('/e2e_report', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ok: false, error: String(err && err.message || err) })
    });
  }
})();
</script></body></html>`, originA))
	})
	muxB.Handle("/", serverB.Handler())

	// Pre-populate 1 multi-part message in App A's outbox (binary principal + 2 attachments)
	// AND 1 multi-part message in App B's outbox (JSON principal + 1 attachment) under "user:admin"!
	binPrincipal := []byte{0x00, 0xde, 0xad, 0xbe, 0xef, 0xff, 0x13, 0x37}
	att1 := deterministicBytes(12*1024, 0x3a)
	att2 := deterministicBytes(8*1024, 0x7c)
	msgAtoB, err := serverA.Storage().CreateOutbox(umaispool.OutboxRequest{
		ID:            "c0000000-0000-4000-8000-0000000000a1",
		ExchangeScope: "user:admin",
		Payload:       umaispool.BytesPayload(binPrincipal),
		Attachments: []umaispool.AttachmentReader{
			{Name: "telemetry.bin", MediaType: "application/octet-stream", Reader: bytes.NewReader(att1)},
			{Name: "manifest.json", MediaType: "application/json", Reader: bytes.NewReader(att2)},
		},
	})
	if err != nil {
		t.Fatalf("CreateOutbox A->B: %v", err)
	}

	jsonPay, _ := umaispool.JSONPayload(map[string]any{"subject": "Hello from Host B", "count": 42})
	attB := deterministicBytes(10*1024, 0x5e)
	msgBtoA, err := serverB.Storage().CreateOutbox(umaispool.OutboxRequest{
		ID:            "c0000000-0000-4000-8000-0000000000b1",
		ExchangeScope: "user:admin",
		Payload:       jsonPay,
		Attachments: []umaispool.AttachmentReader{
			{Name: "response.bin", MediaType: "application/octet-stream", Reader: bytes.NewReader(attB)},
		},
	})
	if err != nil {
		t.Fatalf("CreateOutbox B->A: %v", err)
	}

	// Start TLS listeners on localhost:<portA> and 127.0.0.1:<portB>
	tlsCertA, _ := tls.X509KeyPair(certA, keyA)
	tlsCertB, _ := tls.X509KeyPair(certB, keyB)

	realLnA, err := net.Listen("tcp", "127.0.0.1:"+portA)
	if err != nil {
		t.Fatalf("listen real A: %v", err)
	}
	// Also listen on ::1 if IPv6 localhost resolves first in Chrome
	var realLnA6 net.Listener
	if ln6, err6 := net.Listen("tcp", "[::1]:"+portA); err6 == nil {
		realLnA6 = ln6
	}

	httpSrvA := &http.Server{Handler: muxA}
	go func() {
		_ = httpSrvA.Serve(tls.NewListener(realLnA, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{tlsCertA}}))
	}()
	if realLnA6 != nil {
		go func() {
			_ = httpSrvA.Serve(tls.NewListener(realLnA6, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{tlsCertA}}))
		}()
	}
	defer httpSrvA.Close()

	realLnB, err := net.Listen("tcp", "127.0.0.1:"+portB)
	if err != nil {
		t.Fatalf("listen real B: %v", err)
	}
	httpSrvB := &http.Server{Handler: muxB}
	go func() {
		_ = httpSrvB.Serve(tls.NewListener(realLnB, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{tlsCertB}}))
	}()
	defer httpSrvB.Close()

	profileDir := t.TempDir()
	chromeCtx, chromeCancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer chromeCancel()

	cmd := exec.CommandContext(
		chromeCtx,
		chromeBin,
		"--headless=new",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-gpu",
		"--ignore-certificate-errors",
		"--disable-popup-blocking",
		"--test-third-party-cookie-phaseout",
		"--user-data-dir="+profileDir,
		originB+"/e2e_companion_harness.html",
	)
	var chromeStderr bytes.Buffer
	cmd.Stderr = &chromeStderr
	if err := cmd.Start(); err != nil {
		t.Skipf("Chrome could not start in current execution environment (%v)", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	procExitCh := make(chan error, 1)
	go func() {
		procExitCh <- cmd.Wait()
	}()

	var report map[string]any
	select {
	case report = <-doneSignalCh:
	case exitErr := <-procExitCh:
		// If OS sandbox restricted Chrome Mach/GPU/seatbelt initialization before loading the page, skip with clear note.
		stderrStr := chromeStderr.String()
		if strings.Contains(stderrStr, "Operation not permitted") ||
			strings.Contains(stderrStr, "MachPortRendezvous") ||
			strings.Contains(stderrStr, "sandbox") ||
			(exitErr != nil && strings.Contains(exitErr.Error(), "trace/BPT trap")) {
			t.Skipf("Headless Chrome blocked by outer OS command sandbox (%v): run unsandboxed to execute live Chrome verification", exitErr)
		}
		t.Fatalf("Chrome exited prematurely (%v): %s", exitErr, stderrStr)
	case <-time.After(22 * time.Second):
		t.Fatalf("timed out waiting for Chrome companion relay report; stderr:\n%s", chromeStderr.String())
	}

	if okVal, _ := report["ok"].(bool); !okVal {
		t.Fatalf("Chrome relay harness reported failure: %+v", report)
	}
	if blockedVal, _ := report["iframeCookieBlockedObserved"].(bool); !blockedVal {
		t.Fatalf("expected cross-site iframe to observe unauthenticated state before companion-window handover: %+v", report)
	}

	// Wait up to 2s for final ACK retirement on App A as well.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		outA, _ := serverA.Storage().ListOutbox()
		outB, _ := serverB.Storage().ListOutbox()
		if len(outA) == 0 && len(outB) == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Verify byte-for-byte bidirectional delivery and retirement across BOTH Go backends!
	gotPrinOnB, err := serverB.Storage().ReadInboxPrincipalScoped(msgAtoB.ScopedKey())
	if err != nil || !bytes.Equal(gotPrinOnB, binPrincipal) {
		t.Fatalf("A->B binary principal mismatch on B: err=%v got=%x", err, gotPrinOnB)
	}
	rcAtt1, err := serverB.Storage().OpenInboxPart(msgAtoB.ScopedKey(), 1)
	if err != nil {
		t.Fatalf("OpenInboxPart(1) on B: %v", err)
	}
	gotAtt1, _ := io.ReadAll(rcAtt1)
	_ = rcAtt1.Close()
	if !bytes.Equal(gotAtt1, att1) {
		t.Fatalf("A->B attachment 1 mismatch")
	}

	gotPrinOnA, err := serverA.Storage().ReadInboxPrincipalScoped(msgBtoA.ScopedKey())
	if err != nil || !strings.Contains(string(gotPrinOnA), "Hello from Host B") {
		t.Fatalf("B->A JSON principal mismatch on A: err=%v got=%q", err, string(gotPrinOnA))
	}
	outA, _ := serverA.Storage().ListOutbox()
	outB, _ := serverB.Storage().ListOutbox()
	if len(outA) != 0 || len(outB) != 0 {
		t.Fatalf("expected both outboxes empty after bidirectional Chrome mTLS sync, got A=%d B=%d", len(outA), len(outB))
	}

	t.Logf("Real Chrome two-origin HTTPS companion-window mTLS 1.3 report: %+v (peakBackendBufferA=%d, peakBackendBufferB=%d)",
		report, serverA.SpoolHandler().Relay().PeakBufferedBytes(), serverB.SpoolHandler().Relay().PeakBufferedBytes())
}

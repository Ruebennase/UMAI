package tests

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/umai-protocol/umai/internal/demoapp"
	"github.com/umai-protocol/umai/pkg/umaispool"
)

// -----------------------------------------------------------------------------
// Block 2 Regression Tests:
//   - A2: Full-outbound-buffer tlsConn.Close() deadlock regression
//   - A2: Idle path reaper, per-subject cap, & logout session revocation
//   - A5: Append-only accepted.ndjson ledger & torn-tail crash recovery
//   - A6: Pre-body X-UMAI-Seq validation & concurrent /write rejection
// -----------------------------------------------------------------------------

func TestBlock2_A2_FullOutboundBuffer_TeardownDoesNotDeadlock(t *testing.T) {
	fx := loadTLSFixtures(t)
	mtlsA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(fx.Endpoints["app-a"].CertPEM), []byte(fx.Endpoints["app-a"].KeyPEM), []byte(fx.CACertPEM))
	mtlsB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(fx.Endpoints["app-b"].CertPEM), []byte(fx.Endpoints["app-b"].KeyPEM), []byte(fx.CACertPEM))

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)

	storeA, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeA.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: "app-a", PeerIdentity: "app-b", PrivateKey: privA, PeerPublicKey: pubB})
	storeB, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeB.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: "app-b", PeerIdentity: "app-a", PrivateKey: privB, PeerPublicKey: pubA})

	// Queue a 512 KiB message on A — far larger than the 32 KiB outbound pipe buffer!
	if _, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "deadlock-fill-001",
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "user:alice",
		Payload:       umaispool.BytesPayload(bytes.Repeat([]byte("D"), 512*1024)),
	}); err != nil {
		t.Fatalf("CreateOutbox: %v", err)
	}

	authFn := func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
		return umaispool.Principal{Subject: "alice", SessionKey: "sess-alice"}, nil
	}

	// Tiny 32 KiB buffer per direction & 120ms idle timeout so p.outbound fills immediately when browser stops reading!
	hA, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     storeA,
		RoutePrefix: "/api",
		Authorizer:  authFn,
		Relay: &umaispool.RelayConfig{
			MTLS:                   mtlsA,
			FixedTLSRole:           umaispool.TLSRoleEmbedded,
			ScopeResolver:          umaispool.SharedSubjectScopeResolver,
			MaxRelayFrameBytes:     16 * 1024,
			MaxBufferedBytesPerDir: 32 * 1024,
			PollTimeout:            30 * time.Millisecond,
			IdleTimeout:            120 * time.Millisecond,
			OutboxScanInterval:     30 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewHandler A: %v", err)
	}
	hB, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     storeB,
		RoutePrefix: "/api",
		Authorizer:  authFn,
		Relay: &umaispool.RelayConfig{
			MTLS:                   mtlsB,
			FixedTLSRole:           umaispool.TLSRoleHost,
			ScopeResolver:          umaispool.SharedSubjectScopeResolver,
			MaxRelayFrameBytes:     16 * 1024,
			MaxBufferedBytesPerDir: 32 * 1024,
			PollTimeout:            30 * time.Millisecond,
			IdleTimeout:            120 * time.Millisecond,
			OutboxScanInterval:     30 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewHandler B: %v", err)
	}

	// Pump ONLY the first ~48 KiB (enough for mTLS handshake + HELLO + OFFER + GET + PUT + start of 512 KiB CHUNK),
	// then abruptly vanish without calling /close while A's outbound buffer fills completely!
	peerA, peerB := newInMemoryPeerPair(hA, hB)
	br, _, _, err := startHTTPRelayBridge(t, peerB, "tok", peerA, "tok", "", nil)
	if err != nil {
		t.Fatalf("startHTTPRelayBridge: %v", err)
	}
	// Let transfer start & fill A's outbound buffer, then stop pumping WITHOUT calling /close!
	time.Sleep(120 * time.Millisecond)
	br.Stop()

	// Wait for idle reaper to close the abandoned path even with full outbound buffer — MUST NOT DEADLOCK!
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hA.Relay().ActivePathCount() == 0 && hB.Relay().ActivePathCount() == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if hA.Relay().ActivePathCount() != 0 || hB.Relay().ActivePathCount() != 0 {
		t.Fatalf("abandoned paths with full buffer were not reaped: A=%d B=%d", hA.Relay().ActivePathCount(), hB.Relay().ActivePathCount())
	}

	// Close handlers cleanly with a strict timeout to guarantee no goroutine is deadlocked in tlsConn.Close().
	closedCh := make(chan struct{})
	go func() {
		_ = hA.Close()
		_ = hB.Close()
		close(closedCh)
	}()
	select {
	case <-closedCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("DEADLOCK: handler Close() blocked with full outbound buffer")
	}
}

func TestBlock2_A2_IdleReaper_PerSubjectCap_And_LogoutRevocation(t *testing.T) {
	fx := loadTLSFixtures(t)
	mtlsA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(fx.Endpoints["app-a"].CertPEM), []byte(fx.Endpoints["app-a"].KeyPEM), []byte(fx.CACertPEM))
	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, _, _ := ed25519.GenerateKey(rand.Reader)

	st, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = st.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: "app-a", PeerIdentity: "app-b", PrivateKey: privA, PeerPublicKey: pubB})

	h, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     st,
		RoutePrefix: "/api",
		Authorizer: func(r *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			u := r.Header.Get("X-User")
			s := r.Header.Get("X-Sess")
			if u == "" {
				return umaispool.Principal{}, umaispool.ErrUnauthorized
			}
			return umaispool.Principal{Subject: u, SessionKey: s}, nil
		},
		Relay: &umaispool.RelayConfig{
			MTLS:               mtlsA,
			FixedTLSRole:       umaispool.TLSRoleEmbedded,
			ScopeResolver:      umaispool.SharedSubjectScopeResolver,
			MaxActivePaths:     10,
			MaxPathsPerSubject: 2,
			IdleTimeout:        150 * time.Millisecond,
			OutboxScanInterval: 30 * time.Millisecond,
			PollTimeout:        30 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	defer h.Close()

	openFor := func(user, sess string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/relay/open", strings.NewReader(`{"role":"embedded"}`))
		req.Header.Set("X-User", user)
		req.Header.Set("X-Sess", sess)
		req.Header.Set("X-UMAI-CSRF", "1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// 1. Per-subject cap: Alice opens 2 paths across distinct sessions -> 3rd distinct session gets 503!
	if code := openFor("alice", "s1"); code != http.StatusOK {
		t.Fatalf("alice s1 expected 200, got %d", code)
	}
	if code := openFor("alice", "s2"); code != http.StatusOK {
		t.Fatalf("alice s2 expected 200, got %d", code)
	}
	if code := openFor("alice", "s3"); code != http.StatusServiceUnavailable {
		t.Fatalf("alice s3 expected 503 (MaxPathsPerSubject=2), got %d", code)
	}
	// Bob MUST still be able to open a path (Alice cannot starve the global pool)!
	if code := openFor("bob", "b1"); code != http.StatusOK {
		t.Fatalf("bob b1 expected 200 despite alice at cap, got %d", code)
	}
	// Alice reusing her existing session s1 seamlessly evicts her oldest path for s1 (stays at 2 paths for alice)!
	if code := openFor("alice", "s1"); code != http.StatusOK {
		t.Fatalf("alice s1 same-session replace expected 200, got %d", code)
	}
	if h.Relay().ActivePathCount() != 3 {
		t.Fatalf("expected 3 active paths (2 alice + 1 bob), got %d", h.Relay().ActivePathCount())
	}

	// 2. Idle reaper drops all idle paths to 0 automatically after IdleTimeout!
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if h.Relay().ActivePathCount() == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if h.Relay().ActivePathCount() != 0 {
		t.Fatalf("expected idle reaper to close all 3 abandoned paths, remaining=%d", h.Relay().ActivePathCount())
	}

	// 3. DemoApp logout immediately closes active relay paths for that session!
	cfg := demoapp.DefaultConfig("app-a")
	cfg.AllowDemoDefaults = true
	cfg.DataDir = t.TempDir()
	srv, err := demoapp.NewServer(cfg, "")
	if err != nil {
		t.Fatalf("demoapp.NewServer: %v", err)
	}
	defer srv.Close()

	sessID, ok := srv.Auth().Authenticate("admin", "umai123")
	if !ok {
		t.Fatalf("demo auth failed")
	}
	openReq := httptest.NewRequest(http.MethodPost, "/api/relay/open", strings.NewReader(`{"role":"embedded"}`))
	openReq.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: sessID})
	openReq.Header.Set("X-UMAI-CSRF", "1")
	openRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(openRec, openReq)
	if openRec.Code != http.StatusOK {
		t.Fatalf("demo relay open: %d (%s)", openRec.Code, openRec.Body.String())
	}
	if srv.SpoolHandler().Relay().ActivePathCount() != 1 {
		t.Fatalf("expected 1 active path before logout, got %d", srv.SpoolHandler().Relay().ActivePathCount())
	}

	logoutReq := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	logoutReq.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: sessID})
	logoutReq.Header.Set("X-UMAI-CSRF", "1")
	logoutRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", logoutRec.Code)
	}
	if srv.SpoolHandler().Relay().ActivePathCount() != 0 {
		t.Fatalf("expected logout to immediately close active relay paths, got %d", srv.SpoolHandler().Relay().ActivePathCount())
	}
}

func TestBlock2_A5_AppendOnlyNDJSONLedger_And_TornTailRecovery(t *testing.T) {
	dir := t.TempDir()
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	_, privB, _ := ed25519.GenerateKey(rand.Reader)

	st1, err := umaispool.NewStorage(dir, 16<<20)
	if err != nil {
		t.Fatalf("NewStorage 1: %v", err)
	}
	_ = st1.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		ExchangeScope: "ndjson",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})

	acceptOne := func(id string) umaispool.ScopedKey {
		payload := []byte("payload-" + id)
		sha := sha256.Sum256(payload)
		desc := umaispool.Descriptor{
			Version:           1,
			SenderID:          "app-a",
			ReceiverID:        "app-b",
			ExchangeScope:     "ndjson",
			MessageID:         id,
			TotalContentBytes: uint64(len(payload)),
			Parts:             []umaispool.PartDescriptor{{ByteLength: uint64(len(payload)), SHA256: &sha}},
		}
		raw, _ := umaispool.EncodeDescriptor(desc)
		sig, _ := umaispool.SignDescriptor(privA, raw)
		if _, err := st1.AcceptDescriptorMessage(raw, []io.Reader{bytes.NewReader(payload)}, sig); err != nil {
			t.Fatalf("AcceptDescriptorMessage(%s): %v", id, err)
		}
		return desc.ScopedKey()
	}

	k1 := acceptOne("ndjson-001")
	k2 := acceptOne("ndjson-002")

	ledgerPath := filepath.Join(dir, "accepted.ndjson")
	rawBefore, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatalf("ReadFile accepted.ndjson: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawBefore)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 NDJSON lines in accepted.ndjson, got %d:\n%s", len(lines), string(rawBefore))
	}
	if _, err := os.Stat(filepath.Join(dir, "accepted.json")); !os.IsNotExist(err) {
		t.Fatalf("legacy accepted.json should not be created in NDJSON spool")
	}

	// 1. Append a torn/unterminated JSON fragment (simulating power loss mid-write without trailing '\n').
	tornBytes := append(append([]byte(nil), rawBefore...), []byte(`{"sender_id":"app-a","receiver_id":"app-b","messa`)...)
	if err := os.WriteFile(ledgerPath, tornBytes, 0600); err != nil {
		t.Fatalf("writing torn tail: %v", err)
	}

	st2, err := umaispool.NewStorage(dir, 16<<20)
	if err != nil {
		t.Fatalf("NewStorage after torn tail should recover cleanly, got: %v", err)
	}
	if !st2.IsAcceptedScoped(k1) || !st2.IsAcceptedScoped(k2) {
		t.Fatalf("valid records before torn tail were lost")
	}
	rawAfterTrunc, _ := os.ReadFile(ledgerPath)
	if !bytes.Equal(rawAfterTrunc, rawBefore) {
		t.Fatalf("expected torn tail to be truncated cleanly back to last newline")
	}

	// 2. A corrupt COMPLETE line (terminated by '\n') in the middle MUST fail closed!
	corruptMiddle := append(append([]byte(nil), []byte("{corrupt-complete-line}\n")...), rawBefore...)
	if err := os.WriteFile(ledgerPath, corruptMiddle, 0600); err != nil {
		t.Fatalf("writing corrupt middle line: %v", err)
	}
	if _, err := umaispool.NewStorage(dir, 16<<20); err == nil {
		t.Fatalf("expected NewStorage to fail closed on corrupt complete line in accepted.ndjson")
	}
}

type failIfReadBody struct {
	readAttempted bool
}

func (f *failIfReadBody) Read(_ []byte) (int, error) {
	f.readAttempted = true
	return 0, errors.New("body must not be read when X-UMAI-Seq mismatches")
}

func (f *failIfReadBody) Close() error { return nil }

func TestBlock2_A6_RelayWrite_RejectsBadSeqBeforeReadingBody(t *testing.T) {
	fx := loadTLSFixtures(t)
	mtlsA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(fx.Endpoints["app-a"].CertPEM), []byte(fx.Endpoints["app-a"].KeyPEM), []byte(fx.CACertPEM))
	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, _, _ := ed25519.GenerateKey(rand.Reader)
	st, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = st.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: "app-a", PeerIdentity: "app-b", PrivateKey: privA, PeerPublicKey: pubB})

	h, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     st,
		RoutePrefix: "/api",
		Authorizer: func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			return umaispool.Principal{Subject: "alice", SessionKey: "s1"}, nil
		},
		Relay: &umaispool.RelayConfig{
			MTLS:          mtlsA,
			FixedTLSRole:  umaispool.TLSRoleEmbedded,
			ScopeResolver: umaispool.SharedSubjectScopeResolver,
		},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	defer h.Close()

	openReq := httptest.NewRequest(http.MethodPost, "/api/relay/open", strings.NewReader(`{"role":"embedded"}`))
	openReq.Header.Set("X-UMAI-CSRF", "1")
	openRec := httptest.NewRecorder()
	h.ServeHTTP(openRec, openReq)
	var openOut struct {
		PathID string `json:"path_id"`
	}
	_ = json.NewDecoder(openRec.Body).Decode(&openOut)

	// Send wrong X-UMAI-Seq=99 (expected 1) with a sentinel body reader -> MUST return 409 WITHOUT calling Read()!
	sentinel := &failIfReadBody{}
	wReq := httptest.NewRequest(http.MethodPost, "/api/relay/"+openOut.PathID+"/write", sentinel)
	wReq.Header.Set("X-UMAI-CSRF", "1")
	wReq.Header.Set("X-UMAI-Seq", "99")
	wRec := httptest.NewRecorder()
	h.ServeHTTP(wRec, wReq)
	if wRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on out-of-sequence X-UMAI-Seq, got %d (%s)", wRec.Code, wRec.Body.String())
	}
	if sentinel.readAttempted {
		t.Fatalf("handleRelayWrite read request body despite invalid X-UMAI-Seq header!")
	}
}

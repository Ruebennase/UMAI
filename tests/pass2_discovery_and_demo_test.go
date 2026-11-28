package tests

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/umai-protocol/umai/internal/demoapp"
	"github.com/umai-protocol/umai/pkg/umaispool"
)

// -----------------------------------------------------------------------------
// Finding 2.3: Fair Shared Discovery Across Pages/Scopes & Shared Filesystem Enumerations
// -----------------------------------------------------------------------------

func TestPass2_2_3_FairSharedDiscoveryAcrossPages_And_SharedEnumerationCount(t *testing.T) {
	fx := loadTLSFixtures(t)
	epAFix := fx.Endpoints["app-a"]
	epBFix := fx.Endpoints["app-b"]
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)

	storeA, err := umaispool.NewStorage(t.TempDir(), 16<<20)
	if err != nil {
		t.Fatalf("NewStorage A: %v", err)
	}
	storeB, err := umaispool.NewStorage(t.TempDir(), 16<<20)
	if err != nil {
		t.Fatalf("NewStorage B: %v", err)
	}
	_ = storeA.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		ExchangeScope: "user:alice",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})
	_ = storeB.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		ExchangeScope: "user:alice",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})

	mtlsEmbA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(epAFix.CertPEM), []byte(epAFix.KeyPEM), []byte(fx.CACertPEM))
	mtlsHostB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(epBFix.CertPEM), []byte(epBFix.KeyPEM), []byte(fx.CACertPEM))

	// Populate MORE than a full offer page (MaxOfferPageCount = 64 -> create 70 older entries for user:alice)
	// that remain in the outbox (refused by B's admission policy for alice so they stay in outboxDir!).
	const aliceOldCount = umaispool.MaxOfferPageCount + 6
	for i := 0; i < aliceOldCount; i++ {
		if _, err := storeA.CreateOutbox(umaispool.OutboxRequest{
			ID:            fmt.Sprintf("alice-old-%03d", i),
			SenderID:      "app-a",
			ReceiverID:    "app-b",
			ExchangeScope: "user:alice",
			Payload:       umaispool.BytesPayload([]byte("older-alice-entry")),
		}); err != nil {
			t.Fatalf("CreateOutbox alice %d: %v", i, err)
		}
	}

	authFromHeader := func(r *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
		user := strings.TrimSpace(r.Header.Get("X-User"))
		if user == "" {
			return umaispool.Principal{}, umaispool.ErrUnauthorized
		}
		sess := r.Header.Get("X-Sess")
		if sess == "" {
			sess = "sess-" + user
		}
		return umaispool.Principal{Subject: user, SessionKey: sess}, nil
	}

	hA, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     storeA,
		RoutePrefix: "/umai",
		ListenAddr:  "127.0.0.1:0",
		Relay: &umaispool.RelayConfig{
			MTLS:               mtlsEmbA,
			FixedTLSRole:       umaispool.TLSRoleEmbedded,
			ScopeResolver:      umaispool.SharedSubjectScopeResolver,
			OutboxScanInterval: 40 * time.Millisecond,
			PollTimeout:        40 * time.Millisecond,
		},
		Authorizer: authFromHeader,
	})
	if err != nil {
		t.Fatalf("NewHandler A: %v", err)
	}
	t.Cleanup(func() { _ = hA.Close() })

	// B refuses user:alice (keeping alice's 70 old messages in A's outbox) while admitting user:bob!
	hB, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     storeB,
		RoutePrefix: "/umai",
		ListenAddr:  "127.0.0.1:0",
		Relay: &umaispool.RelayConfig{
			MTLS:               mtlsHostB,
			FixedTLSRole:       umaispool.TLSRoleHost,
			ScopeResolver:      umaispool.SharedSubjectScopeResolver,
			OutboxScanInterval: 40 * time.Millisecond,
			PollTimeout:        40 * time.Millisecond,
			AdmissionPolicy: func(_ umaispool.Principal, desc umaispool.Descriptor, _ [32]byte) umaispool.AdmissionPolicyDecision {
				if desc.ExchangeScope == "user:alice" {
					return umaispool.AdmissionPolicyDecision{Admit: false, Outcome: umaispool.OutcomePolicyRefused}
				}
				return umaispool.AdmissionPolicyDecision{Admit: true}
			},
		},
		Authorizer: authFromHeader,
	})
	if err != nil {
		t.Fatalf("NewHandler B: %v", err)
	}
	t.Cleanup(func() { _ = hB.Close() })

	// Helper to run a persistent in-memory HTTP byte-stream bridge representing one open browser tab.
	startTab := func(user, sess string) func() {
		hdr := map[string]string{"X-User": user, "X-Sess": sess}
		doReq := func(h http.Handler, method, path string, body []byte) (int, []byte) {
			req := httptest.NewRequest(method, "https://app.example.test"+path, bytes.NewReader(body))
			for k, v := range hdr {
				req.Header.Set(k, v)
			}
			if method == http.MethodPost || strings.HasSuffix(path, "/read") {
				req.Header.Set("X-UMAI-CSRF", "1")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec.Code, rec.Body.Bytes()
		}
		cH, rH := doReq(hB, http.MethodPost, "/umai/relay/open", []byte(`{"role":"host"}`))
		if cH != http.StatusOK {
			t.Fatalf("open host %s/%s: %d %s", user, sess, cH, string(rH))
		}
		cE, rE := doReq(hA, http.MethodPost, "/umai/relay/open", []byte(`{"role":"embedded"}`))
		if cE != http.StatusOK {
			t.Fatalf("open emb %s/%s: %d %s", user, sess, cE, string(rE))
		}
		var oH, oE struct {
			PathID string `json:"path_id"`
		}
		_ = json.Unmarshal(rH, &oH)
		_ = json.Unmarshal(rE, &oE)

		stopCh := make(chan struct{})
		var wg sync.WaitGroup
		pump := func(srcH, dstH http.Handler, srcID, dstID string) {
			defer wg.Done()
			var seq uint64
			for {
				select {
				case <-stopCh:
					return
				default:
				}
				code, raw := doReq(srcH, http.MethodGet, "/umai/relay/"+srcID+"/read", nil)
				if code == http.StatusNoContent {
					continue
				}
				if code != http.StatusOK {
					return
				}
				seq++
				req := httptest.NewRequest(http.MethodPost, "https://app.example.test/umai/relay/"+dstID+"/write", bytes.NewReader(raw))
				for k, v := range hdr {
					req.Header.Set(k, v)
				}
				req.Header.Set("X-UMAI-CSRF", "1")
				req.Header.Set("X-UMAI-Seq", fmt.Sprintf("%d", seq))
				req.Header.Set("Content-Type", "application/octet-stream")
				rec := httptest.NewRecorder()
				dstH.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					return
				}
			}
		}
		wg.Add(2)
		go pump(hB, hA, oH.PathID, oE.PathID)
		go pump(hA, hB, oE.PathID, oH.PathID)

		var once sync.Once
		return func() {
			once.Do(func() {
				close(stopCh)
				_, _ = doReq(hB, http.MethodPost, "/umai/relay/"+oH.PathID+"/close", nil)
				_, _ = doReq(hA, http.MethodPost, "/umai/relay/"+oE.PathID+"/close", nil)
				wg.Wait()
			})
		}
	}

	// Open 4 simultaneous tabs: 2 for user:alice and 2 for user:bob!
	stop1 := startTab("alice", "tab-a1")
	defer stop1()
	stop2 := startTab("alice", "tab-a2")
	defer stop2()
	stop3 := startTab("bob", "tab-b1")
	defer stop3()
	stop4 := startTab("bob", "tab-b2")
	defer stop4()

	// Wait for all 4 paths to complete mTLS + HELLO + initial wave.
	deadlineOpen := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadlineOpen) {
		if hA.Relay().ActivePathCount() == 4 && hA.Relay().ScanCount() >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if hA.Relay().ActivePathCount() != 4 {
		t.Fatalf("expected 4 active relay paths on A, got %d", hA.Relay().ActivePathCount())
	}

	// Measure actual filesystem outbox enumerations vs shared scanner ticks across 4 open tabs!
	time.Sleep(100 * time.Millisecond)
	enumsBefore := storeA.OutboxEnumCount()
	scansBefore := hA.Relay().ScanCount()

	// Sleep slightly so CreatedAt is strictly newer than all 70 older user:alice entries (placing bob on page 2!).
	time.Sleep(15 * time.Millisecond)
	bobMsg, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "bob-behind-full-page-001",
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "user:bob",
		Payload:       umaispool.BytesPayload([]byte("hello-bob-on-page-2")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox bob: %v", err)
	}

	// WITHOUT calling NotifyOutboxReady(), the fair periodic scanner MUST advance past page 1 of alice's
	// 70 older entries, discover bob's new message on page 2, and deliver it on bob's already-open path!
	deadlineDeliver := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadlineDeliver) {
		if storeB.IsAcceptedScoped(bobMsg.ScopedKey()) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !storeB.IsAcceptedScoped(bobMsg.ScopedKey()) {
		t.Fatalf("bob's new message behind %d older alice entries was starved (never discovered/delivered)", aliceOldCount)
	}

	// Verify actual filesystem enumerations (os.ReadDir) did NOT multiply by the 4 open tabs!
	enumsDelta := storeA.OutboxEnumCount() - enumsBefore
	scansDelta := hA.Relay().ScanCount() - scansBefore
	if enumsDelta == 0 {
		t.Fatalf("expected at least 1 real filesystem enumeration during discovery window")
	}
	if enumsDelta > scansDelta+1 {
		t.Fatalf("per-tab redundant filesystem enumeration detected across 4 tabs: os.ReadDir delta=%d vs shared scan delta=%d",
			enumsDelta, scansDelta)
	}
	t.Logf("Fair shared discovery across 4 tabs + %d older entries: os.ReadDir delta=%d, shared scans delta=%d",
		aliceOldCount, enumsDelta, scansDelta)
}

// -----------------------------------------------------------------------------
// Finding 4.1 (& 2.4 residual): Demo Carriage-Only Restriction & User-Scoped Status/Deletion
// -----------------------------------------------------------------------------

func TestPass2_4_1_DemoRelayOnlyRestriction_And_UserScopedStatusAndDeletion(t *testing.T) {
	cfg := demoapp.DefaultConfig("app-a")
	cfg.AllowDemoDefaults = true
	cfg.DataDir = t.TempDir()
	cfg.RelayOnlySubjects = map[string]bool{"relay-worker": true}

	srv, err := demoapp.NewServer(cfg, "")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	srv.Auth().AddUser("alice", "alice-pass")
	srv.Auth().AddUser("bob", "bob-pass")
	srv.Auth().AddUser("relay-worker", "worker-pass")

	aliceSess, ok := srv.Auth().Authenticate("alice", "alice-pass")
	if !ok {
		t.Fatalf("auth alice failed")
	}
	bobSess, ok := srv.Auth().Authenticate("bob", "bob-pass")
	if !ok {
		t.Fatalf("auth bob failed")
	}
	workerSess, ok := srv.Auth().Authenticate("relay-worker", "worker-pass")
	if !ok {
		t.Fatalf("auth relay-worker failed")
	}

	// Save a plaintext document and create outbox messages for alice & bob using the SAME message ID!
	if _, err := srv.Docs().SaveDocument("secret.txt", strings.NewReader("top-secret-plaintext")); err != nil {
		t.Fatalf("SaveDocument: %v", err)
	}
	sharedID := "shared-msg-001"
	msgAliceOut, err := srv.Storage().CreateOutbox(umaispool.OutboxRequest{
		ID:            sharedID,
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "user:alice",
		Payload:       umaispool.BytesPayload([]byte("alice-outbox")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox alice: %v", err)
	}
	if _, err := srv.Storage().CreateOutbox(umaispool.OutboxRequest{
		ID:            sharedID,
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "user:bob",
		Payload:       umaispool.BytesPayload([]byte("bob-outbox")),
	}); err != nil {
		t.Fatalf("CreateOutbox bob: %v", err)
	}

	// Also accept incoming messages for BOTH alice and bob under the SAME message ID, then delete alice's inbox file!
	_, privB := demoapp.DeriveDemoKeyPair("app-b")
	acceptFor := func(scope, text string) umaispool.ScopedKey {
		b := []byte(text)
		sha := sha256.Sum256(b)
		desc := umaispool.Descriptor{
			Version:           1,
			SenderID:          "app-b",
			ReceiverID:        "app-a",
			ExchangeScope:     scope,
			MessageID:         "shared-in-001",
			TotalContentBytes: uint64(len(b)),
			Parts:             []umaispool.PartDescriptor{{ByteLength: uint64(len(b)), SHA256: &sha}},
		}
		raw, _ := umaispool.EncodeDescriptor(desc)
		sig, _ := umaispool.SignDescriptor(privB, raw)
		if _, err := srv.Storage().AcceptDescriptorMessage(raw, []io.Reader{bytes.NewReader(b)}, sig); err != nil {
			t.Fatalf("AcceptDescriptorMessage(%s): %v", scope, err)
		}
		return desc.ScopedKey()
	}
	aliceInKey := acceptFor("user:alice", "alice-secret-in")
	_ = acceptFor("user:bob", "bob-secret-in")
	// Alice deletes her delivered inbox file; her accepted record stays, while bob's inbox stays untouched!
	if err := srv.Storage().DeleteInboxMessageScoped(aliceInKey); err != nil {
		t.Fatalf("DeleteInboxMessageScoped alice: %v", err)
	}

	doCookieReq := func(method, path, sessID string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if sessID != "" {
			req.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: sessID})
		}
		if method == http.MethodPost || method == http.MethodDelete {
			req.Header.Set("X-UMAI-CSRF", "1")
		}
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// 1. Carriage-only principal CAN open an authorized relay path!
	recOpen := doCookieReq(http.MethodPost, "/api/relay/open", workerSess, []byte(`{"role":"embedded"}`))
	if recOpen.Code != http.StatusOK {
		t.Fatalf("carriage-only principal must be allowed to open relay path, got %d (%s)", recOpen.Code, recOpen.Body.String())
	}
	var openOut struct {
		PathID string `json:"path_id"`
	}
	_ = json.NewDecoder(recOpen.Body).Decode(&openOut)
	_ = doCookieReq(http.MethodPost, "/api/relay/"+openOut.PathID+"/close", workerSess, nil)

	// 2. Carriage-only principal MUST get 403 Forbidden on ALL plaintext document & outbox management routes!
	for _, tc := range []struct {
		method string
		path   string
		body   []byte
	}{
		{http.MethodGet, "/api/docs", nil},
		{http.MethodGet, "/api/docs/secret.txt", nil},
		{http.MethodDelete, "/api/docs/secret.txt", nil},
		{http.MethodPost, "/api/outbox", []byte(`{"payload":{"x":1}}`)},
		{http.MethodGet, "/api/outbox/refusals", nil},
		{http.MethodDelete, "/api/outbox/" + msgAliceOut.ID, nil},
		{http.MethodGet, "/api/outbox", nil},
		{http.MethodGet, "/api/inbox", nil},
	} {
		rec := doCookieReq(tc.method, tc.path, workerSess, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("carriage-only %s %s expected 403 Forbidden, got %d (%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 3. Carriage-only principal MUST NOT observe mailbox counts or IDs via /api/status!
	recWorkerStatus := doCookieReq(http.MethodGet, "/api/status", workerSess, nil)
	if recWorkerStatus.Code != http.StatusOK {
		t.Fatalf("worker /api/status: %d", recWorkerStatus.Code)
	}
	var workerStatus map[string]any
	_ = json.NewDecoder(recWorkerStatus.Body).Decode(&workerStatus)
	if workerStatus["outbox_count"] != float64(0) || workerStatus["inbox_count"] != float64(0) || workerStatus["accepted_count"] != float64(0) {
		t.Fatalf("carriage-only /api/status leaked mailbox counts: %+v", workerStatus)
	}
	if _, has := workerStatus["outbox_ids"]; has {
		t.Fatalf("carriage-only /api/status leaked outbox_ids")
	}
	if _, has := workerStatus["accepted_ids"]; has {
		t.Fatalf("carriage-only /api/status leaked accepted_ids")
	}

	// 4. Scoped /api/status: Alice sees inbox_count=0 (she deleted hers!), accepted_count=1, outbox_count=1;
	// Bob sees inbox_count=1 (his is intact!), accepted_count=1, outbox_count=1!
	recAliceStatus := doCookieReq(http.MethodGet, "/api/status", aliceSess, nil)
	var aliceStatus map[string]any
	_ = json.NewDecoder(recAliceStatus.Body).Decode(&aliceStatus)
	if aliceStatus["inbox_count"] != float64(0) || aliceStatus["accepted_count"] != float64(1) || aliceStatus["outbox_count"] != float64(1) {
		t.Fatalf("alice /api/status not strictly user-scoped: %+v", aliceStatus)
	}

	recBobStatus := doCookieReq(http.MethodGet, "/api/status", bobSess, nil)
	var bobStatus map[string]any
	_ = json.NewDecoder(recBobStatus.Body).Decode(&bobStatus)
	if bobStatus["inbox_count"] != float64(1) || bobStatus["accepted_count"] != float64(1) || bobStatus["outbox_count"] != float64(1) {
		t.Fatalf("bob /api/status not strictly user-scoped: %+v", bobStatus)
	}

	// 5. Alice cancelling DELETE /api/outbox/shared-msg-001 MUST remove ONLY alice's outbox message, leaving bob's intact!
	recDel := doCookieReq(http.MethodDelete, "/api/outbox/"+sharedID, aliceSess, nil)
	if recDel.Code != http.StatusOK {
		t.Fatalf("alice DELETE /api/outbox/%s failed: %d (%s)", sharedID, recDel.Code, recDel.Body.String())
	}
	bobOutbox, _ := srv.Storage().ListOutboxByScope("user:bob")
	if len(bobOutbox) != 1 || bobOutbox[0].ID != sharedID {
		t.Fatalf("alice deleting shared message ID removed bob's outbox message! bobOutbox=%+v", bobOutbox)
	}
	aliceOutbox, _ := srv.Storage().ListOutboxByScope("user:alice")
	if len(aliceOutbox) != 0 {
		t.Fatalf("expected alice outbox empty after delete, got %d", len(aliceOutbox))
	}
}

// -----------------------------------------------------------------------------
// Finding 4.2: Bundled mTLS Credentials Require BOTH Explicit -demo AND Loopback
// -----------------------------------------------------------------------------

func TestPass2_4_2_BundledMTLSRequiresExplicitDemoAndLoopback(t *testing.T) {
	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, _, _ := ed25519.GenerateKey(rand.Reader)

	// 1. Loopback launch WITHOUT -demo, WITH custom password AND custom Ed25519 keys,
	//    but WITHOUT configured mTLS credentials -> MUST FAIL CLOSED!
	cfg := demoapp.DefaultConfig("app-a")
	cfg.AllowDemoDefaults = false
	cfg.DataDir = t.TempDir()
	cfg.ListenAddr = "127.0.0.1:8081"
	cfg.PeerOrigin = "http://127.0.0.1:8082"
	cfg.AuthUsername = "produser"
	cfg.AuthPassword = "strong-production-password-99"
	cfg.SigningPrivateKey = hex.EncodeToString(privA.Seed())
	cfg.PeerPublicKey = hex.EncodeToString(pubB)

	if _, err := demoapp.NewServer(cfg, ""); err == nil {
		t.Fatalf("expected loopback launch without -demo and without mTLS credentials to fail closed even with custom password & Ed25519 keys")
	}

	// 2. Non-loopback launch WITH -demo and WITHOUT mTLS credentials -> MUST ALSO FAIL CLOSED!
	nonLocal := cfg
	nonLocal.AllowDemoDefaults = true
	nonLocal.PeerOrigin = "https://remote-peer.example.net"
	if _, err := demoapp.NewServer(nonLocal, ""); err == nil {
		t.Fatalf("expected non-loopback launch with -demo and without mTLS credentials to fail closed")
	}

	// 3. Production loopback launch WITHOUT -demo passing bundled demo/fixture CA -> MUST FAIL CLOSED!
	fx := loadTLSFixtures(t)
	epAFix := fx.Endpoints["app-a"]
	demoMTLSCfg, err := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(epAFix.CertPEM), []byte(epAFix.KeyPEM), []byte(fx.CACertPEM))
	if err != nil {
		t.Fatalf("ParseMTLSConfigFromPEM demo: %v", err)
	}
	cfgWithDemoCA := cfg
	cfgWithDemoCA.MTLSOverride = &demoMTLSCfg
	if _, err := demoapp.NewServer(cfgWithDemoCA, ""); err == nil {
		t.Fatalf("expected production launch with bundled demo/test CA certificate to fail closed")
	}

	// 4. Production loopback launch WITHOUT -demo SUCCEEDS once dedicated non-demo mTLS credentials ARE provided!
	prodCA, prodCAKey, prodCAPEM, err := umaispool.GenerateP256CA("Production Test CA")
	if err != nil {
		t.Fatalf("GenerateP256CA: %v", err)
	}
	prodCertA, prodKeyA, err := umaispool.IssueP256EndpointCert(prodCA, prodCAKey, "app-a", 101, nil, nil)
	if err != nil {
		t.Fatalf("IssueP256EndpointCert: %v", err)
	}
	mtlsCfg, err := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", prodCertA, prodKeyA, prodCAPEM)
	if err != nil {
		t.Fatalf("ParseMTLSConfigFromPEM prod: %v", err)
	}
	cfgWithMTLS := cfg
	cfgWithMTLS.MTLSOverride = &mtlsCfg
	srv, err := demoapp.NewServer(cfgWithMTLS, "")
	if err != nil {
		t.Fatalf("expected production launch with custom password, Ed25519 keys, and dedicated production mTLS to succeed: %v", err)
	}
	_ = srv.Close()
}

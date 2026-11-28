package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	mrand "math/rand/v2"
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
// Block 3 Regression Tests:
//   - A8: Local SAN validation, Issuer+Serial & SPKI revocation, SessionTicketsDisabled,
//         negative mTLS in BOTH roles (host & embedded), HELLO.EndpointID TLS binding
//   - A10: Unicode Bidi/C1 rejection & RFC 5987 Content-Disposition
//   - A11: Per-user /api/docs isolation, non-evicting session cap, login rate limit
//   - A12: Deterministic //go:embed ServeClientScripts
//   - A13: X-UMAI-CSRF enforcement on GET /relay/{id}/read
//   - Property test: Randomized single-owner AttemptCoordinator invariant verification
// -----------------------------------------------------------------------------

func TestBlock3_A8_MTLS_LocalSAN_Revocation_BothRoles_And_HelloBinding(t *testing.T) {
	fx := loadTLSFixtures(t)
	epAFix := fx.Endpoints["app-a"]
	epBFix := fx.Endpoints["app-b"]
	intruderFix := fx.Endpoints["intruder"]
	rogueAFix := fx.Endpoints["rogue-app-a"]
	revokedAFix := fx.Endpoints["revoked-app-a"]

	// 1. Local leaf cert SAN mismatch MUST fail closed in ParseMTLSConfigFromPEM / Validate!
	if _, err := umaispool.ParseMTLSConfigFromPEM("wrong-local-id", "app-b", []byte(epAFix.CertPEM), []byte(epAFix.KeyPEM), []byte(fx.CACertPEM)); err == nil {
		t.Fatalf("expected ParseMTLSConfigFromPEM to reject local cert whose SAN URI does not match LocalIdentity")
	}

	cfgHostB, err := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(epBFix.CertPEM), []byte(epBFix.KeyPEM), []byte(fx.CACertPEM))
	if err != nil {
		t.Fatalf("ParseMTLSConfigFromPEM B: %v", err)
	}
	cfgEmbA, err := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(epAFix.CertPEM), []byte(epAFix.KeyPEM), []byte(fx.CACertPEM))
	if err != nil {
		t.Fatalf("ParseMTLSConfigFromPEM A: %v", err)
	}

	// 2. SessionTicketsDisabled MUST be true in both roles!
	for _, role := range []umaispool.TLSRole{umaispool.TLSRoleHost, umaispool.TLSRoleEmbedded} {
		tlsCfg, err := umaispool.BuildTLSConfig(role, cfgHostB)
		if err != nil {
			t.Fatalf("BuildTLSConfig(%s): %v", role, err)
		}
		if !tlsCfg.SessionTicketsDisabled {
			t.Fatalf("expected SessionTicketsDisabled=true for role %s", role)
		}
	}

	// 3. Revocation by (IssuerRaw, Serial) AND by SPKI SHA-256!
	cfgRevokedA, err := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(revokedAFix.CertPEM), []byte(revokedAFix.KeyPEM), []byte(fx.CACertPEM))
	if err != nil {
		t.Fatalf("ParseMTLSConfigFromPEM revokedA: %v", err)
	}
	revLeaf := cfgRevokedA.Certificate.Leaf
	if revLeaf == nil {
		revLeaf, _ = x509.ParseCertificate(cfgRevokedA.Certificate.Certificate[0])
	}
	spkiHash := sha256.Sum256(revLeaf.RawSubjectPublicKeyInfo)

	runPair := func(hostCfg, embCfg umaispool.MTLSConfig) (error, error) {
		pHE := newCappedPipe(64 * 1024)
		pEH := newCappedPipe(64 * 1024)
		cH := &duplexCustom{r: pEH, w: pHE}
		cE := &duplexCustom{r: pHE, w: pEH}
		var errH, errE error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			tc, err := umaispool.EstablishMTLSStream(context.Background(), cH, umaispool.TLSRoleHost, hostCfg)
			errH = err
			_ = cH.Close()
			if tc != nil {
				_ = tc.Close()
			}
		}()
		go func() {
			defer wg.Done()
			tc, err := umaispool.EstablishMTLSStream(context.Background(), cE, umaispool.TLSRoleEmbedded, embCfg)
			errE = err
			_ = cE.Close()
			if tc != nil {
				_ = tc.Close()
			}
		}()
		wg.Wait()
		return errH, errE
	}

	cfgHostIssuerRev := cfgHostB
	cfgHostIssuerRev.RevokedCerts = []umaispool.RevokedCertID{{IssuerRaw: revLeaf.RawIssuer, Serial: big.NewInt(revokedAFix.Serial)}}
	if errH, errE := runPair(cfgHostIssuerRev, cfgRevokedA); errH == nil && errE == nil {
		t.Fatalf("expected Issuer+Serial revocation to reject peer")
	}

	cfgHostSPKIRev := cfgHostB
	cfgHostSPKIRev.RevokedSPKISHA256 = [][32]byte{spkiHash}
	if errH, errE := runPair(cfgHostSPKIRev, cfgRevokedA); errH == nil && errE == nil {
		t.Fatalf("expected SPKI SHA-256 revocation to reject peer")
	}

	// 4. Negative trust tests in BOTH roles (server/embedded rejecting bad client AND client/host rejecting bad server)!
	cfgIntruder, _ := umaispool.ParseMTLSConfigFromPEM("intruder", "app-b", []byte(intruderFix.CertPEM), []byte(intruderFix.KeyPEM), []byte(fx.CACertPEM))
	cfgRogueA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(rogueAFix.CertPEM), []byte(rogueAFix.KeyPEM), []byte(fx.CACertPEM))

	// Role direction 1: Host B rejects bad Embedded (already tested above, repeat for symmetry)
	if errH, errE := runPair(cfgHostB, cfgIntruder); errH == nil && errE == nil {
		t.Fatalf("host role failed to reject wrong SAN server")
	}
	if errH, errE := runPair(cfgHostB, cfgRogueA); errH == nil && errE == nil {
		t.Fatalf("host role failed to reject untrusted CA server")
	}
	// Role direction 2: Embedded B rejects bad Host (client cert verification!)
	if errH, errE := runPair(cfgIntruder, cfgHostB); errH == nil && errE == nil {
		t.Fatalf("embedded server role failed to reject wrong SAN client")
	}
	if errH, errE := runPair(cfgRogueA, cfgHostB); errH == nil && errE == nil {
		t.Fatalf("embedded server role failed to reject untrusted CA client")
	}
	cfgEmbSPKIRev := cfgHostB
	cfgEmbSPKIRev.RevokedSPKISHA256 = [][32]byte{spkiHash}
	if errH, errE := runPair(cfgRevokedA, cfgEmbSPKIRev); errH == nil && errE == nil {
		t.Fatalf("embedded server role failed to reject SPKI-revoked client")
	}

	// 5. HELLO.EndpointID binding against TLS peer certificate SAN!
	// Establish valid mTLS between app-b (host) and app-a (embedded), then have app-a send HELLO with wrong EndpointID "impostor"!
	pHE2 := newCappedPipe(64 * 1024)
	pEH2 := newCappedPipe(64 * 1024)
	rawH := &duplexCustom{r: pEH2, w: pHE2}
	rawE := &duplexCustom{r: pHE2, w: pEH2}
	var tlsH, tlsE *tls.Conn
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		tlsH, _ = umaispool.EstablishMTLSStream(context.Background(), rawH, umaispool.TLSRoleHost, cfgHostB)
	}()
	go func() {
		defer wg.Done()
		tlsE, _ = umaispool.EstablishMTLSStream(context.Background(), rawE, umaispool.TLSRoleEmbedded, cfgEmbA)
	}()
	wg.Wait()
	if tlsH == nil || tlsE == nil {
		t.Fatalf("valid mTLS handshake failed")
	}

	// Endpoint B intentionally omits PeerIdentity (empty) to prove TLS cert SAN binding catches mismatched HELLO.EndpointID!
	epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-b",
		AllowedScopes: []string{"s1"},
	})
	var runErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer tlsH.Close()
		_, runErr = epB.RunSyncSession(context.Background(), tlsH)
	}()

	// Write a HELLO claiming EndpointID="impostor" over tlsE (whose TLS leaf cert is for "app-a"!)
	impostorHello, _ := umaispool.EncodeHelloFrame(umaispool.HelloFrame{
		WireVersion:         2,
		ProfileID:           umaispool.ProfileUMAIMTLS1,
		EndpointID:          "impostor",
		Scopes:              []string{"s1"},
		MaxMessageBytes:     1 << 20,
		MaxChunkBytes:       1 << 20,
		MaxChunksPerMessage: 1,
		MaxInFlightChunks:   1,
	})
	_, _ = tlsE.Write(impostorHello)
	_, _, _ = umaispool.ReadFrameHeader(tlsE)
	_ = tlsE.Close()
	wg.Wait()
	if !errors.Is(runErr, umaispool.ErrPeerIdentityMismatch) {
		t.Fatalf("expected ErrPeerIdentityMismatch when HELLO.EndpointID disagrees with TLS peer cert SAN, got %v", runErr)
	}
}

func TestBlock3_A10_BidiRejection_And_RFC5987ContentDisposition(t *testing.T) {
	badNames := []string{
		"invoice\u202efdp.exe",  // RLO Bidi override
		"report\u2066hidden.pdf", // LRI Bidi isolate
		"zero\u200bwidth.txt",    // Cf format char
		"c1\u0085ctrl.txt",       // C1 control char (NEL)
	}
	for _, name := range badNames {
		if err := umaispool.ValidatePartDisplayName(name); err == nil {
			t.Fatalf("expected ValidatePartDisplayName(%q) to reject control/Bidi char", name)
		}
	}
	if err := umaispool.ValidatePartDisplayName("Rechnung_März_2026.pdf"); err != nil {
		t.Fatalf("valid UTF-8 display name rejected: %v", err)
	}

	cd := umaispool.FormatContentDispositionAttachment(`Rechnung "März" 2026.pdf`)
	if !strings.HasPrefix(cd, `attachment; filename="Rechnung _M__rz_ 2026.pdf"; filename*=UTF-8''Rechnung%20%22M%C3%A4rz%22%202026.pdf`) {
		t.Fatalf("unexpected RFC 5987 Content-Disposition header: %q", cd)
	}
}

func TestBlock3_A11_DemoDocsIsolation_SessionCap_And_LoginRateLimit(t *testing.T) {
	cfg := demoapp.DefaultConfig("app-a")
	cfg.AllowDemoDefaults = true
	cfg.DataDir = t.TempDir()
	srv, err := demoapp.NewServer(cfg, "")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	srv.Auth().AddUser("alice", "alice-pw")
	srv.Auth().AddUser("bob", "bob-pw")

	// 1. Per-user /api/docs isolation: Alice saves "secret-alice.txt", Bob MUST NOT see or download it!
	aliceSess, _ := srv.Auth().Authenticate("alice", "alice-pw")
	bobSess, _ := srv.Auth().Authenticate("bob", "bob-pw")
	if _, err := srv.Docs().SaveDocumentForUser("alice", "secret-alice.txt", strings.NewReader("alice-only-data")); err != nil {
		t.Fatalf("SaveDocumentForUser alice: %v", err)
	}

	bobListReq := httptest.NewRequest(http.MethodGet, "/api/docs", nil)
	bobListReq.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: bobSess})
	bobListRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bobListRec, bobListReq)
	if bobListRec.Code != http.StatusOK || strings.Contains(bobListRec.Body.String(), "secret-alice.txt") {
		t.Fatalf("bob saw alice's document in /api/docs: status=%d body=%s", bobListRec.Code, bobListRec.Body.String())
	}

	bobDlReq := httptest.NewRequest(http.MethodGet, "/api/docs/secret-alice.txt", nil)
	bobDlReq.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: bobSess})
	bobDlRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(bobDlRec, bobDlReq)
	if bobDlRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for bob downloading alice's doc, got %d", bobDlRec.Code)
	}

	aliceDlReq := httptest.NewRequest(http.MethodGet, "/api/docs/secret-alice.txt", nil)
	aliceDlReq.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: aliceSess})
	aliceDlRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(aliceDlRec, aliceDlReq)
	if aliceDlRec.Code != http.StatusOK || aliceDlRec.Body.String() != "alice-only-data" {
		t.Fatalf("expected 200 for alice downloading her own doc, got %d (%q)", aliceDlRec.Code, aliceDlRec.Body.String())
	}
	if cd := aliceDlRec.Header().Get("Content-Disposition"); !strings.Contains(cd, "filename*=UTF-8''secret-alice.txt") {
		t.Fatalf("expected RFC 5987 Content-Disposition on /api/docs download, got %q", cd)
	}

	// 2. Non-evicting session cap: maxSessions=2 -> 3rd login returns 503 AND alice/bob remain valid!
	srv.Auth().SetMaxSessions(2)
	capReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"umai123"}`))
	capReq.RemoteAddr = "198.51.100.10:12345"
	capReq.Header.Set("Content-Type", "application/json")
	capReq.Header.Set("X-UMAI-CSRF", "1")
	capRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(capRec, capReq)
	if capRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when active session cap reached, got %d (%s)", capRec.Code, capRec.Body.String())
	}
	if _, ok := srv.Auth().ValidateSession(aliceSess); !ok {
		t.Fatalf("existing alice session was evicted when session cap was reached!")
	}

	// 3. Login rate limiting: 10 failed attempts -> 11th returns 429 Too Many Requests!
	for i := 0; i < demoapp.LoginRateLimitMax; i++ {
		badReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"alice","password":"wrong"}`))
		badReq.RemoteAddr = "198.51.100.77:9999"
		badReq.Header.Set("Content-Type", "application/json")
		badReq.Header.Set("X-UMAI-CSRF", "1")
		badRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, badRec.Code)
		}
	}
	rlReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"alice","password":"alice-pw"}`))
	rlReq.RemoteAddr = "198.51.100.77:9999"
	rlReq.Header.Set("Content-Type", "application/json")
	rlReq.Header.Set("X-UMAI-CSRF", "1")
	rlRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rlRec, rlReq)
	if rlRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests after %d failures, got %d", demoapp.LoginRateLimitMax, rlRec.Code)
	}
}

func TestBlock3_A12_EmbeddedScripts_And_A13_ReadCSRF(t *testing.T) {
	// A12: ServeClientScripts with jsDir="" serves deterministic //go:embed JS assets!
	mux := http.NewServeMux()
	umaispool.ServeClientScripts(mux, "")
	for _, path := range []string{"/js/umai.js", "/js/umai-spool.js"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || rec.Body.Len() < 1000 {
			t.Fatalf("embedded %s failed: status=%d len=%d", path, rec.Code, rec.Body.Len())
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/javascript") {
			t.Fatalf("unexpected Content-Type for %s: %q", path, ct)
		}
	}

	// A13: GET /api/relay/{id}/read without X-UMAI-CSRF MUST return 403 Forbidden!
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
			PollTimeout:   30 * time.Millisecond,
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

	noCsrfReq := httptest.NewRequest(http.MethodGet, "/api/relay/"+openOut.PathID+"/read", nil)
	noCsrfRec := httptest.NewRecorder()
	h.ServeHTTP(noCsrfRec, noCsrfReq)
	if noCsrfRec.Code != http.StatusForbidden {
		t.Fatalf("GET /relay/{id}/read without X-UMAI-CSRF expected 403, got %d (%s)", noCsrfRec.Code, noCsrfRec.Body.String())
	}

	withCsrfReq := httptest.NewRequest(http.MethodGet, "/api/relay/"+openOut.PathID+"/read", nil)
	withCsrfReq.Header.Set("X-UMAI-CSRF", "1")
	withCsrfRec := httptest.NewRecorder()
	h.ServeHTTP(withCsrfRec, withCsrfReq)
	if withCsrfRec.Code != http.StatusNoContent && withCsrfRec.Code != http.StatusOK {
		t.Fatalf("GET /relay/{id}/read with X-UMAI-CSRF expected 200/204, got %d", withCsrfRec.Code)
	}
}

// -----------------------------------------------------------------------------
// Randomized Property Test for Single-Owner AttemptCoordinator State Machine
// -----------------------------------------------------------------------------

func TestBlock3_Coordinator_RandomizedPropertyInvariants(t *testing.T) {
	const (
		numTrials   = 40
		chunkSize   = uint64(4096)
		totalChunks = 5
		totalBytes  = chunkSize * totalChunks
	)
	body := deterministicBytes(int(totalBytes), 0x42)
	sha := sha256.Sum256(body)
	sig := make([]byte, ed25519.SignatureSize)
	acceptSig := func(umaispool.SinkAttempt, string) error { return nil }

	for trial := 0; trial < numTrials; trial++ {
		rng := mrand.New(mrand.NewPCG(uint64(trial+1), 0xBEEF))
		sink := newCustomRecSink(trial%2 == 0, 2*time.Millisecond)
		coord := umaispool.NewAttemptCoordinator(umaispool.CoordinatorConfig{
			Sink:             sink,
			OwnerIdleTimeout: 15 * time.Millisecond,
			AttemptTTL:       500 * time.Millisecond,
		})

		desc := umaispool.Descriptor{
			Version:           1,
			SenderID:          "app-a",
			ReceiverID:        "app-b",
			ExchangeScope:     "prop",
			MessageID:         fmt.Sprintf("prop-trial-%03d", trial),
			TotalContentBytes: totalBytes,
			Parts:             []umaispool.PartDescriptor{{ByteLength: totalBytes, SHA256: &sha}},
		}
		rawDesc, _ := umaispool.EncodeDescriptor(desc)
		descRef, _ := umaispool.ComputeDescriptorRef(rawDesc)

		sessions := []uint64{coord.AllocateSessionID(), coord.AllocateSessionID(), coord.AllocateSessionID()}
		var wg sync.WaitGroup
		var committedOnce sync.Once
		committed := make(chan struct{})

		for _, sid := range sessions {
			sid := sid
			subRng := mrand.New(mrand.NewPCG(uint64(trial*17)+sid, 0xCAFE))
			wg.Add(1)
			go func() {
				defer wg.Done()
				for step := 0; step < 30; step++ {
					select {
					case <-committed:
						return
					default:
					}
					op := subRng.IntN(6)
					switch op {
					case 0, 1, 2:
						ma, grant, already, err := coord.AcquireOrResumeOffer(sid, rawDesc, desc, descRef, chunkSize, chunkSize, 2)
						if err != nil {
							continue
						}
						if already != nil {
							committedOnce.Do(func() { close(committed) })
							return
						}
						if grant == nil {
							if res, fErr := coord.FinalizeCommit(ma); fErr == nil && !res.AcceptedAt.IsZero() {
								committedOnce.Do(func() { close(committed) })
							}
							continue
						}
						_, already2, pErr := coord.RecordPut(ma, sid, umaispool.PutFrame{
							DescriptorRef:   descRef,
							AttemptID:       grant.AttemptID,
							TotalChunks:     totalChunks,
							ObjectSignature: sig,
						}, acceptSig)
						if pErr != nil {
							continue
						}
						if already2 != nil {
							committedOnce.Do(func() { close(committed) })
							return
						}
						// Write granted chunk(s), sometimes truncating mid-chunk to simulate disconnects!
						curGrant := grant
						for curGrant != nil {
							if subRng.IntN(5) == 0 {
								// Simulated mid-chunk disconnect!
								_, _, _, _ = coord.WriteAndAdvanceChunk(ma, sid, umaispool.ChunkHeader{
									DescriptorRef: descRef,
									AttemptID:     curGrant.AttemptID,
									ChunkIndex:    curGrant.StartChunkIdx,
									ChunkByteLen:  chunkSize,
								}, bytes.NewReader(body[:128]), 2)
								coord.ReleaseSession(sid)
								break
							}
							var shouldCommit bool
							var nextG *umaispool.RangeGrant
							for idx := curGrant.StartChunkIdx; idx < curGrant.StartChunkIdx+curGrant.ChunkCount; idx++ {
								off := idx * chunkSize
								ng, sc, ac, wErr := coord.WriteAndAdvanceChunk(ma, sid, umaispool.ChunkHeader{
									DescriptorRef: descRef,
									AttemptID:     curGrant.AttemptID,
									ChunkIndex:    idx,
									ChunkByteLen:  chunkSize,
								}, bytes.NewReader(body[off:off+chunkSize]), 2)
								if ac != nil {
									committedOnce.Do(func() { close(committed) })
									return
								}
								if wErr != nil {
									nextG = nil
									break
								}
								if sc {
									shouldCommit = true
									nextG = nil
									break
								}
								if ng != nil {
									nextG = ng
								}
							}
							if shouldCommit {
								if res, fErr := coord.FinalizeCommit(ma); fErr == nil && !res.AcceptedAt.IsZero() {
									committedOnce.Do(func() { close(committed) })
								}
								return
							}
							curGrant = nextG
						}
					case 3:
						coord.ReleaseSession(sid)
					case 4:
						coord.SweepExpired()
					case 5:
						time.Sleep(time.Duration(subRng.IntN(4)) * time.Millisecond)
					}
				}
			}()
		}
		_ = rng
		wg.Wait()

		// Invariant 1: At most 1 concurrent SinkAttempt.WriteChunk ever ran on any chunk!
		if sink.maxConcurrentWr.Load() > 1 {
			t.Fatalf("trial %d VIOLATION: maxConcurrentWr=%d (> 1)", trial, sink.maxConcurrentWr.Load())
		}
		// Invariant 2: SinkAttempt.Commit() called at most ONCE!
		if sink.commitCalls.Load() > 1 {
			t.Fatalf("trial %d VIOLATION: commitCalls=%d (> 1)", trial, sink.commitCalls.Load())
		}
		// Invariant 3: If committed, delivered bytes MUST match original body bit-for-bit!
		if sink.commitCalls.Load() == 1 {
			got := sink.deliveredBodies[desc.ScopedKey().CanonicalString()]
			if !bytes.Equal(got, body) {
				t.Fatalf("trial %d VIOLATION: delivered body corrupted after randomized handover/resume!", trial)
			}
		}
	}
}

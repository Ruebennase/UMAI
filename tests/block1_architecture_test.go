package tests

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

// -----------------------------------------------------------------------------
// Block 1 Regression Tests:
//   1. Fail-closed defaults (missing ScopeResolver, empty AllowedScopes, missing AppScopeResolver)
//   2. Blind-Courier ("*") across independent usernames + temporary session deferral (RetryAfterBackoff)
//   3. Ed25519 multi-key rotation end-to-end across Endpoint sync (UMAI-SIG-V2 + UMAI-ACK-V2)
// -----------------------------------------------------------------------------

func TestBlock1_FailClosedDefaults_ScopeResolver_EndpointScopes_And_AppFilter(t *testing.T) {
	fx := loadTLSFixtures(t)
	mtlsA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(fx.Endpoints["app-a"].CertPEM), []byte(fx.Endpoints["app-a"].KeyPEM), []byte(fx.CACertPEM))

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, _, _ := ed25519.GenerateKey(rand.Reader)
	st, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = st.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})
	_, _ = st.CreateOutbox(umaispool.OutboxRequest{
		ID:            "fc-msg-001",
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "user:alice",
		Payload:       umaispool.BytesPayload([]byte("secret-payload")),
	})

	// 1. RelayConfig without explicit ScopeResolver MUST fail closed with ErrMissingScopeResolver!
	_, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage: st,
		Authorizer: func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			return umaispool.Principal{Subject: "alice", SessionKey: "s1"}, nil
		},
		Relay: &umaispool.RelayConfig{
			MTLS:         mtlsA,
			FixedTLSRole: umaispool.TLSRoleEmbedded,
		},
	})
	if !errors.Is(err, umaispool.ErrMissingScopeResolver) {
		t.Fatalf("expected ErrMissingScopeResolver when RelayConfig.ScopeResolver is nil, got %v", err)
	}

	// 2. NewEndpoint with empty AllowedScopes MUST fail closed with ErrInvalidScope!
	_, err = umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity:        "app-a",
		PeerIdentity:         "app-b",
		AllowedScopes:        nil,
		Source:               st,
		PeerSigningPublicKey: pubA,
	})
	if !errors.Is(err, umaispool.ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope when EndpointConfig.AllowedScopes is empty, got %v", err)
	}

	// 3. Handler without Relay, AllowedScopes, or AppScopeResolver MUST fail closed (403) on /api/outbox!
	hNoScopes, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     st,
		RoutePrefix: "/api",
		Authorizer: func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			return umaispool.Principal{Subject: "alice", SessionKey: "s1"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewHandler without relay: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/outbox", nil)
	rec := httptest.NewRecorder()
	hNoScopes.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when Handler has no scope filter configured, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestBlock1_BlindCourier_CrossUsername_And_TemporarySessionDeferral(t *testing.T) {
	fx := loadTLSFixtures(t)
	mtlsA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(fx.Endpoints["app-a"].CertPEM), []byte(fx.Endpoints["app-a"].KeyPEM), []byte(fx.CACertPEM))
	mtlsB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(fx.Endpoints["app-b"].CertPEM), []byte(fx.Endpoints["app-b"].KeyPEM), []byte(fx.CACertPEM))

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)

	storeA, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeA.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: "app-a", PeerIdentity: "app-b", PrivateKey: privA, PeerPublicKey: pubB})
	storeB, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeB.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: "app-b", PeerIdentity: "app-a", PrivateKey: privB, PeerPublicKey: pubA})

	// Two messages queued on Org A under distinct application-defined scopes
	msgImmediate, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "bc-immediate-001",
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "group:fools",
		Payload:       umaispool.BytesPayload([]byte("deliver-now-for-group-fools")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox immediate: %v", err)
	}
	msgDeferred, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "bc-deferred-002",
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "batch:night-window",
		Payload:       umaispool.BytesPayload([]byte("defer-in-session-1-deliver-in-session-2")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox deferred: %v", err)
	}

	var deferredPolicyHits atomic.Int32
	var allowBatch atomic.Bool

	authHdr := func(r *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
		u := r.Header.Get("X-User")
		if u == "" {
			return umaispool.Principal{}, umaispool.ErrUnauthorized
		}
		return umaispool.Principal{Subject: u, SessionKey: "sess-" + u}, nil
	}

	// Org A uses BlindCourierScopeResolver ("*"); Org B ALSO uses BlindCourierScopeResolver ("*")
	// plus an AdmissionPolicy that temporarily defers "batch:night-window" until allowBatch is true.
	hA, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     storeA,
		RoutePrefix: "/umai",
		Authorizer:  authHdr,
		Relay: &umaispool.RelayConfig{
			MTLS:               mtlsA,
			FixedTLSRole:       umaispool.TLSRoleEmbedded,
			ScopeResolver:      umaispool.BlindCourierScopeResolver,
			OutboxScanInterval: 30 * time.Millisecond,
			PollTimeout:        30 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewHandler A: %v", err)
	}
	t.Cleanup(func() { _ = hA.Close() })

	var sawPrincipal atomic.Value
	hB, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     storeB,
		RoutePrefix: "/umai",
		Authorizer:  authHdr,
		Relay: &umaispool.RelayConfig{
			MTLS:               mtlsB,
			FixedTLSRole:       umaispool.TLSRoleHost,
			ScopeResolver:      umaispool.BlindCourierScopeResolver,
			OutboxScanInterval: 30 * time.Millisecond,
			PollTimeout:        30 * time.Millisecond,
			AdmissionPolicy: func(p umaispool.Principal, desc umaispool.Descriptor, _ [32]byte) umaispool.AdmissionPolicyDecision {
				sawPrincipal.Store(p.Subject)
				if desc.ExchangeScope == "batch:night-window" && !allowBatch.Load() {
					deferredPolicyHits.Add(1)
					return umaispool.AdmissionPolicyDecision{
						Admit:   false,
						Outcome: umaispool.OutcomePolicyRefused,
						Retry:   umaispool.RetryAfterBackoff,
					}
				}
				return umaispool.AdmissionPolicyDecision{Admit: true}
			},
		},
	})
	if err != nil {
		t.Fatalf("NewHandler B: %v", err)
	}
	t.Cleanup(func() { _ = hB.Close() })

	// Session 1: User is logged in as "marcy" on Org A and "mprintz" on Org B (completely different usernames!).
	// Expect:
	//   - msgImmediate ("group:fools") is delivered and retired immediately!
	//   - msgDeferred ("batch:night-window") is refused ONCE with RetryAfterBackoff and muted for the rest of Session 1!
	hdrA := map[string]string{"X-User": "marcy"}
	hdrB := map[string]string{"X-User": "mprintz"}
	pumpHTTPByteBridge(t, hB, hA, hdrB, hdrA, 5*time.Second, func() bool {
		return storeB.IsAcceptedScoped(msgImmediate.ScopedKey()) && deferredPolicyHits.Load() >= 1
	})
	// Verify AdmissionPolicy saw Org B's authenticated principal ("mprintz"), NOT Org A's username.
	if got := sawPrincipal.Load(); got != "mprintz" {
		t.Fatalf("expected receiver AdmissionPolicy to receive principal 'mprintz', got %v", got)
	}
	if storeB.IsAcceptedScoped(msgDeferred.ScopedKey()) {
		t.Fatalf("deferred message must not have been accepted in Session 1")
	}

	// Session 2: Now the night window opens -> a new session (even with another courier user "operator-b")
	// delivers the previously deferred message cleanly!
	allowBatch.Store(true)
	pumpHTTPByteBridge(t, hB, hA, map[string]string{"X-User": "operator-b"}, map[string]string{"X-User": "marcy"}, 5*time.Second, func() bool {
		outA, _ := storeA.ListOutbox()
		return storeB.IsAcceptedScoped(msgDeferred.ScopedKey()) && len(outA) == 0
	})
}

func TestBlock1_Ed25519KeyRotation_EndToEnd(t *testing.T) {
	// App A rotates from key A1 -> key A2; App B rotates from key B1 -> key B2.
	// Verify:
	//   - A signs with A2 while B trusts primary=A1 + additional=[A2]
	//   - B signs receipts with B2 while A trusts primary=B1 + additional=[B2]
	//   - Full SyncPair delivers, verifies UMAI-SIG-V2, issues UMAI-ACK-V2, verifies receipt, and retires!
	pubA1, _, _ := ed25519.GenerateKey(rand.Reader)
	pubA2, privA2, _ := ed25519.GenerateKey(rand.Reader)
	pubB1, _, _ := ed25519.GenerateKey(rand.Reader)
	pubB2, privB2, _ := ed25519.GenerateKey(rand.Reader)

	storeA, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeA.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity:            "app-a",
		PeerIdentity:             "app-b",
		ExchangeScope:            "rot",
		PrivateKey:               privA2,
		PeerPublicKey:            pubB1,
		AdditionalPeerPublicKeys: []ed25519.PublicKey{pubB2},
	})
	storeB, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeB.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity:            "app-b",
		PeerIdentity:             "app-a",
		ExchangeScope:            "rot",
		PrivateKey:               privB2,
		PeerPublicKey:            pubA1,
		AdditionalPeerPublicKeys: []ed25519.PublicKey{pubA2},
	})

	msg, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "rot-e2e-001",
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "rot",
		Payload:       umaispool.BytesPayload([]byte("rotated-ed25519-payload")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox: %v", err)
	}

	lim := umaispool.DefaultTransferLimits()
	epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		AllowedScopes: []string{"rot"},
		Limits:        lim,
		Source:        storeA,
	})
	epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		AllowedScopes: []string{"rot"},
		Limits:        lim,
		Sink:          storeB,
	})
	stA, stB, err := umaispool.SyncPair(context.Background(), epA, epB)
	if err != nil {
		t.Fatalf("SyncPair with rotated keys: %v", err)
	}
	if len(stA.Retired) != 1 || len(stB.Accepted) != 1 || !storeB.IsAcceptedScoped(msg.ScopedKey()) {
		t.Fatalf("expected 1 accepted & retired message with rotated keys, got A=%+v B=%+v", stA, stB)
	}
}

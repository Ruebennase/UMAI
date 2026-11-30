package tests

import (
	"bytes"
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
//   1. Fail-closed bounds & Authorizer operation gating (257-byte appData rejected, OpOutboxList / OpOutboxRead / OpInboxRead)
//   2. Cross-username carriage across independent orgs + session-level NotThisSession deferral
//   3. Ed25519 multi-key rotation end-to-end across Endpoint sync (UMAI-SIG-V2 + UMAI-ACK-V2)
// -----------------------------------------------------------------------------

func TestBlock1_AppDataBounds_And_AuthorizerOperationGating(t *testing.T) {
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, _, _ := ed25519.GenerateKey(rand.Reader)
	st, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = st.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})

	// 1. Outbox creation with >256 bytes of AppData MUST fail closed with ErrInvalidAppData!
	if _, err := st.CreateOutbox(umaispool.OutboxRequest{
		ID:         "fc-msg-bad-appdata",
		SenderID:   "app-a",
		ReceiverID: "app-b",
		AppData:    bytes.Repeat([]byte{0x42}, umaispool.MaxAppDataBytes+1),
		Payload:    umaispool.BytesPayload([]byte("secret-payload")),
	}); !errors.Is(err, umaispool.ErrInvalidAppData) {
		t.Fatalf("expected ErrInvalidAppData on 257-byte OutboxRequest.AppData, got %v", err)
	}

	// 2. NewEndpoint with >256 bytes of HelloAppData MUST fail closed with ErrInvalidAppData!
	if _, err := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity:        "app-a",
		PeerIdentity:         "app-b",
		HelloAppData:         bytes.Repeat([]byte{0x11}, umaispool.MaxAppDataBytes+1),
		Source:               st,
		PeerSigningPublicKey: pubA,
	}); !errors.Is(err, umaispool.ErrInvalidAppData) {
		t.Fatalf("expected ErrInvalidAppData on 257-byte EndpointConfig.HelloAppData, got %v", err)
	}

	_, _ = st.CreateOutbox(umaispool.OutboxRequest{
		ID:         "fc-msg-001",
		SenderID:   "app-a",
		ReceiverID: "app-b",
		AppData:    []byte("dept:finance"),
		Payload:    umaispool.BytesPayload([]byte("secret-payload")),
	})

	// 3. Spool read routes are governed strictly by Authorizer operations (OpOutboxList, OpOutboxRead, OpInboxRead).
	hGated, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     st,
		RoutePrefix: "/api",
		Authorizer: func(r *http.Request, op umaispool.Operation) (umaispool.Principal, error) {
			role := r.Header.Get("X-Role")
			if role != "auditor" && (op == umaispool.OpOutboxList || op == umaispool.OpOutboxRead || op == umaispool.OpInboxRead) {
				return umaispool.Principal{}, umaispool.ErrForbidden
			}
			return umaispool.Principal{Subject: role, SessionKey: "s-" + role}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	reqDenied := httptest.NewRequest(http.MethodGet, "/api/outbox", nil)
	reqDenied.Header.Set("X-Role", "courier")
	recDenied := httptest.NewRecorder()
	hGated.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when Authorizer denies OpOutboxList, got %d (%s)", recDenied.Code, recDenied.Body.String())
	}

	reqAllowed := httptest.NewRequest(http.MethodGet, "/api/outbox", nil)
	reqAllowed.Header.Set("X-Role", "auditor")
	recAllowed := httptest.NewRecorder()
	hGated.ServeHTTP(recAllowed, reqAllowed)
	if recAllowed.Code != http.StatusOK {
		t.Fatalf("expected 200 OK when Authorizer permits OpOutboxList, got %d (%s)", recAllowed.Code, recAllowed.Body.String())
	}
}

func TestBlock1_CrossUsername_CarriageGates_And_NotThisSessionDeferral(t *testing.T) {
	fx := loadTLSFixtures(t)
	mtlsA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(fx.Endpoints["app-a"].CertPEM), []byte(fx.Endpoints["app-a"].KeyPEM), []byte(fx.CACertPEM))
	mtlsB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(fx.Endpoints["app-b"].CertPEM), []byte(fx.Endpoints["app-b"].KeyPEM), []byte(fx.CACertPEM))

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)

	storeA, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeA.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: "app-a", PeerIdentity: "app-b", PrivateKey: privA, PeerPublicKey: pubB})
	storeB, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeB.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: "app-b", PeerIdentity: "app-a", PrivateKey: privB, PeerPublicKey: pubA})

	// Two messages queued on Org A carrying opaque application-defined appData bytes
	msgImmediate, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:         "bc-immediate-001",
		SenderID:   "app-a",
		ReceiverID: "app-b",
		AppData:    []byte("group:fools"),
		Payload:    umaispool.BytesPayload([]byte("deliver-now-for-group-fools")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox immediate: %v", err)
	}
	msgDeferred, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:         "bc-deferred-002",
		SenderID:   "app-a",
		ReceiverID: "app-b",
		AppData:    []byte("batch:night-window"),
		Payload:    umaispool.BytesPayload([]byte("defer-in-session-1-deliver-in-session-2")),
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
		return umaispool.Principal{
			Subject:      u,
			SessionKey:   "sess-" + u,
			Context:      map[string]string{"localUser": u},
			HelloAppData: []byte("hello:" + u),
		}, nil
	}

	hA, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     storeA,
		RoutePrefix: "/umai",
		Authorizer:  authHdr,
		Relay: &umaispool.RelayConfig{
			MTLS:               mtlsA,
			FixedTLSRole:       umaispool.TLSRoleEmbedded,
			OutboxScanInterval: 30 * time.Millisecond,
			PollTimeout:        30 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewHandler A: %v", err)
	}
	t.Cleanup(func() { _ = hA.Close() })

	var sawPrincipal atomic.Value
	var sawPeerHello atomic.Value
	hB, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     storeB,
		RoutePrefix: "/umai",
		Authorizer:  authHdr,
		Relay: &umaispool.RelayConfig{
			MTLS:               mtlsB,
			FixedTLSRole:       umaispool.TLSRoleHost,
			OutboxScanInterval: 30 * time.Millisecond,
			PollTimeout:        30 * time.Millisecond,
			AdmissionPolicy: func(local umaispool.Principal, peerHelloAppData []byte, _ umaispool.OfferFacts, msgAppData []byte) umaispool.AdmissionDecision {
				sawPrincipal.Store(local.Subject)
				sawPeerHello.Store(string(peerHelloAppData))
				if bytes.Equal(msgAppData, []byte("batch:night-window")) && !allowBatch.Load() {
					deferredPolicyHits.Add(1)
					return umaispool.AdmissionNotThisSession()
				}
				return umaispool.AdmissionCarry()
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
	//   - msgDeferred ("batch:night-window") is refused ONCE with RetryOtherSession and muted for the rest of Session 1!
	hdrA := map[string]string{"X-User": "marcy"}
	hdrB := map[string]string{"X-User": "mprintz"}
	pumpHTTPByteBridge(t, hB, hA, hdrB, hdrA, 5*time.Second, func() bool {
		return storeB.IsAcceptedKey(msgImmediate.MessageKey()) && deferredPolicyHits.Load() >= 1
	})
	if got := sawPrincipal.Load(); got != "mprintz" {
		t.Fatalf("expected receiver AdmissionPolicy to receive local principal 'mprintz', got %v", got)
	}
	if got := sawPeerHello.Load(); got != "hello:marcy" {
		t.Fatalf("expected receiver AdmissionPolicy to receive peerHelloAppData 'hello:marcy', got %v", got)
	}
	if storeB.IsAcceptedKey(msgDeferred.MessageKey()) {
		t.Fatalf("deferred message must not have been accepted in Session 1")
	}

	// Session 2: Now the night window opens -> a new session (even with another courier user "operator-b")
	// delivers the previously deferred message cleanly!
	allowBatch.Store(true)
	pumpHTTPByteBridge(t, hB, hA, map[string]string{"X-User": "operator-b"}, map[string]string{"X-User": "marcy"}, 5*time.Second, func() bool {
		outA, _ := storeA.ListOutbox()
		return storeB.IsAcceptedKey(msgDeferred.MessageKey()) && len(outA) == 0
	})
}

func TestBlock1_Ed25519KeyRotation_EndToEnd(t *testing.T) {
	pubA1, _, _ := ed25519.GenerateKey(rand.Reader)
	pubA2, privA2, _ := ed25519.GenerateKey(rand.Reader)
	pubB1, _, _ := ed25519.GenerateKey(rand.Reader)
	pubB2, privB2, _ := ed25519.GenerateKey(rand.Reader)

	storeA, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeA.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity:            "app-a",
		PeerIdentity:             "app-b",
		PrivateKey:               privA2,
		PeerPublicKey:            pubB1,
		AdditionalPeerPublicKeys: []ed25519.PublicKey{pubB2},
	})
	storeB, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeB.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity:            "app-b",
		PeerIdentity:             "app-a",
		PrivateKey:               privB2,
		PeerPublicKey:            pubA1,
		AdditionalPeerPublicKeys: []ed25519.PublicKey{pubA2},
	})

	msg, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:         "rot-e2e-001",
		SenderID:   "app-a",
		ReceiverID: "app-b",
		AppData:    []byte("rot-appdata"),
		Payload:    umaispool.BytesPayload([]byte("rotated-ed25519-payload")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox: %v", err)
	}

	lim := umaispool.DefaultTransferLimits()
	epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		Limits:        lim,
		Source:        storeA,
	})
	epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		Limits:        lim,
		Sink:          storeB,
	})
	stA, stB, err := umaispool.SyncPair(context.Background(), epA, epB)
	if err != nil {
		t.Fatalf("SyncPair with rotated keys: %v", err)
	}
	if len(stA.Retired) != 1 || len(stB.Accepted) != 1 || !storeB.IsAcceptedKey(msg.MessageKey()) {
		t.Fatalf("expected 1 accepted & retired message with rotated keys, got A=%+v B=%+v", stA, stB)
	}
}

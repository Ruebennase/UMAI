package tests

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

func TestSpoolHandler_FailClosedInitializationAndCrypto(t *testing.T) {
	store, err := umaispool.NewStorage(t.TempDir(), 10*1024*1024)
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}

	if _, _, _, err := umaispool.ParseSigningKeys("", ""); !errors.Is(err, umaispool.ErrSigningNotConfigured) {
		t.Fatalf("Expected ErrSigningNotConfigured from ParseSigningKeys on empty keys, got %v", err)
	}

	if _, err := store.AcceptSignedMessage("msg-1", umaispool.EmptyPayload(), nil, "00"); !errors.Is(err, umaispool.ErrSigningNotConfigured) {
		t.Fatalf("Expected AcceptSignedMessage to fail closed with ErrSigningNotConfigured, got %v", err)
	}
	if err := store.AcknowledgeMessagesVerified([]string{"msg-1"}, map[string]string{"msg-1": "00"}); !errors.Is(err, umaispool.ErrSigningNotConfigured) {
		t.Fatalf("Expected AcknowledgeMessagesVerified to fail closed with ErrSigningNotConfigured, got %v", err)
	}

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := store.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "",
		PeerIdentity:  "peer-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	}); !errors.Is(err, umaispool.ErrMissingIdentity) {
		t.Fatalf("Expected ErrMissingIdentity for empty LocalIdentity, got %v", err)
	}
	if err := store.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "same-peer",
		PeerIdentity:  "same-peer",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	}); !errors.Is(err, umaispool.ErrInvalidIdentity) {
		t.Fatalf("Expected ErrInvalidIdentity when LocalIdentity == PeerIdentity, got %v", err)
	}
	if err := store.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: " padded ",
		PeerIdentity:  "peer-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	}); !errors.Is(err, umaispool.ErrInvalidIdentity) {
		t.Fatalf("Expected ErrInvalidIdentity for whitespace-padded identity, got %v", err)
	}
	_ = pubA

	noopAuth := func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
		return umaispool.Principal{Subject: "u1"}, nil
	}
	if _, err := umaispool.NewHandler(umaispool.HandlerConfig{Authorizer: noopAuth}); !errors.Is(err, umaispool.ErrMissingStorage) {
		t.Fatalf("Expected ErrMissingStorage when Storage and Relay are nil, got %v", err)
	}
	if _, err := umaispool.NewHandler(umaispool.HandlerConfig{Storage: store}); !errors.Is(err, umaispool.ErrMissingAuthorizer) {
		t.Fatalf("Expected ErrMissingAuthorizer when Authorizer is nil, got %v", err)
	}
	if _, err := umaispool.NewHandler(umaispool.HandlerConfig{Storage: store, Authorizer: noopAuth}); !errors.Is(err, umaispool.ErrSigningNotConfigured) {
		t.Fatalf("Expected ErrSigningNotConfigured when SigningConfig is unset, got %v", err)
	}
}

func TestSpoolHandler_AuthorizerGating_And_ReadRoutes(t *testing.T) {
	store, err := umaispool.NewStorage(t.TempDir(), 10*1024*1024)
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	_, privLocal, _ := ed25519.GenerateKey(rand.Reader)
	pubPeer, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := store.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "service-alpha",
		PeerIdentity:  "service-beta",
		PrivateKey:    privLocal,
		PeerPublicKey: pubPeer,
	}); err != nil {
		t.Fatalf("SetSigningConfig: %v", err)
	}

	for _, id := range []string{"msg-1", "msg-2"} {
		if _, err := store.CreateOutboxMessageWithID(id, umaispool.BytesPayload([]byte(id)), nil); err != nil {
			t.Fatalf("CreateOutboxMessageWithID(%s): %v", id, err)
		}
	}

	var authMode string
	var seenOps []umaispool.Operation
	h, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:          store,
		AppScopeResolver: umaispool.BlindCourierScopeResolver,
		RoutePrefix:      "/",
		Authorizer: func(r *http.Request, op umaispool.Operation) (umaispool.Principal, error) {
			seenOps = append(seenOps, op)
			switch authMode {
			case "unauth":
				return umaispool.Principal{}, umaispool.ErrUnauthorized
			case "forbidden":
				return umaispool.Principal{}, umaispool.ErrForbidden
			case "boom":
				return umaispool.Principal{}, errors.New("backend auth service unavailable")
			default:
				return umaispool.Principal{
					Subject:    "alice",
					SessionKey: r.Header.Get("X-Test-Session"),
				}, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	endpoints := []struct {
		method string
		path   string
		body   string
		ct     string
		wantOp umaispool.Operation
	}{
		{"GET", "/outbox", "", "", umaispool.OpOutboxList},
		{"GET", "/outbox/msg-1", "", "", umaispool.OpOutboxRead},
		{"GET", "/outbox/msg-1/principal", "", "", umaispool.OpOutboxRead},
		{"GET", "/outbox/msg-1/attachments/a.txt", "", "", umaispool.OpOutboxRead},
		{"GET", "/inbox", "", "", umaispool.OpInboxRead},
		{"GET", "/inbox/m1", "", "", umaispool.OpInboxRead},
		{"GET", "/inbox/m1/principal", "", "", umaispool.OpInboxRead},
		{"GET", "/inbox/m1/attachments/a.txt", "", "", umaispool.OpInboxRead},
		{"POST", "/relay/open", `{"role":"host"}`, "application/json", umaispool.OpRelay},
	}

	for _, mode := range []struct {
		name       string
		wantStatus int
	}{
		{"unauth", http.StatusUnauthorized},
		{"forbidden", http.StatusForbidden},
		{"boom", http.StatusUnauthorized},
	} {
		authMode = mode.name
		for _, ep := range endpoints {
			seenOps = nil
			req, _ := http.NewRequest(ep.method, ep.path, strings.NewReader(ep.body))
			if ep.ct != "" {
				req.Header.Set("Content-Type", ep.ct)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != mode.wantStatus {
				t.Fatalf("Mode %s on %s %s: expected status %d, got %d", mode.name, ep.method, ep.path, mode.wantStatus, rec.Code)
			}
			if len(seenOps) != 1 || seenOps[0] != ep.wantOp {
				t.Fatalf("Mode %s on %s %s: expected operation %q, got %v", mode.name, ep.method, ep.path, ep.wantOp, seenOps)
			}
		}
	}

	authMode = "allow"
	req, _ := http.NewRequest("GET", "/outbox", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK on /outbox, got %d", rec.Code)
	}
	var msgs []umaispool.Message
	if err := json.Unmarshal(rec.Body.Bytes(), &msgs); err != nil || len(msgs) != 2 {
		t.Fatalf("Expected 2 outbox messages, got %d (err=%v)", len(msgs), err)
	}
}

func TestSpoolHandler_CustomIdentities_RoutePrefix_CSRF_And_OctetStreamDownloads(t *testing.T) {
	_, privCRM, _ := ed25519.GenerateKey(rand.Reader)
	pubERP, _, _ := ed25519.GenerateKey(rand.Reader)

	crmHexPriv := hex.EncodeToString(privCRM.Seed())
	erpHexPub := hex.EncodeToString(pubERP)
	_, parsedCRMPriv, parsedERPPub, err := umaispool.ParseSigningKeys(crmHexPriv, erpHexPub)
	if err != nil {
		t.Fatalf("ParseSigningKeys: %v", err)
	}

	storeCRM, _ := umaispool.NewStorage(t.TempDir(), 10*1024*1024)
	if err := storeCRM.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "https://crm.example.com",
		PeerIdentity:  "https://erp.example.com",
		PrivateKey:    parsedCRMPriv,
		PeerPublicKey: parsedERPPub,
	}); err != nil {
		t.Fatalf("SetSigningConfig CRM: %v", err)
	}

	allowAll := func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
		return umaispool.Principal{Subject: "integrator"}, nil
	}
	handlerCRM, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:              storeCRM,
		Authorizer:           allowAll,
		AppScopeResolver:     umaispool.BlindCourierScopeResolver,
		RoutePrefix:          "/umai-spool",
		AllowedServerOrigins: []string{"https://crm.example.com"},
	})
	if err != nil {
		t.Fatalf("NewHandler CRM: %v", err)
	}

	prinBytes := []byte(`{"order_id":"2026-0001","total":4200}`)
	htmlPayload := []byte("<!doctype html><script>alert('xss')</script>")
	if _, err := storeCRM.CreateOutboxMessageWithID(
		"order-2026-0001",
		umaispool.BytesPayload(prinBytes),
		[]umaispool.AttachmentReader{{Name: "preview.html", Reader: bytes.NewReader(htmlPayload)}},
	); err != nil {
		t.Fatalf("CreateOutboxMessageWithID: %v", err)
	}

	dlReq, _ := http.NewRequest("GET", "/umai-spool/outbox/order-2026-0001/attachments/preview.html", nil)
	dlRec := httptest.NewRecorder()
	handlerCRM.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK downloading outbox attachment, got %d", dlRec.Code)
	}
	if ct := dlRec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("Expected Content-Type application/octet-stream for .html attachment download, got %q", ct)
	}
	if csp := dlRec.Header().Get("Content-Security-Policy"); csp != "default-src 'none'; sandbox" {
		t.Errorf("Expected sandbox CSP on attachment download, got %q", csp)
	}
	dlBytes, _ := io.ReadAll(dlRec.Body)
	if !bytes.Equal(dlBytes, htmlPayload) {
		t.Fatalf("Downloaded bytes mismatch")
	}

	crossOriginReq, _ := http.NewRequest("POST", "/umai-spool/relay/open", strings.NewReader(`{"role":"host"}`))
	crossOriginReq.Header.Set("Content-Type", "application/json")
	crossOriginReq.Header.Set("Origin", "https://attacker.example")
	crossRec := httptest.NewRecorder()
	handlerCRM.ServeHTTP(crossRec, crossOriginReq)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("Expected 403 Forbidden for cross-origin POST on standalone spool handler, got %d", crossRec.Code)
	}

	cookieNoCSRFReq, _ := http.NewRequest("POST", "/umai-spool/relay/open", strings.NewReader(`{"role":"host"}`))
	cookieNoCSRFReq.Header.Set("Content-Type", "application/json")
	cookieNoCSRFReq.AddCookie(&http.Cookie{Name: "crm_sess", Value: "123"})
	cookieNoCSRFRec := httptest.NewRecorder()
	handlerCRM.ServeHTTP(cookieNoCSRFRec, cookieNoCSRFReq)
	if cookieNoCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("Expected 403 Forbidden for cookie-bearing POST without Origin or X-UMAI-CSRF, got %d", cookieNoCSRFRec.Code)
	}
}

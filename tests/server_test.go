package tests

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/umai-protocol/umai/internal/demoapp"
	"github.com/umai-protocol/umai/pkg/umaispool"
)

func TestStaticAssets_ServingAndMimeTypes(t *testing.T) {
	cfg := demoapp.DefaultConfig("app-b")
	cfg.AllowDemoDefaults = true
	cfg.DataDir = t.TempDir()

	staticDir, err := filepath.Abs("../examples/app-b/static")
	if err != nil {
		t.Fatalf("Failed to resolve static dir: %v", err)
	}

	server, err := demoapp.NewServer(cfg, staticDir)
	if err != nil {
		t.Fatalf("Failed to create server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })

	handler := server.Handler()

	for _, path := range []string{"/", "/style.css", "/app.js", "/minimal.html", "/minimal.css"} {
		req, _ := http.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("Expected 200 for %s, got %d", path, rec.Code)
		}
	}

	for _, scriptPath := range []string{"/js/umai.js", "/js/umai-spool.js"} {
		reqScript, _ := http.NewRequest("GET", scriptPath, nil)
		recScript := httptest.NewRecorder()
		handler.ServeHTTP(recScript, reqScript)
		if recScript.Code != http.StatusOK {
			t.Errorf("Expected 200 for %s, got %d", scriptPath, recScript.Code)
		}
		if ct := recScript.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/javascript") {
			t.Errorf("Expected application/javascript Content-Type for %s, got %q", scriptPath, ct)
		}
	}

	cfgA := demoapp.DefaultConfig("app-a")
	cfgA.AllowDemoDefaults = true
	cfgA.DataDir = t.TempDir()
	staticDirA, err := filepath.Abs("../examples/app-a/static")
	if err != nil {
		t.Fatalf("Failed to resolve App A static dir: %v", err)
	}
	serverA, err := demoapp.NewServer(cfgA, staticDirA)
	if err != nil {
		t.Fatalf("Failed to create App A server: %v", err)
	}
	t.Cleanup(func() { _ = serverA.Close() })

	reqSyncHTML, _ := http.NewRequest("GET", "/sync.html", nil)
	recSyncHTML := httptest.NewRecorder()
	serverA.Handler().ServeHTTP(recSyncHTML, reqSyncHTML)
	if recSyncHTML.Code != http.StatusOK {
		t.Errorf("Expected 200 for App A /sync.html, got %d", recSyncHTML.Code)
	}
}

func TestDemoApp_StrictCSP_CSRF_StatusPrivacy_UploadLimit_And_ProductionGuard(t *testing.T) {
	// 1. Production mode & non-loopback guards refuse built-in demo keys/passwords
	prodCfg := demoapp.DefaultConfig("app-a")
	prodCfg.DataDir = t.TempDir()
	prodCfg.AllowDemoDefaults = false
	if _, err := demoapp.NewServer(prodCfg, ""); err == nil {
		t.Fatalf("Expected production mode (AllowDemoDefaults=false) to refuse built-in demo keys/password")
	}

	if _, err := demoapp.NewServer(demoapp.Config{
		AppName:           "Public Peer Behind Reverse Proxy",
		Role:              "app-a",
		ListenAddr:        "127.0.0.1:8081",
		PeerOrigin:        "https://app-b.example.net",
		DataDir:           t.TempDir(),
		AuthUsername:      "admin",
		AuthPassword:      "umai123",
		AllowDemoDefaults: true,
	}, ""); err == nil {
		t.Fatalf("Expected NewServer to refuse demo defaults when PeerOrigin is non-loopback")
	}

	// 2. Overlapping staticDir and DataDir must fail closed
	baseDir := t.TempDir()
	overlapCfg := demoapp.DefaultConfig("app-a")
	overlapCfg.AllowDemoDefaults = true
	overlapCfg.DataDir = filepath.Join(baseDir, "sub")
	if _, err := demoapp.NewServer(overlapCfg, baseDir); err == nil {
		t.Fatalf("Expected NewServer to reject overlapping staticDir and DataDir")
	}

	// 3. CSP, unauthenticated /api/status privacy, CSRF, attachment sandbox, and /api/docs upload limit
	cfg := demoapp.DefaultConfig("app-a")
	cfg.AllowDemoDefaults = true
	cfg.DataDir = t.TempDir()
	cfg.MaxUploadSize = 2048

	srv, err := demoapp.NewServer(cfg, "")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	_, _ = srv.Storage().CreateOutboxMessage(umaispool.BytesPayload([]byte("secret")), nil)

	reqStatus, _ := http.NewRequest("GET", "/api/status", nil)
	recStatus := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recStatus, reqStatus)
	csp := recStatus.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Errorf("CSP must not allow 'unsafe-inline' in script-src: %s", csp)
	}
	var statusData map[string]any
	_ = json.NewDecoder(recStatus.Body).Decode(&statusData)
	if _, leaked := statusData["outbox_ids"]; leaked {
		t.Errorf("Unauthenticated /api/status leaked outbox_ids")
	}
	if _, leaked := statusData["accepted_ids"]; leaked {
		t.Errorf("Unauthenticated /api/status leaked accepted_ids")
	}

	sessID, ok := srv.Auth().Authenticate(cfg.AuthUsername, cfg.AuthPassword)
	if !ok {
		t.Fatalf("Authenticate failed")
	}

	// Cookie-authenticated POST without Origin or X-UMAI-CSRF -> 403 Forbidden
	reqNoCSRF, _ := http.NewRequest("POST", "/api/docs", bytes.NewReader([]byte("x")))
	reqNoCSRF.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: sessID})
	recNoCSRF := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("Expected 403 Forbidden on cookie POST without CSRF/Origin, got %d", recNoCSRF.Code)
	}

	// Cross-origin POST -> 403 Forbidden
	reqEvilOrigin, _ := http.NewRequest("POST", "/api/outbox", strings.NewReader(`{"payload":null}`))
	reqEvilOrigin.Header.Set("Content-Type", "application/json")
	reqEvilOrigin.Header.Set("Origin", "https://evil.example.org")
	reqEvilOrigin.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: sessID})
	recEvil := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recEvil, reqEvilOrigin)
	if recEvil.Code != http.StatusForbidden {
		t.Fatalf("Expected 403 Forbidden on cross-origin POST, got %d", recEvil.Code)
	}

	// Scheme-mismatched Origin behind HTTPS proxy -> 403 Forbidden
	reqSchemeMismatch, _ := http.NewRequest("POST", "/api/outbox", strings.NewReader(`{"payload":null}`))
	reqSchemeMismatch.RemoteAddr = "127.0.0.1:54321"
	reqSchemeMismatch.Header.Set("X-Forwarded-Proto", "https")
	reqSchemeMismatch.Header.Set("Origin", "http://"+cfg.ListenAddr)
	reqSchemeMismatch.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: sessID})
	recScheme := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recScheme, reqSchemeMismatch)
	if recScheme.Code != http.StatusForbidden {
		t.Fatalf("Expected 403 Forbidden on scheme-mismatched Origin, got %d", recScheme.Code)
	}

	// Sandboxed document download & duplicate attachment rejection
	_, _ = srv.Docs().SaveDocument("note.html", bytes.NewReader([]byte("<script>alert(1)</script>")))
	reqDl, _ := http.NewRequest("GET", "/api/docs/note.html", nil)
	reqDl.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: sessID})
	recDl := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDl, reqDl)
	if dlCSP := recDl.Header().Get("Content-Security-Policy"); dlCSP != "default-src 'none'; sandbox" {
		t.Errorf("Expected attachment download sandbox CSP, got %q", dlCSP)
	}
	if _, err := srv.CreateOutboxFromDocs(umaispool.EmptyPayload(), []string{"note.html", "note.html"}); err == nil {
		t.Errorf("Expected error when creating message with duplicate attachment filenames")
	}

	// Oversized /api/docs upload -> 413 Request Entity Too Large
	var docBuf bytes.Buffer
	dmw := multipart.NewWriter(&docBuf)
	dfw, _ := dmw.CreateFormFile("file", "too-big.txt")
	_, _ = dfw.Write(bytes.Repeat([]byte("Z"), 4096))
	_ = dmw.Close()
	docReq, _ := http.NewRequest("POST", "/api/docs", &docBuf)
	docReq.Header.Set("Content-Type", dmw.FormDataContentType())
	docReq.Header.Set("Origin", "http://"+cfg.ListenAddr)
	docReq.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: sessID})
	docRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(docRec, docReq)
	if docRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Expected 413 Request Entity Too Large on oversized POST /api/docs, got %d", docRec.Code)
	}
}

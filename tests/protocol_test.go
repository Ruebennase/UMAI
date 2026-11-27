package tests

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/umai-protocol/umai/internal/demoapp"
	"github.com/umai-protocol/umai/pkg/umaispool"
)

type TestApp struct {
	Server    *demoapp.Server
	SessionID string
	Role      string
}

func setupApp(t *testing.T, role string, peerOrigin string) *TestApp {
	dataDir := t.TempDir()
	cfg := demoapp.DefaultConfig(role)
	cfg.DataDir = dataDir
	cfg.PeerOrigin = peerOrigin
	cfg.AllowDemoDefaults = true

	staticDir := t.TempDir()
	_ = os.WriteFile(staticDir+"/index.html", []byte("<html></html>"), 0644)

	server, err := demoapp.NewServer(cfg, staticDir)
	if err != nil {
		t.Fatalf("NewServer error: %v", err)
	}

	sessionID, ok := server.Auth().Authenticate(cfg.AuthUsername, cfg.AuthPassword)
	if !ok {
		t.Fatalf("Failed to authenticate test session")
	}

	return &TestApp{
		Server:    server,
		SessionID: sessionID,
		Role:      role,
	}
}

func (app *TestApp) Do(req *http.Request) *http.Response {
	rec := httptest.NewRecorder()
	app.Server.Handler().ServeHTTP(rec, req)
	return rec.Result()
}

func authenticatedRequest(method, url string, sessionID string, body io.Reader, contentType string) (*http.Request, error) {
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-UMAI-CSRF", "1")
	req.AddCookie(&http.Cookie{
		Name:  demoapp.SessionCookieName,
		Value: sessionID,
	})
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return req, nil
}

func TestProtocol_BasicExchange_WithIntegrity(t *testing.T) {
	appA := setupApp(t, "app-a", "http://127.0.0.1:8082")
	appB := setupApp(t, "app-b", "http://127.0.0.1:8081")

	file1Content := []byte("First attachment: binary executable data \x00\x01\x02\x03\xFF")
	file2Content := []byte("Second attachment: utf-8 text file with special characters: üöä €")

	if _, err := appA.Server.Docs().SaveDocument("binary.bin", bytes.NewReader(file1Content)); err != nil {
		t.Fatalf("Save binary.bin: %v", err)
	}
	if _, err := appA.Server.Docs().SaveDocument("report.txt", bytes.NewReader(file2Content)); err != nil {
		t.Fatalf("Save report.txt: %v", err)
	}

	prinBytes := []byte(`{"subject":"Confidential Package","priority":1}`)
	msgA, err := appA.Server.CreateOutboxFromDocs(umaispool.BytesPayload(prinBytes), []string{"binary.bin", "report.txt"})
	if err != nil {
		t.Fatalf("Create outbox message: %v", err)
	}

	h1 := sha256.Sum256(file1Content)
	expectedHash1 := hex.EncodeToString(h1[:])
	h2 := sha256.Sum256(file2Content)
	expectedHash2 := hex.EncodeToString(h2[:])

	if appB.Server.Storage().IsAccepted(msgA.ID) {
		t.Fatalf("Message should not be accepted yet on B")
	}

	attPath1, _ := appA.Server.Storage().GetOutboxAttachmentPath(msgA.ID, "binary.bin")
	attPath2, _ := appA.Server.Storage().GetOutboxAttachmentPath(msgA.ID, "report.txt")
	f1Data, _ := os.ReadFile(attPath1)
	f2Data, _ := os.ReadFile(attPath2)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("id", msgA.ID)
	_ = mw.WriteField("payload", string(prinBytes))
	_ = mw.WriteField("signature", msgA.Signature)
	_ = mw.WriteField("attachment_meta", `[{"name":"binary.bin"},{"name":"report.txt"}]`)

	part1, _ := mw.CreateFormFile("attachments", "binary.bin")
	_, _ = part1.Write(f1Data)
	part2, _ := mw.CreateFormFile("attachments", "report.txt")
	_, _ = part2.Write(f2Data)
	_ = mw.Close()

	req, err := authenticatedRequest("POST", "/api/inbox", appB.SessionID, &buf, mw.FormDataContentType())
	if err != nil {
		t.Fatalf("Create request to B: %v", err)
	}
	res := appB.Do(req)
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		t.Fatalf("Expected 200 OK from B, got %d", res.StatusCode)
	}

	var acceptResp struct {
		Accepted   bool   `json:"accepted"`
		AckReceipt string `json:"ack_receipt"`
	}
	_ = json.NewDecoder(res.Body).Decode(&acceptResp)
	if acceptResp.AckReceipt == "" {
		t.Fatalf("Expected B to return a cryptographic ack_receipt")
	}

	if !appB.Server.Storage().IsAccepted(msgA.ID) {
		t.Fatalf("App B failed to record accepted message ID")
	}

	inboxMsg, err := appB.Server.Storage().GetInboxMessage(msgA.ID)
	if err != nil {
		t.Fatalf("Failed to retrieve inbox message from B: %v", err)
	}
	if len(inboxMsg.Attachments) != 2 {
		t.Fatalf("Expected 2 attachments on B, got %d", len(inboxMsg.Attachments))
	}

	savedAtt1Path, err := appB.Server.Storage().GetInboxAttachmentPath(msgA.ID, "binary.bin")
	if err != nil {
		t.Fatalf("Get attachment 1 on B: %v", err)
	}
	savedData1, _ := os.ReadFile(savedAtt1Path)
	if !bytes.Equal(savedData1, file1Content) || hex.EncodeToString(sha256New(savedData1)) != expectedHash1 {
		t.Errorf("Attachment 1 data on B does not match original bytes!")
	}

	savedAtt2Path, err := appB.Server.Storage().GetInboxAttachmentPath(msgA.ID, "report.txt")
	if err != nil {
		t.Fatalf("Get attachment 2 on B: %v", err)
	}
	savedData2, _ := os.ReadFile(savedAtt2Path)
	if !bytes.Equal(savedData2, file2Content) || hex.EncodeToString(sha256New(savedData2)) != expectedHash2 {
		t.Errorf("Attachment 2 data on B does not match original bytes!")
	}

	if err := appA.Server.Storage().AcknowledgeMessagesVerified([]string{msgA.ID}, map[string]string{msgA.ID: acceptResp.AckReceipt}); err != nil {
		t.Fatalf("App A failed to verify and acknowledge receipt: %v", err)
	}

	outboxA, _ := appA.Server.Storage().ListOutbox()
	if len(outboxA) != 0 {
		t.Errorf("Expected App A outbox to be cleaned, still has %d messages", len(outboxA))
	}
}

func TestProtocol_ZeroAttachmentsExchange(t *testing.T) {
	appA := setupApp(t, "app-a", "http://127.0.0.1:8082")
	appB := setupApp(t, "app-b", "http://127.0.0.1:8081")

	msg, err := appA.Server.CreateOutboxFromDocs(umaispool.EmptyPayload(), []string{})
	if err != nil {
		t.Fatalf("Create outbox message: %v", err)
	}

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("id", msg.ID)
	_ = mw.WriteField("empty_payload", "1")
	_ = mw.WriteField("signature", msg.Signature)
	_ = mw.Close()

	req, _ := authenticatedRequest("POST", "/api/inbox", appB.SessionID, &buf, mw.FormDataContentType())
	res := appB.Do(req)
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		t.Fatalf("Failed to accept zero-attachment empty-principal message on B: status %d", res.StatusCode)
	}
	if !appB.Server.Storage().IsAccepted(msg.ID) {
		t.Errorf("Zero-attachment message was not recorded as accepted")
	}
}

func TestProtocol_DuplicatePrevention(t *testing.T) {
	appA := setupApp(t, "app-a", "http://127.0.0.1:8082")
	appB := setupApp(t, "app-b", "http://127.0.0.1:8081")

	_, _ = appA.Server.Docs().SaveDocument("file.txt", bytes.NewReader([]byte("content")))
	prin := []byte(`{"text":"First send"}`)
	msgA, err := appA.Server.CreateOutboxFromDocs(umaispool.BytesPayload(prin), []string{"file.txt"})
	if err != nil {
		t.Fatalf("CreateOutboxMessage: %v", err)
	}
	msgID := msgA.ID

	sendPut := func() *http.Response {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("id", msgID)
		_ = mw.WriteField("payload", string(prin))
		_ = mw.WriteField("signature", msgA.Signature)
		_ = mw.WriteField("attachment_meta", `[{"name":"file.txt"}]`)
		p, _ := mw.CreateFormFile("attachments", "file.txt")
		_, _ = p.Write([]byte("content"))
		_ = mw.Close()
		req, _ := authenticatedRequest("POST", "/api/inbox", appB.SessionID, &buf, mw.FormDataContentType())
		return appB.Do(req)
	}

	res1 := sendPut()
	defer res1.Body.Close()
	if res1.StatusCode != http.StatusOK {
		t.Fatalf("First send failed: %d", res1.StatusCode)
	}

	res2 := sendPut()
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusOK {
		t.Fatalf("Duplicate send should return 200 OK without failing, got %d", res2.StatusCode)
	}

	inboxAfter, _ := appB.Server.Storage().ListInbox()
	if len(inboxAfter) != 1 {
		t.Errorf("Duplicate prevention failed! Message was imported multiple times, count: %d", len(inboxAfter))
	}
}

type errorReader struct{}

func (e *errorReader) Read(p []byte) (n int, err error) {
	return 0, io.ErrUnexpectedEOF
}

func TestProtocol_InterruptedTransfer_AllOrNothing(t *testing.T) {
	appB := setupApp(t, "app-b", "http://127.0.0.1:8081")
	msgID := "msg-interrupt-999"

	_, err := appB.Server.Storage().AcceptMessage(msgID, umaispool.BytesPayload([]byte("payload")), []umaispool.AttachmentReader{
		{Name: "interrupted.bin", Reader: &errorReader{}},
	})
	if err == nil {
		t.Fatalf("Expected error on interrupted attachment read")
	}
	if appB.Server.Storage().IsAccepted(msgID) {
		t.Errorf("Interrupted message must NOT be marked as accepted")
	}
	inboxMsg, _ := appB.Server.Storage().GetInboxMessage(msgID)
	if inboxMsg != nil {
		t.Errorf("Partial message was exposed in inbox!")
	}
}

func sha256New(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func TestSecurity_SignedMessages_TamperAndForgeryRejection(t *testing.T) {
	appA := setupApp(t, "app-a", "http://127.0.0.1:8082")
	appB := setupApp(t, "app-b", "http://127.0.0.1:8081")

	_, _ = appA.Server.Docs().SaveDocument("invoice.pdf", bytes.NewReader([]byte("Original Amount: EUR 100")))
	prinBytes := []byte(`{"amount":100}`)
	msgA, err := appA.Server.CreateOutboxFromDocs(umaispool.BytesPayload(prinBytes), []string{"invoice.pdf"})
	if err != nil {
		t.Fatalf("CreateOutboxMessage: %v", err)
	}
	if msgA.Signature == "" {
		t.Fatalf("Expected CreateOutboxMessage to produce an Ed25519 signature")
	}

	// 1. Tamper attachment bytes
	var bufTamper bytes.Buffer
	mw := multipart.NewWriter(&bufTamper)
	_ = mw.WriteField("id", msgA.ID)
	_ = mw.WriteField("payload", string(prinBytes))
	_ = mw.WriteField("signature", msgA.Signature)
	_ = mw.WriteField("attachment_meta", `[{"name":"invoice.pdf"}]`)
	part, _ := mw.CreateFormFile("attachments", "invoice.pdf")
	_, _ = part.Write([]byte("Tampered Amount: EUR 999999"))
	_ = mw.Close()

	reqTamper, _ := authenticatedRequest("POST", "/api/inbox", appB.SessionID, &bufTamper, mw.FormDataContentType())
	resTamper := appB.Do(reqTamper)
	defer resTamper.Body.Close()
	if resTamper.StatusCode == http.StatusOK {
		t.Fatalf("Expected B to reject tampered attachment with invalid signature, got 200 OK")
	}

	// 2. Signature-strip downgrade
	var bufStrip bytes.Buffer
	mwStrip := multipart.NewWriter(&bufStrip)
	_ = mwStrip.WriteField("id", msgA.ID)
	_ = mwStrip.WriteField("payload", string(prinBytes))
	_ = mwStrip.WriteField("attachment_meta", `[{"name":"invoice.pdf"}]`)
	partStrip, _ := mwStrip.CreateFormFile("attachments", "invoice.pdf")
	_, _ = partStrip.Write([]byte("Original Amount: EUR 100"))
	_ = mwStrip.Close()

	reqStrip, _ := authenticatedRequest("POST", "/api/inbox", appB.SessionID, &bufStrip, mwStrip.FormDataContentType())
	resStrip := appB.Do(reqStrip)
	defer resStrip.Body.Close()
	if resStrip.StatusCode == http.StatusOK {
		t.Fatalf("Expected B to reject unsigned message (signature-strip downgrade), got 200 OK")
	}

	// 3. Forged ACK receipt on A
	if err := appA.Server.Storage().AcknowledgeMessagesVerified([]string{msgA.ID}, map[string]string{}); err == nil {
		t.Fatalf("Expected A to reject empty receipts map downgrade")
	}
	if err := appA.Server.Storage().AcknowledgeMessagesVerified([]string{msgA.ID}, map[string]string{
		msgA.ID: "0000000000000000000000000000000000000000000000000000000000000000",
	}); err == nil {
		t.Fatalf("Expected A to reject forged ACK receipt")
	}

	// 4. Receiver identity binding: message signed by app-a for "app-c" must be rejected by app-b
	_, privA := demoapp.DeriveDemoKeyPair("app-a")
	_, sigForAppC := signTestDescriptor(t, privA, "app-a", "app-c", umaispool.DefaultExchangeScope, msgA.ID, prinBytes, "", "invoice.pdf", []byte("Original Amount: EUR 100"), "")
	var bufWrongReceiver bytes.Buffer
	mwWrong := multipart.NewWriter(&bufWrongReceiver)
	_ = mwWrong.WriteField("id", msgA.ID)
	_ = mwWrong.WriteField("payload", string(prinBytes))
	_ = mwWrong.WriteField("signature", sigForAppC)
	_ = mwWrong.WriteField("attachment_meta", `[{"name":"invoice.pdf"}]`)
	partWrong, _ := mwWrong.CreateFormFile("attachments", "invoice.pdf")
	_, _ = partWrong.Write([]byte("Original Amount: EUR 100"))
	_ = mwWrong.Close()

	reqWrong, _ := authenticatedRequest("POST", "/api/inbox", appB.SessionID, &bufWrongReceiver, mwWrong.FormDataContentType())
	resWrong := appB.Do(reqWrong)
	defer resWrong.Body.Close()
	if resWrong.StatusCode == http.StatusOK {
		t.Fatalf("Expected B to reject message signed for different receiver identity (app-c), got 200 OK")
	}

	// 5. Non-loopback address refuses deterministic demo keys
	nonLoopbackCfg := demoapp.DefaultConfig("app-a")
	nonLoopbackCfg.ListenAddr = "0.0.0.0:8081"
	nonLoopbackCfg.DataDir = t.TempDir()
	if _, err := demoapp.NewServer(nonLoopbackCfg, t.TempDir()); err == nil {
		t.Fatalf("Expected NewServer on non-loopback 0.0.0.0:8081 without explicit keys to fail")
	}
}

func TestSecurity_CSRF_StatusLeak_And_DuplicateAttachment(t *testing.T) {
	appA := setupApp(t, "app-a", "http://127.0.0.1:8082")
	_, _ = appA.Server.Storage().CreateOutboxMessage(umaispool.BytesPayload([]byte("secret")), nil)

	reqStatus, _ := http.NewRequest("GET", "/api/status", nil)
	resStatus := appA.Do(reqStatus)
	defer resStatus.Body.Close()
	var statusData map[string]any
	_ = json.NewDecoder(resStatus.Body).Decode(&statusData)
	if _, leaked := statusData["outbox_ids"]; leaked {
		t.Errorf("Unauthenticated /api/status leaked outbox_ids!")
	}
	if _, leaked := statusData["accepted_ids"]; leaked {
		t.Errorf("Unauthenticated /api/status leaked accepted_ids!")
	}

	reqCSRF, _ := authenticatedRequest("POST", "/api/outbox/ack", appA.SessionID, bytes.NewReader([]byte(`{"ids":["msg-1"]}`)), "application/json")
	reqCSRF.Header.Set("Origin", "https://evil.example.org")
	resCSRF := appA.Do(reqCSRF)
	defer resCSRF.Body.Close()
	if resCSRF.StatusCode != http.StatusForbidden {
		t.Errorf("Expected 403 Forbidden for cross-origin POST, got %d", resCSRF.StatusCode)
	}

	reqPlain, _ := authenticatedRequest("POST", "/api/outbox/ack", appA.SessionID, bytes.NewReader([]byte(`{"ids":["msg-1"]}`)), "text/plain")
	resPlain := appA.Do(reqPlain)
	defer resPlain.Body.Close()
	if resPlain.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("Expected 415 Unsupported Media Type for text/plain JSON POST, got %d", resPlain.StatusCode)
	}

	_, _ = appA.Server.Docs().SaveDocument("dup.txt", bytes.NewReader([]byte("hello")))
	if _, err := appA.Server.CreateOutboxFromDocs(umaispool.EmptyPayload(), []string{"dup.txt", "dup.txt"}); err == nil {
		t.Errorf("Expected error when creating message with duplicate attachment filenames")
	}
}

func TestConcurrentSessions_SoftLeaseAndNextBestSelection(t *testing.T) {
	appA := setupApp(t, "app-a", "http://127.0.0.1:8082")

	_, _ = appA.Server.Storage().CreateOutboxMessage(umaispool.BytesPayload([]byte("1")), nil)
	_, _ = appA.Server.Storage().CreateOutboxMessage(umaispool.BytesPayload([]byte("2")), nil)
	_, _ = appA.Server.Storage().CreateOutboxMessage(umaispool.BytesPayload([]byte("3")), nil)

	initialList, err := appA.Server.Storage().ListOutbox()
	if err != nil || len(initialList) != 3 {
		t.Fatalf("Expected 3 outbox messages, got %d (err=%v)", len(initialList), err)
	}
	firstID := initialList[0].ID

	if _, err := appA.Server.Storage().GetOutboxMessage(firstID); err != nil {
		t.Fatalf("GetOutboxMessage(%s) failed: %v", firstID, err)
	}

	nextList, err := appA.Server.Storage().ListOutbox()
	if err != nil || len(nextList) != 3 {
		t.Fatalf("Expected 3 outbox messages on second query, got %d", len(nextList))
	}
	if nextList[0].ID == firstID || nextList[len(nextList)-1].ID != firstID {
		t.Errorf("Expected in-flight message %s to be rotated to the end", firstID)
	}
}

func TestSecurity_StrictCSP_CookieCSRF_BinaryPrincipal_And_DuplicateProbe(t *testing.T) {
	appA := setupApp(t, "app-a", "http://127.0.0.1:8082")
	appB := setupApp(t, "app-b", "http://127.0.0.1:8081")

	reqStatus, _ := http.NewRequest("GET", "/api/status", nil)
	resStatus := appA.Do(reqStatus)
	defer resStatus.Body.Close()
	csp := resStatus.Header.Get("Content-Security-Policy")
	if bytes.Contains([]byte(csp), []byte("script-src 'self' 'unsafe-inline'")) {
		t.Errorf("CSP must not allow 'unsafe-inline' in script-src: %s", csp)
	}
	if bytes.Contains([]byte(csp), []byte("connect-src 'self' localhost:*")) {
		t.Errorf("CSP must not allow localhost:* wildcard in connect-src: %s", csp)
	}

	reqCookieCSRF, _ := http.NewRequest("POST", "/api/docs", bytes.NewReader([]byte("dummy")))
	reqCookieCSRF.AddCookie(&http.Cookie{Name: "umai_session_a", Value: appA.SessionID})
	resCookieCSRF := appA.Do(reqCookieCSRF)
	defer resCookieCSRF.Body.Close()
	if resCookieCSRF.StatusCode != http.StatusForbidden {
		t.Errorf("Expected 403 Forbidden on cookie-only POST without Origin/CSRF header, got %d", resCookieCSRF.StatusCode)
	}

	_, _ = appA.Server.Docs().SaveDocument("note.html", bytes.NewReader([]byte("<script>alert(1)</script>")))
	reqDl, _ := authenticatedRequest("GET", "/api/docs/note.html", appA.SessionID, nil, "")
	resDl := appA.Do(reqDl)
	defer resDl.Body.Close()
	if dlCSP := resDl.Header.Get("Content-Security-Policy"); dlCSP != "default-src 'none'; sandbox" {
		t.Errorf("Expected attachment download sandbox CSP, got %q", dlCSP)
	}

	// Verify arbitrary binary principal uploaded as multipart file part verifies end-to-end
	rawBinary := []byte{0x00, 0xff, 0xfe, 0x80, 'B', 'I', 'N'}
	msgBin, err := appA.Server.Storage().CreateOutboxMessage(umaispool.BytesPayload(rawBinary), nil)
	if err != nil {
		t.Fatalf("CreateOutboxMessage(rawBinary): %v", err)
	}

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("id", msgBin.ID)
	_ = mw.WriteField("signature", msgBin.Signature)
	pPart, _ := mw.CreateFormFile("principal", "principal.bin")
	_, _ = pPart.Write(rawBinary)
	_ = mw.Close()

	reqAccept, _ := authenticatedRequest("POST", "/api/inbox", appB.SessionID, &buf, mw.FormDataContentType())
	resAccept := appB.Do(reqAccept)
	defer resAccept.Body.Close()
	if resAccept.StatusCode != http.StatusOK {
		t.Fatalf("Expected binary principal message to verify cleanly, got %d", resAccept.StatusCode)
	}
	gotInboxPrin, err := appB.Server.Storage().ReadInboxPrincipal(msgBin.ID)
	if err != nil || !bytes.Equal(gotInboxPrin, rawBinary) {
		t.Fatalf("Binary principal altered in transit: got %x, want %x", gotInboxPrin, rawBinary)
	}

	// Duplicate probe with forged signature must fail
	var bufProbe bytes.Buffer
	mwProbe := multipart.NewWriter(&bufProbe)
	_ = mwProbe.WriteField("id", msgBin.ID)
	_ = mwProbe.WriteField("signature", "deadbeef")
	pProbe, _ := mwProbe.CreateFormFile("principal", "principal.bin")
	_, _ = pProbe.Write(rawBinary)
	_ = mwProbe.Close()

	reqProbe, _ := authenticatedRequest("POST", "/api/inbox", appB.SessionID, &bufProbe, mwProbe.FormDataContentType())
	resProbe := appB.Do(reqProbe)
	defer resProbe.Body.Close()
	if resProbe.StatusCode == http.StatusOK {
		t.Errorf("Expected duplicate POST /api/inbox with invalid signature to be rejected, got 200 OK")
	}

	overlapCfg := demoapp.DefaultConfig("app-a")
	overlapCfg.DataDir = filepath.Join(appA.Server.Config().DataDir, "sub")
	if _, err := demoapp.NewServer(overlapCfg, appA.Server.Config().DataDir); err == nil {
		t.Errorf("Expected NewServer to reject overlapping staticDir and DataDir")
	}

	reqMismatchScheme, _ := authenticatedRequest("POST", "/api/outbox/ack", appA.SessionID, bytes.NewReader([]byte(`{"ids":[]}`)), "application/json")
	reqMismatchScheme.RemoteAddr = "127.0.0.1:54321"
	reqMismatchScheme.Header.Set("X-Forwarded-Proto", "https")
	reqMismatchScheme.Header.Set("Origin", "http://127.0.0.1:8081")
	resMismatch := appA.Do(reqMismatchScheme)
	defer resMismatch.Body.Close()
	if resMismatch.StatusCode != http.StatusForbidden {
		t.Errorf("Expected 403 Forbidden for scheme-mismatched Origin header, got %d", resMismatch.StatusCode)
	}
}

func TestProductionMode_RejectsDemoDefaults_And_NonLoopbackPeer(t *testing.T) {
	prodCfg := demoapp.DefaultConfig("app-a")
	prodCfg.DataDir = t.TempDir()
	prodCfg.AllowDemoDefaults = false
	if _, err := demoapp.NewServer(prodCfg, ""); err == nil {
		t.Fatalf("Expected production mode (AllowDemoDefaults=false) to refuse built-in demo keys/password even on loopback")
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
}

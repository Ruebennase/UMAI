package tests

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/umai-protocol/umai/internal/demoapp"
	"github.com/umai-protocol/umai/pkg/umaispool"
)

func TestSpoolHandler_MultipartSpillOver4MiBAndSizeLimits(t *testing.T) {
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)

	const maxUpload = 8 * 1024 * 1024
	storeB, err := umaispool.NewStorage(t.TempDir(), maxUpload)
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	if err := storeB.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	}); err != nil {
		t.Fatalf("SetSigningConfig: %v", err)
	}

	handlerB, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:              storeB,
		RoutePrefix:          "/api",
		AllowedServerOrigins: []string{"https://app-b.example.org"},
		Authorizer: func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			return umaispool.Principal{Subject: "tester", SessionKey: "sess-1"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	fiveMiB := bytes.Repeat([]byte("UMAI-5MIB-BLOCK-"), (5*1024*1024)/16)
	msgID := "msg-5mib-spill-001"
	prinBytes := []byte(`{"kind":"large-bundle"}`)
	_, sig5 := signTestDescriptor(t, privA, "app-a", "app-b", umaispool.DefaultExchangeScope, msgID, prinBytes, "", "archive.bin", fiveMiB, "application/octet-stream")

	postMultipart := func(id string, sig string, filename string, mediaType string, data []byte) *httptest.ResponseRecorder {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		_ = mw.WriteField("id", id)
		_ = mw.WriteField("payload", string(prinBytes))
		_ = mw.WriteField("signature", sig)
		metaJSON, _ := json.Marshal([]umaispool.AttachmentMetaEntry{
			{Name: filename, MediaType: mediaType},
		})
		_ = mw.WriteField("attachment_meta", string(metaJSON))
		fw, _ := mw.CreateFormFile("attachments", filename)
		_, _ = fw.Write(data)
		_ = mw.Close()

		req, _ := http.NewRequest("POST", "/api/inbox", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Origin", "https://app-b.example.org")
		rec := httptest.NewRecorder()
		handlerB.ServeHTTP(rec, req)
		return rec
	}

	rec5 := postMultipart(msgID, sig5, "archive.bin", "application/octet-stream", fiveMiB)
	if rec5.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK for 5 MiB spilled multipart upload, got %d: %s", rec5.Code, rec5.Body.String())
	}
	inMsg, err := storeB.GetInboxMessage(msgID)
	if err != nil || len(inMsg.Attachments) != 1 || inMsg.Attachments[0].Size != int64(len(fiveMiB)) {
		t.Fatalf("Expected 5 MiB attachment in inbox, got msg=%+v err=%v", inMsg, err)
	}

	nineMiB := bytes.Repeat([]byte("A"), 9*1024*1024)
	_, sig9 := signTestDescriptor(t, privA, "app-a", "app-b", umaispool.DefaultExchangeScope, "msg-9mib-too-large", prinBytes, "", "oversize.bin", nineMiB, "")
	rec9 := postMultipart("msg-9mib-too-large", sig9, "oversize.bin", "", nineMiB)
	if rec9.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Expected 413 Request Entity Too Large for 9 MiB attachment (> 8 MiB limit), got %d: %s", rec9.Code, rec9.Body.String())
	}

	storeTiny, err := umaispool.NewStorage(t.TempDir(), 64*1024)
	if err != nil {
		t.Fatalf("NewStorage tiny: %v", err)
	}
	_ = storeTiny.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})
	handlerTiny, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:              storeTiny,
		RoutePrefix:          "/api",
		AllowedServerOrigins: []string{"https://app-b.example.org"},
		Authorizer: func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			return umaispool.Principal{Subject: "tester"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewHandler tiny: %v", err)
	}

	hugeEnvelope := bytes.Repeat([]byte("X"), int(64*1024+umaispool.MultipartEnvelopeOverhead+512*1024))
	var hugeBody bytes.Buffer
	hmw := multipart.NewWriter(&hugeBody)
	_ = hmw.WriteField("id", "msg-huge-envelope")
	_ = hmw.WriteField("empty_payload", "1")
	_ = hmw.WriteField("attachment_meta", `[{"name":"huge.bin"}]`)
	hfw, _ := hmw.CreateFormFile("attachments", "huge.bin")
	_, _ = hfw.Write(hugeEnvelope)
	_ = hmw.Close()

	hugeReq, _ := http.NewRequest("POST", "/api/inbox", &hugeBody)
	hugeReq.Header.Set("Content-Type", hmw.FormDataContentType())
	hugeReq.Header.Set("Origin", "https://app-b.example.org")
	hugeRec := httptest.NewRecorder()
	handlerTiny.ServeHTTP(hugeRec, hugeReq)
	if hugeRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Expected 413 Request Entity Too Large when MaxBytesReader trips during ParseMultipartForm, got %d: %s", hugeRec.Code, hugeRec.Body.String())
	}

	bigJSON := `{"ids":["` + strings.Repeat("a", 300*1024) + `"]}`
	accReq, _ := http.NewRequest("POST", "/api/inbox/acceptance", strings.NewReader(bigJSON))
	accReq.Header.Set("Content-Type", "application/json")
	accReq.Header.Set("Origin", "https://app-b.example.org")
	accRec := httptest.NewRecorder()
	handlerB.ServeHTTP(accRec, accReq)
	if accRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Expected 413 Request Entity Too Large on oversized POST /inbox/acceptance body, got %d: %s", accRec.Code, accRec.Body.String())
	}

	cfgDemo := demoapp.DefaultConfig("app-a")
	cfgDemo.AllowDemoDefaults = true
	cfgDemo.DataDir = t.TempDir()
	cfgDemo.MaxUploadSize = 1024
	srvDemo, err := demoapp.NewServer(cfgDemo, "")
	if err != nil {
		t.Fatalf("demoapp.NewServer: %v", err)
	}
	sessID, ok := srvDemo.Auth().Authenticate(cfgDemo.AuthUsername, cfgDemo.AuthPassword)
	if !ok {
		t.Fatalf("Authenticate failed")
	}
	var docBuf bytes.Buffer
	dmw := multipart.NewWriter(&docBuf)
	dfw, _ := dmw.CreateFormFile("file", "too-big.txt")
	_, _ = dfw.Write(bytes.Repeat([]byte("Z"), 4096))
	_ = dmw.Close()
	docReq, _ := http.NewRequest("POST", "/api/docs", &docBuf)
	docReq.Header.Set("Content-Type", dmw.FormDataContentType())
	docReq.Header.Set("Origin", "http://"+cfgDemo.ListenAddr)
	docReq.AddCookie(&http.Cookie{Name: cfgDemo.CookieName, Value: sessID})
	docRec := httptest.NewRecorder()
	srvDemo.Handler().ServeHTTP(docRec, docReq)
	if docRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("Expected 413 Request Entity Too Large on oversized demo POST /api/docs, got %d: %s", docRec.Code, docRec.Body.String())
	}

	_ = pubB
}

func TestSpoolHandler_ErrorStatusClassification_400_404_409_500(t *testing.T) {
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	_, privB, _ := ed25519.GenerateKey(rand.Reader)

	dataDir := t.TempDir()
	storeB, err := umaispool.NewStorage(dataDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	if err := storeB.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	}); err != nil {
		t.Fatalf("SetSigningConfig: %v", err)
	}

	handlerB, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:              storeB,
		RoutePrefix:          "/api",
		AllowedServerOrigins: []string{"https://app-b.example.org"},
		Authorizer: func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			return umaispool.Principal{Subject: "tester"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	sendInbox := func(id string, prin []byte, sig string) *httptest.ResponseRecorder {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		_ = mw.WriteField("id", id)
		_ = mw.WriteField("payload", string(prin))
		_ = mw.WriteField("signature", sig)
		_ = mw.Close()

		req, _ := http.NewRequest("POST", "/api/inbox", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Origin", "https://app-b.example.org")
		rec := httptest.NewRecorder()
		handlerB.ServeHTTP(rec, req)
		return rec
	}

	recBadID := sendInbox("../bad-id", []byte("x"), "deadbeef")
	if recBadID.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 Bad Request for invalid ID, got %d", recBadID.Code)
	}

	recBadSig := sendInbox("valid-id-001", []byte("x"), strings.Repeat("ab", 64))
	if recBadSig.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 Bad Request for invalid signature, got %d", recBadSig.Code)
	}

	getMissingReq, _ := http.NewRequest("GET", "/api/inbox/non-existent-id", nil)
	getMissingRec := httptest.NewRecorder()
	handlerB.ServeHTTP(getMissingRec, getMissingReq)
	if getMissingRec.Code != http.StatusNotFound {
		t.Fatalf("Expected 404 Not Found for missing inbox message, got %d", getMissingRec.Code)
	}

	absDataDir := storeB.DataDir()
	storeB.SetSyncDirForTesting(func(dir string) error {
		if dir == absDataDir {
			return errors.New("simulated EIO syncing " + absDataDir)
		}
		return umaispool.SyncDir(dir)
	})

	prin1 := []byte(`{"seq":1}`)
	_, sig1 := signTestDescriptor(t, privA, "app-a", "app-b", umaispool.DefaultExchangeScope, "durability-err-001", prin1, "", "", nil, "")

	rec500 := sendInbox("durability-err-001", prin1, sig1)
	if rec500.Code != http.StatusInternalServerError {
		t.Fatalf("Expected 500 Internal Server Error on dataDir fsync failure during POST /inbox, got %d: %s", rec500.Code, rec500.Body.String())
	}
	if strings.Contains(rec500.Body.String(), absDataDir) {
		t.Fatalf("500 response leaked internal dataDir path %q: %s", absDataDir, rec500.Body.String())
	}

	accReq, _ := http.NewRequest("POST", "/api/inbox/acceptance", strings.NewReader(`{"ids":["durability-err-001"]}`))
	accReq.Header.Set("Content-Type", "application/json")
	accReq.Header.Set("Origin", "https://app-b.example.org")
	accRec := httptest.NewRecorder()
	handlerB.ServeHTTP(accRec, accReq)
	if accRec.Code != http.StatusInternalServerError {
		t.Fatalf("Expected 500 Internal Server Error on unresolved pendingCommit during POST /inbox/acceptance, got %d: %s", accRec.Code, accRec.Body.String())
	}
	if strings.Contains(accRec.Body.String(), absDataDir) {
		t.Fatalf("500 response leaked internal dataDir path %q: %s", absDataDir, accRec.Body.String())
	}

	storeB.SetSyncDirForTesting(nil)
	recRecovered := sendInbox("durability-err-001", prin1, sig1)
	if recRecovered.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK after restoring SyncDir, got %d: %s", recRecovered.Code, recRecovered.Body.String())
	}

	prinConflict := []byte(`{"seq":2}`)
	_, sigConflict := signTestDescriptor(t, privA, "app-a", "app-b", umaispool.DefaultExchangeScope, "durability-err-001", prinConflict, "", "", nil, "")
	rec409 := sendInbox("durability-err-001", prinConflict, sigConflict)
	if rec409.Code != http.StatusConflict {
		t.Fatalf("Expected 409 Conflict on conflicting duplicate, got %d: %s", rec409.Code, rec409.Body.String())
	}
}

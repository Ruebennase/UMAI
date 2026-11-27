package tests

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

func TestC2_MediaTypeValidation_Signing_And_AttachmentMetaContract(t *testing.T) {
	validCases := map[string]string{
		"":                         "",
		"   ":                      "",
		"application/pdf":          "application/pdf",
		"  Application/PDF ":       "application/pdf",
		"IMAGE/svg+xml":            "image/svg+xml",
		"application/vnd.api+json": "application/vnd.api+json",
	}
	for in, want := range validCases {
		got, err := umaispool.ValidateMediaType(in)
		if err != nil || got != want {
			t.Fatalf("ValidateMediaType(%q) = (%q, %v), want (%q, nil)", in, got, err, want)
		}
	}

	invalidCases := []string{
		"text/plain; charset=utf-8",
		"text/plain;charset=utf-8",
		"application/",
		"/pdf",
		"application",
		"app/sub/extra",
		"text /plain",
		"text/pla\x00in",
		"text/pläin",
		"-bad/start",
		"bad/-start",
		strings.Repeat("a", 120) + "/bbbbbbbbbb",
	}
	for _, in := range invalidCases {
		if _, err := umaispool.ValidateMediaType(in); !errors.Is(err, umaispool.ErrInvalidMediaType) {
			t.Fatalf("ValidateMediaType(%q) expected ErrInvalidMediaType, got %v", in, err)
		}
	}

	pubSender, privSender, _ := ed25519.GenerateKey(rand.Reader)
	_, privReceiver, _ := ed25519.GenerateKey(rand.Reader)

	senderDir := t.TempDir()
	receiverDir := t.TempDir()

	prinBytes := []byte(`{"case":"C2-TEST"}`)
	rawBin := []byte{0x00, 0x01, 0x02, 0x03}
	pdfBytes := []byte("%PDF-1.7 sample")
	pubMsg, err := umaispool.Publish(umaispool.PublishRequest{
		DataDir: senderDir,
		ID:      "c2-roundtrip-1",
		Payload: umaispool.BytesPayload(prinBytes),
		Attachments: []umaispool.AttachmentReader{
			{Name: "raw.bin", MediaType: "", Reader: bytes.NewReader(rawBin)},
			{Name: "doc.pdf", MediaType: "  Application/PDF ", Reader: bytes.NewReader(pdfBytes)},
		},
		Signing: &umaispool.SigningConfig{
			LocalIdentity: "sender-svc",
			PeerIdentity:  "receiver-svc",
			PrivateKey:    privSender,
		},
	})
	if err != nil {
		t.Fatalf("Publish failed: %v", err)
	}
	if pubMsg.Attachments[0].MediaType != "" {
		t.Fatalf("Expected absent media_type on raw.bin to remain empty, got %q", pubMsg.Attachments[0].MediaType)
	}
	if pubMsg.Attachments[1].MediaType != "application/pdf" {
		t.Fatalf("Expected normalized media_type application/pdf on doc.pdf, got %q", pubMsg.Attachments[1].MediaType)
	}
	if pubMsg.CreatedAt == nil || pubMsg.AcceptedAt != nil {
		t.Fatalf("Expected outbox message to set CreatedAt only, got CreatedAt=%v AcceptedAt=%v", pubMsg.CreatedAt, pubMsg.AcceptedAt)
	}

	storeRecv, _ := umaispool.NewStorage(receiverDir, 10*1024*1024)
	_ = storeRecv.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "receiver-svc",
		PeerIdentity:  "sender-svc",
		PrivateKey:    privReceiver,
		PeerPublicKey: pubSender,
	})
	handlerRecv, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:              storeRecv,
		RoutePrefix:          "/api",
		AllowedServerOrigins: []string{"https://receiver.example.org"},
		Authorizer: func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			return umaispool.Principal{Subject: "tester"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	postInbox := func(id string, sig string, metaField *string, extraMetaField *string, files []struct {
		name string
		body []byte
	}) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("id", id)
		_ = mw.WriteField("payload", string(prinBytes))
		if sig != "" {
			_ = mw.WriteField("signature", sig)
		}
		if metaField != nil {
			_ = mw.WriteField("attachment_meta", *metaField)
		}
		if extraMetaField != nil {
			_ = mw.WriteField("attachment_meta", *extraMetaField)
		}
		for _, f := range files {
			part, _ := mw.CreateFormFile("attachments", f.name)
			_, _ = part.Write(f.body)
		}
		_ = mw.Close()

		req, _ := http.NewRequest("POST", "/api/inbox", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Origin", "https://receiver.example.org")
		rec := httptest.NewRecorder()
		handlerRecv.ServeHTTP(rec, req)
		return rec
	}

	bothFiles := []struct {
		name string
		body []byte
	}{
		{name: "raw.bin", body: rawBin},
		{name: "doc.pdf", body: pdfBytes},
	}

	if rec := postInbox(pubMsg.ID, pubMsg.Signature, nil, nil, bothFiles); rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 when attachment_meta is omitted with attachments, got %d", rec.Code)
	}

	missingEntry := `[{"name":"raw.bin"}]`
	if rec := postInbox(pubMsg.ID, pubMsg.Signature, &missingEntry, nil, bothFiles); rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 when attachment_meta is missing an entry, got %d", rec.Code)
	}

	extraEntry := `[{"name":"raw.bin"},{"name":"doc.pdf","media_type":"application/pdf"},{"name":"ghost.txt"}]`
	if rec := postInbox(pubMsg.ID, pubMsg.Signature, &extraEntry, nil, bothFiles); rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 when attachment_meta has extra entries, got %d", rec.Code)
	}

	dupEntry := `[{"name":"raw.bin"},{"name":"raw.bin"}]`
	if rec := postInbox(pubMsg.ID, pubMsg.Signature, &dupEntry, nil, bothFiles); rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 on duplicate names in attachment_meta, got %d", rec.Code)
	}

	unknownField := `[{"name":"raw.bin","extra":1},{"name":"doc.pdf","media_type":"application/pdf"}]`
	if rec := postInbox(pubMsg.ID, pubMsg.Signature, &unknownField, nil, bothFiles); rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 on unknown JSON field in attachment_meta, got %d", rec.Code)
	}
	validMeta := `[{"name":"raw.bin"},{"name":"doc.pdf","media_type":"application/pdf"}]`
	if rec := postInbox(pubMsg.ID, pubMsg.Signature, &validMeta, &validMeta, bothFiles); rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 on multiple attachment_meta form fields, got %d", rec.Code)
	}

	oversized := `[{"name":"` + strings.Repeat("x", umaispool.MaxAttachmentMetaBytes+10) + `"}]`
	if rec := postInbox(pubMsg.ID, pubMsg.Signature, &oversized, nil, bothFiles[:1]); rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 on oversized attachment_meta, got %d", rec.Code)
	}

	tamperedAddType := `[{"name":"raw.bin","media_type":"application/octet-stream"},{"name":"doc.pdf","media_type":"application/pdf"}]`
	if rec := postInbox(pubMsg.ID, pubMsg.Signature, &tamperedAddType, nil, bothFiles); rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 when absent media_type is tampered to application/octet-stream, got %d", rec.Code)
	}
	tamperedStripType := `[{"name":"raw.bin"},{"name":"doc.pdf"}]`
	if rec := postInbox(pubMsg.ID, pubMsg.Signature, &tamperedStripType, nil, bothFiles); rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 when declared media_type is stripped, got %d", rec.Code)
	}
	tamperedSwapType := `[{"name":"raw.bin"},{"name":"doc.pdf","media_type":"text/html"}]`
	if rec := postInbox(pubMsg.ID, pubMsg.Signature, &tamperedSwapType, nil, bothFiles); rec.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 when media_type is tampered to text/html, got %d", rec.Code)
	}
	if storeRecv.IsAccepted(pubMsg.ID) {
		t.Fatalf("Tampered media_type requests must never mark message accepted")
	}

	upperCaseMeta := `[{"name":"raw.bin"},{"name":"doc.pdf","media_type":"APPLICATION/PDF"}]`
	okRec := postInbox(pubMsg.ID, pubMsg.Signature, &upperCaseMeta, nil, bothFiles)
	if okRec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK on valid signed C2 upload, got %d: %s", okRec.Code, okRec.Body.String())
	}

	inboxMsg, err := storeRecv.GetInboxMessage(pubMsg.ID)
	if err != nil {
		t.Fatalf("GetInboxMessage: %v", err)
	}
	if inboxMsg.CreatedAt != nil || inboxMsg.AcceptedAt == nil {
		t.Fatalf("Expected inbox message to set AcceptedAt (UTC) and omit CreatedAt, got CreatedAt=%v AcceptedAt=%v", inboxMsg.CreatedAt, inboxMsg.AcceptedAt)
	}
	if inboxMsg.Attachments[0].MediaType != "" || inboxMsg.Attachments[1].MediaType != "application/pdf" {
		t.Fatalf("Unexpected stored inbox attachment media_type values: %+v", inboxMsg.Attachments)
	}

	dlReq, _ := http.NewRequest("GET", "/api/inbox/"+pubMsg.ID+"/attachments/doc.pdf", nil)
	dlRec := httptest.NewRecorder()
	handlerRecv.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK downloading doc.pdf, got %d", dlRec.Code)
	}
	if ct := dlRec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("Generic attachment download MUST remain application/octet-stream regardless of declared media_type, got %q", ct)
	}
	if cd := dlRec.Header().Get("Content-Disposition"); !strings.Contains(cd, `"doc.pdf"`) {
		t.Fatalf("Expected Content-Disposition to use declared filename doc.pdf rather than internal part name, got %q", cd)
	}
}

type partialFailReader struct {
	prefix []byte
	read   bool
}

func (r *partialFailReader) Read(p []byte) (int, error) {
	if !r.read {
		r.read = true
		n := copy(p, r.prefix)
		return n, nil
	}
	return 0, io.ErrUnexpectedEOF
}

func TestDuplicateContentVerification_Ordinary_PendingCommit_And_DeletedInbox(t *testing.T) {
	tmpDir := t.TempDir()
	absTmpDir, _ := filepath.Abs(tmpDir)

	pubSender, privSender, _ := ed25519.GenerateKey(rand.Reader)
	_, privRecv, _ := ed25519.GenerateKey(rand.Reader)

	store, err := umaispool.NewStorage(absTmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	if err := store.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "recv-app",
		PeerIdentity:  "send-app",
		PrivateKey:    privRecv,
		PeerPublicKey: pubSender,
	}); err != nil {
		t.Fatalf("SetSigningConfig: %v", err)
	}

	handler, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:              store,
		RoutePrefix:          "/api",
		AllowedServerOrigins: []string{"https://recv.example.org"},
		Authorizer: func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			return umaispool.Principal{Subject: "op"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	msgID := "dup-check-1"
	origPrin := []byte(`{"version":1}`)
	origBytes := []byte("authentic-contract-v1")
	_, origSig := signTestDescriptor(t, privSender, "send-app", "recv-app", umaispool.DefaultExchangeScope, msgID, origPrin, "", "contract.pdf", origBytes, "application/pdf")

	conflictPrin := []byte(`{"version":2}`)
	conflictBytes := []byte("conflicting-contract-v2")
	_, conflictSig := signTestDescriptor(t, privSender, "send-app", "recv-app", umaispool.DefaultExchangeScope, msgID, conflictPrin, "", "contract.pdf", conflictBytes, "application/pdf")

	// Phase 1: Pending Commit Duplicate Verification
	store.SetSyncDirForTesting(func(dirPath string) error {
		if dirPath == absTmpDir {
			return errors.New("injected dataDir sync failure")
		}
		return nil
	})

	if _, err := store.AcceptSignedMessage(msgID, umaispool.BytesPayload(origPrin), []umaispool.AttachmentReader{
		{Name: "contract.pdf", MediaType: "application/pdf", Reader: bytes.NewReader(origBytes)},
	}, origSig); err == nil {
		t.Fatalf("Expected initial AcceptSignedMessage to fail while dataDir sync is failing")
	}

	if _, err := store.AcceptSignedMessage(msgID, umaispool.BytesPayload(conflictPrin), []umaispool.AttachmentReader{
		{Name: "contract.pdf", MediaType: "application/pdf", Reader: bytes.NewReader(conflictBytes)},
	}, conflictSig); !errors.Is(err, umaispool.ErrConflictingDuplicate) {
		t.Fatalf("Expected ErrConflictingDuplicate during pendingCommits for conflicting validly-signed duplicate, got %v", err)
	}

	if _, err := store.AcceptSignedMessage(msgID, umaispool.BytesPayload(origPrin), []umaispool.AttachmentReader{
		{Name: "contract.pdf", MediaType: "application/pdf", Reader: &partialFailReader{prefix: origBytes[:5]}},
	}, origSig); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Expected ErrUnexpectedEOF on incomplete read during pendingCommits, got %v", err)
	}

	store.SetSyncDirForTesting(nil)
	time.Sleep(15 * time.Millisecond)

	committedMsg, err := store.AcceptSignedMessage(msgID, umaispool.BytesPayload(origPrin), []umaispool.AttachmentReader{
		{Name: "contract.pdf", MediaType: "application/pdf", Reader: bytes.NewReader(origBytes)},
	}, origSig)
	if err != nil {
		t.Fatalf("Expected matching duplicate retry to finalize pending commit cleanly, got %v", err)
	}
	origAcceptedAt := *committedMsg.AcceptedAt
	origReceipt := committedMsg.AckReceipt

	rawAcceptedJSON, err := os.ReadFile(filepath.Join(absTmpDir, "accepted.json"))
	if err != nil {
		t.Fatalf("ReadFile accepted.json: %v", err)
	}
	if !strings.Contains(string(rawAcceptedJSON), `"accepted_at":`) || !strings.Contains(string(rawAcceptedJSON), `Z"`) {
		t.Fatalf("Expected UTC RFC3339 accepted_at in accepted.json, got:\n%s", string(rawAcceptedJSON))
	}
	recOnDisk, ok := store.GetAcceptedRecord(msgID)
	if !ok || len(recOnDisk.DescriptorRef) != 64 || !recOnDisk.AcceptedAt.Equal(origAcceptedAt) || recOnDisk.AckReceipt != origReceipt {
		t.Fatalf("Unexpected AcceptedRecord: ok=%v rec=%+v", ok, recOnDisk)
	}

	// Phase 2: Ordinary Duplicate Verification
	time.Sleep(15 * time.Millisecond)

	sendHTTP := func(prin []byte, body []byte, sig string, mediaType string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("id", msgID)
		_ = mw.WriteField("payload", string(prin))
		_ = mw.WriteField("signature", sig)
		metaJSON, _ := json.Marshal([]umaispool.AttachmentMetaEntry{{Name: "contract.pdf", MediaType: mediaType}})
		_ = mw.WriteField("attachment_meta", string(metaJSON))
		part, _ := mw.CreateFormFile("attachments", "contract.pdf")
		_, _ = part.Write(body)
		_ = mw.Close()

		req, _ := http.NewRequest("POST", "/api/inbox", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Origin", "https://recv.example.org")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	dupOK := sendHTTP(origPrin, origBytes, origSig, "application/pdf")
	if dupOK.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK on matching duplicate PUT, got %d: %s", dupOK.Code, dupOK.Body.String())
	}
	var dupResp struct {
		Accepted   bool      `json:"accepted"`
		AcceptedAt time.Time `json:"accepted_at"`
		AckReceipt string    `json:"ack_receipt"`
	}
	_ = json.Unmarshal(dupOK.Body.Bytes(), &dupResp)
	if !dupResp.Accepted || dupResp.AckReceipt != origReceipt || !dupResp.AcceptedAt.Equal(origAcceptedAt) {
		t.Fatalf("Matching duplicate must return original receipt & timestamp")
	}

	// Changed payload with OLD signature -> 400 Bad Request (ErrInvalidSignature)
	tamperedOldSig := sendHTTP(conflictPrin, origBytes, origSig, "application/pdf")
	if tamperedOldSig.Code != http.StatusBadRequest {
		t.Fatalf("Expected 400 Bad Request when modified payload reuses old signature, got %d", tamperedOldSig.Code)
	}

	// Changed payload with VALID NEW signature reusing accepted ID -> 409 Conflict (ErrConflictingDuplicate)
	dupConflict := sendHTTP(conflictPrin, conflictBytes, conflictSig, "application/pdf")
	if dupConflict.Code != http.StatusConflict {
		t.Fatalf("Expected 409 Conflict on conflicting validly-signed duplicate with same ID, got %d: %s", dupConflict.Code, dupConflict.Body.String())
	}
	attPath, _ := store.GetInboxAttachmentPath(msgID, "contract.pdf")
	stillOrig, _ := os.ReadFile(attPath)
	if !bytes.Equal(stillOrig, origBytes) {
		t.Fatalf("Conflicting duplicate modified existing inbox attachment!")
	}

	if _, err := store.AcceptSignedMessage(msgID, umaispool.BytesPayload(origPrin), []umaispool.AttachmentReader{
		{Name: "contract.pdf", MediaType: "application/pdf", Reader: &partialFailReader{prefix: origBytes[:4]}},
	}, origSig); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Expected ErrUnexpectedEOF on failed read during ordinary duplicate check, got %v", err)
	}

	// Phase 3: Deleted-Inbox Duplicate Verification
	dirKey, _ := store.InboxDirKey(msgID)
	if err := store.DeleteInboxMessage(msgID); err != nil {
		t.Fatalf("DeleteInboxMessage: %v", err)
	}

	dupConflictAfterDelete := sendHTTP(conflictPrin, conflictBytes, conflictSig, "application/pdf")
	if dupConflictAfterDelete.Code != http.StatusConflict {
		t.Fatalf("Expected 409 Conflict on conflicting duplicate after inbox deletion, got %d", dupConflictAfterDelete.Code)
	}

	if _, err := store.AcceptSignedMessage(msgID, umaispool.BytesPayload(origPrin), []umaispool.AttachmentReader{
		{Name: "contract.pdf", MediaType: "application/pdf", Reader: &partialFailReader{prefix: origBytes[:3]}},
	}, origSig); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("Expected ErrUnexpectedEOF on failed read after inbox deletion, got %v", err)
	}

	dupMatchAfterDelete := sendHTTP(origPrin, origBytes, origSig, "application/pdf")
	if dupMatchAfterDelete.Code != http.StatusOK {
		t.Fatalf("Expected 200 OK on matching duplicate after inbox deletion, got %d: %s", dupMatchAfterDelete.Code, dupMatchAfterDelete.Body.String())
	}
	if _, err := os.Stat(filepath.Join(absTmpDir, "inbox", dirKey)); !os.IsNotExist(err) {
		t.Fatalf("Duplicate acceptance check must not recreate deleted inbox directory!")
	}

	// Phase 4: Unsigned Mode Duplicate Content Verification
	unsignedStore, _ := umaispool.NewStorage(t.TempDir(), 10*1024*1024)
	uMsg, err := unsignedStore.AcceptMessage("u-msg-1", umaispool.BytesPayload([]byte("p1")), []umaispool.AttachmentReader{
		{Name: "a.txt", MediaType: "text/plain", Reader: bytes.NewReader([]byte("v1"))},
	})
	if err != nil {
		t.Fatalf("Unsigned AcceptMessage: %v", err)
	}
	uDup, err := unsignedStore.AcceptMessage("u-msg-1", umaispool.BytesPayload([]byte("p1")), []umaispool.AttachmentReader{
		{Name: "a.txt", MediaType: "text/plain", Reader: bytes.NewReader([]byte("v1"))},
	})
	if err != nil || !uDup.AcceptedAt.Equal(*uMsg.AcceptedAt) {
		t.Fatalf("Expected matching unsigned duplicate to succeed with original AcceptedAt, got err=%v", err)
	}
	if _, err := unsignedStore.AcceptMessage("u-msg-1", umaispool.BytesPayload([]byte("p1")), []umaispool.AttachmentReader{
		{Name: "a.txt", MediaType: "text/plain", Reader: bytes.NewReader([]byte("v2"))},
	}); !errors.Is(err, umaispool.ErrConflictingDuplicate) {
		t.Fatalf("Expected ErrConflictingDuplicate in unsigned mode on modified bytes, got %v", err)
	}
	if _, err := unsignedStore.AcceptMessage("u-msg-1", umaispool.BytesPayload([]byte("p1")), []umaispool.AttachmentReader{
		{Name: "a.txt", MediaType: "text/csv", Reader: bytes.NewReader([]byte("v1"))},
	}); !errors.Is(err, umaispool.ErrConflictingDuplicate) {
		t.Fatalf("Expected ErrConflictingDuplicate in unsigned mode on modified media_type, got %v", err)
	}
}

package tests

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

func TestMediaTypeValidation_Signing_And_SandboxedDownload(t *testing.T) {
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

	prinBytes := []byte(`{"case":"MEDIA-TYPE-TEST"}`)
	rawBin := []byte{0x00, 0x01, 0x02, 0x03}
	pdfBytes := []byte("%PDF-1.7 sample")
	pubMsg, err := umaispool.Publish(umaispool.PublishRequest{
		DataDir: senderDir,
		ID:      "mt-roundtrip-1",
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
		AppScopeResolver: func(_ umaispool.Principal, _ string) ([]string, error) {
			return []string{umaispool.DefaultExchangeScope}, nil
		},
		Authorizer: func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			return umaispool.Principal{Subject: "tester"}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// Tampered media_type values MUST invalidate the Ed25519 descriptor signature!
	if _, err := storeRecv.AcceptSignedMessage(pubMsg.ID, umaispool.BytesPayload(prinBytes), []umaispool.AttachmentReader{
		{Name: "raw.bin", MediaType: "application/octet-stream", Reader: bytes.NewReader(rawBin)},
		{Name: "doc.pdf", MediaType: "application/pdf", Reader: bytes.NewReader(pdfBytes)},
	}, pubMsg.Signature); !errors.Is(err, umaispool.ErrInvalidSignature) {
		t.Fatalf("Expected ErrInvalidSignature when absent media_type is tampered, got %v", err)
	}
	if _, err := storeRecv.AcceptSignedMessage(pubMsg.ID, umaispool.BytesPayload(prinBytes), []umaispool.AttachmentReader{
		{Name: "raw.bin", MediaType: "", Reader: bytes.NewReader(rawBin)},
		{Name: "doc.pdf", MediaType: "", Reader: bytes.NewReader(pdfBytes)},
	}, pubMsg.Signature); !errors.Is(err, umaispool.ErrInvalidSignature) {
		t.Fatalf("Expected ErrInvalidSignature when declared media_type is stripped, got %v", err)
	}
	if _, err := storeRecv.AcceptSignedMessage(pubMsg.ID, umaispool.BytesPayload(prinBytes), []umaispool.AttachmentReader{
		{Name: "raw.bin", MediaType: "", Reader: bytes.NewReader(rawBin)},
		{Name: "doc.pdf", MediaType: "text/html", Reader: bytes.NewReader(pdfBytes)},
	}, pubMsg.Signature); !errors.Is(err, umaispool.ErrInvalidSignature) {
		t.Fatalf("Expected ErrInvalidSignature when media_type is swapped to text/html, got %v", err)
	}
	if storeRecv.IsAccepted(pubMsg.ID) {
		t.Fatalf("Tampered media_type requests must never mark message accepted")
	}

	// Valid acceptance with uppercase producer input normalizes to canonical lowercase and verifies signature
	inboxMsg, err := storeRecv.AcceptSignedMessage(pubMsg.ID, umaispool.BytesPayload(prinBytes), []umaispool.AttachmentReader{
		{Name: "raw.bin", MediaType: "", Reader: bytes.NewReader(rawBin)},
		{Name: "doc.pdf", MediaType: "APPLICATION/PDF", Reader: bytes.NewReader(pdfBytes)},
	}, pubMsg.Signature)
	if err != nil {
		t.Fatalf("AcceptSignedMessage valid failed: %v", err)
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

	rawAcceptedJSON, err := os.ReadFile(filepath.Join(absTmpDir, "accepted.ndjson"))
	if err != nil {
		t.Fatalf("ReadFile accepted.ndjson: %v", err)
	}
	if !strings.Contains(string(rawAcceptedJSON), `"accepted_at":`) || !strings.Contains(string(rawAcceptedJSON), `Z"`) {
		t.Fatalf("Expected UTC RFC3339 accepted_at in accepted.ndjson, got:\n%s", string(rawAcceptedJSON))
	}
	recOnDisk, ok := store.GetAcceptedRecord(msgID)
	if !ok || len(recOnDisk.DescriptorRef) != 64 || !recOnDisk.AcceptedAt.Equal(origAcceptedAt) || recOnDisk.AckReceipt != origReceipt {
		t.Fatalf("Unexpected AcceptedRecord: ok=%v rec=%+v", ok, recOnDisk)
	}

	// Phase 2: Ordinary Duplicate Verification
	dupMsg, err := store.AcceptSignedMessage(msgID, umaispool.BytesPayload(origPrin), []umaispool.AttachmentReader{
		{Name: "contract.pdf", MediaType: "application/pdf", Reader: bytes.NewReader(origBytes)},
	}, origSig)
	if err != nil {
		t.Fatalf("Expected nil error on matching duplicate, got %v", err)
	}
	if dupMsg.AckReceipt != origReceipt || !dupMsg.AcceptedAt.Equal(origAcceptedAt) {
		t.Fatalf("Matching duplicate must return original receipt & timestamp")
	}

	if _, err := store.AcceptSignedMessage(msgID, umaispool.BytesPayload(conflictPrin), []umaispool.AttachmentReader{
		{Name: "contract.pdf", MediaType: "application/pdf", Reader: bytes.NewReader(origBytes)},
	}, origSig); !errors.Is(err, umaispool.ErrInvalidSignature) {
		t.Fatalf("Expected ErrInvalidSignature when modified payload reuses old signature, got %v", err)
	}

	if _, err := store.AcceptSignedMessage(msgID, umaispool.BytesPayload(conflictPrin), []umaispool.AttachmentReader{
		{Name: "contract.pdf", MediaType: "application/pdf", Reader: bytes.NewReader(conflictBytes)},
	}, conflictSig); !errors.Is(err, umaispool.ErrConflictingDuplicate) {
		t.Fatalf("Expected ErrConflictingDuplicate on conflicting validly-signed duplicate, got %v", err)
	}
	attPath, _ := store.GetInboxAttachmentPath(msgID, "contract.pdf")
	stillOrig, _ := os.ReadFile(attPath)
	if !bytes.Equal(stillOrig, origBytes) {
		t.Fatalf("Conflicting duplicate modified existing inbox attachment")
	}

	// Phase 3: Deleted-Inbox Duplicate Verification
	dirKey, _ := store.InboxDirKey(msgID)
	if err := store.DeleteInboxMessage(msgID); err != nil {
		t.Fatalf("DeleteInboxMessage: %v", err)
	}

	if _, err := store.AcceptSignedMessage(msgID, umaispool.BytesPayload(conflictPrin), []umaispool.AttachmentReader{
		{Name: "contract.pdf", MediaType: "application/pdf", Reader: bytes.NewReader(conflictBytes)},
	}, conflictSig); !errors.Is(err, umaispool.ErrConflictingDuplicate) {
		t.Fatalf("Expected ErrConflictingDuplicate after inbox deletion, got %v", err)
	}

	dupAfterDelete, err := store.AcceptSignedMessage(msgID, umaispool.BytesPayload(origPrin), []umaispool.AttachmentReader{
		{Name: "contract.pdf", MediaType: "application/pdf", Reader: bytes.NewReader(origBytes)},
	}, origSig)
	if err != nil || dupAfterDelete.AckReceipt != origReceipt {
		t.Fatalf("Expected matching duplicate after inbox deletion to return original receipt: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(absTmpDir, "inbox", dirKey)); !os.IsNotExist(err) {
		t.Fatalf("Duplicate acceptance check must not recreate deleted inbox directory")
	}
}

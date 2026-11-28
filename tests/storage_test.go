package tests

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/umai-protocol/umai/internal/demoapp"
	"github.com/umai-protocol/umai/pkg/umaispool"
)

func signTestDescriptor(t *testing.T, priv []byte, sender, receiver, scope, id string, prin []byte, prinMedia string, attName string, attBody []byte, attMedia string) ([]byte, string) {
	t.Helper()
	p0Sum := sha256.Sum256(prin)
	var mPtr *string
	if prinMedia != "" {
		mPtr = &prinMedia
	}
	parts := []umaispool.PartDescriptor{
		{
			ByteLength: uint64(len(prin)),
			MediaType:  mPtr,
			SHA256:     &p0Sum,
		},
	}
	total := uint64(len(prin))
	if attName != "" {
		aSum := sha256.Sum256(attBody)
		nameCopy := attName
		var amPtr *string
		if attMedia != "" {
			amPtr = &attMedia
		}
		parts = append(parts, umaispool.PartDescriptor{
			ByteLength:  uint64(len(attBody)),
			DisplayName: &nameCopy,
			MediaType:   amPtr,
			SHA256:      &aSum,
		})
		total += uint64(len(attBody))
	}
	desc := umaispool.Descriptor{
		Version:           umaispool.DescriptorVersionV1,
		SenderID:          sender,
		ReceiverID:        receiver,
		ExchangeScope:     scope,
		MessageID:         id,
		TotalContentBytes: total,
		Parts:             parts,
	}
	descBytes, err := umaispool.EncodeDescriptor(desc)
	if err != nil {
		t.Fatalf("EncodeDescriptor: %v", err)
	}
	sigHex, err := umaispool.SignDescriptor(priv, descBytes)
	if err != nil {
		t.Fatalf("SignDescriptor: %v", err)
	}
	return descBytes, sigHex
}

func TestStorage_DocumentLifecycle(t *testing.T) {
	tmpDir := t.TempDir()
	docs, err := demoapp.NewDocStore(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("Failed to init DocStore: %v", err)
	}

	content := []byte("Hello, UMAI world! Binary document test.")
	docInfo, err := docs.SaveDocument("test_doc.txt", bytes.NewReader(content))
	if err != nil {
		t.Fatalf("Failed to save document: %v", err)
	}

	if docInfo.Name != "test_doc.txt" {
		t.Errorf("Expected filename test_doc.txt, got %s", docInfo.Name)
	}
	if docInfo.Size != int64(len(content)) {
		t.Errorf("Expected size %d, got %d", len(content), docInfo.Size)
	}

	hasher := sha256.New()
	hasher.Write(content)
	expectedHash := hex.EncodeToString(hasher.Sum(nil))
	if docInfo.SHA256 != expectedHash {
		t.Errorf("Hash mismatch: expected %s, got %s", expectedHash, docInfo.SHA256)
	}

	path, err := docs.GetDocumentPath("test_doc.txt")
	if err != nil {
		t.Fatalf("Failed to get doc path: %v", err)
	}
	readBytes, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(readBytes, content) {
		t.Fatalf("File content read from path differs from saved content")
	}

	_, err = docs.SaveDocument("../../../etc/passwd", bytes.NewReader(content))
	if err == nil {
		p, err := docs.GetDocumentPath("passwd")
		if err == nil && !filepath.HasPrefix(p, filepath.Join(tmpDir, "docs")) {
			t.Errorf("Path escaped docsDir: %s", p)
		}
	}

	_, err = docs.GetDocumentPath("../../outside.txt")
	if err == nil {
		t.Errorf("Expected error on directory traversal query")
	}

	if err := docs.DeleteDocument("test_doc.txt"); err != nil {
		t.Fatalf("Failed to delete document: %v", err)
	}

	_, err = docs.GetDocumentPath("test_doc.txt")
	if err == nil {
		t.Errorf("Expected error retrieving deleted document")
	}
}

func TestStorage_ImmutabilityAndSnapshots(t *testing.T) {
	tmpDir := t.TempDir()
	_, privA := demoapp.DeriveDemoKeyPair("app-a")
	pubB, _ := demoapp.DeriveDemoKeyPair("app-b")
	store, err := umaispool.NewStorage(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("Init storage: %v", err)
	}
	_ = store.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})
	docs, err := demoapp.NewDocStore(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("Init DocStore: %v", err)
	}

	initialContent := []byte("Original document v1")
	_, err = docs.SaveDocument("spec.pdf", bytes.NewReader(initialContent))
	if err != nil {
		t.Fatalf("Save document: %v", err)
	}

	docPath, err := docs.GetDocumentPath("spec.pdf")
	if err != nil {
		t.Fatalf("GetDocumentPath: %v", err)
	}
	docFile, err := os.Open(docPath)
	if err != nil {
		t.Fatalf("Open doc: %v", err)
	}
	prinBytes := []byte("principal-binary-header-\x00\xff")
	msg, err := store.CreateOutboxMessage(umaispool.BytesPayload(prinBytes), []umaispool.AttachmentReader{
		{Name: "spec.pdf", Reader: docFile},
	})
	_ = docFile.Close()
	if err != nil {
		t.Fatalf("Create outbox message: %v", err)
	}

	if len(msg.Attachments) != 1 {
		t.Fatalf("Expected 1 attachment, got %d", len(msg.Attachments))
	}
	attPath, err := store.GetOutboxAttachmentPath(msg.ID, "spec.pdf")
	if err != nil {
		t.Fatalf("Get attachment path: %v", err)
	}

	modifiedContent := []byte("Tampered / Modified document v2 !!!")
	_, err = docs.SaveDocument("spec.pdf", bytes.NewReader(modifiedContent))
	if err != nil {
		t.Fatalf("Overwrite document: %v", err)
	}

	snapshotData, err := os.ReadFile(attPath)
	if err != nil {
		t.Fatalf("Read snapshot file: %v", err)
	}
	if !bytes.Equal(snapshotData, initialContent) {
		t.Errorf("Immutability violation! Outbox snapshot was modified when original file changed")
	}

	_ = docs.DeleteDocument("spec.pdf")

	snapshotDataAfterDelete, err := os.ReadFile(attPath)
	if err != nil || !bytes.Equal(snapshotDataAfterDelete, initialContent) {
		t.Errorf("Immutability violation! Outbox snapshot lost when original doc deleted")
	}
	gotPrin, err := store.ReadOutboxPrincipal(msg.ID)
	if err != nil || !bytes.Equal(gotPrin, prinBytes) {
		t.Errorf("Principal snapshot lost or modified")
	}
}

func TestStorage_ServerRestartPersistence(t *testing.T) {
	tmpDir := t.TempDir()
	_, privA := demoapp.DeriveDemoKeyPair("app-a")
	pubB, privB := demoapp.DeriveDemoKeyPair("app-b")

	store1, err := umaispool.NewStorage(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("Init storage 1: %v", err)
	}
	_ = store1.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})

	msg, err := store1.CreateOutboxMessage(umaispool.BytesPayload([]byte("outbox-principal")), []umaispool.AttachmentReader{
		{Name: "doc.txt", Reader: bytes.NewReader([]byte("persisted"))},
	})
	if err != nil {
		t.Fatalf("Create outbox message: %v", err)
	}

	inPrin := []byte{0x00, 0xff, 0x42}
	inAtt := []byte{0x01, 0x02, 0x03, 0x04}
	_, inSig := signTestDescriptor(t, privB, "app-b", "app-a", umaispool.DefaultExchangeScope, "msg-incoming-42", inPrin, "", "data.bin", inAtt, "")
	_, err = store1.AcceptSignedMessage("msg-incoming-42", umaispool.BytesPayload(inPrin), []umaispool.AttachmentReader{
		{Name: "data.bin", Reader: bytes.NewReader(inAtt)},
	}, inSig)
	if err != nil {
		t.Fatalf("Accept message: %v", err)
	}

	store2, err := umaispool.NewStorage(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("Init storage 2 (restart): %v", err)
	}
	_ = store2.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})

	outboxMsgs, err := store2.ListOutbox()
	if err != nil || len(outboxMsgs) != 1 || outboxMsgs[0].ID != msg.ID {
		t.Errorf("Pending outbox message not recovered after restart")
	}

	if !store2.IsAccepted("msg-incoming-42") {
		t.Errorf("Accepted message ID msg-incoming-42 not recovered after restart")
	}

	inboxMsg, err := store2.GetInboxMessage("msg-incoming-42")
	if err != nil {
		t.Fatalf("Get inbox message after restart: %v", err)
	}
	if len(inboxMsg.Attachments) != 1 {
		t.Fatalf("Inbox attachments lost after restart")
	}
	gotPrin, err := store2.ReadInboxPrincipal("msg-incoming-42")
	if err != nil || !bytes.Equal(gotPrin, inPrin) {
		t.Fatalf("Inbox binary principal lost after restart: got %x, want %x", gotPrin, inPrin)
	}
}

func TestStorage_CrashRecoveryAndFailClosedAck(t *testing.T) {
	tmpDir := t.TempDir()
	_, privA := demoapp.DeriveDemoKeyPair("app-a")
	pubB, privB := demoapp.DeriveDemoKeyPair("app-b")
	store1, err := umaispool.NewStorage(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("Init storage 1: %v", err)
	}
	_ = store1.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})

	_, crashSig := signTestDescriptor(t, privB, "app-b", "app-a", umaispool.DefaultExchangeScope, "msg-crash-99", nil, "", "", nil, "")
	_, err = store1.AcceptSignedMessage("msg-crash-99", umaispool.EmptyPayload(), nil, crashSig)
	if err != nil {
		t.Fatalf("AcceptSignedMessage: %v", err)
	}

	// Simulate a crash where accepted.json was lost while inbox/ snapshot exists, plus .staging/ orphan
	_ = os.Remove(filepath.Join(tmpDir, "accepted.json"))
	orphanTmp := filepath.Join(tmpDir, ".staging", "inbox-msg-orphan-12345")
	_ = os.MkdirAll(orphanTmp, 0700)

	store2, err := umaispool.NewStorage(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("Init storage 2: %v", err)
	}
	if err := store2.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	}); err != nil {
		t.Fatalf("SetSigningConfig: %v", err)
	}
	if _, err := os.Stat(orphanTmp); !os.IsNotExist(err) {
		t.Errorf("Expected orphaned .staging directory to be purged on startup")
	}
	if !store2.IsAccepted("msg-crash-99") {
		t.Errorf("Expected msg-crash-99 to be reconciled from inbox/ into acceptedRecords on startup")
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "accepted.json")); err != nil {
		t.Errorf("Expected accepted.json to be persisted after startup reconciliation: %v", err)
	}

	// Verify fail-closed AcknowledgeMessagesVerified when receipt is invalid

	outMsg, err := store2.CreateOutboxMessage(umaispool.BytesPayload([]byte("hello")), nil)
	if err != nil {
		t.Fatalf("CreateOutboxMessage: %v", err)
	}

	outDirKey, err := store2.OutboxDirKey(outMsg.ID)
	if err != nil {
		t.Fatalf("OutboxDirKey: %v", err)
	}
	if err := store2.AcknowledgeMessagesVerified([]string{outMsg.ID}, map[string]string{outMsg.ID: "deadbeef"}); err == nil {
		t.Errorf("Expected fail-closed error when ACK receipt is invalid")
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "outbox", outDirKey)); err != nil {
		t.Errorf("Outbox directory must NOT be deleted when AcknowledgeMessagesVerified fails closed")
	}

	docs2, err := demoapp.NewDocStore(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("NewDocStore: %v", err)
	}
	if _, err := docs2.SaveDocument("contract.tmp-final.txt", bytes.NewReader([]byte("important contract"))); err != nil {
		t.Fatalf("SaveDocument(contract.tmp-final.txt): %v", err)
	}
	_, sigTmp1 := signTestDescriptor(t, privB, "app-b", "app-a", umaispool.DefaultExchangeScope, ".tmp-1", nil, "", "", nil, "")
	if _, err := store2.AcceptSignedMessage(".tmp-1", umaispool.EmptyPayload(), nil, sigTmp1); err != nil {
		t.Fatalf("AcceptSignedMessage(.tmp-1): %v", err)
	}
	_, sigTmp2 := signTestDescriptor(t, privB, "app-b", "app-a", umaispool.DefaultExchangeScope, "legit.tmp-message", nil, "", "", nil, "")
	if _, err := store2.AcceptSignedMessage("legit.tmp-message", umaispool.EmptyPayload(), nil, sigTmp2); err != nil {
		t.Fatalf("AcceptSignedMessage(legit.tmp-message): %v", err)
	}

	_, err = store2.AcceptSignedMessage("msg-dup-collision", umaispool.EmptyPayload(), []umaispool.AttachmentReader{
		{Name: "Invoice.txt", Reader: bytes.NewReader([]byte("first"))},
		{Name: "Invoice.txt", Reader: bytes.NewReader([]byte("second"))},
	}, "00")
	if err == nil {
		t.Errorf("Expected identical attachment filenames to be rejected")
	}

	store3, err := umaispool.NewStorage(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("Init storage 3: %v", err)
	}
	_ = store3.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})
	docs3, err := demoapp.NewDocStore(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("Init docs 3: %v", err)
	}
	if _, err := docs3.GetDocumentPath("contract.tmp-final.txt"); err != nil {
		t.Errorf("Expected contract.tmp-final.txt to survive restart, got: %v", err)
	}
	if _, err := store3.GetInboxMessage(".tmp-1"); err != nil {
		t.Errorf("Expected .tmp-1 in inbox to survive restart, got: %v", err)
	}
	if _, err := store3.GetInboxMessage("legit.tmp-message"); err != nil {
		t.Errorf("Expected legit.tmp-message in inbox to survive restart, got: %v", err)
	}
}

func TestStorage_IndexWriteFailure_CommitRecovery_And_HotFolderDeletion(t *testing.T) {
	tmpDir := t.TempDir()
	pubA, privA := demoapp.DeriveDemoKeyPair("app-a")
	_, privB := demoapp.DeriveDemoKeyPair("app-b")

	store, err := umaispool.NewStorage(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	if err := store.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	}); err != nil {
		t.Fatalf("SetSigningConfig: %v", err)
	}

	msgID := "msg-idx-atomic-1"
	prinBytes := []byte(`{"doc":"atomic-index"}`)
	attBytes := []byte("attachment payload")
	_, sigHex := signTestDescriptor(t, privA, "app-a", "app-b", umaispool.DefaultExchangeScope, msgID, prinBytes, "application/json", "doc.bin", attBytes, "")

	// 1. Obstruct accepted.json with a non-empty directory so atomic rename fails
	acceptedPath := filepath.Join(tmpDir, "accepted.json")
	_ = os.Remove(acceptedPath)
	if err := os.MkdirAll(filepath.Join(acceptedPath, "blocker"), 0700); err != nil {
		t.Fatalf("MkdirAll blocker: %v", err)
	}

	_, err = store.AcceptSignedMessage(msgID, umaispool.BytesPayload(prinBytes).WithMediaType("application/json"), []umaispool.AttachmentReader{
		{Name: "doc.bin", Reader: bytes.NewReader(attBytes)},
	}, sigHex)
	if err == nil {
		t.Fatalf("Expected AcceptSignedMessage to fail when accepted.json cannot be written")
	}
	if store.IsAccepted(msgID) {
		t.Fatalf("IsAccepted must be false when accepted.json commit failed")
	}
	inboxEntries, _ := os.ReadDir(filepath.Join(tmpDir, "inbox"))
	if len(inboxEntries) != 0 {
		t.Fatalf("Expected 0 directories in inbox/ after failed accepted.json write, got %d", len(inboxEntries))
	}

	_ = os.RemoveAll(acceptedPath)
	storeRestarted, err := umaispool.NewStorage(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("Restart NewStorage: %v", err)
	}
	_ = storeRestarted.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})
	if storeRestarted.IsAccepted(msgID) {
		t.Fatalf("After restart following failed commit, IsAccepted(%s) must remain false", msgID)
	}

	// 2. Retry acceptance now that accepted.json is writable
	acceptedMsg, err := storeRestarted.AcceptSignedMessage(msgID, umaispool.BytesPayload(prinBytes).WithMediaType("application/json"), []umaispool.AttachmentReader{
		{Name: "doc.bin", Reader: bytes.NewReader(attBytes)},
	}, sigHex)
	if err != nil {
		t.Fatalf("Retry AcceptSignedMessage failed: %v", err)
	}
	if acceptedMsg.AckReceipt == "" {
		t.Fatalf("Expected non-empty signed AckReceipt")
	}

	// 3. Delete inbox directory (hot-folder consumption), restart, and verify acceptance record & receipt survive
	if err := storeRestarted.DeleteInboxMessage(msgID); err != nil {
		t.Fatalf("DeleteInboxMessage: %v", err)
	}
	storeAfterConsume, err := umaispool.NewStorage(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("Restart after hot-folder deletion: %v", err)
	}
	_ = storeAfterConsume.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})
	if !storeAfterConsume.IsAccepted(msgID) {
		t.Fatalf("Expected IsAccepted(%s) == true after inbox deletion", msgID)
	}
	if gotRec := storeAfterConsume.ListAcceptedReceipts()[msgID]; gotRec != acceptedMsg.AckReceipt {
		t.Fatalf("Expected preserved AckReceipt %q after inbox deletion, got %q", acceptedMsg.AckReceipt, gotRec)
	}

	dupMsg, err := storeAfterConsume.AcceptSignedMessage(msgID, umaispool.BytesPayload(prinBytes).WithMediaType("application/json"), []umaispool.AttachmentReader{
		{Name: "doc.bin", Reader: bytes.NewReader(attBytes)},
	}, sigHex)
	if err != nil || dupMsg.AckReceipt != acceptedMsg.AckReceipt {
		t.Fatalf("Expected duplicate signed PUT after inbox deletion to return stored receipt, got err=%v", err)
	}
	if dupMsg.AcceptedAt == nil || acceptedMsg.AcceptedAt == nil || !dupMsg.AcceptedAt.Equal(*acceptedMsg.AcceptedAt) {
		t.Fatalf("Expected duplicate PUT to preserve original AcceptedAt (%v), got %v", acceptedMsg.AcceptedAt, dupMsg.AcceptedAt)
	}
	if _, err := storeAfterConsume.AcceptSignedMessage(msgID, umaispool.BytesPayload(prinBytes).WithMediaType("application/json"), nil, "deadbeef"); err == nil {
		t.Fatalf("Expected forged signature on already-archived message ID to be rejected")
	}

	// 4. Simulate crash between accepted.json commit and final rename from .committing/ into inbox/
	crashID := "msg-crash-after-index"
	crashKey := umaispool.ScopedKey{
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: umaispool.DefaultExchangeScope,
		MessageID:     crashID,
	}
	crashDirKey, _ := umaispool.ScopedStorageDirKey(crashKey)
	commPath := filepath.Join(tmpDir, ".committing", crashDirKey)
	_ = os.MkdirAll(filepath.Join(commPath, "parts"), 0700)
	crashDescBytes, _ := signTestDescriptor(t, privA, "app-a", "app-b", umaispool.DefaultExchangeScope, crashID, nil, "", "", nil, "")
	crashRef, _ := umaispool.ComputeDescriptorRef(crashDescBytes)
	crashRefHex := hex.EncodeToString(crashRef[:])
	crashAcceptedAt := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)

	_ = os.WriteFile(filepath.Join(commPath, "parts", "part-0000.bin"), nil, 0600)
	_ = os.WriteFile(filepath.Join(commPath, "descriptor.cbor"), crashDescBytes, 0600)
	metaRaw, _ := json.Marshal(map[string]any{
		"spool_format":   2,
		"descriptor_ref": crashRefHex,
		"accepted_at":    crashAcceptedAt,
		"ack_receipt":    "rec-crash-1",
	})
	_ = os.WriteFile(filepath.Join(commPath, "meta.json"), metaRaw, 0600)

	existingRec, _ := storeAfterConsume.GetAcceptedRecord(msgID)
	consolidatedBytes, _ := json.Marshal(map[string]umaispool.AcceptedRecord{
		existingRec.ScopedKey().CanonicalString(): existingRec,
		crashKey.CanonicalString(): {
			SenderID:      crashKey.SenderID,
			ReceiverID:    crashKey.ReceiverID,
			ExchangeScope: crashKey.ExchangeScope,
			MessageID:     crashKey.MessageID,
			DescriptorRef: crashRefHex,
			AcceptedAt:    crashAcceptedAt,
			AckReceipt:    "rec-crash-1",
		},
	})
	_ = os.WriteFile(filepath.Join(tmpDir, "accepted.json"), consolidatedBytes, 0600)

	storeRecovered, err := umaispool.NewStorage(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("Restart for .committing recovery: %v", err)
	}
	_ = storeRecovered.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})
	if !storeRecovered.IsAccepted(crashID) {
		t.Fatalf("Expected %s to remain accepted", crashID)
	}
	if _, err := storeRecovered.GetInboxMessage(crashID); err != nil {
		t.Fatalf("Expected %s in .committing/ to be promoted to inbox/ on startup, got: %v", crashID, err)
	}
	if got := storeRecovered.ListAcceptedReceipts()[crashID]; got != "rec-crash-1" {
		t.Fatalf("Expected preserved receipt rec-crash-1 after .committing recovery, got %q", got)
	}
}

func TestStorage_FailedDataDirSync_KeepsMessageUnconfirmedAndOutOfInbox(t *testing.T) {
	tmpDir := t.TempDir()
	absTmpDir, err := filepath.Abs(tmpDir)
	if err != nil {
		t.Fatalf("filepath.Abs: %v", err)
	}
	pubA, privA := demoapp.DeriveDemoKeyPair("app-a")
	pubB, privB := demoapp.DeriveDemoKeyPair("app-b")

	store, err := umaispool.NewStorage(absTmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	_ = store.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})

	msgID := "msg-sync-fault-1"
	prinBytes := []byte("durability-flush-principal")
	attBytes := []byte("important binary content")
	descBytes, sigHex := signTestDescriptor(t, privA, "app-a", "app-b", umaispool.DefaultExchangeScope, msgID, prinBytes, "", "evidence.bin", attBytes, "")
	expectedRef, _ := umaispool.ComputeDescriptorRef(descBytes)

	store.SetSyncDirForTesting(func(dirPath string) error {
		if dirPath == absTmpDir {
			return errors.New("injected dataDir fsync error")
		}
		return nil
	})

	_, err = store.AcceptSignedMessage(msgID, umaispool.BytesPayload(prinBytes), []umaispool.AttachmentReader{
		{Name: "evidence.bin", Reader: bytes.NewReader(attBytes)},
	}, sigHex)
	if err == nil {
		t.Fatalf("Expected AcceptSignedMessage to fail when dataDir synchronization fails")
	}

	inboxEntries, err := os.ReadDir(filepath.Join(absTmpDir, "inbox"))
	if err != nil || len(inboxEntries) != 0 {
		t.Fatalf("Expected 0 visible inbox/ directories after failed dataDir sync, got %d (err=%v)", len(inboxEntries), err)
	}
	dirKey, _ := store.InboxDirKey(msgID)
	if _, err := os.Stat(filepath.Join(absTmpDir, ".committing", dirKey, "descriptor.cbor")); err != nil {
		t.Fatalf("Expected recovery copy to remain preserved in .committing/%s, got: %v", dirKey, err)
	}

	if store.IsAccepted(msgID) {
		t.Fatalf("IsAccepted(%s) must remain false while dataDir sync is unresolved", msgID)
	}
	if _, err := store.GetInboxMessage(msgID); !errors.Is(err, umaispool.ErrNotFound) {
		t.Fatalf("GetInboxMessage(%s) must return ErrNotFound while unconfirmed, got: %v", msgID, err)
	}
	if _, err := store.GetAcceptance([]string{msgID}); err == nil {
		t.Fatalf("GetAcceptance([%s]) must fail while dataDir sync failure remains active", msgID)
	}

	if _, err := store.AcceptSignedMessage(msgID, umaispool.BytesPayload(prinBytes), nil, "deadbeef"); !errors.Is(err, umaispool.ErrInvalidSignature) {
		t.Fatalf("Expected ErrInvalidSignature on forged duplicate PUT during pending commit, got: %v", err)
	}

	store.SetSyncDirForTesting(nil)
	accMap, err := store.GetAcceptance([]string{msgID})
	if err != nil {
		t.Fatalf("Expected GetAcceptance to finalize pending commit once syncDir succeeds, got: %v", err)
	}
	status := accMap[msgID]
	if !status.Accepted || status.AckReceipt == "" {
		t.Fatalf("Expected confirmed acceptance with non-empty receipt after finalization, got: %+v", status)
	}
	if err := umaispool.VerifyDescriptorReceipt(pubB, expectedRef, status.AckReceipt); err != nil {
		t.Fatalf("Expected valid Ed25519 DescriptorReceipt after finalization: %v", err)
	}
	if !store.IsAccepted(msgID) {
		t.Fatalf("Expected IsAccepted(%s) == true after finalization", msgID)
	}
}

func TestStorage_CaseInsensitiveIDCollisions_And_WindowsProblematicIDs(t *testing.T) {
	tmpDir := t.TempDir()
	pubA, privA := demoapp.DeriveDemoKeyPair("app-a")
	_, privB := demoapp.DeriveDemoKeyPair("app-b")

	store, err := umaispool.NewStorage(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	_ = store.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})

	cases := []struct {
		id      string
		content []byte
	}{
		{id: "CaseID", content: []byte("UPPER-CASE-MESSAGE")},
		{id: "caseid", content: []byte("lower-case-message")},
		{id: "con", content: []byte("windows-reserved-con")},
		{id: "nul", content: []byte("windows-reserved-nul")},
		{id: "trailing.", content: []byte("windows-trailing-dot")},
	}

	for _, tc := range cases {
		prin := []byte(tc.id)
		_, sig := signTestDescriptor(t, privA, "app-a", "app-b", umaispool.DefaultExchangeScope, tc.id, prin, "", "body.bin", tc.content, "")
		if _, err := store.AcceptSignedMessage(tc.id, umaispool.BytesPayload(prin), []umaispool.AttachmentReader{
			{Name: "body.bin", Reader: bytes.NewReader(tc.content)},
		}, sig); err != nil {
			t.Fatalf("AcceptSignedMessage(%s) failed: %v", tc.id, err)
		}
	}

	restarted, err := umaispool.NewStorage(tmpDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("Restart NewStorage: %v", err)
	}
	_ = restarted.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})
	for _, tc := range cases {
		msg, err := restarted.GetInboxMessage(tc.id)
		if err != nil {
			t.Fatalf("GetInboxMessage(%q) failed: %v", tc.id, err)
		}
		if msg.ID != tc.id {
			t.Fatalf("Expected exact ID %q, got %q", tc.id, msg.ID)
		}
		attPath, err := restarted.GetInboxAttachmentPath(tc.id, "body.bin")
		if err != nil {
			t.Fatalf("GetInboxAttachmentPath(%q) failed: %v", tc.id, err)
		}
		gotBytes, err := os.ReadFile(attPath)
		if err != nil || !bytes.Equal(gotBytes, tc.content) {
			t.Fatalf("Message %q attachment overwritten or corrupted: got %q, want %q", tc.id, string(gotBytes), string(tc.content))
		}
	}

	batchRes, err := restarted.GetAcceptance([]string{"CaseID", "caseid", "unaccepted-id-1"})
	if err != nil {
		t.Fatalf("GetAcceptance failed: %v", err)
	}
	if !batchRes["CaseID"].Accepted || batchRes["CaseID"].AckReceipt == "" {
		t.Errorf("Expected CaseID to be accepted with non-empty AckReceipt, got %+v", batchRes["CaseID"])
	}
	if !batchRes["caseid"].Accepted || batchRes["caseid"].AckReceipt == "" {
		t.Errorf("Expected caseid to be accepted with non-empty AckReceipt, got %+v", batchRes["caseid"])
	}
	if batchRes["CaseID"].AckReceipt == batchRes["caseid"].AckReceipt {
		t.Errorf("Distinct messages CaseID and caseid must have distinct AckReceipts")
	}
	if uStatus, exists := batchRes["unaccepted-id-1"]; !exists || uStatus.Accepted || uStatus.AckReceipt != "" {
		t.Errorf("Expected explicit {Accepted: false} for unaccepted-id-1, got exists=%v status=%+v", exists, uStatus)
	}

	if _, err := restarted.GetAcceptance([]string{"../bad"}); err == nil {
		t.Errorf("Expected GetAcceptance to reject invalid message ID")
	}
	tooMany := make([]string, umaispool.MaxBatchIDs+1)
	for i := range tooMany {
		tooMany[i] = "msg-ok"
	}
	if _, err := restarted.GetAcceptance(tooMany); err == nil {
		t.Errorf("Expected GetAcceptance to reject batch exceeding MaxBatchIDs")
	}
}

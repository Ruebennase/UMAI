package tests

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"os"
	"testing"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

// TestMandatory_LostACKVerification verifies end-to-end lost-ACK reconciliation:
//
// 1. A publishes an immutable byte message + attachment to outbox.
// 2. B accepts and commits the message durably.
// 3. Deliberately suppress B's first ACK.
// 4. A retains the message in its outbox.
// 5. On the next synchronisation, A offers the same message again.
// 6. B recognises the previously accepted message without requesting another PUT.
// 7. B emits a repeat ACK with its stored receipt.
// 8. A verifies the ACK and retires the message from its outbox.
// 9. Verify that B accepted the message at most once.
func TestMandatory_LostACKVerification(t *testing.T) {
	appA := setupApp(t, "app-a", "http://127.0.0.1:8082")
	appB := setupApp(t, "app-b", "http://127.0.0.1:8081")

	fileContent := []byte("Contract terms: UMAI 0.2 repeated-ACK test verification")
	if _, err := appA.Server.Docs().SaveDocument("contract.pdf", bytes.NewReader(fileContent)); err != nil {
		t.Fatalf("Step 1 failed: could not save document on A: %v", err)
	}

	payloadBytes, err := umaispool.MarshalJSONBytes(map[string]string{"type": "contract", "title": "Agreement v1"})
	if err != nil {
		t.Fatalf("MarshalJSONBytes: %v", err)
	}
	msgA, err := appA.Server.CreateOutboxFromDocs(
		umaispool.BytesPayload(payloadBytes).WithMediaType("application/json"),
		[]string{"contract.pdf"},
	)
	if err != nil {
		t.Fatalf("Step 1 failed: could not create outbox message on A: %v", err)
	}

	outboxBefore, _ := appA.Server.Storage().ListOutbox()
	if len(outboxBefore) != 1 || outboxBefore[0].ID != msgA.ID {
		t.Fatalf("Step 1 failed: expected 1 message in A's outbox, found %d", len(outboxBefore))
	}

	attPath, _ := appA.Server.Storage().GetOutboxAttachmentPath(msgA.ID, "contract.pdf")
	fileData, _ := os.ReadFile(attPath)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("id", msgA.ID)
	_ = mw.WriteField("payload", string(payloadBytes))
	_ = mw.WriteField("payload_media_type", "application/json")
	_ = mw.WriteField("signature", msgA.Signature)
	_ = mw.WriteField("attachment_meta", `[{"name":"contract.pdf"}]`)
	part, _ := mw.CreateFormFile("attachments", "contract.pdf")
	_, _ = part.Write(fileData)
	_ = mw.Close()

	req, err := authenticatedRequest("POST", "/api/inbox", appB.SessionID, &buf, mw.FormDataContentType())
	if err != nil {
		t.Fatalf("Step 2 failed: create request: %v", err)
	}
	res := appB.Do(req)
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		t.Fatalf("Step 2 failed: B returned status %v", res.Status)
	}

	if !appB.Server.Storage().IsAccepted(msgA.ID) {
		t.Fatalf("Step 2 failed: B did not record message ID as accepted")
	}

	outboxAAfterSuppress, _ := appA.Server.Storage().ListOutbox()
	if len(outboxAAfterSuppress) != 1 || outboxAAfterSuppress[0].ID != msgA.ID {
		t.Fatalf("Step 4 failed: A should still retain message %s in its outbox", msgA.ID)
	}

	lookup, err := appB.Server.Storage().CheckOffer(msgA.DescriptorBytes)
	if err != nil || !lookup.Accepted {
		t.Fatalf("Step 6 failed: B failed to recognize offered descriptor for %s (err=%v)", msgA.ID, err)
	}

	storedReceipts := appB.Server.Storage().ListAcceptedReceipts()
	var ackBuf bytes.Buffer
	_ = json.NewEncoder(&ackBuf).Encode(map[string]any{
		"ids":      []string{msgA.ID},
		"receipts": storedReceipts,
	})

	ackReq, err := authenticatedRequest("POST", "/api/outbox/ack", appA.SessionID, &ackBuf, "application/json")
	if err != nil {
		t.Fatalf("Step 8 failed: create ack request to A: %v", err)
	}
	ackRes := appA.Do(ackReq)
	defer ackRes.Body.Close()

	if ackRes.StatusCode != http.StatusOK {
		t.Fatalf("Step 8 failed: A returned status %v on ack", ackRes.Status)
	}

	outboxAFinal, _ := appA.Server.Storage().ListOutbox()
	if len(outboxAFinal) != 0 {
		t.Fatalf("Step 8 failed: A should have removed message from outbox after ACK, still has %d", len(outboxAFinal))
	}

	inboxBList, err := appB.Server.Storage().ListInbox()
	if err != nil {
		t.Fatalf("Step 9 failed: could not list B inbox: %v", err)
	}
	countInB := 0
	for _, m := range inboxBList {
		if m.ID == msgA.ID {
			countInB++
		}
	}
	if countInB != 1 {
		t.Fatalf("Step 9 failed: message %s was imported %d times on B, expected exactly 1", msgA.ID, countInB)
	}
}

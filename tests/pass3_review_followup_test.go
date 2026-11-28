package tests

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umai-protocol/umai/internal/demoapp"
	"github.com/umai-protocol/umai/pkg/umaispool"
)

// -----------------------------------------------------------------------------
// Follow-up Point 1: Stalled owner evicted after OwnerIdleTimeout cannot silently write late chunks
// -----------------------------------------------------------------------------

func TestReviewFollowup_1_ExpiredChunkLeaseCannotBeRevivedWithoutFreshGET(t *testing.T) {
	sink := newCustomRecSink(false, 0)
	coord := umaispool.NewAttemptCoordinator(umaispool.CoordinatorConfig{
		Sink:             sink,
		OwnerIdleTimeout: 40 * time.Millisecond,
		AttemptTTL:       5 * time.Second,
	})

	body := bytes.Repeat([]byte("EXPIRED-LEASE-CHECK!"), 2048) // 40 KiB
	sha := sha256.Sum256(body)
	desc := umaispool.Descriptor{
		Version:           1,
		SenderID:          "app-a",
		ReceiverID:        "app-b",
		ExchangeScope:     "user:alice",
		MessageID:         "expired-lease-001",
		TotalContentBytes: uint64(len(body)),
		Parts:             []umaispool.PartDescriptor{{ByteLength: uint64(len(body)), SHA256: &sha}},
	}
	rawDesc, _ := umaispool.EncodeDescriptor(desc)
	descRef, _ := umaispool.ComputeDescriptorRef(rawDesc)

	sess1 := coord.AllocateSessionID()
	chunkSize := uint64(32 * 1024) // 2 chunks
	ma, grant1, _, err := coord.AcquireOrResumeOffer(sess1, rawDesc, desc, descRef, chunkSize, chunkSize, 1)
	if err != nil || grant1 == nil || grant1.StartChunkIdx != 0 {
		t.Fatalf("AcquireOrResumeOffer: grant=%+v err=%v", grant1, err)
	}
	if _, _, err := coord.RecordPut(ma, sess1, umaispool.PutFrame{
		DescriptorRef:   descRef,
		AttemptID:       grant1.AttemptID,
		TotalChunks:     grant1.TotalChunks,
		ObjectSignature: make([]byte, ed25519.SignatureSize),
	}, func(umaispool.SinkAttempt, string) error { return nil }); err != nil {
		t.Fatalf("RecordPut: %v", err)
	}

	// Let sess1 stall past OwnerIdleTimeout BEFORE chunk 0 begins streaming, and run SweepExpired()
	// so idle ownership is revoked while chunk 0 remains incomplete!
	time.Sleep(60 * time.Millisecond)
	coord.SweepExpired()

	_, len0, _ := umaispool.ExpectedChunkRange(desc.TotalContentBytes, chunkSize, 0)
	if _, _, _, err := coord.WriteAndAdvanceChunk(ma, sess1, umaispool.ChunkHeader{
		DescriptorRef: descRef,
		AttemptID:     grant1.AttemptID,
		ChunkIndex:    0,
		ChunkByteLen:  len0,
	}, bytes.NewReader(body[:len0]), 1); !errors.Is(err, umaispool.ErrWireProtocol) {
		t.Fatalf("expected ErrWireProtocol when chunk arrives after idle eviction without fresh GET, got %v", err)
	}
	if sink.writeChunkCalls.Load() != 0 {
		t.Fatalf("evicted owner chunk MUST NOT reach SinkAttempt.WriteChunk (calls=%d)", sink.writeChunkCalls.Load())
	}

	// Even WITHOUT calling SweepExpired() first, a chunk arriving past OwnerIdleTimeout must fail closed!
	_, grantFresh, _, err := coord.AcquireOrResumeOffer(sess1, rawDesc, desc, descRef, chunkSize, chunkSize, 1)
	if err != nil || grantFresh == nil || grantFresh.StartChunkIdx != 0 {
		t.Fatalf("fresh GET after eviction failed: grant=%+v err=%v", grantFresh, err)
	}
	time.Sleep(60 * time.Millisecond) // Stall past OwnerIdleTimeout without SweepExpired()!
	if _, _, _, err := coord.WriteAndAdvanceChunk(ma, sess1, umaispool.ChunkHeader{
		DescriptorRef: descRef,
		AttemptID:     grantFresh.AttemptID,
		ChunkIndex:    0,
		ChunkByteLen:  len0,
	}, bytes.NewReader(body[:len0]), 1); !errors.Is(err, umaispool.ErrWireProtocol) {
		t.Fatalf("expected ErrWireProtocol when chunk arrives past OwnerIdleTimeout before sweep, got %v", err)
	}
	if sink.writeChunkCalls.Load() != 0 {
		t.Fatalf("stalled owner chunk MUST NOT reach SinkAttempt.WriteChunk (calls=%d)", sink.writeChunkCalls.Load())
	}

	// A second session (sess2) evicts the stalled owner and completes both chunks cleanly!
	sess2 := coord.AllocateSessionID()
	_, grantOK, _, err := coord.AcquireOrResumeOffer(sess2, rawDesc, desc, descRef, chunkSize, chunkSize, 2)
	if err != nil || grantOK == nil || grantOK.StartChunkIdx != 0 || grantOK.ChunkCount != 2 {
		t.Fatalf("sess2 resume after stalled owner failed: grant=%+v err=%v", grantOK, err)
	}
	if _, _, _, err := coord.WriteAndAdvanceChunk(ma, sess2, umaispool.ChunkHeader{
		DescriptorRef: descRef,
		AttemptID:     grantOK.AttemptID,
		ChunkIndex:    0,
		ChunkByteLen:  len0,
	}, bytes.NewReader(body[:len0]), 2); err != nil {
		t.Fatalf("write chunk 0 with fresh owner: %v", err)
	}
	_, len1, _ := umaispool.ExpectedChunkRange(desc.TotalContentBytes, chunkSize, 1)
	_, shouldCommit, _, err := coord.WriteAndAdvanceChunk(ma, sess2, umaispool.ChunkHeader{
		DescriptorRef: descRef,
		AttemptID:     grantOK.AttemptID,
		ChunkIndex:    1,
		ChunkByteLen:  len1,
	}, bytes.NewReader(body[chunkSize:chunkSize+len1]), 2)
	if err != nil || !shouldCommit {
		t.Fatalf("write chunk 1 with fresh owner: shouldCommit=%v err=%v", shouldCommit, err)
	}
	if _, err := coord.FinalizeCommit(ma); err != nil {
		t.Fatalf("FinalizeCommit: %v", err)
	}
}

// -----------------------------------------------------------------------------
// Follow-up Point 2: Keep active finalizing attempt registered across AbortAttempt/AbortAll & re-offer
// -----------------------------------------------------------------------------

type countingBeginSink struct {
	*customRecSink
	beginCalls atomic.Int32
}

func (s *countingBeginSink) BeginAttempt(attemptID [16]byte, rawDesc []byte, chunkSize uint64, sigHex string) (umaispool.SinkAttempt, error) {
	s.beginCalls.Add(1)
	return s.customRecSink.BeginAttempt(attemptID, rawDesc, chunkSize, sigHex)
}

func TestReviewFollowup_2_ReOfferDuringInFlightFinalizerAndAbort_SingleAttemptAndCommit(t *testing.T) {
	baseSink := newCustomRecSink(false, 80*time.Millisecond) // Hold Commit() open for 80ms
	sink := &countingBeginSink{customRecSink: baseSink}
	coord := umaispool.NewAttemptCoordinator(umaispool.CoordinatorConfig{
		Sink:             sink,
		OwnerIdleTimeout: 5 * time.Second,
		AttemptTTL:       30 * time.Second,
	})

	desc := umaispool.Descriptor{
		Version:           1,
		SenderID:          "app-a",
		ReceiverID:        "app-b",
		ExchangeScope:     "user:bob",
		MessageID:         "reoffer-during-commit-001",
		TotalContentBytes: 0,
		Parts:             []umaispool.PartDescriptor{{ByteLength: 0}},
	}
	rawDesc, _ := umaispool.EncodeDescriptor(desc)
	descRef, _ := umaispool.ComputeDescriptorRef(rawDesc)

	sess1 := coord.AllocateSessionID()
	ma1, grant1, _, err := coord.AcquireOrResumeOffer(sess1, rawDesc, desc, descRef, 4<<20, 4<<20, 1)
	if err != nil || grant1 == nil {
		t.Fatalf("AcquireOrResumeOffer sess1: grant=%+v err=%v", grant1, err)
	}
	shouldFin, _, err := coord.RecordPut(ma1, sess1, umaispool.PutFrame{
		DescriptorRef:   descRef,
		AttemptID:       grant1.AttemptID,
		TotalChunks:     0,
		ObjectSignature: make([]byte, ed25519.SignatureSize),
	}, func(umaispool.SinkAttempt, string) error { return nil })
	if err != nil || !shouldFin {
		t.Fatalf("RecordPut sess1: shouldFin=%v err=%v", shouldFin, err)
	}

	var wg sync.WaitGroup
	var res1 umaispool.CommitResult
	var err1 error
	wg.Add(1)
	go func() {
		defer wg.Done()
		res1, err1 = coord.FinalizeCommit(ma1)
	}()

	// Wait until FinalizeCommit is actively inside SinkAttempt.Commit()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && sink.commitCalls.Load() == 0 {
		time.Sleep(2 * time.Millisecond)
	}
	if sink.commitCalls.Load() != 1 {
		t.Fatalf("expected FinalizeCommit to enter Commit(), commitCalls=%d", sink.commitCalls.Load())
	}

	// Trigger AbortAttempt AND AbortAll while Commit() is in flight!
	// Neither may unregister ma1 while its finalizer is still running.
	coord.AbortAttempt(ma1, umaispool.ErrRelayClosed)
	coord.AbortAll()

	// Now a brand-new session re-offers the SAME message (even with a smaller peerMaxChunkBytes!)
	// while ma1 is still finalizing! It MUST attach to ma1 (NOT open a second SinkAttempt!).
	sess2 := coord.AllocateSessionID()
	ma2, grant2, already2, err2 := coord.AcquireOrResumeOffer(sess2, rawDesc, desc, descRef, 1<<20, 1<<20, 1)
	if err2 != nil {
		t.Fatalf("re-offer AcquireOrJoinOffer during finalization: %v", err2)
	}
	if ma2 != ma1 || grant2 != nil {
		t.Fatalf("expected re-offer during active finalizer to attach to existing attempt without opening a new grant; same=%v grant=%+v", ma2 == ma1, grant2)
	}
	if sink.beginCalls.Load() != 1 {
		t.Fatalf("re-offer during finalizer opened a second SinkAttempt! beginCalls=%d", sink.beginCalls.Load())
	}

	// sess2 observes the terminal result cleanly without invoking Commit() a second time.
	var res2 umaispool.CommitResult
	if already2 != nil {
		res2 = *already2
	} else {
		var fErr2 error
		res2, fErr2 = coord.FinalizeCommit(ma2)
		if fErr2 != nil {
			t.Fatalf("sess2 FinalizeCommit observer: %v", fErr2)
		}
	}

	wg.Wait()
	if err1 != nil || res1.AcceptedAt.IsZero() {
		t.Fatalf("primary FinalizeCommit failed: res=%+v err=%v", res1, err1)
	}
	if !res2.AcceptedAt.Equal(res1.AcceptedAt) {
		t.Fatalf("observer saw mismatched AcceptedAt: got %v want %v", res2.AcceptedAt, res1.AcceptedAt)
	}
	if sink.beginCalls.Load() != 1 || sink.commitCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 BeginAttempt and 1 Commit, got begin=%d commit=%d",
			sink.beginCalls.Load(), sink.commitCalls.Load())
	}
}

// -----------------------------------------------------------------------------
// Follow-up Point 3: Recovery MUST verify existing inbox copy before deleting .committing
// -----------------------------------------------------------------------------

func copyDirRecursive(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(dst, 0700); err != nil {
		t.Fatalf("MkdirAll(%s): %v", dst, err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", src, err)
	}
	for _, e := range entries {
		sp := filepath.Join(src, e.Name())
		dp := filepath.Join(dst, e.Name())
		if e.IsDir() {
			copyDirRecursive(t, sp, dp)
		} else {
			b, err := os.ReadFile(sp)
			if err != nil {
				t.Fatalf("ReadFile(%s): %v", sp, err)
			}
			if err := os.WriteFile(dp, b, 0600); err != nil {
				t.Fatalf("WriteFile(%s): %v", dp, err)
			}
		}
	}
}

func TestReviewFollowup_3_RecoveryVerifiesExistingInboxCopyBeforeRemovingCommitting(t *testing.T) {
	dataDir := t.TempDir()
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	_, privB, _ := ed25519.GenerateKey(rand.Reader)

	store1, err := umaispool.NewStorage(dataDir, 16<<20)
	if err != nil {
		t.Fatalf("NewStorage 1: %v", err)
	}
	_ = store1.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		ExchangeScope: "user:alice",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})

	payload := []byte("authoritative-accepted-payload-bytes")
	att := []byte("authoritative-attachment-bytes")
	sha0 := sha256.Sum256(payload)
	sha1 := sha256.Sum256(att)
	docName := "doc.bin"
	desc := umaispool.Descriptor{
		Version:           1,
		SenderID:          "app-a",
		ReceiverID:        "app-b",
		ExchangeScope:     "user:alice",
		MessageID:         "verify-inbox-copy-001",
		TotalContentBytes: uint64(len(payload) + len(att)),
		Parts: []umaispool.PartDescriptor{
			{ByteLength: uint64(len(payload)), SHA256: &sha0},
			{ByteLength: uint64(len(att)), DisplayName: &docName, SHA256: &sha1},
		},
	}
	rawDesc, _ := umaispool.EncodeDescriptor(desc)
	sigHex, _ := umaispool.SignDescriptor(privA, rawDesc)

	if _, err := store1.AcceptDescriptorMessage(rawDesc, []io.Reader{bytes.NewReader(payload), bytes.NewReader(att)}, sigHex); err != nil {
		t.Fatalf("AcceptDescriptorMessage: %v", err)
	}
	dirKey, _ := umaispool.ScopedStorageDirKey(desc.ScopedKey())
	inboxPath := filepath.Join(dataDir, "inbox", dirKey)
	commPath := filepath.Join(dataDir, ".committing", dirKey)

	// Simulate crash/restore state where .committing/<dir> is intact AND inbox/<dir> exists but is INCOMPLETE!
	copyDirRecursive(t, inboxPath, commPath)
	if err := os.Remove(filepath.Join(inboxPath, "parts", "part-0001.bin")); err != nil {
		t.Fatalf("removing inbox attachment to simulate incomplete inbox copy: %v", err)
	}

	// Restart #1: MUST fail closed with recovery error AND preserve .committing/<dir> intact!
	if _, err := umaispool.NewStorage(dataDir, 16<<20); err == nil {
		t.Fatalf("expected NewStorage to fail when existing inbox copy is missing a part")
	}
	if _, statErr := os.Stat(commPath); statErr != nil {
		t.Fatalf("intact .committing copy was deleted despite incomplete inbox copy! statErr=%v", statErr)
	}

	// Simulate corrupted inbox part (same length, altered byte -> SHA-256 mismatch) -> MUST STILL fail & preserve .committing!
	corruptAtt := append([]byte(nil), att...)
	corruptAtt[0] ^= 0xff
	if err := os.WriteFile(filepath.Join(inboxPath, "parts", "part-0001.bin"), corruptAtt, 0600); err != nil {
		t.Fatalf("writing corrupt inbox part: %v", err)
	}
	if _, err := umaispool.NewStorage(dataDir, 16<<20); err == nil {
		t.Fatalf("expected NewStorage to fail when existing inbox copy has corrupted part content")
	}
	if _, statErr := os.Stat(commPath); statErr != nil {
		t.Fatalf("intact .committing copy was deleted despite corrupted inbox part! statErr=%v", statErr)
	}

	// Case A: Remove broken inbox dir -> restart publishes intact .committing copy cleanly!
	if err := os.RemoveAll(inboxPath); err != nil {
		t.Fatalf("removing broken inbox dir: %v", err)
	}
	store2, err := umaispool.NewStorage(dataDir, 16<<20)
	if err != nil {
		t.Fatalf("NewStorage recovery after removing broken inbox dir: %v", err)
	}
	gotPrin, err := store2.ReadInboxPrincipalScoped(desc.ScopedKey())
	if err != nil || !bytes.Equal(gotPrin, payload) {
		t.Fatalf("recovered principal mismatch: err=%v got=%q", err, string(gotPrin))
	}
	if _, statErr := os.Stat(commPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected .committing copy to be published into inbox, statErr=%v", statErr)
	}

	// Case B: When inbox copy IS complete and verified against descriptor + SHA-256, duplicate .committing IS cleaned up!
	copyDirRecursive(t, inboxPath, commPath)
	if _, err := umaispool.NewStorage(dataDir, 16<<20); err != nil {
		t.Fatalf("NewStorage with fully verified inbox + duplicate .committing failed: %v", err)
	}
	if _, statErr := os.Stat(commPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected duplicate .committing copy to be removed once inbox copy verified, statErr=%v", statErr)
	}
}

// -----------------------------------------------------------------------------
// Follow-up Point 4: Demo refusal info MUST be keyed by full ScopedKey + matched by DescriptorRef
// -----------------------------------------------------------------------------

func TestReviewFollowup_4_DemoRefusalsIsolatedByScopedKeyAndDescriptorRef(t *testing.T) {
	// Configure App A (sender, 4 MiB upload) and App B (receiver, tiny 64 KiB upload limit on user:bob)
	cfgA := demoapp.DefaultConfig("app-a")
	cfgA.AllowDemoDefaults = true
	cfgA.DataDir = t.TempDir()
	cfgA.MaxUploadSize = 4 << 20
	cfgA.OutboxScanInterval = 30 * time.Millisecond
	cfgA.RelayPollTimeout = 30 * time.Millisecond

	cfgB := demoapp.DefaultConfig("app-b")
	cfgB.AllowDemoDefaults = true
	cfgB.DataDir = t.TempDir()
	cfgB.MaxUploadSize = 32 * 1024 // Small cap: Bob's 128 KiB message refused, Alice's tiny message admitted!
	cfgB.OutboxScanInterval = 30 * time.Millisecond
	cfgB.RelayPollTimeout = 30 * time.Millisecond

	srvA, err := demoapp.NewServer(cfgA, "")
	if err != nil {
		t.Fatalf("NewServer A: %v", err)
	}
	t.Cleanup(func() { _ = srvA.Close() })
	srvB, err := demoapp.NewServer(cfgB, "")
	if err != nil {
		t.Fatalf("NewServer B: %v", err)
	}
	t.Cleanup(func() { _ = srvB.Close() })

	srvA.Auth().AddUser("alice", "alice-pw")
	srvA.Auth().AddUser("bob", "bob-pw")
	srvB.Auth().AddUser("bob", "bob-pw")

	aliceSessA, _ := srvA.Auth().Authenticate("alice", "alice-pw")
	bobSessA, _ := srvA.Auth().Authenticate("bob", "bob-pw")
	bobSessB, _ := srvB.Auth().Authenticate("bob", "bob-pw")

	const sharedID = "same-id-refusal-001"
	// Alice creates a small outbox message under user:alice with sharedID (NOT refused!).
	if _, err := srvA.Storage().CreateOutbox(umaispool.OutboxRequest{
		ID:            sharedID,
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "user:alice",
		Payload:       umaispool.BytesPayload([]byte("alice-small-valid-message")),
	}); err != nil {
		t.Fatalf("CreateOutbox alice: %v", err)
	}

	// Bob creates an oversized (128 KiB) outbox message under user:bob with the EXACT SAME sharedID!
	bobMsg, err := srvA.Storage().CreateOutbox(umaispool.OutboxRequest{
		ID:            sharedID,
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "user:bob",
		Payload:       umaispool.BytesPayload(bytes.Repeat([]byte("B"), 128*1024)),
	})
	if err != nil {
		t.Fatalf("CreateOutbox bob: %v", err)
	}

	// Run a live relay session ONLY for Bob so App B refuses Bob's oversized message!
	getRefusals := func(sessID string) map[string]demoapp.OutboxRefusalInfo {
		req := httptest.NewRequest(http.MethodGet, "/api/outbox/refusals", nil)
		req.AddCookie(&http.Cookie{Name: cfgA.CookieName, Value: sessID})
		rec := httptest.NewRecorder()
		srvA.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/outbox/refusals: %d (%s)", rec.Code, rec.Body.String())
		}
		var out map[string]demoapp.OutboxRefusalInfo
		if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
			t.Fatalf("decode refusals: %v", err)
		}
		return out
	}

	// Bridge Bob's session over /api/relay/* until App A records Bob's refusal!
	doRelay := func(h http.Handler, cookieName, sessID, method, path string, extra map[string]string, body []byte) (int, []byte) {
		req := httptest.NewRequest(method, "http://127.0.0.1"+path, bytes.NewReader(body))
		req.AddCookie(&http.Cookie{Name: cookieName, Value: sessID})
		if method == http.MethodPost || strings.HasSuffix(path, "/read") {
			req.Header.Set("X-UMAI-CSRF", "1")
		}
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}

	cH, rH := doRelay(srvB.Handler(), cfgB.CookieName, bobSessB, http.MethodPost, "/api/relay/open", nil, []byte(`{"role":"host"}`))
	cE, rE := doRelay(srvA.Handler(), cfgA.CookieName, bobSessA, http.MethodPost, "/api/relay/open", nil, []byte(`{"role":"embedded"}`))
	if cH != 200 || cE != 200 {
		t.Fatalf("relay open failed: host=%d (%s) emb=%d (%s)", cH, string(rH), cE, string(rE))
	}
	var oH, oE struct {
		PathID string `json:"path_id"`
	}
	_ = json.Unmarshal(rH, &oH)
	_ = json.Unmarshal(rE, &oE)

	stopCh := make(chan struct{})
	var wg sync.WaitGroup
	pumpSeq := func(srcH, dstH http.Handler, srcCookie, srcSess, dstCookie, dstSess, srcID, dstID string) {
		defer wg.Done()
		var seq uint64
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			code, raw := doRelay(srcH, srcCookie, srcSess, http.MethodGet, "/api/relay/"+srcID+"/read", nil, nil)
			if code == http.StatusNoContent {
				continue
			}
			if code != http.StatusOK {
				return
			}
			seq++
			wCode, _ := doRelay(dstH, dstCookie, dstSess, http.MethodPost, "/api/relay/"+dstID+"/write", map[string]string{
				"X-UMAI-Seq":   string(intToBytes(seq)),
				"Content-Type": "application/octet-stream",
			}, raw)
			if wCode != http.StatusOK {
				return
			}
		}
	}
	wg.Add(2)
	go pumpSeq(srvB.Handler(), srvA.Handler(), cfgB.CookieName, bobSessB, cfgA.CookieName, bobSessA, oH.PathID, oE.PathID)
	go pumpSeq(srvA.Handler(), srvB.Handler(), cfgA.CookieName, bobSessA, cfgB.CookieName, bobSessB, oE.PathID, oH.PathID)

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if len(getRefusals(bobSessA)) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	close(stopCh)
	_, _ = doRelay(srvB.Handler(), cfgB.CookieName, bobSessB, http.MethodPost, "/api/relay/"+oH.PathID+"/close", nil, nil)
	_, _ = doRelay(srvA.Handler(), cfgA.CookieName, bobSessA, http.MethodPost, "/api/relay/"+oE.PathID+"/close", nil, nil)
	wg.Wait()

	// 1. Bob MUST see his exact refusal with his DescriptorRef!
	bobRefs := getRefusals(bobSessA)
	bobInfo, hasBob := bobRefs[sharedID]
	if !hasBob {
		t.Fatalf("expected Bob to observe refusal for %s, got %+v", sharedID, bobRefs)
	}
	if bobInfo.DescriptorRef != bobMsg.DescriptorRef || bobInfo.ExchangeScope != "user:bob" {
		t.Fatalf("unexpected Bob refusal info: %+v (want ref=%s scope=user:bob)", bobInfo, bobMsg.DescriptorRef)
	}

	// 2. Alice (who has an outbox message with the EXACT SAME MessageID!) MUST NOT see Bob's refusal!
	aliceRefs := getRefusals(aliceSessA)
	if len(aliceRefs) != 0 {
		t.Fatalf("cross-scope refusal leak: Alice saw Bob's refusal under shared MessageID %s: %+v", sharedID, aliceRefs)
	}

	// 3. Alice deleting her outbox message with sharedID MUST NOT clear Bob's refusal!
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/outbox/"+sharedID, nil)
	reqDel.AddCookie(&http.Cookie{Name: cfgA.CookieName, Value: aliceSessA})
	reqDel.Header.Set("X-UMAI-CSRF", "1")
	recDel := httptest.NewRecorder()
	srvA.Handler().ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("Alice DELETE /api/outbox/%s: %d", sharedID, recDel.Code)
	}
	if _, stillHasBob := getRefusals(bobSessA)[sharedID]; !stillHasBob {
		t.Fatalf("Alice deleting her own message cleared Bob's refusal!")
	}
}

func intToBytes(n uint64) []byte {
	if n == 0 {
		return []byte{'0'}
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return buf[i:]
}

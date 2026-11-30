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

	_, grantFresh, _, err := coord.AcquireOrResumeOffer(sess1, rawDesc, desc, descRef, chunkSize, chunkSize, 1)
	if err != nil || grantFresh == nil || grantFresh.StartChunkIdx != 0 {
		t.Fatalf("fresh GET after eviction failed: grant=%+v err=%v", grantFresh, err)
	}
	time.Sleep(60 * time.Millisecond)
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
	baseSink := newCustomRecSink(false, 80*time.Millisecond)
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

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && sink.commitCalls.Load() == 0 {
		time.Sleep(2 * time.Millisecond)
	}
	if sink.commitCalls.Load() != 1 {
		t.Fatalf("expected FinalizeCommit to enter Commit(), commitCalls=%d", sink.commitCalls.Load())
	}

	coord.AbortAttempt(ma1, umaispool.ErrRelayClosed)
	coord.AbortAll()

	sess2 := coord.AllocateSessionID()
	ma2, grant2, already2, err2 := coord.AcquireOrResumeOffer(sess2, rawDesc, desc, descRef, 1<<20, 1<<20, 1)
	if err2 != nil {
		t.Fatalf("re-offer AcquireOrResumeOffer during finalization: %v", err2)
	}
	if ma2 != ma1 || grant2 != nil {
		t.Fatalf("expected re-offer during active finalizer to attach to existing attempt without opening a new grant; same=%v grant=%+v", ma2 == ma1, grant2)
	}
	if sink.beginCalls.Load() != 1 {
		t.Fatalf("re-offer during finalizer opened a second SinkAttempt! beginCalls=%d", sink.beginCalls.Load())
	}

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
	dirKey, _ := umaispool.MessageStorageDirKey(desc.MessageKey())
	inboxPath := filepath.Join(dataDir, "inbox", dirKey)
	commPath := filepath.Join(dataDir, ".committing", dirKey)

	copyDirRecursive(t, inboxPath, commPath)
	if err := os.Remove(filepath.Join(inboxPath, "parts", "part-0001.bin")); err != nil {
		t.Fatalf("removing inbox attachment to simulate incomplete inbox copy: %v", err)
	}

	if _, err := umaispool.NewStorage(dataDir, 16<<20); err == nil {
		t.Fatalf("expected NewStorage to fail when existing inbox copy is missing a part")
	}
	if _, statErr := os.Stat(commPath); statErr != nil {
		t.Fatalf("intact .committing copy was deleted despite incomplete inbox copy! statErr=%v", statErr)
	}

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

	if err := os.RemoveAll(inboxPath); err != nil {
		t.Fatalf("removing broken inbox dir: %v", err)
	}
	store2, err := umaispool.NewStorage(dataDir, 16<<20)
	if err != nil {
		t.Fatalf("NewStorage recovery after removing broken inbox dir: %v", err)
	}
	gotPrin, err := store2.ReadInboxPrincipalByKey(desc.MessageKey())
	if err != nil || !bytes.Equal(gotPrin, payload) {
		t.Fatalf("recovered principal mismatch: err=%v got=%q", err, string(gotPrin))
	}
	if _, statErr := os.Stat(commPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected .committing copy to be published into inbox, statErr=%v", statErr)
	}

	copyDirRecursive(t, inboxPath, commPath)
	if _, err := umaispool.NewStorage(dataDir, 16<<20); err != nil {
		t.Fatalf("NewStorage with fully verified inbox + duplicate .committing failed: %v", err)
	}
	if _, statErr := os.Stat(commPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected duplicate .committing copy to be removed once inbox copy verified, statErr=%v", statErr)
	}
}

// -----------------------------------------------------------------------------
// Follow-up Point 4: Demo refusal info MUST be keyed by full MessageKey + matched by DescriptorRef
// -----------------------------------------------------------------------------

func TestReviewFollowup_4_DemoRefusalsBoundToMessageKeyAndDescriptorRef(t *testing.T) {
	cfgA := demoapp.DefaultConfig("app-a")
	cfgA.AllowDemoDefaults = true
	cfgA.DataDir = t.TempDir()
	cfgA.MaxUploadSize = 4 << 20
	cfgA.OutboxScanInterval = 30 * time.Millisecond
	cfgA.RelayPollTimeout = 30 * time.Millisecond

	cfgB := demoapp.DefaultConfig("app-b")
	cfgB.AllowDemoDefaults = true
	cfgB.DataDir = t.TempDir()
	cfgB.MaxUploadSize = 32 * 1024 // Small cap: 128 KiB message refused, tiny message admitted!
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

	sessA, _ := srvA.Auth().Authenticate("admin", "umai123")
	sessB, _ := srvB.Auth().Authenticate("admin", "umai123")

	const sharedID = "same-id-refusal-001"
	bigMsg, err := srvA.Storage().CreateOutbox(umaispool.OutboxRequest{
		ID:         sharedID,
		SenderID:   "app-a",
		ReceiverID: "app-b",
		Payload:    umaispool.BytesPayload(bytes.Repeat([]byte("B"), 128*1024)),
	})
	if err != nil {
		t.Fatalf("CreateOutbox big: %v", err)
	}

	getRefusals := func() map[string]demoapp.OutboxRefusalInfo {
		req := httptest.NewRequest(http.MethodGet, "/api/outbox/refusals", nil)
		req.AddCookie(&http.Cookie{Name: cfgA.CookieName, Value: sessA})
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

	cH, rH := doRelay(srvB.Handler(), cfgB.CookieName, sessB, http.MethodPost, "/api/relay/open", nil, []byte(`{"role":"host"}`))
	cE, rE := doRelay(srvA.Handler(), cfgA.CookieName, sessA, http.MethodPost, "/api/relay/open", nil, []byte(`{"role":"embedded"}`))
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
	go pumpSeq(srvB.Handler(), srvA.Handler(), cfgB.CookieName, sessB, cfgA.CookieName, sessA, oH.PathID, oE.PathID)
	go pumpSeq(srvA.Handler(), srvB.Handler(), cfgA.CookieName, sessA, cfgB.CookieName, sessB, oE.PathID, oH.PathID)

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if len(getRefusals()) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	close(stopCh)
	_, _ = doRelay(srvB.Handler(), cfgB.CookieName, sessB, http.MethodPost, "/api/relay/"+oH.PathID+"/close", nil, nil)
	_, _ = doRelay(srvA.Handler(), cfgA.CookieName, sessA, http.MethodPost, "/api/relay/"+oE.PathID+"/close", nil, nil)
	wg.Wait()

	// 1. Refusal MUST be recorded with the exact DescriptorRef!
	refs := getRefusals()
	info, has := refs[sharedID]
	if !has {
		t.Fatalf("expected refusal for %s, got %+v", sharedID, refs)
	}
	if info.DescriptorRef != bigMsg.DescriptorRef {
		t.Fatalf("unexpected refusal DescriptorRef: %+v (want %s)", info, bigMsg.DescriptorRef)
	}

	// 2. Replace the outbox entry on disk with a small valid message under the SAME MessageKey (different DescriptorRef!)
	//    and verify the stale refusal for the old DescriptorRef is automatically dropped!
	bigRef, _ := bigMsg.DescriptorRefBytes()
	if err := srvA.Storage().CancelOutbox(bigMsg.MessageKey(), bigRef); err != nil {
		t.Fatalf("CancelOutbox: %v", err)
	}
	if _, err := srvA.Storage().CreateOutbox(umaispool.OutboxRequest{
		ID:         sharedID,
		SenderID:   "app-a",
		ReceiverID: "app-b",
		Payload:    umaispool.BytesPayload([]byte("small-replacement-with-new-descriptor-ref")),
	}); err != nil {
		t.Fatalf("CreateOutbox replacement: %v", err)
	}
	if stale := getRefusals(); len(stale) != 0 {
		t.Fatalf("stale refusal from previous DescriptorRef leaked onto replacement message: %+v", stale)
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

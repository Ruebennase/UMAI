package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

// -----------------------------------------------------------------------------
// Custom Recording Sink & Source Helpers for Pass 1 Authority Regression Tests
// -----------------------------------------------------------------------------

type customRecSink struct {
	mu               sync.Mutex
	ordered          bool
	commitDelay      time.Duration
	accepted         map[string]umaispool.AcceptedRecord
	commitCalls      atomic.Int32
	writeChunkCalls  atomic.Int32
	curWriters       map[uint64]int
	maxConcurrentWr  atomic.Int32
	deliveredBodies  map[string][]byte
}

func newCustomRecSink(ordered bool, commitDelay time.Duration) *customRecSink {
	return &customRecSink{
		ordered:         ordered,
		commitDelay:     commitDelay,
		accepted:        make(map[string]umaispool.AcceptedRecord),
		curWriters:      make(map[uint64]int),
		deliveredBodies: make(map[string][]byte),
	}
}

func (s *customRecSink) SinkCapabilities() umaispool.SinkCapabilities {
	return umaispool.SinkCapabilities{RequiresOrderedRanges: s.ordered}
}

func (s *customRecSink) LookupAcceptance(keys []umaispool.ScopedKey) (map[umaispool.ScopedKey]umaispool.LookupResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[umaispool.ScopedKey]umaispool.LookupResult, len(keys))
	for _, k := range keys {
		if rec, ok := s.accepted[k.CanonicalString()]; ok {
			var ref [32]byte
			raw, _ := hex.DecodeString(rec.DescriptorRef)
			copy(ref[:], raw)
			out[k] = umaispool.LookupResult{
				Accepted:      true,
				DescriptorRef: ref,
				AcceptedAt:    &rec.AcceptedAt,
				AckReceipt:    rec.AckReceipt,
			}
		}
	}
	return out, nil
}

func (s *customRecSink) BeginAttempt(attemptID [16]byte, canonicalDescBytes []byte, chunkSize uint64, _ string, _ bool) (umaispool.SinkAttempt, error) {
	desc, err := umaispool.DecodeDescriptor(canonicalDescBytes)
	if err != nil {
		return nil, err
	}
	ref, err := umaispool.ComputeDescriptorRef(canonicalDescBytes)
	if err != nil {
		return nil, err
	}
	return &customRecAttempt{
		sink:       s,
		attemptID:  attemptID,
		desc:       desc,
		descBytes:  append([]byte(nil), canonicalDescBytes...),
		descRef:    ref,
		chunkSize:  chunkSize,
		totalChunk: umaispool.RequiredChunkCount(desc.TotalContentBytes, chunkSize),
		buf:        make([]byte, desc.TotalContentBytes),
		written:    make(map[uint64]bool),
	}, nil
}

type customRecAttempt struct {
	mu         sync.Mutex
	sink       *customRecSink
	attemptID  [16]byte
	desc       umaispool.Descriptor
	descBytes  []byte
	descRef    [32]byte
	chunkSize  uint64
	totalChunk uint64
	buf        []byte
	written    map[uint64]bool
}

func (a *customRecAttempt) AttemptID() [16]byte          { return a.attemptID }
func (a *customRecAttempt) Descriptor() umaispool.Descriptor { return a.desc }
func (a *customRecAttempt) DescriptorBytes() []byte      { return a.descBytes }
func (a *customRecAttempt) DescriptorRef() [32]byte      { return a.descRef }
func (a *customRecAttempt) ChunkSize() uint64            { return a.chunkSize }
func (a *customRecAttempt) TotalChunks() uint64          { return a.totalChunk }

func (a *customRecAttempt) WriteChunk(chunkIndex uint64, r io.Reader) error {
	a.sink.writeChunkCalls.Add(1)
	a.sink.mu.Lock()
	a.sink.curWriters[chunkIndex]++
	cur := int32(a.sink.curWriters[chunkIndex])
	for {
		old := a.sink.maxConcurrentWr.Load()
		if cur <= old || a.sink.maxConcurrentWr.CompareAndSwap(old, cur) {
			break
		}
	}
	a.sink.mu.Unlock()
	defer func() {
		a.sink.mu.Lock()
		a.sink.curWriters[chunkIndex]--
		a.sink.mu.Unlock()
	}()

	off, expectedLen, err := umaispool.ExpectedChunkRange(a.desc.TotalContentBytes, a.chunkSize, chunkIndex)
	if err != nil {
		return err
	}
	tmp := make([]byte, expectedLen)
	if _, err := io.ReadFull(r, tmp); err != nil {
		return err
	}
	a.mu.Lock()
	copy(a.buf[off:off+expectedLen], tmp)
	a.written[chunkIndex] = true
	a.mu.Unlock()
	return nil
}

func (a *customRecAttempt) HasChunk(chunkIndex uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.written[chunkIndex]
}

func (a *customRecAttempt) IsComplete() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return uint64(len(a.written)) == a.totalChunk
}

func (a *customRecAttempt) Commit() (umaispool.CommitResult, error) {
	a.sink.commitCalls.Add(1)
	if a.sink.commitDelay > 0 {
		time.Sleep(a.sink.commitDelay)
	}
	now := time.Now().UTC()
	canon := a.desc.ScopedKey().CanonicalString()
	a.sink.mu.Lock()
	defer a.sink.mu.Unlock()
	if existing, ok := a.sink.accepted[canon]; ok {
		return umaispool.CommitResult{AcceptedAt: existing.AcceptedAt, AckReceipt: existing.AckReceipt}, nil
	}
	a.sink.accepted[canon] = umaispool.AcceptedRecord{
		SenderID:      a.desc.SenderID,
		ReceiverID:    a.desc.ReceiverID,
		ExchangeScope: a.desc.ExchangeScope,
		MessageID:     a.desc.MessageID,
		DescriptorRef: hex.EncodeToString(a.descRef[:]),
		AcceptedAt:    now,
	}
	a.sink.deliveredBodies[canon] = append([]byte(nil), a.buf...)
	return umaispool.CommitResult{AcceptedAt: now}, nil
}

func (a *customRecAttempt) Abort() error { return nil }

type recordingCustomSource struct {
	mu           sync.Mutex
	items        []umaispool.OfferedMessage
	bodies       map[string][]byte
	retireCalls  []umaispool.AckConfirmation
}

func (s *recordingCustomSource) SourceCapabilities() umaispool.SourceCapabilities {
	return umaispool.SourceCapabilities{CanReplayRanges: true}
}

func (s *recordingCustomSource) ListEligible(allowedScopes []string, cursor string, _ int, _ int) ([]umaispool.OfferedMessage, string, error) {
	if cursor != "" {
		return nil, "", nil
	}
	allowed := make(map[string]bool, len(allowedScopes))
	for _, sc := range allowedScopes {
		allowed[sc] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []umaispool.OfferedMessage
	for _, it := range s.items {
		if allowed[it.Key.ExchangeScope] {
			out = append(out, it)
		}
	}
	return out, "", nil
}

func (s *recordingCustomSource) StreamRange(key umaispool.ScopedKey, _ [32]byte, offset, length uint64, w io.Writer) error {
	s.mu.Lock()
	b := s.bodies[key.CanonicalString()]
	s.mu.Unlock()
	if offset+length > uint64(len(b)) {
		return io.ErrUnexpectedEOF
	}
	_, err := w.Write(b[offset : offset+length])
	return err
}

func (s *recordingCustomSource) Retire(ack umaispool.AckConfirmation) error {
	s.mu.Lock()
	s.retireCalls = append(s.retireCalls, ack)
	s.mu.Unlock()
	return nil
}

// -----------------------------------------------------------------------------
// Finding 1.1: Verify Required Signatures for Custom Sinks (Fail Closed)
// -----------------------------------------------------------------------------

func TestPass1_1_1_CustomSinkSignaturePolicy_ValidMissingInvalidAndFailClosed(t *testing.T) {
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)

	payload := []byte("signed-custom-sink-payload")
	sha := sha256.Sum256(payload)
	makeOffer := func(msgID string, sigHex string) umaispool.OfferedMessage {
		desc := umaispool.Descriptor{
			Version:           1,
			SenderID:          "app-a",
			ReceiverID:        "app-b",
			ExchangeScope:     "user:alice",
			MessageID:         msgID,
			TotalContentBytes: uint64(len(payload)),
			Parts:             []umaispool.PartDescriptor{{ByteLength: uint64(len(payload)), SHA256: &sha}},
		}
		raw, err := umaispool.EncodeDescriptor(desc)
		if err != nil {
			t.Fatalf("EncodeDescriptor: %v", err)
		}
		ref, _ := umaispool.ComputeDescriptorRef(raw)
		return umaispool.OfferedMessage{
			Key:             desc.ScopedKey(),
			Descriptor:      desc,
			DescriptorBytes: raw,
			DescriptorRef:   ref,
			Signature:       sigHex,
		}
	}

	// Subtest A: RequireSignedMessages=true on custom sink with NO verifier configured -> MUST fail closed!
	validOffer := makeOffer("custom-sig-001", "")
	validSig, err := umaispool.SignDescriptor(privA, validOffer.DescriptorBytes)
	if err != nil {
		t.Fatalf("SignDescriptor: %v", err)
	}
	validOffer.Signature = validSig

	srcA := &recordingCustomSource{
		items:  []umaispool.OfferedMessage{validOffer},
		bodies: map[string][]byte{validOffer.Key.CanonicalString(): payload},
	}
	sinkFailClosed := newCustomRecSink(false, 0)
	epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		AllowedScopes: []string{"user:alice"},
		Source:        srcA,
	})
	epBFailClosed, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity:         "app-b",
		PeerIdentity:          "app-a",
		AllowedScopes:         []string{"user:alice"},
		Sink:                  sinkFailClosed,
		RequireSignedMessages: true, // No PeerSigningPublicKey or VerifyObjectSignature!
	})
	stA, _, err := umaispool.SyncPair(context.Background(), epA, epBFailClosed)
	if err != nil {
		t.Fatalf("SyncPair fail-closed: %v", err)
	}
	if sinkFailClosed.commitCalls.Load() != 0 || len(stA.Refusals) != 1 {
		t.Fatalf("unconfigured custom sink verifier must fail closed with 0 commits and 1 refusal; got commits=%d refusals=%+v",
			sinkFailClosed.commitCalls.Load(), stA.Refusals)
	}

	// Subtest B: Custom sink WITH PeerSigningPublicKey -> valid commits once; missing & invalid NEVER reach Commit()!
	missingSigOffer := makeOffer("custom-sig-missing", "")
	badSigOffer := makeOffer("custom-sig-invalid", "")
	badSig, _ := umaispool.SignDescriptor(wrongPriv, badSigOffer.DescriptorBytes)
	badSigOffer.Signature = badSig

	srcMix := &recordingCustomSource{
		items: []umaispool.OfferedMessage{validOffer, missingSigOffer, badSigOffer},
		bodies: map[string][]byte{
			validOffer.Key.CanonicalString():      payload,
			missingSigOffer.Key.CanonicalString(): payload,
			badSigOffer.Key.CanonicalString():     payload,
		},
	}
	sinkVerified := newCustomRecSink(false, 0)
	epAMix, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		AllowedScopes: []string{"user:alice"},
		Source:        srcMix,
	})
	epBVerified, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity:         "app-b",
		PeerIdentity:          "app-a",
		AllowedScopes:         []string{"user:alice"},
		Sink:                  sinkVerified,
		RequireSignedMessages: true,
		PeerSigningPublicKey:  pubA,
	})
	stAMix, stBVerified, err := umaispool.SyncPair(context.Background(), epAMix, epBVerified)
	if err != nil {
		t.Fatalf("SyncPair verified custom sink: %v", err)
	}
	if sinkVerified.commitCalls.Load() != 1 || len(stBVerified.Accepted) != 1 || stBVerified.Accepted[0].MessageID != validOffer.Key.MessageID {
		t.Fatalf("expected exactly 1 committed valid signed message, got commits=%d accepted=%+v",
			sinkVerified.commitCalls.Load(), stBVerified.Accepted)
	}
	if len(stAMix.Refusals) != 2 {
		t.Fatalf("expected 2 refusals for missing + invalid signatures, got %+v", stAMix.Refusals)
	}
}

// -----------------------------------------------------------------------------
// Finding 1.2: Enforce Partial Permission Revocation
// -----------------------------------------------------------------------------

func TestPass1_1_2_PartialScopeRevocation_ClosesOldPath_NewPathWorks(t *testing.T) {
	fx := loadTLSFixtures(t)
	epAFix := fx.Endpoints["app-a"]
	epBFix := fx.Endpoints["app-b"]
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)

	storeA, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	storeB, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = storeA.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: "app-a", PeerIdentity: "app-b", PrivateKey: privA, PeerPublicKey: pubB})
	_ = storeB.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: "app-b", PeerIdentity: "app-a", PrivateKey: privB, PeerPublicKey: pubA})

	mtlsHostB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(epBFix.CertPEM), []byte(epBFix.KeyPEM), []byte(fx.CACertPEM))
	mtlsEmbA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(epAFix.CertPEM), []byte(epAFix.KeyPEM), []byte(fx.CACertPEM))

	var scopeMu sync.RWMutex
	carolScopes := []string{"exchange:A", "exchange:B"}
	getScopes := func(_ umaispool.Principal, _ string) ([]string, error) {
		scopeMu.RLock()
		defer scopeMu.RUnlock()
		return append([]string(nil), carolScopes...), nil
	}

	makeRelayServer := func(st *umaispool.Storage, mtls umaispool.MTLSConfig, role umaispool.TLSRole) *umaispool.Handler {
		h, err := umaispool.NewHandler(umaispool.HandlerConfig{
			Storage:     st,
			RoutePrefix: "/umai",
			ListenAddr:  "127.0.0.1:0",
			Relay: &umaispool.RelayConfig{
				MTLS:                  mtls,
				FixedTLSRole:          role,
				RequireSignedMessages: true,
				ScopeResolver:         getScopes,
				OutboxScanInterval:    40 * time.Millisecond,
				PollTimeout:           40 * time.Millisecond,
			},
			Authorizer: func(r *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
				if r.Header.Get("X-User") == "carol" {
					return umaispool.Principal{Subject: "carol", SessionKey: "sess-carol"}, nil
				}
				return umaispool.Principal{}, umaispool.ErrUnauthorized
			},
		})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		t.Cleanup(func() { _ = h.Close() })
		return h
	}

	hA := makeRelayServer(storeA, mtlsEmbA, umaispool.TLSRoleEmbedded)
	hB := makeRelayServer(storeB, mtlsHostB, umaispool.TLSRoleHost)

	// Open Path 1 authorized for [exchange:A, exchange:B] and verify exchange:A works initially
	msgA1, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "rev-a-001",
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "exchange:A",
		Payload:       umaispool.BytesPayload([]byte("exchange-A-before-revoke")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox A1: %v", err)
	}

	// Open raw path ID to directly assert 403 revocation on Path 1
	openPath := func(h http.Handler, role string) string {
		req := httptest.NewRequest(http.MethodPost, "/umai/relay/open", bytes.NewReader([]byte(`{"role":"`+role+`"}`)))
		req.Header.Set("X-User", "carol")
		req.Header.Set("X-UMAI-CSRF", "1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("openPath(%s) failed: status=%d body=%s", role, rec.Code, rec.Body.String())
		}
		var out struct {
			PathID string `json:"path_id"`
		}
		_ = json.NewDecoder(rec.Body).Decode(&out)
		return out.PathID
	}

	pathA1 := openPath(hA, "embedded")
	_ = msgA1

	// Withdraw exchange:A while retaining exchange:B!
	scopeMu.Lock()
	carolScopes = []string{"exchange:B"}
	scopeMu.Unlock()

	// Existing Path 1 MUST be rejected with 403 Forbidden and closed on the very next request!
	reqWake := httptest.NewRequest(http.MethodPost, "/umai/relay/"+pathA1+"/wake", nil)
	reqWake.Header.Set("X-User", "carol")
	reqWake.Header.Set("X-UMAI-CSRF", "1")
	recWake := httptest.NewRecorder()
	hA.ServeHTTP(recWake, reqWake)
	if recWake.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden after partial scope revocation on old path, got %d (%s)", recWake.Code, recWake.Body.String())
	}
	if hA.Relay().ActivePathCount() != 0 {
		t.Fatalf("expected revoked path to be closed immediately, active paths=%d", hA.Relay().ActivePathCount())
	}

	// Fresh Path 2 authorized ONLY for exchange:B MUST deliver exchange:B and MUST NOT deliver exchange:A!
	msgB1, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "rev-b-001",
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "exchange:B",
		Payload:       umaispool.BytesPayload([]byte("exchange-B-still-authorized")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox B1: %v", err)
	}
	hdrCarol := map[string]string{"X-User": "carol"}
	pumpHTTPByteBridge(t, hB, hA, hdrCarol, hdrCarol, 5*time.Second, func() bool {
		return storeB.IsAcceptedScoped(msgB1.ScopedKey())
	})
	if storeB.IsAcceptedScoped(msgA1.ScopedKey()) {
		t.Fatalf("revoked exchange:A message must NOT be delivered on newly authorized exchange:B path")
	}
}

// -----------------------------------------------------------------------------
// Finding 1.3: Attempt Membership, Chunk Grant Ownership, Disconnected & Healthy Slow Writer
// -----------------------------------------------------------------------------

func TestPass1_1_3_AttemptAndGrantOwnership_DisconnectedAndHealthySlowWriter(t *testing.T) {
	// 1. Unadmitted session sending PUT or CHUNK -> ErrWireProtocol before touching SinkAttempt
	sink := newCustomRecSink(false, 0)
	coord := umaispool.NewAttemptCoordinator(umaispool.CoordinatorConfig{
		Sink:          sink,
		LeaseDuration: 60 * time.Millisecond,
		AttemptTTL:    5 * time.Second,
	})

	body := bytes.Repeat([]byte("SLOW-WRITER-CHUNK-DATA!"), 4096) // ~94 KiB
	sha := sha256.Sum256(body)
	desc := umaispool.Descriptor{
		Version:           1,
		SenderID:          "app-a",
		ReceiverID:        "app-b",
		ExchangeScope:     "user:bob",
		MessageID:         "grant-check-001",
		TotalContentBytes: uint64(len(body)),
		Parts:             []umaispool.PartDescriptor{{ByteLength: uint64(len(body)), SHA256: &sha}},
	}
	rawDesc, _ := umaispool.EncodeDescriptor(desc)
	descRef, _ := umaispool.ComputeDescriptorRef(rawDesc)

	sess1 := coord.AllocateSessionID()
	sessUnadmitted := coord.AllocateSessionID()

	chunkSize := uint64(32 * 1024) // 3 chunks
	ma, grant1, _, err := coord.AcquireOrJoinOffer(sess1, rawDesc, desc, descRef, chunkSize, chunkSize, 1)
	if err != nil || grant1 == nil || grant1.StartChunkIdx != 0 || grant1.ChunkCount != 1 {
		t.Fatalf("AcquireOrJoinOffer sess1: grant=%+v err=%v", grant1, err)
	}

	// Unadmitted session tries RecordPut -> MUST fail with ErrWireProtocol!
	if _, _, _, err := coord.RecordPut(ma, sessUnadmitted, umaispool.PutFrame{
		DescriptorRef: descRef,
		AttemptID:     grant1.AttemptID,
		TotalChunks:   grant1.TotalChunks,
	}, nil, false); !errors.Is(err, umaispool.ErrWireProtocol) {
		t.Fatalf("expected ErrWireProtocol for unadmitted RecordPut, got %v", err)
	}

	// Admitted sess1 sends valid PUT
	if _, _, _, err := coord.RecordPut(ma, sess1, umaispool.PutFrame{
		DescriptorRef: descRef,
		AttemptID:     grant1.AttemptID,
		TotalChunks:   grant1.TotalChunks,
	}, nil, false); err != nil {
		t.Fatalf("RecordPut sess1: %v", err)
	}

	// Admitted sess1 tries to send UNGRANTED chunk index 2 (only chunk 0 was granted!) -> MUST fail with ErrWireProtocol BEFORE calling WriteChunk!
	_, len2, _ := umaispool.ExpectedChunkRange(desc.TotalContentBytes, chunkSize, 2)
	if _, _, _, err := coord.WriteAndAdvanceChunk(ma, sess1, umaispool.ChunkHeader{
		DescriptorRef: descRef,
		AttemptID:     grant1.AttemptID,
		ChunkIndex:    2,
		ChunkByteLen:  len2,
	}, bytes.NewReader(body[2*chunkSize:]), 1); !errors.Is(err, umaispool.ErrWireProtocol) {
		t.Fatalf("expected ErrWireProtocol for ungranted chunk 2, got %v", err)
	}
	if sink.writeChunkCalls.Load() != 0 {
		t.Fatalf("ungranted chunk MUST NOT invoke SinkAttempt.WriteChunk (calls=%d)", sink.writeChunkCalls.Load())
	}

	// 2. Healthy slow writer on chunk 0 crossing the 60ms LeaseDuration (~160ms total trickle) while sess2 tries to join mid-write!
	_, len0, _ := umaispool.ExpectedChunkRange(desc.TotalContentBytes, chunkSize, 0)
	slowReader := &trickleReader{data: body[:len0], stepBytes: 4096, stepDelay: 20 * time.Millisecond} // 8 * 20ms = 160ms > 60ms LeaseDuration!
	sess2 := coord.AllocateSessionID()

	var wg sync.WaitGroup
	var nextGrant1 *umaispool.RangeGrant
	var slowErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		nextGrant1, _, _, slowErr = coord.WriteAndAdvanceChunk(ma, sess1, umaispool.ChunkHeader{
			DescriptorRef: descRef,
			AttemptID:     grant1.AttemptID,
			ChunkIndex:    0,
			ChunkByteLen:  len0,
		}, slowReader, 1)
	}()

	// After 90ms (> 60ms LeaseDuration), sess2 joins! Because sess1 is a healthy slow writer making progress,
	// sess2 MUST get chunk 1 (NOT steal chunk 0 concurrently from sess1!).
	time.Sleep(90 * time.Millisecond)
	_, grant2, _, joinErr := coord.AcquireOrJoinOffer(sess2, rawDesc, desc, descRef, chunkSize, chunkSize, 1)
	if joinErr != nil || grant2 == nil {
		t.Fatalf("sess2 join during healthy slow write failed: grant=%+v err=%v", grant2, joinErr)
	}
	if grant2.StartChunkIdx == 0 {
		t.Fatalf("healthy slow writer's active chunk 0 must NOT be stolen concurrently while making progress; got grant2=%+v", grant2)
	}

	// 3. Disconnected writer on chunk 1 (EOF mid-chunk) while sess2 actively owns chunk 1!
	_, len1, _ := umaispool.ExpectedChunkRange(desc.TotalContentBytes, chunkSize, 1)
	_, _, _, dropErr := coord.WriteAndAdvanceChunk(ma, sess2, umaispool.ChunkHeader{
		DescriptorRef: descRef,
		AttemptID:     grant2.AttemptID,
		ChunkIndex:    1,
		ChunkByteLen:  len1,
	}, bytes.NewReader(body[chunkSize:chunkSize+1024]), 1) // Truncated mid-chunk!
	if !errors.Is(dropErr, io.ErrUnexpectedEOF) {
		t.Fatalf("expected ErrUnexpectedEOF on disconnected writer, got %v", dropErr)
	}
	coord.ReleaseSessionLeases(sess2)

	wg.Wait()
	if slowErr != nil {
		t.Fatalf("healthy slow writer failed across lease deadline: %v", slowErr)
	}
	if sink.maxConcurrentWr.Load() > 1 {
		t.Fatalf("concurrent writers raced on the same chunk index: maxConcurrent=%d", sink.maxConcurrentWr.Load())
	}

	// Finish remaining chunks: whichever chunk (1 or 2) sess1 received in nextGrant1, write it; then sess3 finishes the remaining one!
	completed := map[uint64]bool{0: true}
	if nextGrant1 != nil {
		offN, lenN, _ := umaispool.ExpectedChunkRange(desc.TotalContentBytes, chunkSize, nextGrant1.StartChunkIdx)
		_, _, _, err = coord.WriteAndAdvanceChunk(ma, sess1, umaispool.ChunkHeader{
			DescriptorRef: descRef,
			AttemptID:     nextGrant1.AttemptID,
			ChunkIndex:    nextGrant1.StartChunkIdx,
			ChunkByteLen:  lenN,
		}, bytes.NewReader(body[offN:offN+lenN]), 1)
		if err != nil {
			t.Fatalf("sess1 next chunk %d write: %v", nextGrant1.StartChunkIdx, err)
		}
		completed[nextGrant1.StartChunkIdx] = true
	}
	coord.ReleaseSessionLeases(sess1)
	sess3 := coord.AllocateSessionID()
	_, grant3, _, err := coord.AcquireOrJoinOffer(sess3, rawDesc, desc, descRef, chunkSize, chunkSize, 2)
	if err != nil || grant3 == nil || completed[grant3.StartChunkIdx] {
		t.Fatalf("expected sess3 to reclaim remaining uncompleted chunk, got grant=%+v err=%v", grant3, err)
	}
	off3, len3, _ := umaispool.ExpectedChunkRange(desc.TotalContentBytes, chunkSize, grant3.StartChunkIdx)
	_, shouldCommit, _, err := coord.WriteAndAdvanceChunk(ma, sess3, umaispool.ChunkHeader{
		DescriptorRef: descRef,
		AttemptID:     grant3.AttemptID,
		ChunkIndex:    grant3.StartChunkIdx,
		ChunkByteLen:  len3,
	}, bytes.NewReader(body[off3:off3+len3]), 2)
	if err != nil || !shouldCommit {
		t.Fatalf("expected sess3 chunk %d to complete attempt: shouldCommit=%v err=%v", grant3.StartChunkIdx, shouldCommit, err)
	}
	if _, err := coord.FinalizeCommit(ma); err != nil {
		t.Fatalf("FinalizeCommit: %v", err)
	}
	if !bytes.Equal(sink.deliveredBodies[desc.ScopedKey().CanonicalString()], body) {
		t.Fatalf("final committed body mismatch after slow-writer + disconnect handover")
	}
}

type trickleReader struct {
	data      []byte
	off       int
	stepBytes int
	stepDelay time.Duration
}

func (tr *trickleReader) Read(p []byte) (int, error) {
	if tr.off >= len(tr.data) {
		return 0, io.EOF
	}
	if tr.stepDelay > 0 {
		time.Sleep(tr.stepDelay)
	}
	n := tr.stepBytes
	if n > len(p) {
		n = len(p)
	}
	if n > len(tr.data)-tr.off {
		n = len(tr.data) - tr.off
	}
	copy(p[:n], tr.data[tr.off:tr.off+n])
	tr.off += n
	return n, nil
}

// -----------------------------------------------------------------------------
// Finding 1.4: Validate ACK Authority Before Calling Source.Retire + Lost-ACK Recovery
// -----------------------------------------------------------------------------

func TestPass1_1_4_AckAuthorityBeforeSourceRetire_And_LostAckRecovery(t *testing.T) {
	payload := []byte("ack-auth-payload")
	sha := sha256.Sum256(payload)
	desc := umaispool.Descriptor{
		Version:           1,
		SenderID:          "app-a",
		ReceiverID:        "app-b",
		ExchangeScope:     "user:alice",
		MessageID:         "ack-auth-001",
		TotalContentBytes: uint64(len(payload)),
		Parts:             []umaispool.PartDescriptor{{ByteLength: uint64(len(payload)), SHA256: &sha}},
	}
	rawDesc, _ := umaispool.EncodeDescriptor(desc)
	descRef, _ := umaispool.ComputeDescriptorRef(rawDesc)
	offered := umaispool.OfferedMessage{
		Key:             desc.ScopedKey(),
		Descriptor:      desc,
		DescriptorBytes: rawDesc,
		DescriptorRef:   descRef,
	}

	var wrongRef [32]byte
	wrongRef[0] = 0xAA

	badAcks := []struct {
		name string
		ack  umaispool.AckFrame
	}{
		{
			name: "unsolicited_message_id",
			ack: umaispool.AckFrame{
				Key:           umaispool.ScopedKey{SenderID: "app-a", ReceiverID: "app-b", ExchangeScope: "user:alice", MessageID: "never-offered-999"},
				DescriptorRef: descRef,
			},
		},
		{
			name: "wrong_exchange_scope",
			ack: umaispool.AckFrame{
				Key:           umaispool.ScopedKey{SenderID: "app-a", ReceiverID: "app-b", ExchangeScope: "user:other", MessageID: "ack-auth-001"},
				DescriptorRef: descRef,
			},
		},
		{
			name: "wrong_descriptor_ref",
			ack: umaispool.AckFrame{
				Key:           desc.ScopedKey(),
				DescriptorRef: wrongRef,
			},
		},
		{
			name: "wrong_receiver_identity",
			ack: umaispool.AckFrame{
				Key:           umaispool.ScopedKey{SenderID: "app-a", ReceiverID: "app-c", ExchangeScope: "user:alice", MessageID: "ack-auth-001"},
				DescriptorRef: descRef,
			},
		},
	}

	for _, tc := range badAcks {
		t.Run(tc.name, func(t *testing.T) {
			recSrc := &recordingCustomSource{
				items:  []umaispool.OfferedMessage{offered},
				bodies: map[string][]byte{offered.Key.CanonicalString(): payload},
			}
			epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
				LocalIdentity: "app-a",
				PeerIdentity:  "app-b",
				AllowedScopes: []string{"user:alice"},
				Source:        recSrc,
			})
			cA, cRogueB := duplexStreamPair()
			errCh := make(chan error, 1)
			go func() {
				_, err := epA.RunSyncSession(context.Background(), cA)
				_ = cA.Close()
				errCh <- err
			}()

			// Rogue peer B exchanges valid HELLO, reads OFFER, then injects unauthorized ACK!
			helloB, _ := umaispool.EncodeHelloFrame(umaispool.HelloFrame{
				WireVersion:         2,
				ProfileID:           umaispool.ProfileUMAIMTLS1,
				EndpointID:          "app-b",
				Scopes:              []string{"user:alice"},
				MaxMessageBytes:     10 << 20,
				MaxChunkBytes:       4 << 20,
				MaxChunksPerMessage: 16,
				MaxInFlightChunks:   1,
			})
			_, _ = cRogueB.Write(helloB)
			// Read A's HELLO + OFFER
			if ft, _, err := umaispool.ReadFrameHeader(cRogueB); err != nil || ft != umaispool.FrameHello {
				t.Fatalf("reading A HELLO: ft=%v err=%v", ft, err)
			}
			if ft, _, err := umaispool.ReadFrameHeader(cRogueB); err != nil || ft != umaispool.FrameOffer {
				t.Fatalf("reading A OFFER: ft=%v err=%v", ft, err)
			}
			badAckWire, _ := umaispool.EncodeAckFrame(tc.ack)
			_, _ = cRogueB.Write(badAckWire)
			_ = cRogueB.Close()

			runErr := <-errCh
			if !errors.Is(runErr, umaispool.ErrWireProtocol) {
				t.Fatalf("expected ErrWireProtocol on %s, got %v", tc.name, runErr)
			}
			if len(recSrc.retireCalls) != 0 {
				t.Fatalf("unauthorized ACK (%s) MUST NOT invoke Source.Retire; got %d calls", tc.name, len(recSrc.retireCalls))
			}
		})
	}

	// Preserve lost-ACK recovery: pre-accepted sink returns durable ACK upon matching re-offer on a fresh authorized path!
	sinkB := newCustomRecSink(false, 0)
	sinkB.accepted[desc.ScopedKey().CanonicalString()] = umaispool.AcceptedRecord{
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "user:alice",
		MessageID:     "ack-auth-001",
		DescriptorRef: hex.EncodeToString(descRef[:]),
		AcceptedAt:    time.Now().UTC(),
	}
	recSrcOK := &recordingCustomSource{
		items:  []umaispool.OfferedMessage{offered},
		bodies: map[string][]byte{offered.Key.CanonicalString(): payload},
	}
	epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		AllowedScopes: []string{"user:alice"},
		Source:        recSrcOK,
	})
	epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		AllowedScopes: []string{"user:alice"},
		Sink:          sinkB,
	})
	if _, _, err := umaispool.SyncPair(context.Background(), epA, epB); err != nil {
		t.Fatalf("lost-ACK recovery SyncPair failed: %v", err)
	}
	if len(recSrcOK.retireCalls) != 1 || recSrcOK.retireCalls[0].DescriptorRef != descRef {
		t.Fatalf("expected exactly 1 Retire call on lost-ACK recovery, got %+v", recSrcOK.retireCalls)
	}
}

// -----------------------------------------------------------------------------
// Finding 1.5: Single Finalizer on Concurrent Empty Message + Cancellation Overlap
// -----------------------------------------------------------------------------

func TestPass1_1_5_SingleFinalizer_ConcurrentEmptyMessage_And_CancelOverlap(t *testing.T) {
	sink := newCustomRecSink(false, 40*time.Millisecond) // Deliberate 40ms commit window to force concurrency overlap!
	coord := umaispool.NewAttemptCoordinator(umaispool.CoordinatorConfig{
		Sink:          sink,
		LeaseDuration: 5 * time.Second,
		AttemptTTL:    30 * time.Second,
	})

	desc := umaispool.Descriptor{
		Version:           1,
		SenderID:          "app-a",
		ReceiverID:        "app-b",
		ExchangeScope:     "user:empty",
		MessageID:         "empty-race-001",
		TotalContentBytes: 0,
		Parts:             []umaispool.PartDescriptor{{ByteLength: 0}},
	}
	rawDesc, _ := umaispool.EncodeDescriptor(desc)
	descRef, _ := umaispool.ComputeDescriptorRef(rawDesc)

	const numPeers = 6
	sessIDs := make([]uint64, numPeers)

	// All 6 peers acquire/join the SAME empty attempt before calling RecordPut + FinalizeCommit concurrently!
	grants := make([]*umaispool.RangeGrant, numPeers)
	for i := 0; i < numPeers; i++ {
		sessIDs[i] = coord.AllocateSessionID()
		_, g, _, err := coord.AcquireOrJoinOffer(sessIDs[i], rawDesc, desc, descRef, 4<<20, 4<<20, 1)
		if err != nil || g == nil {
			t.Fatalf("peer %d AcquireOrJoinOffer failed: g=%+v err=%v", i, g, err)
		}
		grants[i] = g
	}
	attemptID := grants[0].AttemptID
	managed, ok := coord.LookupByAttemptID(attemptID)
	if !ok {
		t.Fatalf("LookupByAttemptID failed")
	}

	startCh := make(chan struct{})
	var wg sync.WaitGroup
	var finalizerWinners atomic.Int32
	results := make([]umaispool.CommitResult, numPeers)
	errs := make([]error, numPeers)

	for i := 0; i < numPeers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			shouldFin, already, waitFin, err := coord.RecordPut(managed, sessIDs[idx], umaispool.PutFrame{
				DescriptorRef: descRef,
				AttemptID:     attemptID,
				TotalChunks:   0,
			}, nil, false)
			if err != nil {
				errs[idx] = err
				return
			}
			if already != nil {
				results[idx] = *already
				return
			}
			if shouldFin {
				finalizerWinners.Add(1)
			}
			_ = waitFin
			// Even if multiple goroutines invoke FinalizeCommit concurrently, only ONE may call SinkAttempt.Commit()!
			res, fErr := coord.FinalizeCommit(managed)
			results[idx] = res
			errs[idx] = fErr
		}(i)
	}

	// Overlapping cancellation / AbortAll mid-finalization must NOT panic or double-close doneCh!
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-startCh
		time.Sleep(15 * time.Millisecond)
		coord.AbortAttempt(managed, umaispool.ErrRelayClosed)
		coord.AbortAll()
	}()

	close(startCh)
	wg.Wait()

	if sink.commitCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 SinkAttempt.Commit() call across %d concurrent empty deliveries, got %d", numPeers, sink.commitCalls.Load())
	}
	if finalizerWinners.Load() != 1 {
		t.Fatalf("expected exactly 1 finalizer winner from RecordPut, got %d", finalizerWinners.Load())
	}
	for i := 0; i < numPeers; i++ {
		if errs[i] != nil || results[i].AcceptedAt.IsZero() {
			t.Fatalf("peer %d did not observe successful terminal CommitResult: res=%+v err=%v", i, results[i], errs[i])
		}
	}
}

// -----------------------------------------------------------------------------
// Finding 2.1: Preserve .committing/ Snapshot When Crash Recovery Hits Read Error
// -----------------------------------------------------------------------------

func TestPass1_2_1_CrashRecovery_PreservesCommittingOnReadError_And_PublishesOnce(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 read-error simulation does not block root")
	}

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

	payload := []byte("critical-accepted-content-must-survive-read-error")
	sha := sha256.Sum256(payload)
	desc := umaispool.Descriptor{
		Version:           1,
		SenderID:          "app-a",
		ReceiverID:        "app-b",
		ExchangeScope:     "user:alice",
		MessageID:         "crash-preserve-001",
		TotalContentBytes: uint64(len(payload)),
		Parts:             []umaispool.PartDescriptor{{ByteLength: uint64(len(payload)), SHA256: &sha}},
	}
	rawDesc, _ := umaispool.EncodeDescriptor(desc)
	sigHex, _ := umaispool.SignDescriptor(privA, rawDesc)

	// Commit normally first, then simulate an interrupted inbox publication by moving inbox/m-* back into .committing/m-*
	// while accepted.json already records acceptance!
	if _, err := store1.AcceptDescriptorMessage(rawDesc, []io.Reader{bytes.NewReader(payload)}, sigHex, true); err != nil {
		t.Fatalf("AcceptDescriptorMessage: %v", err)
	}
	dirKey, _ := umaispool.ScopedStorageDirKey(desc.ScopedKey())
	inboxPath := filepath.Join(dataDir, "inbox", dirKey)
	commPath := filepath.Join(dataDir, ".committing", dirKey)
	if err := os.Rename(inboxPath, commPath); err != nil {
		t.Fatalf("simulating interrupted inbox publish rename: %v", err)
	}

	// Inject temporary read error on .committing/<dir>/descriptor.cbor
	descFile := filepath.Join(commPath, "descriptor.cbor")
	if err := os.Chmod(descFile, 0000); err != nil {
		t.Fatalf("chmod 0000: %v", err)
	}
	defer os.Chmod(descFile, 0600)

	// Restart #1 MUST return a recovery error AND preserve .committing/<dir> intact!
	if _, err := umaispool.NewStorage(dataDir, 16<<20); err == nil {
		t.Fatalf("expected NewStorage restart #1 to report recovery error on unreadable .committing snapshot")
	}
	if _, statErr := os.Stat(commPath); statErr != nil {
		t.Fatalf(".committing snapshot was deleted during failed recovery! statErr=%v", statErr)
	}

	// Clear temporary read error and restart #2 -> MUST publish original content into inbox/ exactly once!
	if err := os.Chmod(descFile, 0600); err != nil {
		t.Fatalf("chmod 0600: %v", err)
	}
	store2, err := umaispool.NewStorage(dataDir, 16<<20)
	if err != nil {
		t.Fatalf("NewStorage restart #2 failed after restoring readability: %v", err)
	}
	gotBytes, err := store2.ReadInboxPrincipalScoped(desc.ScopedKey())
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("recovered inbox payload mismatch: err=%v got=%q", err, string(gotBytes))
	}
	if _, statErr := os.Stat(commPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected .committing snapshot to be published out of .committing, statErr=%v", statErr)
	}

	// Deliberate deletion of published inbox message MUST still work and preserve accepted.json!
	if err := store2.DeleteInboxMessageScoped(desc.ScopedKey()); err != nil {
		t.Fatalf("DeleteInboxMessageScoped: %v", err)
	}
	store3, err := umaispool.NewStorage(dataDir, 16<<20)
	if err != nil {
		t.Fatalf("NewStorage restart #3 after deliberate deletion: %v", err)
	}
	if !store3.IsAcceptedScoped(desc.ScopedKey()) {
		t.Fatalf("accepted record lost after deliberate inbox deletion")
	}
	if _, err := store3.GetInboxMessageScoped(desc.ScopedKey()); !errors.Is(err, umaispool.ErrNotFound) {
		t.Fatalf("deleted inbox message unexpectedly reappeared: err=%v", err)
	}
}

// -----------------------------------------------------------------------------
// Finding 2.2: Allow Signed Receipt (UMAI-ACK-V2) for an Unsigned Outbox Message
// -----------------------------------------------------------------------------

func TestPass1_2_2_SignedReceiptRetiresUnsignedOutboxMessage(t *testing.T) {
	dataDir := t.TempDir()
	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)

	// Publish an UNSIGNED outbox message (no UMAI-SIG-V2 object signature!)
	msg, err := umaispool.Publish(umaispool.PublishRequest{
		DataDir:       dataDir,
		ID:            "unsigned-out-001",
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "user:alice",
		Payload:       umaispool.BytesPayload([]byte("unsigned-body-bytes")),
		AllowUnsigned: true,
	})
	if err != nil {
		t.Fatalf("Publish unsigned: %v", err)
	}
	if msg.Signature != "" {
		t.Fatalf("expected empty object signature for unsigned message, got %q", msg.Signature)
	}

	storeA, err := umaispool.NewStorage(dataDir, 16<<20)
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	_ = storeA.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		ExchangeScope: "user:alice",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})

	ref, _ := msg.DescriptorRefBytes()
	var otherRef [32]byte
	otherRef[0] = 0x55
	otherReceipt, _ := umaispool.SignDescriptorReceipt(privB, otherRef)
	validReceipt, _ := umaispool.SignDescriptorReceipt(privB, ref)

	// 1. Missing receipt -> MUST fail and keep message in outbox
	if err := storeA.AcknowledgeOutbox([]umaispool.AckConfirmation{{Key: msg.ScopedKey(), DescriptorRef: ref, AckReceipt: ""}}, true); err == nil {
		t.Fatalf("expected missing required receipt to fail")
	}
	// 2. Invalid receipt -> MUST fail and keep message in outbox
	if err := storeA.AcknowledgeOutbox([]umaispool.AckConfirmation{{Key: msg.ScopedKey(), DescriptorRef: ref, AckReceipt: "deadbeef"}}, true); err == nil {
		t.Fatalf("expected invalid receipt to fail")
	}
	// 3. Valid receipt for ANOTHER descriptor -> MUST fail and keep message in outbox
	if err := storeA.AcknowledgeOutbox([]umaispool.AckConfirmation{{Key: msg.ScopedKey(), DescriptorRef: ref, AckReceipt: otherReceipt}}, true); err == nil {
		t.Fatalf("expected receipt for different descriptorRef to fail")
	}
	outStill, _ := storeA.ListOutbox()
	if len(outStill) != 1 {
		t.Fatalf("rejected ACKs must leave unsigned message in outbox, got %d", len(outStill))
	}

	// 4. Valid UMAI-ACK-V2 receipt signed by receiver B over exact DescriptorRef -> MUST retire unsigned message!
	if err := storeA.AcknowledgeOutbox([]umaispool.AckConfirmation{{Key: msg.ScopedKey(), DescriptorRef: ref, AckReceipt: validReceipt}}, true); err != nil {
		t.Fatalf("valid signed receipt must retire unsigned outbox message per SPEC 9.2: %v", err)
	}
	outAfter, _ := storeA.ListOutbox()
	if len(outAfter) != 0 {
		t.Fatalf("expected 0 outbox messages after valid signed receipt, got %d", len(outAfter))
	}
}

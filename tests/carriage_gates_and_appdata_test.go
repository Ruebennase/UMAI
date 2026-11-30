package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

// -----------------------------------------------------------------------------
// Consolidated Brief Section 8: Carriage Gates & Application Data Suite
// -----------------------------------------------------------------------------

func newGateTestStoragePair(t *testing.T) (*umaispool.Storage, *umaispool.Storage, ed25519.PublicKey, ed25519.PrivateKey, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)

	stA, err := umaispool.NewStorage(t.TempDir(), 16<<20)
	if err != nil {
		t.Fatalf("NewStorage A: %v", err)
	}
	if err := stA.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	}); err != nil {
		t.Fatalf("SetSigningConfig A: %v", err)
	}

	stB, err := umaispool.NewStorage(t.TempDir(), 16<<20)
	if err != nil {
		t.Fatalf("NewStorage B: %v", err)
	}
	if err := stB.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	}); err != nil {
		t.Fatalf("SetSigningConfig B: %v", err)
	}
	return stA, stB, pubA, privA, pubB, privB
}

func runLiveSessionPair(t *testing.T, ctx context.Context, epA, epB *umaispool.Endpoint, wakeA, wakeB <-chan struct{}) (<-chan umaispool.SessionStats, <-chan umaispool.SessionStats) {
	t.Helper()
	cA, cB := duplexStreamPair()
	chA := make(chan umaispool.SessionStats, 1)
	chB := make(chan umaispool.SessionStats, 1)

	go func() {
		defer cA.Close()
		st, _ := epA.RunLiveSession(ctx, cA, wakeA)
		chA <- st
	}()
	go func() {
		defer cB.Close()
		st, _ := epB.RunLiveSession(ctx, cB, wakeB)
		chB <- st
	}()
	go func() {
		<-ctx.Done()
		_ = cA.Close()
		_ = cB.Close()
	}()
	return chA, chB
}

// 1. Both gates nil: everything carries (regression).
func TestCarriageGates_1_BothGatesNil_EverythingCarries(t *testing.T) {
	stA, stB, _, _, _, _ := newGateTestStoragePair(t)

	m1, err := stA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "nil-gates-001",
		AppData: nil,
		Payload: umaispool.BytesPayload([]byte("msg-one")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox 1: %v", err)
	}
	m2, err := stA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "nil-gates-002",
		AppData: []byte("arbitrary-opaque-bytes-\x00\xff"),
		Payload: umaispool.BytesPayload([]byte("msg-two")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox 2: %v", err)
	}

	epA, err := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		Source:        stA,
	})
	if err != nil {
		t.Fatalf("NewEndpoint A: %v", err)
	}
	epB, err := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		Sink:          stB,
	})
	if err != nil {
		t.Fatalf("NewEndpoint B: %v", err)
	}

	statsA, statsB, err := umaispool.SyncPair(context.Background(), epA, epB)
	if err != nil {
		t.Fatalf("SyncPair: %v", err)
	}
	if len(statsA.Retired) != 2 || len(statsB.Accepted) != 2 {
		t.Fatalf("expected 2 carried & retired messages with nil gates, got A=%+v B=%+v", statsA, statsB)
	}
	if !stB.IsAcceptedKey(m1.MessageKey()) || !stB.IsAcceptedKey(m2.MessageKey()) {
		t.Fatalf("expected both messages accepted on B")
	}
}

// 2. Sender NotThisSession: not re-offered on that session; offered on a new one.
func TestCarriageGates_2_SenderNotThisSession_SkippedForSession_OfferedOnNewSession(t *testing.T) {
	stA, stB, _, _, _, _ := newGateTestStoragePair(t)

	msg, err := stA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "sender-not-this-sess-001",
		AppData: []byte("hold-me"),
		Payload: umaispool.BytesPayload([]byte("held-on-session-1")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox: %v", err)
	}

	var allowOffer atomic.Bool
	var senderGateCalls atomic.Int32
	var receiverGateCalls atomic.Int32

	makePair := func() (*umaispool.Endpoint, *umaispool.Endpoint) {
		epA, err := umaispool.NewEndpoint(umaispool.EndpointConfig{
			LocalIdentity: "app-a",
			PeerIdentity:  "app-b",
			Source:        stA,
			OfferPolicy: func(_ umaispool.Principal, _ []byte, _ umaispool.OfferFacts, _ []byte) umaispool.OfferDecision {
				senderGateCalls.Add(1)
				if !allowOffer.Load() {
					return umaispool.OfferNotThisSession()
				}
				return umaispool.OfferCarry()
			},
		})
		if err != nil {
			t.Fatalf("NewEndpoint A: %v", err)
		}
		epB, err := umaispool.NewEndpoint(umaispool.EndpointConfig{
			LocalIdentity: "app-b",
			PeerIdentity:  "app-a",
			Sink:          stB,
			AdmissionPolicy: func(_ umaispool.Principal, _ []byte, _ umaispool.OfferFacts, _ []byte) umaispool.AdmissionDecision {
				receiverGateCalls.Add(1)
				return umaispool.AdmissionCarry()
			},
		})
		if err != nil {
			t.Fatalf("NewEndpoint B: %v", err)
		}
		return epA, epB
	}

	// Session 1: OfferPolicy returns NotThisSession; flipping allowOffer=true and waking Session 1
	// MUST NOT re-ask OfferPolicy or offer the message on Session 1!
	epA1, epB1 := makePair()
	ctx1, cancel1 := context.WithCancel(context.Background())
	wakeA1 := make(chan struct{}, 8)
	chA1, chB1 := runLiveSessionPair(t, ctx1, epA1, epB1, wakeA1, nil)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && senderGateCalls.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if senderGateCalls.Load() != 1 {
		t.Fatalf("expected OfferPolicy to be called once on Session 1, got %d", senderGateCalls.Load())
	}

	// Even if policy condition flips and wakeCh fires multiple times on Session 1, it stays muted for Session 1!
	allowOffer.Store(true)
	for i := 0; i < 3; i++ {
		wakeA1 <- struct{}{}
		time.Sleep(30 * time.Millisecond)
	}
	cancel1()
	<-chA1
	<-chB1

	if senderGateCalls.Load() != 1 {
		t.Fatalf("NotThisSession message was re-evaluated %d times on Session 1 (want 1)", senderGateCalls.Load())
	}
	if receiverGateCalls.Load() != 0 || stB.IsAcceptedKey(msg.MessageKey()) {
		t.Fatalf("NotThisSession message should never have been offered to receiver on Session 1")
	}

	// Session 2: Fresh session starts clean -> OfferPolicy is asked again and message delivers!
	epA2, epB2 := makePair()
	stA2, stB2, err := umaispool.SyncPair(context.Background(), epA2, epB2)
	if err != nil {
		t.Fatalf("Session 2 SyncPair: %v", err)
	}
	if len(stA2.Retired) != 1 || len(stB2.Accepted) != 1 || !stB.IsAcceptedKey(msg.MessageKey()) {
		t.Fatalf("expected message to be offered and accepted on Session 2, got A=%+v B=%+v", stA2, stB2)
	}
}

// 3. Sender RetryAfter(d): gate re-asked after d, not before; not offered without asking.
func TestCarriageGates_3_SenderRetryAfter_NotAskedBeforeDeadline_NeverOfferedWithoutAsking(t *testing.T) {
	stA, stB, _, _, _, _ := newGateTestStoragePair(t)

	// Subtest A: After 1s RetryAfter deadline passes, sender MUST ask OfferPolicy again BEFORE offering —
	// if OfferPolicy then answers NotThisSession, zero OFFERs ever reach receiver!
	msgNeverCarry, err := stA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "sender-retry-then-deny",
		Payload: umaispool.BytesPayload([]byte("must-ask-before-offering")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox: %v", err)
	}

	var mu sync.Mutex
	var askTimes []time.Time
	var rxSawOffer atomic.Int32

	epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		Source:        stA,
		OfferPolicy: func(_ umaispool.Principal, _ []byte, _ umaispool.OfferFacts, _ []byte) umaispool.OfferDecision {
			mu.Lock()
			askTimes = append(askTimes, time.Now())
			n := len(askTimes)
			mu.Unlock()
			if n == 1 {
				return umaispool.OfferRetryAfter(1 * time.Second)
			}
			return umaispool.OfferNotThisSession()
		},
	})
	epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		Sink:          stB,
		AdmissionPolicy: func(_ umaispool.Principal, _ []byte, _ umaispool.OfferFacts, _ []byte) umaispool.AdmissionDecision {
			rxSawOffer.Add(1)
			return umaispool.AdmissionCarry()
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	wakeA := make(chan struct{}, 8)
	chA, chB := runLiveSessionPair(t, ctx, epA, epB, wakeA, nil)

	// Wait for initial gate ask #1
	for i := 0; i < 100; i++ {
		mu.Lock()
		c := len(askTimes)
		mu.Unlock()
		if c >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Poke wakeA repeatedly BEFORE 1s elapses -> gate MUST NOT be re-asked early!
	for i := 0; i < 4; i++ {
		time.Sleep(100 * time.Millisecond)
		wakeA <- struct{}{}
	}
	mu.Lock()
	earlyCount := len(askTimes)
	mu.Unlock()
	if earlyCount != 1 {
		cancel()
		t.Fatalf("sender OfferPolicy was re-asked BEFORE 1s RetryAfter elapsed (count=%d at ~400ms)", earlyCount)
	}

	// Wait for 1s timer to fire and re-ask OfferPolicy (#2) WITHOUT any external wake!
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		mu.Lock()
		c := len(askTimes)
		mu.Unlock()
		if c >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-chA
	<-chB

	mu.Lock()
	if len(askTimes) != 2 {
		mu.Unlock()
		t.Fatalf("expected OfferPolicy to be asked twice (initial + after 1s timer), got %d", len(askTimes))
	}
	gap := askTimes[1].Sub(askTimes[0])
	mu.Unlock()
	if gap < 950*time.Millisecond {
		t.Fatalf("expected >= ~1s between OfferRetryAfter(1s) and second gate check, got %v", gap)
	}
	if rxSawOffer.Load() != 0 || stB.IsAcceptedKey(msgNeverCarry.MessageKey()) {
		t.Fatalf("message was offered without OfferPolicy returning Carry! rxSawOffer=%d", rxSawOffer.Load())
	}

	// Subtest B: OfferRetryAfter(1s) followed by OfferCarry() delivers on the SAME live session!
	refNever, _ := msgNeverCarry.DescriptorRefBytes()
	_ = stA.CancelOutbox(msgNeverCarry.MessageKey(), refNever)

	msgDeliver, _ := stA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "sender-retry-then-carry",
		Payload: umaispool.BytesPayload([]byte("deliver-after-1s-timer")),
	})
	var asksB atomic.Int32
	epA2, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		Source:        stA,
		OfferPolicy: func(_ umaispool.Principal, _ []byte, _ umaispool.OfferFacts, _ []byte) umaispool.OfferDecision {
			if asksB.Add(1) == 1 {
				return umaispool.OfferRetryAfter(500 * time.Millisecond) // clamped to 1s!
			}
			return umaispool.OfferCarry()
		},
	})
	epB2, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		Sink:          stB,
	})
	ctx2, cancel2 := context.WithCancel(context.Background())
	chA2, chB2 := runLiveSessionPair(t, ctx2, epA2, epB2, nil, nil)
	t0 := time.Now()
	deadline2 := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline2) && !stB.IsAcceptedKey(msgDeliver.MessageKey()) {
		time.Sleep(20 * time.Millisecond)
	}
	elapsed := time.Since(t0)
	cancel2()
	<-chA2
	<-chB2
	if !stB.IsAcceptedKey(msgDeliver.MessageKey()) {
		t.Fatalf("expected message to deliver after OfferRetryAfter timer elapsed")
	}
	if elapsed < 950*time.Millisecond {
		t.Fatalf("expected sub-second duration to be clamped to >= 1s, delivered in %v", elapsed)
	}
}

// 4. Receiver RetryAfter(d): REFUSE{After, d} on the wire; sender re-offers after d; receiver gate consulted again.
func TestCarriageGates_4_ReceiverRetryAfter_WireRefuseAndTimedReOffer(t *testing.T) {
	stA, stB, _, _, _, _ := newGateTestStoragePair(t)

	msg, err := stA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "rx-retry-after-001",
		AppData: []byte("windowed-payload"),
		Payload: umaispool.BytesPayload([]byte("deliver-on-reoffer")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox: %v", err)
	}

	var senderAsks atomic.Int32
	var rxAsks atomic.Int32
	var seenRefusal atomic.Value

	epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		Source:        stA,
		OfferPolicy: func(_ umaispool.Principal, _ []byte, _ umaispool.OfferFacts, _ []byte) umaispool.OfferDecision {
			senderAsks.Add(1)
			return umaispool.OfferCarry()
		},
		OnRefusal: func(ev umaispool.RefusalEvent) {
			seenRefusal.Store(ev)
		},
	})
	epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		Sink:          stB,
		AdmissionPolicy: func(_ umaispool.Principal, _ []byte, _ umaispool.OfferFacts, _ []byte) umaispool.AdmissionDecision {
			if rxAsks.Add(1) == 1 {
				return umaispool.AdmissionRetryAfter(1 * time.Second)
			}
			return umaispool.AdmissionCarry()
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	chA, chB := runLiveSessionPair(t, ctx, epA, epB, nil, nil)

	tStart := time.Now()
	deadline := time.Now().Add(3500 * time.Millisecond)
	for time.Now().Before(deadline) {
		outA, _ := stA.ListOutbox()
		if stB.IsAcceptedKey(msg.MessageKey()) && len(outA) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	elapsed := time.Since(tStart)
	cancel()
	<-chA
	<-chB

	if !stB.IsAcceptedKey(msg.MessageKey()) {
		t.Fatalf("expected message accepted after receiver AdmissionRetryAfter(1s) re-offer")
	}
	if elapsed < 950*time.Millisecond {
		t.Fatalf("expected re-offer to wait ~1s, completed in %v", elapsed)
	}
	ev, ok := seenRefusal.Load().(umaispool.RefusalEvent)
	if !ok || ev.Outcome != umaispool.OutcomePolicyRefused || ev.Retry != umaispool.RetryAfter || ev.RetryAfterSeconds == nil || *ev.RetryAfterSeconds != 1 {
		t.Fatalf("expected wire REFUSE{OutcomePolicyRefused, RetryAfter, 1}, got %+v", seenRefusal.Load())
	}
	if senderAsks.Load() < 2 {
		t.Fatalf("expected sender OfferPolicy to be asked again before re-offering, got %d", senderAsks.Load())
	}
	if rxAsks.Load() != 2 {
		t.Fatalf("expected receiver AdmissionPolicy to be consulted twice, got %d", rxAsks.Load())
	}
}

// 5. Receiver Refuse: permanent, as today.
func TestCarriageGates_5_ReceiverRefuse_PermanentRetryNever(t *testing.T) {
	stA, stB, _, _, _, _ := newGateTestStoragePair(t)

	msg, _ := stA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "rx-perm-refuse-001",
		Payload: umaispool.BytesPayload([]byte("permanently-refused")),
	})

	var rxCalls atomic.Int32
	epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		Source:        stA,
	})
	epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		Sink:          stB,
		AdmissionPolicy: func(_ umaispool.Principal, _ []byte, _ umaispool.OfferFacts, _ []byte) umaispool.AdmissionDecision {
			rxCalls.Add(1)
			return umaispool.AdmissionRefuse(umaispool.OutcomePolicyRefused)
		},
	})

	stResA, _, err := umaispool.SyncPair(context.Background(), epA, epB)
	if err != nil {
		t.Fatalf("SyncPair: %v", err)
	}
	if len(stResA.Refusals) != 1 || stResA.Refusals[0].Retry != umaispool.RetryNever || stResA.Refusals[0].RetryAfterSeconds != nil {
		t.Fatalf("expected permanent REFUSE{RetryNever, nil}, got %+v", stResA.Refusals)
	}
	if stResA.PutFramesSent != 0 || stB.IsAcceptedKey(msg.MessageKey()) {
		t.Fatalf("permanently refused message must never send body or be accepted")
	}
}

// 6. HELLO.appData and descriptor.appData: 0, 256 and 257 bytes (the last rejected);
//    gates receive exact local Principal snapshot, peer HELLO bytes, OfferFacts (no CreatedAt), and message appData;
//    Principal.Context never travels on the wire.
func TestCarriageGates_6_AppDataBounds_ExactGateInputs_And_ContextNeverLeavesBackend(t *testing.T) {
	// Verify OfferFacts struct has strictly {Key, Ref, TotalBytes, Parts} and NO CreatedAt!
	factsType := reflect.TypeOf(umaispool.OfferFacts{})
	if _, hasCreatedAt := factsType.FieldByName("CreatedAt"); hasCreatedAt {
		t.Fatalf("OfferFacts MUST NOT contain CreatedAt")
	}
	if factsType.NumField() != 4 {
		t.Fatalf("expected OfferFacts to have exactly 4 fields (Key, Ref, TotalBytes, Parts), got %d", factsType.NumField())
	}

	b0 := []byte{}
	b256 := make([]byte, 256)
	for i := range b256 {
		b256[i] = byte(255 - i)
	}
	b257 := make([]byte, 257)

	// 257-byte appData MUST be rejected on Descriptor encode, Hello encode, and /relay/open!
	if _, err := umaispool.EncodeDescriptor(umaispool.Descriptor{
		Version:    1,
		SenderID:   "app-a",
		ReceiverID: "app-b",
		MessageID:  "bad-257",
		Parts:      []umaispool.PartDescriptor{{ByteLength: 0}},
		AppData:    b257,
	}); !errors.Is(err, umaispool.ErrInvalidAppData) {
		t.Fatalf("expected ErrInvalidAppData encoding 257-byte descriptor.appData, got %v", err)
	}
	if _, err := umaispool.EncodeHelloFrame(umaispool.HelloFrame{
		WireVersion:         2,
		ProfileID:           umaispool.ProfileUMAIMTLS1,
		EndpointID:          "app-a",
		AppData:             b257,
		MaxMessageBytes:     1 << 20,
		MaxChunkBytes:       1 << 20,
		MaxChunksPerMessage: 1,
		MaxInFlightChunks:   1,
	}); !errors.Is(err, umaispool.ErrInvalidAppData) {
		t.Fatalf("expected ErrInvalidAppData encoding 257-byte HELLO.appData, got %v", err)
	}

	// Test 0-byte and 256-byte HELLO.appData & descriptor.appData end-to-end while inspecting raw wire bytes!
	stA, stB, _, _, _, _ := newGateTestStoragePair(t)
	m0, err := stA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "appdata-0-bytes",
		AppData: b0,
		Payload: umaispool.BytesPayload([]byte("zero-appdata")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox 0B: %v", err)
	}
	m256, err := stA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "appdata-256-bytes",
		AppData: b256,
		Payload: umaispool.BytesPayload([]byte("max-256-appdata")),
		Attachments: []umaispool.AttachmentReader{
			{Name: "a.bin", Reader: bytes.NewReader([]byte{1, 2, 3})},
		},
	})
	if err != nil {
		t.Fatalf("CreateOutbox 256B: %v", err)
	}

	type secretLocalCtx struct {
		Canary string
	}
	const secretA = "ULTRA_SECRET_LOCAL_CTX_A_NEVER_ON_WIRE_99182"
	const secretB = "ULTRA_SECRET_LOCAL_CTX_B_NEVER_ON_WIRE_77341"

	var mu sync.Mutex
	seenSenderMsgApp := make(map[string][]byte)
	seenReceiverMsgApp := make(map[string][]byte)
	seenReceiverFacts := make(map[string]umaispool.OfferFacts)
	var senderSawPeerHello, receiverSawPeerHello []byte
	var senderSawLocalCtx, receiverSawLocalCtx any

	epA, err := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		SessionPrincipal: umaispool.Principal{
			Subject:      "alice",
			Context:      secretLocalCtx{Canary: secretA},
			HelloAppData: b256,
		},
		HelloAppData: b256,
		Source:       stA,
		OfferPolicy: func(local umaispool.Principal, peerHello []byte, f umaispool.OfferFacts, msgApp []byte) umaispool.OfferDecision {
			mu.Lock()
			senderSawLocalCtx = local.Context
			senderSawPeerHello = append([]byte(nil), peerHello...)
			seenSenderMsgApp[f.Key.MessageID] = append([]byte(nil), msgApp...)
			mu.Unlock()
			return umaispool.OfferCarry()
		},
	})
	if err != nil {
		t.Fatalf("NewEndpoint A (256B): %v", err)
	}

	epB, err := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		SessionPrincipal: umaispool.Principal{
			Subject:      "bob",
			Context:      secretLocalCtx{Canary: secretB},
			HelloAppData: b0,
		},
		HelloAppData: b0,
		Sink:         stB,
		AdmissionPolicy: func(local umaispool.Principal, peerHello []byte, f umaispool.OfferFacts, msgApp []byte) umaispool.AdmissionDecision {
			mu.Lock()
			receiverSawLocalCtx = local.Context
			receiverSawPeerHello = append([]byte(nil), peerHello...)
			seenReceiverMsgApp[f.Key.MessageID] = append([]byte(nil), msgApp...)
			seenReceiverFacts[f.Key.MessageID] = f
			mu.Unlock()
			return umaispool.AdmissionCarry()
		},
	})
	if err != nil {
		t.Fatalf("NewEndpoint B (0B): %v", err)
	}

	// Capture every single wire byte in both directions to prove secretLocalCtx NEVER travels!
	var wireAB, wireBA bytes.Buffer
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	cA := &tapConn{r: r2, w: w1, tapW: &wireAB}
	cB := &tapConn{r: r1, w: w2, tapW: &wireBA}

	var wg sync.WaitGroup
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer cA.Close()
		_, errA = epA.RunSyncSession(context.Background(), cA)
	}()
	go func() {
		defer wg.Done()
		defer cB.Close()
		_, errB = epB.RunSyncSession(context.Background(), cB)
	}()
	wg.Wait()
	if errA != nil || errB != nil {
		t.Fatalf("RunSyncSession failed: errA=%v errB=%v", errA, errB)
	}

	if bytes.Contains(wireAB.Bytes(), []byte(secretA)) || bytes.Contains(wireBA.Bytes(), []byte(secretB)) {
		t.Fatalf("SECURITY VIOLATION: Principal.Context leaked onto the wire!")
	}
	if senderSawLocalCtx != (secretLocalCtx{Canary: secretA}) || receiverSawLocalCtx != (secretLocalCtx{Canary: secretB}) {
		t.Fatalf("gates did not receive exact local Principal.Context: A=%+v B=%+v", senderSawLocalCtx, receiverSawLocalCtx)
	}
	if len(senderSawPeerHello) != 0 || !bytes.Equal(receiverSawPeerHello, b256) {
		t.Fatalf("gates did not receive exact peerHelloAppData: len(A)=%d B_match=%v", len(senderSawPeerHello), bytes.Equal(receiverSawPeerHello, b256))
	}
	if len(seenSenderMsgApp[m0.ID]) != 0 || len(seenReceiverMsgApp[m0.ID]) != 0 {
		t.Fatalf("expected 0-byte msgAppData for m0")
	}
	if !bytes.Equal(seenSenderMsgApp[m256.ID], b256) || !bytes.Equal(seenReceiverMsgApp[m256.ID], b256) {
		t.Fatalf("expected exact 256-byte msgAppData for m256")
	}
	ref256, _ := m256.DescriptorRefBytes()
	f256 := seenReceiverFacts[m256.ID]
	if f256.Key != m256.MessageKey() || f256.Ref != ref256 || f256.TotalBytes != uint64(m256.TotalContentBytes) || f256.Parts != 2 {
		t.Fatalf("unexpected OfferFacts for m256: %+v", f256)
	}
	in256, err := stB.GetInboxMessageByKey(m256.MessageKey())
	if err != nil || !bytes.Equal(in256.AppData, b256) {
		t.Fatalf("expected receiver inbox message to store exact 256-byte descriptor.appData, err=%v", err)
	}
}

type tapConn struct {
	r    *io.PipeReader
	w    *io.PipeWriter
	tapW *bytes.Buffer
	mu   sync.Mutex
}

func (t *tapConn) Read(p []byte) (int, error) { return t.r.Read(p) }
func (t *tapConn) Write(p []byte) (int, error) {
	t.mu.Lock()
	_, _ = t.tapW.Write(p)
	t.mu.Unlock()
	return t.w.Write(p)
}
func (t *tapConn) Close() error {
	_ = t.w.Close()
	_ = t.r.Close()
	return nil
}

// 7. HelloAppData changes mid-session: path closes cleanly (410 Gone) and reopens with new HELLO data.
func TestCarriageGates_7_HelloAppDataChangesMidSession_ClosesCleanlyAndReopensWithNewHello(t *testing.T) {
	fx := loadTLSFixtures(t)
	mtlsA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(fx.Endpoints["app-a"].CertPEM), []byte(fx.Endpoints["app-a"].KeyPEM), []byte(fx.CACertPEM))
	mtlsB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(fx.Endpoints["app-b"].CertPEM), []byte(fx.Endpoints["app-b"].KeyPEM), []byte(fx.CACertPEM))

	stA, stB, _, _, _, _ := newGateTestStoragePair(t)

	// Queue a message that B's AdmissionPolicy ONLY admits when peerHelloAppData == "group:alpha,beta"!
	msgBeta, err := stA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "reopen-hello-001",
		AppData: []byte("need-beta"),
		Payload: umaispool.BytesPayload([]byte("delivered-after-hello-upgrade")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox: %v", err)
	}

	var helloAMu sync.RWMutex
	helloA := []byte("group:alpha") // Initially missing "beta"!

	hA, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     stA,
		RoutePrefix: "/umai",
		Authorizer: func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			helloAMu.RLock()
			cur := append([]byte(nil), helloA...)
			helloAMu.RUnlock()
			return umaispool.Principal{
				Subject:      "alice",
				SessionKey:   "sess-a",
				HelloAppData: cur,
			}, nil
		},
		Relay: &umaispool.RelayConfig{
			MTLS:               mtlsA,
			FixedTLSRole:       umaispool.TLSRoleEmbedded,
			OutboxScanInterval: 30 * time.Millisecond,
			PollTimeout:        30 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewHandler A: %v", err)
	}
	defer hA.Close()

	var rxSeenHellosMu sync.Mutex
	var rxSeenHellos []string
	hB, err := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage:     stB,
		RoutePrefix: "/umai",
		Authorizer: func(_ *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			return umaispool.Principal{
				Subject:      "bob",
				SessionKey:   "sess-b",
				HelloAppData: []byte("rx-ready"),
			}, nil
		},
		Relay: &umaispool.RelayConfig{
			MTLS:               mtlsB,
			FixedTLSRole:       umaispool.TLSRoleHost,
			OutboxScanInterval: 30 * time.Millisecond,
			PollTimeout:        30 * time.Millisecond,
			AdmissionPolicy: func(_ umaispool.Principal, peerHello []byte, _ umaispool.OfferFacts, _ []byte) umaispool.AdmissionDecision {
				rxSeenHellosMu.Lock()
				rxSeenHellos = append(rxSeenHellos, string(peerHello))
				rxSeenHellosMu.Unlock()
				if string(peerHello) == "group:alpha,beta" {
					return umaispool.AdmissionCarry()
				}
				return umaispool.AdmissionNotThisSession()
			},
		},
	})
	if err != nil {
		t.Fatalf("NewHandler B: %v", err)
	}
	defer hB.Close()

	// Also verify 257-byte HelloAppData from Authorizer fails closed on /relay/open with 400!
	helloAMu.Lock()
	helloA = make([]byte, 257)
	helloAMu.Unlock()
	badOpenReq := httptest.NewRequest(http.MethodPost, "https://a.test/umai/relay/open", strings.NewReader(`{"role":"embedded"}`))
	badOpenReq.Header.Set("X-UMAI-CSRF", "1")
	badOpenRec := httptest.NewRecorder()
	hA.ServeHTTP(badOpenRec, badOpenReq)
	if badOpenRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request when Authorizer returns 257-byte HelloAppData, got %d", badOpenRec.Code)
	}

	helloAMu.Lock()
	helloA = []byte("group:alpha")
	helloAMu.Unlock()

	// Run auto-reconnecting browser bridge (when either side sees 410 Gone, it closes both sides and reopens cleanly!)
	doReq := func(h http.Handler, method, path string, seq uint64, body []byte) (int, []byte) {
		req := httptest.NewRequest(method, "https://app.test"+path, bytes.NewReader(body))
		if method == http.MethodPost || strings.HasSuffix(path, "/read") {
			req.Header.Set("X-UMAI-CSRF", "1")
		}
		if seq > 0 {
			req.Header.Set("X-UMAI-Seq", strconv.FormatUint(seq, 10))
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}

	runGeneration := func(stopGen <-chan struct{}) (saw410 bool) {
		_, rawB := doReq(hB, http.MethodPost, "/umai/relay/open", 0, []byte(`{"role":"host"}`))
		_, rawA := doReq(hA, http.MethodPost, "/umai/relay/open", 0, []byte(`{"role":"embedded"}`))
		var oB, oA struct {
			PathID string `json:"path_id"`
		}
		_ = json.Unmarshal(rawB, &oB)
		_ = json.Unmarshal(rawA, &oA)

		genCtx, cancelGen := context.WithCancel(context.Background())
		var got410 atomic.Bool
		var wg sync.WaitGroup
		pump := func(src, dst http.Handler, srcID, dstID string) {
			defer wg.Done()
			var seq uint64 = 1
			for {
				select {
				case <-stopGen:
					cancelGen()
					return
				case <-genCtx.Done():
					return
				default:
				}
				rc, frame := doReq(src, http.MethodGet, "/umai/relay/"+srcID+"/read", 0, nil)
				if rc == http.StatusNoContent {
					continue
				}
				if rc == http.StatusGone {
					got410.Store(true)
					cancelGen()
					return
				}
				if rc != http.StatusOK {
					cancelGen()
					return
				}
				wc, _ := doReq(dst, http.MethodPost, "/umai/relay/"+dstID+"/write", seq, frame)
				seq++
				if wc == http.StatusGone {
					got410.Store(true)
					cancelGen()
					return
				}
				if wc != http.StatusOK {
					cancelGen()
					return
				}
			}
		}
		wg.Add(2)
		go pump(hB, hA, oB.PathID, oA.PathID)
		go pump(hA, hB, oA.PathID, oB.PathID)
		wg.Wait()
		_, _ = doReq(hB, http.MethodPost, "/umai/relay/"+oB.PathID+"/close", 0, nil)
		_, _ = doReq(hA, http.MethodPost, "/umai/relay/"+oA.PathID+"/close", 0, nil)
		return got410.Load()
	}

	stopGen1 := make(chan struct{})
	gen1Done := make(chan bool, 1)
	go func() {
		gen1Done <- runGeneration(stopGen1)
	}()

	// Wait until B's AdmissionPolicy has seen Generation 1's HELLO ("group:alpha")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rxSeenHellosMu.Lock()
		n := len(rxSeenHellos)
		rxSeenHellosMu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if stB.IsAcceptedKey(msgBeta.MessageKey()) {
		close(stopGen1)
		t.Fatalf("message must not be accepted while HelloAppData is only 'group:alpha'")
	}

	// Update A's HelloAppData mid-session -> Generation 1 MUST close cleanly with 410 Gone!
	helloAMu.Lock()
	helloA = []byte("group:alpha,beta")
	helloAMu.Unlock()

	select {
	case saw410 := <-gen1Done:
		if !saw410 {
			t.Fatalf("expected Generation 1 path to close cleanly with 410 Gone when HelloAppData changed")
		}
	case <-time.After(3 * time.Second):
		close(stopGen1)
		t.Fatalf("timed out waiting for active relay path to close on HelloAppData change")
	}

	// Reopen Generation 2 -> exchanges new HELLO ("group:alpha,beta") and delivers msgBeta!
	stopGen2 := make(chan struct{})
	gen2Done := make(chan bool, 1)
	go func() {
		gen2Done <- runGeneration(stopGen2)
	}()

	deadline2 := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline2) {
		outA, _ := stA.ListOutbox()
		if stB.IsAcceptedKey(msgBeta.MessageKey()) && len(outA) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(stopGen2)
	<-gen2Done

	if !stB.IsAcceptedKey(msgBeta.MessageKey()) {
		t.Fatalf("expected message to deliver after reopening with updated HelloAppData")
	}
	rxSeenHellosMu.Lock()
	hellos := append([]string(nil), rxSeenHellos...)
	rxSeenHellosMu.Unlock()
	if len(hellos) < 2 || hellos[0] != "group:alpha" || hellos[len(hellos)-1] != "group:alpha,beta" {
		t.Fatalf("expected receiver to observe ['group:alpha', ..., 'group:alpha,beta'], got %v", hellos)
	}
}

// 8. Spool read routes: governed by Authorizer ops only.
func TestCarriageGates_8_SpoolReadRoutes_GovernedByAuthorizerOpsOnly(t *testing.T) {
	stA, stB, _, _, _, _ := newGateTestStoragePair(t)

	outMsg, err := stA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "auth-ops-out-001",
		AppData: []byte("opaque-tag"),
		Payload: umaispool.BytesPayload([]byte("outbox-principal-data")),
		Attachments: []umaispool.AttachmentReader{
			{Name: "doc.txt", Reader: bytes.NewReader([]byte("outbox-att"))},
		},
	})
	if err != nil {
		t.Fatalf("CreateOutbox: %v", err)
	}

	inMsg, err := stB.AcceptDescriptorMessage(outMsg.DescriptorBytes, []io.Reader{
		bytes.NewReader([]byte("outbox-principal-data")),
		bytes.NewReader([]byte("outbox-att")),
	}, outMsg.Signature)
	if err != nil {
		t.Fatalf("AcceptDescriptorMessage: %v", err)
	}

	makeGatedHandler := func(st *umaispool.Storage) http.Handler {
		h, err := umaispool.NewHandler(umaispool.HandlerConfig{
			Storage:     st,
			RoutePrefix: "/api",
			Authorizer: func(r *http.Request, op umaispool.Operation) (umaispool.Principal, error) {
				allowOp := r.Header.Get("X-Allow-Op")
				if string(op) != allowOp {
					return umaispool.Principal{}, umaispool.ErrForbidden
				}
				return umaispool.Principal{Subject: "reader"}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		return h
	}

	hOut := makeGatedHandler(stA)
	hIn := makeGatedHandler(stB)

	cases := []struct {
		h      http.Handler
		path   string
		needOp umaispool.Operation
	}{
		{hOut, "/api/outbox", umaispool.OpOutboxList},
		{hOut, "/api/outbox/" + outMsg.ID, umaispool.OpOutboxRead},
		{hOut, "/api/outbox/" + outMsg.ID + "/principal", umaispool.OpOutboxRead},
		{hOut, "/api/outbox/" + outMsg.ID + "/attachments/doc.txt", umaispool.OpOutboxRead},
		{hIn, "/api/inbox", umaispool.OpInboxRead},
		{hIn, "/api/inbox/" + inMsg.ID, umaispool.OpInboxRead},
		{hIn, "/api/inbox/" + inMsg.ID + "/principal", umaispool.OpInboxRead},
		{hIn, "/api/inbox/" + inMsg.ID + "/attachments/doc.txt", umaispool.OpInboxRead},
	}

	for _, tc := range cases {
		// Denied when Authorizer only permits a different op (e.g. OpRelay)
		reqDeny := httptest.NewRequest(http.MethodGet, tc.path, nil)
		reqDeny.Header.Set("X-Allow-Op", string(umaispool.OpRelay))
		recDeny := httptest.NewRecorder()
		tc.h.ServeHTTP(recDeny, reqDeny)
		if recDeny.Code != http.StatusForbidden {
			t.Fatalf("GET %s with X-Allow-Op=relay expected 403, got %d", tc.path, recDeny.Code)
		}

		// Allowed immediately when Authorizer permits tc.needOp (with zero scope config!)
		reqOK := httptest.NewRequest(http.MethodGet, tc.path, nil)
		reqOK.Header.Set("X-Allow-Op", string(tc.needOp))
		recOK := httptest.NewRecorder()
		tc.h.ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusOK {
			t.Fatalf("GET %s with X-Allow-Op=%s expected 200, got %d (%s)", tc.path, tc.needOp, recOK.Code, recOK.Body.String())
		}
	}
}

package umaispool

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrPeerIdentityMismatch = errors.New("peer endpoint identity does not match expected identity")
	ErrUnsupportedProfile   = errors.New("unsupported UMAI wire version or profile")
)

// EndpointConfig configures a bilateral UMAI 0.2 endpoint over an authenticated stream.
type EndpointConfig struct {
	LocalIdentity         string
	PeerIdentity          string    // Expected peer endpoint identity (mandatory when non-empty)
	HelloAppData          []byte    // Optional 0..256 opaque bytes sent in HELLO; defaults to SessionPrincipal.HelloAppData when nil
	SessionPrincipal      Principal // Optional local session snapshot passed to OfferPolicy and AdmissionPolicy
	Limits                TransferLimits
	Source                MessageSource
	Sink                  MessageSink
	Coordinator           *AttemptCoordinator // Optional shared coordinator across connections for resume
	OfferPolicy           OfferPolicyFunc     // Optional sender gate before each OFFER (nil = OfferCarry)
	AdmissionPolicy       AdmissionPolicyFunc // Optional receiver gate before GET (nil = AdmissionCarry)
	PeerSigningPublicKey  ed25519.PublicKey   // Primary Ed25519 public key for peer object signature verification
	PeerSigningPublicKeys []ed25519.PublicKey // Optional additional peer Ed25519 public keys for zero-downtime key rotation
	VerifyObjectSignature func(desc Descriptor, canonicalDescBytes []byte, sigHex string) error
	OfferPageMaxCount     int
	OfferPageMaxBytes     int
	OnRefusal             func(RefusalEvent)
	OnAccepted            func(MessageKey, [32]byte)
	OnRetired             func(MessageKey, [32]byte)
}

func (c EndpointConfig) allPeerSigningPublicKeys() []ed25519.PublicKey {
	keys := make([]ed25519.PublicKey, 0, 1+len(c.PeerSigningPublicKeys))
	if len(c.PeerSigningPublicKey) == ed25519.PublicKeySize {
		keys = append(keys, c.PeerSigningPublicKey)
	}
	for _, k := range c.PeerSigningPublicKeys {
		if len(k) == ed25519.PublicKeySize {
			keys = append(keys, k)
		}
	}
	return keys
}

// SessionStats summarizes frames and outcomes observed by one Endpoint during a session.
type SessionStats struct {
	PeerIdentity     string
	PeerHelloAppData []byte
	Accepted         []MessageKey
	Retired          []MessageKey
	Refusals         []RefusalEvent // Refusals received from peer for our offered messages
	SentRefusals     []RefusalEvent // Refusals we sent to peer before or during attempts
	GetFramesSent    uint64
	PutFramesSent    uint64
	ChunkFramesSent  uint64
	ChunkBytesSent   uint64
}

// Endpoint executes the UMAI 0.2 inner wire state machine (HELLO, paged OFFER with sender/receiver gates,
// batched acceptance lookup, pre-body admission/REFUSE, streamed PUT/CHUNK, atomic Commit -> ACK, and Retire).
type Endpoint struct {
	cfg         EndpointConfig
	coord       *AttemptCoordinator
	sharedCoord bool
}

// NewEndpoint validates cfg and constructs an Endpoint.
func NewEndpoint(cfg EndpointConfig) (*Endpoint, error) {
	if err := ValidateEndpointIdentity(cfg.LocalIdentity); err != nil {
		return nil, fmt.Errorf("local identity: %w", err)
	}
	if cfg.PeerIdentity != "" {
		if err := ValidateEndpointIdentity(cfg.PeerIdentity); err != nil {
			return nil, fmt.Errorf("peer identity: %w", err)
		}
		if cfg.PeerIdentity == cfg.LocalIdentity {
			return nil, ErrInvalidIdentity
		}
	}
	if err := ValidateAppData(cfg.SessionPrincipal.HelloAppData); err != nil {
		return nil, err
	}
	helloData := cfg.HelloAppData
	if helloData == nil {
		helloData = cfg.SessionPrincipal.HelloAppData
	}
	if err := ValidateAppData(helloData); err != nil {
		return nil, err
	}
	cfg.HelloAppData = cloneAppData(helloData)
	cfg.SessionPrincipal.HelloAppData = cloneAppData(cfg.SessionPrincipal.HelloAppData)

	cfg.Limits = cfg.Limits.Normalize()
	if cfg.OfferPageMaxCount <= 0 || cfg.OfferPageMaxCount > MaxOfferPageCount {
		cfg.OfferPageMaxCount = MaxOfferPageCount
	}
	if cfg.OfferPageMaxBytes <= 0 || cfg.OfferPageMaxBytes > MaxOfferPageBytes {
		cfg.OfferPageMaxBytes = MaxOfferPageBytes
	}
	coord := cfg.Coordinator
	shared := coord != nil
	if coord == nil && cfg.Sink != nil {
		coord = NewAttemptCoordinator(CoordinatorConfig{
			Sink: cfg.Sink,
		})
	}
	return &Endpoint{cfg: cfg, coord: coord, sharedCoord: shared}, nil
}

type sendTask struct {
	rawFrame []byte
	fulfill  *GetFrame
}

type refusedAttemptDrain struct {
	descRef       [32]byte
	totalBytes    uint64
	chunkSize     uint64
	grantedChunks map[uint64]bool
}

type senderDeferral struct {
	skipRestOfSession bool      // true for OfferNotThisSession, RetryNever, and RetryOtherSession
	retryAt           time.Time // non-zero when waiting until retryAt before consulting OfferPolicy again
}

type endpointSession struct {
	ep                 *Endpoint
	coordSessID        uint64
	ctx                context.Context
	conn               io.ReadWriteCloser
	writeMu            sync.Mutex
	stateMu            sync.Mutex
	sendCh             chan sendTask
	doneCheckCh        chan struct{}
	retryTimerWakeCh   chan struct{}
	peerHello          HelloFrame
	peerLimits         TransferLimits
	liveMode           bool
	sentFinalOffer     bool
	peerSentFinalOffer bool
	nextPeerOfferPage  uint64
	inFlightFulfill    int
	offeredByRef       map[[32]byte]OfferedMessage
	pendingOutcomes    map[string][32]byte
	deferrals          map[[32]byte]senderDeferral
	incomingAttempts   map[[16]byte]*managedAttempt
	watchingAttempts   map[[16]byte]bool
	refusedAttempts    map[[16]byte]*refusedAttemptDrain
	stats              SessionStats
	getSentAtomic      atomic.Uint64
	putSentAtomic      atomic.Uint64
	chunkSentAtomic    atomic.Uint64
	bytesSentAtomic    atomic.Uint64
}

// RunSyncSession executes a single bounded bilateral exchange session over conn and returns when quiescent.
func (e *Endpoint) RunSyncSession(ctx context.Context, conn io.ReadWriteCloser) (SessionStats, error) {
	return e.runSession(ctx, conn, false, nil)
}

// RunLiveSession executes a persistent bilateral relay session over conn, emitting initial OFFER pages
// after HELLO, waking on wakeCh for newly published outbox items, and arming a single per-session timer
// for timed RetryAfter deferrals.
func (e *Endpoint) RunLiveSession(ctx context.Context, conn io.ReadWriteCloser, wakeCh <-chan struct{}) (SessionStats, error) {
	return e.runSession(ctx, conn, true, wakeCh)
}

// SyncPair runs two Endpoints concurrently over an in-memory bidirectional byte pipe (convenience helper for tests).
func SyncPair(ctx context.Context, epA, epB *Endpoint) (SessionStats, SessionStats, error) {
	connA, connB := netPipeCloser()
	var statsA, statsB SessionStats
	var errA, errB error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		statsA, errA = epA.RunSyncSession(ctx, connA)
	}()
	go func() {
		defer wg.Done()
		statsB, errB = epB.RunSyncSession(ctx, connB)
	}()
	wg.Wait()
	if errA != nil {
		return statsA, statsB, errA
	}
	return statsA, statsB, errB
}

func (e *Endpoint) runSession(ctx context.Context, conn io.ReadWriteCloser, liveMode bool, wakeCh <-chan struct{}) (SessionStats, error) {
	var coordSessID uint64
	if e.coord != nil {
		coordSessID = e.coord.AllocateSessionID()
		e.coord.RegisterSessionCloser(coordSessID, func() { _ = conn.Close() })
		defer e.coord.UnregisterSession(coordSessID)
	}

	sess := &endpointSession{
		ep:               e,
		coordSessID:      coordSessID,
		ctx:              ctx,
		conn:             conn,
		sendCh:           make(chan sendTask, 256),
		doneCheckCh:      make(chan struct{}, 1),
		retryTimerWakeCh: make(chan struct{}, 1),
		liveMode:         liveMode,
		offeredByRef:     make(map[[32]byte]OfferedMessage),
		pendingOutcomes:  make(map[string][32]byte),
		deferrals:        make(map[[32]byte]senderDeferral),
		incomingAttempts: make(map[[16]byte]*managedAttempt),
		watchingAttempts: make(map[[16]byte]bool),
		refusedAttempts:  make(map[[16]byte]*refusedAttemptDrain),
	}
	defer sess.cleanupAttemptsOnExit()

	if err := sess.exchangeHello(); err != nil {
		_ = conn.Close()
		return sess.snapshotStats(), err
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	sendErrCh := make(chan error, 1)
	readErrCh := make(chan error, 1)
	offerErrCh := make(chan error, 1)

	go func() {
		sendErrCh <- sess.sendLoop(runCtx)
	}()
	go func() {
		readErrCh <- sess.readLoop(runCtx)
	}()
	go func() {
		if !liveMode {
			offerErrCh <- sess.emitAllOfferPages(runCtx)
			return
		}
		if err := sess.emitAllOfferPages(runCtx); err != nil {
			offerErrCh <- err
			return
		}

		var timer *time.Timer
		var timerCh <-chan time.Time
		stopTimer := func() {
			if timer != nil {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			}
			timerCh = nil
		}
		defer stopTimer()

		for {
			stopTimer()
			if dl := sess.earliestRetryDeadline(); !dl.IsZero() {
				wait := time.Until(dl)
				if wait <= 0 {
					if err := sess.emitAllOfferPages(runCtx); err != nil {
						offerErrCh <- err
						return
					}
					continue
				}
				if timer == nil {
					timer = time.NewTimer(wait)
				} else {
					timer.Reset(wait)
				}
				timerCh = timer.C
			}

			select {
			case <-runCtx.Done():
				offerErrCh <- nil
				return
			case _, ok := <-wakeCh:
				if !ok {
					offerErrCh <- nil
					return
				}
				if err := sess.emitAllOfferPages(runCtx); err != nil {
					offerErrCh <- err
					return
				}
			case <-sess.retryTimerWakeCh:
				// Re-arm timer to earliestRetryDeadline() at top of loop without polling outbox early.
			case <-timerCh:
				timerCh = nil
				if err := sess.emitAllOfferPages(runCtx); err != nil {
					offerErrCh <- err
					return
				}
			}
		}
	}()

	for {
		if !liveMode && sess.isQuiescent(false) {
			// Drain any queued outbound frames before returning cleanly.
			close(sess.sendCh)
			if sErr := <-sendErrCh; sErr != nil && !isBenignCloseErr(sErr) {
				return sess.snapshotStats(), sErr
			}
			_ = conn.Close()
			return sess.snapshotStats(), nil
		}

		select {
		case <-ctx.Done():
			_ = conn.Close()
			return sess.snapshotStats(), ctx.Err()
		case oErr := <-offerErrCh:
			offerErrCh = nil
			if oErr != nil {
				_ = conn.Close()
				return sess.snapshotStats(), oErr
			}
		case sErr := <-sendErrCh:
			_ = conn.Close()
			if sErr != nil {
				return sess.snapshotStats(), sErr
			}
			return sess.snapshotStats(), io.ErrUnexpectedEOF
		case rErr := <-readErrCh:
			readErrCh = nil
			if liveMode {
				_ = conn.Close()
				if rErr == nil || errors.Is(rErr, io.EOF) || isBenignCloseErr(rErr) {
					return sess.snapshotStats(), nil
				}
				return sess.snapshotStats(), rErr
			}
			if errors.Is(rErr, io.EOF) || isBenignCloseErr(rErr) {
				if offerErrCh != nil {
					if oErr := <-offerErrCh; oErr != nil {
						_ = conn.Close()
						return sess.snapshotStats(), oErr
					}
					offerErrCh = nil
				}
				close(sess.sendCh)
				sErr := <-sendErrCh
				if sess.isQuiescent(true) && (sErr == nil || isBenignCloseErr(sErr)) {
					_ = conn.Close()
					return sess.snapshotStats(), nil
				}
			}
			_ = conn.Close()
			if rErr == nil || errors.Is(rErr, io.EOF) {
				return sess.snapshotStats(), io.ErrUnexpectedEOF
			}
			return sess.snapshotStats(), rErr
		case <-sess.doneCheckCh:
		}
	}
}

func (s *endpointSession) notifyProgress() {
	select {
	case s.doneCheckCh <- struct{}{}:
	default:
	}
}

func (s *endpointSession) notifyRetryTimer() {
	select {
	case s.retryTimerWakeCh <- struct{}{}:
	default:
	}
}

func (s *endpointSession) earliestRetryDeadline() time.Time {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	var earliest time.Time
	for _, d := range s.deferrals {
		if !d.skipRestOfSession && !d.retryAt.IsZero() {
			if earliest.IsZero() || d.retryAt.Before(earliest) {
				earliest = d.retryAt
			}
		}
	}
	return earliest
}

const maxDeferralsPerSession = 4096

func (s *endpointSession) recordDeferralLocked(ref [32]byte, def senderDeferral) {
	if _, exists := s.deferrals[ref]; !exists && len(s.deferrals) >= maxDeferralsPerSession {
		for k := range s.deferrals {
			delete(s.deferrals, k)
			break
		}
	}
	s.deferrals[ref] = def
}

func (s *endpointSession) isQuiescent(peerEOF bool) bool {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.sentFinalOffer &&
		len(s.pendingOutcomes) == 0 &&
		s.inFlightFulfill == 0 &&
		s.peerSentFinalOffer &&
		len(s.incomingAttempts) == 0 &&
		(peerEOF || len(s.refusedAttempts) == 0)
}

func (s *endpointSession) cleanupAttemptsOnExit() {
	s.stateMu.Lock()
	leftovers := make([]*managedAttempt, 0, len(s.incomingAttempts))
	for id, ma := range s.incomingAttempts {
		leftovers = append(leftovers, ma)
		delete(s.incomingAttempts, id)
	}
	s.stateMu.Unlock()

	if s.ep.coord == nil {
		return
	}
	if s.ep.sharedCoord {
		// Preserve completed chunks in shared coordinator up to AttemptTTL and release ownership for resume!
		s.ep.coord.ReleaseSession(s.coordSessID)
		return
	}
	for _, ma := range leftovers {
		s.ep.coord.AbortAttempt(ma, ErrRelayClosed)
	}
}

func (s *endpointSession) snapshotStats() SessionStats {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	out := SessionStats{
		PeerIdentity:     s.stats.PeerIdentity,
		PeerHelloAppData: cloneAppData(s.stats.PeerHelloAppData),
		Accepted:         append([]MessageKey(nil), s.stats.Accepted...),
		Retired:          append([]MessageKey(nil), s.stats.Retired...),
		Refusals:         append([]RefusalEvent(nil), s.stats.Refusals...),
		SentRefusals:     append([]RefusalEvent(nil), s.stats.SentRefusals...),
		GetFramesSent:    s.getSentAtomic.Load(),
		PutFramesSent:    s.putSentAtomic.Load(),
		ChunkFramesSent:  s.chunkSentAtomic.Load(),
		ChunkBytesSent:   s.bytesSentAtomic.Load(),
	}
	return out
}

func (s *endpointSession) exchangeHello() error {
	lim := s.ep.cfg.Limits
	localHello, err := EncodeHelloFrame(HelloFrame{
		WireVersion:         BrowserWireVersionV2,
		ProfileID:           ProfileUMAIMTLS1,
		EndpointID:          s.ep.cfg.LocalIdentity,
		AppData:             s.ep.cfg.HelloAppData,
		MaxMessageBytes:     lim.MaxMessageBytes,
		MaxChunkBytes:       lim.MaxChunkBytes,
		MaxChunksPerMessage: lim.MaxChunksPerMessage,
		MaxInFlightChunks:   lim.MaxInFlightChunks,
	})
	if err != nil {
		return err
	}

	writeErrCh := make(chan error, 1)
	go func() {
		writeErrCh <- s.writeRaw(localHello)
	}()

	ft, hdr, readErr := ReadFrameHeader(s.conn)
	writeErr := <-writeErrCh
	if readErr != nil {
		return readErr
	}
	if writeErr != nil {
		return writeErr
	}
	if ft != FrameHello {
		return fmt.Errorf("%w: first frame must be HELLO (0x01), got 0x%02x", ErrWireProtocol, uint8(ft))
	}
	peerHello, err := DecodeHelloHeader(hdr)
	if err != nil {
		return err
	}
	if peerHello.WireVersion != BrowserWireVersionV2 || peerHello.ProfileID != ProfileUMAIMTLS1 {
		return fmt.Errorf("%w: peer wire=%d profile=%q", ErrUnsupportedProfile, peerHello.WireVersion, peerHello.ProfileID)
	}
	if peerHello.EndpointID == s.ep.cfg.LocalIdentity {
		return fmt.Errorf("%w: peer advertised identical endpoint identity %q", ErrPeerIdentityMismatch, peerHello.EndpointID)
	}
	if s.ep.cfg.PeerIdentity != "" && peerHello.EndpointID != s.ep.cfg.PeerIdentity {
		return fmt.Errorf("%w: got %q, want %q", ErrPeerIdentityMismatch, peerHello.EndpointID, s.ep.cfg.PeerIdentity)
	}
	// When running over an authenticated *tls.Conn, bind HELLO.EndpointID directly to the peer certificate's URI SAN.
	if tlsConn, ok := s.conn.(*tls.Conn); ok {
		cs := tlsConn.ConnectionState()
		if len(cs.PeerCertificates) == 0 || !certHasSANURI(cs.PeerCertificates[0], EndpointIdentityURI(peerHello.EndpointID)) {
			return fmt.Errorf("%w: HELLO endpoint %q not authorized by TLS peer certificate SAN", ErrPeerIdentityMismatch, peerHello.EndpointID)
		}
	}

	s.stateMu.Lock()
	s.peerHello = peerHello
	s.peerLimits = TransferLimits{
		MaxMessageBytes:     peerHello.MaxMessageBytes,
		MaxChunkBytes:       peerHello.MaxChunkBytes,
		MaxChunksPerMessage: peerHello.MaxChunksPerMessage,
		MaxInFlightChunks:   peerHello.MaxInFlightChunks,
	}
	s.stats.PeerIdentity = peerHello.EndpointID
	s.stats.PeerHelloAppData = cloneAppData(peerHello.AppData)
	s.stateMu.Unlock()
	return nil
}

func (s *endpointSession) emitAllOfferPages(ctx context.Context) error {
	if s.ep.cfg.Source == nil {
		s.stateMu.Lock()
		alreadySent := s.sentFinalOffer
		s.sentFinalOffer = true
		s.stateMu.Unlock()
		if alreadySent {
			return nil
		}
		raw, err := EncodeOfferFrame(OfferFrame{PageIndex: 0, HasMore: false})
		if err != nil {
			return err
		}
		if err := s.enqueueRaw(ctx, raw); err != nil {
			return err
		}
		s.notifyProgress()
		return nil
	}

	s.stateMu.Lock()
	peerID := s.peerHello.EndpointID
	peerHelloAppData := cloneAppData(s.peerHello.AppData)
	s.stateMu.Unlock()

	cursor := ""
	var pageIndex uint64
	var pendingBatch []OfferedMessage
	pendingBatchBytes := 0

	flushPage := func(items []OfferedMessage, hasMore bool) error {
		descs := make([][]byte, len(items))
		s.stateMu.Lock()
		for i, item := range items {
			descs[i] = item.DescriptorBytes
			s.offeredByRef[item.DescriptorRef] = item
			s.pendingOutcomes[item.Key.CanonicalString()] = item.DescriptorRef
		}
		if !hasMore {
			s.sentFinalOffer = true
		}
		s.stateMu.Unlock()

		raw, err := EncodeOfferFrame(OfferFrame{
			PageIndex:   pageIndex,
			HasMore:     hasMore,
			Descriptors: descs,
		})
		if err != nil {
			return err
		}
		pageIndex++
		if err := s.enqueueRaw(ctx, raw); err != nil {
			return err
		}
		if !hasMore {
			s.notifyProgress()
		}
		return nil
	}

	maxCnt := s.ep.cfg.OfferPageMaxCount
	maxBytes := s.ep.cfg.OfferPageMaxBytes

	for {
		fetched, nextCursor, err := s.ep.cfg.Source.ListEligible(cursor, maxCnt, maxBytes)
		if err != nil {
			return err
		}
		for _, item := range fetched {
			if item.Descriptor.SenderID != s.ep.cfg.LocalIdentity || item.Descriptor.ReceiverID != peerID {
				continue
			}

			s.stateMu.Lock()
			_, alreadyInFlight := s.pendingOutcomes[item.Key.CanonicalString()]
			skipForDeferral := false
			if !alreadyInFlight {
				if def, hasDef := s.deferrals[item.DescriptorRef]; hasDef {
					if def.skipRestOfSession {
						skipForDeferral = true
					} else if !def.retryAt.IsZero() {
						if time.Now().Before(def.retryAt) {
							skipForDeferral = true
						} else {
							// Deadline passed: clear deferral and consult OfferPolicy afresh below.
							delete(s.deferrals, item.DescriptorRef)
						}
					}
				}
			}
			s.stateMu.Unlock()
			if alreadyInFlight || skipForDeferral {
				continue
			}

			if s.ep.cfg.OfferPolicy != nil {
				dec := s.ep.cfg.OfferPolicy(
					s.ep.cfg.SessionPrincipal,
					cloneAppData(peerHelloAppData),
					OfferFacts{
						Key:        item.Key,
						Ref:        item.DescriptorRef,
						TotalBytes: item.Descriptor.TotalContentBytes,
						Parts:      len(item.Descriptor.Parts),
					},
					cloneAppData(item.Descriptor.AppData),
				)
				switch dec.kind {
				case offerKindCarry:
					// Proceed to offer.
				case offerKindNotThisSession:
					if s.liveMode {
						s.stateMu.Lock()
						s.recordDeferralLocked(item.DescriptorRef, senderDeferral{skipRestOfSession: true})
						s.stateMu.Unlock()
					}
					continue
				case offerKindRetryAfter:
					if s.liveMode {
						s.stateMu.Lock()
						s.recordDeferralLocked(item.DescriptorRef, senderDeferral{retryAt: time.Now().Add(dec.retryAfter)})
						s.stateMu.Unlock()
					}
					continue
				default:
					log.Printf("umaispool: unexpected OfferDecision kind %d; treating as NotThisSession", dec.kind)
					if s.liveMode {
						s.stateMu.Lock()
						s.recordDeferralLocked(item.DescriptorRef, senderDeferral{skipRestOfSession: true})
						s.stateMu.Unlock()
					}
					continue
				}
			}

			cost := len(item.DescriptorBytes) + 5
			if len(pendingBatch) >= maxCnt || (len(pendingBatch) > 0 && pendingBatchBytes+cost > maxBytes) {
				if err := flushPage(pendingBatch, true); err != nil {
					return err
				}
				pendingBatch = pendingBatch[:0]
				pendingBatchBytes = 0
			}
			pendingBatch = append(pendingBatch, item)
			pendingBatchBytes += cost
		}
		if nextCursor == "" {
			break
		}
		cursor = nextCursor
	}

	if s.liveMode && pageIndex == 0 && len(pendingBatch) == 0 {
		s.stateMu.Lock()
		alreadySentInitial := s.sentFinalOffer
		s.stateMu.Unlock()
		if alreadySentInitial {
			// Subsequent live wakeups with 0 newly eligible items do not emit empty OFFER chatter.
			return nil
		}
	}

	return flushPage(pendingBatch, false)
}

func (s *endpointSession) enqueueRaw(ctx context.Context, raw []byte) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case s.sendCh <- sendTask{rawFrame: raw}:
		return nil
	}
}

func (s *endpointSession) enqueueFulfill(ctx context.Context, g GetFrame) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case s.sendCh <- sendTask{fulfill: &g}:
		return nil
	}
}

func (s *endpointSession) sendLoop(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case task, ok := <-s.sendCh:
			if !ok {
				return nil
			}
			if len(task.rawFrame) > 0 {
				if err := s.writeRaw(task.rawFrame); err != nil {
					return err
				}
			} else if task.fulfill != nil {
				err := s.fulfillGet(*task.fulfill)
				s.stateMu.Lock()
				if s.inFlightFulfill > 0 {
					s.inFlightFulfill--
				}
				s.stateMu.Unlock()
				s.notifyProgress()
				if err != nil {
					return err
				}
			}
		}
	}
}

func (s *endpointSession) writeRaw(raw []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.conn.Write(raw)
	return err
}

func (s *endpointSession) fulfillGet(g GetFrame) error {
	if s.ep.cfg.Source == nil {
		return fmt.Errorf("%w: received unsolicited GET with nil Source", ErrWireProtocol)
	}
	s.stateMu.Lock()
	offered, ok := s.offeredByRef[g.DescriptorRef]
	peerLim := s.peerLimits
	s.stateMu.Unlock()
	if !ok {
		return fmt.Errorf("%w: received GET for unoffered descriptorRef", ErrWireProtocol)
	}

	adm := AdmitTransfer(offered.Descriptor.TotalContentBytes, s.ep.cfg.Limits, peerLim, 0)
	if !adm.Admitted {
		return fmt.Errorf("%w: peer sent GET for descriptor exceeding agreed limits (%s)", ErrWireProtocol, adm.LimitName)
	}
	if g.AdmittedChunkBytes != adm.WorkingChunkBytes {
		return fmt.Errorf("%w: GET admittedChunkBytes=%d != agreed %d", ErrWireProtocol, g.AdmittedChunkBytes, adm.WorkingChunkBytes)
	}
	totalChunks := adm.RequiredChunks
	if totalChunks == 0 {
		if g.StartChunkIdx != 0 || g.ChunkCount != 0 {
			return fmt.Errorf("%w: 0-byte message GET must request start=0 count=0", ErrWireProtocol)
		}
	} else {
		if g.ChunkCount == 0 || g.StartChunkIdx >= totalChunks || g.ChunkCount > totalChunks-g.StartChunkIdx {
			return fmt.Errorf("%w: invalid GET chunk range [%d, %d) for totalChunks=%d", ErrWireProtocol, g.StartChunkIdx, g.StartChunkIdx+g.ChunkCount, totalChunks)
		}
	}

	var sigBytes []byte
	if offered.Signature != "" {
		decoded, err := hex.DecodeString(offered.Signature)
		if err != nil {
			return err
		}
		sigBytes = decoded
	}

	putRaw, err := EncodePutFrame(PutFrame{
		DescriptorRef:   g.DescriptorRef,
		AttemptID:       g.AttemptID,
		TotalChunks:     totalChunks,
		ObjectSignature: sigBytes,
	})
	if err != nil {
		return err
	}
	if err := s.writeRaw(putRaw); err != nil {
		return err
	}
	s.putSentAtomic.Add(1)

	for i := uint64(0); i < g.ChunkCount; i++ {
		chunkIdx := g.StartChunkIdx + i
		offset, chunkLen, err := ExpectedChunkRange(offered.Descriptor.TotalContentBytes, g.AdmittedChunkBytes, chunkIdx)
		if err != nil {
			return err
		}
		hdrRaw, err := EncodeChunkHeader(ChunkHeader{
			DescriptorRef: g.DescriptorRef,
			AttemptID:     g.AttemptID,
			ChunkIndex:    chunkIdx,
			ChunkByteLen:  chunkLen,
		})
		if err != nil {
			return err
		}

		if err := s.writeStreamedChunk(hdrRaw, chunkLen, func(w io.Writer) error {
			return s.ep.cfg.Source.StreamRange(offered.Key, g.DescriptorRef, offset, chunkLen, w)
		}); err != nil {
			return err
		}
		s.chunkSentAtomic.Add(1)
		s.bytesSentAtomic.Add(chunkLen)
	}
	return nil
}

type countingWriter struct {
	w io.Writer
	n uint64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	written, err := cw.w.Write(p)
	cw.n += uint64(written)
	return written, err
}

func (s *endpointSession) writeStreamedChunk(hdrRaw []byte, expectedLen uint64, streamFn func(w io.Writer) error) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if _, err := s.conn.Write(hdrRaw); err != nil {
		return err
	}
	cw := &countingWriter{w: s.conn}
	err := streamFn(cw)
	if err != nil {
		_ = s.conn.Close()
		return err
	}
	if cw.n != expectedLen {
		_ = s.conn.Close()
		return fmt.Errorf("%w: source streamed %d bytes, declared %d", ErrLengthMismatch, cw.n, expectedLen)
	}
	return nil
}

func (s *endpointSession) readLoop(ctx context.Context) error {
	for {
		ft, hdr, err := ReadFrameHeader(s.conn)
		if err != nil {
			return err
		}
		switch ft {
		case FrameHello:
			return fmt.Errorf("%w: unexpected duplicate HELLO", ErrWireProtocol)
		case FrameOffer:
			f, err := DecodeOfferHeader(hdr)
			if err != nil {
				return err
			}
			if err := s.handleOffer(ctx, f); err != nil {
				return err
			}
		case FrameGet:
			f, err := DecodeGetHeader(hdr)
			if err != nil {
				return err
			}
			s.stateMu.Lock()
			s.inFlightFulfill++
			s.stateMu.Unlock()
			if err := s.enqueueFulfill(ctx, f); err != nil {
				return err
			}
		case FramePut:
			f, err := DecodePutHeader(hdr)
			if err != nil {
				return err
			}
			if err := s.handlePut(ctx, f); err != nil {
				return err
			}
		case FrameChunk:
			ch, err := DecodeChunkHeader(hdr)
			if err != nil {
				return err
			}
			if err := s.handleChunk(ctx, ch); err != nil {
				return err
			}
		case FrameAck:
			f, err := DecodeAckHeader(hdr)
			if err != nil {
				return err
			}
			if err := s.handleAck(f); err != nil {
				return err
			}
		case FrameRefuse:
			f, err := DecodeRefuseHeader(hdr)
			if err != nil {
				return err
			}
			if err := s.handleRefuse(f); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: unhandled frame 0x%02x", ErrWireProtocol, uint8(ft))
		}
	}
}

func (s *endpointSession) handleOffer(ctx context.Context, f OfferFrame) error {
	s.stateMu.Lock()
	if s.peerSentFinalOffer {
		if !s.liveMode || f.PageIndex != 0 {
			s.stateMu.Unlock()
			return fmt.Errorf("%w: received OFFER after final OFFER page", ErrWireProtocol)
		}
		// Start of a new OFFER wave on a persistent live session.
		s.peerSentFinalOffer = false
		s.nextPeerOfferPage = 0
	}
	if f.PageIndex != s.nextPeerOfferPage {
		s.stateMu.Unlock()
		return fmt.Errorf("%w: expected OFFER page %d, got %d", ErrWireProtocol, s.nextPeerOfferPage, f.PageIndex)
	}
	s.nextPeerOfferPage++
	peerID := s.peerHello.EndpointID
	peerHelloAppData := cloneAppData(s.peerHello.AppData)
	peerLim := s.peerLimits
	s.stateMu.Unlock()

	type parsedOffer struct {
		desc Descriptor
		raw  []byte
		ref  [32]byte
		key  MessageKey
	}

	parsed := make([]parsedOffer, 0, len(f.Descriptors))
	keys := make([]MessageKey, 0, len(f.Descriptors))

	for _, rawDesc := range f.Descriptors {
		desc, err := DecodeDescriptor(rawDesc)
		if err != nil {
			return fmt.Errorf("%w: invalid offered descriptor: %v", ErrWireProtocol, err)
		}
		if desc.SenderID != peerID || desc.ReceiverID != s.ep.cfg.LocalIdentity {
			return fmt.Errorf("%w: offered descriptor sender/receiver (%s -> %s) violates authenticated channel (%s -> %s)",
				ErrWireProtocol, desc.SenderID, desc.ReceiverID, peerID, s.ep.cfg.LocalIdentity)
		}

		ref := computeDescriptorRefUnchecked(rawDesc)
		k := desc.MessageKey()
		parsed = append(parsed, parsedOffer{desc: desc, raw: rawDesc, ref: ref, key: k})
		keys = append(keys, k)
	}

	if s.ep.cfg.Sink == nil {
		for _, po := range parsed {
			if err := s.sendRefuse(ctx, RefuseFrame{
				Key:           po.key,
				DescriptorRef: po.ref,
				Outcome:       OutcomePolicyRefused,
				Retry:         RetryNever,
			}); err != nil {
				return err
			}
		}
		if !f.HasMore {
			s.stateMu.Lock()
			s.peerSentFinalOffer = true
			s.stateMu.Unlock()
			s.notifyProgress()
		}
		return nil
	}

	// Batched acceptance lookup across all offered descriptors on this page.
	var lookupMap map[MessageKey]LookupResult
	if len(keys) > 0 {
		var err error
		lookupMap, err = s.ep.cfg.Sink.LookupAcceptance(keys)
		if err != nil {
			outCode := ClassifyOutcome(err)
			retry, retrySecs := DefaultRefusalRetry(outCode)
			for _, po := range parsed {
				if rErr := s.sendRefuse(ctx, RefuseFrame{
					Key:               po.key,
					DescriptorRef:     po.ref,
					Outcome:           outCode,
					Retry:             retry,
					RetryAfterSeconds: retrySecs,
				}); rErr != nil {
					return rErr
				}
			}
			if !f.HasMore {
				s.stateMu.Lock()
				s.peerSentFinalOffer = true
				s.stateMu.Unlock()
				s.notifyProgress()
			}
			return nil
		}
	}

	for _, po := range parsed {
		if found, ok := lookupMap[po.key]; ok && found.Accepted {
			if found.DescriptorRef != po.ref {
				if err := s.sendRefuse(ctx, RefuseFrame{
					Key:           po.key,
					DescriptorRef: po.ref,
					Outcome:       OutcomeConflict,
					Retry:         RetryNever,
				}); err != nil {
					return err
				}
				continue
			}
			// Rule 5 repeat ACK reconciliation (even if inbox payload was previously deleted!).
			var recBytes []byte
			if found.AckReceipt != "" {
				if b, err := hex.DecodeString(found.AckReceipt); err == nil {
					recBytes = b
				}
			}
			ackRaw, err := EncodeAckFrame(AckFrame{
				Key:           po.key,
				DescriptorRef: po.ref,
				Receipt:       recBytes,
			})
			if err != nil {
				return err
			}
			if err := s.enqueueRaw(ctx, ackRaw); err != nil {
				return err
			}
			continue
		}

		// Pre-body receiver carriage gate (keeps zero receiver timer state).
		if s.ep.cfg.AdmissionPolicy != nil {
			dec := s.ep.cfg.AdmissionPolicy(
				s.ep.cfg.SessionPrincipal,
				cloneAppData(peerHelloAppData),
				OfferFacts{
					Key:        po.key,
					Ref:        po.ref,
					TotalBytes: po.desc.TotalContentBytes,
					Parts:      len(po.desc.Parts),
				},
				cloneAppData(po.desc.AppData),
			)
			switch dec.kind {
			case admissionKindCarry:
				// Proceed to limit and attempt checks.
			case admissionKindNotThisSession:
				if err := s.sendRefuse(ctx, RefuseFrame{
					Key:           po.key,
					DescriptorRef: po.ref,
					Outcome:       OutcomePolicyRefused,
					Retry:         RetryOtherSession,
				}); err != nil {
					return err
				}
				continue
			case admissionKindRetryAfter:
				secs := durationToWireRetrySeconds(dec.retryAfter)
				if err := s.sendRefuse(ctx, RefuseFrame{
					Key:               po.key,
					DescriptorRef:     po.ref,
					Outcome:           OutcomePolicyRefused,
					Retry:             RetryAfter,
					RetryAfterSeconds: &secs,
				}); err != nil {
					return err
				}
				continue
			case admissionKindRefuse:
				code := dec.outcome
				if code == OutcomeOK {
					code = OutcomePolicyRefused
				}
				if err := s.sendRefuse(ctx, RefuseFrame{
					Key:           po.key,
					DescriptorRef: po.ref,
					Outcome:       code,
					Retry:         RetryNever,
				}); err != nil {
					return err
				}
				continue
			default:
				if err := s.sendRefuse(ctx, RefuseFrame{
					Key:           po.key,
					DescriptorRef: po.ref,
					Outcome:       OutcomePolicyRefused,
					Retry:         RetryOtherSession,
				}); err != nil {
					return err
				}
				continue
			}
		}

		// Pre-body transfer limit admission check (max_message_bytes, max_chunk_bytes, max_chunks_per_message).
		adm := AdmitTransfer(po.desc.TotalContentBytes, peerLim, s.ep.cfg.Limits, 0)
		if !adm.Admitted {
			if err := s.sendRefuse(ctx, RefuseFrame{
				Key:            po.key,
				DescriptorRef:  po.ref,
				Outcome:        adm.Outcome,
				Retry:          adm.Retry,
				LimitName:      adm.LimitName,
				PermittedValue: adm.PermittedValue,
			}); err != nil {
				return err
			}
			continue
		}

		// Mandatory object signature policy: fail closed if no verifier is configured or any part lacks SHA-256.
		if !s.hasObjectSignatureVerifier() {
			if err := s.sendRefuse(ctx, RefuseFrame{
				Key:           po.key,
				DescriptorRef: po.ref,
				Outcome:       OutcomePolicyRefused,
				Retry:         RetryNever,
			}); err != nil {
				return err
			}
			continue
		}
		if !po.desc.HasAllPartDigests() {
			if err := s.sendRefuse(ctx, RefuseFrame{
				Key:           po.key,
				DescriptorRef: po.ref,
				Outcome:       OutcomeInvalidData,
				Retry:         RetryNever,
			}); err != nil {
				return err
			}
			continue
		}

		effWindow := minUint64(s.ep.cfg.Limits.MaxInFlightChunks, peerLim.MaxInFlightChunks)
		if effWindow == 0 {
			effWindow = 1
		}

		ma, grant, alreadyCommitted, beginErr := s.ep.coord.AcquireOrResumeOffer(
			s.coordSessID,
			po.raw,
			po.desc,
			po.ref,
			adm.WorkingChunkBytes,
			peerLim.MaxChunkBytes,
			effWindow,
		)
		if beginErr != nil {
			code := ClassifyOutcome(beginErr)
			retry, retrySecs := DefaultRefusalRetry(code)
			var limName string
			var permVal *uint64
			if errors.Is(beginErr, ErrFileTooLarge) {
				if st, ok := s.ep.cfg.Sink.(*Storage); ok && st.MaxUploadSize() > 0 {
					limName = "max_part_bytes"
					v := uint64(st.MaxUploadSize())
					permVal = &v
				}
			}
			if err := s.sendRefuse(ctx, RefuseFrame{
				Key:               po.key,
				DescriptorRef:     po.ref,
				Outcome:           code,
				Retry:             retry,
				RetryAfterSeconds: retrySecs,
				LimitName:         limName,
				PermittedValue:    permVal,
			}); err != nil {
				return err
			}
			continue
		}

		if alreadyCommitted != nil {
			if err := s.sendAckForCommit(ctx, po.key, po.ref, *alreadyCommitted); err != nil {
				return err
			}
			continue
		}

		s.stateMu.Lock()
		s.incomingAttempts[ma.attemptID] = ma
		s.stateMu.Unlock()

		if grant != nil {
			if err := s.sendRangeGrant(ctx, *grant); err != nil {
				return err
			}
		} else {
			s.watchSharedAttemptCompletion(ctx, ma)
		}
	}

	if !f.HasMore {
		s.stateMu.Lock()
		s.peerSentFinalOffer = true
		s.stateMu.Unlock()
		s.notifyProgress()
	}
	return nil
}

func (s *endpointSession) sendRangeGrant(ctx context.Context, g RangeGrant) error {
	getRaw, err := EncodeGetFrame(GetFrame{
		DescriptorRef:      g.DescriptorRef,
		AttemptID:          g.AttemptID,
		AdmittedChunkBytes: g.AdmittedChunkBytes,
		StartChunkIdx:      g.StartChunkIdx,
		ChunkCount:         g.ChunkCount,
	})
	if err != nil {
		return err
	}
	s.getSentAtomic.Add(1)
	return s.enqueueRaw(ctx, getRaw)
}

func (s *endpointSession) watchSharedAttemptCompletion(ctx context.Context, ma *managedAttempt) {
	s.stateMu.Lock()
	if s.watchingAttempts[ma.attemptID] {
		s.stateMu.Unlock()
		return
	}
	s.watchingAttempts[ma.attemptID] = true
	s.stateMu.Unlock()

	go func() {
		select {
		case <-ctx.Done():
			return
		case <-ma.doneCh:
			s.stateMu.Lock()
			_, stillTracked := s.incomingAttempts[ma.attemptID]
			delete(s.incomingAttempts, ma.attemptID)
			delete(s.watchingAttempts, ma.attemptID)
			s.stateMu.Unlock()
			if !stillTracked {
				return
			}
			ma.mu.Lock()
			committed := ma.committed
			res := ma.commitRes
			commitErr := ma.commitErr
			ma.mu.Unlock()
			if committed {
				_ = s.sendAckForCommit(ctx, ma.key, ma.descRef, res)
			} else {
				code := ClassifyOutcome(commitErr)
				if commitErr == nil {
					code = OutcomeAttemptExpired
				}
				retry, retrySecs := DefaultRefusalRetry(code)
				attCopy := ma.attemptID
				_ = s.sendRefuse(ctx, RefuseFrame{
					Key:               ma.key,
					DescriptorRef:     ma.descRef,
					AttemptID:         &attCopy,
					Outcome:           code,
					Retry:             retry,
					RetryAfterSeconds: retrySecs,
				})
			}
			s.notifyProgress()
		}
	}()
}

func (s *endpointSession) sendRefuse(ctx context.Context, rf RefuseFrame) error {
	raw, err := EncodeRefuseFrame(rf)
	if err != nil {
		return err
	}
	var secsCopy *uint64
	if rf.RetryAfterSeconds != nil {
		v := *rf.RetryAfterSeconds
		secsCopy = &v
	}
	ev := RefusalEvent{
		Key:               rf.Key,
		DescriptorRef:     rf.DescriptorRef,
		AttemptID:         rf.AttemptID,
		Outcome:           rf.Outcome,
		Retry:             rf.Retry,
		RetryAfterSeconds: secsCopy,
		LimitName:         rf.LimitName,
		PermittedValue:    rf.PermittedValue,
	}
	s.stateMu.Lock()
	s.stats.SentRefusals = append(s.stats.SentRefusals, ev)
	s.stateMu.Unlock()
	return s.enqueueRaw(ctx, raw)
}

func (s *endpointSession) handlePut(ctx context.Context, f PutFrame) error {
	if s.ep.coord == nil {
		return fmt.Errorf("%w: received unsolicited PUT with nil Sink", ErrWireProtocol)
	}
	s.stateMu.Lock()
	tracked, isTracked := s.incomingAttempts[f.AttemptID]
	s.stateMu.Unlock()
	if !isTracked || tracked == nil {
		return fmt.Errorf("%w: received unsolicited PUT for unadmitted attemptID", ErrWireProtocol)
	}
	ma, ok := s.ep.coord.LookupByAttemptID(f.AttemptID)
	if !ok || ma != tracked || !s.ep.coord.IsSessionOwner(ma, s.coordSessID) {
		return fmt.Errorf("%w: received unsolicited PUT for unknown or unowned attemptID", ErrWireProtocol)
	}

	readyEmpty, alreadyCommitted, err := s.ep.coord.RecordPut(ma, s.coordSessID, f, s.verifyAttemptObjectSignature)
	if err != nil {
		if errors.Is(err, ErrWireProtocol) {
			return err
		}
		grants := s.ep.coord.SnapshotOwnerGrants(ma, s.coordSessID)
		s.stateMu.Lock()
		delete(s.incomingAttempts, f.AttemptID)
		if len(grants) > 0 {
			s.refusedAttempts[f.AttemptID] = &refusedAttemptDrain{
				descRef:       ma.descRef,
				totalBytes:    ma.desc.TotalContentBytes,
				chunkSize:     ma.chunkSize,
				grantedChunks: grants,
			}
		}
		s.stateMu.Unlock()
		s.ep.coord.AbortAttempt(ma, err)
		code := ClassifyOutcome(err)
		retry, retrySecs := DefaultRefusalRetry(code)
		attCopy := f.AttemptID
		rErr := s.sendRefuse(ctx, RefuseFrame{
			Key:               ma.key,
			DescriptorRef:     ma.descRef,
			AttemptID:         &attCopy,
			Outcome:           code,
			Retry:             retry,
			RetryAfterSeconds: retrySecs,
		})
		s.notifyProgress()
		return rErr
	}

	if alreadyCommitted != nil {
		s.stateMu.Lock()
		delete(s.incomingAttempts, f.AttemptID)
		s.stateMu.Unlock()
		if err := s.sendAckForCommit(ctx, ma.key, ma.descRef, *alreadyCommitted); err != nil {
			return err
		}
		s.notifyProgress()
		return nil
	}

	if readyEmpty {
		return s.finalizeManagedCommit(ctx, ma)
	}
	return nil
}

func (s *endpointSession) hasObjectSignatureVerifier() bool {
	if s.ep.cfg.VerifyObjectSignature != nil {
		return true
	}
	if len(s.ep.cfg.allPeerSigningPublicKeys()) > 0 {
		return true
	}
	switch sink := s.ep.cfg.Sink.(type) {
	case *Storage:
		sink.mu.RLock()
		ok := sink.signingConfigured && len(sink.peerPubKeys) > 0
		sink.mu.RUnlock()
		return ok
	case *MemorySink:
		sink.mu.Lock()
		ok := len(sink.cfg.allPeerPublicKeys()) > 0
		sink.mu.Unlock()
		return ok
	default:
		return false
	}
}

func (s *endpointSession) verifyAttemptObjectSignature(att SinkAttempt, sigHex string) error {
	desc := att.Descriptor()
	s.stateMu.Lock()
	peerID := s.peerHello.EndpointID
	s.stateMu.Unlock()
	if desc.SenderID != peerID || desc.ReceiverID != s.ep.cfg.LocalIdentity {
		return ErrInvalidSignature
	}

	if s.ep.cfg.VerifyObjectSignature != nil {
		if err := s.ep.cfg.VerifyObjectSignature(desc, att.DescriptorBytes(), sigHex); err != nil {
			return err
		}
		if sa, ok := att.(*storageAttempt); ok {
			sa.sigTrimmed = sigHex
		}
		return nil
	}

	if peerKeys := s.ep.cfg.allPeerSigningPublicKeys(); len(peerKeys) > 0 {
		if err := VerifyDescriptorAny(peerKeys, peerID, s.ep.cfg.LocalIdentity, att.DescriptorBytes(), sigHex); err != nil {
			return err
		}
		if sa, ok := att.(*storageAttempt); ok {
			sa.sigTrimmed = sigHex
		}
		return nil
	}

	switch sink := s.ep.cfg.Sink.(type) {
	case *Storage:
		sink.mu.RLock()
		signing := sink.signingConfigured
		peerPubs := append([]ed25519.PublicKey(nil), sink.peerPubKeys...)
		cfgPeerID := sink.peerIdentity
		cfgLocalID := sink.localIdentity
		sink.mu.RUnlock()
		if !signing || len(peerPubs) == 0 {
			return ErrSigningNotConfigured
		}
		if cfgPeerID != peerID || cfgLocalID != s.ep.cfg.LocalIdentity {
			return ErrInvalidSignature
		}
		if sa, ok := att.(*storageAttempt); ok {
			sa.sigTrimmed = sigHex
		}
		return VerifyDescriptorAny(peerPubs, peerID, s.ep.cfg.LocalIdentity, att.DescriptorBytes(), sigHex)
	case *MemorySink:
		sink.mu.Lock()
		peerPubs := sink.cfg.allPeerPublicKeys()
		sink.mu.Unlock()
		if len(peerPubs) == 0 {
			return ErrSigningNotConfigured
		}
		return VerifyDescriptorAny(peerPubs, peerID, s.ep.cfg.LocalIdentity, att.DescriptorBytes(), sigHex)
	default:
		return ErrSigningNotConfigured
	}
}

func (s *endpointSession) handleChunk(ctx context.Context, ch ChunkHeader) error {
	if s.ep.coord == nil {
		return fmt.Errorf("%w: received CHUNK with nil Sink", ErrWireProtocol)
	}
	// Validate attempt admission, descriptorRef, chunkIndex, and chunkByteLen BEFORE reading raw body bytes!
	s.stateMu.Lock()
	tracked, isTracked := s.incomingAttempts[ch.AttemptID]
	refused := s.refusedAttempts[ch.AttemptID]
	s.stateMu.Unlock()
	if !isTracked || tracked == nil {
		// If this session admitted and granted chunks for this attempt before refusing it (e.g. invalid PUT signature),
		// drain only the already-granted pipelined chunks safely without touching SinkAttempt, keeping the session alive.
		if refused != nil {
			if ch.DescriptorRef != refused.descRef {
				return fmt.Errorf("%w: CHUNK descriptorRef mismatch on refused attempt", ErrWireProtocol)
			}
			_, expectedLen, err := ExpectedChunkRange(refused.totalBytes, refused.chunkSize, ch.ChunkIndex)
			if err != nil {
				return err
			}
			if ch.ChunkByteLen != expectedLen {
				return fmt.Errorf("%w: CHUNK %d declared %d bytes, expected %d", ErrWireProtocol, ch.ChunkIndex, ch.ChunkByteLen, expectedLen)
			}
			s.stateMu.Lock()
			granted := refused.grantedChunks[ch.ChunkIndex]
			if granted {
				delete(refused.grantedChunks, ch.ChunkIndex)
				if len(refused.grantedChunks) == 0 {
					delete(s.refusedAttempts, ch.AttemptID)
				}
			}
			s.stateMu.Unlock()
			if !granted {
				return fmt.Errorf("%w: ungranted CHUNK %d on refused attempt", ErrWireProtocol, ch.ChunkIndex)
			}
			if _, dErr := io.CopyN(io.Discard, s.conn, int64(expectedLen)); dErr != nil {
				if errors.Is(dErr, io.EOF) {
					return io.ErrUnexpectedEOF
				}
				return dErr
			}
			s.notifyProgress()
			return nil
		}
		return fmt.Errorf("%w: received CHUNK for unadmitted attemptID", ErrWireProtocol)
	}

	ma, ok := s.ep.coord.LookupByAttemptID(ch.AttemptID)
	if !ok || ma != tracked || !s.ep.coord.IsSessionOwner(ma, s.coordSessID) {
		// Session ownership was lost or attempt was aborted; close stream before touching SinkAttempt!
		return fmt.Errorf("%w: received CHUNK for unknown, expired, or unowned attemptID", ErrWireProtocol)
	}

	s.stateMu.Lock()
	peerLim := s.peerLimits
	s.stateMu.Unlock()
	effWindow := minUint64(s.ep.cfg.Limits.MaxInFlightChunks, peerLim.MaxInFlightChunks)
	if effWindow == 0 {
		effWindow = 1
	}

	nextGrant, shouldCommit, alreadyCommitted, writeErr := s.ep.coord.WriteAndAdvanceChunk(
		ma,
		s.coordSessID,
		ch,
		s.conn,
		effWindow,
	)
	if writeErr != nil {
		if errors.Is(writeErr, ErrWireProtocol) || errors.Is(writeErr, io.ErrUnexpectedEOF) {
			return writeErr
		}
		if errors.Is(writeErr, ErrRelayClosed) {
			s.stateMu.Lock()
			delete(s.incomingAttempts, ch.AttemptID)
			s.stateMu.Unlock()
			s.notifyProgress()
			return nil
		}
		s.stateMu.Lock()
		delete(s.incomingAttempts, ch.AttemptID)
		s.stateMu.Unlock()
		s.ep.coord.AbortAttempt(ma, writeErr)
		code := ClassifyOutcome(writeErr)
		retry, retrySecs := DefaultRefusalRetry(code)
		attCopy := ch.AttemptID
		rErr := s.sendRefuse(ctx, RefuseFrame{
			Key:               ma.key,
			DescriptorRef:     ma.descRef,
			AttemptID:         &attCopy,
			Outcome:           code,
			Retry:             retry,
			RetryAfterSeconds: retrySecs,
		})
		s.notifyProgress()
		return rErr
	}

	if alreadyCommitted != nil {
		s.stateMu.Lock()
		delete(s.incomingAttempts, ch.AttemptID)
		s.stateMu.Unlock()
		if err := s.sendAckForCommit(ctx, ma.key, ma.descRef, *alreadyCommitted); err != nil {
			return err
		}
		s.notifyProgress()
		return nil
	}

	if shouldCommit {
		return s.finalizeManagedCommit(ctx, ma)
	}

	if nextGrant != nil {
		return s.sendRangeGrant(ctx, *nextGrant)
	}
	return nil
}

func (s *endpointSession) finalizeManagedCommit(ctx context.Context, ma *managedAttempt) error {
	s.stateMu.Lock()
	delete(s.incomingAttempts, ma.attemptID)
	s.stateMu.Unlock()

	commitRes, commitErr := s.ep.coord.FinalizeCommit(ma)

	if commitErr != nil {
		code := ClassifyOutcome(commitErr)
		retry, retrySecs := DefaultRefusalRetry(code)
		attCopy := ma.attemptID
		rErr := s.sendRefuse(ctx, RefuseFrame{
			Key:               ma.key,
			DescriptorRef:     ma.descRef,
			AttemptID:         &attCopy,
			Outcome:           code,
			Retry:             retry,
			RetryAfterSeconds: retrySecs,
		})
		s.notifyProgress()
		return rErr
	}

	if err := s.sendAckForCommit(ctx, ma.key, ma.descRef, commitRes); err != nil {
		return err
	}
	s.notifyProgress()
	return nil
}

func (s *endpointSession) sendAckForCommit(ctx context.Context, key MessageKey, ref [32]byte, commitRes CommitResult) error {
	var recBytes []byte
	if commitRes.AckReceipt != "" {
		if b, dErr := hex.DecodeString(commitRes.AckReceipt); dErr == nil {
			recBytes = b
		}
	}
	ackRaw, err := EncodeAckFrame(AckFrame{
		Key:           key,
		DescriptorRef: ref,
		Receipt:       recBytes,
	})
	if err != nil {
		return err
	}

	s.stateMu.Lock()
	s.stats.Accepted = append(s.stats.Accepted, key)
	s.stateMu.Unlock()
	if s.ep.cfg.OnAccepted != nil {
		s.ep.cfg.OnAccepted(key, ref)
	}
	return s.enqueueRaw(ctx, ackRaw)
}

func (s *endpointSession) handleAck(f AckFrame) error {
	if s.ep.cfg.Source == nil {
		return fmt.Errorf("%w: received unsolicited ACK with nil Source", ErrWireProtocol)
	}

	canon := f.Key.CanonicalString()
	s.stateMu.Lock()
	peerID := s.peerHello.EndpointID
	expRef, hasPendingOffer := s.pendingOutcomes[canon]
	s.stateMu.Unlock()

	if f.Key.SenderID != s.ep.cfg.LocalIdentity || f.Key.ReceiverID != peerID {
		return fmt.Errorf("%w: ACK identity (%s -> %s) violates authenticated channel (%s -> %s)",
			ErrWireProtocol, f.Key.SenderID, f.Key.ReceiverID, s.ep.cfg.LocalIdentity, peerID)
	}
	if !hasPendingOffer || expRef != f.DescriptorRef {
		return fmt.Errorf("%w: unsolicited or descriptor-mismatched ACK for %s", ErrWireProtocol, f.Key.MessageID)
	}

	recHex := ""
	if len(f.Receipt) > 0 {
		recHex = hex.EncodeToString(f.Receipt)
	}

	if err := s.ep.cfg.Source.Retire(AckConfirmation{
		Key:           f.Key,
		DescriptorRef: f.DescriptorRef,
		AckReceipt:    recHex,
	}); err != nil {
		return err
	}

	s.stateMu.Lock()
	if curRef, ok := s.pendingOutcomes[canon]; ok && curRef == f.DescriptorRef {
		delete(s.pendingOutcomes, canon)
	}
	delete(s.offeredByRef, f.DescriptorRef)
	delete(s.deferrals, f.DescriptorRef)
	s.stats.Retired = append(s.stats.Retired, f.Key)
	s.stateMu.Unlock()
	if s.ep.cfg.OnRetired != nil {
		s.ep.cfg.OnRetired(f.Key, f.DescriptorRef)
	}
	s.notifyProgress()
	return nil
}

func (s *endpointSession) handleRefuse(f RefuseFrame) error {
	var secsCopy *uint64
	if f.RetryAfterSeconds != nil {
		v := *f.RetryAfterSeconds
		secsCopy = &v
	}
	ev := RefusalEvent{
		Key:               f.Key,
		DescriptorRef:     f.DescriptorRef,
		AttemptID:         f.AttemptID,
		Outcome:           f.Outcome,
		Retry:             f.Retry,
		RetryAfterSeconds: secsCopy,
		LimitName:         f.LimitName,
		PermittedValue:    f.PermittedValue,
	}
	canon := f.Key.CanonicalString()
	armRetryTimer := false

	s.stateMu.Lock()
	if expRef, ok := s.pendingOutcomes[canon]; ok && expRef == f.DescriptorRef {
		delete(s.pendingOutcomes, canon)
	}
	delete(s.offeredByRef, f.DescriptorRef)
	if f.Retry == RetryAfter && f.RetryAfterSeconds != nil {
		d := clampRetryAfterDuration(time.Duration(*f.RetryAfterSeconds) * time.Second)
		s.recordDeferralLocked(f.DescriptorRef, senderDeferral{retryAt: time.Now().Add(d)})
		armRetryTimer = true
	} else {
		s.recordDeferralLocked(f.DescriptorRef, senderDeferral{skipRestOfSession: true})
	}
	s.stats.Refusals = append(s.stats.Refusals, ev)
	s.stateMu.Unlock()

	if armRetryTimer {
		s.notifyRetryTimer()
	}
	if s.ep.cfg.OnRefusal != nil {
		s.ep.cfg.OnRefusal(ev)
	}
	s.notifyProgress()
	return nil
}

func isBenignCloseErr(err error) bool {
	if err == nil {
		return true
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe)
}

// netPipeCloser returns a bidirectional synchronous in-memory byte stream pair without socket dependencies.
func netPipeCloser() (io.ReadWriteCloser, io.ReadWriteCloser) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &duplexPipeEnd{r: r1, w: w2, peerR: r2, peerW: w1},
		&duplexPipeEnd{r: r2, w: w1, peerR: r1, peerW: w2}
}

type duplexPipeEnd struct {
	r     *io.PipeReader
	w     *io.PipeWriter
	peerR *io.PipeReader
	peerW *io.PipeWriter
}

func (d *duplexPipeEnd) Read(p []byte) (int, error)  { return d.r.Read(p) }
func (d *duplexPipeEnd) Write(p []byte) (int, error) { return d.w.Write(p) }
func (d *duplexPipeEnd) Close() error {
	_ = d.w.Close()
	_ = d.r.Close()
	return nil
}

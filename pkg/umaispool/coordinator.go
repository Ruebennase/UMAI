package umaispool

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultOwnerIdleTimeout bounds how long an active single-owner attempt may go without
	// making byte progress before a replacement session may evict the stalled owner and resume.
	DefaultOwnerIdleTimeout = 30 * time.Second

	// DefaultAttemptTTL bounds how long a paused uncommitted attempt's staged chunks remain
	// resumable before private staging and quota reservations are released.
	DefaultAttemptTTL = 5 * time.Minute
)

// CoordinatorConfig configures the receiver-side AttemptCoordinator.
type CoordinatorConfig struct {
	Sink             MessageSink
	OwnerIdleTimeout time.Duration // Defaults to DefaultOwnerIdleTimeout
	AttemptTTL       time.Duration // Defaults to DefaultAttemptTTL
}

// RangeGrant is the bounded chunk window issued by the receiver inside GET (0x03).
type RangeGrant struct {
	AttemptID          [16]byte
	DescriptorRef      [32]byte
	AdmittedChunkBytes uint64
	TotalChunks        uint64
	StartChunkIdx      uint64
	ChunkCount         uint64
	HasMoreRemaining   bool
}

type managedAttempt struct {
	mu       sync.Mutex
	writeMu  sync.Mutex // Structurally prevents concurrent SinkAttempt.WriteChunk / Commit calls
	coord    *AttemptCoordinator
	key      MessageKey
	canonKey string
	desc     Descriptor
	descBytes []byte
	descRef  [32]byte

	attemptID   [16]byte
	chunkSize   uint64
	totalChunks uint64
	orderedOnly bool
	sinkAttempt SinkAttempt

	ownerSession uint64 // 0 = paused/resumable; >0 = exclusively owned by that session
	gotPut       bool
	sigVerified  bool
	putSigBytes  []byte

	grantedStart   uint64
	grantedEnd     uint64 // exclusive upper bound of currently granted window
	progressBits   []uint64
	completedCount uint64

	lastActivity     time.Time
	finalizerRunning bool
	committed        bool
	aborted          bool
	commitRes        CommitResult
	commitErr        error
	doneCh           chan struct{}
	doneClosed       bool
}

func (ma *managedAttempt) closeDoneLocked() {
	if !ma.doneClosed {
		ma.doneClosed = true
		close(ma.doneCh)
	}
}

func (ma *managedAttempt) hasBitLocked(idx uint64) bool {
	if idx >= ma.totalChunks {
		return false
	}
	return (ma.progressBits[idx/64] & (uint64(1) << (idx % 64))) != 0
}

func (ma *managedAttempt) setBitLocked(idx uint64) bool {
	if idx >= ma.totalChunks {
		return false
	}
	mask := uint64(1) << (idx % 64)
	word := &ma.progressBits[idx/64]
	if (*word & mask) != 0 {
		return false
	}
	*word |= mask
	ma.completedCount++
	return true
}

func (ma *managedAttempt) nextMissingChunkLocked() uint64 {
	i := uint64(0)
	for i < ma.totalChunks && ma.hasBitLocked(i) {
		i++
	}
	return i
}

func (ma *managedAttempt) progressIndexBytesLocked() int {
	return len(ma.progressBits) * 8
}

// AttemptCoordinator coordinates receiver-side single-owner transfer attempts with compact
// progress bitsets, stalled-owner idle eviction, sequential single-chunk resume across disconnects,
// and idle AttemptTTL cleanup.
type AttemptCoordinator struct {
	cfg               CoordinatorConfig
	mu                sync.Mutex
	byKey             map[string]*managedAttempt   // MessageKey.CanonicalString() -> active attempt
	byID              map[[16]byte]*managedAttempt // AttemptID -> active attempt
	sessionClosers    map[uint64]func()            // sessionID -> connection closer for stalled-owner eviction
	commitEpoch       uint64                       // Incremented whenever any attempt commits and unregisters
	nextSessID        atomic.Uint64
	expiredCount      atomic.Uint64
	resumedCount      atomic.Uint64
	peakProgressBytes atomic.Int64
}

// NewAttemptCoordinator constructs a single-owner receiver AttemptCoordinator for cfg.Sink.
func NewAttemptCoordinator(cfg CoordinatorConfig) *AttemptCoordinator {
	if cfg.OwnerIdleTimeout <= 0 {
		cfg.OwnerIdleTimeout = DefaultOwnerIdleTimeout
	}
	if cfg.AttemptTTL <= 0 {
		cfg.AttemptTTL = DefaultAttemptTTL
	}
	return &AttemptCoordinator{
		cfg:            cfg,
		byKey:          make(map[string]*managedAttempt),
		byID:           make(map[[16]byte]*managedAttempt),
		sessionClosers: make(map[uint64]func()),
	}
}

// AllocateSessionID returns a unique positive coordinator session identifier.
func (ac *AttemptCoordinator) AllocateSessionID() uint64 {
	return ac.nextSessID.Add(1)
}

// RegisterSessionCloser binds a connection close callback so a stalled owner can be evicted cleanly.
func (ac *AttemptCoordinator) RegisterSessionCloser(sessionID uint64, closeFn func()) {
	if sessionID == 0 || closeFn == nil {
		return
	}
	ac.mu.Lock()
	ac.sessionClosers[sessionID] = closeFn
	ac.mu.Unlock()
}

// UnregisterSession removes any registered closer and releases attempt ownership held by sessionID.
func (ac *AttemptCoordinator) UnregisterSession(sessionID uint64) {
	if sessionID == 0 {
		return
	}
	ac.mu.Lock()
	delete(ac.sessionClosers, sessionID)
	ac.mu.Unlock()
	ac.ReleaseSession(sessionID)
}

func (ac *AttemptCoordinator) closeSession(sessionID uint64) {
	if sessionID == 0 {
		return
	}
	ac.mu.Lock()
	fn := ac.sessionClosers[sessionID]
	ac.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (ac *AttemptCoordinator) unregisterLocked(ma *managedAttempt) {
	if cur, ok := ac.byID[ma.attemptID]; ok && cur == ma {
		delete(ac.byID, ma.attemptID)
	}
	if cur, ok := ac.byKey[ma.canonKey]; ok && cur == ma {
		delete(ac.byKey, ma.canonKey)
	}
}

// ActiveAttemptCount returns the number of currently tracked uncommitted attempts.
func (ac *AttemptCoordinator) ActiveAttemptCount() int {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	return len(ac.byID)
}

// ExpiredAttemptCount returns the total number of uncommitted attempts expired via AttemptTTL.
func (ac *AttemptCoordinator) ExpiredAttemptCount() uint64 {
	return ac.expiredCount.Load()
}

// ResumedAttemptCount returns the total number of attempt handovers/resumes across connections.
func (ac *AttemptCoordinator) ResumedAttemptCount() uint64 {
	return ac.resumedCount.Load()
}

// PeakProgressIndexBytes returns the high-water mark of the compact per-attempt chunk bitset size.
func (ac *AttemptCoordinator) PeakProgressIndexBytes() int64 {
	return ac.peakProgressBytes.Load()
}

func (ac *AttemptCoordinator) recordProgressBytes(n int64) {
	for {
		old := ac.peakProgressBytes.Load()
		if n <= old || ac.peakProgressBytes.CompareAndSwap(old, n) {
			return
		}
	}
}

// SweepExpired evicts stalled owners whose progress exceeded OwnerIdleTimeout and aborts
// paused uncommitted attempts whose idle time reached AttemptTTL.
func (ac *AttemptCoordinator) SweepExpired() int {
	now := time.Now()
	var expired []*managedAttempt
	var stalledSessions []uint64

	ac.mu.Lock()
	for _, ma := range ac.byID {
		ma.mu.Lock()
		if ma.finalizerRunning || ma.committed || ma.aborted {
			ma.mu.Unlock()
			continue
		}
		if ma.ownerSession != 0 && now.Sub(ma.lastActivity) >= ac.cfg.OwnerIdleTimeout {
			stalledSessions = append(stalledSessions, ma.ownerSession)
			ma.ownerSession = 0
			ma.grantedStart = 0
			ma.grantedEnd = 0
		}
		if ma.ownerSession == 0 && now.Sub(ma.lastActivity) >= ac.cfg.AttemptTTL {
			ma.aborted = true
			ma.commitErr = ErrRelayClosed
			ma.closeDoneLocked()
			ac.unregisterLocked(ma)
			expired = append(expired, ma)
		}
		ma.mu.Unlock()
	}
	ac.mu.Unlock()

	for _, sid := range stalledSessions {
		ac.closeSession(sid)
	}
	for _, ma := range expired {
		ma.writeMu.Lock()
		_ = ma.sinkAttempt.Abort()
		ma.writeMu.Unlock()
		ac.expiredCount.Add(1)
	}
	return len(expired)
}

// ReleaseSession releases ownership of any uncommitted attempts currently owned by sessionID
// while preserving completed staged chunks up to AttemptTTL for immediate resume on a replacement connection.
func (ac *AttemptCoordinator) ReleaseSession(sessionID uint64) {
	if sessionID == 0 {
		return
	}
	ac.mu.Lock()
	attempts := make([]*managedAttempt, 0, len(ac.byID))
	for _, ma := range ac.byID {
		attempts = append(attempts, ma)
	}
	ac.mu.Unlock()

	for _, ma := range attempts {
		ma.mu.Lock()
		if ma.ownerSession == sessionID && !ma.finalizerRunning {
			ma.ownerSession = 0
			ma.grantedStart = 0
			ma.grantedEnd = 0
		}
		ma.mu.Unlock()
	}
}

// LookupByAttemptID retrieves a managedAttempt by AttemptID.
func (ac *AttemptCoordinator) LookupByAttemptID(attemptID [16]byte) (*managedAttempt, bool) {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	ma, ok := ac.byID[attemptID]
	return ma, ok
}

// IsSessionOwner reports whether sessionID is the current exclusive owner of ma.
func (ac *AttemptCoordinator) IsSessionOwner(ma *managedAttempt, sessionID uint64) bool {
	if ma == nil || sessionID == 0 {
		return false
	}
	ma.mu.Lock()
	defer ma.mu.Unlock()
	return ma.ownerSession == sessionID
}

// CompletedChunksSnapshot returns the sorted indices of currently verified chunks for key,
// and reports whether an uncommitted attempt is active for key.
func (ac *AttemptCoordinator) CompletedChunksSnapshot(key MessageKey) ([]uint64, bool) {
	ac.mu.Lock()
	ma, ok := ac.byKey[key.CanonicalString()]
	ac.mu.Unlock()
	if !ok {
		return nil, false
	}
	ma.mu.Lock()
	defer ma.mu.Unlock()
	if ma.aborted || ma.committed {
		return nil, false
	}
	out := make([]uint64, 0, ma.completedCount)
	for i := uint64(0); i < ma.totalChunks; i++ {
		if ma.hasBitLocked(i) {
			out = append(out, i)
		}
	}
	return out, true
}

// SnapshotOwnerGrants returns the chunk indices currently granted to sessionID on ma.
func (ac *AttemptCoordinator) SnapshotOwnerGrants(ma *managedAttempt, sessionID uint64) map[uint64]bool {
	ma.mu.Lock()
	defer ma.mu.Unlock()
	if ma.ownerSession != sessionID || ma.grantedEnd <= ma.grantedStart {
		return nil
	}
	out := make(map[uint64]bool, ma.grantedEnd-ma.grantedStart)
	for i := ma.grantedStart; i < ma.grantedEnd; i++ {
		if !ma.hasBitLocked(i) {
			out[i] = true
		}
	}
	return out
}

func (ac *AttemptCoordinator) issueNextGrantLocked(ma *managedAttempt, maxWindow uint64) (RangeGrant, bool) {
	if ma.finalizerRunning || ma.committed || ma.aborted {
		return RangeGrant{}, false
	}
	now := time.Now()
	ma.lastActivity = now

	if ma.totalChunks == 0 {
		ma.grantedStart = 0
		ma.grantedEnd = 0
		return RangeGrant{
			AttemptID:          ma.attemptID,
			DescriptorRef:      ma.descRef,
			AdmittedChunkBytes: ma.chunkSize,
			TotalChunks:        0,
			StartChunkIdx:      0,
			ChunkCount:         0,
			HasMoreRemaining:   false,
		}, true
	}

	start := ma.nextMissingChunkLocked()
	if start >= ma.totalChunks {
		ma.grantedStart = 0
		ma.grantedEnd = 0
		return RangeGrant{}, false
	}

	budget := maxWindow
	if budget == 0 {
		budget = 1
	}
	if ma.orderedOnly {
		budget = 1
	}

	count := uint64(0)
	for idx := start; idx < ma.totalChunks && count < budget; idx++ {
		if ma.hasBitLocked(idx) {
			break
		}
		count++
	}
	ma.grantedStart = start
	ma.grantedEnd = start + count
	return RangeGrant{
		AttemptID:          ma.attemptID,
		DescriptorRef:      ma.descRef,
		AdmittedChunkBytes: ma.chunkSize,
		TotalChunks:        ma.totalChunks,
		StartChunkIdx:      start,
		ChunkCount:         count,
		HasMoreRemaining:   ma.completedCount+count < ma.totalChunks,
	}, true
}

// AcquireOrResumeOffer either resumes a paused (or stalled-owner) uncommitted attempt for (key, descRef),
// returns ErrAttemptBusy if another healthy session currently owns it, observes an in-flight finalizer,
// or begins a fresh SinkAttempt.
func (ac *AttemptCoordinator) AcquireOrResumeOffer(
	sessionID uint64,
	rawDesc []byte,
	desc Descriptor,
	descRef [32]byte,
	admittedChunkSize uint64,
	peerMaxChunkBytes uint64,
	maxWindow uint64,
) (ma *managedAttempt, grant *RangeGrant, alreadyCommitted *CommitResult, err error) {
	ac.SweepExpired()

	key := desc.MessageKey()
	canon := key.CanonicalString()
	if maxWindow == 0 {
		maxWindow = 1
	}

	now := time.Now()
	var evictedOwner uint64

	ac.mu.Lock()
	if existing, ok := ac.byKey[canon]; ok {
		existing.mu.Lock()
		if existing.descRef != descRef {
			existing.mu.Unlock()
			ac.mu.Unlock()
			return nil, nil, nil, ErrConflictingDuplicate
		}
		if existing.committed {
			res := existing.commitRes
			existing.mu.Unlock()
			ac.mu.Unlock()
			return existing, nil, &res, nil
		}
		if existing.finalizerRunning {
			existing.mu.Unlock()
			ac.mu.Unlock()
			return existing, nil, nil, nil
		}
		if !existing.aborted {
			if existing.ownerSession != 0 && existing.ownerSession != sessionID {
				if now.Sub(existing.lastActivity) < ac.cfg.OwnerIdleTimeout {
					existing.mu.Unlock()
					ac.mu.Unlock()
					return nil, nil, nil, ErrAttemptBusy
				}
				// Stalled owner exceeded OwnerIdleTimeout: evict and transfer ownership.
				evictedOwner = existing.ownerSession
				existing.ownerSession = 0
				existing.grantedStart = 0
				existing.grantedEnd = 0
			}
			if peerMaxChunkBytes >= existing.chunkSize {
				wasResume := existing.ownerSession != sessionID
				existing.ownerSession = sessionID
				g, hasGrant := ac.issueNextGrantLocked(existing, maxWindow)
				existing.mu.Unlock()
				ac.mu.Unlock()
				if evictedOwner != 0 {
					ac.closeSession(evictedOwner)
				}
				if wasResume {
					ac.resumedCount.Add(1)
				}
				if hasGrant {
					return existing, &g, nil, nil
				}
				return existing, nil, nil, nil
			}
			// Existing paused attempt used a larger chunkSize than this peer supports:
			// abort the old paused attempt so this peer can start fresh with its smaller chunk size.
			existing.aborted = true
			existing.commitErr = ErrRelayClosed
			existing.closeDoneLocked()
			ac.unregisterLocked(existing)
			existing.mu.Unlock()
			ac.mu.Unlock()
			if evictedOwner != 0 {
				ac.closeSession(evictedOwner)
			}
			existing.writeMu.Lock()
			_ = existing.sinkAttempt.Abort()
			existing.writeMu.Unlock()
		} else {
			existing.mu.Unlock()
			ac.mu.Unlock()
		}
	} else {
		ac.mu.Unlock()
	}

	// Check durable acceptance in Sink before opening a fresh SinkAttempt so a concurrent
	// re-offer arriving right after another attempt committed & unregistered never double-commits.
	checkAlreadyAccepted := func() (*CommitResult, error) {
		lookupMap, lErr := ac.cfg.Sink.LookupAcceptance([]MessageKey{key})
		if lErr != nil {
			return nil, lErr
		}
		if res, ok := lookupMap[key]; ok && res.Accepted {
			if res.DescriptorRef != descRef {
				return nil, ErrConflictingDuplicate
			}
			acceptedAt := time.Now().UTC()
			if res.AcceptedAt != nil && !res.AcceptedAt.IsZero() {
				acceptedAt = res.AcceptedAt.UTC()
			}
			return &CommitResult{AcceptedAt: acceptedAt, AckReceipt: res.AckReceipt}, nil
		}
		return nil, nil
	}

	if already, lErr := checkAlreadyAccepted(); lErr != nil {
		return nil, nil, nil, lErr
	} else if already != nil {
		return nil, nil, already, nil
	}

	ac.mu.Lock()
	startEpoch := ac.commitEpoch
	ac.mu.Unlock()

	var attemptID [16]byte
	if _, err := rand.Read(attemptID[:]); err != nil {
		return nil, nil, nil, err
	}
	sinkAtt, beginErr := ac.cfg.Sink.BeginAttempt(attemptID, rawDesc, admittedChunkSize, "")
	if beginErr != nil {
		return nil, nil, nil, beginErr
	}

	ordered := ac.cfg.Sink.SinkCapabilities().RequiresOrderedRanges
	totalChunks := sinkAtt.TotalChunks()
	words := (totalChunks + 63) / 64
	rawCopy := make([]byte, len(rawDesc))
	copy(rawCopy, rawDesc)

	created := &managedAttempt{
		coord:        ac,
		key:          key,
		canonKey:     canon,
		desc:         desc,
		descBytes:    rawCopy,
		descRef:      descRef,
		attemptID:    attemptID,
		chunkSize:    admittedChunkSize,
		totalChunks:  totalChunks,
		orderedOnly:  ordered,
		sinkAttempt:  sinkAtt,
		ownerSession: sessionID,
		progressBits: make([]uint64, words),
		lastActivity: time.Now(),
		doneCh:       make(chan struct{}),
	}
	ac.recordProgressBytes(int64(created.progressIndexBytesLocked()))

	ac.mu.Lock()
	for ac.commitEpoch != startEpoch {
		startEpoch = ac.commitEpoch
		ac.mu.Unlock()
		if already, lErr := checkAlreadyAccepted(); lErr != nil {
			_ = sinkAtt.Abort()
			return nil, nil, nil, lErr
		} else if already != nil {
			_ = sinkAtt.Abort()
			return nil, nil, already, nil
		}
		ac.mu.Lock()
	}
	if winner, raced := ac.byKey[canon]; raced {
		winner.mu.Lock()
		if winner.descRef != descRef {
			winner.mu.Unlock()
			ac.mu.Unlock()
			_ = sinkAtt.Abort()
			return nil, nil, nil, ErrConflictingDuplicate
		}
		if winner.committed {
			res := winner.commitRes
			winner.mu.Unlock()
			ac.mu.Unlock()
			_ = sinkAtt.Abort()
			return winner, nil, &res, nil
		}
		if winner.finalizerRunning {
			winner.mu.Unlock()
			ac.mu.Unlock()
			_ = sinkAtt.Abort()
			return winner, nil, nil, nil
		}
		if !winner.aborted && winner.ownerSession != 0 && winner.ownerSession != sessionID {
			winner.mu.Unlock()
			ac.mu.Unlock()
			_ = sinkAtt.Abort()
			return nil, nil, nil, ErrAttemptBusy
		}
		winner.mu.Unlock()
	}

	g, _ := ac.issueNextGrantLocked(created, maxWindow)
	ac.byKey[canon] = created
	ac.byID[attemptID] = created
	ac.mu.Unlock()

	return created, &g, nil, nil
}

// RecordPut validates exclusive attempt ownership and mandatory Ed25519 object signature,
// assigning single-finalizer ownership when totalChunks == 0.
func (ac *AttemptCoordinator) RecordPut(
	ma *managedAttempt,
	sessionID uint64,
	f PutFrame,
	verifySig func(SinkAttempt, string) error,
) (shouldFinalizeEmpty bool, alreadyCommitted *CommitResult, err error) {
	if f.DescriptorRef != ma.descRef {
		return false, nil, fmt.Errorf("%w: PUT descriptorRef mismatch", ErrWireProtocol)
	}
	if f.TotalChunks != ma.totalChunks {
		return false, nil, fmt.Errorf("%w: PUT totalChunks=%d != expected %d", ErrWireProtocol, f.TotalChunks, ma.totalChunks)
	}

	ma.mu.Lock()
	if ma.ownerSession != sessionID {
		ma.mu.Unlock()
		return false, nil, fmt.Errorf("%w: session %d does not own attempt", ErrWireProtocol, sessionID)
	}
	if ma.committed {
		res := ma.commitRes
		ma.mu.Unlock()
		return false, &res, nil
	}
	if ma.aborted {
		ma.mu.Unlock()
		return false, nil, ErrRelayClosed
	}
	if ma.gotPut {
		if !bytes.Equal(ma.putSigBytes, f.ObjectSignature) {
			ma.mu.Unlock()
			return false, nil, ErrConflictingDuplicate
		}
		ma.lastActivity = time.Now()
		if ma.totalChunks == 0 {
			if ma.finalizerRunning {
				ma.mu.Unlock()
				return false, nil, nil
			}
			ma.finalizerRunning = true
			ma.mu.Unlock()
			return true, nil, nil
		}
		ma.mu.Unlock()
		return false, nil, nil
	}
	ma.mu.Unlock()

	sigHex := ""
	if len(f.ObjectSignature) > 0 {
		sigHex = fmt.Sprintf("%x", f.ObjectSignature)
	}
	if sigHex == "" {
		return false, nil, ErrInvalidSignature
	}
	if verifySig == nil {
		return false, nil, ErrSigningNotConfigured
	}
	if err := verifySig(ma.sinkAttempt, sigHex); err != nil {
		return false, nil, err
	}

	ma.mu.Lock()
	defer ma.mu.Unlock()
	if ma.ownerSession != sessionID {
		return false, nil, fmt.Errorf("%w: session %d lost ownership of attempt", ErrWireProtocol, sessionID)
	}
	if ma.committed {
		res := ma.commitRes
		return false, &res, nil
	}
	if ma.aborted {
		return false, nil, ErrRelayClosed
	}
	if ma.gotPut && !bytes.Equal(ma.putSigBytes, f.ObjectSignature) {
		return false, nil, ErrConflictingDuplicate
	}
	ma.gotPut = true
	ma.sigVerified = true
	ma.putSigBytes = append([]byte(nil), f.ObjectSignature...)
	ma.lastActivity = time.Now()
	if ma.totalChunks == 0 {
		if ma.finalizerRunning {
			return false, nil, nil
		}
		ma.finalizerRunning = true
		return true, nil, nil
	}
	return false, nil, nil
}

// WriteAndAdvanceChunk verifies exclusive attempt ownership, PUT completion, signature verification,
// and active window membership BEFORE reading body bytes, streams chunkIndex under ma.writeMu while
// refreshing lastActivity on byte progress, and assigns single-finalizer ownership on completion.
func (ac *AttemptCoordinator) WriteAndAdvanceChunk(
	ma *managedAttempt,
	sessionID uint64,
	ch ChunkHeader,
	body io.Reader,
	maxWindow uint64,
) (nextGrant *RangeGrant, shouldCommit bool, alreadyCommitted *CommitResult, err error) {
	if ch.DescriptorRef != ma.descRef {
		return nil, false, nil, fmt.Errorf("%w: CHUNK descriptorRef mismatch", ErrWireProtocol)
	}
	_, expectedLen, rangeErr := ExpectedChunkRange(ma.desc.TotalContentBytes, ma.chunkSize, ch.ChunkIndex)
	if rangeErr != nil {
		return nil, false, nil, rangeErr
	}
	if ch.ChunkByteLen != expectedLen {
		return nil, false, nil, fmt.Errorf("%w: CHUNK %d declared %d bytes, expected %d", ErrWireProtocol, ch.ChunkIndex, ch.ChunkByteLen, expectedLen)
	}

	ma.mu.Lock()
	if ma.committed {
		res := ma.commitRes
		ma.mu.Unlock()
		if _, dErr := io.CopyN(io.Discard, body, int64(expectedLen)); dErr != nil {
			if errors.Is(dErr, io.EOF) {
				return nil, false, nil, io.ErrUnexpectedEOF
			}
			return nil, false, nil, dErr
		}
		return nil, false, &res, nil
	}
	if ma.aborted {
		ma.mu.Unlock()
		return nil, false, nil, ErrRelayClosed
	}
	if ma.ownerSession != sessionID {
		ma.mu.Unlock()
		return nil, false, nil, fmt.Errorf("%w: session %d does not own attempt", ErrWireProtocol, sessionID)
	}
	if time.Since(ma.lastActivity) >= ac.cfg.OwnerIdleTimeout {
		ma.ownerSession = 0
		ma.grantedStart = 0
		ma.grantedEnd = 0
		ma.mu.Unlock()
		return nil, false, nil, fmt.Errorf("%w: session %d owner grant expired after idle timeout", ErrWireProtocol, sessionID)
	}
	if !ma.gotPut {
		ma.mu.Unlock()
		return nil, false, nil, fmt.Errorf("%w: CHUNK received before PUT", ErrWireProtocol)
	}
	if !ma.sigVerified {
		ma.mu.Unlock()
		return nil, false, nil, ErrInvalidSignature
	}
	alreadyDone := ma.hasBitLocked(ch.ChunkIndex)
	inWindow := ch.ChunkIndex >= ma.grantedStart && ch.ChunkIndex < ma.grantedEnd
	if !alreadyDone && !inWindow {
		ma.mu.Unlock()
		return nil, false, nil, fmt.Errorf("%w: chunk %d outside granted window [%d,%d)", ErrWireProtocol, ch.ChunkIndex, ma.grantedStart, ma.grantedEnd)
	}
	if ma.finalizerRunning {
		ma.mu.Unlock()
		return nil, false, nil, fmt.Errorf("%w: chunk %d received while attempt is finalizing", ErrWireProtocol, ch.ChunkIndex)
	}
	ma.lastActivity = time.Now()
	ma.mu.Unlock()

	ma.writeMu.Lock()
	defer ma.writeMu.Unlock()

	// Re-verify ownership and non-terminal state after acquiring writeMu.
	ma.mu.Lock()
	if ma.aborted || ma.ownerSession != sessionID {
		ma.mu.Unlock()
		return nil, false, nil, ErrRelayClosed
	}
	if ma.committed {
		res := ma.commitRes
		ma.mu.Unlock()
		return nil, false, &res, nil
	}
	ma.mu.Unlock()

	refreshInterval := ac.cfg.OwnerIdleTimeout / 4
	if refreshInterval <= 0 || refreshInterval > time.Second {
		refreshInterval = 250 * time.Millisecond
	}
	lastRefresh := time.Now()

	tracker := &exactReadTracker{
		r: io.LimitReader(body, int64(expectedLen)),
		onProgress: func() {
			t := time.Now()
			if t.Sub(lastRefresh) < refreshInterval {
				return
			}
			lastRefresh = t
			ma.mu.Lock()
			if ma.ownerSession == sessionID {
				ma.lastActivity = t
			}
			ma.mu.Unlock()
		},
	}

	writeErr := ma.sinkAttempt.WriteChunk(ch.ChunkIndex, tracker)
	if writeErr != nil {
		return nil, false, nil, writeErr
	}
	if tracker.n != int64(expectedLen) {
		return nil, false, nil, io.ErrUnexpectedEOF
	}

	ma.mu.Lock()
	defer ma.mu.Unlock()
	if ma.committed {
		res := ma.commitRes
		return nil, false, &res, nil
	}
	if ma.aborted {
		return nil, false, nil, ErrRelayClosed
	}
	ma.setBitLocked(ch.ChunkIndex)
	ma.lastActivity = time.Now()

	if ma.completedCount == ma.totalChunks {
		if !ma.finalizerRunning {
			ma.finalizerRunning = true
			return nil, true, nil, nil
		}
		return nil, false, nil, nil
	}

	// Issue next window once all chunks in the current granted window have completed.
	windowComplete := true
	for i := ma.grantedStart; i < ma.grantedEnd; i++ {
		if !ma.hasBitLocked(i) {
			windowComplete = false
			break
		}
	}
	if !windowComplete {
		return nil, false, nil, nil
	}

	g, ok := ac.issueNextGrantLocked(ma, maxWindow)
	if ok {
		return &g, false, nil, nil
	}
	return nil, false, nil, nil
}

// FinalizeCommit guarantees that SinkAttempt.Commit() executes at most once for ma, keeping ma
// registered until Commit completes and letting any observer read the identical terminal result.
func (ac *AttemptCoordinator) FinalizeCommit(ma *managedAttempt) (CommitResult, error) {
	ma.mu.Lock()
	if ma.committed {
		res := ma.commitRes
		ma.mu.Unlock()
		return res, nil
	}
	if ma.aborted {
		err := ma.commitErr
		ma.mu.Unlock()
		return CommitResult{}, err
	}
	if !ma.finalizerRunning {
		if !ma.sigVerified {
			ma.mu.Unlock()
			ac.AbortAttempt(ma, ErrInvalidSignature)
			return CommitResult{}, ErrInvalidSignature
		}
		ma.finalizerRunning = true
	} else {
		// Another goroutine owns finalization (or RecordPut/WriteAndAdvanceChunk just set it for us).
		// Check whether this is the sole caller via a dedicated commitStarted guard below.
	}
	ma.mu.Unlock()

	// Serialize Commit() through ma.writeMu so it can never race an in-flight WriteChunk or second Commit().
	ma.writeMu.Lock()
	ma.mu.Lock()
	if ma.committed {
		res := ma.commitRes
		ma.mu.Unlock()
		ma.writeMu.Unlock()
		return res, nil
	}
	if ma.aborted {
		err := ma.commitErr
		ma.mu.Unlock()
		ma.writeMu.Unlock()
		return CommitResult{}, err
	}
	if !ma.sigVerified {
		ma.mu.Unlock()
		ma.writeMu.Unlock()
		ac.AbortAttempt(ma, ErrInvalidSignature)
		return CommitResult{}, ErrInvalidSignature
	}
	ma.finalizerRunning = true
	ma.mu.Unlock()

	res, err := ma.sinkAttempt.Commit()
	if err != nil && !errors.Is(err, ErrAcceptanceUnknown) {
		_ = ma.sinkAttempt.Abort()
	}

	ac.mu.Lock()
	ma.mu.Lock()
	ma.finalizerRunning = false
	if err == nil {
		ma.committed = true
		ma.commitRes = res
		ma.commitErr = nil
		ac.commitEpoch++
	} else {
		ma.aborted = true
		ma.commitErr = err
	}
	ma.closeDoneLocked()
	ac.unregisterLocked(ma)
	ma.mu.Unlock()
	ac.mu.Unlock()
	ma.writeMu.Unlock()

	return res, err
}

// AbortAttempt permanently aborts ma on non-retryable data/signature/conflict violations.
// If FinalizeCommit is already running on ma, AbortAttempt leaves ma registered until Commit finishes.
func (ac *AttemptCoordinator) AbortAttempt(ma *managedAttempt, reason error) {
	ac.mu.Lock()
	ma.mu.Lock()
	if ma.finalizerRunning || ma.committed || ma.aborted {
		ma.mu.Unlock()
		ac.mu.Unlock()
		return
	}
	ma.aborted = true
	ma.commitErr = reason
	ma.ownerSession = 0
	ma.closeDoneLocked()
	ac.unregisterLocked(ma)
	ma.mu.Unlock()
	ac.mu.Unlock()

	ma.writeMu.Lock()
	_ = ma.sinkAttempt.Abort()
	ma.writeMu.Unlock()
}

// AbortAll aborts and cleans up all currently active uncommitted attempts (called on server shutdown).
// Attempts whose finalizer is currently running stay registered until FinalizeCommit completes.
func (ac *AttemptCoordinator) AbortAll() {
	ac.mu.Lock()
	var toAbort []*managedAttempt
	for _, ma := range ac.byID {
		ma.mu.Lock()
		if ma.finalizerRunning || ma.committed || ma.aborted {
			ma.mu.Unlock()
			continue
		}
		ma.aborted = true
		ma.commitErr = ErrRelayClosed
		ma.ownerSession = 0
		ma.closeDoneLocked()
		ac.unregisterLocked(ma)
		ma.mu.Unlock()
		toAbort = append(toAbort, ma)
	}
	ac.mu.Unlock()

	for _, ma := range toAbort {
		ma.writeMu.Lock()
		_ = ma.sinkAttempt.Abort()
		ma.writeMu.Unlock()
	}
}

type exactReadTracker struct {
	r          io.Reader
	n          int64
	onProgress func()
}

func (e *exactReadTracker) Read(p []byte) (int, error) {
	readN, err := e.r.Read(p)
	if readN > 0 {
		e.n += int64(readN)
		if e.onProgress != nil {
			e.onProgress()
		}
	}
	return readN, err
}

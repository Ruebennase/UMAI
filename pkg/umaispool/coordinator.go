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
	// DefaultChunkLeaseDuration is the default monotonic time bound for an in-flight chunk work lease.
	DefaultChunkLeaseDuration = 30 * time.Second

	// DefaultAttemptTTL is the default idle lifetime for an uncommitted multi-path SinkAttempt.
	DefaultAttemptTTL = 2 * time.Minute
)

// CoordinatorConfig configures bounded work leases and uncommitted attempt lifetimes.
type CoordinatorConfig struct {
	Sink              MessageSink
	LeaseDuration     time.Duration
	AttemptTTL        time.Duration
	RequireSignatures bool
}

type chunkLease struct {
	sessionID uint64
	expiresAt time.Time
}

// RangeGrant represents a leased contiguous interval of chunks [StartIdx, StartIdx + Count)
// allocated to a specific receiver session.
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
	mu                 sync.Mutex
	coord              *AttemptCoordinator
	key                ScopedKey
	canonKey           string
	desc               Descriptor
	descBytes          []byte
	descRef            [32]byte
	attemptID          [16]byte
	chunkSize          uint64
	totalChunks        uint64
	orderedOnly        bool
	orderedOwnerSess   uint64
	sinkAttempt        SinkAttempt
	admittedSessions   map[uint64]bool
	sessionGrants      map[uint64]map[uint64]bool // sessionID -> set of chunk indices ever granted via GET
	activeWriters      map[uint64]uint64          // chunkIndex -> sessionID currently inside SinkAttempt.WriteChunk
	writerLastProgress map[uint64]time.Time       // chunkIndex -> last observed byte read timestamp
	gotPut             bool
	sigVerified        bool
	putSigBytes        []byte
	progressBits       []uint64 // Compact bitset: ceil(totalChunks / 64) * 8 bytes
	completedCount     uint64
	leases             map[uint64]chunkLease
	lastActivity       time.Time
	committing         bool
	finalizerRunning   bool
	committed          bool
	aborted            bool
	commitRes          CommitResult
	commitErr          error
	doneCh             chan struct{}
	doneClosed         bool
}

func (ma *managedAttempt) closeDoneLocked() {
	if !ma.doneClosed {
		ma.doneClosed = true
		close(ma.doneCh)
	}
}

func (ma *managedAttempt) recordGrantLocked(sessionID uint64, chunkIdx uint64) {
	if ma.sessionGrants == nil {
		ma.sessionGrants = make(map[uint64]map[uint64]bool)
	}
	set := ma.sessionGrants[sessionID]
	if set == nil {
		set = make(map[uint64]bool)
		ma.sessionGrants[sessionID] = set
	}
	set[chunkIdx] = true
}

func (ma *managedAttempt) wasGrantedToLocked(sessionID uint64, chunkIdx uint64) bool {
	if ma.sessionGrants == nil {
		return false
	}
	return ma.sessionGrants[sessionID][chunkIdx]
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

func (ma *managedAttempt) progressIndexBytesLocked() int {
	return len(ma.progressBits) * 8
}

// AttemptCoordinator coordinates active incoming transfer attempts, compact progress bitsets,
// bounded per-chunk work leases, mid-chunk disconnect release, and idle expiry across paths.
type AttemptCoordinator struct {
	cfg               CoordinatorConfig
	mu                sync.Mutex
	byKey             map[string]*managedAttempt   // ScopedKey.CanonicalString() -> active attempt
	byID              map[[16]byte]*managedAttempt // AttemptID -> active attempt
	sessionClosers    map[uint64]func()            // sessionID -> connection closer for stalled writers
	nextSessID        atomic.Uint64
	expiredCount      atomic.Uint64
	reassignedChunks  atomic.Uint64
	peakProgressBytes atomic.Int64
}

// NewAttemptCoordinator constructs a receiver AttemptCoordinator for cfg.Sink.
func NewAttemptCoordinator(cfg CoordinatorConfig) *AttemptCoordinator {
	if cfg.LeaseDuration <= 0 {
		cfg.LeaseDuration = DefaultChunkLeaseDuration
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

// AllocateSessionID returns a unique monotonic session identifier for lease ownership tracking.
func (ac *AttemptCoordinator) AllocateSessionID() uint64 {
	return ac.nextSessID.Add(1)
}

// RegisterSessionCloser associates a connection teardown hook with sessionID so stalled writers
// that exceed LeaseDuration without progress can be evicted before another path writes the same chunk.
func (ac *AttemptCoordinator) RegisterSessionCloser(sessionID uint64, closeFn func()) {
	if closeFn == nil {
		return
	}
	ac.mu.Lock()
	ac.sessionClosers[sessionID] = closeFn
	ac.mu.Unlock()
}

// UnregisterSession removes a session's teardown hook on exit.
func (ac *AttemptCoordinator) UnregisterSession(sessionID uint64) {
	ac.mu.Lock()
	delete(ac.sessionClosers, sessionID)
	ac.mu.Unlock()
}

func (ac *AttemptCoordinator) closeSessions(sessionIDs []uint64) {
	if len(sessionIDs) == 0 {
		return
	}
	var fns []func()
	ac.mu.Lock()
	for _, sid := range sessionIDs {
		if fn, ok := ac.sessionClosers[sid]; ok && fn != nil {
			fns = append(fns, fn)
		}
	}
	ac.mu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

// IsSessionAdmitted reports whether sessionID was explicitly admitted to ma via AcquireOrJoinOffer.
func (ac *AttemptCoordinator) IsSessionAdmitted(ma *managedAttempt, sessionID uint64) bool {
	if ma == nil || sessionID == 0 {
		return false
	}
	ma.mu.Lock()
	defer ma.mu.Unlock()
	return ma.admittedSessions[sessionID]
}

// ExpiredAttemptCount returns the number of uncommitted attempts cleaned up due to AttemptTTL expiry.
func (ac *AttemptCoordinator) ExpiredAttemptCount() uint64 {
	return ac.expiredCount.Load()
}

// ReassignedChunkCount returns the number of chunks re-leased after an earlier session dropped or timed out.
func (ac *AttemptCoordinator) ReassignedChunkCount() uint64 {
	return ac.reassignedChunks.Load()
}

// PeakProgressIndexBytes returns the largest compact progress bitset byte size observed across attempts.
func (ac *AttemptCoordinator) PeakProgressIndexBytes() int64 {
	return ac.peakProgressBytes.Load()
}

// ActiveAttemptCount returns the number of currently active uncommitted attempts.
func (ac *AttemptCoordinator) ActiveAttemptCount() int {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	return len(ac.byID)
}

// CompletedChunksSnapshot returns the sorted list of verified chunk indices currently staged for key (for diagnostics/tests).
func (ac *AttemptCoordinator) CompletedChunksSnapshot(key ScopedKey) ([]uint64, bool) {
	ac.mu.Lock()
	ma, ok := ac.byKey[key.CanonicalString()]
	ac.mu.Unlock()
	if !ok {
		return nil, false
	}
	ma.mu.Lock()
	defer ma.mu.Unlock()
	if ma.aborted {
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

func (ac *AttemptCoordinator) recordProgressBytes(n int64) {
	for {
		old := ac.peakProgressBytes.Load()
		if n <= old || ac.peakProgressBytes.CompareAndSwap(old, n) {
			return
		}
	}
}

// SweepExpired aborts and cleans up any uncommitted attempts that have exceeded AttemptTTL with no active leases or writers.
func (ac *AttemptCoordinator) SweepExpired() int {
	now := time.Now()
	ac.mu.Lock()
	var expired []*managedAttempt
	var stalledSessions []uint64
	for _, ma := range ac.byID {
		ma.mu.Lock()
		stalledSessions = append(stalledSessions, ac.reclaimExpiredLeasesLocked(ma, now)...)
		if !ma.committing && !ma.finalizerRunning && !ma.committed && !ma.aborted &&
			len(ma.leases) == 0 && len(ma.activeWriters) == 0 && now.Sub(ma.lastActivity) >= ac.cfg.AttemptTTL {
			ma.aborted = true
			ma.commitErr = ErrRelayClosed
			ma.closeDoneLocked()
			ac.unregisterLocked(ma)
			expired = append(expired, ma)
		}
		ma.mu.Unlock()
	}
	ac.mu.Unlock()

	ac.closeSessions(stalledSessions)
	for _, ma := range expired {
		_ = ma.sinkAttempt.Abort()
		ac.expiredCount.Add(1)
	}
	return len(expired)
}

func (ac *AttemptCoordinator) unregisterLocked(ma *managedAttempt) {
	if cur, ok := ac.byID[ma.attemptID]; ok && cur == ma {
		delete(ac.byID, ma.attemptID)
	}
	if cur, ok := ac.byKey[ma.canonKey]; ok && cur == ma {
		delete(ac.byKey, ma.canonKey)
	}
}

func (ac *AttemptCoordinator) reclaimExpiredLeasesLocked(ma *managedAttempt, now time.Time) []uint64 {
	var evict []uint64
	for idx, ls := range ma.leases {
		if now.Before(ls.expiresAt) {
			continue
		}
		if writerSess, writing := ma.activeWriters[idx]; writing && writerSess == ls.sessionID {
			if lastProg, ok := ma.writerLastProgress[idx]; ok && now.Sub(lastProg) < ac.cfg.LeaseDuration {
				// Healthy slow writer actively receiving bytes: renew lease safely rather than creating a concurrent writer.
				ma.leases[idx] = chunkLease{
					sessionID: ls.sessionID,
					expiresAt: now.Add(ac.cfg.LeaseDuration),
				}
				continue
			}
			// Stalled writer made zero progress for >= LeaseDuration: evict its stream and keep chunk locked until WriteChunk exits.
			evict = append(evict, ls.sessionID)
			continue
		}
		delete(ma.leases, idx)
		if g := ma.sessionGrants[ls.sessionID]; g != nil {
			delete(g, idx)
		}
		if ma.orderedOwnerSess == ls.sessionID {
			ma.orderedOwnerSess = 0
		}
		ac.reassignedChunks.Add(1)
	}
	return evict
}

// AcquireOrJoinOffer either joins an existing uncommitted attempt for (key, descRef) (when peerMaxChunk >= C)
// or begins a new SinkAttempt, returning an initial bounded RangeGrant (or alreadyCommitted if completed concurrently).
func (ac *AttemptCoordinator) AcquireOrJoinOffer(
	sessionID uint64,
	rawDesc []byte,
	desc Descriptor,
	descRef [32]byte,
	admittedChunkSize uint64,
	peerMaxChunkBytes uint64,
	maxWindow uint64,
) (ma *managedAttempt, grant *RangeGrant, alreadyCommitted *CommitResult, err error) {
	ac.SweepExpired()

	key := desc.ScopedKey()
	canon := key.CanonicalString()
	if maxWindow == 0 {
		maxWindow = 1
	}

	ac.mu.Lock()
	existing, hasExisting := ac.byKey[canon]
	if hasExisting {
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
		if existing.committing || existing.finalizerRunning {
			// A finalizer is already committing this attempt: attach as an observer rather than opening a second attempt.
			existing.admittedSessions[sessionID] = true
			existing.mu.Unlock()
			ac.mu.Unlock()
			return existing, nil, nil, nil
		}
		if !existing.aborted && peerMaxChunkBytes >= existing.chunkSize {
			existing.admittedSessions[sessionID] = true
			g, ok, evict := ac.leaseNextWindowLocked(existing, sessionID, maxWindow, true)
			existing.mu.Unlock()
			ac.mu.Unlock()
			ac.closeSessions(evict)
			if ok {
				return existing, &g, nil, nil
			}
			return existing, nil, nil, nil
		}
		existing.mu.Unlock()
	}
	ac.mu.Unlock()

	// Create a fresh SinkAttempt.
	var attemptID [16]byte
	if _, err := rand.Read(attemptID[:]); err != nil {
		return nil, nil, nil, err
	}
	sinkAtt, beginErr := ac.cfg.Sink.BeginAttempt(attemptID, rawDesc, admittedChunkSize, "", false)
	if beginErr != nil {
		return nil, nil, nil, beginErr
	}

	ordered := ac.cfg.Sink.SinkCapabilities().RequiresOrderedRanges
	totalChunks := sinkAtt.TotalChunks()
	words := (totalChunks + 63) / 64
	rawCopy := make([]byte, len(rawDesc))
	copy(rawCopy, rawDesc)

	created := &managedAttempt{
		coord:              ac,
		key:                key,
		canonKey:           canon,
		desc:               desc,
		descBytes:          rawCopy,
		descRef:            descRef,
		attemptID:          attemptID,
		chunkSize:          admittedChunkSize,
		totalChunks:        totalChunks,
		orderedOnly:        ordered,
		sinkAttempt:        sinkAtt,
		admittedSessions:   map[uint64]bool{sessionID: true},
		sessionGrants:      make(map[uint64]map[uint64]bool),
		activeWriters:      make(map[uint64]uint64),
		writerLastProgress: make(map[uint64]time.Time),
		progressBits:       make([]uint64, words),
		leases:             make(map[uint64]chunkLease),
		lastActivity:       time.Now(),
		doneCh:             make(chan struct{}),
	}
	ac.recordProgressBytes(int64(created.progressIndexBytesLocked()))

	ac.mu.Lock()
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
		if winner.committing || winner.finalizerRunning {
			winner.admittedSessions[sessionID] = true
			winner.mu.Unlock()
			ac.mu.Unlock()
			_ = sinkAtt.Abort()
			return winner, nil, nil, nil
		}
		if !winner.aborted && peerMaxChunkBytes >= winner.chunkSize {
			winner.admittedSessions[sessionID] = true
			g, ok, evict := ac.leaseNextWindowLocked(winner, sessionID, maxWindow, true)
			winner.mu.Unlock()
			ac.mu.Unlock()
			ac.closeSessions(evict)
			_ = sinkAtt.Abort()
			if ok {
				return winner, &g, nil, nil
			}
			return winner, nil, nil, nil
		}
		winner.mu.Unlock()
	}

	g, _, _ := ac.leaseNextWindowLocked(created, sessionID, maxWindow, false)
	ac.byKey[canon] = created
	ac.byID[attemptID] = created
	ac.mu.Unlock()

	return created, &g, nil, nil
}

func (ac *AttemptCoordinator) leaseNextWindowLocked(ma *managedAttempt, sessionID uint64, maxWindow uint64, isHandoverOrJoin bool) (RangeGrant, bool, []uint64) {
	now := time.Now()
	evict := ac.reclaimExpiredLeasesLocked(ma, now)
	if ma.committing || ma.finalizerRunning || ma.committed || ma.aborted {
		return RangeGrant{}, false, evict
	}

	if ma.totalChunks == 0 {
		ma.lastActivity = now
		return RangeGrant{
			AttemptID:          ma.attemptID,
			DescriptorRef:      ma.descRef,
			AdmittedChunkBytes: ma.chunkSize,
			TotalChunks:        0,
			StartChunkIdx:      0,
			ChunkCount:         0,
			HasMoreRemaining:   false,
		}, true, evict
	}

	if ma.orderedOnly {
		if ma.orderedOwnerSess != 0 && ma.orderedOwnerSess != sessionID {
			return RangeGrant{}, false, evict
		}
		nextMissing := uint64(0)
		for nextMissing < ma.totalChunks && ma.hasBitLocked(nextMissing) {
			nextMissing++
		}
		if nextMissing >= ma.totalChunks {
			return RangeGrant{}, false, evict
		}
		if _, leased := ma.leases[nextMissing]; leased {
			return RangeGrant{}, false, evict
		}
		if _, writing := ma.activeWriters[nextMissing]; writing {
			return RangeGrant{}, false, evict
		}
		ma.orderedOwnerSess = sessionID
		ma.leases[nextMissing] = chunkLease{
			sessionID: sessionID,
			expiresAt: now.Add(ac.cfg.LeaseDuration),
		}
		ma.recordGrantLocked(sessionID, nextMissing)
		if isHandoverOrJoin {
			ac.reassignedChunks.Add(1)
		}
		ma.lastActivity = now
		return RangeGrant{
			AttemptID:          ma.attemptID,
			DescriptorRef:      ma.descRef,
			AdmittedChunkBytes: ma.chunkSize,
			TotalChunks:        ma.totalChunks,
			StartChunkIdx:      nextMissing,
			ChunkCount:         1,
			HasMoreRemaining:   ma.completedCount+1 < ma.totalChunks,
		}, true, evict
	}

	inFlightBySession := uint64(0)
	for _, ls := range ma.leases {
		if ls.sessionID == sessionID {
			inFlightBySession++
		}
	}
	if inFlightBySession >= maxWindow {
		return RangeGrant{}, false, evict
	}
	budget := maxWindow - inFlightBySession

	var startIdx uint64
	foundStart := false
	var count uint64
	for i := uint64(0); i < ma.totalChunks; i++ {
		if ma.hasBitLocked(i) {
			if foundStart {
				break
			}
			continue
		}
		if _, busy := ma.leases[i]; busy {
			if foundStart {
				break
			}
			continue
		}
		if _, writing := ma.activeWriters[i]; writing {
			if foundStart {
				break
			}
			continue
		}
		if !foundStart {
			startIdx = i
			foundStart = true
		}
		ma.leases[i] = chunkLease{
			sessionID: sessionID,
			expiresAt: now.Add(ac.cfg.LeaseDuration),
		}
		ma.recordGrantLocked(sessionID, i)
		if isHandoverOrJoin {
			ac.reassignedChunks.Add(1)
		}
		count++
		if count >= budget {
			break
		}
	}

	if !foundStart || count == 0 {
		return RangeGrant{}, false, evict
	}
	ma.lastActivity = now
	return RangeGrant{
		AttemptID:          ma.attemptID,
		DescriptorRef:      ma.descRef,
		AdmittedChunkBytes: ma.chunkSize,
		TotalChunks:        ma.totalChunks,
		StartChunkIdx:      startIdx,
		ChunkCount:         count,
		HasMoreRemaining:   ma.completedCount+count < ma.totalChunks,
	}, true, evict
}

// ReleaseSessionLeases releases all uncommitted chunk leases owned by sessionID when a connection
// drops, preserving completed chunks on active attempts so a replacement connection can finish them.
func (ac *AttemptCoordinator) ReleaseSessionLeases(sessionID uint64) {
	ac.mu.Lock()
	var list []*managedAttempt
	for _, ma := range ac.byID {
		list = append(list, ma)
	}
	ac.mu.Unlock()

	for _, ma := range list {
		ma.mu.Lock()
		for idx, ls := range ma.leases {
			if ls.sessionID == sessionID {
				delete(ma.leases, idx)
			}
		}
		if ma.orderedOwnerSess == sessionID {
			ma.orderedOwnerSess = 0
		}
		delete(ma.admittedSessions, sessionID)
		delete(ma.sessionGrants, sessionID)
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

// SnapshotSessionGrants returns a copy of chunk indices granted to sessionID on ma.
func (ac *AttemptCoordinator) SnapshotSessionGrants(ma *managedAttempt, sessionID uint64) map[uint64]bool {
	ma.mu.Lock()
	defer ma.mu.Unlock()
	src := ma.sessionGrants[sessionID]
	if len(src) == 0 {
		return nil
	}
	out := make(map[uint64]bool, len(src))
	for idx, ok := range src {
		if ok {
			out[idx] = true
		}
	}
	return out
}

// RecordPut validates PUT membership and metadata idempotently across windows/handovers,
// assigning at most one finalizer when totalChunks == 0.
func (ac *AttemptCoordinator) RecordPut(
	ma *managedAttempt,
	sessionID uint64,
	f PutFrame,
	verifySig func(SinkAttempt, string) error,
	requireSig bool,
) (shouldFinalizeEmpty bool, alreadyCommitted *CommitResult, waitForFinalizer bool, err error) {
	if f.DescriptorRef != ma.descRef {
		return false, nil, false, fmt.Errorf("%w: PUT descriptorRef mismatch", ErrWireProtocol)
	}
	if f.TotalChunks != ma.totalChunks {
		return false, nil, false, fmt.Errorf("%w: PUT totalChunks=%d != expected %d", ErrWireProtocol, f.TotalChunks, ma.totalChunks)
	}

	ma.mu.Lock()
	if !ma.admittedSessions[sessionID] {
		ma.mu.Unlock()
		return false, nil, false, fmt.Errorf("%w: session %d not admitted to attempt", ErrWireProtocol, sessionID)
	}
	if ma.committed {
		res := ma.commitRes
		ma.mu.Unlock()
		return false, &res, false, nil
	}
	if ma.aborted {
		ma.mu.Unlock()
		return false, nil, false, ErrRelayClosed
	}
	if ma.gotPut {
		if !bytes.Equal(ma.putSigBytes, f.ObjectSignature) {
			ma.mu.Unlock()
			return false, nil, false, ErrConflictingDuplicate
		}
		ma.lastActivity = time.Now()
		if ma.totalChunks == 0 {
			if ma.committing || ma.finalizerRunning {
				ma.mu.Unlock()
				return false, nil, true, nil
			}
			ma.committing = true
			ma.mu.Unlock()
			return true, nil, false, nil
		}
		ma.mu.Unlock()
		return false, nil, false, nil
	}
	ma.mu.Unlock()

	sigHex := ""
	if len(f.ObjectSignature) > 0 {
		sigHex = fmt.Sprintf("%x", f.ObjectSignature)
	}
	if requireSig && sigHex == "" {
		return false, nil, false, ErrInvalidSignature
	}
	if sigHex != "" || requireSig {
		if verifySig == nil {
			return false, nil, false, ErrSigningNotConfigured
		}
		if err := verifySig(ma.sinkAttempt, sigHex); err != nil {
			return false, nil, false, err
		}
	}

	ma.mu.Lock()
	defer ma.mu.Unlock()
	if !ma.admittedSessions[sessionID] {
		return false, nil, false, fmt.Errorf("%w: session %d not admitted to attempt", ErrWireProtocol, sessionID)
	}
	if ma.committed {
		res := ma.commitRes
		return false, &res, false, nil
	}
	if ma.aborted {
		return false, nil, false, ErrRelayClosed
	}
	if ma.gotPut && !bytes.Equal(ma.putSigBytes, f.ObjectSignature) {
		return false, nil, false, ErrConflictingDuplicate
	}
	ma.gotPut = true
	ma.sigVerified = true
	ma.putSigBytes = append([]byte(nil), f.ObjectSignature...)
	ma.lastActivity = time.Now()
	if ma.totalChunks == 0 {
		if ma.committing || ma.finalizerRunning {
			return false, nil, true, nil
		}
		ma.committing = true
		return true, nil, false, nil
	}
	return false, nil, false, nil
}

// WriteAndAdvanceChunk verifies attempt membership and chunk grant ownership BEFORE reading body bytes,
// streams chunkIndex safely into ma.sinkAttempt with progress-based lease renewal, updates the compact
// progress bitset, and assigns at most one finalizer on completion.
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
	if !ma.admittedSessions[sessionID] {
		ma.mu.Unlock()
		return nil, false, nil, fmt.Errorf("%w: session %d not admitted to attempt", ErrWireProtocol, sessionID)
	}
	if !ma.gotPut {
		ma.mu.Unlock()
		return nil, false, nil, fmt.Errorf("%w: CHUNK received before PUT", ErrWireProtocol)
	}
	if ac.cfg.RequireSignatures && !ma.sigVerified {
		ma.mu.Unlock()
		return nil, false, nil, ErrInvalidSignature
	}
	if ma.committed {
		res := ma.commitRes
		ma.mu.Unlock()
		if _, dErr := io.CopyN(io.Discard, body, int64(expectedLen)); dErr != nil {
			return nil, false, nil, dErr
		}
		return nil, false, &res, nil
	}
	if ma.aborted {
		ma.mu.Unlock()
		return nil, false, nil, ErrRelayClosed
	}

	// Strictly verify active lease ownership BEFORE reading body or touching sink!
	// Per SPEC §8.4, an uncompleted chunk arriving after its lease expired (or without an active lease
	// held by this session) MUST fail closed with ErrWireProtocol; a fresh GET is required.
	// Healthy slow writers that already began streaming before expiry keep renewing via activeWriters.
	now := time.Now()
	alreadyDone := ma.hasBitLocked(ch.ChunkIndex)
	ls, hasLease := ma.leases[ch.ChunkIndex]
	ownsLiveLease := hasLease && ls.sessionID == sessionID && now.Before(ls.expiresAt)
	wasGranted := ma.wasGrantedToLocked(sessionID, ch.ChunkIndex)

	if alreadyDone {
		if !ownsLiveLease && !wasGranted {
			ma.mu.Unlock()
			return nil, false, nil, fmt.Errorf("%w: session %d does not own grant for chunk %d", ErrWireProtocol, sessionID, ch.ChunkIndex)
		}
	} else {
		if !ownsLiveLease {
			if hasLease && ls.sessionID == sessionID && !now.Before(ls.expiresAt) {
				delete(ma.leases, ch.ChunkIndex)
				if g := ma.sessionGrants[sessionID]; g != nil {
					delete(g, ch.ChunkIndex)
				}
				if ma.orderedOwnerSess == sessionID {
					ma.orderedOwnerSess = 0
				}
			}
			ma.mu.Unlock()
			return nil, false, nil, fmt.Errorf("%w: session %d does not hold an active non-expired lease for chunk %d", ErrWireProtocol, sessionID, ch.ChunkIndex)
		}
	}

	// If another goroutine is actively writing this chunk or the attempt is already finalizing/committing,
	// drain late bytes safely without racing SinkAttempt.
	// If the chunk is already complete and idle (e.g. duplicate delivery before commit), pass through
	// under activeWriters serialization so SinkAttempt can detect conflicting duplicate bytes.
	_, otherWriting := ma.activeWriters[ch.ChunkIndex]
	if otherWriting || ma.committing || ma.finalizerRunning {
		ma.mu.Unlock()
		if _, dErr := io.CopyN(io.Discard, body, int64(expectedLen)); dErr != nil {
			if errors.Is(dErr, io.EOF) {
				return nil, false, nil, io.ErrUnexpectedEOF
			}
			return nil, false, nil, dErr
		}
		ma.mu.Lock()
		if ma.committed {
			res := ma.commitRes
			ma.mu.Unlock()
			return nil, false, &res, nil
		}
		if ma.aborted {
			ma.mu.Unlock()
			return nil, false, nil, ErrRelayClosed
		}
		g, ok, evict := ac.leaseNextWindowLocked(ma, sessionID, maxWindow, false)
		ma.mu.Unlock()
		ac.closeSessions(evict)
		if ok {
			return &g, false, nil, nil
		}
		return nil, false, nil, nil
	}

	// Claim active write ownership for this chunkIndex (preventing any second concurrent writer).
	if !alreadyDone {
		ma.leases[ch.ChunkIndex] = chunkLease{
			sessionID: sessionID,
			expiresAt: now.Add(ac.cfg.LeaseDuration),
		}
	}
	ma.activeWriters[ch.ChunkIndex] = sessionID
	ma.writerLastProgress[ch.ChunkIndex] = now
	ma.lastActivity = now
	ma.mu.Unlock()

	refreshInterval := ac.cfg.LeaseDuration / 4
	if refreshInterval <= 0 {
		refreshInterval = 10 * time.Millisecond
	}
	lastRefresh := now

	tracker := &exactReadTracker{
		r: io.LimitReader(body, int64(expectedLen)),
		onProgress: func() {
			t := time.Now()
			if t.Sub(lastRefresh) < refreshInterval {
				return
			}
			lastRefresh = t
			ma.mu.Lock()
			if ma.activeWriters[ch.ChunkIndex] == sessionID {
				ma.writerLastProgress[ch.ChunkIndex] = t
				ma.leases[ch.ChunkIndex] = chunkLease{
					sessionID: sessionID,
					expiresAt: t.Add(ac.cfg.LeaseDuration),
				}
				ma.lastActivity = t
			}
			ma.mu.Unlock()
		},
	}

	writeErr := ma.sinkAttempt.WriteChunk(ch.ChunkIndex, tracker)

	ma.mu.Lock()
	if ma.activeWriters[ch.ChunkIndex] == sessionID {
		delete(ma.activeWriters, ch.ChunkIndex)
		delete(ma.writerLastProgress, ch.ChunkIndex)
	}
	if writeErr != nil {
		ma.mu.Unlock()
		return nil, false, nil, writeErr
	}
	if tracker.n != int64(expectedLen) {
		ma.mu.Unlock()
		return nil, false, nil, io.ErrUnexpectedEOF
	}
	if ma.committed {
		res := ma.commitRes
		ma.mu.Unlock()
		return nil, false, &res, nil
	}
	if ma.aborted {
		ma.mu.Unlock()
		return nil, false, nil, ErrRelayClosed
	}

	delete(ma.leases, ch.ChunkIndex)
	ma.setBitLocked(ch.ChunkIndex)
	ma.lastActivity = time.Now()

	if ma.completedCount == ma.totalChunks && !ma.committing && !ma.finalizerRunning && !ma.committed {
		ma.committing = true
		ma.mu.Unlock()
		return nil, true, nil, nil
	}

	g, ok, evict := ac.leaseNextWindowLocked(ma, sessionID, maxWindow, false)
	ma.mu.Unlock()
	ac.closeSessions(evict)
	if ok {
		return &g, false, nil, nil
	}
	return nil, false, nil, nil
}

// FinalizeCommit guarantees that SinkAttempt.Commit() executes at most once for ma,
// letting any concurrent caller or late participant observe the identical terminal result without panicking.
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
	if ma.finalizerRunning {
		ma.mu.Unlock()
		<-ma.doneCh
		ma.mu.Lock()
		res := ma.commitRes
		err := ma.commitErr
		ma.mu.Unlock()
		return res, err
	}
	if ac.cfg.RequireSignatures && !ma.sigVerified {
		ma.mu.Unlock()
		ac.mu.Lock()
		ma.mu.Lock()
		if !ma.committed && !ma.aborted {
			ma.aborted = true
			ma.commitErr = ErrInvalidSignature
			ma.closeDoneLocked()
			ac.unregisterLocked(ma)
		}
		ma.mu.Unlock()
		ac.mu.Unlock()
		_ = ma.sinkAttempt.Abort()
		return CommitResult{}, ErrInvalidSignature
	}
	ma.committing = true
	ma.finalizerRunning = true
	ma.mu.Unlock()

	res, err := ma.sinkAttempt.Commit()

	// Hold attempt registered in byID/byKey until Commit finishes, then atomically record terminal state
	// and unregister ONLY entries that still point to this exact attempt instance.
	ac.mu.Lock()
	ma.mu.Lock()
	ma.committing = false
	ma.finalizerRunning = false
	if err == nil {
		ma.committed = true
		ma.commitRes = res
		ma.commitErr = nil
	} else {
		ma.aborted = true
		ma.commitErr = err
	}
	ma.closeDoneLocked()
	ac.unregisterLocked(ma)
	ma.mu.Unlock()
	ac.mu.Unlock()

	if err != nil && !errors.Is(err, ErrAcceptanceUnknown) {
		_ = ma.sinkAttempt.Abort()
	}

	return res, err
}

// AbortAttempt permanently aborts ma on non-retryable data/signature/conflict violations.
// If FinalizeCommit is already running on ma, AbortAttempt leaves ma registered and defers to
// the active finalizer so no re-offer can start a duplicate attempt while Commit is in flight.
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
	ma.closeDoneLocked()
	ac.unregisterLocked(ma)
	ma.mu.Unlock()
	ac.mu.Unlock()
	_ = ma.sinkAttempt.Abort()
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
		ma.closeDoneLocked()
		ac.unregisterLocked(ma)
		ma.mu.Unlock()
		toAbort = append(toAbort, ma)
	}
	ac.mu.Unlock()

	for _, ma := range toAbort {
		_ = ma.sinkAttempt.Abort()
	}
}

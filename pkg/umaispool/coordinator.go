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
	Sink               MessageSink
	LeaseDuration      time.Duration
	AttemptTTL         time.Duration
	RequireSignatures  bool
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
	mu                sync.Mutex
	coord             *AttemptCoordinator
	key               ScopedKey
	canonKey          string
	desc              Descriptor
	descBytes         []byte
	descRef           [32]byte
	attemptID         [16]byte
	chunkSize         uint64
	totalChunks       uint64
	orderedOnly       bool
	orderedOwnerSess  uint64
	sinkAttempt       SinkAttempt
	gotPut            bool
	putSigBytes       []byte
	progressBits      []uint64 // Compact bitset: ceil(totalChunks / 64) * 8 bytes
	completedCount    uint64
	leases            map[uint64]chunkLease
	lastActivity      time.Time
	committing        bool
	committed         bool
	aborted           bool
	commitRes         CommitResult
	commitErr         error
	doneCh            chan struct{}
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
	cfg                CoordinatorConfig
	mu                 sync.Mutex
	byKey              map[string]*managedAttempt   // ScopedKey.CanonicalString() -> active attempt
	byID               map[[16]byte]*managedAttempt // AttemptID -> active attempt
	nextSessID         atomic.Uint64
	expiredCount       atomic.Uint64
	reassignedChunks   atomic.Uint64
	peakProgressBytes  atomic.Int64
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
		cfg:   cfg,
		byKey: make(map[string]*managedAttempt),
		byID:  make(map[[16]byte]*managedAttempt),
	}
}

// AllocateSessionID returns a unique monotonic session identifier for lease ownership tracking.
func (ac *AttemptCoordinator) AllocateSessionID() uint64 {
	return ac.nextSessID.Add(1)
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

// SweepExpired aborts and cleans up any uncommitted attempts that have exceeded AttemptTTL with no active leases.
func (ac *AttemptCoordinator) SweepExpired() int {
	now := time.Now()
	ac.mu.Lock()
	var expired []*managedAttempt
	for _, ma := range ac.byID {
		ma.mu.Lock()
		// Reclaim expired individual chunk leases first.
		for idx, ls := range ma.leases {
			if !now.Before(ls.expiresAt) {
				delete(ma.leases, idx)
				if ma.orderedOwnerSess == ls.sessionID {
					ma.orderedOwnerSess = 0
				}
			}
		}
		if !ma.committing && !ma.committed && !ma.aborted && len(ma.leases) == 0 && now.Sub(ma.lastActivity) >= ac.cfg.AttemptTTL {
			ma.aborted = true
			delete(ac.byID, ma.attemptID)
			delete(ac.byKey, ma.canonKey)
			expired = append(expired, ma)
		}
		ma.mu.Unlock()
	}
	ac.mu.Unlock()

	for _, ma := range expired {
		_ = ma.sinkAttempt.Abort()
		close(ma.doneCh)
		ac.expiredCount.Add(1)
	}
	return len(expired)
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
		if !existing.aborted && peerMaxChunkBytes >= existing.chunkSize {
			g, ok := ac.leaseNextWindowLocked(existing, sessionID, maxWindow, true)
			existing.mu.Unlock()
			ac.mu.Unlock()
			if ok {
				return existing, &g, nil, nil
			}
			// Attempt is still active with all remaining chunks currently leased to another live session;
			// caller attaches to existing.doneCh so it receives the commit result or picks up expired leases.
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
		progressBits: make([]uint64, words),
		leases:       make(map[uint64]chunkLease),
		lastActivity: time.Now(),
		doneCh:       make(chan struct{}),
	}
	ac.recordProgressBytes(int64(created.progressIndexBytesLocked()))

	ac.mu.Lock()
	// Re-check race if another connection created an attempt while BeginAttempt was running.
	if winner, raced := ac.byKey[canon]; raced {
		winner.mu.Lock()
		if !winner.aborted && winner.descRef == descRef && peerMaxChunkBytes >= winner.chunkSize {
			g, ok := ac.leaseNextWindowLocked(winner, sessionID, maxWindow, true)
			winner.mu.Unlock()
			ac.mu.Unlock()
			_ = sinkAtt.Abort()
			if ok {
				return winner, &g, nil, nil
			}
			return winner, nil, nil, nil
		}
		winner.mu.Unlock()
	}

	g, _ := ac.leaseNextWindowLocked(created, sessionID, maxWindow, false)
	ac.byKey[canon] = created
	ac.byID[attemptID] = created
	ac.mu.Unlock()

	return created, &g, nil, nil
}

func (ac *AttemptCoordinator) leaseNextWindowLocked(ma *managedAttempt, sessionID uint64, maxWindow uint64, isHandoverOrJoin bool) (RangeGrant, bool) {
	now := time.Now()
	for idx, ls := range ma.leases {
		if !now.Before(ls.expiresAt) {
			delete(ma.leases, idx)
			if ma.orderedOwnerSess == ls.sessionID {
				ma.orderedOwnerSess = 0
			}
			ac.reassignedChunks.Add(1)
		}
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
		}, true
	}

	if ma.orderedOnly {
		if ma.orderedOwnerSess != 0 && ma.orderedOwnerSess != sessionID {
			return RangeGrant{}, false
		}
		// Ordered sinks require strictly sequential contiguous chunk delivery (1 chunk at a time).
		nextMissing := uint64(0)
		for nextMissing < ma.totalChunks && ma.hasBitLocked(nextMissing) {
			nextMissing++
		}
		if nextMissing >= ma.totalChunks {
			return RangeGrant{}, false
		}
		if _, leased := ma.leases[nextMissing]; leased {
			return RangeGrant{}, false
		}
		ma.orderedOwnerSess = sessionID
		ma.leases[nextMissing] = chunkLease{
			sessionID: sessionID,
			expiresAt: now.Add(ac.cfg.LeaseDuration),
		}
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
		}, true
	}

	// Random-access sink: find first uncompleted & unleased contiguous run up to maxWindow.
	inFlightBySession := uint64(0)
	for _, ls := range ma.leases {
		if ls.sessionID == sessionID {
			inFlightBySession++
		}
	}
	if inFlightBySession >= maxWindow {
		return RangeGrant{}, false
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
		if !foundStart {
			startIdx = i
			foundStart = true
		}
		ma.leases[i] = chunkLease{
			sessionID: sessionID,
			expiresAt: now.Add(ac.cfg.LeaseDuration),
		}
		if isHandoverOrJoin {
			ac.reassignedChunks.Add(1)
		}
		count++
		if count >= budget {
			break
		}
	}

	if !foundStart || count == 0 {
		return RangeGrant{}, false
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
	}, true
}

// ReleaseSessionLeases releases all uncommitted chunk leases owned by sessionID when a connection
// drops, preserving completed chunks on active attempts so a replacement connection can finish them!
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

// RecordPut validates PUT metadata idempotently across multiple windows or handover connections.
func (ac *AttemptCoordinator) RecordPut(
	ma *managedAttempt,
	f PutFrame,
	verifySig func(SinkAttempt, string) error,
	requireSig bool,
) (readyToCommitEmpty bool, err error) {
	if f.DescriptorRef != ma.descRef {
		return false, fmt.Errorf("%w: PUT descriptorRef mismatch", ErrWireProtocol)
	}
	if f.TotalChunks != ma.totalChunks {
		return false, fmt.Errorf("%w: PUT totalChunks=%d != expected %d", ErrWireProtocol, f.TotalChunks, ma.totalChunks)
	}

	ma.mu.Lock()
	if ma.aborted {
		ma.mu.Unlock()
		return false, ErrRelayClosed
	}
	if ma.gotPut {
		if !bytes.Equal(ma.putSigBytes, f.ObjectSignature) {
			ma.mu.Unlock()
			return false, ErrConflictingDuplicate
		}
		ma.lastActivity = time.Now()
		isEmpty := ma.totalChunks == 0 && !ma.committed && !ma.committing
		ma.mu.Unlock()
		return isEmpty, nil
	}
	ma.mu.Unlock()

	sigHex := ""
	if len(f.ObjectSignature) > 0 {
		sigHex = fmt.Sprintf("%x", f.ObjectSignature)
	}
	if requireSig && sigHex == "" {
		return false, ErrInvalidSignature
	}
	if sigHex != "" || requireSig {
		if err := verifySig(ma.sinkAttempt, sigHex); err != nil {
			return false, err
		}
	}

	ma.mu.Lock()
	defer ma.mu.Unlock()
	if ma.gotPut && !bytes.Equal(ma.putSigBytes, f.ObjectSignature) {
		return false, ErrConflictingDuplicate
	}
	ma.gotPut = true
	ma.putSigBytes = append([]byte(nil), f.ObjectSignature...)
	ma.lastActivity = time.Now()
	return ma.totalChunks == 0 && !ma.committed && !ma.committing, nil
}

// WriteAndAdvanceChunk streams chunkIndex into ma.sinkAttempt, updates the compact progress bitset,
// releases the chunk lease, and returns either the next RangeGrant for sessionID or shouldCommit=true
// if this chunk completed the entire message.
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
	if !ma.gotPut {
		ma.mu.Unlock()
		return nil, false, nil, fmt.Errorf("%w: CHUNK received before PUT", ErrWireProtocol)
	}
	if ma.committed {
		res := ma.commitRes
		ma.mu.Unlock()
		// Drain late duplicate chunk bytes cleanly from stream and report alreadyCommitted!
		if _, dErr := io.CopyN(io.Discard, body, int64(expectedLen)); dErr != nil {
			return nil, false, nil, dErr
		}
		return nil, false, &res, nil
	}
	if ma.aborted {
		ma.mu.Unlock()
		return nil, false, nil, ErrRelayClosed
	}
	ma.mu.Unlock()

	tracker := &exactReadTracker{r: io.LimitReader(body, int64(expectedLen))}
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

	delete(ma.leases, ch.ChunkIndex)
	ma.setBitLocked(ch.ChunkIndex)
	ma.lastActivity = time.Now()

	if ma.completedCount == ma.totalChunks && !ma.committing && !ma.committed {
		ma.committing = true
		return nil, true, nil, nil
	}

	if g, ok := ac.leaseNextWindowLocked(ma, sessionID, maxWindow, false); ok {
		return &g, false, nil, nil
	}
	return nil, false, nil, nil
}

// FinalizeCommit executes SinkAttempt.Commit() once for ma and broadcasts the outcome to any co-participating sessions.
func (ac *AttemptCoordinator) FinalizeCommit(ma *managedAttempt) (CommitResult, error) {
	ma.mu.Lock()
	if ma.committed {
		res := ma.commitRes
		ma.mu.Unlock()
		return res, nil
	}
	if !ma.committing {
		ma.committing = true
	}
	ma.mu.Unlock()

	res, err := ma.sinkAttempt.Commit()

	ac.mu.Lock()
	delete(ac.byID, ma.attemptID)
	delete(ac.byKey, ma.canonKey)
	ac.mu.Unlock()

	ma.mu.Lock()
	ma.committing = false
	if err == nil {
		ma.committed = true
		ma.commitRes = res
	} else {
		ma.aborted = true
		ma.commitErr = err
		if !errors.Is(err, ErrAcceptanceUnknown) {
			_ = ma.sinkAttempt.Abort()
		}
	}
	close(ma.doneCh)
	ma.mu.Unlock()

	return res, err
}

// AbortAttempt permanently aborts ma on non-retryable data/signature/conflict violations.
func (ac *AttemptCoordinator) AbortAttempt(ma *managedAttempt, reason error) {
	ac.mu.Lock()
	delete(ac.byID, ma.attemptID)
	delete(ac.byKey, ma.canonKey)
	ac.mu.Unlock()

	ma.mu.Lock()
	alreadyClosed := ma.aborted || ma.committed
	ma.aborted = true
	ma.commitErr = reason
	if !alreadyClosed {
		close(ma.doneCh)
	}
	ma.mu.Unlock()
	_ = ma.sinkAttempt.Abort()
}

// AbortAll aborts and cleans up all currently active uncommitted attempts (called on server shutdown).
func (ac *AttemptCoordinator) AbortAll() {
	ac.mu.Lock()
	all := make([]*managedAttempt, 0, len(ac.byID))
	for _, ma := range ac.byID {
		all = append(all, ma)
	}
	ac.byID = make(map[[16]byte]*managedAttempt)
	ac.byKey = make(map[string]*managedAttempt)
	ac.mu.Unlock()

	for _, ma := range all {
		ma.mu.Lock()
		alreadyClosed := ma.aborted || ma.committed
		ma.aborted = true
		ma.commitErr = ErrRelayClosed
		if !alreadyClosed {
			close(ma.doneCh)
		}
		ma.mu.Unlock()
		_ = ma.sinkAttempt.Abort()
	}
}


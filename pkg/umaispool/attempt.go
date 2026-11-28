package umaispool

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const streamCopyBufSize = 32 * 1024

var (
	_ MessageSource = (*Storage)(nil)
	_ MessageSink   = (*Storage)(nil)
	_ MessageSink   = (*MemorySink)(nil)
)

// SourceCapabilities reports that the filesystem spool can replay arbitrary byte ranges across attempts.
func (s *Storage) SourceCapabilities() SourceCapabilities {
	return SourceCapabilities{CanReplayRanges: true}
}

type sortableOffered struct {
	sortKey string
	item    OfferedMessage
}

// ListEligible returns deterministically ordered outbox messages matching allowedScopes,
// paginated by both count (maxCount) and encoded descriptor bytes (maxBytes).
func (s *Storage) ListEligible(allowedScopes []string, cursor string, maxCount int, maxBytes int) ([]OfferedMessage, string, error) {
	if len(allowedScopes) == 0 {
		return nil, "", nil
	}
	scopeSet := make(map[string]struct{}, len(allowedScopes))
	for _, sc := range allowedScopes {
		scopeSet[sc] = struct{}{}
	}
	if maxCount <= 0 {
		maxCount = MaxOfferPageCount
	}
	if maxBytes <= 0 {
		maxBytes = MaxOfferPageBytes
	}

	s.mu.RLock()
	s.outboxEnumCount.Add(1)
	entries, err := os.ReadDir(s.outboxDir)
	if err != nil {
		s.mu.RUnlock()
		return nil, "", err
	}
	var candidates []sortableOffered
	seen := make(map[string]struct{})
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dirName := entry.Name()
		msg, rErr := readMessageSnapshot(filepath.Join(s.outboxDir, dirName))
		if rErr != nil {
			continue
		}
		key := msg.ScopedKey()
		if dirName != scopedStorageDirKeyUnchecked(key) {
			continue
		}
		if _, ok := scopeSet[key.ExchangeScope]; !ok {
			continue
		}
		if s.signingConfigured && (key.SenderID != s.localIdentity || key.ReceiverID != s.peerIdentity) {
			continue
		}
		canon := key.CanonicalString()
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}

		refBytes, rErr := msg.DescriptorRefBytes()
		if rErr != nil {
			continue
		}
		var tsNano int64
		if msg.CreatedAt != nil && !msg.CreatedAt.IsZero() {
			tsNano = msg.CreatedAt.UTC().UnixNano()
			if tsNano < 0 {
				tsNano = 0
			}
		}
		sortKey := fmt.Sprintf("%020d\x00%s", tsNano, canon)
		if cursor != "" && sortKey <= cursor {
			continue
		}

		descCopy := make([]byte, len(msg.DescriptorBytes))
		copy(descCopy, msg.DescriptorBytes)
		candidates = append(candidates, sortableOffered{
			sortKey: sortKey,
			item: OfferedMessage{
				Key:             key,
				Descriptor:      msg.Descriptor,
				DescriptorBytes: descCopy,
				DescriptorRef:   refBytes,
				Signature:       msg.Signature,
			},
		})
	}
	s.mu.RUnlock()

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].sortKey < candidates[j].sortKey
	})

	var page []OfferedMessage
	usedBytes := 0
	for i, c := range candidates {
		itemWireCost := len(c.item.DescriptorBytes) + 5
		if len(page) >= maxCount || (len(page) > 0 && usedBytes+itemWireCost > maxBytes) {
			return page, pageLastSortKey(candidates, i-1), nil
		}
		page = append(page, c.item)
		usedBytes += itemWireCost
	}
	return page, "", nil
}

func pageLastSortKey(candidates []sortableOffered, idx int) string {
	if idx < 0 || idx >= len(candidates) {
		return ""
	}
	return candidates[idx].sortKey
}

// StreamRange streams [offset, offset+length) from the contiguous logical byte representation
// (parts/part-0000.bin || parts/part-0001.bin || ...) into w without holding Storage's mutex
// during file I/O and using a single 32 KiB buffer.
func (s *Storage) StreamRange(key ScopedKey, expectedRef [32]byte, offset uint64, length uint64, w io.Writer) error {
	if err := key.Validate(); err != nil {
		return err
	}

	s.mu.RLock()
	msgDir, msg, err := s.resolveOutboxScopedLocked(key)
	if err != nil {
		s.mu.RUnlock()
		return err
	}
	actualRef, refErr := msg.DescriptorRefBytes()
	totalBytes := msg.Descriptor.TotalContentBytes
	parts := make([]PartDescriptor, len(msg.Descriptor.Parts))
	copy(parts, msg.Descriptor.Parts)
	s.mu.RUnlock()

	if refErr != nil {
		return refErr
	}
	if actualRef != expectedRef {
		return ErrConflictingDuplicate
	}
	if offset > totalBytes || length > totalBytes-offset {
		return fmt.Errorf("%w: requested range [%d, %d) exceeds message length %d", ErrInvalidDescriptor, offset, offset+length, totalBytes)
	}
	if length == 0 {
		return nil
	}

	buf := make([]byte, streamCopyBufSize)
	var partStart uint64
	remaining := length
	curLogical := offset

	for partIdx, p := range parts {
		partEnd := partStart + p.ByteLength
		if p.ByteLength == 0 || curLogical >= partEnd {
			partStart = partEnd
			continue
		}
		intraOff := curLogical - partStart
		avail := p.ByteLength - intraOff
		take := remaining
		if avail < take {
			take = avail
		}

		partPath := filepath.Join(msgDir, partsSubdirName, partFileName(partIdx))
		f, err := os.Open(partPath)
		if err != nil {
			return err
		}
		if intraOff > 0 {
			if _, err := f.Seek(int64(intraOff), io.SeekStart); err != nil {
				_ = f.Close()
				return err
			}
		}
		written, copyErr := io.CopyBuffer(w, io.LimitReader(f, int64(take)), buf)
		_ = f.Close()
		if copyErr != nil {
			return copyErr
		}
		if uint64(written) != take {
			return io.ErrUnexpectedEOF
		}

		curLogical += take
		remaining -= take
		partStart = partEnd
		if remaining == 0 {
			break
		}
	}

	if remaining != 0 {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// Retire verifies ack against the outbox snapshot's (ScopedKey, DescriptorRef) and optional standalone receipt,
// retiring the outbox snapshot atomically when verified.
func (s *Storage) Retire(ack AckConfirmation) error {
	if err := ack.Key.Validate(); err != nil {
		return err
	}
	s.mu.RLock()
	requireReceipt := false
	if s.signingConfigured {
		if _, outMsg, err := s.resolveOutboxScopedLocked(ack.Key); err == nil && outMsg != nil {
			if strings.TrimSpace(outMsg.Signature) != "" || strings.TrimSpace(ack.AckReceipt) != "" {
				requireReceipt = true
			}
		}
	}
	s.mu.RUnlock()
	return s.AcknowledgeOutbox([]AckConfirmation{ack}, requireReceipt)
}

// SinkCapabilities reports that the filesystem spool supports random-access staging across part files.
func (s *Storage) SinkCapabilities() SinkCapabilities {
	return SinkCapabilities{RequiresOrderedRanges: false}
}

// BeginAttempt validates canonicalDescBytes, checks per-part limits and optional standalone signatures,
// reserves staging quota, and initializes private attempt files under .staging/.
func (s *Storage) BeginAttempt(attemptID [16]byte, canonicalDescBytes []byte, chunkSize uint64, sigHex string, requireSignature bool) (SinkAttempt, error) {
	desc, err := DecodeDescriptor(canonicalDescBytes)
	if err != nil {
		return nil, err
	}
	if chunkSize == 0 {
		return nil, ErrInvalidDescriptor
	}
	if s.maxUploadSize > 0 {
		for _, p := range desc.Parts {
			if p.ByteLength > uint64(s.maxUploadSize) {
				return nil, ErrFileTooLarge
			}
		}
	}

	s.mu.RLock()
	signing := s.signingConfigured
	localID := s.localIdentity
	peerID := s.peerIdentity
	peerPub := s.peerPubKey
	s.mu.RUnlock()

	if requireSignature && !signing {
		return nil, ErrSigningNotConfigured
	}
	if signing && (desc.SenderID != peerID || desc.ReceiverID != localID) {
		return nil, ErrInvalidSignature
	}
	sigTrimmed := strings.TrimSpace(sigHex)
	if (requireSignature || sigTrimmed != "") && signing {
		if err := VerifyDescriptor(peerPub, peerID, localID, canonicalDescBytes, sigTrimmed); err != nil {
			return nil, err
		}
	}

	descRef := computeDescriptorRefUnchecked(canonicalDescBytes)

	s.mu.Lock()
	if s.activeAttempts >= s.maxActiveAttempts || desc.TotalContentBytes > s.maxStagingBytes-s.reservedStaging {
		s.mu.Unlock()
		return nil, ErrQuotaUnavailable
	}
	s.activeAttempts++
	s.reservedStaging += desc.TotalContentBytes
	s.mu.Unlock()

	releaseQuota := func() {
		s.mu.Lock()
		if s.activeAttempts > 0 {
			s.activeAttempts--
		}
		if s.reservedStaging >= desc.TotalContentBytes {
			s.reservedStaging -= desc.TotalContentBytes
		} else {
			s.reservedStaging = 0
		}
		s.mu.Unlock()
	}

	var nonce [6]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		releaseQuota()
		return nil, err
	}
	tmpDir := filepath.Join(s.stagingDir, fmt.Sprintf("attempt-%s-%s", hex.EncodeToString(attemptID[:]), hex.EncodeToString(nonce[:])))
	partsDir := filepath.Join(tmpDir, partsSubdirName)
	if err := os.Mkdir(tmpDir, 0700); err != nil {
		releaseQuota()
		return nil, err
	}
	if err := os.Mkdir(partsDir, 0700); err != nil {
		_ = os.RemoveAll(tmpDir)
		releaseQuota()
		return nil, err
	}

	partOffsets := make([]uint64, len(desc.Parts))
	var acc uint64
	for i, p := range desc.Parts {
		partOffsets[i] = acc
		acc += p.ByteLength
		f, err := os.OpenFile(filepath.Join(partsDir, partFileName(i)), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			_ = os.RemoveAll(tmpDir)
			releaseQuota()
			return nil, err
		}
		_ = f.Close()
	}

	descCopy := make([]byte, len(canonicalDescBytes))
	copy(descCopy, canonicalDescBytes)
	totalChunks := RequiredChunkCount(desc.TotalContentBytes, chunkSize)

	return &storageAttempt{
		storage:          s,
		attemptID:        attemptID,
		desc:             desc,
		descBytes:        descCopy,
		descRef:          descRef,
		chunkSize:        chunkSize,
		totalChunks:      totalChunks,
		sigTrimmed:       sigTrimmed,
		requireSignature: requireSignature,
		tmpDir:           tmpDir,
		partsDir:         partsDir,
		partOffsets:      partOffsets,
		received:         make([]bool, totalChunks),
	}, nil
}

type storageAttempt struct {
	mu               sync.Mutex
	storage          *Storage
	attemptID        [16]byte
	desc             Descriptor
	descBytes        []byte
	descRef          [32]byte
	chunkSize        uint64
	totalChunks      uint64
	sigTrimmed       string
	requireSignature bool
	tmpDir           string
	partsDir         string
	partOffsets      []uint64
	received         []bool
	closed           bool
	quotaReleased    bool
}

func (a *storageAttempt) AttemptID() [16]byte     { return a.attemptID }
func (a *storageAttempt) Descriptor() Descriptor  { return a.desc }
func (a *storageAttempt) DescriptorBytes() []byte { return a.descBytes }
func (a *storageAttempt) DescriptorRef() [32]byte { return a.descRef }
func (a *storageAttempt) ChunkSize() uint64       { return a.chunkSize }
func (a *storageAttempt) TotalChunks() uint64     { return a.totalChunks }

func (a *storageAttempt) releaseQuotaOnce() {
	a.mu.Lock()
	if a.quotaReleased {
		a.mu.Unlock()
		return
	}
	a.quotaReleased = true
	a.mu.Unlock()

	a.storage.mu.Lock()
	if a.storage.activeAttempts > 0 {
		a.storage.activeAttempts--
	}
	if a.storage.reservedStaging >= a.desc.TotalContentBytes {
		a.storage.reservedStaging -= a.desc.TotalContentBytes
	} else {
		a.storage.reservedStaging = 0
	}
	a.storage.mu.Unlock()
}

func (a *storageAttempt) locatePart(logicalOffset uint64) (partIdx int, intraOffset uint64) {
	for i := len(a.partOffsets) - 1; i >= 0; i-- {
		if logicalOffset >= a.partOffsets[i] && a.desc.Parts[i].ByteLength > 0 {
			return i, logicalOffset - a.partOffsets[i]
		}
	}
	return 0, 0
}

// WriteChunk streams exactly the expected chunk length from r into private part staging files
// using a single 32 KiB buffer (never buffering whole chunks in memory).
func (a *storageAttempt) WriteChunk(chunkIndex uint64, r io.Reader) error {
	offset, wantLen, err := ExpectedChunkRange(a.desc.TotalContentBytes, a.chunkSize, chunkIndex)
	if err != nil {
		return err
	}

	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return errors.New("attempt already closed")
	}
	alreadyReceived := a.received[chunkIndex]
	a.mu.Unlock()

	if alreadyReceived {
		return a.verifyDuplicateChunkStream(offset, wantLen, r)
	}

	buf := make([]byte, streamCopyBufSize)
	var curFile *os.File
	curPartIdx := -1
	closeCur := func() error {
		if curFile != nil {
			err := curFile.Close()
			curFile = nil
			curPartIdx = -1
			return err
		}
		return nil
	}
	defer func() { _ = closeCur() }()

	remaining := wantLen
	curLogical := offset
	for remaining > 0 {
		toRead := len(buf)
		if uint64(toRead) > remaining {
			toRead = int(remaining)
		}
		n, readErr := io.ReadFull(r, buf[:toRead])
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return readErr
		}

		slice := buf[:n]
		for len(slice) > 0 {
			a.mu.Lock()
			isClosed := a.closed
			a.mu.Unlock()
			if isClosed {
				return errors.New("attempt aborted during chunk write")
			}

			partIdx, intraOff := a.locatePart(curLogical)
			partRem := a.desc.Parts[partIdx].ByteLength - intraOff
			writeLen := len(slice)
			if uint64(writeLen) > partRem {
				writeLen = int(partRem)
			}

			if curPartIdx != partIdx {
				if err := closeCur(); err != nil {
					return err
				}
				f, err := os.OpenFile(filepath.Join(a.partsDir, partFileName(partIdx)), os.O_WRONLY, 0600)
				if err != nil {
					return err
				}
				curFile = f
				curPartIdx = partIdx
			}

			if _, err := curFile.WriteAt(slice[:writeLen], int64(intraOff)); err != nil {
				return err
			}
			slice = slice[writeLen:]
			curLogical += uint64(writeLen)
		}
		remaining -= uint64(n)
	}

	if err := closeCur(); err != nil {
		return err
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return errors.New("attempt already closed")
	}
	a.received[chunkIndex] = true
	return nil
}

func (a *storageAttempt) verifyDuplicateChunkStream(offset, wantLen uint64, r io.Reader) error {
	inBuf := make([]byte, streamCopyBufSize)
	diskBuf := make([]byte, streamCopyBufSize)
	var curFile *os.File
	curPartIdx := -1
	defer func() {
		if curFile != nil {
			_ = curFile.Close()
		}
	}()

	remaining := wantLen
	curLogical := offset
	for remaining > 0 {
		toRead := len(inBuf)
		if uint64(toRead) > remaining {
			toRead = int(remaining)
		}
		n, readErr := io.ReadFull(r, inBuf[:toRead])
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return readErr
		}

		slice := inBuf[:n]
		for len(slice) > 0 {
			partIdx, intraOff := a.locatePart(curLogical)
			partRem := a.desc.Parts[partIdx].ByteLength - intraOff
			cmpLen := len(slice)
			if uint64(cmpLen) > partRem {
				cmpLen = int(partRem)
			}
			if curPartIdx != partIdx {
				if curFile != nil {
					_ = curFile.Close()
				}
				f, err := os.Open(filepath.Join(a.partsDir, partFileName(partIdx)))
				if err != nil {
					return err
				}
				curFile = f
				curPartIdx = partIdx
			}
			if _, err := curFile.ReadAt(diskBuf[:cmpLen], int64(intraOff)); err != nil {
				return err
			}
			if !bytes.Equal(slice[:cmpLen], diskBuf[:cmpLen]) {
				return ErrConflictingDuplicate
			}
			slice = slice[cmpLen:]
			curLogical += uint64(cmpLen)
		}
		remaining -= uint64(n)
	}
	return nil
}

func (a *storageAttempt) HasChunk(chunkIndex uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if chunkIndex >= uint64(len(a.received)) {
		return false
	}
	return a.received[chunkIndex]
}

func (a *storageAttempt) IsComplete() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, ok := range a.received {
		if !ok {
			return false
		}
	}
	return true
}

func (a *storageAttempt) Commit() (CommitResult, error) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return CommitResult{}, errors.New("attempt already closed")
	}
	for i, ok := range a.received {
		if !ok {
			a.mu.Unlock()
			return CommitResult{}, fmt.Errorf("%w: missing chunk %d", ErrLengthMismatch, i)
		}
	}
	a.closed = true
	a.mu.Unlock()
	defer a.releaseQuotaOnce()

	a.storage.mu.RLock()
	signing := a.storage.signingConfigured
	ownPriv := a.storage.ownPrivKey
	syncFn := a.storage.syncDirFn
	a.storage.mu.RUnlock()
	if syncFn == nil {
		syncFn = SyncDir
	}

	hashBuf := make([]byte, streamCopyBufSize)
	for i, p := range a.desc.Parts {
		partPath := filepath.Join(a.partsDir, partFileName(i))
		f, err := os.OpenFile(partPath, os.O_RDWR, 0600)
		if err != nil {
			_ = os.RemoveAll(a.tmpDir)
			return CommitResult{}, err
		}
		fi, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			_ = os.RemoveAll(a.tmpDir)
			return CommitResult{}, statErr
		}
		if uint64(fi.Size()) != p.ByteLength {
			_ = f.Close()
			_ = os.RemoveAll(a.tmpDir)
			return CommitResult{}, ErrLengthMismatch
		}
		if p.SHA256 != nil {
			h := sha256.New()
			if _, err := io.CopyBuffer(h, f, hashBuf); err != nil {
				_ = f.Close()
				_ = os.RemoveAll(a.tmpDir)
				return CommitResult{}, err
			}
			var sum [32]byte
			h.Sum(sum[:0])
			if sum != *p.SHA256 {
				_ = f.Close()
				_ = os.RemoveAll(a.tmpDir)
				return CommitResult{}, ErrDigestMismatch
			}
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.RemoveAll(a.tmpDir)
			return CommitResult{}, err
		}
		if err := f.Close(); err != nil {
			_ = os.RemoveAll(a.tmpDir)
			return CommitResult{}, err
		}
	}

	if err := syncFn(a.partsDir); err != nil {
		_ = os.RemoveAll(a.tmpDir)
		return CommitResult{}, err
	}

	refHex := hex.EncodeToString(a.descRef[:])
	ackReceipt := ""
	if signing {
		var err error
		ackReceipt, err = SignDescriptorReceipt(ownPriv, a.descRef)
		if err != nil {
			_ = os.RemoveAll(a.tmpDir)
			return CommitResult{}, err
		}
	}

	acceptedAt := time.Now().UTC()
	meta := spoolMetaJSON{
		SpoolFormat:   SpoolFormatVersionV2,
		DescriptorRef: refHex,
		AcceptedAt:    &acceptedAt,
		Signature:     a.sigTrimmed,
		AckReceipt:    ackReceipt,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		_ = os.RemoveAll(a.tmpDir)
		return CommitResult{}, err
	}
	if err := writeNewSyncedFile(filepath.Join(a.tmpDir, descriptorFileName), a.descBytes); err != nil {
		_ = os.RemoveAll(a.tmpDir)
		return CommitResult{}, err
	}
	if err := writeNewSyncedFile(filepath.Join(a.tmpDir, metaFileName), metaBytes); err != nil {
		_ = os.RemoveAll(a.tmpDir)
		return CommitResult{}, err
	}
	if err := syncFn(a.tmpDir); err != nil {
		_ = os.RemoveAll(a.tmpDir)
		return CommitResult{}, err
	}

	key := a.desc.ScopedKey()
	dirKey := scopedStorageDirKeyUnchecked(key)
	stagedMsg := buildMessageModel(a.desc, a.descBytes, a.descRef, meta)
	committed, err := a.storage.commitStagedInboxMessage(key, dirKey, a.tmpDir, stagedMsg, refHex, a.sigTrimmed, a.requireSignature)
	if err != nil {
		return CommitResult{}, err
	}
	resAt := acceptedAt
	if committed.AcceptedAt != nil && !committed.AcceptedAt.IsZero() {
		resAt = committed.AcceptedAt.UTC()
	}
	return CommitResult{
		AcceptedAt: resAt,
		AckReceipt: committed.AckReceipt,
	}, nil
}

func (a *storageAttempt) Abort() error {
	a.mu.Lock()
	a.closed = true
	a.mu.Unlock()
	a.releaseQuotaOnce()
	_ = os.RemoveAll(a.tmpDir)
	return nil
}

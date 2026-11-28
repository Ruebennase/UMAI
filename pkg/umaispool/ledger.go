package umaispool

// -----------------------------------------------------------------------------
// Durable Acceptance Ledger (accepted.ndjson) & Crash Recovery
//
// Design:
//   The reference filesystem spool persists durable acceptance history as an
//   append-only newline-delimited JSON log (`accepted.ndjson`), with one
//   compact AcceptedRecord JSON object per line (`O_APPEND` + `fsync` = O(1)
//   per commit regardless of history size). On startup, `loadAcceptedRecords`
//   rebuilds the in-memory `Storage.acceptedRecords` map from the log, safely
//   truncates any torn/partial trailing line left by an abrupt power loss, and
//   resolves any interrupted `.committing/` snapshots.
//
// Replacing the ledger backend:
//   If your deployment outgrows an in-memory map (e.g. millions of accepted
//   records or multi-node shared storage), implement `MessageSink` (see
//   `sink.go`) backed by SQLite, PostgreSQL, or your existing transactional
//   database instead of modifying this file.
// -----------------------------------------------------------------------------

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const acceptedLedgerFileName = "accepted.ndjson"

func (s *Storage) loadAcceptedRecords() error {
	_ = os.RemoveAll(s.stagingDir)
	if err := os.MkdirAll(s.stagingDir, 0700); err != nil {
		return err
	}

	var toAppend []AcceptedRecord
	loadedLedger := false

	data, err := os.ReadFile(s.acceptedFile)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		loadedLedger = true
		validBytes, parseErr := s.replayLedgerBytesLocked(data)
		if parseErr != nil {
			return parseErr
		}
		if validBytes < int64(len(data)) {
			// Truncate a torn/incomplete trailing line from an abrupt mid-write crash.
			if err := truncateAndSyncFile(s.acceptedFile, validBytes); err != nil {
				return fmt.Errorf("truncating torn trailing record in %s: %w", acceptedLedgerFileName, err)
			}
		}
	}

	if loadedLedger {
		if err := s.syncDirLocked(s.dataDir); err != nil {
			return err
		}
	}

	commEntries, commReadErr := os.ReadDir(s.committingDir)
	if commReadErr != nil && !os.IsNotExist(commReadErr) {
		return fmt.Errorf("reading committing directory during crash recovery: %w", commReadErr)
	}
	if commReadErr == nil {
		commChanged := false
		inboxChanged := false
		for _, entry := range commEntries {
			commPath := filepath.Join(s.committingDir, entry.Name())
			if !entry.IsDir() {
				continue
			}
			msg, readErr := readMessageSnapshot(commPath)
			if readErr != nil {
				// Preserve files on any read/I/O/permission error so accepted content is never lost.
				return fmt.Errorf("recovering committing snapshot %s: %w", entry.Name(), readErr)
			}
			expectedDir := scopedStorageDirKeyUnchecked(msg.ScopedKey())
			if entry.Name() != expectedDir {
				return fmt.Errorf("recovering committing snapshot %s: unexpected directory key (expected %s)", entry.Name(), expectedDir)
			}
			canon := msg.ScopedKey().CanonicalString()
			if rec, ok := s.acceptedRecords[canon]; ok && strings.EqualFold(rec.DescriptorRef, msg.DescriptorRef) {
				if msg.AckReceipt != "" && rec.AckReceipt == "" {
					rec.AckReceipt = msg.AckReceipt
					s.acceptedRecords[canon] = rec
					toAppend = append(toAppend, rec)
				}
				dstInbox := filepath.Join(s.inboxDir, entry.Name())
				if _, statErr := os.Stat(dstInbox); os.IsNotExist(statErr) {
					if renErr := os.Rename(commPath, dstInbox); renErr != nil {
						return renErr
					}
					commChanged = true
					inboxChanged = true
				} else if statErr == nil {
					if verifyErr := verifyPublishedSnapshotMatches(dstInbox, commPath, msg, rec); verifyErr != nil {
						// Existing inbox destination is incomplete, corrupt, or unreadable: preserve .committing intact!
						return fmt.Errorf("recovering committing snapshot %s: existing inbox copy failed verification: %w", entry.Name(), verifyErr)
					}
					_ = os.RemoveAll(commPath)
					commChanged = true
				} else {
					return fmt.Errorf("checking inbox destination %s during recovery: %w", entry.Name(), statErr)
				}
				continue
			}
			// Snapshot was parsed cleanly and is definitively NOT in acceptedRecords (crash before durable acceptance).
			_ = os.RemoveAll(commPath)
			commChanged = true
		}
		if inboxChanged {
			if err := s.syncDirLocked(s.inboxDir); err != nil {
				return err
			}
		}
		if commChanged {
			if err := s.syncDirLocked(s.committingDir); err != nil {
				return err
			}
		}
	}

	if entries, err := os.ReadDir(s.inboxDir); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			dirName := entry.Name()
			msg, readErr := readMessageSnapshot(filepath.Join(s.inboxDir, dirName))
			if readErr != nil {
				continue
			}
			key := msg.ScopedKey()
			if dirName != scopedStorageDirKeyUnchecked(key) {
				continue
			}
			canon := key.CanonicalString()
			rec, exists := s.acceptedRecords[canon]
			if !exists {
				acceptedAt := time.Now().UTC()
				if msg.AcceptedAt != nil && !msg.AcceptedAt.IsZero() {
					acceptedAt = msg.AcceptedAt.UTC()
				}
				rec = AcceptedRecord{
					SenderID:      key.SenderID,
					ReceiverID:    key.ReceiverID,
					ExchangeScope: key.ExchangeScope,
					MessageID:     key.MessageID,
					DescriptorRef: msg.DescriptorRef,
					AcceptedAt:    acceptedAt,
					AckReceipt:    msg.AckReceipt,
				}
				s.acceptedRecords[canon] = rec
				toAppend = append(toAppend, rec)
				continue
			}
			if msg.AckReceipt != "" && rec.AckReceipt == "" {
				rec.AckReceipt = msg.AckReceipt
				s.acceptedRecords[canon] = rec
				toAppend = append(toAppend, rec)
			}
		}
	}

	for _, rec := range toAppend {
		if _, err := s.appendAcceptedRecordLocked(rec); err != nil {
			return err
		}
	}
	return nil
}

// replayLedgerBytesLocked replays newline-delimited AcceptedRecord entries from data into
// s.acceptedRecords. Complete lines (terminated by '\n') must parse and validate cleanly;
// an unterminated, malformed trailing fragment (torn write on power loss) returns the byte
// offset of the last valid newline so the caller can truncate it safely.
func (s *Storage) replayLedgerBytesLocked(data []byte) (int64, error) {
	var pos int64
	lineNum := 0
	for int(pos) < len(data) {
		lineNum++
		rem := data[pos:]
		nl := bytes.IndexByte(rem, '\n')
		hasNewline := nl >= 0
		var rawLine []byte
		var nextPos int64
		if hasNewline {
			rawLine = rem[:nl]
			nextPos = pos + int64(nl) + 1
		} else {
			rawLine = rem
			nextPos = int64(len(data))
		}

		trimmed := bytes.TrimSpace(rawLine)
		if len(trimmed) == 0 {
			pos = nextPos
			continue
		}

		rec, err := parseValidatedAcceptedRecord(trimmed)
		if err != nil {
			if !hasNewline {
				// Unterminated final line failed to parse: treat as a torn write at tail and truncate at pos.
				return pos, nil
			}
			return 0, fmt.Errorf("%s line %d: %w", acceptedLedgerFileName, lineNum, err)
		}

		s.acceptedRecords[rec.ScopedKey().CanonicalString()] = rec
		pos = nextPos
	}
	return int64(len(data)), nil
}

func parseValidatedAcceptedRecord(raw []byte) (AcceptedRecord, error) {
	var rec AcceptedRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return AcceptedRecord{}, fmt.Errorf("invalid JSON record: %w", err)
	}
	k := rec.ScopedKey()
	if err := k.Validate(); err != nil {
		return AcceptedRecord{}, ErrInvalidDescriptor
	}
	if decoded, err := hex.DecodeString(rec.DescriptorRef); err != nil || len(decoded) != 32 {
		return AcceptedRecord{}, ErrInvalidDescriptor
	}
	if rec.AcceptedAt.IsZero() {
		rec.AcceptedAt = time.Now().UTC()
	} else {
		rec.AcceptedAt = rec.AcceptedAt.UTC()
	}
	return rec, nil
}

// appendAcceptedRecordLocked durably appends a single JSON record line to accepted.ndjson (O(1) per commit).
// Returns (writtenAndSyncedOnDisk, err): if writtenAndSyncedOnDisk is true and err != nil (e.g. parent
// directory fsync failed after the record was synced to accepted.ndjson), the caller must treat the
// acceptance state as unresolved (ErrAcceptanceUnknown) rather than rolling back.
func (s *Storage) appendAcceptedRecordLocked(rec AcceptedRecord) (bool, error) {
	rec.AcceptedAt = rec.AcceptedAt.UTC()
	line, err := json.Marshal(rec)
	if err != nil {
		return false, err
	}
	line = append(line, '\n')

	f, err := os.OpenFile(s.acceptedFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return false, err
	}
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return false, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	if err := s.syncDirLocked(s.dataDir); err != nil {
		return true, err
	}
	return true, nil
}

func truncateAndSyncFile(path string, size int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := f.Truncate(size); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// verifyPublishedSnapshotMatches verifies that an already-present inbox snapshot directory matches
// the accepted descriptor and contains every expected part file with exact length and SHA-256 content
// before crash recovery is allowed to remove the intact .committing copy.
func verifyPublishedSnapshotMatches(dstInbox, commPath string, commMsg *Message, rec AcceptedRecord) error {
	inboxMsg, err := readMessageSnapshot(dstInbox)
	if err != nil {
		return fmt.Errorf("reading inbox snapshot: %w", err)
	}
	if inboxMsg.ScopedKey() != commMsg.ScopedKey() {
		return fmt.Errorf("inbox scoped key mismatch")
	}
	if !strings.EqualFold(inboxMsg.DescriptorRef, rec.DescriptorRef) || !bytes.Equal(inboxMsg.DescriptorBytes, commMsg.DescriptorBytes) {
		return fmt.Errorf("inbox descriptor does not match accepted descriptor_ref %s", rec.DescriptorRef)
	}
	for i, part := range inboxMsg.Descriptor.Parts {
		inPartPath := filepath.Join(dstInbox, partsSubdirName, partFileName(i))
		fi, err := os.Lstat(inPartPath)
		if err != nil {
			return fmt.Errorf("stat inbox part %d: %w", i, err)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("inbox part %d is not a regular file", i)
		}
		if fi.Size() != int64(part.ByteLength) {
			return fmt.Errorf("inbox part %d size=%d != expected %d", i, fi.Size(), part.ByteLength)
		}
		gotSum, err := hashRegularFileSHA256(inPartPath)
		if err != nil {
			return fmt.Errorf("hashing inbox part %d: %w", i, err)
		}
		if part.SHA256 != nil {
			if gotSum != *part.SHA256 {
				return fmt.Errorf("inbox part %d sha256 mismatch", i)
			}
		} else {
			commPartPath := filepath.Join(commPath, partsSubdirName, partFileName(i))
			wantSum, err := hashRegularFileSHA256(commPartPath)
			if err != nil {
				return fmt.Errorf("hashing committing part %d for comparison: %w", i, err)
			}
			if gotSum != wantSum {
				return fmt.Errorf("inbox part %d content differs from committing snapshot", i)
			}
		}
	}
	return nil
}

func hashRegularFileSHA256(path string) ([32]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return [32]byte{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [32]byte{}, err
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

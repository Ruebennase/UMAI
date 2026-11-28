package umaispool

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	MaxAttachmentsPerMessage = 50
	MaxBatchIDs              = 1000
	DefaultMaxUploadSize     = 100 * 1024 * 1024

	formatFileName         = "format.json"
	descriptorFileName     = "descriptor.cbor"
	metaFileName           = "meta.json"
	partsSubdirName        = "parts"
	unsignedDefaultSender  = "umai:unsigned:sender"
	unsignedDefaultReceive = "umai:unsigned:receiver"
)

var (
	ErrNotFound              = errors.New("not found")
	ErrInvalidID             = errors.New("invalid identifier")
	ErrAlreadyAccepted      = errors.New("message already accepted")
	ErrConflictingDuplicate = errors.New("conflicting message descriptor or content for already-accepted ID")
	ErrTraversal            = errors.New("invalid file path / directory traversal detected")
	ErrFileTooLarge          = errors.New("part or file exceeds maximum allowed size")
	ErrDuplicateAttachment   = errors.New("duplicate attachment filename in message")
	ErrTooManyAttachments    = errors.New("too many attachments in message")
	ErrTooManyIDs            = errors.New("batch exceeds maximum allowed message IDs")
	ErrStorageCollision      = errors.New("storage directory collision detected")
	ErrAlreadyPublished      = errors.New("message ID already published in outbox")
)

type spoolFormatMarker struct {
	SpoolFormat int `json:"spool_format"`
}

type spoolMetaJSON struct {
	SpoolFormat   int        `json:"spool_format"`
	DescriptorRef string     `json:"descriptor_ref"`
	CreatedAt     *time.Time `json:"created_at,omitempty"`
	AcceptedAt    *time.Time `json:"accepted_at,omitempty"`
	Signature     string     `json:"signature,omitempty"`
	AckReceipt    string     `json:"ack_receipt,omitempty"`
}

// PartInfo summarizes the principal payload part of a stored message.
type PartInfo struct {
	Size        int64  `json:"size"`
	DisplayName string `json:"display_name,omitempty"`
	MediaType   string `json:"media_type,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
}

// AttachmentInfo summarizes a named attachment part of a stored message.
type AttachmentInfo struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256,omitempty"`
	MediaType string `json:"media_type,omitempty"`
}

// AcceptedRecord is the durable scoped acceptance entry persisted in accepted.json.
type AcceptedRecord struct {
	SenderID      string    `json:"sender_id"`
	ReceiverID    string    `json:"receiver_id"`
	ExchangeScope string    `json:"exchange_scope"`
	MessageID     string    `json:"message_id"`
	DescriptorRef string    `json:"descriptor_ref"`
	AcceptedAt    time.Time `json:"accepted_at"`
	AckReceipt    string    `json:"ack_receipt,omitempty"`
}

// ScopedKey returns the logical 4-tuple identity of r.
func (r AcceptedRecord) ScopedKey() ScopedKey {
	return ScopedKey{
		SenderID:      r.SenderID,
		ReceiverID:    r.ReceiverID,
		ExchangeScope: r.ExchangeScope,
		MessageID:     r.MessageID,
	}
}

// Message represents an immutable UMAI 0.2 byte message stored in outbox or inbox.
// Raw principal and attachment bytes live exclusively in parts/part-XXXX.bin on disk.
type Message struct {
	ID                string           `json:"id"`
	SenderID          string           `json:"sender_id"`
	ReceiverID        string           `json:"receiver_id"`
	ExchangeScope     string           `json:"exchange_scope"`
	DescriptorRef     string           `json:"descriptor_ref"`
	DescriptorBytes   []byte           `json:"-"`
	Descriptor        Descriptor       `json:"-"`
	TotalContentBytes int64            `json:"total_content_bytes"`
	Principal         PartInfo         `json:"principal"`
	Attachments       []AttachmentInfo `json:"attachments"`
	CreatedAt         *time.Time       `json:"created_at,omitempty"`
	AcceptedAt        *time.Time       `json:"accepted_at,omitempty"`
	Signature         string           `json:"signature,omitempty"`
	AckReceipt        string           `json:"ack_receipt,omitempty"`
}

// ScopedKey returns the logical 4-tuple identity of m.
func (m *Message) ScopedKey() ScopedKey {
	if m == nil {
		return ScopedKey{}
	}
	return ScopedKey{
		SenderID:      m.SenderID,
		ReceiverID:    m.ReceiverID,
		ExchangeScope: m.ExchangeScope,
		MessageID:     m.ID,
	}
}

// DescriptorRefBytes returns the 32-byte DescriptorRef of m.
func (m *Message) DescriptorRefBytes() ([32]byte, error) {
	if m == nil {
		return [32]byte{}, ErrInvalidDescriptor
	}
	raw, err := hex.DecodeString(m.DescriptorRef)
	if err != nil || len(raw) != 32 {
		return [32]byte{}, ErrInvalidDescriptor
	}
	var out [32]byte
	copy(out[:], raw)
	return out, nil
}

// AttachmentReader encapsulates an attachment stream for outbox publication or inbox acceptance.
type AttachmentReader struct {
	Name      string
	MediaType string
	Reader    io.Reader
}

// OutboxRequest configures outbox publication via Storage.CreateOutbox.
type OutboxRequest struct {
	ID            string // Optional; UUIDv4 generated if empty
	SenderID      string // Optional; defaults to Storage LocalIdentity
	ReceiverID    string // Optional; defaults to Storage PeerIdentity
	ExchangeScope string // Optional; defaults to Storage DefaultScope ("default")
	Payload       PayloadSource
	Attachments   []AttachmentReader
}

// AckConfirmation binds an incoming ACK to both the ScopedKey and the exact published DescriptorRef.
type AckConfirmation struct {
	Key           ScopedKey
	DescriptorRef [32]byte
	AckReceipt    string
}

// LookupResult reports durable acceptance state for a ScopedKey.
type LookupResult struct {
	Accepted      bool       `json:"accepted"`
	DescriptorRef [32]byte   `json:"-"`
	DescriptorHex string     `json:"descriptor_ref,omitempty"`
	AcceptedAt    *time.Time `json:"accepted_at,omitempty"`
	AckReceipt    string     `json:"ack_receipt,omitempty"`
}

// AcceptanceStatus represents the HTTP JSON acceptance lookup entry for a message ID.
type AcceptanceStatus struct {
	Accepted      bool       `json:"accepted"`
	DescriptorRef string     `json:"descriptor_ref,omitempty"`
	AcceptedAt    *time.Time `json:"accepted_at,omitempty"`
	AckReceipt    string     `json:"ack_receipt,omitempty"`
}

// SigningConfig configures explicit local/peer logical identities and Ed25519 keys for mandatory object and receipt signing.
type SigningConfig struct {
	LocalIdentity            string
	PeerIdentity             string
	ExchangeScope            string // Optional; defaults to "default" when empty
	PrivateKey               ed25519.PrivateKey
	PeerPublicKey            ed25519.PublicKey
	AdditionalPeerPublicKeys []ed25519.PublicKey // Optional extra peer public keys for zero-downtime key rotation
}

// AllPeerPublicKeys returns all valid 32-byte peer Ed25519 public keys configured in c.
func (c SigningConfig) AllPeerPublicKeys() []ed25519.PublicKey {
	keys := make([]ed25519.PublicKey, 0, 1+len(c.AdditionalPeerPublicKeys))
	if len(c.PeerPublicKey) == ed25519.PublicKeySize {
		keys = append(keys, c.PeerPublicKey)
	}
	for _, k := range c.AdditionalPeerPublicKeys {
		if len(k) == ed25519.PublicKeySize {
			keys = append(keys, k)
		}
	}
	return keys
}

// Storage manages versioned UMAI 0.2 outbox snapshots, atomic inbox commits, and durable scoped acceptance records.
type Storage struct {
	mu                sync.RWMutex
	dataDir           string
	stagingDir        string
	committingDir     string
	outboxDir         string
	inboxDir          string
	acceptedFile      string
	maxUploadSize     int64
	defaultScope      string
	acceptedRecords   map[string]AcceptedRecord // keyed by ScopedKey.CanonicalString()
	pendingCommits    map[string]*Message       // keyed by ScopedKey.CanonicalString()
	syncDirFn         func(string) error
	signingConfigured bool
	localIdentity     string
	peerIdentity      string
	ownPubKey         ed25519.PublicKey
	ownPrivKey        ed25519.PrivateKey
	peerPubKey        ed25519.PublicKey
	peerPubKeys       []ed25519.PublicKey
	maxActiveAttempts int
	maxStagingBytes   uint64
	activeAttempts    int
	reservedStaging   uint64
	outboxEnumCount   atomic.Uint64
}

// OutboxEnumCount returns the total number of outbox directory enumerations performed by ListEligible.
func (s *Storage) OutboxEnumCount() uint64 {
	return s.outboxEnumCount.Load()
}

// EnsureSpoolDirV2 verifies that dataDir either already carries a valid format.json (spool_format = 2)
// or is new/completely empty (in which case format.json is atomically initialized).
// If dataDir is non-empty and lacks format.json (e.g. a legacy UMAI 0.1 directory or an unrelated directory)
// or declares an unsupported spool_format, EnsureSpoolDirV2 stops before writing and returns a format error.
func EnsureSpoolDirV2(dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		return ErrMissingDataDir
	}
	absDataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return fmt.Errorf("resolving data directory: %w", err)
	}
	formatPath := filepath.Join(absDataDir, formatFileName)

	fi, statErr := os.Stat(absDataDir)
	if statErr == nil {
		if !fi.IsDir() {
			return fmt.Errorf("%w: %s is not a directory", ErrUnsupportedStoreFormat, absDataDir)
		}
		if ver, fErr := readFormatMarker(formatPath); fErr == nil {
			if ver != SpoolFormatVersionV2 {
				return fmt.Errorf("%w: got spool_format=%d, want %d", ErrUnsupportedStoreFormat, ver, SpoolFormatVersionV2)
			}
			return nil
		} else if !errors.Is(fErr, os.ErrNotExist) {
			return fErr
		}

		entries, rErr := os.ReadDir(absDataDir)
		if rErr != nil {
			return rErr
		}
		hasNonInitEntry := false
		hasLegacyName := false
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, ".init-format-") && strings.HasSuffix(name, ".tmp") {
				continue
			}
			hasNonInitEntry = true
			switch name {
			case "accepted.json", "outbox", "inbox", ".staging", ".committing", "prepare":
				hasLegacyName = true
			}
		}
		if hasNonInitEntry {
			// Re-check format.json once in case a concurrent publisher finished initializing it microseconds ago.
			if ver, fErr := readFormatMarker(formatPath); fErr == nil {
				if ver != SpoolFormatVersionV2 {
					return fmt.Errorf("%w: got spool_format=%d, want %d", ErrUnsupportedStoreFormat, ver, SpoolFormatVersionV2)
				}
				return nil
			}
			if hasLegacyName {
				return fmt.Errorf("%w: %s", ErrLegacyStoreFormat, absDataDir)
			}
			return fmt.Errorf("%w: non-empty directory %s has no %s", ErrUnsupportedStoreFormat, absDataDir, formatFileName)
		}
	} else if !os.IsNotExist(statErr) {
		return statErr
	}

	if err := os.MkdirAll(absDataDir, 0700); err != nil {
		return fmt.Errorf("creating data directory %s: %w", absDataDir, err)
	}
	if ver, fErr := readFormatMarker(formatPath); fErr == nil {
		if ver != SpoolFormatVersionV2 {
			return fmt.Errorf("%w: got spool_format=%d, want %d", ErrUnsupportedStoreFormat, ver, SpoolFormatVersionV2)
		}
		return nil
	}

	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmpInit := filepath.Join(absDataDir, fmt.Sprintf(".init-format-%s.tmp", hex.EncodeToString(nonce[:])))
	markerBytes := []byte("{\n  \"spool_format\": 2\n}\n")
	f, err := os.OpenFile(tmpInit, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(markerBytes); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpInit)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpInit)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpInit)
		return err
	}
	if err := os.Rename(tmpInit, formatPath); err != nil {
		_ = os.Remove(tmpInit)
		return err
	}
	if err := SyncDir(absDataDir); err != nil {
		return err
	}
	ver, err := readFormatMarker(formatPath)
	if err != nil {
		return err
	}
	if ver != SpoolFormatVersionV2 {
		return fmt.Errorf("%w: got spool_format=%d, want %d", ErrUnsupportedStoreFormat, ver, SpoolFormatVersionV2)
	}
	return nil
}

func readFormatMarker(formatPath string) (int, error) {
	raw, err := os.ReadFile(formatPath)
	if err != nil {
		return 0, err
	}
	var marker spoolFormatMarker
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&marker); err != nil {
		return 0, fmt.Errorf("%w: malformed %s: %v", ErrUnsupportedStoreFormat, formatFileName, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return 0, fmt.Errorf("%w: trailing data in %s", ErrUnsupportedStoreFormat, formatFileName)
	}
	return marker.SpoolFormat, nil
}

// NewStorage initializes a version 2 spool directory and recovers durable accepted message records.
func NewStorage(dataDir string, maxUploadSize int64) (*Storage, error) {
	if err := EnsureSpoolDirV2(dataDir); err != nil {
		return nil, err
	}
	absDataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("resolving data directory: %w", err)
	}
	if maxUploadSize <= 0 {
		maxUploadSize = DefaultMaxUploadSize
	}

	stagingDir := filepath.Join(absDataDir, ".staging")
	committingDir := filepath.Join(absDataDir, ".committing")
	prepareDir := filepath.Join(absDataDir, "prepare")
	outboxDir := filepath.Join(absDataDir, "outbox")
	inboxDir := filepath.Join(absDataDir, "inbox")
	acceptedFile := filepath.Join(absDataDir, "accepted.json")

	for _, dir := range []string{absDataDir, stagingDir, committingDir, prepareDir, outboxDir, inboxDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("creating directory %s: %w", dir, err)
		}
	}

	defaultStagingBytes := uint64(256 * 1024 * 1024)
	if uint64(maxUploadSize)*4 > defaultStagingBytes {
		defaultStagingBytes = uint64(maxUploadSize) * 4
	}

	s := &Storage{
		dataDir:           absDataDir,
		stagingDir:        stagingDir,
		committingDir:     committingDir,
		outboxDir:         outboxDir,
		inboxDir:          inboxDir,
		acceptedFile:      acceptedFile,
		maxUploadSize:     maxUploadSize,
		defaultScope:      DefaultExchangeScope,
		acceptedRecords:   make(map[string]AcceptedRecord),
		pendingCommits:    make(map[string]*Message),
		syncDirFn:         SyncDir,
		maxActiveAttempts: 16,
		maxStagingBytes:   defaultStagingBytes,
	}

	if err := s.loadAcceptedRecords(); err != nil {
		return nil, fmt.Errorf("loading accepted records: %w", err)
	}
	return s, nil
}

// SetStagingLimits configures the maximum simultaneous uncommitted receiver attempts
// and maximum reserved logical bytes across uncommitted attempts.
func (s *Storage) SetStagingLimits(maxActiveAttempts int, maxStagingBytes uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxActiveAttempts > 0 {
		s.maxActiveAttempts = maxActiveAttempts
	}
	if maxStagingBytes > 0 {
		s.maxStagingBytes = maxStagingBytes
	}
}

// StagingStats returns the current uncommitted attempt count and reserved logical staging bytes.
func (s *Storage) StagingStats() (activeAttempts int, reservedBytes uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeAttempts, s.reservedStaging
}

// DataDir returns the resolved absolute root directory of this spool.
func (s *Storage) DataDir() string {
	return s.dataDir
}

// MaxUploadSize returns the configured per-part byte limit.
func (s *Storage) MaxUploadSize() int64 {
	return s.maxUploadSize
}

// DefaultScope returns the default bilateral exchange scope used by single-scope helpers.
func (s *Storage) DefaultScope() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.defaultScope
}

// SetDefaultScope configures the default bilateral exchange scope for single-scope helpers.
func (s *Storage) SetDefaultScope(scope string) error {
	if err := ValidateExchangeScope(scope); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.defaultScope = scope
	return nil
}

// SetSyncDirForTesting overrides the directory-synchronization function (pass nil to restore default SyncDir).
func (s *Storage) SetSyncDirForTesting(fn func(string) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn == nil {
		s.syncDirFn = SyncDir
	} else {
		s.syncDirFn = fn
	}
}

func (s *Storage) getSyncDirFn() func(string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.syncDirFn != nil {
		return s.syncDirFn
	}
	return SyncDir
}

func (s *Storage) syncDirLocked(dirPath string) error {
	if s.syncDirFn != nil {
		return s.syncDirFn(dirPath)
	}
	return SyncDir(dirPath)
}

// SetSigningConfig configures explicit local and peer identities, optional default scope, and Ed25519 keys.
func (s *Storage) SetSigningConfig(cfg SigningConfig) error {
	if err := ValidateEndpointIdentity(cfg.LocalIdentity); err != nil {
		return err
	}
	if err := ValidateEndpointIdentity(cfg.PeerIdentity); err != nil {
		return err
	}
	if cfg.LocalIdentity == cfg.PeerIdentity {
		return ErrInvalidIdentity
	}
	scope := s.DefaultScope()
	if cfg.ExchangeScope != "" {
		if err := ValidateExchangeScope(cfg.ExchangeScope); err != nil {
			return err
		}
		scope = cfg.ExchangeScope
	}
	if len(cfg.PrivateKey) != ed25519.PrivateKeySize {
		return ErrSigningNotConfigured
	}
	allPeerKeys := cfg.AllPeerPublicKeys()
	if len(allPeerKeys) == 0 {
		return ErrSigningNotConfigured
	}
	for _, extra := range cfg.AdditionalPeerPublicKeys {
		if len(extra) != ed25519.PublicKeySize {
			return ErrSigningNotConfigured
		}
	}

	ownPriv := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
	copy(ownPriv, cfg.PrivateKey)
	ownPub := ownPriv.Public().(ed25519.PublicKey)

	copiedPeerKeys := make([]ed25519.PublicKey, len(allPeerKeys))
	for i, k := range allPeerKeys {
		cp := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(cp, k)
		copiedPeerKeys[i] = cp
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.localIdentity = cfg.LocalIdentity
	s.peerIdentity = cfg.PeerIdentity
	s.defaultScope = scope
	s.ownPubKey = ownPub
	s.ownPrivKey = ownPriv
	s.peerPubKey = copiedPeerKeys[0]
	s.peerPubKeys = copiedPeerKeys
	s.signingConfigured = true
	return nil
}

// HasSigningConfig reports whether explicit identities and Ed25519 keys are configured.
func (s *Storage) HasSigningConfig() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.signingConfigured
}

// LocalIdentity returns the configured local logical identity.
func (s *Storage) LocalIdentity() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.localIdentity
}

// PeerIdentity returns the configured peer logical identity.
func (s *Storage) PeerIdentity() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.peerIdentity
}

// PublicKeyHex returns this spool's Ed25519 public key in hex.
func (s *Storage) PublicKeyHex() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return hex.EncodeToString(s.ownPubKey)
}

// PeerPublicKeyHex returns the configured peer Ed25519 public key in hex.
func (s *Storage) PeerPublicKeyHex() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return hex.EncodeToString(s.peerPubKey)
}

func (s *Storage) defaultOutboxKeyLocked(cleanID string) ScopedKey {
	sender := s.localIdentity
	receiver := s.peerIdentity
	if !s.signingConfigured {
		if sender == "" {
			sender = unsignedDefaultSender
		}
		if receiver == "" {
			receiver = unsignedDefaultReceive
		}
	}
	return ScopedKey{
		SenderID:      sender,
		ReceiverID:    receiver,
		ExchangeScope: s.defaultScope,
		MessageID:     cleanID,
	}
}

func (s *Storage) defaultInboxKeyLocked(cleanID string) ScopedKey {
	sender := s.peerIdentity
	receiver := s.localIdentity
	if !s.signingConfigured {
		if sender == "" {
			sender = unsignedDefaultSender
		}
		if receiver == "" {
			receiver = unsignedDefaultReceive
		}
	}
	return ScopedKey{
		SenderID:      sender,
		ReceiverID:    receiver,
		ExchangeScope: s.defaultScope,
		MessageID:     cleanID,
	}
}

// OutboxDirKey returns the on-disk directory name ("m-<sha256_hex>") for an outbox message ID
// under this Storage's default sender/receiver/scope context.
func (s *Storage) OutboxDirKey(id string) (string, error) {
	cleanID, err := SanitizeID(id)
	if err != nil {
		return "", err
	}
	s.mu.RLock()
	k := s.defaultOutboxKeyLocked(cleanID)
	s.mu.RUnlock()
	return ScopedStorageDirKey(k)
}

// InboxDirKey returns the on-disk directory name ("m-<sha256_hex>") for an inbox message ID
// under this Storage's default peer/local/scope context.
func (s *Storage) InboxDirKey(id string) (string, error) {
	cleanID, err := SanitizeID(id)
	if err != nil {
		return "", err
	}
	s.mu.RLock()
	k := s.defaultInboxKeyLocked(cleanID)
	s.mu.RUnlock()
	return ScopedStorageDirKey(k)
}

// SanitizeFilename strips directory elements and keeps only a safe base filename (rejecting ".", "..", and ".DS_Store").
func SanitizeFilename(name string) (string, error) {
	base := filepath.Base(filepath.Clean(name))
	if base == "." || base == ".." || base == "/" || base == "\\" || base == "" || base == ".DS_Store" || strings.Contains(base, "..") {
		return "", ErrTraversal
	}
	clean := strings.Map(func(r rune) rune {
		if r == 0 || r < 32 || r == 0x7f {
			return -1
		}
		return r
	}, base)
	if clean == "" || clean == "." || clean == ".." || clean == ".DS_Store" || strings.Contains(clean, "..") {
		return "", ErrTraversal
	}
	return clean, nil
}

// SanitizeID enforces the SPEC.md normative Message ID grammar:
// 1..128 ASCII characters in [a-zA-Z0-9._-], excluding ".", "..", and any ".." sequence.
func SanitizeID(id string) (string, error) {
	clean := strings.TrimSpace(id)
	if clean == "" || len(clean) > MaxMessageIDBytes || clean == "." || clean == ".." || strings.Contains(clean, "..") {
		return "", ErrInvalidID
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '-' && c != '_' && c != '.' {
			return "", ErrInvalidID
		}
	}
	return clean, nil
}

// SyncDir flushes directory metadata after file creation or rename and returns any synchronization error.
func SyncDir(dirPath string) error {
	d, err := os.Open(dirPath)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// GenerateMessageID generates an RFC 9562 UUIDv4 string (36 lowercase ASCII characters, 122 random bits).
func GenerateMessageID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10xx
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func partFileName(partIndex int) string {
	return fmt.Sprintf("part-%04d.bin", partIndex)
}

func writeNewSyncedFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func streamAndHashPart(dstPath string, src io.Reader, maxBytes int64, expectedLen *uint64, expectedSHA *[32]byte, computeDigest bool) (uint64, *[32]byte, error) {
	if src == nil {
		return 0, nil, ErrMissingPayload
	}
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return 0, nil, err
	}

	needHash := computeDigest || expectedSHA != nil
	var hasher io.Writer
	var shaObj = sha256.New()
	writer := io.Writer(f)
	if needHash {
		hasher = shaObj
		writer = io.MultiWriter(f, hasher)
	}

	limit := maxBytes + 1
	if expectedLen != nil && *expectedLen < uint64(maxBytes) {
		limit = int64(*expectedLen) + 1
	}
	n, copyErr := io.Copy(writer, io.LimitReader(src, limit))
	if copyErr != nil {
		_ = f.Close()
		return 0, nil, copyErr
	}
	if n > maxBytes || uint64(n) > MaxSafeContentBytes {
		_ = f.Close()
		return 0, nil, ErrFileTooLarge
	}
	if expectedLen != nil && uint64(n) != *expectedLen {
		_ = f.Close()
		return 0, nil, fmt.Errorf("%w: got %d bytes, expected %d", ErrLengthMismatch, n, *expectedLen)
	}

	var digestPtr *[32]byte
	if needHash {
		var sum [32]byte
		shaObj.Sum(sum[:0])
		if expectedSHA != nil && sum != *expectedSHA {
			_ = f.Close()
			return 0, nil, ErrDigestMismatch
		}
		if computeDigest || expectedSHA != nil {
			digestPtr = &sum
		}
	}

	if err := f.Sync(); err != nil {
		_ = f.Close()
		return 0, nil, err
	}
	if err := f.Close(); err != nil {
		return 0, nil, err
	}
	return uint64(n), digestPtr, nil
}

func buildMessageModel(desc Descriptor, descBytes []byte, descRef [32]byte, meta spoolMetaJSON) *Message {
	refHex := hex.EncodeToString(descRef[:])
	var prin PartInfo
	if len(desc.Parts) > 0 {
		p0 := desc.Parts[0]
		prin.Size = int64(p0.ByteLength)
		if p0.DisplayName != nil {
			prin.DisplayName = *p0.DisplayName
		}
		if p0.MediaType != nil {
			prin.MediaType = *p0.MediaType
		}
		if p0.SHA256 != nil {
			prin.SHA256 = hex.EncodeToString(p0.SHA256[:])
		}
	}

	atts := make([]AttachmentInfo, 0, len(desc.Parts)-1)
	for i := 1; i < len(desc.Parts); i++ {
		pi := desc.Parts[i]
		var info AttachmentInfo
		if pi.DisplayName != nil {
			info.Name = *pi.DisplayName
		}
		info.Size = int64(pi.ByteLength)
		if pi.MediaType != nil {
			info.MediaType = *pi.MediaType
		}
		if pi.SHA256 != nil {
			info.SHA256 = hex.EncodeToString(pi.SHA256[:])
		}
		atts = append(atts, info)
	}

	descCopy := make([]byte, len(descBytes))
	copy(descCopy, descBytes)

	msg := &Message{
		ID:                desc.MessageID,
		SenderID:          desc.SenderID,
		ReceiverID:        desc.ReceiverID,
		ExchangeScope:     desc.ExchangeScope,
		DescriptorRef:     refHex,
		DescriptorBytes:   descCopy,
		Descriptor:        desc,
		TotalContentBytes: int64(desc.TotalContentBytes),
		Principal:         prin,
		Attachments:       atts,
		Signature:         meta.Signature,
		AckReceipt:        meta.AckReceipt,
	}
	if meta.CreatedAt != nil {
		utc := meta.CreatedAt.UTC()
		msg.CreatedAt = &utc
	}
	if meta.AcceptedAt != nil {
		utc := meta.AcceptedAt.UTC()
		msg.AcceptedAt = &utc
	}
	return msg
}

func readMessageSnapshot(dirPath string) (*Message, error) {
	descBytes, err := os.ReadFile(filepath.Join(dirPath, descriptorFileName))
	if err != nil {
		return nil, err
	}
	desc, err := DecodeDescriptor(descBytes)
	if err != nil {
		return nil, err
	}
	ref := computeDescriptorRefUnchecked(descBytes)
	refHex := hex.EncodeToString(ref[:])

	metaBytes, err := os.ReadFile(filepath.Join(dirPath, metaFileName))
	if err != nil {
		return nil, err
	}
	var meta spoolMetaJSON
	dec := json.NewDecoder(bytes.NewReader(metaBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&meta); err != nil {
		return nil, err
	}
	if meta.SpoolFormat != SpoolFormatVersionV2 || !strings.EqualFold(meta.DescriptorRef, refHex) {
		return nil, fmt.Errorf("%w: meta.json descriptor_ref mismatch", ErrInvalidDescriptor)
	}

	partsDir := filepath.Join(dirPath, partsSubdirName)
	for i, part := range desc.Parts {
		partPath := filepath.Join(partsDir, partFileName(i))
		fi, err := os.Lstat(partPath)
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() || fi.Size() != int64(part.ByteLength) {
			return nil, fmt.Errorf("%w: part %d size mismatch on disk", ErrLengthMismatch, i)
		}
	}

	return buildMessageModel(desc, descBytes, ref, meta), nil
}

type stageBuildParams struct {
	parentTempDir     string
	prefix            string
	key               ScopedKey
	payload           PayloadSource
	attachments       []AttachmentReader
	maxPayloadBytes   int64
	maxAttachBytes    int64
	computeDigests    bool
	signPrivKey       ed25519.PrivateKey
	verifyPeerPubs    []ed25519.PublicKey
	incomingSigHex    string
	requireIncomingSg bool
	createdAt         *time.Time
	acceptedAt        *time.Time
	receiptPrivKey    ed25519.PrivateKey
	syncDir           func(string) error
}

func stageFromReaders(p stageBuildParams) (string, *Message, [32]byte, error) {
	if !p.payload.IsConfigured() {
		return "", nil, [32]byte{}, ErrMissingPayload
	}
	if len(p.attachments) > MaxAttachmentsPerMessage {
		return "", nil, [32]byte{}, ErrTooManyAttachments
	}
	if err := p.key.Validate(); err != nil {
		return "", nil, [32]byte{}, err
	}

	var prinNamePtr *string
	if p.payload.displayName != "" {
		if err := ValidatePartDisplayName(p.payload.displayName); err != nil {
			return "", nil, [32]byte{}, err
		}
		n := p.payload.displayName
		prinNamePtr = &n
	}
	var prinMediaPtr *string
	if p.payload.mediaType != "" {
		cleanMedia, err := ValidateMediaType(p.payload.mediaType)
		if err != nil {
			return "", nil, [32]byte{}, err
		}
		if cleanMedia != "" {
			prinMediaPtr = &cleanMedia
		}
	}

	type prepAtt struct {
		name      string
		mediaType *string
		reader    io.Reader
	}
	prepAtts := make([]prepAtt, 0, len(p.attachments))
	seenNames := make(map[string]struct{}, len(p.attachments))
	for _, att := range p.attachments {
		if err := ValidatePartDisplayName(att.Name); err != nil {
			return "", nil, [32]byte{}, err
		}
		if _, dup := seenNames[att.Name]; dup {
			return "", nil, [32]byte{}, fmt.Errorf("%w: %s", ErrDuplicateAttachment, att.Name)
		}
		seenNames[att.Name] = struct{}{}
		if att.Reader == nil {
			return "", nil, [32]byte{}, fmt.Errorf("nil reader for attachment %s", att.Name)
		}
		cleanMedia, err := ValidateMediaType(att.MediaType)
		if err != nil {
			return "", nil, [32]byte{}, err
		}
		var mPtr *string
		if cleanMedia != "" {
			mPtr = &cleanMedia
		}
		prepAtts = append(prepAtts, prepAtt{
			name:      att.Name,
			mediaType: mPtr,
			reader:    att.Reader,
		})
	}

	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", nil, [32]byte{}, err
	}
	dirKey := scopedStorageDirKeyUnchecked(p.key)
	tmpDir := filepath.Join(p.parentTempDir, fmt.Sprintf("%s-%s-%s", p.prefix, dirKey, hex.EncodeToString(nonce[:])))
	partsDir := filepath.Join(tmpDir, partsSubdirName)
	if err := os.Mkdir(tmpDir, 0700); err != nil {
		return "", nil, [32]byte{}, err
	}
	if err := os.Mkdir(partsDir, 0700); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, [32]byte{}, err
	}

	parts := make([]PartDescriptor, 0, 1+len(prepAtts))
	var totalBytes uint64

	p0Len, p0SHA, err := streamAndHashPart(filepath.Join(partsDir, partFileName(0)), p.payload.reader, p.maxPayloadBytes, nil, nil, p.computeDigests)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, [32]byte{}, err
	}
	totalBytes = p0Len
	parts = append(parts, PartDescriptor{
		ByteLength:  p0Len,
		DisplayName: prinNamePtr,
		MediaType:   prinMediaPtr,
		SHA256:      p0SHA,
	})

	for idx, att := range prepAtts {
		pLen, pSHA, err := streamAndHashPart(filepath.Join(partsDir, partFileName(idx+1)), att.reader, p.maxAttachBytes, nil, nil, p.computeDigests)
		if err != nil {
			_ = os.RemoveAll(tmpDir)
			return "", nil, [32]byte{}, err
		}
		if pLen > MaxSafeContentBytes-totalBytes {
			_ = os.RemoveAll(tmpDir)
			return "", nil, [32]byte{}, ErrFileTooLarge
		}
		totalBytes += pLen
		nameCopy := att.name
		parts = append(parts, PartDescriptor{
			ByteLength:  pLen,
			DisplayName: &nameCopy,
			MediaType:   att.mediaType,
			SHA256:      pSHA,
		})
	}

	if err := p.syncDir(partsDir); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, [32]byte{}, err
	}

	desc := Descriptor{
		Version:           DescriptorVersionV1,
		SenderID:          p.key.SenderID,
		ReceiverID:        p.key.ReceiverID,
		ExchangeScope:     p.key.ExchangeScope,
		MessageID:         p.key.MessageID,
		TotalContentBytes: totalBytes,
		Parts:             parts,
	}
	descBytes, err := EncodeDescriptor(desc)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, [32]byte{}, err
	}
	descRef := computeDescriptorRefUnchecked(descBytes)

	sigHex := strings.TrimSpace(p.incomingSigHex)
	if len(p.signPrivKey) == ed25519.PrivateKeySize {
		sigHex, err = SignDescriptor(p.signPrivKey, descBytes)
		if err != nil {
			_ = os.RemoveAll(tmpDir)
			return "", nil, [32]byte{}, err
		}
	} else if p.requireIncomingSg || sigHex != "" {
		if err := VerifyDescriptorAny(p.verifyPeerPubs, p.key.SenderID, p.key.ReceiverID, descBytes, sigHex); err != nil {
			_ = os.RemoveAll(tmpDir)
			return "", nil, [32]byte{}, err
		}
	}

	ackReceipt := ""
	if len(p.receiptPrivKey) == ed25519.PrivateKeySize {
		ackReceipt, err = SignDescriptorReceipt(p.receiptPrivKey, descRef)
		if err != nil {
			_ = os.RemoveAll(tmpDir)
			return "", nil, [32]byte{}, err
		}
	}

	meta := spoolMetaJSON{
		SpoolFormat:   SpoolFormatVersionV2,
		DescriptorRef: hex.EncodeToString(descRef[:]),
		CreatedAt:     p.createdAt,
		AcceptedAt:    p.acceptedAt,
		Signature:     sigHex,
		AckReceipt:    ackReceipt,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, [32]byte{}, err
	}

	if err := writeNewSyncedFile(filepath.Join(tmpDir, descriptorFileName), descBytes); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, [32]byte{}, err
	}
	if err := writeNewSyncedFile(filepath.Join(tmpDir, metaFileName), metaBytes); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, [32]byte{}, err
	}
	if err := p.syncDir(tmpDir); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, [32]byte{}, err
	}

	msg := buildMessageModel(desc, descBytes, descRef, meta)
	return tmpDir, msg, descRef, nil
}

// -----------------------------------------------------------------------------
// Outbox Management (Source Operations)
// -----------------------------------------------------------------------------

// CreateOutbox creates an immutable message snapshot in outboxDir with explicit principal bytes and attachments.
func (s *Storage) CreateOutbox(req OutboxRequest) (*Message, error) {
	if !req.Payload.IsConfigured() {
		return nil, ErrMissingPayload
	}
	if len(req.Attachments) > MaxAttachmentsPerMessage {
		return nil, ErrTooManyAttachments
	}

	var msgID string
	if strings.TrimSpace(req.ID) == "" {
		msgID = GenerateMessageID()
	} else {
		cleanID, err := SanitizeID(req.ID)
		if err != nil || cleanID != req.ID {
			return nil, ErrInvalidID
		}
		msgID = cleanID
	}

	s.mu.RLock()
	defKey := s.defaultOutboxKeyLocked(msgID)
	signing := s.signingConfigured
	privKey := s.ownPrivKey
	syncFn := s.syncDirFn
	s.mu.RUnlock()
	if !signing || len(privKey) != ed25519.PrivateKeySize {
		return nil, ErrSigningNotConfigured
	}
	if syncFn == nil {
		syncFn = SyncDir
	}

	key := ScopedKey{
		SenderID:      defKey.SenderID,
		ReceiverID:    defKey.ReceiverID,
		ExchangeScope: defKey.ExchangeScope,
		MessageID:     msgID,
	}
	if req.SenderID != "" {
		key.SenderID = req.SenderID
	}
	if req.ReceiverID != "" {
		key.ReceiverID = req.ReceiverID
	}
	if req.ExchangeScope != "" {
		key.ExchangeScope = req.ExchangeScope
	}
	if err := key.Validate(); err != nil {
		return nil, err
	}

	dirKey := scopedStorageDirKeyUnchecked(key)
	msgDir := filepath.Join(s.outboxDir, dirKey)

	// Fast pre-check before streaming parts
	s.mu.RLock()
	if _, err := os.Stat(msgDir); err == nil {
		existing, rErr := readMessageSnapshot(msgDir)
		s.mu.RUnlock()
		if rErr == nil && existing.ScopedKey() != key {
			return nil, ErrStorageCollision
		}
		return nil, ErrAlreadyPublished
	}
	s.mu.RUnlock()

	now := time.Now().UTC()
	tmpDir, msg, _, err := stageFromReaders(stageBuildParams{
		parentTempDir:   s.stagingDir,
		prefix:          "outbox",
		key:             key,
		payload:         req.Payload,
		attachments:     req.Attachments,
		maxPayloadBytes: s.maxUploadSize,
		maxAttachBytes:  s.maxUploadSize,
		computeDigests:  true,
		signPrivKey:     privKey,
		createdAt:       &now,
		syncDir:         syncFn,
	})
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := os.Stat(msgDir); err == nil {
		_ = os.RemoveAll(tmpDir)
		if existing, rErr := readMessageSnapshot(msgDir); rErr == nil && existing.ScopedKey() != key {
			return nil, ErrStorageCollision
		}
		return nil, ErrAlreadyPublished
	}
	if err := s.syncDirLocked(s.stagingDir); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	if err := os.Rename(tmpDir, msgDir); err != nil {
		_ = os.RemoveAll(tmpDir)
		if _, statErr := os.Stat(msgDir); statErr == nil {
			if existing, rErr := readMessageSnapshot(msgDir); rErr == nil && existing.ScopedKey() != key {
				return nil, ErrStorageCollision
			}
			return nil, ErrAlreadyPublished
		}
		return nil, err
	}
	if err := s.syncDirLocked(s.outboxDir); err != nil {
		return nil, err
	}
	return msg, nil
}

// CreateOutboxMessage creates an immutable message snapshot using the configured default scope and auto-generated UUIDv4 ID.
func (s *Storage) CreateOutboxMessage(payload PayloadSource, attachments []AttachmentReader) (*Message, error) {
	return s.CreateOutbox(OutboxRequest{
		Payload:     payload,
		Attachments: attachments,
	})
}

// CreateOutboxMessageWithID creates an immutable message snapshot using an explicit Message ID.
func (s *Storage) CreateOutboxMessageWithID(id string, payload PayloadSource, attachments []AttachmentReader) (*Message, error) {
	return s.CreateOutbox(OutboxRequest{
		ID:          id,
		Payload:     payload,
		Attachments: attachments,
	})
}

func (s *Storage) resolveOutboxScopedLocked(key ScopedKey) (string, *Message, error) {
	if err := key.Validate(); err != nil {
		return "", nil, err
	}
	dirKey := scopedStorageDirKeyUnchecked(key)
	primaryDir := filepath.Join(s.outboxDir, dirKey)
	if fi, err := os.Stat(primaryDir); err == nil && fi.IsDir() {
		msg, readErr := readMessageSnapshot(primaryDir)
		if readErr != nil {
			return primaryDir, nil, readErr
		}
		if msg.ScopedKey() != key {
			return primaryDir, nil, ErrStorageCollision
		}
		return primaryDir, msg, nil
	} else if err != nil && !os.IsNotExist(err) {
		return primaryDir, nil, err
	}
	return "", nil, ErrNotFound
}

func (s *Storage) resolveInboxScopedLocked(key ScopedKey) (string, *Message, error) {
	if err := key.Validate(); err != nil {
		return "", nil, err
	}
	dirKey := scopedStorageDirKeyUnchecked(key)
	primaryDir := filepath.Join(s.inboxDir, dirKey)
	if fi, err := os.Stat(primaryDir); err == nil && fi.IsDir() {
		msg, readErr := readMessageSnapshot(primaryDir)
		if readErr != nil {
			return primaryDir, nil, readErr
		}
		if msg.ScopedKey() != key {
			return primaryDir, nil, ErrStorageCollision
		}
		return primaryDir, msg, nil
	} else if err != nil && !os.IsNotExist(err) {
		return primaryDir, nil, err
	}
	return "", nil, ErrNotFound
}

// ListOutbox returns all active published messages in outbox.
func (s *Storage) ListOutbox() ([]*Message, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entries, err := os.ReadDir(s.outboxDir)
	if err != nil {
		return nil, err
	}

	var messages []*Message
	seen := make(map[string]bool)

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dirName := entry.Name()
		msgDir := filepath.Join(s.outboxDir, dirName)
		msg, err := readMessageSnapshot(msgDir)
		if err != nil {
			continue
		}
		if dirName != scopedStorageDirKeyUnchecked(msg.ScopedKey()) {
			continue
		}
		canon := msg.ScopedKey().CanonicalString()
		if seen[canon] {
			continue
		}
		seen[canon] = true
		messages = append(messages, msg)
	}
	return messages, nil
}

// ListOutboxByScope returns all active outbox messages matching exchangeScope.
func (s *Storage) ListOutboxByScope(exchangeScope string) ([]*Message, error) {
	if err := ValidateExchangeScope(exchangeScope); err != nil {
		return nil, err
	}
	all, err := s.ListOutbox()
	if err != nil {
		return nil, err
	}
	out := make([]*Message, 0, len(all))
	for _, m := range all {
		if m.ExchangeScope == exchangeScope {
			out = append(out, m)
		}
	}
	return out, nil
}

// ListOutboxIDs returns message IDs currently in the outbox.
func (s *Storage) ListOutboxIDs() ([]string, error) {
	msgs, err := s.ListOutbox()
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(msgs))
	for _, m := range msgs {
		ids = append(ids, m.ID)
	}
	return ids, nil
}

// GetOutboxMessageScoped retrieves a specific outbox message by ScopedKey.
func (s *Storage) GetOutboxMessageScoped(key ScopedKey) (*Message, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, msg, err := s.resolveOutboxScopedLocked(key)
	if err != nil {
		return nil, err
	}
	return msg, nil
}

// GetOutboxMessage retrieves an outbox message by ID under the default sender/receiver/scope context
// (falling back to unique ID match in outbox if published externally with custom identities).
func (s *Storage) GetOutboxMessage(id string) (*Message, error) {
	cleanID, err := SanitizeID(id)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	defKey := s.defaultOutboxKeyLocked(cleanID)
	if _, msg, err := s.resolveOutboxScopedLocked(defKey); err == nil {
		return msg, nil
	}

	// Fallback scan for single-ID lookup when external CLI published under explicit identities in this spool.
	_, msg, err := s.findUniqueDirByIDLocked(s.outboxDir, cleanID)
	if err != nil {
		return nil, err
	}
	return msg, nil
}

func (s *Storage) findUniqueDirByIDLocked(parentDir, cleanID string) (string, *Message, error) {
	entries, err := os.ReadDir(parentDir)
	if err != nil {
		return "", nil, err
	}
	var matchDir string
	var matchMsg *Message
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dirPath := filepath.Join(parentDir, entry.Name())
		msg, rErr := readMessageSnapshot(dirPath)
		if rErr != nil {
			continue
		}
		if entry.Name() != scopedStorageDirKeyUnchecked(msg.ScopedKey()) {
			continue
		}
		if msg.ID == cleanID {
			if matchMsg != nil {
				return "", nil, ErrConflictingDuplicate
			}
			matchDir = dirPath
			matchMsg = msg
		}
	}
	if matchMsg == nil {
		return "", nil, ErrNotFound
	}
	return matchDir, matchMsg, nil
}

// OpenOutboxPart opens a read-only handle to partIndex (0 = principal, 1..N = attachments) of an outbox message.
func (s *Storage) OpenOutboxPart(key ScopedKey, partIndex int) (io.ReadCloser, error) {
	if partIndex < 0 {
		return nil, ErrNotFound
	}
	s.mu.RLock()
	msgDir, msg, err := s.resolveOutboxScopedLocked(key)
	s.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	if partIndex >= len(msg.Descriptor.Parts) {
		return nil, ErrNotFound
	}
	return os.Open(filepath.Join(msgDir, partsSubdirName, partFileName(partIndex)))
}

// ReadOutboxPrincipalScoped reads the exact principal bytes of an outbox message identified by ScopedKey.
func (s *Storage) ReadOutboxPrincipalScoped(key ScopedKey) ([]byte, error) {
	rc, err := s.OpenOutboxPart(key, 0)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// ReadOutboxPrincipal reads the exact principal bytes of an outbox message by ID.
func (s *Storage) ReadOutboxPrincipal(id string) ([]byte, error) {
	cleanID, err := SanitizeID(id)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	msgDir, _, err := s.resolveOutboxScopedLocked(s.defaultOutboxKeyLocked(cleanID))
	if err != nil {
		msgDir, _, err = s.findUniqueDirByIDLocked(s.outboxDir, cleanID)
	}
	s.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(msgDir, partsSubdirName, partFileName(0)))
}

// GetOutboxAttachmentPath returns the generated part file path for a named attachment in an outbox snapshot.
func (s *Storage) GetOutboxAttachmentPath(id, attachmentName string) (string, error) {
	cleanID, err := SanitizeID(id)
	if err != nil {
		return "", err
	}
	if err := ValidatePartDisplayName(attachmentName); err != nil {
		return "", err
	}

	s.mu.RLock()
	msgDir, msg, err := s.resolveOutboxScopedLocked(s.defaultOutboxKeyLocked(cleanID))
	if err != nil {
		msgDir, msg, err = s.findUniqueDirByIDLocked(s.outboxDir, cleanID)
	}
	s.mu.RUnlock()
	if err != nil {
		return "", err
	}

	for i, att := range msg.Attachments {
		if att.Name == attachmentName {
			p := filepath.Join(msgDir, partsSubdirName, partFileName(i+1))
			if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
				return "", ErrNotFound
			}
			return p, nil
		}
	}
	return "", ErrNotFound
}

// AcknowledgeOutbox retires acknowledged outbox snapshots ONLY when ScopedKey, DescriptorRef,
// peer receiver identity, and the mandatory Ed25519 acceptance receipt (UMAI-ACK-V2) all verify.
func (s *Storage) AcknowledgeOutbox(acks []AckConfirmation) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.signingConfigured || len(s.peerPubKeys) == 0 {
		return ErrSigningNotConfigured
	}

	removedAny := false
	for _, ack := range acks {
		if err := ack.Key.Validate(); err != nil {
			return err
		}
		msgDir, outMsg, resolveErr := s.resolveOutboxScopedLocked(ack.Key)
		if resolveErr != nil {
			if errors.Is(resolveErr, ErrNotFound) {
				continue
			}
			return fmt.Errorf("reading outbox message %s for ACK verification: %w", ack.Key.MessageID, resolveErr)
		}

		outRef, err := outMsg.DescriptorRefBytes()
		if err != nil {
			return err
		}
		if outRef != ack.DescriptorRef {
			return fmt.Errorf("ACK descriptor_ref mismatch for %s: %w", ack.Key.MessageID, ErrConflictingDuplicate)
		}
		if outMsg.ReceiverID != s.peerIdentity {
			return fmt.Errorf("ACK receipt peer mismatch for %s (receiver=%q, configured peer=%q): %w", ack.Key.MessageID, outMsg.ReceiverID, s.peerIdentity, ErrInvalidReceipt)
		}
		if err := VerifyDescriptorReceiptAny(s.peerPubKeys, outRef, ack.AckReceipt); err != nil {
			return fmt.Errorf("ACK receipt verification failed for %s: %w", ack.Key.MessageID, err)
		}

		if err := os.RemoveAll(msgDir); err != nil {
			return err
		}
		removedAny = true
	}

	if removedAny {
		if err := s.syncDirLocked(s.outboxDir); err != nil {
			return err
		}
	}
	return nil
}

// CancelOutboxScoped locally removes an unacknowledged outbox message owned by this spool
// (matching exact ScopedKey and DescriptorRef), e.g. when a local operator cancels a refused message.
func (s *Storage) CancelOutboxScoped(key ScopedKey, expectedRef [32]byte) error {
	if err := key.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	msgDir, outMsg, err := s.resolveOutboxScopedLocked(key)
	if err != nil {
		return err
	}
	outRef, err := outMsg.DescriptorRefBytes()
	if err != nil {
		return err
	}
	if outRef != expectedRef {
		return ErrConflictingDuplicate
	}
	if err := os.RemoveAll(msgDir); err != nil {
		return err
	}
	return s.syncDirLocked(s.outboxDir)
}

// AcknowledgeMessagesVerified verifies standalone Ed25519 receipts and retires acknowledged messages under default scope.
func (s *Storage) AcknowledgeMessagesVerified(ids []string, receipts map[string]string) error {
	s.mu.RLock()
	if !s.signingConfigured {
		s.mu.RUnlock()
		return ErrSigningNotConfigured
	}
	acks := make([]AckConfirmation, 0, len(ids))
	for _, rawID := range ids {
		cleanID, err := SanitizeID(rawID)
		if err != nil {
			continue
		}
		key := s.defaultOutboxKeyLocked(cleanID)
		_, outMsg, resolveErr := s.resolveOutboxScopedLocked(key)
		if errors.Is(resolveErr, ErrNotFound) {
			_, outMsg, resolveErr = s.findUniqueDirByIDLocked(s.outboxDir, cleanID)
		}
		if resolveErr != nil {
			if errors.Is(resolveErr, ErrNotFound) {
				continue
			}
			s.mu.RUnlock()
			return resolveErr
		}
		refBytes, err := outMsg.DescriptorRefBytes()
		if err != nil {
			s.mu.RUnlock()
			return err
		}
		recHex := ""
		if receipts != nil {
			recHex = receipts[cleanID]
		}
		acks = append(acks, AckConfirmation{
			Key:           outMsg.ScopedKey(),
			DescriptorRef: refBytes,
			AckReceipt:    recHex,
		})
	}
	s.mu.RUnlock()

	return s.AcknowledgeOutbox(acks)
}

// -----------------------------------------------------------------------------
// Inbox & Scoped Acceptance Management (Sink Operations)
// -----------------------------------------------------------------------------

// IsAcceptedScoped reports whether key has been durably accepted.
func (s *Storage) IsAcceptedScoped(key ScopedKey) bool {
	if err := key.Validate(); err != nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.acceptedRecords[key.CanonicalString()]
	return ok
}

// IsAccepted reports whether id has been durably accepted under the default inbox context.
func (s *Storage) IsAccepted(id string) bool {
	cleanID, err := SanitizeID(id)
	if err != nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.acceptedRecords[s.defaultInboxKeyLocked(cleanID).CanonicalString()]; ok {
		return true
	}
	return false
}

// GetAcceptedRecordScoped returns the AcceptedRecord for key if present.
func (s *Storage) GetAcceptedRecordScoped(key ScopedKey) (AcceptedRecord, bool) {
	if err := key.Validate(); err != nil {
		return AcceptedRecord{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.acceptedRecords[key.CanonicalString()]
	return rec, ok
}

// GetAcceptedRecord returns the AcceptedRecord for id under the default inbox context.
func (s *Storage) GetAcceptedRecord(id string) (AcceptedRecord, bool) {
	cleanID, err := SanitizeID(id)
	if err != nil {
		return AcceptedRecord{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.acceptedRecords[s.defaultInboxKeyLocked(cleanID).CanonicalString()]
	return rec, ok
}

// LookupAcceptance checks a bounded batch of ScopedKeys, finalizing any pending durability commits first.
func (s *Storage) LookupAcceptance(keys []ScopedKey) (map[ScopedKey]LookupResult, error) {
	if len(keys) > MaxBatchIDs {
		return nil, ErrTooManyIDs
	}
	for _, k := range keys {
		if err := k.Validate(); err != nil {
			return nil, err
		}
	}

	s.mu.RLock()
	hasPending := false
	for _, k := range keys {
		if _, ok := s.pendingCommits[k.CanonicalString()]; ok {
			hasPending = true
			break
		}
	}
	if !hasPending {
		out := s.buildScopedLookupLocked(keys)
		s.mu.RUnlock()
		return out, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		canon := k.CanonicalString()
		if _, ok := s.pendingCommits[canon]; ok {
			if _, err := s.finalizePendingCommitLocked(canon); err != nil {
				return nil, err
			}
		}
	}
	return s.buildScopedLookupLocked(keys), nil
}

func (s *Storage) buildScopedLookupLocked(keys []ScopedKey) map[ScopedKey]LookupResult {
	res := make(map[ScopedKey]LookupResult, len(keys))
	for _, k := range keys {
		if _, exists := res[k]; exists {
			continue
		}
		rec, ok := s.acceptedRecords[k.CanonicalString()]
		if !ok {
			res[k] = LookupResult{Accepted: false}
			continue
		}
		var ref [32]byte
		if raw, err := hex.DecodeString(rec.DescriptorRef); err == nil && len(raw) == 32 {
			copy(ref[:], raw)
		}
		ts := rec.AcceptedAt.UTC()
		res[k] = LookupResult{
			Accepted:      true,
			DescriptorRef: ref,
			DescriptorHex: rec.DescriptorRef,
			AcceptedAt:    &ts,
			AckReceipt:    rec.AckReceipt,
		}
	}
	return res
}

// CheckOffer evaluates an offered canonical CBOR descriptor against durable acceptance history:
//   - Absent ScopedKey -> LookupResult{Accepted: false}, nil
//   - Matching ScopedKey + DescriptorRef -> LookupResult{Accepted: true, ...}, nil (Rule 5 repeat ACK, even after inbox deletion)
//   - Matching ScopedKey + DIFFERENT DescriptorRef -> ErrConflictingDuplicate
func (s *Storage) CheckOffer(canonicalDescBytes []byte) (LookupResult, error) {
	desc, err := DecodeDescriptor(canonicalDescBytes)
	if err != nil {
		return LookupResult{}, err
	}
	offeredRef := computeDescriptorRefUnchecked(canonicalDescBytes)
	key := desc.ScopedKey()
	batch, err := s.LookupAcceptance([]ScopedKey{key})
	if err != nil {
		return LookupResult{}, err
	}
	found := batch[key]
	if !found.Accepted {
		return LookupResult{Accepted: false}, nil
	}
	if found.DescriptorRef != offeredRef {
		return LookupResult{}, ErrConflictingDuplicate
	}
	return found, nil
}

// GetAcceptance checks message IDs under the default inbox context for HTTP spool compatibility.
func (s *Storage) GetAcceptance(ids []string) (map[string]AcceptanceStatus, error) {
	if len(ids) > MaxBatchIDs {
		return nil, ErrTooManyIDs
	}
	s.mu.RLock()
	keys := make([]ScopedKey, 0, len(ids))
	cleanIDs := make([]string, 0, len(ids))
	for _, rawID := range ids {
		cleanID, err := SanitizeID(rawID)
		if err != nil {
			s.mu.RUnlock()
			return nil, err
		}
		cleanIDs = append(cleanIDs, cleanID)
		keys = append(keys, s.defaultInboxKeyLocked(cleanID))
	}
	s.mu.RUnlock()

	lookedUp, err := s.LookupAcceptance(keys)
	if err != nil {
		return nil, err
	}

	results := make(map[string]AcceptanceStatus, len(cleanIDs))
	for i, id := range cleanIDs {
		lr := lookedUp[keys[i]]
		if !lr.Accepted {
			results[id] = AcceptanceStatus{Accepted: false}
			continue
		}
		results[id] = AcceptanceStatus{
			Accepted:      true,
			DescriptorRef: lr.DescriptorHex,
			AcceptedAt:    lr.AcceptedAt,
			AckReceipt:    lr.AckReceipt,
		}
	}
	return results, nil
}

// ListAccepted returns message IDs accepted under this Storage.
func (s *Storage) ListAccepted() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]string, 0, len(s.acceptedRecords))
	for _, rec := range s.acceptedRecords {
		ids = append(ids, rec.MessageID)
	}
	return ids
}

// ListAcceptedReceipts returns a map of accepted message ID -> AckReceipt.
func (s *Storage) ListAcceptedReceipts() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	receipts := make(map[string]string, len(s.acceptedRecords))
	for _, rec := range s.acceptedRecords {
		receipts[rec.MessageID] = rec.AckReceipt
	}
	return receipts
}

// ListAcceptedRecords returns a copy of all confirmed AcceptedRecord entries keyed by ScopedKey.CanonicalString().
func (s *Storage) ListAcceptedRecords() map[string]AcceptedRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]AcceptedRecord, len(s.acceptedRecords))
	for k, rec := range s.acceptedRecords {
		out[k] = rec
	}
	return out
}

// ListInbox returns all confirmed accepted messages currently present in inbox/.
func (s *Storage) ListInbox() ([]*Message, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entries, err := os.ReadDir(s.inboxDir)
	if err != nil {
		return nil, err
	}

	var msgs []*Message
	seen := make(map[string]bool)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dirName := entry.Name()
		msg, err := readMessageSnapshot(filepath.Join(s.inboxDir, dirName))
		if err != nil {
			continue
		}
		if dirName != scopedStorageDirKeyUnchecked(msg.ScopedKey()) {
			continue
		}
		canon := msg.ScopedKey().CanonicalString()
		if _, ok := s.acceptedRecords[canon]; !ok || seen[canon] {
			continue
		}
		seen[canon] = true
		msgs = append(msgs, msg)
	}
	return msgs, nil
}

// GetInboxMessageScoped retrieves a committed inbox message by ScopedKey.
func (s *Storage) GetInboxMessageScoped(key ScopedKey) (*Message, error) {
	if err := key.Validate(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	if _, ok := s.acceptedRecords[key.CanonicalString()]; !ok {
		return nil, ErrNotFound
	}
	_, msg, err := s.resolveInboxScopedLocked(key)
	return msg, err
}

// GetInboxMessage retrieves a committed inbox message by ID under the default inbox context.
func (s *Storage) GetInboxMessage(id string) (*Message, error) {
	cleanID, err := SanitizeID(id)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	key := s.defaultInboxKeyLocked(cleanID)
	s.mu.RUnlock()
	return s.GetInboxMessageScoped(key)
}

// OpenInboxPart opens a read-only handle to partIndex (0 = principal, 1..N = attachments) of a committed inbox message.
func (s *Storage) OpenInboxPart(key ScopedKey, partIndex int) (io.ReadCloser, error) {
	if partIndex < 0 {
		return nil, ErrNotFound
	}
	if err := key.Validate(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	if _, ok := s.acceptedRecords[key.CanonicalString()]; !ok {
		s.mu.RUnlock()
		return nil, ErrNotFound
	}
	msgDir, msg, err := s.resolveInboxScopedLocked(key)
	s.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	if partIndex >= len(msg.Descriptor.Parts) {
		return nil, ErrNotFound
	}
	return os.Open(filepath.Join(msgDir, partsSubdirName, partFileName(partIndex)))
}

// ReadInboxPrincipalScoped reads the exact principal bytes of an accepted inbox message by ScopedKey.
func (s *Storage) ReadInboxPrincipalScoped(key ScopedKey) ([]byte, error) {
	rc, err := s.OpenInboxPart(key, 0)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// ReadInboxPrincipal reads the exact principal bytes of an accepted inbox message by ID under default scope.
func (s *Storage) ReadInboxPrincipal(id string) ([]byte, error) {
	cleanID, err := SanitizeID(id)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	key := s.defaultInboxKeyLocked(cleanID)
	s.mu.RUnlock()
	return s.ReadInboxPrincipalScoped(key)
}

// GetInboxAttachmentPath returns the generated part file path for a named attachment in inbox.
func (s *Storage) GetInboxAttachmentPath(id, attachmentName string) (string, error) {
	cleanID, err := SanitizeID(id)
	if err != nil {
		return "", err
	}
	if err := ValidatePartDisplayName(attachmentName); err != nil {
		return "", err
	}

	s.mu.RLock()
	key := s.defaultInboxKeyLocked(cleanID)
	if _, ok := s.acceptedRecords[key.CanonicalString()]; !ok {
		s.mu.RUnlock()
		return "", ErrNotFound
	}
	msgDir, msg, err := s.resolveInboxScopedLocked(key)
	s.mu.RUnlock()
	if err != nil {
		return "", err
	}

	for i, att := range msg.Attachments {
		if att.Name == attachmentName {
			p := filepath.Join(msgDir, partsSubdirName, partFileName(i+1))
			if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
				return "", ErrNotFound
			}
			return p, nil
		}
	}
	return "", ErrNotFound
}

// DeleteInboxMessageScoped removes a delivered inbox directory in one atomic rename-then-purge operation
// while retaining its durable acceptance record in accepted.json for Rule 5 repeated ACKs.
func (s *Storage) DeleteInboxMessageScoped(key ScopedKey) error {
	if err := key.Validate(); err != nil {
		return err
	}
	dirKey := scopedStorageDirKeyUnchecked(key)
	targetDir := filepath.Join(s.inboxDir, dirKey)

	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	trashDir := filepath.Join(s.stagingDir, fmt.Sprintf("del-%s-%s", dirKey, hex.EncodeToString(nonce[:])))

	s.mu.Lock()
	if err := os.Rename(targetDir, trashDir); err != nil {
		s.mu.Unlock()
		if os.IsNotExist(err) {
			return ErrNotFound
		}
		return err
	}
	syncErr := s.syncDirLocked(s.inboxDir)
	s.mu.Unlock()

	_ = os.RemoveAll(trashDir)
	return syncErr
}

// DeleteInboxMessage removes a delivered inbox message under default scope while keeping accepted.json intact.
func (s *Storage) DeleteInboxMessage(id string) error {
	cleanID, err := SanitizeID(id)
	if err != nil {
		return err
	}
	s.mu.RLock()
	key := s.defaultInboxKeyLocked(cleanID)
	s.mu.RUnlock()
	return s.DeleteInboxMessageScoped(key)
}

// AcceptDescriptorMessage validates canonicalDescBytes, verifies the mandatory Ed25519 object signature
// and every part's SHA-256 digest (outside the global mutex), signs an Ed25519 receipt, and commits atomically.
func (s *Storage) AcceptDescriptorMessage(canonicalDescBytes []byte, partReaders []io.Reader, sigHex string) (*Message, error) {
	desc, err := DecodeDescriptor(canonicalDescBytes)
	if err != nil {
		return nil, err
	}
	if len(partReaders) != len(desc.Parts) {
		return nil, fmt.Errorf("%w: got %d part readers for %d declared parts", ErrInvalidDescriptor, len(partReaders), len(desc.Parts))
	}
	if !desc.HasAllPartDigests() {
		return nil, ErrMissingPartDigests
	}

	s.mu.RLock()
	signing := s.signingConfigured
	localID := s.localIdentity
	peerID := s.peerIdentity
	peerPubs := append([]ed25519.PublicKey(nil), s.peerPubKeys...)
	ownPriv := s.ownPrivKey
	syncFn := s.syncDirFn
	s.mu.RUnlock()
	if syncFn == nil {
		syncFn = SyncDir
	}

	if !signing || len(peerPubs) == 0 || len(ownPriv) != ed25519.PrivateKeySize {
		return nil, ErrSigningNotConfigured
	}
	if desc.SenderID != peerID || desc.ReceiverID != localID {
		return nil, ErrInvalidSignature
	}

	sigTrimmed := strings.TrimSpace(sigHex)
	if err := VerifyDescriptorAny(peerPubs, peerID, localID, canonicalDescBytes, sigTrimmed); err != nil {
		return nil, err
	}

	key := desc.ScopedKey()
	dirKey := scopedStorageDirKeyUnchecked(key)
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	tmpDir := filepath.Join(s.stagingDir, fmt.Sprintf("inbox-%s-%s", dirKey, hex.EncodeToString(nonce[:])))
	partsDir := filepath.Join(tmpDir, partsSubdirName)
	if err := os.Mkdir(tmpDir, 0700); err != nil {
		return nil, err
	}
	if err := os.Mkdir(partsDir, 0700); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}

	for i, part := range desc.Parts {
		expectedLen := part.ByteLength
		if _, _, err := streamAndHashPart(filepath.Join(partsDir, partFileName(i)), partReaders[i], s.maxUploadSize, &expectedLen, part.SHA256, false); err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, err
		}
	}
	if err := syncFn(partsDir); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}

	descRef := computeDescriptorRefUnchecked(canonicalDescBytes)
	refHex := hex.EncodeToString(descRef[:])
	ackReceipt, err := SignDescriptorReceipt(ownPriv, descRef)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}

	acceptedAt := time.Now().UTC()
	meta := spoolMetaJSON{
		SpoolFormat:   SpoolFormatVersionV2,
		DescriptorRef: refHex,
		AcceptedAt:    &acceptedAt,
		Signature:     sigTrimmed,
		AckReceipt:    ackReceipt,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	if err := writeNewSyncedFile(filepath.Join(tmpDir, descriptorFileName), canonicalDescBytes); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	if err := writeNewSyncedFile(filepath.Join(tmpDir, metaFileName), metaBytes); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	if err := syncFn(tmpDir); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}

	msg := buildMessageModel(desc, canonicalDescBytes, descRef, meta)
	return s.commitStagedInboxMessage(key, dirKey, tmpDir, msg, refHex, sigTrimmed)
}

// AcceptSignedMessage performs all-or-nothing acceptance under the default inbox context, strictly verifying the sender signature.
func (s *Storage) AcceptSignedMessage(id string, payload PayloadSource, attachments []AttachmentReader, sigHex string) (*Message, error) {
	return s.acceptFromSources(id, payload, attachments, sigHex)
}

func (s *Storage) acceptFromSources(id string, payload PayloadSource, attachments []AttachmentReader, sigHex string) (*Message, error) {
	if !payload.IsConfigured() {
		return nil, ErrMissingPayload
	}
	if len(attachments) > MaxAttachmentsPerMessage {
		return nil, ErrTooManyAttachments
	}
	cleanID, err := SanitizeID(id)
	if err != nil || cleanID != id {
		return nil, ErrInvalidID
	}

	s.mu.RLock()
	signing := s.signingConfigured
	key := s.defaultInboxKeyLocked(cleanID)
	peerPubs := append([]ed25519.PublicKey(nil), s.peerPubKeys...)
	ownPriv := s.ownPrivKey
	syncFn := s.syncDirFn
	s.mu.RUnlock()
	if syncFn == nil {
		syncFn = SyncDir
	}

	if !signing || len(peerPubs) == 0 || len(ownPriv) != ed25519.PrivateKeySize {
		return nil, ErrSigningNotConfigured
	}

	now := time.Now().UTC()
	tmpDir, msg, descRef, err := stageFromReaders(stageBuildParams{
		parentTempDir:     s.stagingDir,
		prefix:            "inbox",
		key:               key,
		payload:           payload,
		attachments:       attachments,
		maxPayloadBytes:   s.maxUploadSize,
		maxAttachBytes:    s.maxUploadSize,
		computeDigests:    true,
		verifyPeerPubs:    peerPubs,
		incomingSigHex:    sigHex,
		requireIncomingSg: true,
		acceptedAt:        &now,
		receiptPrivKey:    ownPriv,
		syncDir:           syncFn,
	})
	if err != nil {
		return nil, err
	}

	dirKey := scopedStorageDirKeyUnchecked(key)
	refHex := hex.EncodeToString(descRef[:])
	return s.commitStagedInboxMessage(key, dirKey, tmpDir, msg, refHex, strings.TrimSpace(sigHex))
}

func (s *Storage) commitStagedInboxMessage(
	key ScopedKey,
	dirKey string,
	tmpDir string,
	stagedMsg *Message,
	incomingRefHex string,
	sigTrimmed string,
) (*Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.signingConfigured {
		_ = os.RemoveAll(tmpDir)
		return nil, ErrSigningNotConfigured
	}

	canon := key.CanonicalString()
	committingPath := filepath.Join(s.committingDir, dirKey)
	targetDir := filepath.Join(s.inboxDir, dirKey)

	checkDuplicateRefLocked := func(expectedRefHex, expectedReceipt string) error {
		if expectedRefHex == "" || !strings.EqualFold(incomingRefHex, expectedRefHex) {
			return ErrConflictingDuplicate
		}
		if expectedReceipt != "" {
			var expRef [32]byte
			raw, err := hex.DecodeString(expectedRefHex)
			if err != nil || len(raw) != 32 {
				return ErrInvalidSignature
			}
			copy(expRef[:], raw)
			if err := VerifyDescriptorReceipt(s.ownPubKey, expRef, expectedReceipt); err != nil {
				return ErrInvalidSignature
			}
		}
		return nil
	}

	// 0. Unresolved durability commit check
	if pendingMsg, isPending := s.pendingCommits[canon]; isPending {
		_ = os.RemoveAll(tmpDir)
		if err := checkDuplicateRefLocked(pendingMsg.DescriptorRef, pendingMsg.AckReceipt); err != nil {
			return nil, err
		}
		return s.finalizePendingCommitLocked(canon)
	}

	// 1. Confirmed duplicate check (applies identically whether inbox directory still exists or was deleted)
	if rec, isAccepted := s.acceptedRecords[canon]; isAccepted {
		_ = os.RemoveAll(tmpDir)
		if err := checkDuplicateRefLocked(rec.DescriptorRef, rec.AckReceipt); err != nil {
			return nil, err
		}
		origAcceptedAt := rec.AcceptedAt.UTC()
		if _, existing, resolveErr := s.resolveInboxScopedLocked(key); resolveErr == nil && existing != nil {
			existing.AcceptedAt = &origAcceptedAt
			if existing.AckReceipt == "" {
				existing.AckReceipt = rec.AckReceipt
			}
			return existing, nil
		}
		stagedMsg.AcceptedAt = &origAcceptedAt
		stagedMsg.AckReceipt = rec.AckReceipt
		return stagedMsg, nil
	}

	// 2. Pre-check existing inbox directory before touching .committing/
	if _, statErr := os.Stat(targetDir); statErr == nil {
		_ = os.RemoveAll(tmpDir)
		existing, readErr := readMessageSnapshot(targetDir)
		if readErr != nil || existing.ScopedKey() != key {
			return nil, ErrStorageCollision
		}
		if err := checkDuplicateRefLocked(existing.DescriptorRef, existing.AckReceipt); err != nil {
			return nil, err
		}
		acceptedAt := time.Now().UTC()
		if existing.AcceptedAt != nil && !existing.AcceptedAt.IsZero() {
			acceptedAt = existing.AcceptedAt.UTC()
		}
		existing.AcceptedAt = &acceptedAt
		candidateRec := AcceptedRecord{
			SenderID:      key.SenderID,
			ReceiverID:    key.ReceiverID,
			ExchangeScope: key.ExchangeScope,
			MessageID:     key.MessageID,
			DescriptorRef: existing.DescriptorRef,
			AcceptedAt:    acceptedAt,
			AckReceipt:    existing.AckReceipt,
		}
		renamedOnDisk, pErr := s.persistAcceptedRecordsWithCandidateLocked(canon, &candidateRec)
		if pErr != nil {
			if renamedOnDisk {
				s.pendingCommits[canon] = existing
				return nil, fmt.Errorf("persisting accepted record: %w: %v", ErrAcceptanceUnknown, pErr)
			}
			return nil, fmt.Errorf("persisting accepted record: %w", pErr)
		}
		s.pendingCommits[canon] = existing
		return s.finalizePendingCommitLocked(canon)
	} else if !os.IsNotExist(statErr) {
		_ = os.RemoveAll(tmpDir)
		return nil, statErr
	}

	if _, statErr := os.Stat(committingPath); statErr == nil {
		existing, readErr := readMessageSnapshot(committingPath)
		if readErr == nil && existing.ScopedKey() != key {
			_ = os.RemoveAll(tmpDir)
			return nil, ErrStorageCollision
		}
		if err := os.RemoveAll(committingPath); err != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, err
		}
	} else if !os.IsNotExist(statErr) {
		_ = os.RemoveAll(tmpDir)
		return nil, statErr
	}

	if err := s.syncDirLocked(s.stagingDir); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}

	// 3. Move staged snapshot into .committing/m-<hash> (invisible to inbox/ consumers)
	if err := os.Rename(tmpDir, committingPath); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	if err := s.syncDirLocked(s.committingDir); err != nil {
		_ = os.RemoveAll(committingPath)
		return nil, err
	}

	// 4. Persist accepted.json and sync dataDir BEFORE exposing inbox/
	acceptedAt := time.Now().UTC()
	if stagedMsg.AcceptedAt != nil && !stagedMsg.AcceptedAt.IsZero() {
		acceptedAt = stagedMsg.AcceptedAt.UTC()
	}
	candidateRec := AcceptedRecord{
		SenderID:      key.SenderID,
		ReceiverID:    key.ReceiverID,
		ExchangeScope: key.ExchangeScope,
		MessageID:     key.MessageID,
		DescriptorRef: incomingRefHex,
		AcceptedAt:    acceptedAt,
		AckReceipt:    stagedMsg.AckReceipt,
	}
	renamedOnDisk, err := s.persistAcceptedRecordsWithCandidateLocked(canon, &candidateRec)
	if err != nil {
		if !renamedOnDisk {
			_ = os.RemoveAll(committingPath)
			_ = s.syncDirLocked(s.committingDir)
			return nil, fmt.Errorf("persisting accepted record: %w", err)
		}
		s.pendingCommits[canon] = stagedMsg
		return nil, fmt.Errorf("syncing accepted index: %w: %v", ErrAcceptanceUnknown, err)
	}

	s.pendingCommits[canon] = stagedMsg
	return s.finalizePendingCommitLocked(canon)
}

func (s *Storage) finalizePendingCommitLocked(canonKey string) (*Message, error) {
	pendingMsg, ok := s.pendingCommits[canonKey]
	if !ok {
		return nil, ErrNotFound
	}

	if err := s.syncDirLocked(s.dataDir); err != nil {
		return nil, fmt.Errorf("syncing accepted index: %w: %v", ErrAcceptanceUnknown, err)
	}

	key := pendingMsg.ScopedKey()
	dirKey := scopedStorageDirKeyUnchecked(key)
	committingPath := filepath.Join(s.committingDir, dirKey)
	targetDir := filepath.Join(s.inboxDir, dirKey)
	if _, statErr := os.Stat(committingPath); statErr == nil {
		if _, dstErr := os.Stat(targetDir); os.IsNotExist(dstErr) {
			if err := os.Rename(committingPath, targetDir); err != nil {
				return nil, fmt.Errorf("moving committed message into inbox: %w: %v", ErrAcceptanceUnknown, err)
			}
		} else if dstErr != nil {
			return nil, fmt.Errorf("checking inbox destination: %w: %v", ErrAcceptanceUnknown, dstErr)
		}
	} else if !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("checking committing snapshot: %w: %v", ErrAcceptanceUnknown, statErr)
	}

	if err := s.syncDirLocked(s.inboxDir); err != nil {
		return nil, fmt.Errorf("syncing inbox directory: %w: %v", ErrAcceptanceUnknown, err)
	}
	_ = s.syncDirLocked(s.committingDir)

	acceptedAt := time.Now().UTC()
	if pendingMsg.AcceptedAt != nil && !pendingMsg.AcceptedAt.IsZero() {
		acceptedAt = pendingMsg.AcceptedAt.UTC()
	}
	pendingMsg.AcceptedAt = &acceptedAt

	s.acceptedRecords[canonKey] = AcceptedRecord{
		SenderID:      key.SenderID,
		ReceiverID:    key.ReceiverID,
		ExchangeScope: key.ExchangeScope,
		MessageID:     key.MessageID,
		DescriptorRef: pendingMsg.DescriptorRef,
		AcceptedAt:    acceptedAt,
		AckReceipt:    pendingMsg.AckReceipt,
	}
	delete(s.pendingCommits, canonKey)
	return pendingMsg, nil
}

// -----------------------------------------------------------------------------
// Persistence & Crash Recovery
// -----------------------------------------------------------------------------

func (s *Storage) loadAcceptedRecords() error {
	_ = os.RemoveAll(s.stagingDir)
	if err := os.MkdirAll(s.stagingDir, 0700); err != nil {
		return err
	}

	needsPersist := false
	loadedIndexFile := false

	data, err := os.ReadFile(s.acceptedFile)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		loadedIndexFile = true
		var mapFormat map[string]AcceptedRecord
		if err := json.Unmarshal(data, &mapFormat); err != nil || mapFormat == nil {
			if err != nil {
				return err
			}
			return errors.New("invalid accepted.json format")
		}
		for canonKey, rec := range mapFormat {
			k := rec.ScopedKey()
			if err := k.Validate(); err != nil || k.CanonicalString() != canonKey {
				return ErrInvalidDescriptor
			}
			if raw, dErr := hex.DecodeString(rec.DescriptorRef); dErr != nil || len(raw) != 32 {
				return ErrInvalidDescriptor
			}
			if rec.AcceptedAt.IsZero() {
				rec.AcceptedAt = time.Now().UTC()
			} else {
				rec.AcceptedAt = rec.AcceptedAt.UTC()
			}
			s.acceptedRecords[canonKey] = rec
		}
	}

	if loadedIndexFile {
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
					needsPersist = true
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
				s.acceptedRecords[canon] = AcceptedRecord{
					SenderID:      key.SenderID,
					ReceiverID:    key.ReceiverID,
					ExchangeScope: key.ExchangeScope,
					MessageID:     key.MessageID,
					DescriptorRef: msg.DescriptorRef,
					AcceptedAt:    acceptedAt,
					AckReceipt:    msg.AckReceipt,
				}
				needsPersist = true
				continue
			}
			if msg.AckReceipt != "" && rec.AckReceipt == "" {
				rec.AckReceipt = msg.AckReceipt
				s.acceptedRecords[canon] = rec
				needsPersist = true
			}
		}
	}

	if needsPersist {
		if _, err := s.persistAcceptedRecordsWithCandidateLocked("", nil); err != nil {
			return err
		}
	}
	return nil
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

func (s *Storage) persistAcceptedRecordsWithCandidateLocked(candidateCanon string, candidate *AcceptedRecord) (bool, error) {
	consolidated := make(map[string]AcceptedRecord, len(s.acceptedRecords)+len(s.pendingCommits)+1)
	for k, rec := range s.acceptedRecords {
		rec.AcceptedAt = rec.AcceptedAt.UTC()
		consolidated[k] = rec
	}
	for k, pending := range s.pendingCommits {
		acceptedAt := time.Now().UTC()
		if pending.AcceptedAt != nil && !pending.AcceptedAt.IsZero() {
			acceptedAt = pending.AcceptedAt.UTC()
		}
		pk := pending.ScopedKey()
		consolidated[k] = AcceptedRecord{
			SenderID:      pk.SenderID,
			ReceiverID:    pk.ReceiverID,
			ExchangeScope: pk.ExchangeScope,
			MessageID:     pk.MessageID,
			DescriptorRef: pending.DescriptorRef,
			AcceptedAt:    acceptedAt,
			AckReceipt:    pending.AckReceipt,
		}
	}
	if candidateCanon != "" && candidate != nil {
		c := *candidate
		c.AcceptedAt = c.AcceptedAt.UTC()
		consolidated[candidateCanon] = c
	}
	return s.writeAtomicJSONWithCommitState(s.acceptedFile, consolidated)
}

func (s *Storage) writeAtomicJSONWithCommitState(targetPath string, v any) (bool, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return false, err
	}

	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	nameSum := sha256.Sum256([]byte(filepath.Base(targetPath)))
	tmpPath := filepath.Join(s.stagingDir, fmt.Sprintf("json-%s-%s", hex.EncodeToString(nameSum[:8]), hex.EncodeToString(nonce[:])))
	if err := writeNewSyncedFile(tmpPath, data); err != nil {
		return false, err
	}
	if err := s.syncDirLocked(s.stagingDir); err != nil {
		_ = os.Remove(tmpPath)
		return false, err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return false, err
	}
	if err := s.syncDirLocked(filepath.Dir(targetPath)); err != nil {
		return true, err
	}
	return true, nil
}

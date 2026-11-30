package umaispool

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// OutcomeCode identifies a stable UMAI refusal or failure reason across peers and sinks.
type OutcomeCode uint8

const (
	OutcomeOK                OutcomeCode = 0
	OutcomeProfileRefused    OutcomeCode = 1
	OutcomePolicyRefused     OutcomeCode = 2
	OutcomeLimitExceeded     OutcomeCode = 3
	OutcomeQuotaUnavailable  OutcomeCode = 4
	OutcomeInvalidData       OutcomeCode = 5
	OutcomeConflict          OutcomeCode = 6
	OutcomeAttemptExpired    OutcomeCode = 7
	OutcomeStorageFailure    OutcomeCode = 8
	OutcomeAcceptanceUnknown OutcomeCode = 9
)

func (c OutcomeCode) String() string {
	switch c {
	case OutcomeOK:
		return "OK"
	case OutcomeProfileRefused:
		return "PROFILE_REFUSED"
	case OutcomePolicyRefused:
		return "POLICY_REFUSED"
	case OutcomeLimitExceeded:
		return "LIMIT_EXCEEDED"
	case OutcomeQuotaUnavailable:
		return "QUOTA_UNAVAILABLE"
	case OutcomeInvalidData:
		return "INVALID_DATA"
	case OutcomeConflict:
		return "CONFLICT"
	case OutcomeAttemptExpired:
		return "ATTEMPT_EXPIRED"
	case OutcomeStorageFailure:
		return "STORAGE_FAILURE"
	case OutcomeAcceptanceUnknown:
		return "ACCEPTANCE_UNKNOWN"
	default:
		return fmt.Sprintf("OUTCOME_%d", uint8(c))
	}
}

// RetryClass classifies whether a refusal is permanent, deferred to another session, or retryable after N seconds.
type RetryClass uint8

const (
	RetryNever        RetryClass = 1
	RetryOtherSession RetryClass = 2
	RetryAfter        RetryClass = 3
)

func (r RetryClass) String() string {
	switch r {
	case RetryNever:
		return "NEVER"
	case RetryOtherSession:
		return "OTHER_SESSION"
	case RetryAfter:
		return "AFTER"
	default:
		return fmt.Sprintf("RETRY_%d", uint8(r))
	}
}

// DefaultRetryClass returns the normative default RetryClass for code.
func DefaultRetryClass(code OutcomeCode) RetryClass {
	switch code {
	case OutcomeQuotaUnavailable, OutcomeAttemptExpired, OutcomeStorageFailure, OutcomeAcceptanceUnknown:
		return RetryAfter
	default:
		return RetryNever
	}
}

// DefaultRefusalRetry returns the normative default (RetryClass, retryAfterSecondsOrNil) for built-in refusals.
// Transient outcomes (attempt busy, quota unavailable, expired attempt, storage/durability faults) default to
// RetryAfter with DefaultTransientRetrySeconds (5 s) so a live session recovers automatically without reconnecting.
func DefaultRefusalRetry(code OutcomeCode) (RetryClass, *uint64) {
	rc := DefaultRetryClass(code)
	if rc == RetryAfter {
		secs := DefaultTransientRetrySeconds
		return RetryAfter, &secs
	}
	return RetryNever, nil
}

var (
	ErrQuotaUnavailable  = errors.New("receiver staging quota or attempt capacity temporarily unavailable")
	ErrAttemptBusy       = errors.New("message transfer attempt is currently owned by another active session")
	ErrAcceptanceUnknown = errors.New("acceptance durability outcome is currently unresolved")
)

// ClassifyOutcome maps internal Go sentinel errors to stable UMAI OutcomeCodes.
func ClassifyOutcome(err error) OutcomeCode {
	if err == nil {
		return OutcomeOK
	}
	switch {
	case errors.Is(err, ErrConflictingDuplicate), errors.Is(err, ErrStorageCollision):
		return OutcomeConflict
	case errors.Is(err, ErrAcceptanceUnknown):
		return OutcomeAcceptanceUnknown
	case errors.Is(err, ErrQuotaUnavailable), errors.Is(err, ErrAttemptBusy):
		return OutcomeQuotaUnavailable
	case errors.Is(err, ErrFileTooLarge), errors.Is(err, ErrDescriptorTooLarge), errors.Is(err, ErrTooManyAttachments):
		return OutcomeLimitExceeded
	case errors.Is(err, ErrInvalidDescriptor),
		errors.Is(err, ErrUnsupportedDescVersion),
		errors.Is(err, ErrInvalidAppData),
		errors.Is(err, ErrDigestMismatch),
		errors.Is(err, ErrLengthMismatch),
		errors.Is(err, ErrInvalidSignature),
		errors.Is(err, ErrMissingPartDigests),
		errors.Is(err, ErrInvalidMediaType),
		errors.Is(err, ErrInvalidPartName),
		errors.Is(err, ErrInvalidID),
		errors.Is(err, ErrTraversal),
		errors.Is(err, ErrDuplicateAttachment):
		return OutcomeInvalidData
	default:
		return OutcomeStorageFailure
	}
}

// TransferLimits specifies the per-endpoint message, chunk, and transient staging budgets.
type TransferLimits struct {
	MaxMessageBytes     uint64 // Logical content bytes L ceiling (<= MaxSafeContentBytes)
	MaxChunkBytes       uint64 // Working chunk content bytes C ceiling (>= 1)
	MaxChunksPerMessage uint64 // Maximum chunks N per message (>= 1; 1 = single-chunk profile)
	MaxInFlightChunks   uint64 // Maximum concurrent in-flight chunks per connection (>= 1)
	MaxActiveAttempts   int    // Maximum simultaneous uncommitted attempts on receiver
	MaxStagingBytes     uint64 // Maximum reserved logical bytes across uncommitted attempts
}

// DefaultTransferLimits returns balanced reference defaults (50 MiB message, 4 MiB chunks, up to 16 chunks).
func DefaultTransferLimits() TransferLimits {
	return TransferLimits{
		MaxMessageBytes:     50 * 1024 * 1024,
		MaxChunkBytes:       4 * 1024 * 1024,
		MaxChunksPerMessage: 16,
		MaxInFlightChunks:   1,
		MaxActiveAttempts:   16,
		MaxStagingBytes:     256 * 1024 * 1024,
	}
}

// Normalize fills unset fields with safe positive defaults and clamps to MaxSafeContentBytes.
func (l TransferLimits) Normalize() TransferLimits {
	def := DefaultTransferLimits()
	if l.MaxMessageBytes == 0 {
		l.MaxMessageBytes = def.MaxMessageBytes
	}
	if l.MaxMessageBytes > MaxSafeContentBytes {
		l.MaxMessageBytes = MaxSafeContentBytes
	}
	if l.MaxChunkBytes == 0 {
		l.MaxChunkBytes = def.MaxChunkBytes
	}
	if l.MaxChunkBytes > MaxSafeContentBytes {
		l.MaxChunkBytes = MaxSafeContentBytes
	}
	if l.MaxChunksPerMessage == 0 {
		l.MaxChunksPerMessage = def.MaxChunksPerMessage
	}
	if l.MaxInFlightChunks == 0 {
		l.MaxInFlightChunks = def.MaxInFlightChunks
	}
	if l.MaxActiveAttempts <= 0 {
		l.MaxActiveAttempts = def.MaxActiveAttempts
	}
	if l.MaxStagingBytes == 0 {
		l.MaxStagingBytes = def.MaxStagingBytes
	}
	return l
}

// AdmissionResult holds either the admitted chunk layout or a typed refusal detail.
type AdmissionResult struct {
	Admitted          bool
	WorkingChunkBytes uint64
	RequiredChunks    uint64
	Outcome           OutcomeCode
	Retry             RetryClass
	LimitName         string
	PermittedValue    *uint64
}

// AdmitTransfer evaluates whether a Descriptor with totalContentBytes L fits within
// both senderLimits and receiverLimits (plus optional appCeiling > 0) BEFORE body transfer.
func AdmitTransfer(totalContentBytes uint64, senderLimits, receiverLimits TransferLimits, appCeiling uint64) AdmissionResult {
	if totalContentBytes > MaxSafeContentBytes {
		capVal := MaxSafeContentBytes
		return AdmissionResult{
			Admitted:       false,
			Outcome:        OutcomeLimitExceeded,
			Retry:          RetryNever,
			LimitName:      "max_message_bytes",
			PermittedValue: &capVal,
		}
	}

	effMaxMsg := minUint64(senderLimits.MaxMessageBytes, receiverLimits.MaxMessageBytes)
	if appCeiling > 0 && appCeiling < effMaxMsg {
		effMaxMsg = appCeiling
	}
	if totalContentBytes > effMaxMsg {
		v := effMaxMsg
		return AdmissionResult{
			Admitted:       false,
			Outcome:        OutcomeLimitExceeded,
			Retry:          RetryNever,
			LimitName:      "max_message_bytes",
			PermittedValue: &v,
		}
	}

	c := minUint64(senderLimits.MaxChunkBytes, receiverLimits.MaxChunkBytes)
	if c == 0 {
		z := uint64(0)
		return AdmissionResult{
			Admitted:       false,
			Outcome:        OutcomeLimitExceeded,
			Retry:          RetryNever,
			LimitName:      "max_chunk_bytes",
			PermittedValue: &z,
		}
	}

	reqChunks := RequiredChunkCount(totalContentBytes, c)
	effMaxChunks := minUint64(senderLimits.MaxChunksPerMessage, receiverLimits.MaxChunksPerMessage)
	if reqChunks > effMaxChunks {
		v := effMaxChunks
		return AdmissionResult{
			Admitted:       false,
			Outcome:        OutcomeLimitExceeded,
			Retry:          RetryNever,
			LimitName:      "max_chunks_per_message",
			PermittedValue: &v,
		}
	}

	return AdmissionResult{
		Admitted:          true,
		WorkingChunkBytes: c,
		RequiredChunks:    reqChunks,
		Outcome:           OutcomeOK,
	}
}

// RequiredChunkCount returns N = 0 for L = 0, otherwise 1 + floor((L - 1) / C).
func RequiredChunkCount(totalContentBytes, chunkSize uint64) uint64 {
	if totalContentBytes == 0 || chunkSize == 0 {
		return 0
	}
	return 1 + (totalContentBytes-1)/chunkSize
}

// ExpectedChunkRange computes the exact logical [offset, length) in [0, totalContentBytes)
// for zero-based chunkIndex under working chunk size C, checking overflow bounds.
func ExpectedChunkRange(totalContentBytes, chunkSize, chunkIndex uint64) (offset uint64, length uint64, err error) {
	n := RequiredChunkCount(totalContentBytes, chunkSize)
	if chunkIndex >= n {
		return 0, 0, fmt.Errorf("%w: chunk index %d out of range [0, %d)", ErrInvalidDescriptor, chunkIndex, n)
	}
	if chunkIndex > MaxSafeContentBytes/chunkSize {
		return 0, 0, fmt.Errorf("%w: chunk offset overflow", ErrInvalidDescriptor)
	}
	offset = chunkIndex * chunkSize
	rem := totalContentBytes - offset
	if rem < chunkSize {
		length = rem
	} else {
		length = chunkSize
	}
	return offset, length, nil
}

func minUint64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

// -----------------------------------------------------------------------------
// Carriage Gates & Typed Decisions
// -----------------------------------------------------------------------------

// OfferFacts carries the UMAI-validated descriptor facts passed to OfferPolicy and AdmissionPolicy.
// It deliberately omits sender wall-clock timestamps; applications that care about creation times
// encode them inside descriptor.appData.
type OfferFacts struct {
	Key        MessageKey
	Ref        [32]byte
	TotalBytes uint64
	Parts      int
}

func clampRetryAfterDuration(d time.Duration) time.Duration {
	const minD = 1 * time.Second
	const maxD = 24 * time.Hour
	if d < minD {
		return minD
	}
	if d > maxD {
		return maxD
	}
	return d
}

func durationToWireRetrySeconds(d time.Duration) uint64 {
	clamped := clampRetryAfterDuration(d)
	secs := uint64((clamped + time.Second - 1) / time.Second)
	if secs < MinRetryAfterSeconds {
		return MinRetryAfterSeconds
	}
	if secs > MaxRetryAfterSeconds {
		return MaxRetryAfterSeconds
	}
	return secs
}

type offerDecisionKind uint8

const (
	offerKindCarry offerDecisionKind = iota
	offerKindNotThisSession
	offerKindRetryAfter
)

// OfferDecision is the sender-side gate decision returned by OfferPolicyFunc.
// Distinct from AdmissionDecision so a sender gate cannot return receiver-only Refuse.
// The zero value is OfferCarry().
type OfferDecision struct {
	kind       offerDecisionKind
	retryAfter time.Duration
}

// OfferCarry instructs the sender to offer the message now.
func OfferCarry() OfferDecision {
	return OfferDecision{kind: offerKindCarry}
}

// OfferNotThisSession skips offering the message for the remainder of this live session;
// other or later sessions may still carry it.
func OfferNotThisSession() OfferDecision {
	return OfferDecision{kind: offerKindNotThisSession}
}

// OfferRetryAfter skips offering the message now and asks OfferPolicy again on this session after d
// (clamped to [1 s, 24 h]).
func OfferRetryAfter(d time.Duration) OfferDecision {
	return OfferDecision{kind: offerKindRetryAfter, retryAfter: clampRetryAfterDuration(d)}
}

type admissionDecisionKind uint8

const (
	admissionKindCarry admissionDecisionKind = iota
	admissionKindNotThisSession
	admissionKindRetryAfter
	admissionKindRefuse
)

// AdmissionDecision is the receiver-side gate decision returned by AdmissionPolicyFunc.
// The zero value is AdmissionCarry().
type AdmissionDecision struct {
	kind       admissionDecisionKind
	retryAfter time.Duration
	outcome    OutcomeCode
}

// AdmissionCarry admits the offered message (subject to negotiated size/staging limits and signature verification).
func AdmissionCarry() AdmissionDecision {
	return AdmissionDecision{kind: admissionKindCarry}
}

// AdmissionNotThisSession sends REFUSE{RetryOtherSession} so the sender skips this message for the
// rest of this live session while allowing other or later sessions to carry it.
func AdmissionNotThisSession() AdmissionDecision {
	return AdmissionDecision{kind: admissionKindNotThisSession}
}

// AdmissionRetryAfter sends REFUSE{RetryAfter, retryAfterSeconds} (clamped to [1 s, 24 h]) without
// keeping receiver-side timer state; the sender re-offers after the deadline and consults both gates afresh.
func AdmissionRetryAfter(d time.Duration) AdmissionDecision {
	return AdmissionDecision{kind: admissionKindRetryAfter, retryAfter: clampRetryAfterDuration(d)}
}

// AdmissionRefuse permanently refuses the offered message with code (defaulting OutcomeOK to OutcomePolicyRefused).
func AdmissionRefuse(code OutcomeCode) AdmissionDecision {
	if code == OutcomeOK {
		code = OutcomePolicyRefused
	}
	return AdmissionDecision{kind: admissionKindRefuse, outcome: code}
}

// OfferPolicyFunc decides on the sender before each OFFER whether to carry a message on this session.
// A nil OfferPolicyFunc means OfferCarry.
type OfferPolicyFunc func(local Principal, peerHelloAppData []byte, f OfferFacts, msgAppData []byte) OfferDecision

// AdmissionPolicyFunc decides on the receiver before issuing GET whether to admit an offered descriptor.
// At OFFER time, peerHelloAppData and msgAppData are authenticated by mTLS 1.3; SIG-V2 is verified at PUT.
// A nil AdmissionPolicyFunc means AdmissionCarry.
type AdmissionPolicyFunc func(local Principal, peerHelloAppData []byte, f OfferFacts, msgAppData []byte) AdmissionDecision

// RefusalEvent reports a peer's or local admission refusal to callers / UI hooks.
type RefusalEvent struct {
	Key               MessageKey
	DescriptorRef     [32]byte
	AttemptID         *[16]byte
	Outcome           OutcomeCode
	Retry             RetryClass
	RetryAfterSeconds *uint64
	LimitName         string
	PermittedValue    *uint64
}

// -----------------------------------------------------------------------------
// Uniform Source & Sink Behavioural Interfaces
// -----------------------------------------------------------------------------

// SourceCapabilities describes replay capabilities of a MessageSource.
type SourceCapabilities struct {
	CanReplayRanges bool
}

// OfferedMessage represents an eligible immutable outbox descriptor returned by MessageSource.
type OfferedMessage struct {
	Key             MessageKey
	Descriptor      Descriptor
	DescriptorBytes []byte
	DescriptorRef   [32]byte
	Signature       string
}

// MessageSource is the behavioural contract for publishing/serving outgoing UMAI messages.
type MessageSource interface {
	SourceCapabilities() SourceCapabilities
	ListEligible(cursor string, maxCount int, maxBytes int) (items []OfferedMessage, nextCursor string, err error)
	StreamRange(key MessageKey, expectedRef [32]byte, offset uint64, length uint64, w io.Writer) error
	Retire(ack AckConfirmation) error
}

// SinkCapabilities describes ordering constraints of a MessageSink.
type SinkCapabilities struct {
	RequiresOrderedRanges bool
}

// CommitResult reports durable acceptance metadata returned by SinkAttempt.Commit().
type CommitResult struct {
	AcceptedAt time.Time
	AckReceipt string
}

// SinkAttempt manages private staging for one admitted transfer attempt [0, L).
type SinkAttempt interface {
	AttemptID() [16]byte
	Descriptor() Descriptor
	DescriptorBytes() []byte
	DescriptorRef() [32]byte
	ChunkSize() uint64
	TotalChunks() uint64
	WriteChunk(chunkIndex uint64, r io.Reader) error
	HasChunk(chunkIndex uint64) bool
	IsComplete() bool
	Commit() (CommitResult, error)
	Abort() error
}

// MessageSink is the uniform receiver contract shared by Storage (filesystem spool) and custom application sinks.
type MessageSink interface {
	SinkCapabilities() SinkCapabilities
	LookupAcceptance(keys []MessageKey) (map[MessageKey]LookupResult, error)
	BeginAttempt(attemptID [16]byte, canonicalDescBytes []byte, chunkSize uint64, sigHex string) (SinkAttempt, error)
}

// -----------------------------------------------------------------------------
// Minimal Custom Application Sink (Ordered Range Sink Without Filesystem Spool)
// -----------------------------------------------------------------------------

// DeliveredPart holds one reconstructed part delivered to a MemorySink consumer.
type DeliveredPart struct {
	DisplayName string
	MediaType   string
	Data        []byte
}

// DeliveredMessage holds a complete committed message in MemorySink.
type DeliveredMessage struct {
	Key           MessageKey
	Descriptor    Descriptor
	DescriptorRef [32]byte
	AcceptedAt    time.Time
	AckReceipt    string
	Principal     DeliveredPart
	Attachments   []DeliveredPart
}

// MemorySinkConfig configures a custom ordered in-memory MessageSink (demonstrating non-spool adoption).
type MemorySinkConfig struct {
	LocalIdentity            string
	PeerIdentity             string
	ReceiptPrivateKey        ed25519.PrivateKey
	PeerPublicKey            ed25519.PublicKey
	AdditionalPeerPublicKeys []ed25519.PublicKey // Optional extra peer public keys during Ed25519 rotation
	MaxActiveAttempts        int
	MaxStagingBytes          uint64
	CommitFaultFn            func(key MessageKey) error // Optional fault-injection hook returning e.g. ErrAcceptanceUnknown
}

func (c MemorySinkConfig) allPeerPublicKeys() []ed25519.PublicKey {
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

// MemorySink implements MessageSink with ordered contiguous range delivery, private staging,
// atomic conditional commit, and durable acceptance history independent of retained message bodies.
type MemorySink struct {
	mu                sync.Mutex
	cfg               MemorySinkConfig
	accepted          map[string]AcceptedRecord
	unresolvedCommits map[string]DeliveredMessage
	messages          map[string]DeliveredMessage
	activeAttempts    int
	reservedBytes     uint64
}

// NewMemorySink constructs a minimal custom MessageSink sharing the exact behavioural contract of Storage.
func NewMemorySink(cfg MemorySinkConfig) *MemorySink {
	if cfg.MaxActiveAttempts <= 0 {
		cfg.MaxActiveAttempts = 16
	}
	if cfg.MaxStagingBytes == 0 {
		cfg.MaxStagingBytes = 256 * 1024 * 1024
	}
	return &MemorySink{
		cfg:               cfg,
		accepted:          make(map[string]AcceptedRecord),
		unresolvedCommits: make(map[string]DeliveredMessage),
		messages:          make(map[string]DeliveredMessage),
	}
}

func (m *MemorySink) SinkCapabilities() SinkCapabilities {
	return SinkCapabilities{RequiresOrderedRanges: true}
}

// SetCommitFaultForTesting sets or clears an optional fault hook invoked during Commit().
func (m *MemorySink) SetCommitFaultForTesting(fn func(key MessageKey) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg.CommitFaultFn = fn
}

// GetMessage retrieves a committed message body if still retained (not deleted by application).
func (m *MemorySink) GetMessage(key MessageKey) (DeliveredMessage, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	msg, ok := m.messages[key.CanonicalString()]
	return msg, ok
}

// DeleteMessageContent discards the stored payload/attachments while keeping acceptance history intact for Rule 5.
func (m *MemorySink) DeleteMessageContent(key MessageKey) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	canon := key.CanonicalString()
	if _, ok := m.messages[canon]; !ok {
		return false
	}
	delete(m.messages, canon)
	return true
}

// AcceptedCount returns the number of durably accepted MessageKeys.
func (m *MemorySink) AcceptedCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.accepted)
}

func (m *MemorySink) LookupAcceptance(keys []MessageKey) (map[MessageKey]LookupResult, error) {
	if len(keys) > MaxBatchIDs {
		return nil, ErrTooManyIDs
	}
	for _, k := range keys {
		if err := k.Validate(); err != nil {
			return nil, err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for _, k := range keys {
		canon := k.CanonicalString()
		if pending, isUnresolved := m.unresolvedCommits[canon]; isUnresolved {
			if m.cfg.CommitFaultFn != nil {
				if err := m.cfg.CommitFaultFn(k); err != nil {
					return nil, err
				}
			}
			m.accepted[canon] = AcceptedRecord{
				SenderID:      k.SenderID,
				ReceiverID:    k.ReceiverID,
				MessageID:     k.MessageID,
				DescriptorRef: hex.EncodeToString(pending.DescriptorRef[:]),
				AcceptedAt:    pending.AcceptedAt,
				AckReceipt:    pending.AckReceipt,
			}
			m.messages[canon] = pending
			delete(m.unresolvedCommits, canon)
		}
	}

	res := make(map[MessageKey]LookupResult, len(keys))
	for _, k := range keys {
		rec, ok := m.accepted[k.CanonicalString()]
		if !ok {
			res[k] = LookupResult{Accepted: false}
			continue
		}
		var ref [32]byte
		if b, err := hex.DecodeString(rec.DescriptorRef); err == nil && len(b) == 32 {
			copy(ref[:], b)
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
	return res, nil
}

func (m *MemorySink) BeginAttempt(attemptID [16]byte, canonicalDescBytes []byte, chunkSize uint64, sigHex string) (SinkAttempt, error) {
	desc, err := DecodeDescriptor(canonicalDescBytes)
	if err != nil {
		return nil, err
	}
	if chunkSize == 0 {
		return nil, ErrInvalidDescriptor
	}
	if !desc.HasAllPartDigests() {
		return nil, ErrMissingPartDigests
	}
	if m.cfg.LocalIdentity != "" && desc.ReceiverID != m.cfg.LocalIdentity {
		return nil, ErrInvalidSignature
	}
	if m.cfg.PeerIdentity != "" && desc.SenderID != m.cfg.PeerIdentity {
		return nil, ErrInvalidSignature
	}
	peerKeys := m.cfg.allPeerPublicKeys()
	if sigHex != "" {
		if len(peerKeys) == 0 {
			return nil, ErrSigningNotConfigured
		}
		if err := VerifyDescriptorAny(peerKeys, desc.SenderID, desc.ReceiverID, canonicalDescBytes, sigHex); err != nil {
			return nil, err
		}
	}

	ref := computeDescriptorRefUnchecked(canonicalDescBytes)

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.activeAttempts >= m.cfg.MaxActiveAttempts || desc.TotalContentBytes > m.cfg.MaxStagingBytes-m.reservedBytes {
		return nil, ErrQuotaUnavailable
	}
	m.activeAttempts++
	m.reservedBytes += desc.TotalContentBytes

	descCopy := make([]byte, len(canonicalDescBytes))
	copy(descCopy, canonicalDescBytes)
	totalChunks := RequiredChunkCount(desc.TotalContentBytes, chunkSize)

	return &memorySinkAttempt{
		sink:        m,
		attemptID:   attemptID,
		desc:        desc,
		descBytes:   descCopy,
		descRef:     ref,
		chunkSize:   chunkSize,
		totalChunks: totalChunks,
		buf:         make([]byte, desc.TotalContentBytes),
		received:    make([]bool, totalChunks),
	}, nil
}

type memorySinkAttempt struct {
	mu           sync.Mutex
	sink         *MemorySink
	attemptID    [16]byte
	desc         Descriptor
	descBytes    []byte
	descRef      [32]byte
	chunkSize    uint64
	totalChunks  uint64
	nextExpected uint64
	buf          []byte
	received     []bool
	released     bool
}

func (a *memorySinkAttempt) AttemptID() [16]byte     { return a.attemptID }
func (a *memorySinkAttempt) Descriptor() Descriptor  { return a.desc }
func (a *memorySinkAttempt) DescriptorBytes() []byte { return a.descBytes }
func (a *memorySinkAttempt) DescriptorRef() [32]byte { return a.descRef }
func (a *memorySinkAttempt) ChunkSize() uint64       { return a.chunkSize }
func (a *memorySinkAttempt) TotalChunks() uint64     { return a.totalChunks }

func (a *memorySinkAttempt) WriteChunk(chunkIndex uint64, r io.Reader) error {
	offset, wantLen, err := ExpectedChunkRange(a.desc.TotalContentBytes, a.chunkSize, chunkIndex)
	if err != nil {
		return err
	}

	tmp := make([]byte, wantLen)
	n, readErr := io.ReadFull(r, tmp)
	if readErr != nil {
		if errors.Is(readErr, io.EOF) && wantLen > 0 {
			return io.ErrUnexpectedEOF
		}
		if uint64(n) != wantLen {
			return readErr
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.released {
		return errors.New("attempt already closed")
	}
	if a.received[chunkIndex] {
		if !bytes.Equal(a.buf[offset:offset+wantLen], tmp) {
			return ErrConflictingDuplicate
		}
		return nil
	}
	if chunkIndex != a.nextExpected {
		return fmt.Errorf("%w: ordered sink expected chunk %d, got %d", ErrInvalidDescriptor, a.nextExpected, chunkIndex)
	}
	copy(a.buf[offset:offset+wantLen], tmp)
	a.received[chunkIndex] = true
	a.nextExpected++
	return nil
}

func (a *memorySinkAttempt) HasChunk(chunkIndex uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if chunkIndex >= uint64(len(a.received)) {
		return false
	}
	return a.received[chunkIndex]
}

func (a *memorySinkAttempt) IsComplete() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, ok := range a.received {
		if !ok {
			return false
		}
	}
	return true
}

func (a *memorySinkAttempt) releaseQuotaOnce() {
	if a.released {
		return
	}
	a.released = true
	a.sink.mu.Lock()
	if a.sink.activeAttempts > 0 {
		a.sink.activeAttempts--
	}
	if a.sink.reservedBytes >= a.desc.TotalContentBytes {
		a.sink.reservedBytes -= a.desc.TotalContentBytes
	} else {
		a.sink.reservedBytes = 0
	}
	a.sink.mu.Unlock()
}

func (a *memorySinkAttempt) Commit() (CommitResult, error) {
	a.mu.Lock()
	if a.released {
		a.mu.Unlock()
		return CommitResult{}, errors.New("attempt already closed")
	}
	for i, ok := range a.received {
		if !ok {
			a.mu.Unlock()
			return CommitResult{}, fmt.Errorf("%w: missing chunk %d", ErrLengthMismatch, i)
		}
	}

	// Split contiguous [0, L) across parts and verify supplied SHA-256 digests in logical order.
	var pos uint64
	var prinPart DeliveredPart
	atts := make([]DeliveredPart, 0, len(a.desc.Parts)-1)
	for i, p := range a.desc.Parts {
		slice := make([]byte, p.ByteLength)
		copy(slice, a.buf[pos:pos+p.ByteLength])
		pos += p.ByteLength
		if p.SHA256 != nil {
			sum := sha256.Sum256(slice)
			if sum != *p.SHA256 {
				a.mu.Unlock()
				_ = a.Abort()
				return CommitResult{}, ErrDigestMismatch
			}
		}
		dp := DeliveredPart{Data: slice}
		if p.DisplayName != nil {
			dp.DisplayName = *p.DisplayName
		}
		if p.MediaType != nil {
			dp.MediaType = *p.MediaType
		}
		if i == 0 {
			prinPart = dp
		} else {
			atts = append(atts, dp)
		}
	}
	a.mu.Unlock()
	defer a.releaseQuotaOnce()

	key := a.desc.MessageKey()
	canon := key.CanonicalString()
	refHex := hex.EncodeToString(a.descRef[:])

	a.sink.mu.Lock()
	defer a.sink.mu.Unlock()

	if existing, ok := a.sink.accepted[canon]; ok {
		if !bytes.EqualFold([]byte(existing.DescriptorRef), []byte(refHex)) {
			return CommitResult{}, ErrConflictingDuplicate
		}
		return CommitResult{
			AcceptedAt: existing.AcceptedAt,
			AckReceipt: existing.AckReceipt,
		}, nil
	}
	if pending, ok := a.sink.unresolvedCommits[canon]; ok {
		if pending.DescriptorRef != a.descRef {
			return CommitResult{}, ErrConflictingDuplicate
		}
		if a.sink.cfg.CommitFaultFn != nil {
			if err := a.sink.cfg.CommitFaultFn(key); err != nil {
				return CommitResult{}, err
			}
		}
		a.sink.accepted[canon] = AcceptedRecord{
			SenderID:      key.SenderID,
			ReceiverID:    key.ReceiverID,
			MessageID:     key.MessageID,
			DescriptorRef: refHex,
			AcceptedAt:    pending.AcceptedAt,
			AckReceipt:    pending.AckReceipt,
		}
		a.sink.messages[canon] = pending
		delete(a.sink.unresolvedCommits, canon)
		return CommitResult{AcceptedAt: pending.AcceptedAt, AckReceipt: pending.AckReceipt}, nil
	}

	receipt := ""
	if len(a.sink.cfg.ReceiptPrivateKey) == ed25519.PrivateKeySize {
		var err error
		receipt, err = SignDescriptorReceipt(a.sink.cfg.ReceiptPrivateKey, a.descRef)
		if err != nil {
			return CommitResult{}, err
		}
	}
	now := time.Now().UTC()
	delivered := DeliveredMessage{
		Key:           key,
		Descriptor:    a.desc,
		DescriptorRef: a.descRef,
		AcceptedAt:    now,
		AckReceipt:    receipt,
		Principal:     prinPart,
		Attachments:   atts,
	}

	if a.sink.cfg.CommitFaultFn != nil {
		if err := a.sink.cfg.CommitFaultFn(key); err != nil {
			if errors.Is(err, ErrAcceptanceUnknown) {
				a.sink.unresolvedCommits[canon] = delivered
			}
			return CommitResult{}, err
		}
	}

	a.sink.accepted[canon] = AcceptedRecord{
		SenderID:      key.SenderID,
		ReceiverID:    key.ReceiverID,
		MessageID:     key.MessageID,
		DescriptorRef: refHex,
		AcceptedAt:    now,
		AckReceipt:    receipt,
	}
	a.sink.messages[canon] = delivered
	return CommitResult{AcceptedAt: now, AckReceipt: receipt}, nil
}

func (a *memorySinkAttempt) Abort() error {
	a.mu.Lock()
	a.buf = nil
	a.mu.Unlock()
	a.releaseQuotaOnce()
	return nil
}

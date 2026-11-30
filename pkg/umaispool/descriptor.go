package umaispool

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// DescriptorVersionV1 is the leading version integer in UMAI 0.2 descriptors.
	DescriptorVersionV1 uint64 = 1

	// BrowserWireVersionV2 is the incompatible wire discriminator for UMAI 0.2 browser frames.
	BrowserWireVersionV2 = 2

	// SpoolFormatVersionV2 identifies version 2 of the filesystem spool layout (format.json).
	SpoolFormatVersionV2 = 2

	// MaxDescriptorBytes bounds the total encoded CBOR descriptor length before decoding.
	MaxDescriptorBytes = 64 * 1024

	// MaxSafeContentBytes (2^53 - 1) bounds part and total content lengths to integers
	// exactly representable across Go int64, SQL BIGINT, and IEEE-754 double bindings.
	MaxSafeContentBytes uint64 = (1 << 53) - 1

	// MaxIdentityBytes bounds senderID and receiverID UTF-8 byte lengths.
	MaxIdentityBytes = 256

	// MaxMessageIDBytes bounds messageID ASCII byte length.
	MaxMessageIDBytes = 128

	// MaxPartNameBytes bounds part displayName UTF-8 byte length.
	MaxPartNameBytes = 255

	// MaxAppDataBytes bounds opaque application data in HELLO and Descriptor (0..256 bytes).
	MaxAppDataBytes = 256

	// MaxPartsPerMessage is 1 mandatory principal part + MaxAttachmentsPerMessage (50).
	MaxPartsPerMessage = 1 + MaxAttachmentsPerMessage
)

const descriptorDomainPrefix = "UMAI descriptor 1\x00"

var (
	ErrMissingPayload         = errors.New("missing principal payload source (use EmptyPayload(), BytesPayload(), ReaderPayload(), or JSONPayload())")
	ErrInvalidDescriptor      = errors.New("invalid or non-canonical UMAI descriptor")
	ErrUnsupportedDescVersion = errors.New("unsupported descriptor version")
	ErrDescriptorTooLarge     = errors.New("descriptor exceeds maximum allowed byte length")
	ErrInvalidAppData         = errors.New("application data exceeds 256 bytes")
	ErrInvalidPartName        = errors.New("invalid part display name")
	ErrDigestMismatch         = errors.New("part content SHA-256 digest mismatch")
	ErrLengthMismatch         = errors.New("part content byte length mismatch")
	ErrMissingPartDigests     = errors.New("standalone signature requires 32-byte SHA-256 digests on every part")
	ErrLegacyStoreFormat      = errors.New("legacy or unversioned UMAI 0.1 spool directory detected; use a fresh directory or migrate explicitly")
	ErrUnsupportedStoreFormat = errors.New("unsupported or unrecognized UMAI spool directory format")
)

// ValidateAppData checks that opaque application data does not exceed MaxAppDataBytes (256 bytes).
func ValidateAppData(b []byte) error {
	if len(b) > MaxAppDataBytes {
		return ErrInvalidAppData
	}
	return nil
}

func cloneAppData(b []byte) []byte {
	if len(b) == 0 {
		return []byte{}
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp
}

// MessageKey uniquely identifies a logical UMAI message across sender, receiver, and message ID.
type MessageKey struct {
	SenderID   string `json:"sender_id"`
	ReceiverID string `json:"receiver_id"`
	MessageID  string `json:"message_id"`
}

// Validate checks all three components of k against the normative UMAI 0.2 identifier rules.
func (k MessageKey) Validate() error {
	if err := ValidateEndpointIdentity(k.SenderID); err != nil {
		return err
	}
	if err := ValidateEndpointIdentity(k.ReceiverID); err != nil {
		return err
	}
	if k.SenderID == k.ReceiverID {
		return ErrInvalidIdentity
	}
	cleanID, err := SanitizeID(k.MessageID)
	if err != nil || cleanID != k.MessageID {
		return ErrInvalidID
	}
	return nil
}

// CanonicalString returns an injective, collision-free string representation of k suitable for map keys and JSON ledgers.
func (k MessageKey) CanonicalString() string {
	return fmt.Sprintf("%d:%s|%d:%s|%s",
		len(k.SenderID), k.SenderID,
		len(k.ReceiverID), k.ReceiverID,
		k.MessageID,
	)
}

// MessageStorageDirKey computes the collision-resistant directory name ("m-<sha256_hex>") for a validated MessageKey.
func MessageStorageDirKey(k MessageKey) (string, error) {
	if err := k.Validate(); err != nil {
		return "", err
	}
	return messageStorageDirKeyUnchecked(k), nil
}

func messageStorageDirKeyUnchecked(k MessageKey) string {
	h := sha256.New()
	h.Write([]byte("UMAI-SPOOL-KEY-V2\x00"))
	var lenBuf [4]byte
	for _, s := range []string{k.SenderID, k.ReceiverID, k.MessageID} {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
		h.Write(lenBuf[:])
		h.Write([]byte(s))
	}
	return "m-" + hex.EncodeToString(h.Sum(nil))
}

// PartDescriptor represents one entry in descriptor.parts ([byteLength, displayNameOrNull, mediaTypeOrNull, sha256BytesOrNull]).
type PartDescriptor struct {
	ByteLength  uint64    `json:"byte_length"`
	DisplayName *string   `json:"display_name"`           // Optional for parts[0] (principal); required non-empty for parts[1..]
	MediaType   *string   `json:"media_type"`             // Optional lowercase parameterless type/subtype
	SHA256      *[32]byte `json:"sha256_bytes,omitempty"` // Optional 32-byte SHA-256 digest
}

// Descriptor represents the logical UMAI 0.2 message descriptor:
//
//	[1, senderID, receiverID, messageID, totalContentBytes, parts, appData]
type Descriptor struct {
	Version           uint64           `json:"version"`
	SenderID          string           `json:"sender_id"`
	ReceiverID        string           `json:"receiver_id"`
	MessageID         string           `json:"message_id"`
	TotalContentBytes uint64           `json:"total_content_bytes"`
	Parts             []PartDescriptor `json:"parts"`
	AppData           []byte           `json:"app_data,omitempty"` // Opaque 0..256 bytes, encoded as CBOR bstr
}

// MessageKey returns the 3-tuple logical message identity of d.
func (d Descriptor) MessageKey() MessageKey {
	return MessageKey{
		SenderID:   d.SenderID,
		ReceiverID: d.ReceiverID,
		MessageID:  d.MessageID,
	}
}

// HasAllPartDigests reports whether every part in d carries a 32-byte SHA-256 digest.
func (d Descriptor) HasAllPartDigests() bool {
	if len(d.Parts) == 0 {
		return false
	}
	for i := range d.Parts {
		if d.Parts[i].SHA256 == nil {
			return false
		}
	}
	return true
}

// Validate enforces all normative UMAI 0.2 descriptor bounds, canonical media-type formatting,
// duplicate-attachment-name rejection, appData size bounds, and checked totalContentBytes arithmetic.
func (d Descriptor) Validate() error {
	if d.Version != DescriptorVersionV1 {
		return fmt.Errorf("%w: got %d", ErrUnsupportedDescVersion, d.Version)
	}
	if err := d.MessageKey().Validate(); err != nil {
		return err
	}
	if err := ValidateAppData(d.AppData); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidDescriptor, err)
	}
	if d.TotalContentBytes > MaxSafeContentBytes {
		return fmt.Errorf("%w: totalContentBytes exceeds MaxSafeContentBytes", ErrInvalidDescriptor)
	}
	if len(d.Parts) == 0 || len(d.Parts) > MaxPartsPerMessage {
		if len(d.Parts) > MaxPartsPerMessage {
			return ErrTooManyAttachments
		}
		return fmt.Errorf("%w: parts must contain principal and at most %d attachments", ErrInvalidDescriptor, MaxAttachmentsPerMessage)
	}

	var sum uint64
	seenAttNames := make(map[string]struct{}, len(d.Parts)-1)
	for i, p := range d.Parts {
		if p.ByteLength > MaxSafeContentBytes {
			return fmt.Errorf("%w: part %d byteLength exceeds MaxSafeContentBytes", ErrInvalidDescriptor, i)
		}
		if p.ByteLength > MaxSafeContentBytes-sum {
			return fmt.Errorf("%w: total content byte sum overflows MaxSafeContentBytes", ErrInvalidDescriptor)
		}
		sum += p.ByteLength

		if i == 0 {
			if p.DisplayName != nil {
				if err := ValidatePartDisplayName(*p.DisplayName); err != nil {
					return err
				}
			}
		} else {
			if p.DisplayName == nil {
				return fmt.Errorf("%w: attachment part %d requires non-null displayName", ErrInvalidPartName, i)
			}
			if err := ValidatePartDisplayName(*p.DisplayName); err != nil {
				return err
			}
			if _, dup := seenAttNames[*p.DisplayName]; dup {
				return fmt.Errorf("%w: %s", ErrDuplicateAttachment, *p.DisplayName)
			}
			seenAttNames[*p.DisplayName] = struct{}{}
		}

		if p.MediaType != nil {
			if !isCanonicalWireMediaType(*p.MediaType) {
				return fmt.Errorf("%w: non-canonical wire media_type %q", ErrInvalidMediaType, *p.MediaType)
			}
		}
	}

	if sum != d.TotalContentBytes {
		return fmt.Errorf("%w: totalContentBytes (%d) != sum of parts (%d)", ErrInvalidDescriptor, d.TotalContentBytes, sum)
	}
	return nil
}

// ValidateEndpointIdentity validates senderID or receiverID (1..256 UTF-8 bytes, no control chars or outer ASCII whitespace).
func ValidateEndpointIdentity(id string) error {
	if id == "" {
		return ErrMissingIdentity
	}
	if len(id) > MaxIdentityBytes || !utf8.ValidString(id) || hasOuterASCIIWhitespace(id) || hasASCIIControl(id) {
		return ErrInvalidIdentity
	}
	return nil
}

// ValidatePartDisplayName validates an attachment or principal display name (1..255 UTF-8 bytes,
// no '/' or '\\', no C0/C1/DEL control chars, no Unicode format/Bidi override characters,
// not "." or "..", and no ".." sequence).
// Unlike SanitizeFilename, it never strips path prefixes silently and compares exact UTF-8 bytes.
func ValidatePartDisplayName(name string) error {
	if name == "" || len(name) > MaxPartNameBytes || !utf8.ValidString(name) {
		return ErrInvalidPartName
	}
	if name == "." || name == ".." || name == ".DS_Store" || strings.Contains(name, "..") {
		return ErrTraversal
	}
	for _, r := range name {
		if r <= 0x1f || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == '/' || r == '\\' || unicode.Is(unicode.Cf, r) {
			return ErrTraversal
		}
	}
	return nil
}

func hasOuterASCIIWhitespace(s string) bool {
	if len(s) == 0 {
		return false
	}
	first := s[0]
	last := s[len(s)-1]
	isWS := func(b byte) bool {
		return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f'
	}
	return isWS(first) || isWS(last)
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x1f || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func isCanonicalWireMediaType(mt string) bool {
	if mt == "" || len(mt) > MaxMediaTypeLen {
		return false
	}
	norm, err := ValidateMediaType(mt)
	if err != nil {
		return false
	}
	return norm == mt
}

// EncodeDescriptor encodes d using RFC 8949 §4.2.1 Core Deterministic CBOR.
func EncodeDescriptor(d Descriptor) ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	buf.Grow(128 + len(d.Parts)*64 + len(d.AppData))

	writeCBORHeader(&buf, 4, 7) // 7-element descriptor array: [version, senderID, receiverID, messageID, totalContentBytes, parts, appData]
	writeCBORHeader(&buf, 0, d.Version)
	writeCBORText(&buf, d.SenderID)
	writeCBORText(&buf, d.ReceiverID)
	writeCBORText(&buf, d.MessageID)
	writeCBORHeader(&buf, 0, d.TotalContentBytes)

	writeCBORHeader(&buf, 4, uint64(len(d.Parts)))
	for _, p := range d.Parts {
		writeCBORHeader(&buf, 4, 4) // 4-element part array
		writeCBORHeader(&buf, 0, p.ByteLength)
		if p.DisplayName == nil {
			buf.WriteByte(0xf6)
		} else {
			writeCBORText(&buf, *p.DisplayName)
		}
		if p.MediaType == nil {
			buf.WriteByte(0xf6)
		} else {
			writeCBORText(&buf, *p.MediaType)
		}
		if p.SHA256 == nil {
			buf.WriteByte(0xf6)
		} else {
			writeCBORBytes(&buf, p.SHA256[:])
		}
	}

	writeCBORBytes(&buf, d.AppData)

	encoded := buf.Bytes()
	if len(encoded) > MaxDescriptorBytes {
		return nil, ErrDescriptorTooLarge
	}
	return encoded, nil
}

// DecodeDescriptor decodes and strictly validates canonical CBOR descriptor bytes,
// rejecting overlong integers, indefinite lengths, unexpected CBOR types, invalid UTF-8,
// non-canonical media types, out-of-range fields, and trailing bytes.
func DecodeDescriptor(data []byte) (Descriptor, error) {
	if len(data) == 0 {
		return Descriptor{}, fmt.Errorf("%w: empty input", ErrInvalidDescriptor)
	}
	if len(data) > MaxDescriptorBytes {
		return Descriptor{}, ErrDescriptorTooLarge
	}

	dec := cborDecoder{data: data}
	arrLen, err := dec.readArrayLen()
	if err != nil || arrLen != 7 {
		return Descriptor{}, fmt.Errorf("%w: expected 7-element descriptor array", ErrInvalidDescriptor)
	}

	ver, err := dec.readUint()
	if err != nil {
		return Descriptor{}, err
	}
	if ver != DescriptorVersionV1 {
		return Descriptor{}, fmt.Errorf("%w: got %d", ErrUnsupportedDescVersion, ver)
	}

	senderID, err := dec.readText(MaxIdentityBytes)
	if err != nil {
		return Descriptor{}, err
	}
	receiverID, err := dec.readText(MaxIdentityBytes)
	if err != nil {
		return Descriptor{}, err
	}
	msgID, err := dec.readText(MaxMessageIDBytes)
	if err != nil {
		return Descriptor{}, err
	}
	totalBytes, err := dec.readUint()
	if err != nil {
		return Descriptor{}, err
	}

	partsLen, err := dec.readArrayLen()
	if err != nil {
		return Descriptor{}, err
	}
	if partsLen == 0 || partsLen > MaxPartsPerMessage {
		if partsLen > MaxPartsPerMessage {
			return Descriptor{}, ErrTooManyAttachments
		}
		return Descriptor{}, fmt.Errorf("%w: invalid parts length %d", ErrInvalidDescriptor, partsLen)
	}

	parts := make([]PartDescriptor, int(partsLen))
	for i := 0; i < int(partsLen); i++ {
		pArrLen, err := dec.readArrayLen()
		if err != nil || pArrLen != 4 {
			return Descriptor{}, fmt.Errorf("%w: part %d must be a 4-element array", ErrInvalidDescriptor, i)
		}
		byteLen, err := dec.readUint()
		if err != nil {
			return Descriptor{}, err
		}
		dispName, err := dec.readNullableText(MaxPartNameBytes)
		if err != nil {
			return Descriptor{}, err
		}
		mediaType, err := dec.readNullableText(MaxMediaTypeLen)
		if err != nil {
			return Descriptor{}, err
		}
		shaBytes, err := dec.readNullableSHA256()
		if err != nil {
			return Descriptor{}, err
		}
		parts[i] = PartDescriptor{
			ByteLength:  byteLen,
			DisplayName: dispName,
			MediaType:   mediaType,
			SHA256:      shaBytes,
		}
	}

	appData, err := dec.readAppData()
	if err != nil {
		return Descriptor{}, err
	}

	if dec.off != len(dec.data) {
		return Descriptor{}, fmt.Errorf("%w: %d trailing byte(s)", ErrInvalidDescriptor, len(dec.data)-dec.off)
	}

	desc := Descriptor{
		Version:           ver,
		SenderID:          senderID,
		ReceiverID:        receiverID,
		MessageID:         msgID,
		TotalContentBytes: totalBytes,
		Parts:             parts,
		AppData:           appData,
	}
	if err := desc.Validate(); err != nil {
		return Descriptor{}, err
	}
	return desc, nil
}

// ComputeDescriptorRef computes SHA-256("UMAI descriptor 1\x00" || canonical_descriptor_bytes)
// after verifying that canonicalDescBytes is a valid canonical Descriptor encoding.
func ComputeDescriptorRef(canonicalDescBytes []byte) ([32]byte, error) {
	if _, err := DecodeDescriptor(canonicalDescBytes); err != nil {
		return [32]byte{}, err
	}
	return computeDescriptorRefUnchecked(canonicalDescBytes), nil
}

func computeDescriptorRefUnchecked(canonicalDescBytes []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(descriptorDomainPrefix))
	h.Write(canonicalDescBytes)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func writeCBORHeader(buf *bytes.Buffer, major byte, val uint64) {
	prefix := major << 5
	switch {
	case val < 24:
		buf.WriteByte(prefix | byte(val))
	case val <= 0xff:
		buf.WriteByte(prefix | 24)
		buf.WriteByte(byte(val))
	case val <= 0xffff:
		buf.WriteByte(prefix | 25)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(val))
		buf.Write(b[:])
	case val <= 0xffffffff:
		buf.WriteByte(prefix | 26)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(val))
		buf.Write(b[:])
	default:
		buf.WriteByte(prefix | 27)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], val)
		buf.Write(b[:])
	}
}

func writeCBORText(buf *bytes.Buffer, s string) {
	writeCBORHeader(buf, 3, uint64(len(s)))
	buf.WriteString(s)
}

func writeCBORBytes(buf *bytes.Buffer, b []byte) {
	writeCBORHeader(buf, 2, uint64(len(b)))
	buf.Write(b)
}

type cborDecoder struct {
	data []byte
	off  int
}

func (c *cborDecoder) readHeader() (byte, uint64, error) {
	if c.off >= len(c.data) {
		return 0, 0, fmt.Errorf("%w: unexpected EOF", ErrInvalidDescriptor)
	}
	ib := c.data[c.off]
	c.off++
	major := ib >> 5
	ai := ib & 0x1f

	switch {
	case ai < 24:
		return major, uint64(ai), nil
	case ai == 24:
		if c.off+1 > len(c.data) {
			return 0, 0, fmt.Errorf("%w: truncated 1-byte argument", ErrInvalidDescriptor)
		}
		v := uint64(c.data[c.off])
		c.off++
		if v < 24 {
			return 0, 0, fmt.Errorf("%w: non-canonical 1-byte integer encoding", ErrInvalidDescriptor)
		}
		return major, v, nil
	case ai == 25:
		if c.off+2 > len(c.data) {
			return 0, 0, fmt.Errorf("%w: truncated 2-byte argument", ErrInvalidDescriptor)
		}
		v := uint64(binary.BigEndian.Uint16(c.data[c.off : c.off+2]))
		c.off += 2
		if v <= 0xff {
			return 0, 0, fmt.Errorf("%w: non-canonical 2-byte integer encoding", ErrInvalidDescriptor)
		}
		return major, v, nil
	case ai == 26:
		if c.off+4 > len(c.data) {
			return 0, 0, fmt.Errorf("%w: truncated 4-byte argument", ErrInvalidDescriptor)
		}
		v := uint64(binary.BigEndian.Uint32(c.data[c.off : c.off+4]))
		c.off += 4
		if v <= 0xffff {
			return 0, 0, fmt.Errorf("%w: non-canonical 4-byte integer encoding", ErrInvalidDescriptor)
		}
		return major, v, nil
	case ai == 27:
		if c.off+8 > len(c.data) {
			return 0, 0, fmt.Errorf("%w: truncated 8-byte argument", ErrInvalidDescriptor)
		}
		v := binary.BigEndian.Uint64(c.data[c.off : c.off+8])
		c.off += 8
		if v <= 0xffffffff {
			return 0, 0, fmt.Errorf("%w: non-canonical 8-byte integer encoding", ErrInvalidDescriptor)
		}
		return major, v, nil
	default:
		return 0, 0, fmt.Errorf("%w: indefinite or reserved CBOR additional info %d", ErrInvalidDescriptor, ai)
	}
}

func (c *cborDecoder) readUint() (uint64, error) {
	major, val, err := c.readHeader()
	if err != nil {
		return 0, err
	}
	if major != 0 {
		return 0, fmt.Errorf("%w: expected unsigned int (major 0), got major %d", ErrInvalidDescriptor, major)
	}
	return val, nil
}

func (c *cborDecoder) readArrayLen() (uint64, error) {
	major, val, err := c.readHeader()
	if err != nil {
		return 0, err
	}
	if major != 4 {
		return 0, fmt.Errorf("%w: expected array (major 4), got major %d", ErrInvalidDescriptor, major)
	}
	return val, nil
}

func (c *cborDecoder) readText(maxLen int) (string, error) {
	major, n, err := c.readHeader()
	if err != nil {
		return "", err
	}
	if major != 3 {
		return "", fmt.Errorf("%w: expected text string (major 3), got major %d", ErrInvalidDescriptor, major)
	}
	if n > uint64(maxLen) || n > uint64(len(c.data)-c.off) {
		return "", fmt.Errorf("%w: text string exceeds bound (%d > %d)", ErrInvalidDescriptor, n, maxLen)
	}
	raw := c.data[c.off : c.off+int(n)]
	c.off += int(n)
	if !utf8.Valid(raw) {
		return "", fmt.Errorf("%w: invalid UTF-8 in text string", ErrInvalidDescriptor)
	}
	return string(raw), nil
}

func (c *cborDecoder) readNullableText(maxLen int) (*string, error) {
	if c.off >= len(c.data) {
		return nil, fmt.Errorf("%w: unexpected EOF", ErrInvalidDescriptor)
	}
	if c.data[c.off] == 0xf6 {
		c.off++
		return nil, nil
	}
	s, err := c.readText(maxLen)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func (c *cborDecoder) readNullableSHA256() (*[32]byte, error) {
	if c.off >= len(c.data) {
		return nil, fmt.Errorf("%w: unexpected EOF", ErrInvalidDescriptor)
	}
	if c.data[c.off] == 0xf6 {
		c.off++
		return nil, nil
	}
	major, n, err := c.readHeader()
	if err != nil {
		return nil, err
	}
	if major != 2 {
		return nil, fmt.Errorf("%w: expected byte string (major 2) for sha256, got major %d", ErrInvalidDescriptor, major)
	}
	if n != 32 || c.off+32 > len(c.data) {
		return nil, fmt.Errorf("%w: sha256 byte string must be 32 bytes, got %d", ErrInvalidDescriptor, n)
	}
	var sum [32]byte
	copy(sum[:], c.data[c.off:c.off+32])
	c.off += 32
	return &sum, nil
}

// readAppData reads a CBOR byte string of 0..MaxAppDataBytes (256), validating the length bound BEFORE allocation.
func (c *cborDecoder) readAppData() ([]byte, error) {
	major, n, err := c.readHeader()
	if err != nil {
		return nil, err
	}
	if major != 2 {
		return nil, fmt.Errorf("%w: expected byte string (major 2) for appData, got major %d", ErrInvalidDescriptor, major)
	}
	if n > MaxAppDataBytes {
		return nil, fmt.Errorf("%w: %w (%d > %d)", ErrInvalidDescriptor, ErrInvalidAppData, n, MaxAppDataBytes)
	}
	if n > uint64(len(c.data)-c.off) {
		return nil, fmt.Errorf("%w: truncated appData byte string", ErrInvalidDescriptor)
	}
	if n == 0 {
		return []byte{}, nil
	}
	out := make([]byte, int(n))
	copy(out, c.data[c.off:c.off+int(n)])
	c.off += int(n)
	return out, nil
}

// -----------------------------------------------------------------------------
// Explicit Principal Payload Sources & Independent JSON Edge Helper
// -----------------------------------------------------------------------------

// PayloadSource supplies the mandatory principal payload (part 0) of a UMAI message.
// A zero-value PayloadSource is unconfigured and fails closed with ErrMissingPayload.
type PayloadSource struct {
	configured  bool
	reader      io.Reader
	displayName string
	mediaType   string
}

// EmptyPayload explicitly constructs a 0-byte principal payload source.
func EmptyPayload() PayloadSource {
	return PayloadSource{
		configured: true,
		reader:     bytes.NewReader(nil),
	}
}

// BytesPayload explicitly constructs a principal payload source from raw bytes
// (a nil or empty byte slice produces a valid 0-byte principal).
func BytesPayload(b []byte) PayloadSource {
	return PayloadSource{
		configured: true,
		reader:     bytes.NewReader(b),
	}
}

// ReaderPayload explicitly constructs a streamed principal payload source from r.
// Passing a nil io.Reader produces an invalid source that fails with ErrMissingPayload.
func ReaderPayload(r io.Reader) PayloadSource {
	return PayloadSource{
		configured: r != nil,
		reader:     r,
	}
}

// WithMediaType attaches an optional parameterless media_type declaration to the principal part.
func (p PayloadSource) WithMediaType(mediaType string) PayloadSource {
	p.mediaType = mediaType
	return p
}

// WithDisplayName attaches an optional display name to the principal part.
func (p PayloadSource) WithDisplayName(name string) PayloadSource {
	p.displayName = name
	return p
}

// IsConfigured reports whether an explicit principal payload source was provided.
func (p PayloadSource) IsConfigured() bool {
	return p.configured && p.reader != nil
}

// MarshalJSONBytes is an independent application-edge convenience helper that serializes v
// to UTF-8 JSON bytes once (without HTML escaping or trailing newline), rejecting invalid UTF-8
// Go strings before encoding so invalid bytes are never silently coerced to U+FFFD.
func MarshalJSONBytes(v any) ([]byte, error) {
	if err := checkValidUTF8Value(reflect.ValueOf(v), make(map[uintptr]bool)); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	if !utf8.Valid(out) {
		return nil, errors.New("serialized JSON contains invalid UTF-8")
	}
	return out, nil
}

// JSONPayload serializes v once via MarshalJSONBytes and returns an explicit PayloadSource
// with media_type "application/json".
func JSONPayload(v any) (PayloadSource, error) {
	raw, err := MarshalJSONBytes(v)
	if err != nil {
		return PayloadSource{}, err
	}
	return BytesPayload(raw).WithMediaType("application/json"), nil
}

func checkValidUTF8Value(rv reflect.Value, seen map[uintptr]bool) error {
	if !rv.IsValid() {
		return nil
	}
	switch rv.Kind() {
	case reflect.Interface:
		if rv.IsNil() {
			return nil
		}
		return checkValidUTF8Value(rv.Elem(), seen)
	case reflect.Pointer:
		if rv.IsNil() {
			return nil
		}
		ptr := rv.Pointer()
		if seen[ptr] {
			return nil
		}
		seen[ptr] = true
		return checkValidUTF8Value(rv.Elem(), seen)
	case reflect.String:
		if !utf8.ValidString(rv.String()) {
			return errors.New("cannot serialize Go string containing invalid UTF-8")
		}
		return nil
	case reflect.Slice:
		if rv.IsNil() || rv.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		for i := 0; i < rv.Len(); i++ {
			if err := checkValidUTF8Value(rv.Index(i), seen); err != nil {
				return err
			}
		}
	case reflect.Array:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		for i := 0; i < rv.Len(); i++ {
			if err := checkValidUTF8Value(rv.Index(i), seen); err != nil {
				return err
			}
		}
	case reflect.Map:
		if rv.IsNil() {
			return nil
		}
		ptr := rv.Pointer()
		if seen[ptr] {
			return nil
		}
		seen[ptr] = true
		iter := rv.MapRange()
		for iter.Next() {
			if err := checkValidUTF8Value(iter.Key(), seen); err != nil {
				return err
			}
			if err := checkValidUTF8Value(iter.Value(), seen); err != nil {
				return err
			}
		}
	case reflect.Struct:
		for i := 0; i < rv.NumField(); i++ {
			if rv.Type().Field(i).IsExported() {
				if err := checkValidUTF8Value(rv.Field(i), seen); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

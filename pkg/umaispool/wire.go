package umaispool

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

// FrameType identifies the 1-byte UMAI inner stream frame discriminator.
type FrameType uint8

const (
	FrameHello  FrameType = 0x01
	FrameOffer  FrameType = 0x02
	FrameGet    FrameType = 0x03
	FramePut    FrameType = 0x04
	FrameChunk  FrameType = 0x05
	FrameAck    FrameType = 0x06
	FrameRefuse FrameType = 0x07
)

const (
	// ProfileUMAIMTLS1 is the canonical profile identifier for UMAI 0.2 over mTLS 1.3.
	ProfileUMAIMTLS1 = "umai-mtls-1"

	// FramePrefixBytes is the fixed 5-byte outer frame prefix ([type:u8][header_len:u32be]).
	FramePrefixBytes = 5

	// MaxControlFrameBytes caps control frame CBOR headers BEFORE allocation (64 KiB).
	MaxControlFrameBytes = 64 * 1024

	// MaxChunkHeaderBytes caps CHUNK CBOR headers BEFORE allocation (256 bytes).
	MaxChunkHeaderBytes = 256

	// MaxOfferPageCount bounds the number of descriptors carried in a single OFFER frame.
	MaxOfferPageCount = 64

	// MaxOfferPageBytes bounds total descriptor bytes packed into a single OFFER frame (< 64 KiB header cap).
	MaxOfferPageBytes = 48 * 1024

	// MaxSignatureWireBytes bounds standalone object signatures or ACK receipts on the wire.
	MaxSignatureWireBytes = 512

	// MaxLimitNameBytes bounds machine-readable limit names in REFUSE frames.
	MaxLimitNameBytes = 64

	// MinRetryAfterSeconds is the minimum permitted retryAfterSeconds in REFUSE (1 s).
	MinRetryAfterSeconds uint64 = 1

	// MaxRetryAfterSeconds is the maximum permitted retryAfterSeconds in REFUSE (24 h = 86400 s).
	MaxRetryAfterSeconds uint64 = 86400

	// DefaultTransientRetrySeconds is UMAI's default backoff for built-in transient refusals (attempt busy, quota).
	DefaultTransientRetrySeconds uint64 = 5

	// DefaultTransientRetryAfter is the duration form of DefaultTransientRetrySeconds.
	DefaultTransientRetryAfter = 5 * time.Second
)

var (
	ErrWireProtocol  = errors.New("UMAI wire protocol violation")
	ErrFrameTooLarge = errors.New("UMAI frame header exceeds maximum permitted byte length")
)

// HelloFrame represents frame 0x01:
// [wireVersion, profileID, endpointID, appData, maxMessageBytes, maxChunkBytes, maxChunksPerMessage, maxInFlightChunks]
type HelloFrame struct {
	WireVersion         uint64
	ProfileID           string
	EndpointID          string
	AppData             []byte // Opaque 0..256 bytes announced once at session start
	MaxMessageBytes     uint64
	MaxChunkBytes       uint64
	MaxChunksPerMessage uint64
	MaxInFlightChunks   uint64
}

// OfferFrame represents frame 0x02:
// [pageIndex, hasMore, descriptors]
type OfferFrame struct {
	PageIndex   uint64
	HasMore     bool
	Descriptors [][]byte
}

// GetFrame represents frame 0x03:
// [descriptorRef, attemptID, admittedChunkBytes, startChunkIdx, chunkCount]
type GetFrame struct {
	DescriptorRef      [32]byte
	AttemptID          [16]byte
	AdmittedChunkBytes uint64
	StartChunkIdx      uint64
	ChunkCount         uint64
}

// PutFrame represents frame 0x04:
// [descriptorRef, attemptID, totalChunks, objectSigOrNull]
type PutFrame struct {
	DescriptorRef   [32]byte
	AttemptID       [16]byte
	TotalChunks     uint64
	ObjectSignature []byte // nil -> CBOR null (0xf6)
}

// ChunkHeader represents the CBOR header of frame 0x05 (followed immediately by ChunkByteLen raw bytes):
// [descriptorRef, attemptID, chunkIndex, chunkByteLen]
type ChunkHeader struct {
	DescriptorRef [32]byte
	AttemptID     [16]byte
	ChunkIndex    uint64
	ChunkByteLen  uint64
}

// AckFrame represents frame 0x06:
// [senderID, receiverID, messageID, descriptorRef, receiptOrNull]
type AckFrame struct {
	Key           MessageKey
	DescriptorRef [32]byte
	Receipt       []byte // nil -> CBOR null (0xf6)
}

// RefuseFrame represents frame 0x07:
// [senderID, receiverID, messageID, descriptorRef, attemptIDOrNull, outcomeCode, retryClass, retryAfterSecondsOrNull, limitNameOrNull, permittedValOrNull]
type RefuseFrame struct {
	Key               MessageKey
	DescriptorRef     [32]byte
	AttemptID         *[16]byte
	Outcome           OutcomeCode
	Retry             RetryClass
	RetryAfterSeconds *uint64 // Required (1..86400) iff Retry == RetryAfter; must be nil otherwise
	LimitName         string
	PermittedValue    *uint64
}

// PackFrame prepends the 5-byte outer envelope [frameType:u8][len:u32be] to headerCBOR, checking header bounds.
func PackFrame(ft FrameType, headerCBOR []byte) ([]byte, error) {
	maxHdr := maxHeaderLenForType(ft)
	if maxHdr == 0 {
		return nil, fmt.Errorf("%w: unknown frame type 0x%02x", ErrWireProtocol, uint8(ft))
	}
	if len(headerCBOR) == 0 || len(headerCBOR) > maxHdr {
		return nil, fmt.Errorf("%w: header length %d outside [1, %d]", ErrFrameTooLarge, len(headerCBOR), maxHdr)
	}
	out := make([]byte, FramePrefixBytes+len(headerCBOR))
	out[0] = byte(ft)
	binary.BigEndian.PutUint32(out[1:5], uint32(len(headerCBOR)))
	copy(out[5:], headerCBOR)
	return out, nil
}

// ReadFrameHeader reads the 5-byte outer prefix from r, enforces per-frame header ceilings BEFORE
// allocating a buffer, and reads the exact CBOR header bytes.
// When ft == FrameChunk, the caller MUST validate the decoded ChunkHeader against admitted ranges
// before reading ChunkByteLen raw content bytes from r.
func ReadFrameHeader(r io.Reader) (FrameType, []byte, error) {
	var prefix [FramePrefixBytes]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return 0, nil, err
	}
	ft := FrameType(prefix[0])
	maxHdr := maxHeaderLenForType(ft)
	if maxHdr == 0 {
		return 0, nil, fmt.Errorf("%w: unknown frame type 0x%02x", ErrWireProtocol, prefix[0])
	}
	hdrLen := binary.BigEndian.Uint32(prefix[1:5])
	if hdrLen == 0 || hdrLen > uint32(maxHdr) {
		return 0, nil, fmt.Errorf("%w: frame 0x%02x header length %d outside [1, %d]", ErrFrameTooLarge, prefix[0], hdrLen, maxHdr)
	}
	hdr := make([]byte, int(hdrLen))
	if _, err := io.ReadFull(r, hdr); err != nil {
		if errors.Is(err, io.EOF) {
			return 0, nil, io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return ft, hdr, nil
}

func maxHeaderLenForType(ft FrameType) int {
	switch ft {
	case FrameHello, FrameOffer, FrameGet, FramePut, FrameAck, FrameRefuse:
		return MaxControlFrameBytes
	case FrameChunk:
		return MaxChunkHeaderBytes
	default:
		return 0
	}
}

// EncodeHelloFrame encodes a canonical CBOR HELLO frame (including 5-byte outer prefix).
func EncodeHelloFrame(f HelloFrame) ([]byte, error) {
	if f.ProfileID == "" || len(f.ProfileID) > 64 || hasASCIIControl(f.ProfileID) {
		return nil, fmt.Errorf("%w: invalid profileID", ErrWireProtocol)
	}
	if err := ValidateEndpointIdentity(f.EndpointID); err != nil {
		return nil, err
	}
	if err := ValidateAppData(f.AppData); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrWireProtocol, err)
	}
	if f.MaxMessageBytes == 0 || f.MaxMessageBytes > MaxSafeContentBytes ||
		f.MaxChunkBytes == 0 || f.MaxChunkBytes > MaxSafeContentBytes ||
		f.MaxChunksPerMessage == 0 || f.MaxInFlightChunks == 0 {
		return nil, fmt.Errorf("%w: transfer budgets must be positive and <= MaxSafeContentBytes", ErrWireProtocol)
	}

	var buf bytes.Buffer
	buf.Grow(96 + len(f.AppData))
	writeCBORHeader(&buf, 4, 8)
	writeCBORHeader(&buf, 0, f.WireVersion)
	writeCBORText(&buf, f.ProfileID)
	writeCBORText(&buf, f.EndpointID)
	writeCBORBytes(&buf, f.AppData)
	writeCBORHeader(&buf, 0, f.MaxMessageBytes)
	writeCBORHeader(&buf, 0, f.MaxChunkBytes)
	writeCBORHeader(&buf, 0, f.MaxChunksPerMessage)
	writeCBORHeader(&buf, 0, f.MaxInFlightChunks)
	return PackFrame(FrameHello, buf.Bytes())
}

// DecodeHelloHeader decodes canonical CBOR header bytes of a HELLO frame.
func DecodeHelloHeader(hdr []byte) (HelloFrame, error) {
	dec := cborDecoder{data: hdr}
	arrLen, err := dec.readArrayLen()
	if err != nil || arrLen != 8 {
		return HelloFrame{}, fmt.Errorf("%w: expected 8-element HELLO array", ErrWireProtocol)
	}
	ver, err := dec.readUint()
	if err != nil {
		return HelloFrame{}, err
	}
	prof, err := dec.readText(64)
	if err != nil || prof == "" || hasASCIIControl(prof) {
		return HelloFrame{}, fmt.Errorf("%w: invalid profileID", ErrWireProtocol)
	}
	epID, err := dec.readText(MaxIdentityBytes)
	if err != nil {
		return HelloFrame{}, err
	}
	if err := ValidateEndpointIdentity(epID); err != nil {
		return HelloFrame{}, err
	}
	appData, err := dec.readAppData()
	if err != nil {
		if errors.Is(err, ErrInvalidAppData) {
			return HelloFrame{}, fmt.Errorf("%w: %w", ErrWireProtocol, ErrInvalidAppData)
		}
		return HelloFrame{}, fmt.Errorf("%w: %v", ErrWireProtocol, err)
	}
	maxMsg, err := dec.readUint()
	if err != nil {
		return HelloFrame{}, err
	}
	maxChunk, err := dec.readUint()
	if err != nil {
		return HelloFrame{}, err
	}
	maxChunksPerMsg, err := dec.readUint()
	if err != nil {
		return HelloFrame{}, err
	}
	maxInFlight, err := dec.readUint()
	if err != nil {
		return HelloFrame{}, err
	}
	if dec.off != len(dec.data) {
		return HelloFrame{}, fmt.Errorf("%w: trailing bytes in HELLO", ErrWireProtocol)
	}
	if maxMsg == 0 || maxMsg > MaxSafeContentBytes ||
		maxChunk == 0 || maxChunk > MaxSafeContentBytes ||
		maxChunksPerMsg == 0 || maxInFlight == 0 {
		return HelloFrame{}, fmt.Errorf("%w: invalid zero or out-of-range budget in HELLO", ErrWireProtocol)
	}
	return HelloFrame{
		WireVersion:         ver,
		ProfileID:           prof,
		EndpointID:          epID,
		AppData:             appData,
		MaxMessageBytes:     maxMsg,
		MaxChunkBytes:       maxChunk,
		MaxChunksPerMessage: maxChunksPerMsg,
		MaxInFlightChunks:   maxInFlight,
	}, nil
}

// EncodeOfferFrame encodes a canonical CBOR OFFER frame (including 5-byte outer prefix).
func EncodeOfferFrame(f OfferFrame) ([]byte, error) {
	if len(f.Descriptors) > MaxOfferPageCount {
		return nil, fmt.Errorf("%w: too many descriptors in OFFER (%d > %d)", ErrWireProtocol, len(f.Descriptors), MaxOfferPageCount)
	}
	if len(f.Descriptors) == 0 && (f.PageIndex != 0 || f.HasMore) {
		return nil, fmt.Errorf("%w: empty OFFER descriptors permitted only on final page 0", ErrWireProtocol)
	}
	var buf bytes.Buffer
	buf.Grow(32 + len(f.Descriptors)*128)
	writeCBORHeader(&buf, 4, 3)
	writeCBORHeader(&buf, 0, f.PageIndex)
	writeCBORBool(&buf, f.HasMore)
	writeCBORHeader(&buf, 4, uint64(len(f.Descriptors)))
	for _, rawDesc := range f.Descriptors {
		if len(rawDesc) == 0 || len(rawDesc) > MaxDescriptorBytes {
			return nil, ErrInvalidDescriptor
		}
		writeCBORBytes(&buf, rawDesc)
	}
	return PackFrame(FrameOffer, buf.Bytes())
}

// DecodeOfferHeader decodes canonical CBOR header bytes of an OFFER frame.
func DecodeOfferHeader(hdr []byte) (OfferFrame, error) {
	dec := cborDecoder{data: hdr}
	arrLen, err := dec.readArrayLen()
	if err != nil || arrLen != 3 {
		return OfferFrame{}, fmt.Errorf("%w: expected 3-element OFFER array", ErrWireProtocol)
	}
	pageIdx, err := dec.readUint()
	if err != nil {
		return OfferFrame{}, err
	}
	hasMore, err := dec.readBool()
	if err != nil {
		return OfferFrame{}, err
	}
	dLen, err := dec.readArrayLen()
	if err != nil || dLen > MaxOfferPageCount {
		return OfferFrame{}, fmt.Errorf("%w: invalid OFFER descriptors count", ErrWireProtocol)
	}
	if dLen == 0 && (pageIdx != 0 || hasMore) {
		return OfferFrame{}, fmt.Errorf("%w: empty OFFER descriptors permitted only on final page 0", ErrWireProtocol)
	}
	descs := make([][]byte, int(dLen))
	for i := 0; i < int(dLen); i++ {
		b, err := dec.readBytes(1, MaxDescriptorBytes)
		if err != nil {
			return OfferFrame{}, err
		}
		descs[i] = b
	}
	if dec.off != len(dec.data) {
		return OfferFrame{}, fmt.Errorf("%w: trailing bytes in OFFER", ErrWireProtocol)
	}
	return OfferFrame{
		PageIndex:   pageIdx,
		HasMore:     hasMore,
		Descriptors: descs,
	}, nil
}

// EncodeGetFrame encodes a canonical CBOR GET frame (including 5-byte outer prefix).
func EncodeGetFrame(f GetFrame) ([]byte, error) {
	if f.AdmittedChunkBytes == 0 || f.AdmittedChunkBytes > MaxSafeContentBytes {
		return nil, fmt.Errorf("%w: invalid admittedChunkBytes", ErrWireProtocol)
	}
	var buf bytes.Buffer
	buf.Grow(72)
	writeCBORHeader(&buf, 4, 5)
	writeCBORBytes(&buf, f.DescriptorRef[:])
	writeCBORBytes(&buf, f.AttemptID[:])
	writeCBORHeader(&buf, 0, f.AdmittedChunkBytes)
	writeCBORHeader(&buf, 0, f.StartChunkIdx)
	writeCBORHeader(&buf, 0, f.ChunkCount)
	return PackFrame(FrameGet, buf.Bytes())
}

// DecodeGetHeader decodes canonical CBOR header bytes of a GET frame.
func DecodeGetHeader(hdr []byte) (GetFrame, error) {
	dec := cborDecoder{data: hdr}
	arrLen, err := dec.readArrayLen()
	if err != nil || arrLen != 5 {
		return GetFrame{}, fmt.Errorf("%w: expected 5-element GET array", ErrWireProtocol)
	}
	ref, err := dec.readFixedBytes32()
	if err != nil {
		return GetFrame{}, err
	}
	attID, err := dec.readFixedBytes16()
	if err != nil {
		return GetFrame{}, err
	}
	chunkBytes, err := dec.readUint()
	if err != nil || chunkBytes == 0 || chunkBytes > MaxSafeContentBytes {
		return GetFrame{}, fmt.Errorf("%w: invalid admittedChunkBytes in GET", ErrWireProtocol)
	}
	startIdx, err := dec.readUint()
	if err != nil {
		return GetFrame{}, err
	}
	count, err := dec.readUint()
	if err != nil {
		return GetFrame{}, err
	}
	if dec.off != len(dec.data) {
		return GetFrame{}, fmt.Errorf("%w: trailing bytes in GET", ErrWireProtocol)
	}
	return GetFrame{
		DescriptorRef:      ref,
		AttemptID:          attID,
		AdmittedChunkBytes: chunkBytes,
		StartChunkIdx:      startIdx,
		ChunkCount:         count,
	}, nil
}

// EncodePutFrame encodes a canonical CBOR PUT frame (including 5-byte outer prefix).
func EncodePutFrame(f PutFrame) ([]byte, error) {
	if len(f.ObjectSignature) > MaxSignatureWireBytes {
		return nil, fmt.Errorf("%w: signature exceeds wire bound", ErrWireProtocol)
	}
	var buf bytes.Buffer
	buf.Grow(72 + len(f.ObjectSignature))
	writeCBORHeader(&buf, 4, 4)
	writeCBORBytes(&buf, f.DescriptorRef[:])
	writeCBORBytes(&buf, f.AttemptID[:])
	writeCBORHeader(&buf, 0, f.TotalChunks)
	if len(f.ObjectSignature) == 0 {
		buf.WriteByte(0xf6)
	} else {
		writeCBORBytes(&buf, f.ObjectSignature)
	}
	return PackFrame(FramePut, buf.Bytes())
}

// DecodePutHeader decodes canonical CBOR header bytes of a PUT frame.
func DecodePutHeader(hdr []byte) (PutFrame, error) {
	dec := cborDecoder{data: hdr}
	arrLen, err := dec.readArrayLen()
	if err != nil || arrLen != 4 {
		return PutFrame{}, fmt.Errorf("%w: expected 4-element PUT array", ErrWireProtocol)
	}
	ref, err := dec.readFixedBytes32()
	if err != nil {
		return PutFrame{}, err
	}
	attID, err := dec.readFixedBytes16()
	if err != nil {
		return PutFrame{}, err
	}
	totalChunks, err := dec.readUint()
	if err != nil {
		return PutFrame{}, err
	}
	sig, err := dec.readNullableBytes(1, MaxSignatureWireBytes)
	if err != nil {
		return PutFrame{}, err
	}
	if dec.off != len(dec.data) {
		return PutFrame{}, fmt.Errorf("%w: trailing bytes in PUT", ErrWireProtocol)
	}
	return PutFrame{
		DescriptorRef:   ref,
		AttemptID:       attID,
		TotalChunks:     totalChunks,
		ObjectSignature: sig,
	}, nil
}

// EncodeChunkHeader encodes the 5-byte outer prefix + canonical CBOR header for a CHUNK frame
// (to be followed immediately on the stream by h.ChunkByteLen raw content bytes).
func EncodeChunkHeader(h ChunkHeader) ([]byte, error) {
	if h.ChunkByteLen == 0 || h.ChunkByteLen > MaxSafeContentBytes {
		return nil, fmt.Errorf("%w: invalid chunkByteLen %d", ErrWireProtocol, h.ChunkByteLen)
	}
	var buf bytes.Buffer
	buf.Grow(72)
	writeCBORHeader(&buf, 4, 4)
	writeCBORBytes(&buf, h.DescriptorRef[:])
	writeCBORBytes(&buf, h.AttemptID[:])
	writeCBORHeader(&buf, 0, h.ChunkIndex)
	writeCBORHeader(&buf, 0, h.ChunkByteLen)
	return PackFrame(FrameChunk, buf.Bytes())
}

// DecodeChunkHeader decodes canonical CBOR header bytes of a CHUNK frame.
func DecodeChunkHeader(hdr []byte) (ChunkHeader, error) {
	dec := cborDecoder{data: hdr}
	arrLen, err := dec.readArrayLen()
	if err != nil || arrLen != 4 {
		return ChunkHeader{}, fmt.Errorf("%w: expected 4-element CHUNK header array", ErrWireProtocol)
	}
	ref, err := dec.readFixedBytes32()
	if err != nil {
		return ChunkHeader{}, err
	}
	attID, err := dec.readFixedBytes16()
	if err != nil {
		return ChunkHeader{}, err
	}
	idx, err := dec.readUint()
	if err != nil {
		return ChunkHeader{}, err
	}
	byteLen, err := dec.readUint()
	if err != nil || byteLen == 0 || byteLen > MaxSafeContentBytes {
		return ChunkHeader{}, fmt.Errorf("%w: invalid chunkByteLen in CHUNK", ErrWireProtocol)
	}
	if dec.off != len(dec.data) {
		return ChunkHeader{}, fmt.Errorf("%w: trailing bytes in CHUNK header", ErrWireProtocol)
	}
	return ChunkHeader{
		DescriptorRef: ref,
		AttemptID:     attID,
		ChunkIndex:    idx,
		ChunkByteLen:  byteLen,
	}, nil
}

// EncodeAckFrame encodes a canonical CBOR ACK frame (including 5-byte outer prefix).
func EncodeAckFrame(f AckFrame) ([]byte, error) {
	if err := f.Key.Validate(); err != nil {
		return nil, err
	}
	if len(f.Receipt) > MaxSignatureWireBytes {
		return nil, fmt.Errorf("%w: receipt exceeds wire bound", ErrWireProtocol)
	}
	var buf bytes.Buffer
	buf.Grow(128 + len(f.Receipt))
	writeCBORHeader(&buf, 4, 5)
	writeCBORText(&buf, f.Key.SenderID)
	writeCBORText(&buf, f.Key.ReceiverID)
	writeCBORText(&buf, f.Key.MessageID)
	writeCBORBytes(&buf, f.DescriptorRef[:])
	if len(f.Receipt) == 0 {
		buf.WriteByte(0xf6)
	} else {
		writeCBORBytes(&buf, f.Receipt)
	}
	return PackFrame(FrameAck, buf.Bytes())
}

// DecodeAckHeader decodes canonical CBOR header bytes of an ACK frame.
func DecodeAckHeader(hdr []byte) (AckFrame, error) {
	dec := cborDecoder{data: hdr}
	arrLen, err := dec.readArrayLen()
	if err != nil || arrLen != 5 {
		return AckFrame{}, fmt.Errorf("%w: expected 5-element ACK array", ErrWireProtocol)
	}
	senderID, err := dec.readText(MaxIdentityBytes)
	if err != nil {
		return AckFrame{}, err
	}
	receiverID, err := dec.readText(MaxIdentityBytes)
	if err != nil {
		return AckFrame{}, err
	}
	msgID, err := dec.readText(MaxMessageIDBytes)
	if err != nil {
		return AckFrame{}, err
	}
	ref, err := dec.readFixedBytes32()
	if err != nil {
		return AckFrame{}, err
	}
	receipt, err := dec.readNullableBytes(1, MaxSignatureWireBytes)
	if err != nil {
		return AckFrame{}, err
	}
	if dec.off != len(dec.data) {
		return AckFrame{}, fmt.Errorf("%w: trailing bytes in ACK", ErrWireProtocol)
	}
	key := MessageKey{
		SenderID:   senderID,
		ReceiverID: receiverID,
		MessageID:  msgID,
	}
	if err := key.Validate(); err != nil {
		return AckFrame{}, err
	}
	return AckFrame{
		Key:           key,
		DescriptorRef: ref,
		Receipt:       receipt,
	}, nil
}

// EncodeRefuseFrame encodes a canonical CBOR REFUSE frame (including 5-byte outer prefix).
func EncodeRefuseFrame(f RefuseFrame) ([]byte, error) {
	if err := f.Key.Validate(); err != nil {
		return nil, err
	}
	if f.Outcome == 0 {
		return nil, fmt.Errorf("%w: REFUSE outcomeCode must be non-zero", ErrWireProtocol)
	}
	switch f.Retry {
	case RetryNever, RetryOtherSession:
		if f.RetryAfterSeconds != nil {
			return nil, fmt.Errorf("%w: retryAfterSeconds must be null unless retryClass is AFTER", ErrWireProtocol)
		}
	case RetryAfter:
		if f.RetryAfterSeconds == nil || *f.RetryAfterSeconds < MinRetryAfterSeconds || *f.RetryAfterSeconds > MaxRetryAfterSeconds {
			return nil, fmt.Errorf("%w: retryAfterSeconds must be in [%d, %d] when retryClass is AFTER", ErrWireProtocol, MinRetryAfterSeconds, MaxRetryAfterSeconds)
		}
	default:
		return nil, fmt.Errorf("%w: invalid retryClass %d", ErrWireProtocol, f.Retry)
	}
	if len(f.LimitName) > MaxLimitNameBytes || hasASCIIControl(f.LimitName) {
		return nil, fmt.Errorf("%w: invalid limitName", ErrWireProtocol)
	}
	var buf bytes.Buffer
	buf.Grow(160)
	writeCBORHeader(&buf, 4, 10)
	writeCBORText(&buf, f.Key.SenderID)
	writeCBORText(&buf, f.Key.ReceiverID)
	writeCBORText(&buf, f.Key.MessageID)
	writeCBORBytes(&buf, f.DescriptorRef[:])
	if f.AttemptID == nil {
		buf.WriteByte(0xf6)
	} else {
		writeCBORBytes(&buf, f.AttemptID[:])
	}
	writeCBORHeader(&buf, 0, uint64(f.Outcome))
	writeCBORHeader(&buf, 0, uint64(f.Retry))
	if f.RetryAfterSeconds == nil {
		buf.WriteByte(0xf6)
	} else {
		writeCBORHeader(&buf, 0, *f.RetryAfterSeconds)
	}
	if f.LimitName == "" {
		buf.WriteByte(0xf6)
	} else {
		writeCBORText(&buf, f.LimitName)
	}
	if f.PermittedValue == nil {
		buf.WriteByte(0xf6)
	} else {
		writeCBORHeader(&buf, 0, *f.PermittedValue)
	}
	return PackFrame(FrameRefuse, buf.Bytes())
}

// DecodeRefuseHeader decodes canonical CBOR header bytes of a REFUSE frame.
func DecodeRefuseHeader(hdr []byte) (RefuseFrame, error) {
	dec := cborDecoder{data: hdr}
	arrLen, err := dec.readArrayLen()
	if err != nil || arrLen != 10 {
		return RefuseFrame{}, fmt.Errorf("%w: expected 10-element REFUSE array", ErrWireProtocol)
	}
	senderID, err := dec.readText(MaxIdentityBytes)
	if err != nil {
		return RefuseFrame{}, err
	}
	receiverID, err := dec.readText(MaxIdentityBytes)
	if err != nil {
		return RefuseFrame{}, err
	}
	msgID, err := dec.readText(MaxMessageIDBytes)
	if err != nil {
		return RefuseFrame{}, err
	}
	ref, err := dec.readFixedBytes32()
	if err != nil {
		return RefuseFrame{}, err
	}
	var attPtr *[16]byte
	if dec.off < len(dec.data) && dec.data[dec.off] == 0xf6 {
		dec.off++
	} else {
		att, err := dec.readFixedBytes16()
		if err != nil {
			return RefuseFrame{}, err
		}
		attPtr = &att
	}
	outCode, err := dec.readUint()
	if err != nil || outCode == 0 || outCode > 255 {
		return RefuseFrame{}, fmt.Errorf("%w: invalid outcomeCode in REFUSE", ErrWireProtocol)
	}
	retryVal, err := dec.readUint()
	if err != nil {
		return RefuseFrame{}, fmt.Errorf("%w: invalid retryClass in REFUSE", ErrWireProtocol)
	}
	rc := RetryClass(retryVal)
	retryAfterPtr, err := dec.readNullableUint()
	if err != nil {
		return RefuseFrame{}, err
	}
	switch rc {
	case RetryNever, RetryOtherSession:
		if retryAfterPtr != nil {
			return RefuseFrame{}, fmt.Errorf("%w: retryAfterSeconds must be null unless retryClass is AFTER", ErrWireProtocol)
		}
	case RetryAfter:
		if retryAfterPtr == nil || *retryAfterPtr < MinRetryAfterSeconds || *retryAfterPtr > MaxRetryAfterSeconds {
			return RefuseFrame{}, fmt.Errorf("%w: retryAfterSeconds must be in [%d, %d] when retryClass is AFTER", ErrWireProtocol, MinRetryAfterSeconds, MaxRetryAfterSeconds)
		}
	default:
		return RefuseFrame{}, fmt.Errorf("%w: invalid retryClass %d in REFUSE", ErrWireProtocol, retryVal)
	}
	limPtr, err := dec.readNullableText(MaxLimitNameBytes)
	if err != nil {
		return RefuseFrame{}, err
	}
	limName := ""
	if limPtr != nil {
		if *limPtr == "" || hasASCIIControl(*limPtr) {
			return RefuseFrame{}, fmt.Errorf("%w: invalid limitName in REFUSE", ErrWireProtocol)
		}
		limName = *limPtr
	}
	permPtr, err := dec.readNullableUint()
	if err != nil {
		return RefuseFrame{}, err
	}
	if dec.off != len(dec.data) {
		return RefuseFrame{}, fmt.Errorf("%w: trailing bytes in REFUSE", ErrWireProtocol)
	}
	key := MessageKey{
		SenderID:   senderID,
		ReceiverID: receiverID,
		MessageID:  msgID,
	}
	if err := key.Validate(); err != nil {
		return RefuseFrame{}, err
	}
	return RefuseFrame{
		Key:               key,
		DescriptorRef:     ref,
		AttemptID:         attPtr,
		Outcome:           OutcomeCode(outCode),
		Retry:             rc,
		RetryAfterSeconds: retryAfterPtr,
		LimitName:         limName,
		PermittedValue:    permPtr,
	}, nil
}

// -----------------------------------------------------------------------------
// Additional Canonical CBOR Primitives
// -----------------------------------------------------------------------------

func writeCBORBool(buf *bytes.Buffer, v bool) {
	if v {
		buf.WriteByte(0xf5)
	} else {
		buf.WriteByte(0xf4)
	}
}

func (c *cborDecoder) readBool() (bool, error) {
	if c.off >= len(c.data) {
		return false, fmt.Errorf("%w: unexpected EOF reading bool", ErrInvalidDescriptor)
	}
	b := c.data[c.off]
	c.off++
	switch b {
	case 0xf4:
		return false, nil
	case 0xf5:
		return true, nil
	default:
		return false, fmt.Errorf("%w: expected CBOR bool (0xf4/0xf5), got 0x%02x", ErrInvalidDescriptor, b)
	}
}

func (c *cborDecoder) readBytes(minLen, maxLen int) ([]byte, error) {
	major, n, err := c.readHeader()
	if err != nil {
		return nil, err
	}
	if major != 2 {
		return nil, fmt.Errorf("%w: expected byte string (major 2), got major %d", ErrInvalidDescriptor, major)
	}
	if n < uint64(minLen) || n > uint64(maxLen) || n > uint64(len(c.data)-c.off) {
		return nil, fmt.Errorf("%w: byte string length %d outside [%d, %d]", ErrInvalidDescriptor, n, minLen, maxLen)
	}
	out := make([]byte, int(n))
	copy(out, c.data[c.off:c.off+int(n)])
	c.off += int(n)
	return out, nil
}

func (c *cborDecoder) readNullableBytes(minLen, maxLen int) ([]byte, error) {
	if c.off >= len(c.data) {
		return nil, fmt.Errorf("%w: unexpected EOF", ErrInvalidDescriptor)
	}
	if c.data[c.off] == 0xf6 {
		c.off++
		return nil, nil
	}
	return c.readBytes(minLen, maxLen)
}

func (c *cborDecoder) readFixedBytes32() ([32]byte, error) {
	var out [32]byte
	b, err := c.readBytes(32, 32)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	return out, nil
}

func (c *cborDecoder) readFixedBytes16() ([16]byte, error) {
	var out [16]byte
	b, err := c.readBytes(16, 16)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	return out, nil
}

func (c *cborDecoder) readNullableUint() (*uint64, error) {
	if c.off >= len(c.data) {
		return nil, fmt.Errorf("%w: unexpected EOF", ErrInvalidDescriptor)
	}
	if c.data[c.off] == 0xf6 {
		c.off++
		return nil, nil
	}
	v, err := c.readUint()
	if err != nil {
		return nil, err
	}
	return &v, nil
}

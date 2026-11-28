package umaispool

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// MaxMediaTypeLen bounds an optional parameterless RFC 6838 media_type string ("type/subtype").
	MaxMediaTypeLen = 127

	descriptorSigDomainPrefix = "UMAI-SIG-V2\x00"
	receiptSigDomainPrefix    = "UMAI-ACK-V2\x00"
)

var (
	ErrInvalidSignature     = errors.New("invalid or missing cryptographic message signature")
	ErrInvalidReceipt       = errors.New("invalid or missing cryptographic ACK receipt")
	ErrSigningNotConfigured = errors.New("cryptographic signing keys are not configured")
	ErrMissingIdentity      = errors.New("local and peer identities are required for signing and verification")
	ErrInvalidIdentity      = errors.New("invalid logical identity: must be 1..256 UTF-8 bytes without control characters, outer whitespace, or self-equality")
	ErrInvalidMediaType     = errors.New("invalid attachment media_type: must be lowercase type/subtype without parameters (<= 127 ASCII chars)")
)

func isMediaTypeTokenChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '&', '-', '^', '_', '.', '+':
		return true
	default:
		return false
	}
}

func isValidMediaTypeToken(tok string) bool {
	if len(tok) == 0 {
		return false
	}
	first := tok[0]
	if !((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')) {
		return false
	}
	for i := 1; i < len(tok); i++ {
		if !isMediaTypeTokenChar(tok[i]) {
			return false
		}
	}
	return true
}

// ValidateMediaType validates and normalizes an optional sender-declared media_type at the producer edge.
//
// Intentional UMAI design rules:
//   - An empty or whitespace-only string normalizes to "" (absent, encoded as CBOR null in descriptors).
//   - Non-empty values are trimmed, lowercased, capped at MaxMediaTypeLen (127 ASCII bytes),
//     and restricted to parameterless RFC 6838 "type/subtype" tokens (rejecting ';', parameters,
//     whitespace, multiple slashes, control characters, and non-ASCII bytes).
func ValidateMediaType(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > MaxMediaTypeLen {
		return "", ErrInvalidMediaType
	}
	lower := strings.ToLower(trimmed)
	slashIdx := strings.IndexByte(lower, '/')
	if slashIdx <= 0 || slashIdx == len(lower)-1 {
		return "", ErrInvalidMediaType
	}
	typePart := lower[:slashIdx]
	subPart := lower[slashIdx+1:]
	if strings.IndexByte(subPart, '/') != -1 {
		return "", ErrInvalidMediaType
	}
	if !isValidMediaTypeToken(typePart) || !isValidMediaTypeToken(subPart) {
		return "", ErrInvalidMediaType
	}
	return lower, nil
}

// ParsePrivateKey parses a hex-encoded Ed25519 private key (32-byte seed or 64-byte expanded private key).
// Fails closed with ErrSigningNotConfigured if privHex is empty.
func ParsePrivateKey(privHex string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	privTrimmed := strings.TrimSpace(privHex)
	if privTrimmed == "" {
		return nil, nil, ErrSigningNotConfigured
	}
	rawPriv, err := hex.DecodeString(privTrimmed)
	if err != nil {
		return nil, nil, fmt.Errorf("decoding private key hex: %w", err)
	}
	var ownPriv ed25519.PrivateKey
	switch len(rawPriv) {
	case ed25519.SeedSize:
		ownPriv = ed25519.NewKeyFromSeed(rawPriv)
	case ed25519.PrivateKeySize:
		ownPriv = ed25519.PrivateKey(rawPriv)
	default:
		return nil, nil, fmt.Errorf("invalid Ed25519 private key length: %d", len(rawPriv))
	}
	return ownPriv.Public().(ed25519.PublicKey), ownPriv, nil
}

// ParseSigningKeys parses explicit hex-encoded Ed25519 private (32-byte seed or 64-byte full key)
// and peer public (32-byte) keys. Fails closed with ErrSigningNotConfigured if either string is empty.
func ParseSigningKeys(privHex, peerPubHex string) (ed25519.PublicKey, ed25519.PrivateKey, ed25519.PublicKey, error) {
	peerTrimmed := strings.TrimSpace(peerPubHex)
	if strings.TrimSpace(privHex) == "" || peerTrimmed == "" {
		return nil, nil, nil, ErrSigningNotConfigured
	}

	ownPub, ownPriv, err := ParsePrivateKey(privHex)
	if err != nil {
		return nil, nil, nil, err
	}

	rawPeer, err := hex.DecodeString(peerTrimmed)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decoding peer public key hex: %w", err)
	}
	if len(rawPeer) != ed25519.PublicKeySize {
		return nil, nil, nil, fmt.Errorf("invalid Ed25519 public key length: %d", len(rawPeer))
	}

	return ownPub, ownPriv, ed25519.PublicKey(rawPeer), nil
}

// SignDescriptor produces a standalone Ed25519 object signature ("UMAI-SIG-V2\x00" || descriptorRef)
// over a canonical CBOR descriptor whose parts ALL include non-null 32-byte SHA-256 digests.
func SignDescriptor(priv ed25519.PrivateKey, canonicalDescBytes []byte) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", ErrSigningNotConfigured
	}
	desc, err := DecodeDescriptor(canonicalDescBytes)
	if err != nil {
		return "", err
	}
	if !desc.HasAllPartDigests() {
		return "", ErrMissingPartDigests
	}
	ref := computeDescriptorRefUnchecked(canonicalDescBytes)
	msg := make([]byte, 0, len(descriptorSigDomainPrefix)+len(ref))
	msg = append(msg, descriptorSigDomainPrefix...)
	msg = append(msg, ref[:]...)
	sig := ed25519.Sign(priv, msg)
	return hex.EncodeToString(sig), nil
}

// VerifyDescriptorAny verifies a standalone Ed25519 object signature against any configured peer public key
// (supporting zero-downtime key rotation with [newPublicKey, retiringPublicKey]).
func VerifyDescriptorAny(pubs []ed25519.PublicKey, expectedSenderID, expectedReceiverID string, canonicalDescBytes []byte, sigHex string) error {
	validKeys := make([]ed25519.PublicKey, 0, len(pubs))
	for _, pub := range pubs {
		if len(pub) == ed25519.PublicKeySize {
			validKeys = append(validKeys, pub)
		}
	}
	if len(validKeys) == 0 {
		return ErrSigningNotConfigured
	}
	if err := ValidateEndpointIdentity(expectedSenderID); err != nil {
		return err
	}
	if err := ValidateEndpointIdentity(expectedReceiverID); err != nil {
		return err
	}
	if strings.TrimSpace(sigHex) == "" {
		return ErrInvalidSignature
	}
	desc, err := DecodeDescriptor(canonicalDescBytes)
	if err != nil {
		return err
	}
	if desc.SenderID != expectedSenderID || desc.ReceiverID != expectedReceiverID {
		return ErrInvalidSignature
	}
	if !desc.HasAllPartDigests() {
		return ErrMissingPartDigests
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	ref := computeDescriptorRefUnchecked(canonicalDescBytes)
	msg := make([]byte, 0, len(descriptorSigDomainPrefix)+len(ref))
	msg = append(msg, descriptorSigDomainPrefix...)
	msg = append(msg, ref[:]...)
	for _, pub := range validKeys {
		if ed25519.Verify(pub, msg, sigBytes) {
			return nil
		}
	}
	return ErrInvalidSignature
}

// VerifyDescriptor verifies a standalone Ed25519 object signature against expected sender/receiver identities
// and canonical descriptor bytes, requiring non-null 32-byte SHA-256 digests on every part.
func VerifyDescriptor(pub ed25519.PublicKey, expectedSenderID, expectedReceiverID string, canonicalDescBytes []byte, sigHex string) error {
	return VerifyDescriptorAny([]ed25519.PublicKey{pub}, expectedSenderID, expectedReceiverID, canonicalDescBytes, sigHex)
}

// SignDescriptorReceipt signs a standalone Ed25519 acceptance receipt ("UMAI-ACK-V2\x00" || descriptorRef)
// binding durable receiver acceptance directly to the immutable descriptor reference.
func SignDescriptorReceipt(priv ed25519.PrivateKey, descriptorRef [32]byte) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", ErrSigningNotConfigured
	}
	msg := make([]byte, 0, len(receiptSigDomainPrefix)+len(descriptorRef))
	msg = append(msg, receiptSigDomainPrefix...)
	msg = append(msg, descriptorRef[:]...)
	sig := ed25519.Sign(priv, msg)
	return hex.EncodeToString(sig), nil
}

// VerifyDescriptorReceiptAny verifies a standalone Ed25519 acceptance receipt against any configured receiver public key
// (supporting zero-downtime key rotation).
func VerifyDescriptorReceiptAny(receiverPubs []ed25519.PublicKey, expectedDescriptorRef [32]byte, receiptHex string) error {
	validKeys := make([]ed25519.PublicKey, 0, len(receiverPubs))
	for _, pub := range receiverPubs {
		if len(pub) == ed25519.PublicKeySize {
			validKeys = append(validKeys, pub)
		}
	}
	if len(validKeys) == 0 {
		return ErrSigningNotConfigured
	}
	if strings.TrimSpace(receiptHex) == "" {
		return ErrInvalidReceipt
	}
	recBytes, err := hex.DecodeString(strings.TrimSpace(receiptHex))
	if err != nil || len(recBytes) != ed25519.SignatureSize {
		return ErrInvalidReceipt
	}
	msg := make([]byte, 0, len(receiptSigDomainPrefix)+len(expectedDescriptorRef))
	msg = append(msg, receiptSigDomainPrefix...)
	msg = append(msg, expectedDescriptorRef[:]...)
	for _, pub := range validKeys {
		if ed25519.Verify(pub, msg, recBytes) {
			return nil
		}
	}
	return ErrInvalidReceipt
}

// VerifyDescriptorReceipt verifies a standalone Ed25519 acceptance receipt against the receiver's public key
// and the expected 32-byte DescriptorRef.
func VerifyDescriptorReceipt(receiverPub ed25519.PublicKey, expectedDescriptorRef [32]byte, receiptHex string) error {
	return VerifyDescriptorReceiptAny([]ed25519.PublicKey{receiverPub}, expectedDescriptorRef, receiptHex)
}

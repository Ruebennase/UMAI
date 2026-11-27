package umaispool

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	ErrMissingDataDir = errors.New("spool data directory is required")
)

// PublishRequest configures a stateless, producer-owned outbox publication into <DataDir>/outbox/.
//
// Unlike Storage methods, Publish never opens or mutates server-owned state (.staging/, .committing/,
// accepted.json, or inbox/). All temporary files are prepared inside <DataDir>/prepare/ and exposed
// to the spool server only via a final atomic directory rename into <DataDir>/outbox/m-<sha256(scopedKey)>/.
type PublishRequest struct {
	DataDir           string
	ID                string // Optional; auto-generated UUIDv4 via GenerateMessageID() when empty
	SenderID          string // Optional when Signing is provided or AllowUnsigned uses default
	ReceiverID        string // Optional when Signing is provided or AllowUnsigned uses default
	ExchangeScope     string // Optional; defaults to "default" when empty
	Payload           PayloadSource
	Attachments       []AttachmentReader
	MaxPayloadSize    int64          // Defaults to 100 MiB when <= 0
	MaxAttachmentSize int64          // Defaults to 100 MiB when <= 0
	OmitPartDigests   bool           // Allowed only when AllowUnsigned is true and Signing is nil
	Signing           *SigningConfig // Required unless AllowUnsigned is explicitly true
	AllowUnsigned     bool
}

// Publish atomically stages and publishes an immutable UMAI 0.2 byte message into <req.DataDir>/outbox/.
//
// Guarantees:
//   - Verifies or initializes <DataDir>/format.json (spool_format = 2), stopping before writing on legacy or unrecognized directories.
//   - Requires an explicit principal PayloadSource (EmptyPayload(), BytesPayload(), ReaderPayload(), or JSONPayload()).
//   - Fails closed with ErrSigningNotConfigured unless req.Signing is valid or req.AllowUnsigned is true.
//   - Stages descriptor.cbor, meta.json, and parts/part-XXXX.bin inside <req.DataDir>/prepare/ (untouched by server startup recovery).
//   - Never overwrites or modifies an already-published ScopedKey (returns ErrAlreadyPublished).
func Publish(req PublishRequest) (*Message, error) {
	if strings.TrimSpace(req.DataDir) == "" {
		return nil, ErrMissingDataDir
	}
	if !req.Payload.IsConfigured() {
		return nil, ErrMissingPayload
	}
	if len(req.Attachments) > MaxAttachmentsPerMessage {
		return nil, ErrTooManyAttachments
	}

	senderID := req.SenderID
	receiverID := req.ReceiverID
	scope := req.ExchangeScope
	var privKey ed25519.PrivateKey

	if req.Signing != nil {
		if senderID == "" {
			senderID = req.Signing.LocalIdentity
		}
		if receiverID == "" {
			receiverID = req.Signing.PeerIdentity
		}
		if scope == "" && req.Signing.ExchangeScope != "" {
			scope = req.Signing.ExchangeScope
		}
		if err := ValidateEndpointIdentity(senderID); err != nil {
			return nil, err
		}
		if err := ValidateEndpointIdentity(receiverID); err != nil {
			return nil, err
		}
		if senderID == receiverID {
			return nil, ErrInvalidIdentity
		}
		if len(req.Signing.PrivateKey) != ed25519.PrivateKeySize {
			return nil, ErrSigningNotConfigured
		}
		if len(req.Signing.PeerPublicKey) != 0 && len(req.Signing.PeerPublicKey) != ed25519.PublicKeySize {
			return nil, ErrSigningNotConfigured
		}
		if req.OmitPartDigests {
			return nil, ErrMissingPartDigests
		}
		privKey = req.Signing.PrivateKey
	} else if !req.AllowUnsigned {
		return nil, ErrSigningNotConfigured
	} else {
		if senderID == "" {
			senderID = unsignedDefaultSender
		}
		if receiverID == "" {
			receiverID = unsignedDefaultReceive
		}
	}

	if scope == "" {
		scope = DefaultExchangeScope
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

	key := ScopedKey{
		SenderID:      senderID,
		ReceiverID:    receiverID,
		ExchangeScope: scope,
		MessageID:     msgID,
	}
	if err := key.Validate(); err != nil {
		return nil, err
	}

	if err := EnsureSpoolDirV2(req.DataDir); err != nil {
		return nil, err
	}

	absDataDir, err := filepath.Abs(req.DataDir)
	if err != nil {
		return nil, fmt.Errorf("resolving data directory: %w", err)
	}
	prepareDir := filepath.Join(absDataDir, "prepare")
	outboxDir := filepath.Join(absDataDir, "outbox")

	for _, dir := range []string{prepareDir, outboxDir} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("creating directory %s: %w", dir, err)
		}
	}

	dirKey := scopedStorageDirKeyUnchecked(key)
	msgDir := filepath.Join(outboxDir, dirKey)
	if _, err := os.Stat(msgDir); err == nil {
		if existing, rErr := readMessageSnapshot(msgDir); rErr == nil && existing.ScopedKey() != key {
			return nil, ErrStorageCollision
		}
		return nil, ErrAlreadyPublished
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	maxPayload := req.MaxPayloadSize
	if maxPayload <= 0 {
		maxPayload = DefaultMaxUploadSize
	}
	maxAttach := req.MaxAttachmentSize
	if maxAttach <= 0 {
		maxAttach = DefaultMaxUploadSize
	}

	createdAt := time.Now().UTC()
	tmpDir, msg, _, err := stageFromReaders(stageBuildParams{
		parentTempDir:   prepareDir,
		prefix:          "pub",
		key:             key,
		payload:         req.Payload,
		attachments:     req.Attachments,
		maxPayloadBytes: maxPayload,
		maxAttachBytes:  maxAttach,
		computeDigests:  !req.OmitPartDigests,
		signPrivKey:     privKey,
		createdAt:       &createdAt,
		syncDir:         SyncDir,
	})
	if err != nil {
		return nil, err
	}

	if err := SyncDir(prepareDir); err != nil {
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

	if err := SyncDir(outboxDir); err != nil {
		return nil, err
	}

	return msg, nil
}

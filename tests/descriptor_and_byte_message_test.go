package tests

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

type descriptorFixtureFile struct {
	Suite                 string `json:"suite"`
	MaxDescriptorBytes    int    `json:"max_descriptor_bytes"`
	MaxSafeContentBytes   uint64 `json:"max_safe_content_bytes"`
	MaxParts              int    `json:"max_parts"`
	ValidVectors          []struct {
		Name              string `json:"name"`
		Version           uint64 `json:"version"`
		SenderID          string `json:"sender_id"`
		ReceiverID        string `json:"receiver_id"`
		MessageID         string `json:"message_id"`
		TotalContentBytes uint64 `json:"total_content_bytes"`
		AppDataHex        string `json:"app_data_hex"`
		Parts             []struct {
			ByteLength  uint64  `json:"byte_length"`
			DisplayName *string `json:"display_name"`
			MediaType   *string `json:"media_type"`
			SHA256Hex   *string `json:"sha256_hex"`
		} `json:"parts"`
		CBORHex          string `json:"cbor_hex"`
		DescriptorRefHex string `json:"descriptor_ref_hex"`
	} `json:"valid_vectors"`
	InvalidVectors []struct {
		Name    string `json:"name"`
		Reason  string `json:"reason"`
		CBORHex string `json:"cbor_hex"`
	} `json:"invalid_vectors"`
}

func loadDescriptorFixtures(t testing.TB) descriptorFixtureFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "fixtures", "descriptor_v1.json"))
	if err != nil {
		t.Fatalf("ReadFile descriptor_v1.json: %v", err)
	}
	var fx descriptorFixtureFile
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("Unmarshal descriptor_v1.json: %v", err)
	}
	return fx
}

func TestDescriptorV1_FixturesAndCanonicalCBOR(t *testing.T) {
	fx := loadDescriptorFixtures(t)
	if len(fx.ValidVectors) < 3 || len(fx.InvalidVectors) < 15 {
		t.Fatalf("Unexpected fixture counts: valid=%d invalid=%d", len(fx.ValidVectors), len(fx.InvalidVectors))
	}

	for _, vec := range fx.ValidVectors {
		t.Run("valid/"+vec.Name, func(t *testing.T) {
			parts := make([]umaispool.PartDescriptor, len(vec.Parts))
			for i, p := range vec.Parts {
				var shaPtr *[32]byte
				if p.SHA256Hex != nil {
					b, err := hex.DecodeString(*p.SHA256Hex)
					if err != nil || len(b) != 32 {
						t.Fatalf("invalid fixture sha256_hex: %v", err)
					}
					var sum [32]byte
					copy(sum[:], b)
					shaPtr = &sum
				}
				parts[i] = umaispool.PartDescriptor{
					ByteLength:  p.ByteLength,
					DisplayName: p.DisplayName,
					MediaType:   p.MediaType,
					SHA256:      shaPtr,
				}
			}

			var appData []byte
			if vec.AppDataHex != "" {
				var err error
				appData, err = hex.DecodeString(vec.AppDataHex)
				if err != nil {
					t.Fatalf("invalid fixture app_data_hex: %v", err)
				}
			}

			desc := umaispool.Descriptor{
				Version:           vec.Version,
				SenderID:          vec.SenderID,
				ReceiverID:        vec.ReceiverID,
				MessageID:         vec.MessageID,
				TotalContentBytes: vec.TotalContentBytes,
				Parts:             parts,
				AppData:           appData,
			}

			gotCBOR, err := umaispool.EncodeDescriptor(desc)
			if err != nil {
				t.Fatalf("EncodeDescriptor failed: %v", err)
			}
			if gotHex := hex.EncodeToString(gotCBOR); gotHex != vec.CBORHex {
				t.Fatalf("CBOR mismatch:\ngot : %s\nwant: %s", gotHex, vec.CBORHex)
			}

			decoded, err := umaispool.DecodeDescriptor(gotCBOR)
			if err != nil {
				t.Fatalf("DecodeDescriptor failed: %v", err)
			}
			reencoded, err := umaispool.EncodeDescriptor(decoded)
			if err != nil || !bytes.Equal(reencoded, gotCBOR) {
				t.Fatalf("Round-trip canonical CBOR mismatch (err=%v)", err)
			}

			ref, err := umaispool.ComputeDescriptorRef(gotCBOR)
			if err != nil {
				t.Fatalf("ComputeDescriptorRef failed: %v", err)
			}
			if gotRefHex := hex.EncodeToString(ref[:]); gotRefHex != vec.DescriptorRefHex {
				t.Fatalf("DescriptorRef mismatch:\ngot : %s\nwant: %s", gotRefHex, vec.DescriptorRefHex)
			}
		})
	}

	for _, inv := range fx.InvalidVectors {
		t.Run("invalid/"+inv.Name, func(t *testing.T) {
			raw, err := hex.DecodeString(inv.CBORHex)
			if err != nil {
				t.Fatalf("DecodeString fixture %s: %v", inv.Name, err)
			}
			if _, err := umaispool.DecodeDescriptor(raw); err == nil {
				t.Fatalf("Expected DecodeDescriptor to reject %s (%s), but it succeeded!", inv.Name, inv.Reason)
			}
			if _, err := umaispool.ComputeDescriptorRef(raw); err == nil {
				t.Fatalf("Expected ComputeDescriptorRef to reject %s (%s), but it succeeded!", inv.Name, inv.Reason)
			}
		})
	}
}

func FuzzDecodeDescriptor(f *testing.F) {
	fx := loadDescriptorFixtures(f)
	for _, v := range fx.ValidVectors {
		if b, err := hex.DecodeString(v.CBORHex); err == nil {
			f.Add(b)
		}
	}
	for _, inv := range fx.InvalidVectors {
		if b, err := hex.DecodeString(inv.CBORHex); err == nil {
			f.Add(b)
		}
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		desc, err := umaispool.DecodeDescriptor(data)
		if err != nil {
			return
		}
		reencoded, encErr := umaispool.EncodeDescriptor(desc)
		if encErr != nil {
			t.Fatalf("DecodeDescriptor accepted bytes that EncodeDescriptor rejected: %v", encErr)
		}
		if !bytes.Equal(reencoded, data) {
			t.Fatalf("Non-canonical bytes accepted by DecodeDescriptor:\nin : %x\nout: %x", data, reencoded)
		}
	})
}

func TestSpoolFormatV2_MarkerInitialization_And_LegacyStoreProtection(t *testing.T) {
	// 1. New non-existent directory -> initializes format.json (spool_format = 2)
	freshDir := filepath.Join(t.TempDir(), "fresh-v2")
	storeFresh, err := umaispool.NewStorage(freshDir, 1024*1024)
	if err != nil {
		t.Fatalf("NewStorage on fresh directory failed: %v", err)
	}
	_ = storeFresh
	markerBytes, err := os.ReadFile(filepath.Join(freshDir, "format.json"))
	if err != nil || !bytes.Contains(markerBytes, []byte(`"spool_format": 2`)) {
		t.Fatalf("Expected format.json with spool_format=2, got %q (err=%v)", string(markerBytes), err)
	}

	_, privFmt, _ := ed25519.GenerateKey(rand.Reader)
	fmtSign := &umaispool.SigningConfig{
		LocalIdentity: "fmt-a",
		PeerIdentity:  "fmt-b",
		PrivateKey:    privFmt,
	}

	// 2. Existing completely empty directory -> initializes format.json cleanly
	emptyDir := t.TempDir()
	if _, err := umaispool.Publish(umaispool.PublishRequest{
		DataDir: emptyDir,
		Payload: umaispool.EmptyPayload(),
		Signing: fmtSign,
	}); err != nil {
		t.Fatalf("Publish into empty directory failed: %v", err)
	}

	// 3. Legacy UMAI 0.1 directory (contains accepted.json without format.json) -> stop before writing!
	legacyDir := t.TempDir()
	legacyAccepted := []byte(`{"legacy-01":{"accepted_at":"2026-11-09T00:00:00Z","digest":"abc"}}`)
	if err := os.WriteFile(filepath.Join(legacyDir, "accepted.json"), legacyAccepted, 0600); err != nil {
		t.Fatalf("WriteFile legacy accepted.json: %v", err)
	}

	if _, err := umaispool.NewStorage(legacyDir, 1024*1024); !errors.Is(err, umaispool.ErrLegacyStoreFormat) {
		t.Fatalf("Expected ErrLegacyStoreFormat from NewStorage on legacy 0.1 store, got %v", err)
	}
	if _, err := umaispool.Publish(umaispool.PublishRequest{
		DataDir: legacyDir,
		Payload: umaispool.EmptyPayload(),
		Signing: fmtSign,
	}); !errors.Is(err, umaispool.ErrLegacyStoreFormat) {
		t.Fatalf("Expected ErrLegacyStoreFormat from Publish on legacy 0.1 store, got %v", err)
	}
	// Confirm zero files/directories were added or modified in legacyDir!
	entries, _ := os.ReadDir(legacyDir)
	if len(entries) != 1 || entries[0].Name() != "accepted.json" {
		t.Fatalf("Legacy directory was mutated! entries=%v", entries)
	}
	afterLegacyBytes, _ := os.ReadFile(filepath.Join(legacyDir, "accepted.json"))
	if !bytes.Equal(afterLegacyBytes, legacyAccepted) {
		t.Fatalf("Legacy accepted.json content was altered!")
	}

	// 4. Non-empty unrelated directory (e.g. contains arbitrary user file without format.json) -> stop before writing!
	unrelatedDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(unrelatedDir, "important.db"), []byte("do-not-touch"), 0600)
	if _, err := umaispool.NewStorage(unrelatedDir, 1024*1024); !errors.Is(err, umaispool.ErrUnsupportedStoreFormat) {
		t.Fatalf("Expected ErrUnsupportedStoreFormat on non-empty unrecognized directory, got %v", err)
	}
	uEntries, _ := os.ReadDir(unrelatedDir)
	if len(uEntries) != 1 {
		t.Fatalf("Unrecognized directory was mutated! entries=%v", uEntries)
	}

	// 5. Unsupported future spool_format version -> stop before writing!
	futureDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(futureDir, "format.json"), []byte(`{"spool_format": 99}`), 0600)
	if _, err := umaispool.NewStorage(futureDir, 1024*1024); !errors.Is(err, umaispool.ErrUnsupportedStoreFormat) {
		t.Fatalf("Expected ErrUnsupportedStoreFormat for spool_format=99, got %v", err)
	}

	// 6. CLI also stops before writing on legacy store
	binPath := filepath.Join(t.TempDir(), "umai-spool")
	if out, err := exec.Command("go", "build", "-o", binPath, "../cmd/umai-spool").CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/umai-spool: %v\n%s", err, string(out))
	}
	cliCmd := exec.Command(binPath, "publish", "-data", legacyDir, "-sender", "fmt-a", "-receiver", "fmt-b", "-empty-payload")
	cliCmd.Env = append(os.Environ(), "UMAI_SIGNING_PRIVATE_KEY="+hex.EncodeToString(privFmt.Seed()))
	if out, err := cliCmd.CombinedOutput(); err == nil {
		t.Fatalf("Expected CLI publish to fail on legacy store, got success: %s", string(out))
	}
}

func TestByteMessage_PayloadSources_GeneratedPartPaths_Scopes_And_Immutability(t *testing.T) {
	spoolDir := t.TempDir()
	srcWorkDir := t.TempDir()
	_, privByte, _ := ed25519.GenerateKey(rand.Reader)
	pubPeerByte, _, _ := ed25519.GenerateKey(rand.Reader)

	// 1. Missing payload source MUST fail closed with ErrMissingPayload
	if _, err := umaispool.Publish(umaispool.PublishRequest{
		DataDir: spoolDir,
	}); !errors.Is(err, umaispool.ErrMissingPayload) {
		t.Fatalf("Expected ErrMissingPayload when Payload is omitted in PublishRequest, got %v", err)
	}
	if _, err := umaispool.Publish(umaispool.PublishRequest{
		DataDir: spoolDir,
		Payload: umaispool.ReaderPayload(nil),
	}); !errors.Is(err, umaispool.ErrMissingPayload) {
		t.Fatalf("Expected ErrMissingPayload for ReaderPayload(nil), got %v", err)
	}

	store, err := umaispool.NewStorage(spoolDir, 10*1024*1024)
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	if err := store.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "svc-a",
		PeerIdentity:  "svc-b",
		PrivateKey:    privByte,
		PeerPublicKey: pubPeerByte,
	}); err != nil {
		t.Fatalf("SetSigningConfig: %v", err)
	}
	if _, err := store.CreateOutbox(umaispool.OutboxRequest{}); !errors.Is(err, umaispool.ErrMissingPayload) {
		t.Fatalf("Expected ErrMissingPayload when Payload is omitted in OutboxRequest, got %v", err)
	}

	// 2. JSON edge helper: rejects invalid UTF-8 Go string (never silently replacing with U+FFFD)
	if _, err := umaispool.JSONPayload(map[string]string{"bad": "invalid-\xff-utf8"}); err == nil {
		t.Fatalf("Expected JSONPayload to reject invalid UTF-8 Go string")
	}

	// 3. Publish (a) explicit 0-byte principal, (b) arbitrary non-UTF-8 binary principal + case-distinct attachments,
	//    and (c) unparsed JSON-looking bytes preserving exact formatting/numbers!
	srcPrinPath := filepath.Join(srcWorkDir, "raw.bin")
	nonUTF8Principal := []byte{0x00, 0xff, 0xfe, 0x80, 0xde, 0xad, 0xbe, 0xef, 0x0a, 0x0d}
	if err := os.WriteFile(srcPrinPath, nonUTF8Principal, 0600); err != nil {
		t.Fatalf("WriteFile raw.bin: %v", err)
	}
	attUpper := []byte("%PDF-1.7 UPPERCASE-REPORT")
	attLower := []byte("%PDF-1.7 lowercase-report-distinct")
	attUpperPath := filepath.Join(srcWorkDir, "upper.bin")
	attLowerPath := filepath.Join(srcWorkDir, "lower.bin")
	_ = os.WriteFile(attUpperPath, attUpper, 0600)
	_ = os.WriteFile(attLowerPath, attLower, 0600)

	fPrin, _ := os.Open(srcPrinPath)
	fAtt1, _ := os.Open(attUpperPath)
	fAtt2, _ := os.Open(attLowerPath)
	msgBin, err := store.CreateOutbox(umaispool.OutboxRequest{
		ID:         "bin-multi-att-001",
		SenderID:   "svc-a",
		ReceiverID: "svc-b",
		AppData:    []byte{0x00, 0x01, 0xff},
		Payload:    umaispool.ReaderPayload(fPrin).WithMediaType("application/octet-stream"),
		Attachments: []umaispool.AttachmentReader{
			{Name: "Report.pdf", MediaType: "Application/PDF", Reader: fAtt1},
			{Name: "report.pdf", MediaType: "", Reader: fAtt2},
		},
	})
	_ = fPrin.Close()
	_ = fAtt1.Close()
	_ = fAtt2.Close()
	if err != nil {
		t.Fatalf("CreateOutbox binary + case-distinct attachments failed: %v", err)
	}

	// Overwrite AND delete all original source files to prove complete snapshot immutability!
	_ = os.WriteFile(srcPrinPath, []byte("MUTATED"), 0600)
	_ = os.Remove(srcPrinPath)
	_ = os.WriteFile(attUpperPath, []byte("MUTATED"), 0600)
	_ = os.Remove(attUpperPath)
	_ = os.Remove(attLowerPath)

	// Verify on-disk layout uses generated part-0000.bin, part-0001.bin, part-0002.bin + descriptor.cbor
	dirKey, err := umaispool.MessageStorageDirKey(msgBin.MessageKey())
	if err != nil {
		t.Fatalf("MessageStorageDirKey: %v", err)
	}
	msgDir := filepath.Join(spoolDir, "outbox", dirKey)
	for _, wantFile := range []string{
		"descriptor.cbor",
		"meta.json",
		filepath.Join("parts", "part-0000.bin"),
		filepath.Join("parts", "part-0001.bin"),
		filepath.Join("parts", "part-0002.bin"),
	} {
		if _, err := os.Stat(filepath.Join(msgDir, wantFile)); err != nil {
			t.Fatalf("Expected generated spool file %s to exist: %v", wantFile, err)
		}
	}

	gotPrin, err := store.ReadOutboxPrincipalByKey(msgBin.MessageKey())
	if err != nil || !bytes.Equal(gotPrin, nonUTF8Principal) {
		t.Fatalf("Principal bytes mismatch after source mutation/deletion: got %x, want %x (err=%v)", gotPrin, nonUTF8Principal, err)
	}
	rc1, err := store.OpenOutboxPart(msgBin.MessageKey(), 1)
	if err != nil {
		t.Fatalf("OpenOutboxPart(1): %v", err)
	}
	gotAtt1, _ := io.ReadAll(rc1)
	_ = rc1.Close()
	rc2, err := store.OpenOutboxPart(msgBin.MessageKey(), 2)
	if err != nil {
		t.Fatalf("OpenOutboxPart(2): %v", err)
	}
	gotAtt2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if !bytes.Equal(gotAtt1, attUpper) || !bytes.Equal(gotAtt2, attLower) {
		t.Fatalf("Case-distinct attachments corrupted on disk: att1=%q att2=%q", string(gotAtt1), string(gotAtt2))
	}

	// 4. Two sender/receiver pairs using the exact same MessageID in the same spool never collide!
	sameID := "shared-invoice-id-0001"
	mPair1, err := store.CreateOutbox(umaispool.OutboxRequest{
		ID:         sameID,
		SenderID:   "erp-svc-1",
		ReceiverID: "archive-svc-1",
		Payload:    umaispool.BytesPayload([]byte("PAIR-1-SECRET")),
	})
	if err != nil {
		t.Fatalf("CreateOutbox pair-1: %v", err)
	}
	mPair2, err := store.CreateOutbox(umaispool.OutboxRequest{
		ID:         sameID,
		SenderID:   "erp-svc-2",
		ReceiverID: "archive-svc-2",
		Payload:    umaispool.EmptyPayload(),
	})
	if err != nil {
		t.Fatalf("CreateOutbox pair-2 (same message ID, different endpoints): %v", err)
	}
	b1, _ := store.ReadOutboxPrincipalByKey(mPair1.MessageKey())
	b2, _ := store.ReadOutboxPrincipalByKey(mPair2.MessageKey())
	if !bytes.Equal(b1, []byte("PAIR-1-SECRET")) || len(b2) != 0 {
		t.Fatalf("Cross-key collision: b1=%q b2=%q", string(b1), string(b2))
	}
}

func TestIncrement1_LocalSourceToSink_EndToEnd_And_LostACKReconciliation(t *testing.T) {
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)

	sourceA, err := umaispool.NewStorage(t.TempDir(), 10*1024*1024)
	if err != nil {
		t.Fatalf("NewStorage sourceA: %v", err)
	}
	if err := sourceA.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "service-a",
		PeerIdentity:  "service-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	}); err != nil {
		t.Fatalf("SetSigningConfig sourceA: %v", err)
	}

	sinkB, err := umaispool.NewStorage(t.TempDir(), 10*1024*1024)
	if err != nil {
		t.Fatalf("NewStorage sinkB: %v", err)
	}
	if err := sinkB.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "service-b",
		PeerIdentity:  "service-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	}); err != nil {
		t.Fatalf("SetSigningConfig sinkB: %v", err)
	}

	// Publish 3 distinct byte messages in sourceA:
	//   (1) Explicit 0-byte empty principal + zero attachments
	//   (2) Arbitrary non-UTF-8 binary principal + 2 attachments + opaque appData
	//   (3) Unparsed JSON-looking bytes with 1.0, 1e3, -0.0, and >53-bit integer + CRLF formatting
	rawBinaryPrin := []byte{0xff, 0x00, 0x81, 0xfe, 0x42, 0x99}
	attOne := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}
	attTwo := []byte("attachment-two-exact-bytes\n")
	jsonLookingBytes := []byte("{\r\n  \"n\": 1.0,\r\n  \"exp\": 1e3,\r\n  \"neg_zero\": -0.0,\r\n  \"id64\": 900719925474099312345\r\n}\r\n")

	mEmpty, err := sourceA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "e2e-empty-principal",
		Payload: umaispool.EmptyPayload(),
	})
	if err != nil {
		t.Fatalf("CreateOutbox mEmpty: %v", err)
	}
	mBinary, err := sourceA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "e2e-binary-principal",
		AppData: []byte("opaque-msg-appdata"),
		Payload: umaispool.BytesPayload(rawBinaryPrin).WithMediaType("application/octet-stream"),
		Attachments: []umaispool.AttachmentReader{
			{Name: "image.png", MediaType: "image/png", Reader: bytes.NewReader(attOne)},
			{Name: "notes.bin", MediaType: "", Reader: bytes.NewReader(attTwo)},
		},
	})
	if err != nil {
		t.Fatalf("CreateOutbox mBinary: %v", err)
	}
	mJSONBytes, err := sourceA.CreateOutbox(umaispool.OutboxRequest{
		ID:      "e2e-json-looking-bytes",
		Payload: umaispool.BytesPayload(jsonLookingBytes).WithMediaType("application/json"),
	})
	if err != nil {
		t.Fatalf("CreateOutbox mJSONBytes: %v", err)
	}

	// --- Pass 1: Source A offers all 3 descriptors to Sink B; B accepts all 3;
	//             we process ACK for mEmpty, deliberately DROP ACKs for mBinary & mJSONBytes,
	//             AND delete mBinary from Sink B's inbox to test post-deletion lost-ACK reconciliation! ---
	offeredPass1, err := sourceA.ListOutbox()
	if err != nil || len(offeredPass1) != 3 {
		t.Fatalf("Expected 3 offered messages in Pass 1, got %d (err=%v)", len(offeredPass1), err)
	}

	for _, offered := range offeredPass1 {
		lookup, err := sinkB.CheckOffer(offered.DescriptorBytes)
		if err != nil {
			t.Fatalf("CheckOffer(%s): %v", offered.ID, err)
		}
		if lookup.Accepted {
			t.Fatalf("Message %s should not be accepted before Pass 1 delivery", offered.ID)
		}

		// Stream every part from Source A to Sink B
		partCount := len(offered.Descriptor.Parts)
		readers := make([]io.Reader, partCount)
		closers := make([]io.Closer, partCount)
		for i := 0; i < partCount; i++ {
			rc, err := sourceA.OpenOutboxPart(offered.MessageKey(), i)
			if err != nil {
				t.Fatalf("OpenOutboxPart(%s, %d): %v", offered.ID, i, err)
			}
			readers[i] = rc
			closers[i] = rc
		}

		committed, err := sinkB.AcceptDescriptorMessage(offered.DescriptorBytes, readers, offered.Signature)
		for _, c := range closers {
			_ = c.Close()
		}
		if err != nil {
			t.Fatalf("AcceptDescriptorMessage(%s) failed: %v", offered.ID, err)
		}

		if offered.ID == mEmpty.ID {
			refBytes, _ := committed.DescriptorRefBytes()
			if err := sourceA.AcknowledgeOutbox([]umaispool.AckConfirmation{{
				Key:           committed.MessageKey(),
				DescriptorRef: refBytes,
				AckReceipt:    committed.AckReceipt,
			}}); err != nil {
				t.Fatalf("AcknowledgeOutbox(%s): %v", offered.ID, err)
			}
		}
	}

	// Verify byte-identical delivery in Sink B BEFORE inbox deletion!
	gotEmptyPrin, err := sinkB.ReadInboxPrincipalByKey(mEmpty.MessageKey())
	if err != nil || len(gotEmptyPrin) != 0 {
		t.Fatalf("Expected 0-byte principal for mEmpty on Sink B, got len=%d err=%v", len(gotEmptyPrin), err)
	}
	gotBinPrin, err := sinkB.ReadInboxPrincipalByKey(mBinary.MessageKey())
	if err != nil || !bytes.Equal(gotBinPrin, rawBinaryPrin) {
		t.Fatalf("Binary principal mismatch on Sink B: got %x, want %x (err=%v)", gotBinPrin, rawBinaryPrin, err)
	}
	rcAtt1, _ := sinkB.OpenInboxPart(mBinary.MessageKey(), 1)
	gotAtt1, _ := io.ReadAll(rcAtt1)
	_ = rcAtt1.Close()
	rcAtt2, _ := sinkB.OpenInboxPart(mBinary.MessageKey(), 2)
	gotAtt2, _ := io.ReadAll(rcAtt2)
	_ = rcAtt2.Close()
	if !bytes.Equal(gotAtt1, attOne) || !bytes.Equal(gotAtt2, attTwo) {
		t.Fatalf("Attachment bytes mismatch on Sink B")
	}
	gotJSONPrin, err := sinkB.ReadInboxPrincipalByKey(mJSONBytes.MessageKey())
	if err != nil || !bytes.Equal(gotJSONPrin, jsonLookingBytes) {
		t.Fatalf("JSON-looking bytes mutated in transit!\ngot : %q\nwant: %q", string(gotJSONPrin), string(jsonLookingBytes))
	}

	// Simulate application consumer deleting mBinary from Sink B's inbox while its initial ACK was lost!
	if err := sinkB.DeleteInboxMessageByKey(mBinary.MessageKey()); err != nil {
		t.Fatalf("DeleteInboxMessageByKey(mBinary): %v", err)
	}
	if _, err := sinkB.GetInboxMessageByKey(mBinary.MessageKey()); !errors.Is(err, umaispool.ErrNotFound) {
		t.Fatalf("Expected mBinary inbox content to be deleted, got %v", err)
	}

	// Source A still holds the 2 unacknowledged messages (mBinary and mJSONBytes)
	offeredPass2, err := sourceA.ListOutbox()
	if err != nil || len(offeredPass2) != 2 {
		t.Fatalf("Expected 2 remaining unacknowledged messages in Source A, got %d (err=%v)", len(offeredPass2), err)
	}

	// Negative safety check: an ACK carrying a conflicting DescriptorRef MUST NOT retire mBinary on Source A!
	bogusRef := sha256.Sum256([]byte("conflicting-descriptor-ref"))
	bogusReceipt, _ := umaispool.SignDescriptorReceipt(privB, bogusRef)
	if err := sourceA.AcknowledgeOutbox([]umaispool.AckConfirmation{{
		Key:           mBinary.MessageKey(),
		DescriptorRef: bogusRef,
		AckReceipt:    bogusReceipt,
	}}); !errors.Is(err, umaispool.ErrConflictingDuplicate) {
		t.Fatalf("Expected ErrConflictingDuplicate when ACK DescriptorRef mismatches outbox snapshot, got %v", err)
	}

	// Negative safety check on Sink B: offering a DIFFERENT descriptor under already-accepted mBinary's MessageKey -> ErrConflictingDuplicate!
	conflictingDesc := mBinary.Descriptor
	conflictingDesc.TotalContentBytes = 0
	conflictingDesc.Parts = []umaispool.PartDescriptor{{ByteLength: 0}}
	conflictingCBOR, _ := umaispool.EncodeDescriptor(conflictingDesc)
	if _, err := sinkB.CheckOffer(conflictingCBOR); !errors.Is(err, umaispool.ErrConflictingDuplicate) {
		t.Fatalf("Expected ErrConflictingDuplicate on Sink B when re-offered same MessageKey with different DescriptorRef, got %v", err)
	}

	// --- Pass 2: Lost-ACK Reconciliation without re-transferring content ---
	var repeatAcks []umaispool.AckConfirmation
	for _, reoffered := range offeredPass2 {
		lookup, err := sinkB.CheckOffer(reoffered.DescriptorBytes)
		if err != nil {
			t.Fatalf("Pass 2 CheckOffer(%s) failed: %v", reoffered.ID, err)
		}
		if !lookup.Accepted {
			t.Fatalf("Pass 2 expected Sink B to recognize %s as already accepted without re-transfer!", reoffered.ID)
		}
		repeatAcks = append(repeatAcks, umaispool.AckConfirmation{
			Key:           reoffered.MessageKey(),
			DescriptorRef: lookup.DescriptorRef,
			AckReceipt:    lookup.AckReceipt,
		})
	}

	if err := sourceA.AcknowledgeOutbox(repeatAcks); err != nil {
		t.Fatalf("Pass 2 AcknowledgeOutbox failed: %v", err)
	}

	remainingOutbox, _ := sourceA.ListOutbox()
	if len(remainingOutbox) != 0 {
		t.Fatalf("Expected Source A outbox to be completely empty after lost-ACK reconciliation, got %d", len(remainingOutbox))
	}
	if gotAcceptedCount := len(sinkB.ListAcceptedRecords()); gotAcceptedCount != 3 {
		t.Fatalf("Expected exactly 3 durable acceptance records in Sink B, got %d", gotAcceptedCount)
	}
}

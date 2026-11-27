package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

type framingFixtureSuite struct {
	Suite             string `json:"suite"`
	WireVersion       uint64 `json:"wire_version"`
	ProfileID         string `json:"profile_id"`
	DescriptorCBORHex string `json:"descriptor_cbor_hex"`
	DescriptorRefHex  string `json:"descriptor_ref_hex"`
	AttemptIDHex      string `json:"attempt_id_hex"`
	FrameVectors      struct {
		HelloHex               string `json:"hello_hex"`
		OfferHex               string `json:"offer_hex"`
		GetEmptyHex            string `json:"get_empty_hex"`
		PutEmptyHex            string `json:"put_empty_hex"`
		ChunkHeader5BHex       string `json:"chunk_header_5b_hex"`
		ChunkComplete5BHex     string `json:"chunk_complete_5b_hex"`
		AckHex                 string `json:"ack_hex"`
		RefuseLimitExceededHex string `json:"refuse_limit_exceeded_hex"`
	} `json:"frame_vectors"`
	AdmissionVectors []struct {
		Name                         string  `json:"name"`
		TotalContentBytes            uint64  `json:"total_content_bytes"`
		SenderMaxMessageBytes        uint64  `json:"sender_max_message_bytes"`
		SenderMaxChunkBytes          uint64  `json:"sender_max_chunk_bytes"`
		SenderMaxChunksPerMessage    uint64  `json:"sender_max_chunks_per_message"`
		ReceiverMaxMessageBytes      uint64  `json:"receiver_max_message_bytes"`
		ReceiverMaxChunkBytes        uint64  `json:"receiver_max_chunk_bytes"`
		ReceiverMaxChunksPerMessage  uint64  `json:"receiver_max_chunks_per_message"`
		Admitted                     bool    `json:"admitted"`
		WorkingChunkBytes            uint64  `json:"working_chunk_bytes"`
		RequiredChunks               uint64  `json:"required_chunks"`
		OutcomeCode                  uint8   `json:"outcome_code"`
		RetryClass                   uint8   `json:"retry_class"`
		LimitName                    string  `json:"limit_name"`
		PermittedValue               *uint64 `json:"permitted_value"`
	} `json:"admission_vectors"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

func TestWireFramingV2_Fixtures_And_PreAllocBounds(t *testing.T) {
	rawJSON, err := os.ReadFile(filepath.Join("..", "testdata", "fixtures", "framing_and_admission_v2.json"))
	if err != nil {
		t.Fatalf("reading framing fixture: %v", err)
	}
	var fx framingFixtureSuite
	if err := json.Unmarshal(rawJSON, &fx); err != nil {
		t.Fatalf("unmarshaling framing fixture: %v", err)
	}

	descBytes := mustHex(t, fx.DescriptorCBORHex)
	var expectedRef [32]byte
	copy(expectedRef[:], mustHex(t, fx.DescriptorRefHex))
	gotRef, err := umaispool.ComputeDescriptorRef(descBytes)
	if err != nil || gotRef != expectedRef {
		t.Fatalf("ComputeDescriptorRef mismatch: got %x (err=%v), want %x", gotRef, err, expectedRef)
	}

	var attemptID [16]byte
	copy(attemptID[:], mustHex(t, fx.AttemptIDHex))
	key := umaispool.ScopedKey{
		SenderID:      "A",
		ReceiverID:    "B",
		ExchangeScope: "x",
		MessageID:     "00000000-0000-4000-8000-000000000001",
	}

	// 1. HELLO exact parity
	helloRaw, err := umaispool.EncodeHelloFrame(umaispool.HelloFrame{
		WireVersion:         fx.WireVersion,
		ProfileID:           fx.ProfileID,
		EndpointID:          "A",
		Scopes:              []string{"x"},
		MaxMessageBytes:     52428800,
		MaxChunkBytes:       4194304,
		MaxChunksPerMessage: 1,
		MaxInFlightChunks:   1,
	})
	if err != nil {
		t.Fatalf("EncodeHelloFrame: %v", err)
	}
	if hex.EncodeToString(helloRaw) != fx.FrameVectors.HelloHex {
		t.Fatalf("HELLO hex mismatch:\ngot  %x\nwant %s", helloRaw, fx.FrameVectors.HelloHex)
	}
	ft, hdr, err := umaispool.ReadFrameHeader(bytes.NewReader(helloRaw))
	if err != nil || ft != umaispool.FrameHello {
		t.Fatalf("ReadFrameHeader HELLO: ft=%v err=%v", ft, err)
	}
	if _, err := umaispool.DecodeHelloHeader(hdr); err != nil {
		t.Fatalf("DecodeHelloHeader: %v", err)
	}

	// 2. OFFER exact parity
	offerRaw, err := umaispool.EncodeOfferFrame(umaispool.OfferFrame{
		PageIndex:   0,
		HasMore:     false,
		Descriptors: [][]byte{descBytes},
	})
	if err != nil {
		t.Fatalf("EncodeOfferFrame: %v", err)
	}
	if hex.EncodeToString(offerRaw) != fx.FrameVectors.OfferHex {
		t.Fatalf("OFFER hex mismatch:\ngot  %x\nwant %s", offerRaw, fx.FrameVectors.OfferHex)
	}
	ft, hdr, err = umaispool.ReadFrameHeader(bytes.NewReader(offerRaw))
	if err != nil || ft != umaispool.FrameOffer {
		t.Fatalf("ReadFrameHeader OFFER: ft=%v err=%v", ft, err)
	}
	if _, err := umaispool.DecodeOfferHeader(hdr); err != nil {
		t.Fatalf("DecodeOfferHeader: %v", err)
	}

	// 3. GET exact parity
	getRaw, err := umaispool.EncodeGetFrame(umaispool.GetFrame{
		DescriptorRef:      expectedRef,
		AttemptID:          attemptID,
		AdmittedChunkBytes: 4194304,
		StartChunkIdx:      0,
		ChunkCount:         0,
	})
	if err != nil {
		t.Fatalf("EncodeGetFrame: %v", err)
	}
	if hex.EncodeToString(getRaw) != fx.FrameVectors.GetEmptyHex {
		t.Fatalf("GET hex mismatch:\ngot  %x\nwant %s", getRaw, fx.FrameVectors.GetEmptyHex)
	}
	ft, hdr, err = umaispool.ReadFrameHeader(bytes.NewReader(getRaw))
	if err != nil || ft != umaispool.FrameGet {
		t.Fatalf("ReadFrameHeader GET: ft=%v err=%v", ft, err)
	}
	if _, err := umaispool.DecodeGetHeader(hdr); err != nil {
		t.Fatalf("DecodeGetHeader: %v", err)
	}

	// 4. PUT exact parity
	putRaw, err := umaispool.EncodePutFrame(umaispool.PutFrame{
		DescriptorRef:   expectedRef,
		AttemptID:       attemptID,
		TotalChunks:     0,
		ObjectSignature: nil,
	})
	if err != nil {
		t.Fatalf("EncodePutFrame: %v", err)
	}
	if hex.EncodeToString(putRaw) != fx.FrameVectors.PutEmptyHex {
		t.Fatalf("PUT hex mismatch:\ngot  %x\nwant %s", putRaw, fx.FrameVectors.PutEmptyHex)
	}
	ft, hdr, err = umaispool.ReadFrameHeader(bytes.NewReader(putRaw))
	if err != nil || ft != umaispool.FramePut {
		t.Fatalf("ReadFrameHeader PUT: ft=%v err=%v", ft, err)
	}
	if _, err := umaispool.DecodePutHeader(hdr); err != nil {
		t.Fatalf("DecodePutHeader: %v", err)
	}

	// 5. CHUNK header & complete frame exact parity
	chunkHdrRaw, err := umaispool.EncodeChunkHeader(umaispool.ChunkHeader{
		DescriptorRef: expectedRef,
		AttemptID:     attemptID,
		ChunkIndex:    0,
		ChunkByteLen:  5,
	})
	if err != nil {
		t.Fatalf("EncodeChunkHeader: %v", err)
	}
	if hex.EncodeToString(chunkHdrRaw) != fx.FrameVectors.ChunkHeader5BHex {
		t.Fatalf("CHUNK header hex mismatch:\ngot  %x\nwant %s", chunkHdrRaw, fx.FrameVectors.ChunkHeader5BHex)
	}
	completeChunk := append(append([]byte(nil), chunkHdrRaw...), []byte("HELLO")...)
	if hex.EncodeToString(completeChunk) != fx.FrameVectors.ChunkComplete5BHex {
		t.Fatalf("CHUNK complete hex mismatch:\ngot  %x\nwant %s", completeChunk, fx.FrameVectors.ChunkComplete5BHex)
	}
	chunkReader := bytes.NewReader(completeChunk)
	ft, hdr, err = umaispool.ReadFrameHeader(chunkReader)
	if err != nil || ft != umaispool.FrameChunk {
		t.Fatalf("ReadFrameHeader CHUNK: ft=%v err=%v", ft, err)
	}
	chParsed, err := umaispool.DecodeChunkHeader(hdr)
	if err != nil || chParsed.ChunkByteLen != 5 {
		t.Fatalf("DecodeChunkHeader: %+v err=%v", chParsed, err)
	}
	bodyBytes, _ := io.ReadAll(chunkReader)
	if string(bodyBytes) != "HELLO" {
		t.Fatalf("CHUNK body mismatch: got %q", string(bodyBytes))
	}

	// 6. ACK exact parity
	ackRaw, err := umaispool.EncodeAckFrame(umaispool.AckFrame{
		Key:           key,
		DescriptorRef: expectedRef,
		Receipt:       nil,
	})
	if err != nil {
		t.Fatalf("EncodeAckFrame: %v", err)
	}
	if hex.EncodeToString(ackRaw) != fx.FrameVectors.AckHex {
		t.Fatalf("ACK hex mismatch:\ngot  %x\nwant %s", ackRaw, fx.FrameVectors.AckHex)
	}
	ft, hdr, err = umaispool.ReadFrameHeader(bytes.NewReader(ackRaw))
	if err != nil || ft != umaispool.FrameAck {
		t.Fatalf("ReadFrameHeader ACK: ft=%v err=%v", ft, err)
	}
	if _, err := umaispool.DecodeAckHeader(hdr); err != nil {
		t.Fatalf("DecodeAckHeader: %v", err)
	}

	// 7. REFUSE exact parity
	permOne := uint64(1)
	refuseRaw, err := umaispool.EncodeRefuseFrame(umaispool.RefuseFrame{
		Key:            key,
		DescriptorRef:  expectedRef,
		AttemptID:      nil,
		Outcome:        umaispool.OutcomeLimitExceeded,
		Retry:          umaispool.RetryNever,
		LimitName:      "max_chunks_per_message",
		PermittedValue: &permOne,
	})
	if err != nil {
		t.Fatalf("EncodeRefuseFrame: %v", err)
	}
	if hex.EncodeToString(refuseRaw) != fx.FrameVectors.RefuseLimitExceededHex {
		t.Fatalf("REFUSE hex mismatch:\ngot  %x\nwant %s", refuseRaw, fx.FrameVectors.RefuseLimitExceededHex)
	}
	ft, hdr, err = umaispool.ReadFrameHeader(bytes.NewReader(refuseRaw))
	if err != nil || ft != umaispool.FrameRefuse {
		t.Fatalf("ReadFrameHeader REFUSE: ft=%v err=%v", ft, err)
	}
	if _, err := umaispool.DecodeRefuseHeader(hdr); err != nil {
		t.Fatalf("DecodeRefuseHeader: %v", err)
	}

	// 8. Pre-allocation header ceiling checks (must reject before reading beyond 5-byte prefix)
	for _, tc := range []struct {
		name    string
		ftype   byte
		hdrLen  uint32
		wantErr error
	}{
		{"unknown_type_zero", 0x00, 10, umaispool.ErrWireProtocol},
		{"unknown_type_high", 0x99, 10, umaispool.ErrWireProtocol},
		{"zero_header_len", byte(umaispool.FrameHello), 0, umaispool.ErrFrameTooLarge},
		{"oversized_control_header", byte(umaispool.FrameOffer), umaispool.MaxControlFrameBytes + 1, umaispool.ErrFrameTooLarge},
		{"huge_4gib_control_header", byte(umaispool.FrameHello), 0xffffffff, umaispool.ErrFrameTooLarge},
		{"oversized_chunk_header", byte(umaispool.FrameChunk), umaispool.MaxChunkHeaderBytes + 1, umaispool.ErrFrameTooLarge},
	} {
		var pfx [5]byte
		pfx[0] = tc.ftype
		binary.BigEndian.PutUint32(pfx[1:5], tc.hdrLen)
		// Supply ONLY the 5-byte prefix; ReadFrameHeader must fail immediately without attempting to allocate or read hdrLen bytes!
		_, _, rErr := umaispool.ReadFrameHeader(bytes.NewReader(pfx[:]))
		if !errors.Is(rErr, tc.wantErr) {
			t.Fatalf("%s: got err=%v, want %v", tc.name, rErr, tc.wantErr)
		}
	}

	// 9. Admission boundary vectors
	for _, av := range fx.AdmissionVectors {
		sLim := umaispool.TransferLimits{
			MaxMessageBytes:     av.SenderMaxMessageBytes,
			MaxChunkBytes:       av.SenderMaxChunkBytes,
			MaxChunksPerMessage: av.SenderMaxChunksPerMessage,
			MaxInFlightChunks:   1,
		}
		rLim := umaispool.TransferLimits{
			MaxMessageBytes:     av.ReceiverMaxMessageBytes,
			MaxChunkBytes:       av.ReceiverMaxChunkBytes,
			MaxChunksPerMessage: av.ReceiverMaxChunksPerMessage,
			MaxInFlightChunks:   1,
		}
		res := umaispool.AdmitTransfer(av.TotalContentBytes, sLim, rLim, 0)
		if res.Admitted != av.Admitted {
			t.Fatalf("admission vector %s: got Admitted=%v, want %v", av.Name, res.Admitted, av.Admitted)
		}
		if av.Admitted {
			if res.WorkingChunkBytes != av.WorkingChunkBytes || res.RequiredChunks != av.RequiredChunks {
				t.Fatalf("admission vector %s: got C=%d N=%d, want C=%d N=%d",
					av.Name, res.WorkingChunkBytes, res.RequiredChunks, av.WorkingChunkBytes, av.RequiredChunks)
			}
		} else {
			if uint8(res.Outcome) != av.OutcomeCode || uint8(res.Retry) != av.RetryClass || res.LimitName != av.LimitName {
				t.Fatalf("admission vector %s refusal mismatch: %+v", av.Name, res)
			}
			if av.PermittedValue != nil && (res.PermittedValue == nil || *res.PermittedValue != *av.PermittedValue) {
				t.Fatalf("admission vector %s permitted_value mismatch: got %v, want %d", av.Name, res.PermittedValue, *av.PermittedValue)
			}
		}
	}
}

func FuzzDecodeControlFrame(f *testing.F) {
	f.Add(byte(umaispool.FrameHello), []byte{0x88, 0x02, 0x6b, 'u', 'm', 'a', 'i', '-', 'm', 't', 'l', 's', '-', '1', 0x61, 'A', 0x81, 0x61, 'x', 0x01, 0x01, 0x01, 0x01})
	f.Add(byte(umaispool.FrameOffer), []byte{0x83, 0x00, 0xf4, 0x80})
	f.Fuzz(func(t *testing.T, ft byte, payload []byte) {
		switch umaispool.FrameType(ft) {
		case umaispool.FrameHello:
			_, _ = umaispool.DecodeHelloHeader(payload)
		case umaispool.FrameOffer:
			_, _ = umaispool.DecodeOfferHeader(payload)
		case umaispool.FrameGet:
			_, _ = umaispool.DecodeGetHeader(payload)
		case umaispool.FramePut:
			_, _ = umaispool.DecodePutHeader(payload)
		case umaispool.FrameChunk:
			_, _ = umaispool.DecodeChunkHeader(payload)
		case umaispool.FrameAck:
			_, _ = umaispool.DecodeAckHeader(payload)
		case umaispool.FrameRefuse:
			_, _ = umaispool.DecodeRefuseHeader(payload)
		}
	})
}

// sinkTestHarness abstracts reading delivered messages, deleting retained content, and injecting
// unresolved durability faults across both *umaispool.Storage and *umaispool.MemorySink.
type sinkTestHarness struct {
	name              string
	sink              umaispool.MessageSink
	readDelivered     func(t *testing.T, key umaispool.ScopedKey) (principal []byte, attachments map[string][]byte, present bool)
	deleteContent     func(t *testing.T, key umaispool.ScopedKey)
	acceptedCount     func() int
	stagingStats      func() (active int, reserved uint64)
	setUnknownFault   func(enable bool)
}

func newSpoolSinkHarness(t *testing.T, localID, peerID, scope string, priv ed25519.PrivateKey, peerPub ed25519.PublicKey, maxPart int64) *sinkTestHarness {
	t.Helper()
	dir := t.TempDir()
	st, err := umaispool.NewStorage(dir, maxPart)
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	if err := st.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: localID,
		PeerIdentity:  peerID,
		ExchangeScope: scope,
		PrivateKey:    priv,
		PeerPublicKey: peerPub,
	}); err != nil {
		t.Fatalf("ConfigureSigning: %v", err)
	}

	var faultEnabled atomic.Bool
	st.SetSyncDirForTesting(func(p string) error {
		if faultEnabled.Load() && filepath.Clean(p) == filepath.Clean(st.DataDir()) {
			return errors.New("simulated dataDir fsync interruption after accepted.json rename")
		}
		return umaispool.SyncDir(p)
	})

	return &sinkTestHarness{
		name: "filesystem_spool",
		sink: st,
		readDelivered: func(t *testing.T, key umaispool.ScopedKey) ([]byte, map[string][]byte, bool) {
			t.Helper()
			msg, err := st.GetInboxMessageScoped(key)
			if errors.Is(err, umaispool.ErrNotFound) {
				return nil, nil, false
			}
			if err != nil {
				t.Fatalf("GetInboxMessageScoped: %v", err)
			}
			prin, err := st.ReadInboxPrincipalScoped(key)
			if err != nil {
				t.Fatalf("ReadInboxPrincipalScoped: %v", err)
			}
			atts := make(map[string][]byte, len(msg.Attachments))
			for i, a := range msg.Attachments {
				rc, err := st.OpenInboxPart(key, i+1)
				if err != nil {
					t.Fatalf("OpenInboxPart(%d): %v", i+1, err)
				}
				b, err := io.ReadAll(rc)
				_ = rc.Close()
				if err != nil {
					t.Fatalf("reading inbox attachment %s: %v", a.Name, err)
				}
				atts[a.Name] = b
			}
			return prin, atts, true
		},
		deleteContent: func(t *testing.T, key umaispool.ScopedKey) {
			t.Helper()
			if err := st.DeleteInboxMessageScoped(key); err != nil {
				t.Fatalf("DeleteInboxMessageScoped: %v", err)
			}
		},
		acceptedCount: func() int {
			return len(st.ListAcceptedRecords())
		},
		stagingStats: func() (int, uint64) {
			return st.StagingStats()
		},
		setUnknownFault: func(enable bool) {
			faultEnabled.Store(enable)
		},
	}
}

func newMemorySinkHarness(localID, peerID string, priv ed25519.PrivateKey, peerPub ed25519.PublicKey) *sinkTestHarness {
	ms := umaispool.NewMemorySink(umaispool.MemorySinkConfig{
		LocalIdentity:     localID,
		PeerIdentity:      peerID,
		ReceiptPrivateKey: priv,
		PeerPublicKey:     peerPub,
	})
	return &sinkTestHarness{
		name: "custom_memory_sink",
		sink: ms,
		readDelivered: func(t *testing.T, key umaispool.ScopedKey) ([]byte, map[string][]byte, bool) {
			t.Helper()
			msg, ok := ms.GetMessage(key)
			if !ok {
				return nil, nil, false
			}
			atts := make(map[string][]byte, len(msg.Attachments))
			for _, a := range msg.Attachments {
				atts[a.DisplayName] = append([]byte(nil), a.Data...)
			}
			return append([]byte(nil), msg.Principal.Data...), atts, true
		},
		deleteContent: func(t *testing.T, key umaispool.ScopedKey) {
			t.Helper()
			if !ms.DeleteMessageContent(key) {
				t.Fatalf("expected DeleteMessageContent(%v) to find message", key)
			}
		},
		acceptedCount: func() int {
			return ms.AcceptedCount()
		},
		stagingStats: func() (int, uint64) {
			return 0, 0
		},
		setUnknownFault: func(enable bool) {
			if enable {
				ms.SetCommitFaultForTesting(func(_ umaispool.ScopedKey) error {
					return umaispool.ErrAcceptanceUnknown
				})
			} else {
				ms.SetCommitFaultForTesting(nil)
			}
		},
	}
}

func TestEndpoint_ContractParity_SpoolAndMemorySink(t *testing.T) {
	const (
		senderID   = "https://app-alpha.example"
		receiverID = "https://app-beta.example"
		scope      = "workspace-sync"
	)

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)

	factories := []struct {
		name  string
		build func(t *testing.T) *sinkTestHarness
	}{
		{
			name: "filesystem_spool",
			build: func(t *testing.T) *sinkTestHarness {
				return newSpoolSinkHarness(t, receiverID, senderID, scope, privB, pubA, 64<<20)
			},
		},
		{
			name: "custom_memory_sink",
			build: func(t *testing.T) *sinkTestHarness {
				return newMemorySinkHarness(receiverID, senderID, privB, pubA)
			},
		},
	}

	for _, fac := range factories {
		fac := fac
		t.Run(fac.name, func(t *testing.T) {
			newSender := func(t *testing.T) *umaispool.Storage {
				t.Helper()
				st, err := umaispool.NewStorage(t.TempDir(), 64<<20)
				if err != nil {
					t.Fatalf("sender NewStorage: %v", err)
				}
				if err := st.SetSigningConfig(umaispool.SigningConfig{
					LocalIdentity: senderID,
					PeerIdentity:  receiverID,
					ExchangeScope: scope,
					PrivateKey:    privA,
					PeerPublicKey: pubB,
				}); err != nil {
					t.Fatalf("sender ConfigureSigning: %v", err)
				}
				return st
			}

			// -----------------------------------------------------------------
			// 1. All-empty message (L = 0, 0 data chunks, PUT finalizes commit)
			// -----------------------------------------------------------------
			t.Run("1_AllEmpty_ZeroChunks", func(t *testing.T) {
				sender := newSender(t)
				rx := fac.build(t)

				msg1, err := sender.CreateOutbox(umaispool.OutboxRequest{
					ID:            "10000000-0000-4000-8000-000000000001",
					ExchangeScope: scope,
					Payload:       umaispool.EmptyPayload(),
				})
				if err != nil {
					t.Fatalf("CreateOutbox empty: %v", err)
				}
				// Also verify multi-part all-empty (0-byte principal + two 0-byte attachments => L = 0, N = 0)
				msg2, err := sender.CreateOutbox(umaispool.OutboxRequest{
					ID:            "10000000-0000-4000-8000-000000000002",
					ExchangeScope: scope,
					Payload:       umaispool.EmptyPayload(),
					Attachments: []umaispool.AttachmentReader{
						{Name: "zero-a.bin", Reader: bytes.NewReader(nil)},
						{Name: "zero-b.bin", Reader: bytes.NewReader(nil)},
					},
				})
				if err != nil {
					t.Fatalf("CreateOutbox multi-empty: %v", err)
				}

				singleChunkLim := umaispool.TransferLimits{
					MaxMessageBytes:     1 << 20,
					MaxChunkBytes:       64 * 1024,
					MaxChunksPerMessage: 1,
					MaxInFlightChunks:   1,
				}
				epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         senderID,
					PeerIdentity:          receiverID,
					AllowedScopes:         []string{scope},
					Limits:                singleChunkLim,
					Source:                sender,
					RequireSignedMessages: true,
				})
				epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         receiverID,
					PeerIdentity:          senderID,
					AllowedScopes:         []string{scope},
					Limits:                singleChunkLim,
					Sink:                  rx.sink,
					RequireSignedMessages: true,
				})

				statsA, statsB, err := umaispool.SyncPair(context.Background(), epA, epB)
				if err != nil {
					t.Fatalf("SyncPair all-empty: %v", err)
				}
				if statsA.PutFramesSent != 2 || statsA.ChunkFramesSent != 0 || statsA.ChunkBytesSent != 0 {
					t.Fatalf("expected 2 PUTs and 0 CHUNKs for 0-byte messages, got %+v", statsA)
				}
				if len(statsA.Retired) != 2 || len(statsB.Accepted) != 2 {
					t.Fatalf("expected 2 accepted & 2 retired, got A=%+v B=%+v", statsA, statsB)
				}
				remOut, _ := sender.ListOutbox()
				if len(remOut) != 0 {
					t.Fatalf("expected empty outbox after retirement, got %d", len(remOut))
				}

				prin1, atts1, ok1 := rx.readDelivered(t, msg1.ScopedKey())
				if !ok1 || len(prin1) != 0 || len(atts1) != 0 {
					t.Fatalf("unexpected msg1 delivery: ok=%v len(prin)=%d len(atts)=%d", ok1, len(prin1), len(atts1))
				}
				prin2, atts2, ok2 := rx.readDelivered(t, msg2.ScopedKey())
				if !ok2 || len(prin2) != 0 || len(atts2) != 2 || len(atts2["zero-a.bin"]) != 0 || len(atts2["zero-b.bin"]) != 0 {
					t.Fatalf("unexpected msg2 delivery: ok=%v len(prin)=%d atts=%v", ok2, len(prin2), atts2)
				}
			})

			// -----------------------------------------------------------------
			// 2 & 3. Exact single-chunk fit (L == C) vs. 1 byte over (L == C + 1)
			// -----------------------------------------------------------------
			t.Run("2_ExactSingleChunkFit_And_3_OneByteOverRefusedBeforeBody", func(t *testing.T) {
				const chunkCap = 64 * 1024 // 65,536 bytes

				// 2a. Exact fit L == C (20 KiB principal + 30 KiB att1 + 14 KiB att2 = 64 KiB)
				senderFit := newSender(t)
				rx := fac.build(t)

				pBytes := deterministicBytes(20*1024, 0x11)
				a1Bytes := deterministicBytes(30*1024, 0x22)
				a2Bytes := deterministicBytes(14*1024, 0x33)

				fitMsg, err := senderFit.CreateOutbox(umaispool.OutboxRequest{
					ID:            "20000000-0000-4000-8000-000000000001",
					ExchangeScope: scope,
					Payload:       umaispool.BytesPayload(pBytes).WithMediaType("application/octet-stream"),
					Attachments: []umaispool.AttachmentReader{
						{Name: "part-alpha.bin", MediaType: "application/octet-stream", Reader: bytes.NewReader(a1Bytes)},
						{Name: "part-beta.bin", MediaType: "application/octet-stream", Reader: bytes.NewReader(a2Bytes)},
					},
				})
				if err != nil {
					t.Fatalf("CreateOutbox exact fit: %v", err)
				}
				if fitMsg.TotalContentBytes != chunkCap {
					t.Fatalf("expected TotalContentBytes=%d, got %d", chunkCap, fitMsg.TotalContentBytes)
				}

				rxLimits := umaispool.TransferLimits{
					MaxMessageBytes:     1 << 20, // Message limit permits 1 MiB, so refusal on L=C+1 is strictly single-chunk cap!
					MaxChunkBytes:       chunkCap,
					MaxChunksPerMessage: 1,
					MaxInFlightChunks:   1,
				}
				txLimits := umaispool.TransferLimits{
					MaxMessageBytes:     1 << 20,
					MaxChunkBytes:       128 * 1024,
					MaxChunksPerMessage: 4,
					MaxInFlightChunks:   1,
				}

				epFitA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         senderID,
					PeerIdentity:          receiverID,
					AllowedScopes:         []string{scope},
					Limits:                txLimits,
					Source:                senderFit,
					RequireSignedMessages: true,
				})
				epFitB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         receiverID,
					PeerIdentity:          senderID,
					AllowedScopes:         []string{scope},
					Limits:                rxLimits,
					Sink:                  rx.sink,
					RequireSignedMessages: true,
				})

				statsFitA, _, err := umaispool.SyncPair(context.Background(), epFitA, epFitB)
				if err != nil {
					t.Fatalf("SyncPair exact single-chunk fit: %v", err)
				}
				if statsFitA.PutFramesSent != 1 || statsFitA.ChunkFramesSent != 1 || statsFitA.ChunkBytesSent != chunkCap {
					t.Fatalf("expected 1 PUT + 1 CHUNK of %d bytes, got %+v", chunkCap, statsFitA)
				}
				gotPrin, gotAtts, present := rx.readDelivered(t, fitMsg.ScopedKey())
				if !present || !bytes.Equal(gotPrin, pBytes) || !bytes.Equal(gotAtts["part-alpha.bin"], a1Bytes) || !bytes.Equal(gotAtts["part-beta.bin"], a2Bytes) {
					t.Fatalf("multi-part single-chunk reconstruction mismatch")
				}

				// 3. One byte over single-chunk allowance (L == C + 1 == 65,537 bytes)
				senderOver := newSender(t)
				a2PlusOne := append(append([]byte(nil), a2Bytes...), 0xfe)
				overMsg, err := senderOver.CreateOutbox(umaispool.OutboxRequest{
					ID:            "30000000-0000-4000-8000-000000000001",
					ExchangeScope: scope,
					Payload:       umaispool.BytesPayload(pBytes),
					Attachments: []umaispool.AttachmentReader{
						{Name: "part-alpha.bin", Reader: bytes.NewReader(a1Bytes)},
						{Name: "part-beta.bin", Reader: bytes.NewReader(a2PlusOne)},
					},
				})
				if err != nil {
					t.Fatalf("CreateOutbox L=C+1: %v", err)
				}
				if overMsg.TotalContentBytes != chunkCap+1 {
					t.Fatalf("expected TotalContentBytes=%d, got %d", chunkCap+1, overMsg.TotalContentBytes)
				}

				var callbackRefusals []umaispool.RefusalEvent
				epOverA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         senderID,
					PeerIdentity:          receiverID,
					AllowedScopes:         []string{scope},
					Limits:                txLimits,
					Source:                senderOver,
					RequireSignedMessages: true,
					OnRefusal: func(ev umaispool.RefusalEvent) {
						callbackRefusals = append(callbackRefusals, ev)
					},
				})
				epOverB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         receiverID,
					PeerIdentity:          senderID,
					AllowedScopes:         []string{scope},
					Limits:                rxLimits,
					Sink:                  rx.sink,
					RequireSignedMessages: true,
				})

				statsOverA, _, err := umaispool.SyncPair(context.Background(), epOverA, epOverB)
				if err != nil {
					t.Fatalf("SyncPair L=C+1 refusal session: %v", err)
				}
				// CRITICAL: Zero body frames / zero body bytes may be sent!
				if statsOverA.PutFramesSent != 0 || statsOverA.ChunkFramesSent != 0 || statsOverA.ChunkBytesSent != 0 {
					t.Fatalf("expected 0 PUT/CHUNK frames sent when refused before body, got %+v", statsOverA)
				}
				if len(statsOverA.Refusals) != 1 || len(callbackRefusals) != 1 {
					t.Fatalf("expected 1 RefusalEvent, got stats=%d cb=%d", len(statsOverA.Refusals), len(callbackRefusals))
				}
				refEv := callbackRefusals[0]
				if refEv.Key != overMsg.ScopedKey() ||
					refEv.Outcome != umaispool.OutcomeLimitExceeded ||
					refEv.Retry != umaispool.RetryNever ||
					refEv.LimitName != "max_chunks_per_message" ||
					refEv.PermittedValue == nil || *refEv.PermittedValue != 1 {
					t.Fatalf("unexpected RefusalEvent details: %+v", refEv)
				}
				if _, _, exists := rx.readDelivered(t, overMsg.ScopedKey()); exists {
					t.Fatalf("refused message must not appear in sink")
				}
				stillInOutbox, _ := senderOver.ListOutbox()
				if len(stillInOutbox) != 1 {
					t.Fatalf("refused message must remain in sender outbox until caller handles refusal, got %d", len(stillInOutbox))
				}
			})

			// -----------------------------------------------------------------
			// 4. Policy Refusal & Quota Exhaustion + Recovery
			// -----------------------------------------------------------------
			t.Run("4_PolicyRefusal_And_QuotaBackoffRecovery", func(t *testing.T) {
				sender := newSender(t)
				rx := fac.build(t)

				msg, err := sender.CreateOutbox(umaispool.OutboxRequest{
					ID:            "40000000-0000-4000-8000-000000000001",
					ExchangeScope: scope,
					Payload:       umaispool.BytesPayload([]byte("guarded-payload")),
				})
				if err != nil {
					t.Fatalf("CreateOutbox: %v", err)
				}

				lim := umaispool.DefaultTransferLimits()
				epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         senderID,
					PeerIdentity:          receiverID,
					AllowedScopes:         []string{scope},
					Limits:                lim,
					Source:                sender,
					RequireSignedMessages: true,
				})

				// 4a. Application policy refuses before body
				epPolicyDeny, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         receiverID,
					PeerIdentity:          senderID,
					AllowedScopes:         []string{scope},
					Limits:                lim,
					Sink:                  rx.sink,
					RequireSignedMessages: true,
					AdmissionPolicy: func(_ umaispool.Descriptor, _ [32]byte) umaispool.AdmissionPolicyDecision {
						return umaispool.AdmissionPolicyDecision{Admit: false, Outcome: umaispool.OutcomePolicyRefused}
					},
				})
				stDeny, _, err := umaispool.SyncPair(context.Background(), epA, epPolicyDeny)
				if err != nil {
					t.Fatalf("SyncPair policy deny: %v", err)
				}
				if stDeny.PutFramesSent != 0 || len(stDeny.Refusals) != 1 || stDeny.Refusals[0].Outcome != umaispool.OutcomePolicyRefused {
					t.Fatalf("unexpected policy refusal stats: %+v", stDeny)
				}

				// 4b. Exhaust active attempt capacity on sink (16 default slots), verify OutcomeQuotaUnavailable + RetryAfterBackoff, then release and deliver!
				held := make([]umaispool.SinkAttempt, 0, 16)
				for i := 0; i < 16; i++ {
					var aid [16]byte
					aid[0] = byte(i + 1)
					att, bErr := rx.sink.BeginAttempt(aid, msg.DescriptorBytes, 4096, "", false)
					if bErr != nil {
						t.Fatalf("BeginAttempt slot %d: %v", i, bErr)
					}
					held = append(held, att)
				}

				epQuotaB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         receiverID,
					PeerIdentity:          senderID,
					AllowedScopes:         []string{scope},
					Limits:                lim,
					Sink:                  rx.sink,
					RequireSignedMessages: true,
				})
				stQuota, _, err := umaispool.SyncPair(context.Background(), epA, epQuotaB)
				if err != nil {
					t.Fatalf("SyncPair quota exhausted: %v", err)
				}
				if stQuota.PutFramesSent != 0 || len(stQuota.Refusals) != 1 ||
					stQuota.Refusals[0].Outcome != umaispool.OutcomeQuotaUnavailable ||
					stQuota.Refusals[0].Retry != umaispool.RetryAfterBackoff {
					t.Fatalf("expected OutcomeQuotaUnavailable + RetryAfterBackoff with 0 PUTs, got %+v", stQuota)
				}

				for _, att := range held {
					_ = att.Abort()
				}
				stOK, _, err := umaispool.SyncPair(context.Background(), epA, epQuotaB)
				if err != nil {
					t.Fatalf("SyncPair after quota release: %v", err)
				}
				if len(stOK.Retired) != 1 {
					t.Fatalf("expected retirement after quota recovery, got %+v", stOK)
				}
			})

			// -----------------------------------------------------------------
			// 5. Paged OFFERs (by count and bytes)
			// -----------------------------------------------------------------
			t.Run("5_PagedOffers_CountAndByteLimits", func(t *testing.T) {
				sender := newSender(t)
				rx := fac.build(t)

				const totalMsgs = 11
				for i := 0; i < totalMsgs; i++ {
					_, err := sender.CreateOutbox(umaispool.OutboxRequest{
						ExchangeScope: scope,
						Payload:       umaispool.BytesPayload([]byte{byte(i), 0xaa, 0x55}),
					})
					if err != nil {
						t.Fatalf("CreateOutbox %d: %v", i, err)
					}
				}

				lim := umaispool.DefaultTransferLimits()
				epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         senderID,
					PeerIdentity:          receiverID,
					AllowedScopes:         []string{scope},
					Limits:                lim,
					Source:                sender,
					RequireSignedMessages: true,
					OfferPageMaxCount:     3,   // Force at least 4 OFFER pages
					OfferPageMaxBytes:     400, // Tight byte limit per OFFER page
				})
				epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         receiverID,
					PeerIdentity:          senderID,
					AllowedScopes:         []string{scope},
					Limits:                lim,
					Sink:                  rx.sink,
					RequireSignedMessages: true,
				})

				stA, stB, err := umaispool.SyncPair(context.Background(), epA, epB)
				if err != nil {
					t.Fatalf("SyncPair paged offers: %v", err)
				}
				if len(stA.Retired) != totalMsgs || len(stB.Accepted) != totalMsgs || rx.acceptedCount() != totalMsgs {
					t.Fatalf("paged delivery mismatch: retired=%d accepted=%d sinkCount=%d",
						len(stA.Retired), len(stB.Accepted), rx.acceptedCount())
				}
			})

			// -----------------------------------------------------------------
			// 6. Concurrent attempts for the same message -> at most one acceptance
			// -----------------------------------------------------------------
			t.Run("6_ConcurrentAttempts_AtMostOneDurableAcceptance", func(t *testing.T) {
				sender := newSender(t)
				rx := fac.build(t)

				payload := deterministicBytes(48*1024, 0x7a)
				msg, err := sender.CreateOutbox(umaispool.OutboxRequest{
					ID:            "60000000-0000-4000-8000-000000000001",
					ExchangeScope: scope,
					Payload:       umaispool.BytesPayload(payload),
				})
				if err != nil {
					t.Fatalf("CreateOutbox concurrent: %v", err)
				}

				lim := umaispool.DefaultTransferLimits()
				makePair := func() (*umaispool.Endpoint, *umaispool.Endpoint) {
					epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
						LocalIdentity:         senderID,
						PeerIdentity:          receiverID,
						AllowedScopes:         []string{scope},
						Limits:                lim,
						Source:                sender,
						RequireSignedMessages: true,
					})
					epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
						LocalIdentity:         receiverID,
						PeerIdentity:          senderID,
						AllowedScopes:         []string{scope},
						Limits:                lim,
						Sink:                  rx.sink,
						RequireSignedMessages: true,
					})
					return epA, epB
				}

				var wg sync.WaitGroup
				errs := make([]error, 2)
				for i := 0; i < 2; i++ {
					idx := i
					epA, epB := makePair()
					wg.Add(1)
					go func() {
						defer wg.Done()
						_, _, errs[idx] = umaispool.SyncPair(context.Background(), epA, epB)
					}()
				}
				wg.Wait()
				for i, e := range errs {
					if e != nil {
						t.Fatalf("concurrent session %d failed: %v", i, e)
					}
				}

				if rx.acceptedCount() != 1 {
					t.Fatalf("expected exactly 1 durable acceptance record across concurrent attempts, got %d", rx.acceptedCount())
				}
				active, reserved := rx.stagingStats()
				if active != 0 || reserved != 0 {
					t.Fatalf("expected 0 leaked staging attempts/bytes, got active=%d reserved=%d", active, reserved)
				}
				gotPrin, _, present := rx.readDelivered(t, msg.ScopedKey())
				if !present || !bytes.Equal(gotPrin, payload) {
					t.Fatalf("concurrently delivered message content mismatch")
				}
				rem, _ := sender.ListOutbox()
				if len(rem) != 0 {
					t.Fatalf("expected sender outbox retired after concurrent delivery, got %d", len(rem))
				}
			})

			// -----------------------------------------------------------------
			// 7. Interrupted commit (OutcomeAcceptanceUnknown), lost ACK, & inbox deletion
			// -----------------------------------------------------------------
			t.Run("7_InterruptedCommit_LostAck_And_InboxDeletionReconciliation", func(t *testing.T) {
				sender := newSender(t)
				rx := fac.build(t)

				// 7a. OutcomeAcceptanceUnknown during Commit -> sender retains outbox -> reconnect reconciles without re-sending chunks!
				msgUnknown, err := sender.CreateOutbox(umaispool.OutboxRequest{
					ID:            "70000000-0000-4000-8000-000000000001",
					ExchangeScope: scope,
					Payload:       umaispool.BytesPayload([]byte("commit-interrupted-payload")),
				})
				if err != nil {
					t.Fatalf("CreateOutbox: %v", err)
				}

				lim := umaispool.DefaultTransferLimits()
				epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         senderID,
					PeerIdentity:          receiverID,
					AllowedScopes:         []string{scope},
					Limits:                lim,
					Source:                sender,
					RequireSignedMessages: true,
				})
				epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         receiverID,
					PeerIdentity:          senderID,
					AllowedScopes:         []string{scope},
					Limits:                lim,
					Sink:                  rx.sink,
					RequireSignedMessages: true,
				})

				rx.setUnknownFault(true)
				stFaultA, _, err := umaispool.SyncPair(context.Background(), epA, epB)
				if err != nil {
					t.Fatalf("SyncPair under unresolved commit fault: %v", err)
				}
				if len(stFaultA.Refusals) != 1 ||
					stFaultA.Refusals[0].Outcome != umaispool.OutcomeAcceptanceUnknown ||
					stFaultA.Refusals[0].Retry != umaispool.RetryAfterBackoff {
					t.Fatalf("expected OutcomeAcceptanceUnknown + RetryAfterBackoff, got %+v", stFaultA)
				}
				if out, _ := sender.ListOutbox(); len(out) != 1 {
					t.Fatalf("sender must keep outbox copy while acceptance is unknown, got %d", len(out))
				}

				// Clear fault and reconnect -> pending commit finalizes in LookupAcceptance and ACKs with ZERO chunk re-transfer!
				rx.setUnknownFault(false)
				stRecA, _, err := umaispool.SyncPair(context.Background(), epA, epB)
				if err != nil {
					t.Fatalf("SyncPair reconciliation after unknown commit: %v", err)
				}
				if stRecA.PutFramesSent != 0 || stRecA.ChunkFramesSent != 0 || len(stRecA.Retired) != 1 {
					t.Fatalf("expected 0 PUT/CHUNK re-transfer during reconciliation, got %+v", stRecA)
				}
				gotPrin, _, present := rx.readDelivered(t, msgUnknown.ScopedKey())
				if !present || string(gotPrin) != "commit-interrupted-payload" {
					t.Fatalf("reconciled message missing or corrupted in sink")
				}

				// 7b. Lost ACK + Receiver Inbox Deletion -> Repeat ACK reconciles cleanly on reconnect!
				msgLostAck, err := sender.CreateOutbox(umaispool.OutboxRequest{
					ID:            "70000000-0000-4000-8000-000000000002",
					ExchangeScope: scope,
					Payload:       umaispool.BytesPayload([]byte("deliver-then-drop-ack-then-delete-inbox")),
				})
				if err != nil {
					t.Fatalf("CreateOutbox lost ACK: %v", err)
				}

				cA, cB := dropFirstAckPipe()
				var wg sync.WaitGroup
				var errDropA error
				wg.Add(2)
				go func() {
					defer wg.Done()
					defer cA.Close()
					_, errDropA = epA.RunSyncSession(context.Background(), cA)
				}()
				go func() {
					defer wg.Done()
					defer cB.Close()
					_, _ = epB.RunSyncSession(context.Background(), cB)
				}()
				wg.Wait()

				if errDropA == nil {
					t.Fatalf("expected sender session error when wire drops before ACK arrives")
				}
				if out, _ := sender.ListOutbox(); len(out) != 1 {
					t.Fatalf("expected unacknowledged message to remain in sender outbox, got %d", len(out))
				}

				// Application on receiver consumes and DELETES message content before sender can reconnect!
				rx.deleteContent(t, msgLostAck.ScopedKey())
				if _, _, stillThere := rx.readDelivered(t, msgLostAck.ScopedKey()); stillThere {
					t.Fatalf("expected message content deleted from sink")
				}

				// Reconnect -> receiver's durable acceptance ledger still issues repeat ACK without body transfer!
				stAfterDelA, _, err := umaispool.SyncPair(context.Background(), epA, epB)
				if err != nil {
					t.Fatalf("SyncPair after lost ACK + inbox deletion: %v", err)
				}
				if stAfterDelA.PutFramesSent != 0 || stAfterDelA.ChunkFramesSent != 0 || len(stAfterDelA.Retired) != 1 {
					t.Fatalf("expected repeat ACK retirement with 0 chunks after inbox deletion, got %+v", stAfterDelA)
				}
				if out, _ := sender.ListOutbox(); len(out) != 0 {
					t.Fatalf("expected sender outbox empty after lost-ACK reconciliation, got %d", len(out))
				}
			})

			// -----------------------------------------------------------------
			// 8. Conflicting descriptor under accepted ID -> OutcomeConflict & cannot retire
			// -----------------------------------------------------------------
			t.Run("8_ConflictingDescriptorUnderAcceptedID_OutcomeConflict_NoRetire", func(t *testing.T) {
				sender1 := newSender(t)
				rx := fac.build(t)
				const sharedID = "80000000-0000-4000-8000-000000000001"

				origMsg, err := sender1.CreateOutbox(umaispool.OutboxRequest{
					ID:            sharedID,
					ExchangeScope: scope,
					Payload:       umaispool.BytesPayload([]byte("original-immutable-bytes")),
				})
				if err != nil {
					t.Fatalf("CreateOutbox orig: %v", err)
				}
				origRef, _ := origMsg.DescriptorRefBytes()

				lim := umaispool.DefaultTransferLimits()
				ep1A, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         senderID,
					PeerIdentity:          receiverID,
					AllowedScopes:         []string{scope},
					Limits:                lim,
					Source:                sender1,
					RequireSignedMessages: true,
				})
				epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         receiverID,
					PeerIdentity:          senderID,
					AllowedScopes:         []string{scope},
					Limits:                lim,
					Sink:                  rx.sink,
					RequireSignedMessages: true,
				})
				if _, _, err := umaispool.SyncPair(context.Background(), ep1A, epB); err != nil {
					t.Fatalf("initial delivery failed: %v", err)
				}

				// Fresh sender outbox (e.g. restored backup or buggy producer) publishes DIFFERENT bytes under the SAME ScopedKey!
				sender2 := newSender(t)
				conflictMsg, err := sender2.CreateOutbox(umaispool.OutboxRequest{
					ID:            sharedID,
					ExchangeScope: scope,
					Payload:       umaispool.BytesPayload([]byte("MODIFIED-conflicting-bytes")),
				})
				if err != nil {
					t.Fatalf("CreateOutbox conflicting: %v", err)
				}

				// Verify an ACK bound to origRef CANNOT retire conflictMsg on sender2!
				origReceipt, _ := umaispool.SignDescriptorReceipt(privB, origRef)
				retireErr := sender2.Retire(umaispool.AckConfirmation{
					Key:           conflictMsg.ScopedKey(),
					DescriptorRef: origRef,
					AckReceipt:    origReceipt,
				})
				if !errors.Is(retireErr, umaispool.ErrConflictingDuplicate) {
					t.Fatalf("expected Retire with mismatched DescriptorRef to fail with ErrConflictingDuplicate, got %v", retireErr)
				}

				// Verify wire sync refuses BEFORE body transfer with OutcomeConflict + RetryNever!
				ep2A, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
					LocalIdentity:         senderID,
					PeerIdentity:          receiverID,
					AllowedScopes:         []string{scope},
					Limits:                lim,
					Source:                sender2,
					RequireSignedMessages: true,
				})
				stConfA, _, err := umaispool.SyncPair(context.Background(), ep2A, epB)
				if err != nil {
					t.Fatalf("SyncPair conflict session: %v", err)
				}
				if stConfA.PutFramesSent != 0 || stConfA.ChunkFramesSent != 0 {
					t.Fatalf("conflicting descriptor must be refused before body transfer, got %+v", stConfA)
				}
				if len(stConfA.Refusals) != 1 ||
					stConfA.Refusals[0].Outcome != umaispool.OutcomeConflict ||
					stConfA.Refusals[0].Retry != umaispool.RetryNever {
					t.Fatalf("expected OutcomeConflict + RetryNever, got %+v", stConfA.Refusals)
				}
				if out, _ := sender2.ListOutbox(); len(out) != 1 {
					t.Fatalf("conflicting outbox entry must not be retired, got %d", len(out))
				}
				gotPrin, _, present := rx.readDelivered(t, origMsg.ScopedKey())
				if !present || string(gotPrin) != "original-immutable-bytes" {
					t.Fatalf("original accepted message in sink must remain intact")
				}
			})
		})
	}
}

func TestEndpoint_50MiBSingleChunk_SlowReceiver_BoundedMemory(t *testing.T) {
	const (
		senderID       = "https://host-app.example"
		receiverID     = "https://companion-app.example"
		scope          = "bulk-transfer"
		principalBytes = 30 * 1024 * 1024 // 30 MiB
		attachBytes    = 20 * 1024 * 1024 // 20 MiB
		total50MiB     = principalBytes + attachBytes
	)

	sender, err := umaispool.NewStorage(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatalf("sender NewStorage: %v", err)
	}
	receiver, err := umaispool.NewStorage(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatalf("receiver NewStorage: %v", err)
	}

	prinHash := sha256OfPattern(principalBytes, 0x41)
	attHash := sha256OfPattern(attachBytes, 0x9b)

	msg, err := sender.CreateOutbox(umaispool.OutboxRequest{
		ID:            "50000000-0000-4000-8000-000000000050",
		SenderID:      senderID,
		ReceiverID:    receiverID,
		ExchangeScope: scope,
		Payload:       umaispool.ReaderPayload(newPatternReader(principalBytes, 0x41)).WithMediaType("application/octet-stream"),
		Attachments: []umaispool.AttachmentReader{
			{
				Name:      "dataset-20mib.bin",
				MediaType: "application/octet-stream",
				Reader:    newPatternReader(attachBytes, 0x9b),
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateOutbox 50 MiB: %v", err)
	}
	if msg.TotalContentBytes != total50MiB {
		t.Fatalf("expected 50 MiB total content bytes (%d), got %d", total50MiB, msg.TotalContentBytes)
	}

	limits := umaispool.TransferLimits{
		MaxMessageBytes:     64 * 1024 * 1024,
		MaxChunkBytes:       total50MiB, // Single 50 MiB logical chunk!
		MaxChunksPerMessage: 1,
		MaxInFlightChunks:   1,
	}
	epSender, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: senderID,
		PeerIdentity:  receiverID,
		AllowedScopes: []string{scope},
		Limits:        limits,
		Source:        sender,
	})
	epReceiver, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: receiverID,
		PeerIdentity:  senderID,
		AllowedScopes: []string{scope},
		Limits:        limits,
		Sink:          receiver,
	})

	// Measure baseline live heap after GC before starting the 50 MiB single-chunk stream.
	runtime.GC()
	runtime.GC()
	var baseMem runtime.MemStats
	runtime.ReadMemStats(&baseMem)

	cA, cB, peakInFlightPipeBytes := newSlowReceiverBoundedPipe(16*1024, 150*time.Microsecond)

	var peakHeapDelta uint64
	stopSampler := make(chan struct{})
	var samplerWG sync.WaitGroup
	samplerWG.Add(1)
	go func() {
		defer samplerWG.Done()
		ticker := time.NewTicker(2 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopSampler:
				return
			case <-ticker.C:
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				if m.HeapAlloc > baseMem.HeapAlloc {
					delta := m.HeapAlloc - baseMem.HeapAlloc
					if delta > peakHeapDelta {
						peakHeapDelta = delta
					}
				}
			}
		}
	}()

	var stA, stB umaispool.SessionStats
	var errA, errB error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer cA.Close()
		stA, errA = epSender.RunSyncSession(context.Background(), cA)
	}()
	go func() {
		defer wg.Done()
		defer cB.Close()
		stB, errB = epReceiver.RunSyncSession(context.Background(), cB)
	}()
	wg.Wait()
	close(stopSampler)
	samplerWG.Wait()

	if errA != nil || errB != nil {
		t.Fatalf("50 MiB slow-receiver transfer failed: errA=%v errB=%v", errA, errB)
	}
	if stA.PutFramesSent != 1 || stA.ChunkFramesSent != 1 || stA.ChunkBytesSent != total50MiB {
		t.Fatalf("expected 1 PUT and 1 single 50 MiB CHUNK, got %+v", stA)
	}
	if len(stA.Retired) != 1 || len(stB.Accepted) != 1 {
		t.Fatalf("expected 1 accepted and 1 retired, got A=%+v B=%+v", stA, stB)
	}

	// Verify peak heap growth never buffered the 50 MiB chunk in memory (must stay well below 15 MiB; typically < 2 MiB).
	t.Logf("50 MiB single-chunk slow-receiver metrics: peakHeapDelta=%d bytes (%.2f MiB), peakPipeInFlight=%d bytes",
		peakHeapDelta, float64(peakHeapDelta)/(1024*1024), peakInFlightPipeBytes.Load())
	if peakHeapDelta >= 16*1024*1024 {
		t.Fatalf("50 MiB single-chunk transfer allocated excessive heap: peakHeapDelta=%d bytes (>= 16 MiB)", peakHeapDelta)
	}
	if peakInFlightPipeBytes.Load() > 32*1024 {
		t.Fatalf("expected bounded pipe buffer <= 32 KiB, got %d", peakInFlightPipeBytes.Load())
	}

	// Verify delivered 30 MiB principal and 20 MiB attachment digests by streaming from inbox.
	rcPrin, err := receiver.OpenInboxPart(msg.ScopedKey(), 0)
	if err != nil {
		t.Fatalf("OpenInboxPart(0): %v", err)
	}
	h0 := sha256.New()
	n0, _ := io.Copy(h0, rcPrin)
	_ = rcPrin.Close()
	if n0 != principalBytes || !bytes.Equal(h0.Sum(nil), prinHash[:]) {
		t.Fatalf("delivered 30 MiB principal digest/size mismatch: n=%d", n0)
	}

	rcAtt, err := receiver.OpenInboxPart(msg.ScopedKey(), 1)
	if err != nil {
		t.Fatalf("OpenInboxPart(1): %v", err)
	}
	h1 := sha256.New()
	n1, _ := io.Copy(h1, rcAtt)
	_ = rcAtt.Close()
	if n1 != attachBytes || !bytes.Equal(h1.Sum(nil), attHash[:]) {
		t.Fatalf("delivered 20 MiB attachment digest/size mismatch: n=%d", n1)
	}
}

// -----------------------------------------------------------------------------
// Deterministic Streaming & Transport Fault Helpers
// -----------------------------------------------------------------------------

func deterministicBytes(n int, seed byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(int(seed) + (i * 31) + (i >> 7))
	}
	return out
}

type patternReader struct {
	rem  int64
	pos  int64
	seed byte
}

func newPatternReader(total int64, seed byte) io.Reader {
	return &patternReader{rem: total, seed: seed}
}

func (p *patternReader) Read(buf []byte) (int, error) {
	if p.rem <= 0 {
		return 0, io.EOF
	}
	n := len(buf)
	if int64(n) > p.rem {
		n = int(p.rem)
	}
	for i := 0; i < n; i++ {
		idx := p.pos + int64(i)
		buf[i] = byte(int64(p.seed) + idx*17 + (idx >> 9))
	}
	p.pos += int64(n)
	p.rem -= int64(n)
	return n, nil
}

func sha256OfPattern(total int64, seed byte) [32]byte {
	h := sha256.New()
	_, _ = io.Copy(h, newPatternReader(total, seed))
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// dropFirstAckPipe creates an in-memory duplex pipe where the B->A stream severs immediately
// when Receiver B attempts to write an ACK frame (0x06), simulating a lost ACK after durable commit!
func dropFirstAckPipe() (io.ReadWriteCloser, io.ReadWriteCloser) {
	rAB, wAB := io.Pipe()
	rBA, wBA := io.Pipe()

	endA := &customPipeEnd{r: rBA, w: wAB}
	endB := &ackSeveringWriterEnd{
		r:       rAB,
		w:       wBA,
		peerEnd: endA,
	}
	return endA, endB
}

type customPipeEnd struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (c *customPipeEnd) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *customPipeEnd) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *customPipeEnd) Close() error {
	_ = c.w.Close()
	_ = c.r.Close()
	return nil
}

type ackSeveringWriterEnd struct {
	r       *io.PipeReader
	w       *io.PipeWriter
	peerEnd *customPipeEnd
}

func (a *ackSeveringWriterEnd) Read(p []byte) (int, error) { return a.r.Read(p) }
func (a *ackSeveringWriterEnd) Write(p []byte) (int, error) {
	if len(p) >= 5 && umaispool.FrameType(p[0]) == umaispool.FrameAck {
		_ = a.w.CloseWithError(io.ErrUnexpectedEOF)
		_ = a.r.Close()
		return 0, io.ErrClosedPipe
	}
	return a.w.Write(p)
}
func (a *ackSeveringWriterEnd) Close() error {
	_ = a.w.Close()
	_ = a.r.Close()
	return nil
}

// newSlowReceiverBoundedPipe creates a duplex pipe where Receiver B reads at most maxSliceBytes per read
// with a deliberate pacing pause every 512 KiB, applying real backpressure to Sender A's 50 MiB stream.
func newSlowReceiverBoundedPipe(maxSliceBytes int, delayPer512KiB time.Duration) (io.ReadWriteCloser, io.ReadWriteCloser, *atomic.Int64) {
	rAB, wAB := io.Pipe()
	rBA, wBA := io.Pipe()
	inFlight := &atomic.Int64{}
	peakInFlight := &atomic.Int64{}

	endA := &trackedSenderEnd{
		r:            rBA,
		w:            wAB,
		inFlight:     inFlight,
		peakInFlight: peakInFlight,
	}
	endB := &slowReceiverEnd{
		r:              rAB,
		w:              wBA,
		maxSlice:       maxSliceBytes,
		delayPer512KiB: delayPer512KiB,
		inFlight:       inFlight,
	}
	return endA, endB, peakInFlight
}

type trackedSenderEnd struct {
	r            *io.PipeReader
	w            *io.PipeWriter
	inFlight     *atomic.Int64
	peakInFlight *atomic.Int64
}

func (t *trackedSenderEnd) Read(p []byte) (int, error) { return t.r.Read(p) }
func (t *trackedSenderEnd) Write(p []byte) (int, error) {
	cur := t.inFlight.Add(int64(len(p)))
	for {
		oldPeak := t.peakInFlight.Load()
		if cur <= oldPeak || t.peakInFlight.CompareAndSwap(oldPeak, cur) {
			break
		}
	}
	n, err := t.w.Write(p)
	t.inFlight.Add(-int64(len(p)))
	return n, err
}
func (t *trackedSenderEnd) Close() error {
	_ = t.w.Close()
	_ = t.r.Close()
	return nil
}

type slowReceiverEnd struct {
	r              *io.PipeReader
	w              *io.PipeWriter
	maxSlice       int
	delayPer512KiB time.Duration
	bytesSinceWait int
	inFlight       *atomic.Int64
}

func (s *slowReceiverEnd) Read(p []byte) (int, error) {
	if len(p) > s.maxSlice {
		p = p[:s.maxSlice]
	}
	n, err := s.r.Read(p)
	s.bytesSinceWait += n
	if s.bytesSinceWait >= 512*1024 {
		s.bytesSinceWait = 0
		time.Sleep(s.delayPer512KiB)
	}
	return n, err
}
func (s *slowReceiverEnd) Write(p []byte) (int, error) { return s.w.Write(p) }
func (s *slowReceiverEnd) Close() error {
	_ = s.w.Close()
	_ = s.r.Close()
	return nil
}

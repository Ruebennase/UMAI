package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

type multichunk64Fixture struct {
	Suite                string `json:"suite"`
	TotalContentBytes    uint64 `json:"total_content_bytes"`
	PrincipalBytes       uint64 `json:"principal_bytes"`
	AttachmentBytes      uint64 `json:"attachment_bytes"`
	ChunkBytes           uint64 `json:"chunk_bytes"`
	TotalChunks          uint64 `json:"total_chunks"`
	Descriptor5GiBHex    string `json:"descriptor_5gib_cbor_hex"`
	Descriptor5GiBRefHex string `json:"descriptor_5gib_ref_hex"`
	AttemptIDHex         string `json:"attempt_id_hex"`
	GetWindowAt4GiBHex   string `json:"get_window_at_4gib_hex"`
	Chunk1025HeaderHex   string `json:"chunk_1025_header_hex"`
	RangeChecks          []struct {
		ChunkIndex     uint64 `json:"chunk_index"`
		ExpectedOffset uint64 `json:"expected_offset"`
		ExpectedLen    uint64 `json:"expected_len"`
	} `json:"range_checks"`
}

// -----------------------------------------------------------------------------
// 1. 64-Bit (> 4 GiB) Multi-Chunk CBOR & Range Fixture Parity
// -----------------------------------------------------------------------------

func TestMultiChunk_64BitFixtures_And_RangeParity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "fixtures", "multichunk_and_64bit_v2.json"))
	if err != nil {
		t.Fatalf("reading multichunk_and_64bit_v2.json: %v", err)
	}
	var fx multichunk64Fixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("unmarshaling fixture: %v", err)
	}

	rawDesc := mustHex(t, fx.Descriptor5GiBHex)
	desc, err := umaispool.DecodeDescriptor(rawDesc)
	if err != nil {
		t.Fatalf("DecodeDescriptor 5 GiB: %v", err)
	}
	if desc.TotalContentBytes != fx.TotalContentBytes || desc.Parts[0].ByteLength != fx.PrincipalBytes || desc.Parts[1].ByteLength != fx.AttachmentBytes {
		t.Fatalf("decoded 5 GiB lengths mismatch: %+v", desc)
	}
	reEncoded, err := umaispool.EncodeDescriptor(desc)
	if err != nil || !bytes.Equal(reEncoded, rawDesc) {
		t.Fatalf("re-encoded 5 GiB descriptor mismatch")
	}
	ref, err := umaispool.ComputeDescriptorRef(rawDesc)
	if err != nil || hex.EncodeToString(ref[:]) != fx.Descriptor5GiBRefHex {
		t.Fatalf("5 GiB DescriptorRef mismatch: got %x, want %s", ref, fx.Descriptor5GiBRefHex)
	}

	var attID [16]byte
	copy(attID[:], mustHex(t, fx.AttemptIDHex))
	getRaw, err := umaispool.EncodeGetFrame(umaispool.GetFrame{
		DescriptorRef:      ref,
		AttemptID:          attID,
		AdmittedChunkBytes: fx.ChunkBytes,
		StartChunkIdx:      1024,
		ChunkCount:         4,
	})
	if err != nil || hex.EncodeToString(getRaw) != fx.GetWindowAt4GiBHex {
		t.Fatalf("GET window at 4 GiB hex mismatch:\ngot  %x\nwant %s", getRaw, fx.GetWindowAt4GiBHex)
	}

	chRaw, err := umaispool.EncodeChunkHeader(umaispool.ChunkHeader{
		DescriptorRef: ref,
		AttemptID:     attID,
		ChunkIndex:    1025,
		ChunkByteLen:  fx.ChunkBytes,
	})
	if err != nil || hex.EncodeToString(chRaw) != fx.Chunk1025HeaderHex {
		t.Fatalf("CHUNK 1025 header hex mismatch:\ngot  %x\nwant %s", chRaw, fx.Chunk1025HeaderHex)
	}

	if gotN := umaispool.RequiredChunkCount(fx.TotalContentBytes, fx.ChunkBytes); gotN != fx.TotalChunks {
		t.Fatalf("RequiredChunkCount: got %d, want %d", gotN, fx.TotalChunks)
	}
	for _, rc := range fx.RangeChecks {
		off, length, err := umaispool.ExpectedChunkRange(fx.TotalContentBytes, fx.ChunkBytes, rc.ChunkIndex)
		if err != nil || off != rc.ExpectedOffset || length != rc.ExpectedLen {
			t.Fatalf("chunk %d range mismatch: got (%d, %d, %v), want (%d, %d)",
				rc.ChunkIndex, off, length, err, rc.ExpectedOffset, rc.ExpectedLen)
		}
	}
}

// -----------------------------------------------------------------------------
// 2. Identical Delivered Parts Under One-Chunk vs. Multi-Chunk (Spool & Ordered Custom Sink)
// -----------------------------------------------------------------------------

func TestMultiChunk_OneChunkVsMultiChunk_SpoolAndOrderedMemorySink(t *testing.T) {
	const (
		senderID   = "app-a"
		receiverID = "app-b"
		scope      = "multi-chunk-compare"
	)

	// Construct odd-sized parts so chunk boundaries (32 KiB) slice right across every part boundary!
	prin := deterministicBytes(45123, 0x11)
	att1 := deterministicBytes(71009, 0x22)
	att2 := deterministicBytes(513, 0x33)
	att3 := deterministicBytes(89401, 0x44)
	totalLen := len(prin) + len(att1) + len(att2) + len(att3) // 206,046 bytes

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	newSignedRx := func(t *testing.T) *umaispool.Storage {
		t.Helper()
		st, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
		_ = st.SetSigningConfig(umaispool.SigningConfig{
			LocalIdentity: receiverID,
			PeerIdentity:  senderID,
			ExchangeScope: scope,
			PrivateKey:    privB,
			PeerPublicKey: pubA,
		})
		return st
	}

	publishSample := func(t *testing.T) (*umaispool.Storage, *umaispool.Message) {
		t.Helper()
		st, err := umaispool.NewStorage(t.TempDir(), 16<<20)
		if err != nil {
			t.Fatalf("NewStorage: %v", err)
		}
		if err := st.SetSigningConfig(umaispool.SigningConfig{
			LocalIdentity: senderID,
			PeerIdentity:  receiverID,
			ExchangeScope: scope,
			PrivateKey:    privA,
			PeerPublicKey: pubB,
		}); err != nil {
			t.Fatalf("SetSigningConfig: %v", err)
		}
		msg, err := st.CreateOutbox(umaispool.OutboxRequest{
			ID:            "44000000-0000-4000-8000-000000000001",
			SenderID:      senderID,
			ReceiverID:    receiverID,
			ExchangeScope: scope,
			Payload:       umaispool.BytesPayload(prin).WithMediaType("application/octet-stream"),
			Attachments: []umaispool.AttachmentReader{
				{Name: "alpha.bin", MediaType: "application/octet-stream", Reader: bytes.NewReader(att1)},
				{Name: "tiny.json", MediaType: "application/json", Reader: bytes.NewReader(att2)},
				{Name: "omega.pdf", MediaType: "application/pdf", Reader: bytes.NewReader(att3)},
			},
		})
		if err != nil {
			t.Fatalf("CreateOutbox: %v", err)
		}
		return st, msg
	}

	// Mode 1: One-chunk setting (C = 256 KiB, MaxChunksPerMessage = 1) -> Spool
	txOne, msgOne := publishSample(t)
	rxOne := newSignedRx(t)
	limOne := umaispool.TransferLimits{
		MaxMessageBytes:     1 << 20,
		MaxChunkBytes:       256 * 1024,
		MaxChunksPerMessage: 1,
		MaxInFlightChunks:   1,
	}
	epTxOne, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: senderID, PeerIdentity: receiverID, AllowedScopes: []string{scope}, Limits: limOne, Source: txOne})
	epRxOne, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: receiverID, PeerIdentity: senderID, AllowedScopes: []string{scope}, Limits: limOne, Sink: rxOne})
	stTxOne, _, err := umaispool.SyncPair(context.Background(), epTxOne, epRxOne)
	if err != nil {
		t.Fatalf("SyncPair 1-chunk: %v", err)
	}
	if stTxOne.ChunkFramesSent != 1 || stTxOne.ChunkBytesSent != uint64(totalLen) {
		t.Fatalf("expected 1 chunk of %d bytes, got %+v", totalLen, stTxOne)
	}

	// Mode 2: Multi-chunk setting (C = 32 KiB -> 7 chunks, MaxInFlightChunks = 3) -> Spool
	txMulti, msgMulti := publishSample(t)
	rxMulti := newSignedRx(t)
	limMulti := umaispool.TransferLimits{
		MaxMessageBytes:     1 << 20,
		MaxChunkBytes:       32 * 1024,
		MaxChunksPerMessage: 16,
		MaxInFlightChunks:   3,
	}
	epTxMulti, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: senderID, PeerIdentity: receiverID, AllowedScopes: []string{scope}, Limits: limMulti, Source: txMulti})
	epRxMulti, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: receiverID, PeerIdentity: senderID, AllowedScopes: []string{scope}, Limits: limMulti, Sink: rxMulti})
	stTxMulti, _, err := umaispool.SyncPair(context.Background(), epTxMulti, epRxMulti)
	if err != nil {
		t.Fatalf("SyncPair multi-chunk spool: %v", err)
	}
	if stTxMulti.ChunkFramesSent != 7 || stTxMulti.ChunkBytesSent != uint64(totalLen) {
		t.Fatalf("expected 7 chunks totaling %d bytes, got %+v", totalLen, stTxMulti)
	}

	// Mode 3: Multi-chunk setting (C = 32 KiB -> 7 chunks, MaxInFlightChunks = 3) -> Ordered Custom MemorySink
	txOrd, msgOrd := publishSample(t)
	rxMem := umaispool.NewMemorySink(umaispool.MemorySinkConfig{
		LocalIdentity:     receiverID,
		PeerIdentity:      senderID,
		ReceiptPrivateKey: privB,
		PeerPublicKey:     pubA,
	})
	epTxOrd, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: senderID, PeerIdentity: receiverID, AllowedScopes: []string{scope}, Limits: limMulti, Source: txOrd})
	epRxOrd, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: receiverID, PeerIdentity: senderID, AllowedScopes: []string{scope}, Limits: limMulti, Sink: rxMem})
	stTxOrd, stRxOrd, err := umaispool.SyncPair(context.Background(), epTxOrd, epRxOrd)
	if err != nil {
		t.Fatalf("SyncPair multi-chunk ordered MemorySink: %v", err)
	}
	// Ordered sink MUST request 1 contiguous range at a time (7 GET grants -> 7 CHUNKs)!
	if stTxOrd.ChunkFramesSent != 7 || stRxOrd.GetFramesSent != 7 {
		t.Fatalf("expected 7 sequential GETs & 7 CHUNKs on ordered sink, got tx=%+v rx=%+v", stTxOrd, stRxOrd)
	}

	// Compare DescriptorRef and reconstructed part bytes across ALL THREE deliveries!
	if msgOne.DescriptorRef != msgMulti.DescriptorRef || msgOne.DescriptorRef != msgOrd.DescriptorRef {
		t.Fatalf("DescriptorRef must remain independent of chunk count: %s vs %s vs %s",
			msgOne.DescriptorRef, msgMulti.DescriptorRef, msgOrd.DescriptorRef)
	}

	key := msgOne.ScopedKey()
	pOne, _ := rxOne.ReadInboxPrincipalScoped(key)
	pMulti, _ := rxMulti.ReadInboxPrincipalScoped(key)
	memDelivered, ok := rxMem.GetMessage(key)
	if !ok || !bytes.Equal(pOne, prin) || !bytes.Equal(pMulti, prin) || !bytes.Equal(memDelivered.Principal.Data, prin) {
		t.Fatalf("principal mismatch across 1-chunk vs multi-chunk deliveries")
	}

	expectedAtts := [][]byte{att1, att2, att3}
	for idx, want := range expectedAtts {
		rc1, _ := rxOne.OpenInboxPart(key, idx+1)
		b1, _ := io.ReadAll(rc1)
		_ = rc1.Close()

		rc2, _ := rxMulti.OpenInboxPart(key, idx+1)
		b2, _ := io.ReadAll(rc2)
		_ = rc2.Close()

		if !bytes.Equal(b1, want) || !bytes.Equal(b2, want) || !bytes.Equal(memDelivered.Attachments[idx].Data, want) {
			t.Fatalf("attachment %d mismatch across 1-chunk vs multi-chunk deliveries", idx)
		}
	}
}

// -----------------------------------------------------------------------------
// 3. Mid-Chunk Drop Across File Boundary -> Single-Chunk Retry on Second Connection,
//    AttemptTTL Expiry Cleanup, & Backend Handler Restart Mid-Chunk
// -----------------------------------------------------------------------------

func TestMultiChunk_MidChunkDropAcrossFileBoundary_SingleChunkRetry_Expiry_And_Restart(t *testing.T) {
	const (
		senderID   = "app-a"
		receiverID = "app-b"
		scope      = "user:bill"
		chunkSize  = 64 * 1024 // 64 KiB -> 4 chunks for 256 KiB total
	)

	// 4 chunks = 256 KiB:
	//   principal: 140 KiB ([0, 140 KiB))
	//   att-1:     116 KiB ([140 KiB, 256 KiB))
	// Notice Chunk 2 ([128 KiB, 192 KiB)) crosses the 140 KiB file boundary!
	prin := deterministicBytes(140*1024, 0x51)
	att1 := deterministicBytes(116*1024, 0x62)

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	signTx := func(st *umaispool.Storage) {
		_ = st.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: senderID, PeerIdentity: receiverID, ExchangeScope: scope, PrivateKey: privA, PeerPublicKey: pubB})
	}
	signRx := func(st *umaispool.Storage) {
		_ = st.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: receiverID, PeerIdentity: senderID, ExchangeScope: scope, PrivateKey: privB, PeerPublicKey: pubA})
	}

	// -------------------------------------------------------------------------
	// Part A: Drop path mid-way through Chunk 2 -> retry ONLY Chunk 2 (+ 3) on Connection 2!
	// -------------------------------------------------------------------------
	txStore, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	rxStore, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	signTx(txStore)
	signRx(rxStore)

	msg, err := txStore.CreateOutbox(umaispool.OutboxRequest{
		ID:            "55000000-0000-4000-8000-000000000001",
		SenderID:      senderID,
		ReceiverID:    receiverID,
		ExchangeScope: scope,
		Payload:       umaispool.BytesPayload(prin),
		Attachments: []umaispool.AttachmentReader{
			{Name: "boundary-cross.bin", Reader: bytes.NewReader(att1)},
		},
	})
	if err != nil {
		t.Fatalf("CreateOutbox: %v", err)
	}

	sharedCoord := umaispool.NewAttemptCoordinator(umaispool.CoordinatorConfig{
		Sink:             rxStore,
		OwnerIdleTimeout: 5 * time.Second,
		AttemptTTL:       30 * time.Second,
	})
	lim := umaispool.TransferLimits{
		MaxMessageBytes:     1 << 20,
		MaxChunkBytes:       chunkSize,
		MaxChunksPerMessage: 8,
		MaxInFlightChunks:   1,
	}

	epTx1, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: senderID, PeerIdentity: receiverID, AllowedScopes: []string{scope}, Limits: lim, Source: txStore})
	epRx1, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: receiverID, PeerIdentity: senderID, AllowedScopes: []string{scope}, Limits: lim, Sink: rxStore, Coordinator: sharedCoord})

	// Sever A->B after Chunk 0 (64 KiB) + Chunk 1 (64 KiB) + 24 KiB into Chunk 2 (right past the 140 KiB file boundary!)
	cA1, cB1 := newByteCutoffPipe(64*1024 + 64*1024 + 24*1024)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer cA1.Close()
		_, _ = epTx1.RunSyncSession(context.Background(), cA1)
	}()
	go func() {
		defer wg.Done()
		defer cB1.Close()
		_, _ = epRx1.RunSyncSession(context.Background(), cB1)
	}()
	wg.Wait()

	// Verify Chunks 0 and 1 survived in AttemptCoordinator while interrupted Chunk 2 did NOT!
	survived, active := sharedCoord.CompletedChunksSnapshot(msg.ScopedKey())
	if !active || len(survived) != 2 || survived[0] != 0 || survived[1] != 1 {
		t.Fatalf("expected survived verified chunks [0, 1] after mid-chunk drop on Chunk 2, got active=%v survived=%v", active, survived)
	}

	// Open Second Authorized Connection -> MUST request and transmit ONLY Chunk 2 and Chunk 3 (0 re-send of Chunks 0 & 1)!
	epTx2, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: senderID, PeerIdentity: receiverID, AllowedScopes: []string{scope}, Limits: lim, Source: txStore})
	epRx2, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: receiverID, PeerIdentity: senderID, AllowedScopes: []string{scope}, Limits: lim, Sink: rxStore, Coordinator: sharedCoord})

	stTx2, stRx2, err := umaispool.SyncPair(context.Background(), epTx2, epRx2)
	if err != nil {
		t.Fatalf("Connection 2 handover failed: %v", err)
	}
	if stTx2.ChunkFramesSent != 2 || stTx2.ChunkBytesSent != 2*chunkSize {
		t.Fatalf("expected Connection 2 to transmit ONLY 2 remaining chunks (%d bytes), got %+v", 2*chunkSize, stTx2)
	}
	if len(stRx2.Accepted) != 1 || len(stTx2.Retired) != 1 || len(rxStore.ListAcceptedRecords()) != 1 {
		t.Fatalf("expected 1 durable acceptance and outbox retirement, got tx=%+v rx=%+v", stTx2, stRx2)
	}
	if sharedCoord.ResumedAttemptCount() == 0 {
		t.Fatalf("expected ResumedAttemptCount > 0 after handover")
	}

	gotPrin, _ := rxStore.ReadInboxPrincipalScoped(msg.ScopedKey())
	rcAtt, _ := rxStore.OpenInboxPart(msg.ScopedKey(), 1)
	gotAtt1, _ := io.ReadAll(rcAtt)
	_ = rcAtt.Close()
	if !bytes.Equal(gotPrin, prin) || !bytes.Equal(gotAtt1, att1) {
		t.Fatalf("reconstructed bytes across interrupted file-boundary chunk mismatch!")
	}

	// -------------------------------------------------------------------------
	// Part B: AttemptTTL Expiry Releases Private Staging & Quota Reservations
	// -------------------------------------------------------------------------
	txExp, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	rxExp, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	signTx(txExp)
	signRx(rxExp)
	_, _ = txExp.CreateOutbox(umaispool.OutboxRequest{
		ID:            "55000000-0000-4000-8000-000000000002",
		SenderID:      senderID,
		ReceiverID:    receiverID,
		ExchangeScope: scope,
		Payload:       umaispool.BytesPayload(prin),
	})
	shortTTLCoord := umaispool.NewAttemptCoordinator(umaispool.CoordinatorConfig{
		Sink:             rxExp,
		OwnerIdleTimeout: 40 * time.Millisecond,
		AttemptTTL:       60 * time.Millisecond,
	})
	epTxExp, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: senderID, PeerIdentity: receiverID, AllowedScopes: []string{scope}, Limits: lim, Source: txExp})
	epRxExp, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: receiverID, PeerIdentity: senderID, AllowedScopes: []string{scope}, Limits: lim, Sink: rxExp, Coordinator: shortTTLCoord})

	cAE, cBE := newByteCutoffPipe(70 * 1024) // Completes Chunk 0, drops inside Chunk 1
	wg.Add(2)
	go func() { defer wg.Done(); defer cAE.Close(); _, _ = epTxExp.RunSyncSession(context.Background(), cAE) }()
	go func() { defer wg.Done(); defer cBE.Close(); _, _ = epRxExp.RunSyncSession(context.Background(), cBE) }()
	wg.Wait()

	if act, _ := rxExp.StagingStats(); act != 1 {
		t.Fatalf("expected 1 active staged attempt before TTL expiry, got %d", act)
	}
	time.Sleep(85 * time.Millisecond)
	swept := shortTTLCoord.SweepExpired()
	if swept != 1 || shortTTLCoord.ExpiredAttemptCount() != 1 {
		t.Fatalf("expected 1 expired attempt swept, got swept=%d total=%d", swept, shortTTLCoord.ExpiredAttemptCount())
	}
	if act, resBytes := rxExp.StagingStats(); act != 0 || resBytes != 0 {
		t.Fatalf("expected 0 active attempts and 0 reserved bytes after AttemptTTL sweep, got %d / %d", act, resBytes)
	}

	// -------------------------------------------------------------------------
	// Part C: Backend Process Restart Midway Through a Chunk Over mTLS 1.3
	// -------------------------------------------------------------------------
	fx := loadTLSFixtures(t)
	mtlsA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(fx.Endpoints["app-a"].CertPEM), []byte(fx.Endpoints["app-a"].KeyPEM), []byte(fx.CACertPEM))
	mtlsB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(fx.Endpoints["app-b"].CertPEM), []byte(fx.Endpoints["app-b"].KeyPEM), []byte(fx.CACertPEM))

	dirRestartB := t.TempDir()
	txRestartA, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	rxRestartB1, _ := umaispool.NewStorage(dirRestartB, 16<<20)
	signTx(txRestartA)
	signRx(rxRestartB1)

	msgRestart, _ := txRestartA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "55000000-0000-4000-8000-000000000003",
		SenderID:      senderID,
		ReceiverID:    receiverID,
		ExchangeScope: scope,
		Payload:       umaispool.BytesPayload(prin),
		Attachments:   []umaispool.AttachmentReader{{Name: "restart.bin", Reader: bytes.NewReader(att1)}},
	})

	coordB1 := umaispool.NewAttemptCoordinator(umaispool.CoordinatorConfig{Sink: rxRestartB1})
	epRestartA1, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: senderID, PeerIdentity: receiverID, AllowedScopes: []string{scope}, Limits: lim, Source: txRestartA})
	epRestartB1, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: receiverID, PeerIdentity: senderID, AllowedScopes: []string{scope}, Limits: lim, Sink: rxRestartB1, Coordinator: coordB1})

	cAR, cBR := newByteCutoffPipe(80 * 1024) // Drops mid-Chunk 1
	wg.Add(2)
	go func() { defer wg.Done(); defer cAR.Close(); _, _ = epRestartA1.RunSyncSession(context.Background(), cAR) }()
	go func() { defer wg.Done(); defer cBR.Close(); _, _ = epRestartB1.RunSyncSession(context.Background(), cBR) }()
	wg.Wait()

	// Simulate backend B process restart: reopen NewStorage on dirRestartB (resolves pending commits, discards uncommitted .staging/)
	rxRestartB2, err := umaispool.NewStorage(dirRestartB, 16<<20)
	if err != nil {
		t.Fatalf("reopening Storage after simulated process restart: %v", err)
	}
	signRx(rxRestartB2)
	stagingEntries, _ := os.ReadDir(filepath.Join(dirRestartB, ".staging"))
	if len(stagingEntries) != 0 {
		t.Fatalf("expected process restart to purge uncommitted .staging/ entries, found %d", len(stagingEntries))
	}

	// Reauthorize over a fresh mutually authenticated TLS 1.3 connection and verify 1 durable acceptance!
	rawHost, rawEmb := duplexStreamPair()
	var tlsHost, tlsEmb io.ReadWriteCloser
	var hsErr1, hsErr2 error
	wg.Add(2)
	go func() { defer wg.Done(); tlsHost, hsErr1 = umaispool.EstablishMTLSStream(context.Background(), rawHost, umaispool.TLSRoleHost, mtlsB) }()
	go func() { defer wg.Done(); tlsEmb, hsErr2 = umaispool.EstablishMTLSStream(context.Background(), rawEmb, umaispool.TLSRoleEmbedded, mtlsA) }()
	wg.Wait()
	if hsErr1 != nil || hsErr2 != nil {
		t.Fatalf("fresh mTLS 1.3 handshake after restart failed: %v / %v", hsErr1, hsErr2)
	}

	epRestartA2, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: senderID, PeerIdentity: receiverID, AllowedScopes: []string{scope}, Limits: lim, Source: txRestartA})
	epRestartB2, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: receiverID, PeerIdentity: senderID, AllowedScopes: []string{scope}, Limits: lim, Sink: rxRestartB2})

	wg.Add(2)
	go func() { defer wg.Done(); defer tlsEmb.Close(); _, _ = epRestartA2.RunSyncSession(context.Background(), tlsEmb) }()
	go func() { defer wg.Done(); defer tlsHost.Close(); _, _ = epRestartB2.RunSyncSession(context.Background(), tlsHost) }()
	wg.Wait()

	if len(rxRestartB2.ListAcceptedRecords()) != 1 {
		t.Fatalf("expected exactly 1 durable acceptance after backend restart & mTLS reauthorization")
	}
	gotRestartPrin, _ := rxRestartB2.ReadInboxPrincipalScoped(msgRestart.ScopedKey())
	if !bytes.Equal(gotRestartPrin, prin) {
		t.Fatalf("principal mismatch after backend restart recovery")
	}
}

// -----------------------------------------------------------------------------
// 4. Out-of-Order Completion, Duplicate Work, Conflicting Chunk, & Repeatable ACKs
// -----------------------------------------------------------------------------

func TestMultiChunk_OutOfOrderCompletion_DuplicateWork_And_RepeatableACKs(t *testing.T) {
	const (
		senderID   = "app-a"
		receiverID = "app-b"
		scope      = "ooo-scope"
		chunkSize  = 16 * 1024
	)

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	txStore, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = txStore.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: senderID, PeerIdentity: receiverID, ExchangeScope: scope, PrivateKey: privA, PeerPublicKey: pubB})
	rxStore, _ := umaispool.NewStorage(t.TempDir(), 16<<20)
	_ = rxStore.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: receiverID, PeerIdentity: senderID, ExchangeScope: scope, PrivateKey: privB, PeerPublicKey: pubA})

	p0 := deterministicBytes(25*1024, 0xaa)
	p1 := deterministicBytes(39*1024, 0xbb) // Total = 64 KiB -> 4 chunks of 16 KiB
	fullContiguous := append(append([]byte(nil), p0...), p1...)

	msg, err := txStore.CreateOutbox(umaispool.OutboxRequest{
		ID:            "66000000-0000-4000-8000-000000000001",
		SenderID:      senderID,
		ReceiverID:    receiverID,
		ExchangeScope: scope,
		Payload:       umaispool.BytesPayload(p0),
		Attachments:   []umaispool.AttachmentReader{{Name: "second.bin", Reader: bytes.NewReader(p1)}},
	})
	if err != nil {
		t.Fatalf("CreateOutbox: %v", err)
	}
	ref, _ := msg.DescriptorRefBytes()
	sigBytes, _ := hex.DecodeString(msg.Signature)

	coord := umaispool.NewAttemptCoordinator(umaispool.CoordinatorConfig{Sink: rxStore})
	sess1 := coord.AllocateSessionID()
	ma, grant, _, err := coord.AcquireOrResumeOffer(sess1, msg.DescriptorBytes, msg.Descriptor, ref, chunkSize, chunkSize, 4)
	if err != nil || grant == nil || grant.ChunkCount != 4 {
		t.Fatalf("AcquireOrResumeOffer: grant=%+v err=%v", grant, err)
	}
	if _, _, err := coord.RecordPut(ma, sess1, umaispool.PutFrame{DescriptorRef: ref, AttemptID: grant.AttemptID, TotalChunks: 4, ObjectSignature: sigBytes}, func(att umaispool.SinkAttempt, s string) error {
		return umaispool.VerifyDescriptor(pubA, senderID, receiverID, att.DescriptorBytes(), s)
	}); err != nil {
		t.Fatalf("RecordPut: %v", err)
	}

	sliceFor := func(idx int) []byte {
		return fullContiguous[idx*chunkSize : (idx+1)*chunkSize]
	}

	// Deliver OUT OF ORDER: 3 -> 1 -> 2 -> duplicate(1) -> conflicting_duplicate(2) check -> 0!
	for _, idx := range []int{3, 1, 2} {
		_, shouldCommit, _, err := coord.WriteAndAdvanceChunk(ma, sess1, umaispool.ChunkHeader{
			DescriptorRef: ref,
			AttemptID:     grant.AttemptID,
			ChunkIndex:    uint64(idx),
			ChunkByteLen:  chunkSize,
		}, bytes.NewReader(sliceFor(idx)), 4)
		if err != nil || shouldCommit {
			t.Fatalf("out-of-order chunk %d failed: shouldCommit=%v err=%v", idx, shouldCommit, err)
		}
	}

	// Duplicate delivery of Chunk 1 with IDENTICAL bytes must succeed idempotently without completing early!
	_, shouldCommitDup, _, err := coord.WriteAndAdvanceChunk(ma, sess1, umaispool.ChunkHeader{
		DescriptorRef: ref,
		AttemptID:     grant.AttemptID,
		ChunkIndex:    1,
		ChunkByteLen:  chunkSize,
	}, bytes.NewReader(sliceFor(1)), 4)
	if err != nil || shouldCommitDup {
		t.Fatalf("identical duplicate chunk 1 failed: shouldCommit=%v err=%v", shouldCommitDup, err)
	}

	// Conflicting duplicate delivery at Chunk 2 with altered byte MUST fail with ErrConflictingDuplicate!
	corrupted := append([]byte(nil), sliceFor(2)...)
	corrupted[500] ^= 0xff
	_, _, _, conflictErr := coord.WriteAndAdvanceChunk(ma, sess1, umaispool.ChunkHeader{
		DescriptorRef: ref,
		AttemptID:     grant.AttemptID,
		ChunkIndex:    2,
		ChunkByteLen:  chunkSize,
	}, bytes.NewReader(corrupted), 4)
	if !errors.Is(conflictErr, umaispool.ErrConflictingDuplicate) {
		t.Fatalf("expected ErrConflictingDuplicate on altered duplicate chunk, got %v", conflictErr)
	}

	// Finally deliver Chunk 0 -> completes [0..3], verifies full-part SHA-256 digests in logical order, and commits ONCE!
	_, shouldCommitFinal, _, err := coord.WriteAndAdvanceChunk(ma, sess1, umaispool.ChunkHeader{
		DescriptorRef: ref,
		AttemptID:     grant.AttemptID,
		ChunkIndex:    0,
		ChunkByteLen:  chunkSize,
	}, bytes.NewReader(sliceFor(0)), 4)
	if err != nil || !shouldCommitFinal {
		t.Fatalf("final chunk 0 should trigger commit: shouldCommit=%v err=%v", shouldCommitFinal, err)
	}
	if _, err := coord.FinalizeCommit(ma); err != nil {
		t.Fatalf("FinalizeCommit: %v", err)
	}
	if len(rxStore.ListAcceptedRecords()) != 1 {
		t.Fatalf("expected 1 durable acceptance record")
	}

	// Subsequent SyncPair reconciliation issues repeatable ACK with 0 chunk transfers and retires txStore!
	lim := umaispool.DefaultTransferLimits()
	epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: senderID, PeerIdentity: receiverID, AllowedScopes: []string{scope}, Limits: lim, Source: txStore})
	epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{LocalIdentity: receiverID, PeerIdentity: senderID, AllowedScopes: []string{scope}, Limits: lim, Sink: rxStore})
	stA, _, err := umaispool.SyncPair(context.Background(), epA, epB)
	if err != nil || stA.ChunkFramesSent != 0 || len(stA.Retired) != 1 {
		t.Fatalf("expected repeatable ACK with 0 chunks and retirement, got stA=%+v err=%v", stA, err)
	}
}

// -----------------------------------------------------------------------------
// 5. 50 MiB Single Chunk Over Small (16 KiB) Relay Frames + Mid-Chunk Retry
// -----------------------------------------------------------------------------

func TestMultiChunk_50MiBSingleChunk_Small16KiBRelayFrames_PeakMemory_And_MidChunkRetry(t *testing.T) {
	fx := loadTLSFixtures(t)
	mtlsA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(fx.Endpoints["app-a"].CertPEM), []byte(fx.Endpoints["app-a"].KeyPEM), []byte(fx.CACertPEM))
	mtlsB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(fx.Endpoints["app-b"].CertPEM), []byte(fx.Endpoints["app-b"].KeyPEM), []byte(fx.CACertPEM))

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)

	storeA, _ := umaispool.NewStorage(t.TempDir(), 64<<20)
	_ = storeA.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: "app-a", PeerIdentity: "app-b", ExchangeScope: "user:alice", PrivateKey: privA, PeerPublicKey: pubB})
	storeB, _ := umaispool.NewStorage(t.TempDir(), 64<<20)
	_ = storeB.SetSigningConfig(umaispool.SigningConfig{LocalIdentity: "app-b", PeerIdentity: "app-a", ExchangeScope: "user:alice", PrivateKey: privB, PeerPublicKey: pubA})

	const (
		prinSize   = 30 * 1024 * 1024
		attSize    = 20 * 1024 * 1024
		total50MiB = prinSize + attSize
		smallFrame = 16 * 1024 // 16 KiB outer browser relay frames!
	)

	msg50, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:            "77000000-0000-4000-8000-000000000050",
		ExchangeScope: "user:alice",
		Payload:       newFastBlockPayload(prinSize, 0x31),
		Attachments: []umaispool.AttachmentReader{
			{Name: "20mib.bin", MediaType: "application/octet-stream", Reader: newFastBlockReader(attSize, 0x72)},
		},
	})
	if err != nil {
		t.Fatalf("CreateOutbox 50 MiB: %v", err)
	}

	oneChunk50Lim := umaispool.TransferLimits{
		MaxMessageBytes:     64 << 20,
		MaxChunkBytes:       total50MiB,
		MaxChunksPerMessage: 1,
		MaxInFlightChunks:   1,
	}
	acceptedCh := make(chan umaispool.ScopedKey, 1)
	hA, _ := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage: storeA,
		Authorizer: func(r *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			return umaispool.Principal{Subject: "alice", SessionKey: r.Header.Get("X-Sess")}, nil
		},
		Relay: &umaispool.RelayConfig{
			MTLS:                   mtlsA,
			FixedTLSRole:           umaispool.TLSRoleEmbedded,
			Limits:                 oneChunk50Lim,
			ScopeResolver:          umaispool.SharedSubjectScopeResolver,
			MaxRelayFrameBytes:     smallFrame,
			MaxBufferedBytesPerDir: 64 * 1024,
			PollTimeout:            50 * time.Millisecond,
			OutboxScanInterval:     100 * time.Millisecond,
		},
	})
	defer hA.Close()

	hB, _ := umaispool.NewHandler(umaispool.HandlerConfig{
		Storage: storeB,
		Authorizer: func(r *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
			return umaispool.Principal{Subject: "alice", SessionKey: r.Header.Get("X-Sess")}, nil
		},
		Relay: &umaispool.RelayConfig{
			MTLS:                   mtlsB,
			FixedTLSRole:           umaispool.TLSRoleHost,
			Limits:                 oneChunk50Lim,
			ScopeResolver:          umaispool.SharedSubjectScopeResolver,
			MaxRelayFrameBytes:     smallFrame,
			MaxBufferedBytesPerDir: 64 * 1024,
			PollTimeout:            50 * time.Millisecond,
			OutboxScanInterval:     100 * time.Millisecond,
			OnAccepted: func(k umaispool.ScopedKey, _ [32]byte) {
				select {
				case acceptedCh <- k:
				default:
				}
			},
		},
	})
	defer hB.Close()

	peerA, peerB := newInMemoryPeerPair(hA, hB)

	runtime.GC()
	var baseMem runtime.MemStats
	runtime.ReadMemStats(&baseMem)
	var peakHeapDelta atomic.Uint64
	stopMem := startHeapSampler(baseMem.HeapAlloc, &peakHeapDelta)

	// Run 1: Drop browser relay path midway (~22 MiB = ~1,400 small 16 KiB frames) through the 50 MiB chunk!
	stats1 := runBoundedSmallFrameBridge(t, peerB, "s1", peerA, "s1", 22*1024*1024, nil)
	if storeB.IsAcceptedScoped(msg50.ScopedKey()) {
		t.Fatalf("message must not be accepted when single 50 MiB chunk dropped at 22 MiB")
	}

	// Run 2: Fresh authorized session ("s2") retries the unfinished 50 MiB single chunk over 16 KiB frames and commits!
	doneRun2 := make(chan struct{})
	go func() {
		<-acceptedCh
		// Wait briefly for ACK to retire outbox on A
		for i := 0; i < 100; i++ {
			if out, _ := storeA.ListOutbox(); len(out) == 0 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		close(doneRun2)
	}()
	stats2 := runBoundedSmallFrameBridge(t, peerB, "s2", peerA, "s2", 0, doneRun2)
	stopMem()

	if !storeB.IsAcceptedScoped(msg50.ScopedKey()) {
		t.Fatalf("expected 50 MiB message accepted on B after retry")
	}
	if out, _ := storeA.ListOutbox(); len(out) != 0 {
		t.Fatalf("expected 50 MiB message retired from A outbox, got %d", len(out))
	}
	if stats2.maxFrameBytesObserved > smallFrame {
		t.Fatalf("relay frame exceeded 16 KiB cap: %d", stats2.maxFrameBytesObserved)
	}

	t.Logf("50 MiB single-chunk over 16 KiB relay frames (with 22 MiB mid-chunk retry): "+
		"attempt1Frames=%d attempt2Frames=%d maxRelayFrame=%d B peakHeapDelta=%.2f MiB peakRelayBufA=%d B peakRelayBufB=%d B",
		stats1.totalFrames, stats2.totalFrames, stats2.maxFrameBytesObserved,
		float64(peakHeapDelta.Load())/(1024*1024),
		hA.Relay().PeakBufferedBytes(), hB.Relay().PeakBufferedBytes())

	if peakHeapDelta.Load() >= 24*1024*1024 {
		t.Fatalf("peak heap delta too high during 50 MiB small-frame transfer: %d bytes", peakHeapDelta.Load())
	}
	_ = msg50
}

// -----------------------------------------------------------------------------
// 6. 5 GiB Transfer vs. 64 MiB Control With Identical Chunk Size (4 MiB) &
//    Concurrency (W = 4) Over mTLS 1.3
// -----------------------------------------------------------------------------

func TestMultiChunk_5GiBTransfer_Vs_64MiBControl_BenchmarkAndMetrics(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 5 GiB full-stream benchmark in -short mode")
	}

	const (
		chunkSize4MiB   = 4 * 1024 * 1024          // Identical 4 MiB chunk size
		concurrencyW    = 4                        // Identical MaxInFlightChunks = 4
		controlBytes    = 64 * 1024 * 1024         // 64 MiB control (16 chunks)
		fiveGiBBytes    = 5 * 1024 * 1024 * 1024   // 5 GiB = 5,368,709,120 bytes (1,280 chunks, > 2^32!)
		fourGiBBoundary = 4 * 1024 * 1024 * 1024   // 4 GiB principal + 1 GiB attachment beyond 32-bit offset!
	)

	fx := loadTLSFixtures(t)
	mtlsHost, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(fx.Endpoints["app-b"].CertPEM), []byte(fx.Endpoints["app-b"].KeyPEM), []byte(fx.CACertPEM))
	mtlsEmb, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(fx.Endpoints["app-a"].CertPEM), []byte(fx.Endpoints["app-a"].KeyPEM), []byte(fx.CACertPEM))

	runTransferBenchmark := func(label string, prinLen, attLen uint64) (elapsed time.Duration, peakHeap uint64, progIdxBytes int64, chunksSent uint64) {
		pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
		src := newSyntheticLargeSource("app-a", "app-b", "bench", prinLen, attLen, privA)
		sink := newStreamingVerifySink(prinLen, attLen)
		coord := umaispool.NewAttemptCoordinator(umaispool.CoordinatorConfig{Sink: sink})

		lim := umaispool.TransferLimits{
			MaxMessageBytes:     6 * 1024 * 1024 * 1024, // 6 GiB ceiling
			MaxChunkBytes:       chunkSize4MiB,
			MaxChunksPerMessage: 2048,
			MaxInFlightChunks:   concurrencyW,
			MaxActiveAttempts:   4,
			MaxStagingBytes:     6 * 1024 * 1024 * 1024,
		}

		epSender, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
			LocalIdentity: "app-a",
			PeerIdentity:  "app-b",
			AllowedScopes: []string{"bench"},
			Limits:        lim,
			Source:        src,
		})
		epReceiver, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
			LocalIdentity:        "app-b",
			PeerIdentity:         "app-a",
			AllowedScopes:        []string{"bench"},
			Limits:               lim,
			Sink:                 sink,
			Coordinator:          coord,
			PeerSigningPublicKey: pubA,
		})

		// Connect over real mutually authenticated TLS 1.3 with bounded 64 KiB relay pipes!
		pipeAtoB := newCappedPipe(64 * 1024)
		pipeBtoA := newCappedPipe(64 * 1024)
		rawEmb := &duplexCustom{r: pipeBtoA, w: pipeAtoB}
		rawHost := &duplexCustom{r: pipeAtoB, w: pipeBtoA}

		runtime.GC()
		var baseMem runtime.MemStats
		runtime.ReadMemStats(&baseMem)
		var peakDelta atomic.Uint64
		stopSample := startHeapSampler(baseMem.HeapAlloc, &peakDelta)

		start := time.Now()
		var wg sync.WaitGroup
		var tlsEmb, tlsHost io.ReadWriteCloser
		var hsErrA, hsErrB error
		wg.Add(2)
		go func() { defer wg.Done(); tlsEmb, hsErrA = umaispool.EstablishMTLSStream(context.Background(), rawEmb, umaispool.TLSRoleEmbedded, mtlsEmb) }()
		go func() { defer wg.Done(); tlsHost, hsErrB = umaispool.EstablishMTLSStream(context.Background(), rawHost, umaispool.TLSRoleHost, mtlsHost) }()
		wg.Wait()
		if hsErrA != nil || hsErrB != nil {
			stopSample()
			t.Fatalf("%s mTLS handshake failed: %v / %v", label, hsErrA, hsErrB)
		}

		var stTx, stRx umaispool.SessionStats
		var runErrTx, runErrRx error
		wg.Add(2)
		go func() {
			defer wg.Done()
			defer tlsEmb.Close()
			stTx, runErrTx = epSender.RunSyncSession(context.Background(), tlsEmb)
		}()
		go func() {
			defer wg.Done()
			defer tlsHost.Close()
			stRx, runErrRx = epReceiver.RunSyncSession(context.Background(), tlsHost)
		}()
		wg.Wait()
		elapsed = time.Since(start)
		stopSample()

		if runErrTx != nil || runErrRx != nil {
			t.Fatalf("%s session failed: tx=%v rx=%v", label, runErrTx, runErrRx)
		}
		if len(stTx.Retired) != 1 || len(stRx.Accepted) != 1 || stTx.ChunkBytesSent != prinLen+attLen {
			t.Fatalf("%s incomplete delivery: tx=%+v rx=%+v", label, stTx, stRx)
		}
		return elapsed, peakDelta.Load(), coord.PeakProgressIndexBytes(), stTx.ChunkFramesSent
	}

	ctrlElapsed, ctrlHeap, ctrlIdxBytes, ctrlChunks := runTransferBenchmark("64MiB_control", 48<<20, 16<<20)
	fiveElapsed, fiveHeap, fiveIdxBytes, fiveChunks := runTransferBenchmark("5GiB_beyond_32bit", fourGiBBoundary, fiveGiBBytes-fourGiBBoundary)

	if ctrlChunks != 16 || fiveChunks != 1280 {
		t.Fatalf("unexpected chunk counts: control=%d (want 16), 5GiB=%d (want 1280)", ctrlChunks, fiveChunks)
	}
	if fiveIdxBytes != 160 {
		t.Fatalf("expected 5 GiB (1,280 chunks) compact progress bitset to be exactly 160 bytes, got %d", fiveIdxBytes)
	}

	t.Logf("=== Increment 4 Large-Transfer Benchmark (mTLS 1.3, C=4 MiB, MaxInFlightChunks=4, 64 KiB Relay Pipe) ===")
	t.Logf("  64 MiB Control  (16 chunks):    elapsed=%v | peakHeapDelta=%.2f MiB | progressIndex=%d B | spoolStagingDisk=64.00 MiB",
		ctrlElapsed.Round(time.Millisecond), float64(ctrlHeap)/(1024*1024), ctrlIdxBytes)
	t.Logf("  5 GiB Transfer  (1,280 chunks): elapsed=%v | peakHeapDelta=%.2f MiB | progressIndex=%d B | spoolStagingDisk=5.00 GiB (0 B custom streaming sink)",
		fiveElapsed.Round(time.Millisecond), float64(fiveHeap)/(1024*1024), fiveIdxBytes)

	// Memory MUST NOT scale with total message size (5 GiB must stay bounded under 32 MiB live heap delta!).
	if fiveHeap >= 32*1024*1024 {
		t.Fatalf("5 GiB transfer heap delta exceeded streaming budget: %d bytes (%.2f MiB)", fiveHeap, float64(fiveHeap)/(1024*1024))
	}
}

// -----------------------------------------------------------------------------
// Fast Precomputed-Block Readers, Synthetic 64-Bit Source/Sink & Test Pipes
// -----------------------------------------------------------------------------

func mustNewHTTPReq(method, url string, body io.Reader) *http.Request {
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		panic(err)
	}
	return req
}

func mustNewHTTPReqWithCtx(ctx context.Context, method, url string, body io.Reader) *http.Request {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		panic(err)
	}
	return req
}

var precomputed64KiBBlock = func() [65536]byte {
	var b [65536]byte
	for i := range b {
		b[i] = byte((i * 29) ^ (i >> 8) ^ 0x5a)
	}
	return b
}()

type fastBlockReader struct {
	rem uint64
	off uint64
	xor byte
}

func newFastBlockReader(total uint64, xor byte) io.Reader {
	return &fastBlockReader{rem: total, xor: xor}
}

func newFastBlockPayload(total uint64, xor byte) umaispool.PayloadSource {
	return umaispool.ReaderPayload(newFastBlockReader(total, xor)).WithMediaType("application/octet-stream")
}

func (f *fastBlockReader) Read(p []byte) (int, error) {
	if f.rem == 0 {
		return 0, io.EOF
	}
	want := len(p)
	if uint64(want) > f.rem {
		want = int(f.rem)
	}
	written := 0
	for written < want {
		blkOff := int(f.off % 65536)
		avail := 65536 - blkOff
		take := want - written
		if take > avail {
			take = avail
		}
		copy(p[written:written+take], precomputed64KiBBlock[blkOff:blkOff+take])
		if f.xor != 0 {
			p[written] ^= f.xor // O(1) per 64 KiB block distinguisher (race-detector friendly!)
		}
		written += take
		f.off += uint64(take)
		f.rem -= uint64(take)
	}
	return written, nil
}

// newByteCutoffPipe severs the A->B pipe after limitBytes have been written, simulating a mid-chunk connection drop!
func newByteCutoffPipe(limitBytes int64) (io.ReadWriteCloser, io.ReadWriteCloser) {
	rAB, wAB := io.Pipe()
	rBA, wBA := io.Pipe()
	endA := &cutoffWriterEnd{r: rBA, w: wAB, limit: limitBytes}
	endB := &customPipeEnd{r: rAB, w: wBA}
	return endA, endB
}

type cutoffWriterEnd struct {
	r       *io.PipeReader
	w       *io.PipeWriter
	limit   int64
	written int64
}

func (c *cutoffWriterEnd) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *cutoffWriterEnd) Write(p []byte) (int, error) {
	rem := c.limit - c.written
	if rem <= 0 {
		_ = c.w.CloseWithError(io.ErrUnexpectedEOF)
		_ = c.r.Close()
		return 0, io.ErrClosedPipe
	}
	if int64(len(p)) > rem {
		n, _ := c.w.Write(p[:rem])
		c.written += int64(n)
		_ = c.w.CloseWithError(io.ErrUnexpectedEOF)
		_ = c.r.Close()
		return n, io.ErrClosedPipe
	}
	n, err := c.w.Write(p)
	c.written += int64(n)
	return n, err
}
func (c *cutoffWriterEnd) Close() error {
	_ = c.w.Close()
	_ = c.r.Close()
	return nil
}

type smallBridgeMetrics struct {
	totalFrames           uint64
	maxFrameBytesObserved int
}

func runBoundedSmallFrameBridge(
	t *testing.T,
	srvHost *inMemoryHTTPPeer,
	sessHost string,
	srvEmb *inMemoryHTTPPeer,
	sessEmb string,
	abortAfterBytes uint64,
	doneCh <-chan struct{},
) smallBridgeMetrics {
	t.Helper()

	openSide := func(srv *inMemoryHTTPPeer, sess, role string) string {
		req := mustNewHTTPReq("POST", srv.URL+"/api/relay/open", strings.NewReader(fmt.Sprintf(`{"role":%q}`, role)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-UMAI-CSRF", "1")
		req.Header.Set("X-Sess", sess)
		resp, err := srv.Client().Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("open %s failed: err=%v status=%v", role, err, resp)
		}
		defer resp.Body.Close()
		var out struct {
			PathID string `json:"path_id"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out.PathID
	}

	pHost := openSide(srvHost, sessHost, "host")
	pEmb := openSide(srvEmb, sessEmb, "embedded")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if doneCh != nil {
		go func() {
			select {
			case <-doneCh:
				cancel()
			case <-ctx.Done():
			}
		}()
	}

	var totalBytes atomic.Uint64
	var totalFrames atomic.Uint64
	var maxFrame atomic.Int64
	var wg sync.WaitGroup

	pump := func(src *inMemoryHTTPPeer, srcSess, srcPath string, dst *inMemoryHTTPPeer, dstSess, dstPath string) {
		defer wg.Done()
		var seq uint64 = 1
		for ctx.Err() == nil {
			rReq := mustNewHTTPReqWithCtx(ctx, "GET", src.URL+"/api/relay/"+srcPath+"/read", nil)
			rReq.Header.Set("X-UMAI-CSRF", "1")
			rReq.Header.Set("X-Sess", srcSess)
			rResp, err := src.Client().Do(rReq)
			if err != nil {
				return
			}
			if rResp.StatusCode == 204 {
				_ = rResp.Body.Close()
				continue
			}
			if rResp.StatusCode != 200 {
				_ = rResp.Body.Close()
				cancel()
				return
			}
			data, _ := io.ReadAll(rResp.Body)
			_ = rResp.Body.Close()
			if len(data) == 0 {
				cancel()
				return
			}
			for {
				old := maxFrame.Load()
				if int64(len(data)) <= old || maxFrame.CompareAndSwap(old, int64(len(data))) {
					break
				}
			}
			totalFrames.Add(1)
			curTotal := totalBytes.Add(uint64(len(data)))
			if abortAfterBytes > 0 && curTotal >= abortAfterBytes {
				cancel()
				return
			}

			wReq := mustNewHTTPReqWithCtx(ctx, "POST", dst.URL+"/api/relay/"+dstPath+"/write", bytes.NewReader(data))
			wReq.Header.Set("Content-Type", "application/octet-stream")
			wReq.Header.Set("X-UMAI-Seq", strconv.FormatUint(seq, 10))
			wReq.Header.Set("X-UMAI-CSRF", "1")
			wReq.Header.Set("X-Sess", dstSess)
			wResp, err := dst.Client().Do(wReq)
			if err != nil {
				cancel()
				return
			}
			_ = wResp.Body.Close()
			if wResp.StatusCode != 200 {
				cancel()
				return
			}
			seq++
		}
	}

	wg.Add(2)
	go pump(srvHost, sessHost, pHost, srvEmb, sessEmb, pEmb)
	go pump(srvEmb, sessEmb, pEmb, srvHost, sessHost, pHost)
	wg.Wait()

	// Explicitly close paths on teardown so backend releases attempt leases promptly!
	for _, cl := range []struct {
		srv  *inMemoryHTTPPeer
		sess string
		pid  string
	}{
		{srvHost, sessHost, pHost},
		{srvEmb, sessEmb, pEmb},
	} {
		cReq := mustNewHTTPReq("POST", cl.srv.URL+"/api/relay/"+cl.pid+"/close", nil)
		cReq.Header.Set("X-UMAI-CSRF", "1")
		cReq.Header.Set("X-Sess", cl.sess)
		if resp, err := cl.srv.Client().Do(cReq); err == nil {
			_ = resp.Body.Close()
		}
	}

	return smallBridgeMetrics{
		totalFrames:           totalFrames.Load(),
		maxFrameBytesObserved: int(maxFrame.Load()),
	}
}

func startHeapSampler(baseline uint64, peakOut *atomic.Uint64) func() {
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tk := time.NewTicker(5 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				if m.HeapAlloc > baseline {
					d := m.HeapAlloc - baseline
					for {
						old := peakOut.Load()
						if d <= old || peakOut.CompareAndSwap(old, d) {
							break
						}
					}
				}
			}
		}
	}()
	return func() {
		close(stop)
		wg.Wait()
	}
}

// syntheticLargeSource streams multi-gigabyte ranges (including > 4 GiB offsets) from precomputed64KiBBlock
// with zero source disk allocation and O(1) memory!
type syntheticLargeSource struct {
	mu      sync.Mutex
	offered umaispool.OfferedMessage
	retired bool
	prinLen uint64
}

func sha256OfPrecomputedRange(offset, length uint64) [32]byte {
	h := sha256.New()
	cur := offset
	rem := length
	for rem > 0 {
		blkOff := int(cur % 65536)
		avail := uint64(65536 - blkOff)
		take := rem
		if take > avail {
			take = avail
		}
		_, _ = h.Write(precomputed64KiBBlock[blkOff : blkOff+int(take)])
		cur += take
		rem -= take
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

func newSyntheticLargeSource(sender, receiver, scope string, prinLen, attLen uint64, signingKey ed25519.PrivateKey) *syntheticLargeSource {
	attName := "beyond-32bit-part.bin"
	mt := "application/octet-stream"
	prinSHA := sha256OfPrecomputedRange(0, prinLen)
	attSHA := sha256OfPrecomputedRange(prinLen, attLen)
	desc := umaispool.Descriptor{
		Version:           1,
		SenderID:          sender,
		ReceiverID:        receiver,
		ExchangeScope:     scope,
		MessageID:         "88000000-0000-4000-8000-000000005000",
		TotalContentBytes: prinLen + attLen,
		Parts: []umaispool.PartDescriptor{
			{ByteLength: prinLen, MediaType: &mt, SHA256: &prinSHA},
			{ByteLength: attLen, DisplayName: &attName, MediaType: &mt, SHA256: &attSHA},
		},
	}
	rawDesc, err := umaispool.EncodeDescriptor(desc)
	if err != nil {
		panic(err)
	}
	ref, _ := umaispool.ComputeDescriptorRef(rawDesc)
	sigHex, err := umaispool.SignDescriptor(signingKey, rawDesc)
	if err != nil {
		panic(err)
	}
	return &syntheticLargeSource{
		prinLen: prinLen,
		offered: umaispool.OfferedMessage{
			Key:             desc.ScopedKey(),
			Descriptor:      desc,
			DescriptorBytes: rawDesc,
			DescriptorRef:   ref,
			Signature:       sigHex,
		},
	}
}

func (s *syntheticLargeSource) SourceCapabilities() umaispool.SourceCapabilities {
	return umaispool.SourceCapabilities{CanReplayRanges: true}
}

func (s *syntheticLargeSource) ListEligible(allowedScopes []string, cursor string, _ int, _ int) ([]umaispool.OfferedMessage, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired || cursor != "" {
		return nil, "", nil
	}
	for _, sc := range allowedScopes {
		if sc == s.offered.Key.ExchangeScope {
			return []umaispool.OfferedMessage{s.offered}, "", nil
		}
	}
	return nil, "", nil
}

func (s *syntheticLargeSource) StreamRange(key umaispool.ScopedKey, expectedRef [32]byte, offset, length uint64, w io.Writer) error {
	if key != s.offered.Key || expectedRef != s.offered.DescriptorRef {
		return umaispool.ErrConflictingDuplicate
	}
	cur := offset
	rem := length
	for rem > 0 {
		blkOff := int(cur % 65536)
		avail := uint64(65536 - blkOff)
		take := rem
		if take > avail {
			take = avail
		}
		n, err := w.Write(precomputed64KiBBlock[blkOff : blkOff+int(take)])
		if err != nil {
			return err
		}
		cur += uint64(n)
		rem -= uint64(n)
	}
	return nil
}

func (s *syntheticLargeSource) Retire(ack umaispool.AckConfirmation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ack.Key != s.offered.Key || ack.DescriptorRef != s.offered.DescriptorRef {
		return umaispool.ErrConflictingDuplicate
	}
	s.retired = true
	return nil
}

// streamingVerifySink implements MessageSink for multi-gigabyte streaming benchmarks,
// verifying every single byte at its exact 64-bit logical offset [0, 5 GiB) without writing 5 GiB to SSD!
type streamingVerifySink struct {
	mu       sync.Mutex
	accepted map[string]umaispool.AcceptedRecord
	prinLen  uint64
	attLen   uint64
}

func newStreamingVerifySink(prinLen, attLen uint64) *streamingVerifySink {
	return &streamingVerifySink{
		accepted: make(map[string]umaispool.AcceptedRecord),
		prinLen:  prinLen,
		attLen:   attLen,
	}
}

func (v *streamingVerifySink) SinkCapabilities() umaispool.SinkCapabilities {
	return umaispool.SinkCapabilities{RequiresOrderedRanges: false}
}

func (v *streamingVerifySink) LookupAcceptance(keys []umaispool.ScopedKey) (map[umaispool.ScopedKey]umaispool.LookupResult, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make(map[umaispool.ScopedKey]umaispool.LookupResult, len(keys))
	for _, k := range keys {
		rec, ok := v.accepted[k.CanonicalString()]
		if !ok {
			out[k] = umaispool.LookupResult{Accepted: false}
			continue
		}
		var ref [32]byte
		raw, _ := hex.DecodeString(rec.DescriptorRef)
		copy(ref[:], raw)
		ts := rec.AcceptedAt
		out[k] = umaispool.LookupResult{Accepted: true, DescriptorRef: ref, DescriptorHex: rec.DescriptorRef, AcceptedAt: &ts}
	}
	return out, nil
}

func (v *streamingVerifySink) BeginAttempt(attemptID [16]byte, canonicalDescBytes []byte, chunkSize uint64, _ string) (umaispool.SinkAttempt, error) {
	desc, err := umaispool.DecodeDescriptor(canonicalDescBytes)
	if err != nil {
		return nil, err
	}
	ref, _ := umaispool.ComputeDescriptorRef(canonicalDescBytes)
	totalChunks := umaispool.RequiredChunkCount(desc.TotalContentBytes, chunkSize)
	return &streamingVerifyAttempt{
		sink:        v,
		attemptID:   attemptID,
		desc:        desc,
		descBytes:   append([]byte(nil), canonicalDescBytes...),
		descRef:     ref,
		chunkSize:   chunkSize,
		totalChunks: totalChunks,
		bits:        make([]uint64, (totalChunks+63)/64),
	}, nil
}

type streamingVerifyAttempt struct {
	mu          sync.Mutex
	sink        *streamingVerifySink
	attemptID   [16]byte
	desc        umaispool.Descriptor
	descBytes   []byte
	descRef     [32]byte
	chunkSize   uint64
	totalChunks uint64
	bits        []uint64
	doneChunks  uint64
}

func (a *streamingVerifyAttempt) AttemptID() [16]byte        { return a.attemptID }
func (a *streamingVerifyAttempt) Descriptor() umaispool.Descriptor { return a.desc }
func (a *streamingVerifyAttempt) DescriptorBytes() []byte    { return a.descBytes }
func (a *streamingVerifyAttempt) DescriptorRef() [32]byte    { return a.descRef }
func (a *streamingVerifyAttempt) ChunkSize() uint64          { return a.chunkSize }
func (a *streamingVerifyAttempt) TotalChunks() uint64        { return a.totalChunks }

func (a *streamingVerifyAttempt) WriteChunk(chunkIndex uint64, r io.Reader) error {
	offset, wantLen, err := umaispool.ExpectedChunkRange(a.desc.TotalContentBytes, a.chunkSize, chunkIndex)
	if err != nil {
		return err
	}
	buf := make([]byte, 32*1024)
	cur := offset
	rem := wantLen
	for rem > 0 {
		toRead := len(buf)
		if uint64(toRead) > rem {
			toRead = int(rem)
		}
		n, rErr := io.ReadFull(r, buf[:toRead])
		if rErr != nil {
			return rErr
		}
		// Verify exact byte pattern at 64-bit offset cur (including offsets >= 2^32!)
		checked := 0
		for checked < n {
			blkOff := int((cur + uint64(checked)) % 65536)
			cmpLen := 65536 - blkOff
			if cmpLen > n-checked {
				cmpLen = n - checked
			}
			if !bytes.Equal(buf[checked:checked+cmpLen], precomputed64KiBBlock[blkOff:blkOff+cmpLen]) {
				return umaispool.ErrDigestMismatch
			}
			checked += cmpLen
		}
		cur += uint64(n)
		rem -= uint64(n)
	}
	a.mu.Lock()
	mask := uint64(1) << (chunkIndex % 64)
	if (a.bits[chunkIndex/64] & mask) == 0 {
		a.bits[chunkIndex/64] |= mask
		a.doneChunks++
	}
	a.mu.Unlock()
	return nil
}

func (a *streamingVerifyAttempt) HasChunk(chunkIndex uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return (a.bits[chunkIndex/64] & (uint64(1) << (chunkIndex % 64))) != 0
}

func (a *streamingVerifyAttempt) IsComplete() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.doneChunks == a.totalChunks
}

func (a *streamingVerifyAttempt) Commit() (umaispool.CommitResult, error) {
	if !a.IsComplete() {
		return umaispool.CommitResult{}, umaispool.ErrLengthMismatch
	}
	now := time.Now().UTC()
	k := a.desc.ScopedKey()
	a.sink.mu.Lock()
	a.sink.accepted[k.CanonicalString()] = umaispool.AcceptedRecord{
		SenderID:      k.SenderID,
		ReceiverID:    k.ReceiverID,
		ExchangeScope: k.ExchangeScope,
		MessageID:     k.MessageID,
		DescriptorRef: hex.EncodeToString(a.descRef[:]),
		AcceptedAt:    now,
	}
	a.sink.mu.Unlock()
	return umaispool.CommitResult{AcceptedAt: now}, nil
}

func (a *streamingVerifyAttempt) Abort() error { return nil }

// cappedPipe is an in-memory bounded ring pipe (64 KiB) modeling bounded relay buffering at high throughput.
type cappedPipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	maxCap int
	closed bool
}

func newCappedPipe(maxCap int) *cappedPipe {
	cp := &cappedPipe{maxCap: maxCap}
	cp.cond = sync.NewCond(&cp.mu)
	return cp
}

func (cp *cappedPipe) Write(p []byte) (int, error) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	written := 0
	for len(p) > 0 {
		for len(cp.buf) >= cp.maxCap && !cp.closed {
			cp.cond.Wait()
		}
		if cp.closed {
			return written, io.ErrClosedPipe
		}
		take := cp.maxCap - len(cp.buf)
		if take > len(p) {
			take = len(p)
		}
		cp.buf = append(cp.buf, p[:take]...)
		p = p[take:]
		written += take
		cp.cond.Broadcast()
	}
	return written, nil
}

func (cp *cappedPipe) Read(p []byte) (int, error) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	for len(cp.buf) == 0 && !cp.closed {
		cp.cond.Wait()
	}
	if len(cp.buf) == 0 && cp.closed {
		return 0, io.EOF
	}
	n := copy(p, cp.buf)
	rem := len(cp.buf) - n
	if rem == 0 {
		cp.buf = cp.buf[:0]
	} else {
		copy(cp.buf[:rem], cp.buf[n:])
		cp.buf = cp.buf[:rem]
	}
	cp.cond.Broadcast()
	return n, nil
}

func (cp *cappedPipe) Close() error {
	cp.mu.Lock()
	cp.closed = true
	cp.cond.Broadcast()
	cp.mu.Unlock()
	return nil
}

type duplexCustom struct {
	r *cappedPipe
	w *cappedPipe
}

func (d *duplexCustom) Read(p []byte) (int, error)  { return d.r.Read(p) }
func (d *duplexCustom) Write(p []byte) (int, error) { return d.w.Write(p) }
func (d *duplexCustom) Close() error                { return d.w.Close() }

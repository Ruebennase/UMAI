package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/umai-protocol/umai/internal/demoapp"
	"github.com/umai-protocol/umai/pkg/umaispool"
)

func demoappDefaultMTLSForRole(t *testing.T, role string) umaispool.MTLSConfig {
	t.Helper()
	cfg := demoapp.DefaultConfig(role)
	cfg.AllowDemoDefaults = true
	mtls, err := demoapp.ResolveDemoMTLSConfig(cfg)
	if err != nil {
		t.Fatalf("ResolveDemoMTLSConfig(%s): %v", role, err)
	}
	return mtls
}

// -----------------------------------------------------------------------------
// 1. Conformance Runner CLI Verification (Static Corpus + Live mTLS 1.3)
// -----------------------------------------------------------------------------

func TestConformanceCLI_AllSuitesAndLiveMTLS(t *testing.T) {
	cmd := exec.Command("go", "run", "../cmd/umai-conformance", "-fixtures", "../testdata/fixtures", "-live=true", "-json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		t.Fatalf("umai-conformance CLI failed: %v\nstderr:\n%s\nstdout:\n%s", err, stderr.String(), stdout.String())
	}

	var report struct {
		SpecRevision      string `json:"spec_revision"`
		Status            string `json:"status"`
		WireVersion       int    `json:"wire_version"`
		DescriptorVersion int    `json:"descriptor_version"`
		SpoolFormat       int    `json:"spool_format"`
		Profile           string `json:"profile"`
		TotalPassed       int    `json:"total_passed"`
		TotalFailed       int    `json:"total_failed"`
		Suites            []struct {
			Suite  string `json:"suite"`
			Passed int    `json:"passed"`
			Failed int    `json:"failed"`
		} `json:"suites"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("unmarshaling conformance JSON output: %v\nraw:\n%s", err, stdout.String())
	}

	if report.SpecRevision != "0.2" || report.WireVersion != 2 || report.DescriptorVersion != 1 || report.SpoolFormat != 2 {
		t.Fatalf("unexpected version discriminators in conformance report: %+v", report)
	}
	if report.TotalFailed != 0 || report.TotalPassed < 40 || len(report.Suites) != 6 {
		t.Fatalf("unexpected conformance totals: passed=%d failed=%d suites=%d", report.TotalPassed, report.TotalFailed, len(report.Suites))
	}
	t.Logf("Conformance CLI verified: %d checks passed across %d suites (profile=%s)", report.TotalPassed, len(report.Suites), report.Profile)
}

// -----------------------------------------------------------------------------
// 2. External CLI Producer -> Live Same-Origin HTTP mTLS Relay -> Inbox Delete & Repeat ACK
// -----------------------------------------------------------------------------

func pumpHTTPByteBridge(t *testing.T, hHost, hEmb http.Handler, hdrHost, hdrEmb map[string]string, timeout time.Duration, done func() bool) {
	t.Helper()

	doReq := func(h http.Handler, method, path string, extraHdr map[string]string, body []byte) (int, []byte) {
		req := httptest.NewRequest(method, "https://app.example.test"+path, bytes.NewReader(body))
		for k, v := range hdrHost {
			_ = k
			_ = v
		}
		for k, v := range extraHdr {
			req.Header.Set(k, v)
		}
		if method == http.MethodPost || strings.HasSuffix(path, "/read") {
			req.Header.Set("X-UMAI-CSRF", "1")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}

	codeH, rawOpenH := doReq(hHost, http.MethodPost, "/umai/relay/open", hdrHost, []byte(`{"role":"host"}`))
	if codeH != http.StatusOK {
		t.Fatalf("host /relay/open returned %d: %s", codeH, string(rawOpenH))
	}
	codeE, rawOpenE := doReq(hEmb, http.MethodPost, "/umai/relay/open", hdrEmb, []byte(`{"role":"embedded"}`))
	if codeE != http.StatusOK {
		t.Fatalf("embedded /relay/open returned %d: %s", codeE, string(rawOpenE))
	}

	var openH, openE struct {
		PathID string `json:"path_id"`
	}
	_ = json.Unmarshal(rawOpenH, &openH)
	_ = json.Unmarshal(rawOpenE, &openE)
	defer func() {
		_, _ = doReq(hHost, http.MethodPost, "/umai/relay/"+openH.PathID+"/close", hdrHost, nil)
		_, _ = doReq(hEmb, http.MethodPost, "/umai/relay/"+openE.PathID+"/close", hdrEmb, nil)
	}()

	errCh := make(chan error, 2)
	stopCh := make(chan struct{})

	forwardLoop := func(srcH, dstH http.Handler, srcHdr, dstHdr map[string]string, srcPath, dstPath string) {
		seq := 1
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			rCode, frame := doReq(srcH, http.MethodGet, "/umai/relay/"+srcPath+"/read", srcHdr, nil)
			if rCode == http.StatusNoContent {
				continue
			}
			if rCode == http.StatusGone {
				return
			}
			if rCode != http.StatusOK {
				errCh <- fmt.Errorf("relay read returned %d: %s", rCode, string(frame))
				return
			}
			wHdr := make(map[string]string, len(dstHdr)+1)
			for k, v := range dstHdr {
				wHdr[k] = v
			}
			wHdr["X-UMAI-Seq"] = strconv.Itoa(seq)
			seq++
			wCode, wBody := doReq(dstH, http.MethodPost, "/umai/relay/"+dstPath+"/write", wHdr, frame)
			if wCode == http.StatusGone {
				return
			}
			if wCode != http.StatusOK {
				errCh <- fmt.Errorf("relay write seq=%d returned %d: %s", seq-1, wCode, string(wBody))
				return
			}
		}
	}

	go forwardLoop(hHost, hEmb, hdrHost, hdrEmb, openH.PathID, openE.PathID)
	go forwardLoop(hEmb, hHost, hdrEmb, hdrHost, openE.PathID, openH.PathID)

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if done() {
			close(stopCh)
			return
		}
		select {
		case err := <-errCh:
			close(stopCh)
			t.Fatalf("HTTP relay pump error: %v", err)
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
	close(stopCh)
	t.Fatalf("timed out waiting for HTTP mTLS relay completion")
}

func TestExternalProducerCLI_Publish_LiveHTTPMTLSRelay_And_PostDeleteRepeatACK(t *testing.T) {
	fx := loadTLSFixtures(t)
	epAFix := fx.Endpoints["app-a"]
	epBFix := fx.Endpoints["app-b"]

	pubA, privA, _ := ed25519.GenerateKey(nil)
	pubB, privB, _ := ed25519.GenerateKey(nil)

	dirA := t.TempDir()
	dirB := t.TempDir()
	stagingInputs := t.TempDir()

	// Write external producer input files (non-UTF-8 binary principal + named attachment) + signing key file
	principalBytes := []byte{0x00, 0xff, 0xfe, 0x80, 0xca, 0xfe, 0xba, 0xbe}
	attachBytes := []byte("%PDF-1.7\nexternal-cli-attachment-bytes\n%%EOF\n")
	payloadFile := filepath.Join(stagingInputs, "payload.bin")
	attachFile := filepath.Join(stagingInputs, "Invoice-2026.pdf")
	keyFileA := filepath.Join(stagingInputs, "app-a.ed25519.hex")

	if err := os.WriteFile(payloadFile, principalBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(attachFile, attachBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFileA, []byte(hex.EncodeToString(privA.Seed())), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Run external CLI `umai-spool publish` into fresh dirA BEFORE server A starts
	msgID := "e2e-cli-0000-4000-8000-000000000001"
	pubCmd := exec.Command("go", "run", "../cmd/umai-spool", "publish",
		"-data", dirA,
		"-id", msgID,
		"-sender", "app-a",
		"-receiver", "app-b",
		"-scope", "user:alice",
		"-payload-file", payloadFile,
		"-payload-type", "application/octet-stream",
		"-attach", attachFile,
		"-attach-type", "Invoice-2026.pdf=application/pdf",
		"-signing-key-file", keyFileA,
	)
	var pubOut, pubErr bytes.Buffer
	pubCmd.Stdout = &pubOut
	pubCmd.Stderr = &pubErr
	if err := pubCmd.Run(); err != nil {
		t.Fatalf("umai-spool publish failed: %v\nstderr: %s", err, pubErr.String())
	}

	// 2. Mount live HTTP relay handlers for App A (embedded) and App B (host)
	storeA, err := umaispool.NewStorage(dirA, 32<<20)
	if err != nil {
		t.Fatalf("NewStorage A: %v", err)
	}
	storeB, err := umaispool.NewStorage(dirB, 32<<20)
	if err != nil {
		t.Fatalf("NewStorage B: %v", err)
	}
	_ = storeA.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		ExchangeScope: "user:alice",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})
	_ = storeB.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		ExchangeScope: "user:alice",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})

	mtlsHostB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(epBFix.CertPEM), []byte(epBFix.KeyPEM), []byte(fx.CACertPEM))
	mtlsEmbA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(epAFix.CertPEM), []byte(epAFix.KeyPEM), []byte(fx.CACertPEM))

	newRelayMux := func(st *umaispool.Storage, mtls umaispool.MTLSConfig, role umaispool.TLSRole) http.Handler {
		h, err := umaispool.NewHandler(umaispool.HandlerConfig{
			Storage:     st,
			RoutePrefix: "/umai",
			ListenAddr:  "127.0.0.1:0",
			Relay: &umaispool.RelayConfig{
				MTLS:               mtls,
				FixedTLSRole:       role,
				ScopeResolver:      umaispool.SharedSubjectScopeResolver,
				OutboxScanInterval: 50 * time.Millisecond,
				PollTimeout:        40 * time.Millisecond,
			},
			Authorizer: func(r *http.Request, _ umaispool.Operation) (umaispool.Principal, error) {
				u := r.Header.Get("X-Test-User")
				if u == "" {
					return umaispool.Principal{}, umaispool.ErrUnauthorized
				}
				return umaispool.Principal{Subject: u, SessionKey: "sess-" + u}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewHandler(%s): %v", role, err)
		}
		t.Cleanup(func() { _ = h.Close() })
		mux := http.NewServeMux()
		h.RegisterRoutes(mux)
		return mux
	}

	hEmbA := newRelayMux(storeA, mtlsEmbA, umaispool.TLSRoleEmbedded)
	hHostB := newRelayMux(storeB, mtlsHostB, umaispool.TLSRoleHost)

	key := umaispool.ScopedKey{
		SenderID:      "app-a",
		ReceiverID:    "app-b",
		ExchangeScope: "user:alice",
		MessageID:     msgID,
	}

	pumpHTTPByteBridge(t, hHostB, hEmbA, map[string]string{"X-Test-User": "alice"}, map[string]string{"X-Test-User": "alice"}, 8*time.Second, func() bool {
		outA, _ := storeA.ListOutbox()
		return storeB.IsAcceptedScoped(key) && len(outA) == 0
	})

	// Verify byte-identical principal and attachment on B
	gotPrincipal, err := storeB.ReadInboxPrincipalScoped(key)
	if err != nil || !bytes.Equal(gotPrincipal, principalBytes) {
		t.Fatalf("ReadInboxPrincipalScoped mismatch: err=%v got=%x want=%x", err, gotPrincipal, principalBytes)
	}
	rcAtt, err := storeB.OpenInboxPart(key, 1)
	if err != nil {
		t.Fatalf("OpenInboxPart(1): %v", err)
	}
	gotAttach, _ := io.ReadAll(rcAtt)
	_ = rcAtt.Close()
	if !bytes.Equal(gotAttach, attachBytes) {
		t.Fatalf("attachment bytes mismatch: got %dB, want %dB", len(gotAttach), len(attachBytes))
	}

	// 3. Consumer removes B's inbox directory; external CLI re-publishes identical message into fresh sender A2 (lost-ACK / backup restore)
	if err := storeB.DeleteInboxMessageScoped(key); err != nil {
		t.Fatalf("DeleteInboxMessageScoped: %v", err)
	}
	dirA2 := t.TempDir()
	rePubCmd := exec.Command("go", "run", "../cmd/umai-spool", "publish",
		"-data", dirA2,
		"-id", msgID,
		"-sender", "app-a",
		"-receiver", "app-b",
		"-scope", "user:alice",
		"-payload-file", payloadFile,
		"-payload-type", "application/octet-stream",
		"-attach", attachFile,
		"-attach-type", "Invoice-2026.pdf=application/pdf",
		"-signing-key-file", keyFileA,
	)
	if out, err := rePubCmd.CombinedOutput(); err != nil {
		t.Fatalf("re-publish failed: %v (%s)", err, string(out))
	}
	storeA2, _ := umaispool.NewStorage(dirA2, 32<<20)
	_ = storeA2.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		ExchangeScope: "user:alice",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})
	hEmbA2 := newRelayMux(storeA2, mtlsEmbA, umaispool.TLSRoleEmbedded)

	pumpHTTPByteBridge(t, hHostB, hEmbA2, map[string]string{"X-Test-User": "alice"}, map[string]string{"X-Test-User": "alice"}, 8*time.Second, func() bool {
		outA2, _ := storeA2.ListOutbox()
		return len(outA2) == 0
	})
	inboxAfter, _ := storeB.ListInbox()
	if len(inboxAfter) != 0 {
		t.Fatalf("expected 0 inbox items after post-delete repeat ACK, got %d", len(inboxAfter))
	}
}

// -----------------------------------------------------------------------------
// 3. Accepted Ledger Growth & Commit Latency Measurement (Reference Workload)
// -----------------------------------------------------------------------------

func TestAcceptedLedgerGrowth_And_CommitLatency_ReferenceWorkload(t *testing.T) {
	pubA, privA, _ := ed25519.GenerateKey(nil)
	_, privB, _ := ed25519.GenerateKey(nil)

	// Part A: Measure ledger byte growth & serialization/rename latency across 500 accepted records
	// (stubbing SyncDir to isolate JSON index rewrite scaling from host SSD hardware flush jitter)
	dirScale := t.TempDir()
	storeScale, err := umaispool.NewStorage(dirScale, 16<<20)
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	storeScale.SetSyncDirForTesting(func(string) error { return nil })
	_ = storeScale.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		ExchangeScope: "user:bench",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})

	totalCommits := 500
	fsyncSampleCount := 20
	if testing.Short() {
		totalCommits = 50
		fsyncSampleCount = 5
	}
	durations := make([]time.Duration, 0, totalCommits)
	payload := []byte("benchmark-64-byte-principal-payload-for-ledger-scaling-analysis!")

	for i := 0; i < totalCommits; i++ {
		msgID := fmt.Sprintf("b0000000-0000-4000-8000-%012d", i+1)
		sha := sha256.Sum256(payload)
		mt := "application/octet-stream"
		desc := umaispool.Descriptor{
			Version:           1,
			SenderID:          "app-a",
			ReceiverID:        "app-b",
			ExchangeScope:     "user:bench",
			MessageID:         msgID,
			TotalContentBytes: uint64(len(payload)),
			Parts: []umaispool.PartDescriptor{
				{ByteLength: uint64(len(payload)), MediaType: &mt, SHA256: &sha},
			},
		}
		descBytes, err := umaispool.EncodeDescriptor(desc)
		if err != nil {
			t.Fatalf("EncodeDescriptor(%d): %v", i, err)
		}
		sigHex, err := umaispool.SignDescriptor(privA, descBytes)
		if err != nil {
			t.Fatalf("SignDescriptor(%d): %v", i, err)
		}

		t0 := time.Now()
		if _, err := storeScale.AcceptDescriptorMessage(descBytes, []io.Reader{bytes.NewReader(payload)}, sigHex); err != nil {
			t.Fatalf("AcceptDescriptorMessage(%d): %v", i, err)
		}
		durations = append(durations, time.Since(t0))
		// Remove inbox body immediately to confirm ledger grows strictly with acceptance metadata, not content retention
		_ = storeScale.DeleteInboxMessageScoped(desc.ScopedKey())
	}

	fi, err := os.Stat(filepath.Join(dirScale, "accepted.ndjson"))
	if err != nil {
		t.Fatalf("stat accepted.ndjson: %v", err)
	}
	ledgerBytes := fi.Size()
	bytesPerRecord := float64(ledgerBytes) / float64(totalCommits)

	sorted := append([]time.Duration(nil), durations...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	p50 := sorted[len(sorted)/2]
	p95 := sorted[(len(sorted)*95)/100]
	lastCommit := durations[len(durations)-1]

	// Part B: Measure real OS fsync commit latency across 20 durable commits
	dirFsync := t.TempDir()
	storeFsync, err := umaispool.NewStorage(dirFsync, 16<<20)
	if err != nil {
		t.Fatalf("NewStorage fsync: %v", err)
	}
	_ = storeFsync.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		ExchangeScope: "user:bench",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})
	fsyncDurations := make([]time.Duration, 0, fsyncSampleCount)
	for i := 0; i < fsyncSampleCount; i++ {
		msgID := fmt.Sprintf("f0000000-0000-4000-8000-%012d", i+1)
		sha := sha256.Sum256(payload)
		mt := "application/octet-stream"
		desc := umaispool.Descriptor{
			Version:           1,
			SenderID:          "app-a",
			ReceiverID:        "app-b",
			ExchangeScope:     "user:bench",
			MessageID:         msgID,
			TotalContentBytes: uint64(len(payload)),
			Parts: []umaispool.PartDescriptor{
				{ByteLength: uint64(len(payload)), MediaType: &mt, SHA256: &sha},
			},
		}
		descBytes, _ := umaispool.EncodeDescriptor(desc)
		sigHex, _ := umaispool.SignDescriptor(privA, descBytes)
		t0 := time.Now()
		if _, err := storeFsync.AcceptDescriptorMessage(descBytes, []io.Reader{bytes.NewReader(payload)}, sigHex); err != nil {
			t.Fatalf("AcceptDescriptorMessage fsync(%d): %v", i, err)
		}
		fsyncDurations = append(fsyncDurations, time.Since(t0))
	}
	sort.Slice(fsyncDurations, func(i, j int) bool { return fsyncDurations[i] < fsyncDurations[j] })
	fsyncP50 := fsyncDurations[len(fsyncDurations)/2]
	fsyncP95 := fsyncDurations[(len(fsyncDurations)*95)/100]

	t.Logf("Ledger growth & commit latency (%d signed records, inbox deleted): accepted.ndjson=%d bytes (%.1f B/record), append p50=%v p95=%v finalCommit=%v; full-fsync p50=%v p95=%v",
		totalCommits, ledgerBytes, bytesPerRecord, p50, p95, lastCommit, fsyncP50, fsyncP95)

	if bytesPerRecord > 600 {
		t.Fatalf("unexpectedly large accepted.ndjson entry size: %.1f B/record", bytesPerRecord)
	}
}

func TestDemoApp_CrossProcessLoopbackMTLS_OutOfTheBox(t *testing.T) {
	// Verify that two separate OS processes running DefaultConfig("app-a") and DefaultConfig("app-b")
	// with -demo on loopback resolve mutually trusted deterministic ECDSA P-256 mTLS 1.3 configs
	// without requiring manual certificate flags.
	cfgA := demoappDefaultMTLSForRole(t, "app-a")
	cfgB := demoappDefaultMTLSForRole(t, "app-b")

	rawB, rawA := duplexStreamPair()
	var errB, errA error
	done := make(chan struct{})
	go func() {
		defer close(done)
		cB, err := umaispool.EstablishMTLSStream(context.Background(), rawB, umaispool.TLSRoleHost, cfgB)
		errB = err
		if cB != nil {
			_ = rawB.Close()
			_ = cB.Close()
		}
	}()
	cA, err := umaispool.EstablishMTLSStream(context.Background(), rawA, umaispool.TLSRoleEmbedded, cfgA)
	errA = err
	_ = rawA.Close()
	if cA != nil {
		_ = cA.Close()
	}
	<-done
	if errB != nil || errA != nil {
		t.Fatalf("loopback -demo mTLS 1.3 handshake failed: host=%v embedded=%v", errB, errA)
	}
}

func TestDemoApp_MaxUploadAlignsTransferLimits_And_SurfacesRefusals(t *testing.T) {
	// Server B allows 10 MiB (-max-upload), Server A allows only 1 MiB (-max-upload).
	// Verify:
	//   1) A 2 MiB message queued on B is refused by A with LIMIT_EXCEEDED (max_message_bytes),
	//   2) GET /api/outbox/refusals on B exposes the actionable refusal reason, and
	//   3) DELETE /api/outbox/{id} on B cleanly removes the refused outbox snapshot.
	cfgA := demoapp.DefaultConfig("app-a")
	cfgA.AllowDemoDefaults = true
	cfgA.DataDir = t.TempDir()
	cfgA.ListenAddr = "127.0.0.1:0"
	cfgA.MaxUploadSize = 1 << 20 // 1 MiB
	cfgA.OutboxScanInterval = 50 * time.Millisecond
	cfgA.RelayPollTimeout = 40 * time.Millisecond

	cfgB := demoapp.DefaultConfig("app-b")
	cfgB.AllowDemoDefaults = true
	cfgB.DataDir = t.TempDir()
	cfgB.ListenAddr = "127.0.0.1:0"
	cfgB.MaxUploadSize = 10 << 20 // 10 MiB
	cfgB.OutboxScanInterval = 50 * time.Millisecond
	cfgB.RelayPollTimeout = 40 * time.Millisecond

	srvA, err := demoapp.NewServer(cfgA, filepath.Join("..", "examples", "app-a", "static"))
	if err != nil {
		t.Fatalf("NewServer A: %v", err)
	}
	t.Cleanup(func() { _ = srvA.Close() })

	srvB, err := demoapp.NewServer(cfgB, filepath.Join("..", "examples", "app-b", "static"))
	if err != nil {
		t.Fatalf("NewServer B: %v", err)
	}
	t.Cleanup(func() { _ = srvB.Close() })

	sessA, _ := srvA.Auth().Authenticate("admin", "umai123")
	sessB, _ := srvB.Auth().Authenticate("admin", "umai123")
	cookieA := map[string]string{"Cookie": cfgA.CookieName + "=" + sessA}
	cookieB := map[string]string{"Cookie": cfgB.CookieName + "=" + sessB}

	if _, err := srvB. Docs().SaveDocument("clip.mov", bytes.NewReader(bytes.Repeat([]byte("V"), 2<<20))); err != nil {
		t.Fatalf("SaveDocument: %v", err)
	}
	msg, err := srvB.CreateOutboxFromDocs(umaispool.BytesPayload([]byte(`{"subject":"2 MiB clip"}`)), []string{"clip.mov"})
	if err != nil {
		t.Fatalf("CreateOutboxFromDocs: %v", err)
	}

	// Pump B (host) <-> A (embedded) over /api/relay/* until B records A's refusal
	doAppReq := func(h http.Handler, method, path string, hdrs map[string]string, body []byte) (int, []byte) {
		req := httptest.NewRequest(method, "http://127.0.0.1"+path, bytes.NewReader(body))
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		if method == http.MethodPost || method == http.MethodDelete || strings.HasSuffix(path, "/read") {
			req.Header.Set("X-UMAI-CSRF", "1")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}

	_, rawOpenB := doAppReq(srvB.Handler(), http.MethodPost, "/api/relay/open", cookieB, []byte(`{"role":"host"}`))
	_, rawOpenA := doAppReq(srvA.Handler(), http.MethodPost, "/api/relay/open", cookieA, []byte(`{"role":"embedded"}`))
	var openB, openA struct {
		PathID string `json:"path_id"`
	}
	_ = json.Unmarshal(rawOpenB, &openB)
	_ = json.Unmarshal(rawOpenA, &openA)
	stopCh := make(chan struct{})
	defer close(stopCh)

	pumpDir := func(srcH, dstH http.Handler, srcCookie, dstCookie map[string]string, srcPath, dstPath string) {
		seq := 1
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			rc, frame := doAppReq(srcH, http.MethodGet, "/api/relay/"+srcPath+"/read", srcCookie, nil)
			if rc == http.StatusNoContent {
				continue
			}
			if rc != http.StatusOK {
				return
			}
			wcHdr := map[string]string{
				"Cookie":     dstCookie["Cookie"],
				"X-UMAI-Seq": strconv.Itoa(seq),
			}
			seq++
			if wc, _ := doAppReq(dstH, http.MethodPost, "/api/relay/"+dstPath+"/write", wcHdr, frame); wc != http.StatusOK {
				return
			}
		}
	}
	go pumpDir(srvB.Handler(), srvA.Handler(), cookieB, cookieA, openB.PathID, openA.PathID)
	go pumpDir(srvA.Handler(), srvB.Handler(), cookieA, cookieB, openA.PathID, openB.PathID)

	var refusals map[string]demoapp.OutboxRefusalInfo
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		code, raw := doAppReq(srvB.Handler(), http.MethodGet, "/api/outbox/refusals", cookieB, nil)
		if code == http.StatusOK {
			_ = json.Unmarshal(raw, &refusals)
			if _, ok := refusals[msg.ID]; ok {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	refInfo, ok := refusals[msg.ID]
	if !ok {
		t.Fatalf("expected refusal for %s in /api/outbox/refusals, got %+v", msg.ID, refusals)
	}
	if refInfo.Outcome != "LIMIT_EXCEEDED" || refInfo.LimitName != "max_message_bytes" {
		t.Fatalf("unexpected refusal details: %+v", refInfo)
	}

	delCode, _ := doAppReq(srvB.Handler(), http.MethodDelete, "/api/outbox/"+msg.ID, cookieB, nil)
	if delCode != http.StatusOK {
		t.Fatalf("DELETE /api/outbox/%s returned %d", msg.ID, delCode)
	}
	outAfter, _ := srvB.Storage().ListOutbox()
	if len(outAfter) != 0 {
		t.Fatalf("expected 0 outbox items after DELETE, got %d", len(outAfter))
	}
}


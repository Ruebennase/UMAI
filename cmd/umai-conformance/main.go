// Command umai-conformance executes the portable UMAI 0.2 conformance vector suites
// in testdata/fixtures/ and an optional live mTLS 1.3 bidirectional reference self-check.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

type checkResult struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

type suiteResult struct {
	Suite  string        `json:"suite"`
	Passed int           `json:"passed"`
	Failed int           `json:"failed"`
	Checks []checkResult `json:"checks"`
}

type conformanceReport struct {
	SpecRevision      string        `json:"spec_revision"`
	Status            string        `json:"status"`
	WireVersion       int           `json:"wire_version"`
	DescriptorVersion int           `json:"descriptor_version"`
	SpoolFormat       int           `json:"spool_format"`
	Profile           string        `json:"profile"`
	GoVersion         string        `json:"go_version"`
	Platform          string        `json:"platform"`
	Roles             []string      `json:"roles"`
	Capabilities      []string      `json:"capabilities"`
	TotalPassed       int           `json:"total_passed"`
	TotalFailed       int           `json:"total_failed"`
	Suites            []suiteResult `json:"suites"`
}

func (s *suiteResult) record(name string, err error) {
	if err == nil {
		s.Passed++
		s.Checks = append(s.Checks, checkResult{Name: name, Passed: true})
		return
	}
	s.Failed++
	s.Checks = append(s.Checks, checkResult{Name: name, Passed: false, Detail: err.Error()})
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("umai-conformance", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		fixturesDir string
		runLive     bool
		jsonOut     bool
	)
	fs.StringVar(&fixturesDir, "fixtures", "testdata/fixtures", "Path to directory containing UMAI 0.2 JSON fixture suites")
	fs.BoolVar(&runLive, "live", true, "Run live mTLS 1.3 bidirectional reference endpoint conformance scenarios")
	fs.BoolVar(&jsonOut, "json", false, "Emit structured JSON conformance report to stdout")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	report := conformanceReport{
		SpecRevision:      "0.2",
		Status:            "experimental",
		WireVersion:       umaispool.BrowserWireVersionV2,
		DescriptorVersion: int(umaispool.DescriptorVersionV1),
		SpoolFormat:       umaispool.SpoolFormatVersionV2,
		Profile:           umaispool.ProfileUMAIMTLS1,
		GoVersion:         runtime.Version(),
		Platform:          runtime.GOOS + "/" + runtime.GOARCH,
		Roles:             []string{"host (tls.Client)", "embedded (tls.Server)", "sender", "receiver"},
		Capabilities: []string{
			"descriptor-cbor-v1",
			"wire-framing-v2",
			"appdata-bstr-256",
			"carriage-gates-and-backoff",
			"mtls-1.3-p256-uri-san",
			"ed25519-sig-ack-v2",
			"multichunk-64bit-leases",
			"spool-format-v2",
		},
	}

	suites := []suiteResult{
		verifyDescriptorSuite(fixturesDir),
		verifyFramingAndAdmissionSuite(fixturesDir),
		verifyTLSSuite(fixturesDir),
		verifyMultichunk64BitSuite(fixturesDir),
		verifySignaturesSuite(fixturesDir),
	}
	if runLive {
		suites = append(suites, verifyLiveMTLSExchangeSuite(fixturesDir))
	}

	for _, st := range suites {
		report.TotalPassed += st.Passed
		report.TotalFailed += st.Failed
	}
	report.Suites = suites

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "umai-conformance: encoding JSON report: %v\n", err)
			return 1
		}
	} else {
		fmt.Fprintf(stdout, "UMAI %s (%s) Conformance Runner — wire=%d descriptor=%d spool=%d profile=%s (%s %s)\n",
			report.SpecRevision, report.Status, report.WireVersion, report.DescriptorVersion, report.SpoolFormat, report.Profile, report.GoVersion, report.Platform)
		for _, st := range report.Suites {
			statusLabel := "PASS"
			if st.Failed > 0 {
				statusLabel = "FAIL"
			}
			fmt.Fprintf(stdout, "  [%s] %-40s (%d passed, %d failed)\n", statusLabel, st.Suite, st.Passed, st.Failed)
			for _, chk := range st.Checks {
				if !chk.Passed {
					fmt.Fprintf(stdout, "         FAIL %s: %s\n", chk.Name, chk.Detail)
				}
			}
		}
		fmt.Fprintf(stdout, "Summary: %d passed, %d failed across %d suites\n", report.TotalPassed, report.TotalFailed, len(report.Suites))
	}

	if report.TotalFailed > 0 {
		return 1
	}
	return 0
}

// -----------------------------------------------------------------------------
// Suite 1: Descriptor v1 CBOR & DescriptorRef
// -----------------------------------------------------------------------------

func verifyDescriptorSuite(fixturesDir string) suiteResult {
	res := suiteResult{Suite: "umai-0.2-descriptor-v1"}
	raw, err := os.ReadFile(filepath.Join(fixturesDir, "descriptor_v1.json"))
	if err != nil {
		res.record("load_fixture_file", err)
		return res
	}
	var fx struct {
		ValidVectors []struct {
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
			CBORHex string `json:"cbor_hex"`
		} `json:"invalid_vectors"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		res.record("parse_fixture_json", err)
		return res
	}

	for _, v := range fx.ValidVectors {
		res.record("valid/"+v.Name, func() error {
			cborBytes, err := hex.DecodeString(v.CBORHex)
			if err != nil {
				return err
			}
			wantAppData, err := hex.DecodeString(v.AppDataHex)
			if err != nil {
				return err
			}
			desc, err := umaispool.DecodeDescriptor(cborBytes)
			if err != nil {
				return fmt.Errorf("DecodeDescriptor failed: %w", err)
			}
			if desc.Version != v.Version || desc.SenderID != v.SenderID || desc.ReceiverID != v.ReceiverID ||
				desc.MessageID != v.MessageID || desc.TotalContentBytes != v.TotalContentBytes || !bytes.Equal(desc.AppData, wantAppData) {
				return fmt.Errorf("decoded metadata mismatch: %+v", desc)
			}
			if len(desc.Parts) != len(v.Parts) {
				return fmt.Errorf("parts count %d != %d", len(desc.Parts), len(v.Parts))
			}
			reEnc, err := umaispool.EncodeDescriptor(desc)
			if err != nil {
				return fmt.Errorf("EncodeDescriptor failed: %w", err)
			}
			if !bytes.Equal(reEnc, cborBytes) {
				return fmt.Errorf("canonical re-encode mismatch: got %x, want %x", reEnc, cborBytes)
			}
			ref, err := umaispool.ComputeDescriptorRef(cborBytes)
			if err != nil {
				return fmt.Errorf("ComputeDescriptorRef failed: %w", err)
			}
			if hex.EncodeToString(ref[:]) != v.DescriptorRefHex {
				return fmt.Errorf("DescriptorRef mismatch: got %x, want %s", ref, v.DescriptorRefHex)
			}
			return nil
		}())
	}

	for _, inv := range fx.InvalidVectors {
		res.record("invalid/"+inv.Name, func() error {
			cborBytes, err := hex.DecodeString(inv.CBORHex)
			if err != nil {
				return err
			}
			if _, err := umaispool.DecodeDescriptor(cborBytes); err == nil {
				return fmt.Errorf("expected rejection for invalid vector %q, but DecodeDescriptor succeeded", inv.Name)
			}
			return nil
		}())
	}
	return res
}

// -----------------------------------------------------------------------------
// Suite 2: Inner Framing v2 & Pre-Body Admission
// -----------------------------------------------------------------------------

func verifyFramingAndAdmissionSuite(fixturesDir string) suiteResult {
	res := suiteResult{Suite: "umai-0.2-framing-and-admission-v2"}
	raw, err := os.ReadFile(filepath.Join(fixturesDir, "framing_and_admission_v2.json"))
	if err != nil {
		res.record("load_fixture_file", err)
		return res
	}
	var fx struct {
		WireVersion       uint64 `json:"wire_version"`
		ProfileID         string `json:"profile_id"`
		DescriptorCBORHex string `json:"descriptor_cbor_hex"`
		DescriptorRefHex  string `json:"descriptor_ref_hex"`
		AttemptIDHex      string `json:"attempt_id_hex"`
		FrameVectors      struct {
			HelloHex               string `json:"hello_hex"`
			HelloAppDataHex        string `json:"hello_appdata_hex"`
			OfferHex               string `json:"offer_hex"`
			GetEmptyHex            string `json:"get_empty_hex"`
			PutEmptyHex            string `json:"put_empty_hex"`
			ChunkHeader5BHex       string `json:"chunk_header_5b_hex"`
			ChunkComplete5BHex     string `json:"chunk_complete_5b_hex"`
			AckHex                 string `json:"ack_hex"`
			RefuseLimitExceededHex string `json:"refuse_limit_exceeded_hex"`
			RefuseOtherSessionHex  string `json:"refuse_other_session_hex"`
			RefuseRetryAfterHex    string `json:"refuse_retry_after_hex"`
		} `json:"frame_vectors"`
		AdmissionVectors []struct {
			Name                        string  `json:"name"`
			TotalContentBytes           uint64  `json:"total_content_bytes"`
			SenderMaxMessageBytes       uint64  `json:"sender_max_message_bytes"`
			SenderMaxChunkBytes         uint64  `json:"sender_max_chunk_bytes"`
			SenderMaxChunksPerMessage   uint64  `json:"sender_max_chunks_per_message"`
			ReceiverMaxMessageBytes     uint64  `json:"receiver_max_message_bytes"`
			ReceiverMaxChunkBytes       uint64  `json:"receiver_max_chunk_bytes"`
			ReceiverMaxChunksPerMessage uint64  `json:"receiver_max_chunks_per_message"`
			Admitted                    bool    `json:"admitted"`
			WorkingChunkBytes           uint64  `json:"working_chunk_bytes"`
			RequiredChunks              uint64  `json:"required_chunks"`
			OutcomeCode                 uint8   `json:"outcome_code"`
			RetryClass                  uint8   `json:"retry_class"`
			LimitName                   string  `json:"limit_name"`
			PermittedValue              *uint64 `json:"permitted_value"`
		} `json:"admission_vectors"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		res.record("parse_fixture_json", err)
		return res
	}

	checkFrameRoundTrip := func(name, hexWire string, wantType umaispool.FrameType, reencode func(hdr []byte, rest *bytes.Reader) ([]byte, error)) {
		res.record("frame/"+name, func() error {
			wireBytes, err := hex.DecodeString(hexWire)
			if err != nil {
				return err
			}
			rd := bytes.NewReader(wireBytes)
			ft, hdr, err := umaispool.ReadFrameHeader(rd)
			if err != nil {
				return fmt.Errorf("ReadFrameHeader: %w", err)
			}
			if ft != wantType {
				return fmt.Errorf("frame type 0x%02x != 0x%02x", uint8(ft), uint8(wantType))
			}
			enc, err := reencode(hdr, rd)
			if err != nil {
				return err
			}
			if !bytes.Equal(enc, wireBytes) {
				return fmt.Errorf("canonical frame mismatch: got %x, want %x", enc, wireBytes)
			}
			return nil
		}())
	}

	checkFrameRoundTrip("hello", fx.FrameVectors.HelloHex, umaispool.FrameHello, func(hdr []byte, _ *bytes.Reader) ([]byte, error) {
		h, err := umaispool.DecodeHelloHeader(hdr)
		if err != nil {
			return nil, err
		}
		return umaispool.EncodeHelloFrame(h)
	})
	checkFrameRoundTrip("hello_appdata", fx.FrameVectors.HelloAppDataHex, umaispool.FrameHello, func(hdr []byte, _ *bytes.Reader) ([]byte, error) {
		h, err := umaispool.DecodeHelloHeader(hdr)
		if err != nil {
			return nil, err
		}
		return umaispool.EncodeHelloFrame(h)
	})
	checkFrameRoundTrip("offer", fx.FrameVectors.OfferHex, umaispool.FrameOffer, func(hdr []byte, _ *bytes.Reader) ([]byte, error) {
		o, err := umaispool.DecodeOfferHeader(hdr)
		if err != nil {
			return nil, err
		}
		return umaispool.EncodeOfferFrame(o)
	})
	checkFrameRoundTrip("get_empty", fx.FrameVectors.GetEmptyHex, umaispool.FrameGet, func(hdr []byte, _ *bytes.Reader) ([]byte, error) {
		g, err := umaispool.DecodeGetHeader(hdr)
		if err != nil {
			return nil, err
		}
		return umaispool.EncodeGetFrame(g)
	})
	checkFrameRoundTrip("put_empty", fx.FrameVectors.PutEmptyHex, umaispool.FramePut, func(hdr []byte, _ *bytes.Reader) ([]byte, error) {
		p, err := umaispool.DecodePutHeader(hdr)
		if err != nil {
			return nil, err
		}
		return umaispool.EncodePutFrame(p)
	})
	checkFrameRoundTrip("chunk_header_5b", fx.FrameVectors.ChunkHeader5BHex, umaispool.FrameChunk, func(hdr []byte, _ *bytes.Reader) ([]byte, error) {
		ch, err := umaispool.DecodeChunkHeader(hdr)
		if err != nil {
			return nil, err
		}
		return umaispool.EncodeChunkHeader(ch)
	})
	checkFrameRoundTrip("chunk_complete_5b", fx.FrameVectors.ChunkComplete5BHex, umaispool.FrameChunk, func(hdr []byte, rest *bytes.Reader) ([]byte, error) {
		ch, err := umaispool.DecodeChunkHeader(hdr)
		if err != nil {
			return nil, err
		}
		body := make([]byte, ch.ChunkByteLen)
		if _, err := io.ReadFull(rest, body); err != nil {
			return nil, err
		}
		encHdr, err := umaispool.EncodeChunkHeader(ch)
		if err != nil {
			return nil, err
		}
		return append(encHdr, body...), nil
	})
	checkFrameRoundTrip("ack", fx.FrameVectors.AckHex, umaispool.FrameAck, func(hdr []byte, _ *bytes.Reader) ([]byte, error) {
		a, err := umaispool.DecodeAckHeader(hdr)
		if err != nil {
			return nil, err
		}
		return umaispool.EncodeAckFrame(a)
	})
	checkFrameRoundTrip("refuse_limit_exceeded", fx.FrameVectors.RefuseLimitExceededHex, umaispool.FrameRefuse, func(hdr []byte, _ *bytes.Reader) ([]byte, error) {
		rf, err := umaispool.DecodeRefuseHeader(hdr)
		if err != nil {
			return nil, err
		}
		return umaispool.EncodeRefuseFrame(rf)
	})
	checkFrameRoundTrip("refuse_other_session", fx.FrameVectors.RefuseOtherSessionHex, umaispool.FrameRefuse, func(hdr []byte, _ *bytes.Reader) ([]byte, error) {
		rf, err := umaispool.DecodeRefuseHeader(hdr)
		if err != nil {
			return nil, err
		}
		if rf.Retry != umaispool.RetryOtherSession || rf.RetryAfterSeconds != nil {
			return nil, fmt.Errorf("unexpected REFUSE fields: %+v", rf)
		}
		return umaispool.EncodeRefuseFrame(rf)
	})
	checkFrameRoundTrip("refuse_retry_after", fx.FrameVectors.RefuseRetryAfterHex, umaispool.FrameRefuse, func(hdr []byte, _ *bytes.Reader) ([]byte, error) {
		rf, err := umaispool.DecodeRefuseHeader(hdr)
		if err != nil {
			return nil, err
		}
		if rf.Retry != umaispool.RetryAfter || rf.RetryAfterSeconds == nil || *rf.RetryAfterSeconds != 5 {
			return nil, fmt.Errorf("unexpected REFUSE After fields: %+v", rf)
		}
		return umaispool.EncodeRefuseFrame(rf)
	})

	// Pre-allocation header ceiling and REFUSE/HELLO appData invariant checks
	res.record("frame/reject_oversize_control_header", func() error {
		oversize := []byte{byte(umaispool.FrameOffer), 0x00, 0x01, 0x00, 0x01} // 65537 > 65536
		if _, _, err := umaispool.ReadFrameHeader(bytes.NewReader(oversize)); !errors.Is(err, umaispool.ErrFrameTooLarge) {
			return fmt.Errorf("expected ErrFrameTooLarge, got %v", err)
		}
		return nil
	}())
	res.record("frame/reject_oversize_chunk_header", func() error {
		oversize := []byte{byte(umaispool.FrameChunk), 0x00, 0x00, 0x01, 0x01} // 257 > 256
		if _, _, err := umaispool.ReadFrameHeader(bytes.NewReader(oversize)); !errors.Is(err, umaispool.ErrFrameTooLarge) {
			return fmt.Errorf("expected ErrFrameTooLarge, got %v", err)
		}
		return nil
	}())
	res.record("frame/reject_hello_appdata_257_bytes", func() error {
		if _, err := umaispool.EncodeHelloFrame(umaispool.HelloFrame{
			WireVersion:         umaispool.BrowserWireVersionV2,
			ProfileID:           umaispool.ProfileUMAIMTLS1,
			EndpointID:          "A",
			AppData:             bytes.Repeat([]byte{0xaa}, 257),
			MaxMessageBytes:     1024,
			MaxChunkBytes:       1024,
			MaxChunksPerMessage: 1,
			MaxInFlightChunks:   1,
		}); !errors.Is(err, umaispool.ErrInvalidAppData) {
			return fmt.Errorf("expected ErrInvalidAppData on 257-byte HELLO appData, got %v", err)
		}
		return nil
	}())

	for _, av := range fx.AdmissionVectors {
		res.record("admission/"+av.Name, func() error {
			sLim := umaispool.TransferLimits{
				MaxMessageBytes:     av.SenderMaxMessageBytes,
				MaxChunkBytes:       av.SenderMaxChunkBytes,
				MaxChunksPerMessage: av.SenderMaxChunksPerMessage,
			}
			rLim := umaispool.TransferLimits{
				MaxMessageBytes:     av.ReceiverMaxMessageBytes,
				MaxChunkBytes:       av.ReceiverMaxChunkBytes,
				MaxChunksPerMessage: av.ReceiverMaxChunksPerMessage,
			}
			got := umaispool.AdmitTransfer(av.TotalContentBytes, sLim, rLim, 0)
			if got.Admitted != av.Admitted {
				return fmt.Errorf("Admitted=%v, want %v", got.Admitted, av.Admitted)
			}
			if av.Admitted {
				if got.WorkingChunkBytes != av.WorkingChunkBytes || got.RequiredChunks != av.RequiredChunks {
					return fmt.Errorf("got C=%d N=%d, want C=%d N=%d", got.WorkingChunkBytes, got.RequiredChunks, av.WorkingChunkBytes, av.RequiredChunks)
				}
			} else {
				if uint8(got.Outcome) != av.OutcomeCode || uint8(got.Retry) != av.RetryClass || got.LimitName != av.LimitName {
					return fmt.Errorf("refusal mismatch: got (%d,%d,%q), want (%d,%d,%q)", got.Outcome, got.Retry, got.LimitName, av.OutcomeCode, av.RetryClass, av.LimitName)
				}
				if av.PermittedValue != nil && (got.PermittedValue == nil || *got.PermittedValue != *av.PermittedValue) {
					return fmt.Errorf("permitted value mismatch")
				}
			}
			return nil
		}())
	}
	return res
}

// -----------------------------------------------------------------------------
// Suite 3: mTLS 1.3 ECDSA P-256 Roles, SAN URI Binding & Revocation
// -----------------------------------------------------------------------------

type tlsFixtureData struct {
	Suite          string `json:"suite"`
	CACertPEM      string `json:"ca_cert_pem"`
	RogueCACertPEM string `json:"rogue_ca_cert_pem"`
	Endpoints      map[string]struct {
		Identity string `json:"identity"`
		SANURI   string `json:"san_uri"`
		Serial   int64  `json:"serial"`
		CertPEM  string `json:"cert_pem"`
		KeyPEM   string `json:"key_pem"`
	} `json:"endpoints"`
}

func loadTLSFixture(fixturesDir string) (tlsFixtureData, error) {
	var fx tlsFixtureData
	raw, err := os.ReadFile(filepath.Join(fixturesDir, "tls_p256_v2.json"))
	if err != nil {
		return fx, err
	}
	err = json.Unmarshal(raw, &fx)
	return fx, err
}

type pipeDuplex struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeDuplex) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeDuplex) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeDuplex) Close() error {
	_ = p.r.Close()
	return p.w.Close()
}

func makeDuplexPipe() (io.ReadWriteCloser, io.ReadWriteCloser) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	return &pipeDuplex{r: r1, w: w2}, &pipeDuplex{r: r2, w: w1}
}

func runHandshakePair(cfgHost, cfgEmb umaispool.MTLSConfig) error {
	rawHost, rawEmb := makeDuplexPipe()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var cHost, cEmb *tls.Conn
	var errHost, errEmb error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		cHost, errHost = umaispool.EstablishMTLSStream(ctx, rawHost, umaispool.TLSRoleHost, cfgHost)
	}()
	go func() {
		defer wg.Done()
		cEmb, errEmb = umaispool.EstablishMTLSStream(ctx, rawEmb, umaispool.TLSRoleEmbedded, cfgEmb)
	}()
	wg.Wait()
	_ = rawHost.Close()
	_ = rawEmb.Close()
	if cHost != nil {
		_ = cHost.Close()
	}
	if cEmb != nil {
		_ = cEmb.Close()
	}
	if errHost != nil {
		return errHost
	}
	return errEmb
}

func verifyTLSSuite(fixturesDir string) suiteResult {
	res := suiteResult{Suite: "umai-0.2-mtls-p256-v2"}
	fx, err := loadTLSFixture(fixturesDir)
	if err != nil {
		res.record("load_fixture_file", err)
		return res
	}
	fixedNow := func() time.Time { return time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC) }

	epA := fx.Endpoints["app-a"]
	epB := fx.Endpoints["app-b"]
	intruder := fx.Endpoints["intruder"]
	rogueA := fx.Endpoints["rogue-app-a"]
	revokedA := fx.Endpoints["revoked-app-a"]

	res.record("valid_mutual_tls13_host_b_embedded_a", func() error {
		cfgB, err := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(epB.CertPEM), []byte(epB.KeyPEM), []byte(fx.CACertPEM))
		if err != nil {
			return err
		}
		cfgA, err := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(epA.CertPEM), []byte(epA.KeyPEM), []byte(fx.CACertPEM))
		if err != nil {
			return err
		}
		cfgB.Now = fixedNow
		cfgA.Now = fixedNow
		return runHandshakePair(cfgB, cfgA)
	}())

	res.record("reject_mismatched_san_uri_intruder", func() error {
		cfgB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(epB.CertPEM), []byte(epB.KeyPEM), []byte(fx.CACertPEM))
		cfgIntruder, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(intruder.CertPEM), []byte(intruder.KeyPEM), []byte(fx.CACertPEM))
		cfgB.Now = fixedNow
		cfgIntruder.Now = fixedNow
		if err := runHandshakePair(cfgB, cfgIntruder); err == nil {
			return fmt.Errorf("expected SAN URI mismatch failure for intruder cert")
		}
		return nil
	}())

	res.record("reject_untrusted_ca_rogue_app_a", func() error {
		cfgB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(epB.CertPEM), []byte(epB.KeyPEM), []byte(fx.CACertPEM))
		cfgRogue, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(rogueA.CertPEM), []byte(rogueA.KeyPEM), []byte(fx.CACertPEM))
		cfgB.Now = fixedNow
		cfgRogue.Now = fixedNow
		if err := runHandshakePair(cfgB, cfgRogue); err == nil {
			return fmt.Errorf("expected untrusted CA failure for rogue-app-a cert")
		}
		return nil
	}())

	res.record("reject_revoked_serial_9999", func() error {
		cfgB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(epB.CertPEM), []byte(epB.KeyPEM), []byte(fx.CACertPEM))
		cfgB.RevokedSerials = []*big.Int{big.NewInt(revokedA.Serial)}
		cfgRev, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(revokedA.CertPEM), []byte(revokedA.KeyPEM), []byte(fx.CACertPEM))
		cfgB.Now = fixedNow
		cfgRev.Now = fixedNow
		if err := runHandshakePair(cfgB, cfgRev); err == nil {
			return fmt.Errorf("expected revoked certificate failure for serial %d", revokedA.Serial)
		}
		return nil
	}())

	return res
}

// -----------------------------------------------------------------------------
// Suite 4: Multi-Chunk & 64-Bit Range Addressing (> 2^32)
// -----------------------------------------------------------------------------

func verifyMultichunk64BitSuite(fixturesDir string) suiteResult {
	res := suiteResult{Suite: "umai-0.2-multichunk-and-64bit-v2"}
	raw, err := os.ReadFile(filepath.Join(fixturesDir, "multichunk_and_64bit_v2.json"))
	if err != nil {
		res.record("load_fixture_file", err)
		return res
	}
	var fx struct {
		TotalContentBytes    uint64 `json:"total_content_bytes"`
		ChunkBytes           uint64 `json:"chunk_bytes"`
		TotalChunks          uint64 `json:"total_chunks"`
		Descriptor5GiBCBOR   string `json:"descriptor_5gib_cbor_hex"`
		Descriptor5GiBRefHex string `json:"descriptor_5gib_ref_hex"`
		GetWindowAt4GiBHex   string `json:"get_window_at_4gib_hex"`
		Chunk1025HeaderHex   string `json:"chunk_1025_header_hex"`
		RangeChecks          []struct {
			ChunkIndex     uint64 `json:"chunk_index"`
			ExpectedOffset uint64 `json:"expected_offset"`
			ExpectedLen    uint64 `json:"expected_len"`
		} `json:"range_checks"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		res.record("parse_fixture_json", err)
		return res
	}

	res.record("descriptor_5gib_and_ref", func() error {
		cborBytes, err := hex.DecodeString(fx.Descriptor5GiBCBOR)
		if err != nil {
			return err
		}
		desc, err := umaispool.DecodeDescriptor(cborBytes)
		if err != nil {
			return err
		}
		if desc.TotalContentBytes != fx.TotalContentBytes {
			return fmt.Errorf("totalContentBytes=%d != %d", desc.TotalContentBytes, fx.TotalContentBytes)
		}
		ref, err := umaispool.ComputeDescriptorRef(cborBytes)
		if err != nil {
			return err
		}
		if hex.EncodeToString(ref[:]) != fx.Descriptor5GiBRefHex {
			return fmt.Errorf("ref=%x != %s", ref, fx.Descriptor5GiBRefHex)
		}
		return nil
	}())

	res.record("get_window_at_4gib_frame", func() error {
		wire, err := hex.DecodeString(fx.GetWindowAt4GiBHex)
		if err != nil {
			return err
		}
		ft, hdr, err := umaispool.ReadFrameHeader(bytes.NewReader(wire))
		if err != nil || ft != umaispool.FrameGet {
			return fmt.Errorf("ReadFrameHeader GET: ft=%v err=%v", ft, err)
		}
		g, err := umaispool.DecodeGetHeader(hdr)
		if err != nil {
			return err
		}
		if g.StartChunkIdx != 1024 || g.ChunkCount != 4 || g.AdmittedChunkBytes != fx.ChunkBytes {
			return fmt.Errorf("unexpected GET fields: %+v", g)
		}
		enc, err := umaispool.EncodeGetFrame(g)
		if err != nil || !bytes.Equal(enc, wire) {
			return fmt.Errorf("GET re-encode mismatch")
		}
		return nil
	}())

	res.record("chunk_1025_header_frame", func() error {
		wire, err := hex.DecodeString(fx.Chunk1025HeaderHex)
		if err != nil {
			return err
		}
		ft, hdr, err := umaispool.ReadFrameHeader(bytes.NewReader(wire))
		if err != nil || ft != umaispool.FrameChunk {
			return fmt.Errorf("ReadFrameHeader CHUNK: ft=%v err=%v", ft, err)
		}
		ch, err := umaispool.DecodeChunkHeader(hdr)
		if err != nil {
			return err
		}
		if ch.ChunkIndex != 1025 || ch.ChunkByteLen != fx.ChunkBytes {
			return fmt.Errorf("unexpected CHUNK header: %+v", ch)
		}
		enc, err := umaispool.EncodeChunkHeader(ch)
		if err != nil || !bytes.Equal(enc, wire) {
			return fmt.Errorf("CHUNK header re-encode mismatch")
		}
		return nil
	}())

	for _, rc := range fx.RangeChecks {
		res.record(fmt.Sprintf("range_chunk_%d", rc.ChunkIndex), func() error {
			off, ln, err := umaispool.ExpectedChunkRange(fx.TotalContentBytes, fx.ChunkBytes, rc.ChunkIndex)
			if err != nil {
				return err
			}
			if off != rc.ExpectedOffset || ln != rc.ExpectedLen {
				return fmt.Errorf("got off=%d len=%d, want off=%d len=%d", off, ln, rc.ExpectedOffset, rc.ExpectedLen)
			}
			return nil
		}())
	}

	return res
}

// -----------------------------------------------------------------------------
// Suite 5: Standalone Ed25519 Signatures & Receipts (UMAI-SIG-V2 / UMAI-ACK-V2)
// -----------------------------------------------------------------------------

func verifySignaturesSuite(fixturesDir string) suiteResult {
	res := suiteResult{Suite: "umai-0.2-signatures-ed25519-v2"}
	raw, err := os.ReadFile(filepath.Join(fixturesDir, "signatures_ed25519_v2.json"))
	if err != nil {
		res.record("load_fixture_file", err)
		return res
	}
	var fx struct {
		SenderID                       string `json:"sender_id"`
		ReceiverID                     string `json:"receiver_id"`
		MessageID                      string `json:"message_id"`
		AppDataHex                     string `json:"app_data_hex"`
		SenderSeedHex                  string `json:"sender_ed25519_seed_hex"`
		SenderPubHex                   string `json:"sender_ed25519_public_hex"`
		ReceiverSeedHex                string `json:"receiver_ed25519_seed_hex"`
		ReceiverPubHex                 string `json:"receiver_ed25519_public_hex"`
		DescriptorCBORHex              string `json:"descriptor_cbor_hex"`
		DescriptorRefHex               string `json:"descriptor_ref_hex"`
		AttemptIDHex                   string `json:"attempt_id_hex"`
		ObjectSignatureHex             string `json:"object_signature_hex"`
		AckReceiptHex                  string `json:"ack_receipt_hex"`
		PutSignedFrameHex              string `json:"put_signed_frame_hex"`
		AckSignedFrameHex              string `json:"ack_signed_frame_hex"`
		UnsignedNoDigestDescriptorCBOR string `json:"unsigned_no_digest_descriptor_cbor_hex"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		res.record("parse_fixture_json", err)
		return res
	}

	senderPub, senderPriv, receiverPub, err := umaispool.ParseSigningKeys(fx.SenderSeedHex, fx.ReceiverPubHex)
	if err != nil {
		res.record("parse_sender_keys", err)
		return res
	}
	_, receiverPriv, _, err := umaispool.ParseSigningKeys(fx.ReceiverSeedHex, fx.SenderPubHex)
	if err != nil {
		res.record("parse_receiver_keys", err)
		return res
	}
	if hex.EncodeToString(senderPub) != fx.SenderPubHex {
		res.record("sender_pubkey_derivation", fmt.Errorf("got %x, want %s", senderPub, fx.SenderPubHex))
		return res
	}

	descBytes, _ := hex.DecodeString(fx.DescriptorCBORHex)
	ref, err := umaispool.ComputeDescriptorRef(descBytes)
	if err != nil {
		res.record("compute_descriptor_ref", err)
		return res
	}

	res.record("sign_and_verify_object_signature", func() error {
		sigHex, err := umaispool.SignDescriptor(senderPriv, descBytes)
		if err != nil {
			return err
		}
		if sigHex != fx.ObjectSignatureHex {
			return fmt.Errorf("signature mismatch: got %s, want %s", sigHex, fx.ObjectSignatureHex)
		}
		return umaispool.VerifyDescriptor(senderPub, fx.SenderID, fx.ReceiverID, descBytes, fx.ObjectSignatureHex)
	}())

	res.record("sign_and_verify_ack_receipt", func() error {
		recHex, err := umaispool.SignDescriptorReceipt(receiverPriv, ref)
		if err != nil {
			return err
		}
		if recHex != fx.AckReceiptHex {
			return fmt.Errorf("receipt mismatch: got %s, want %s", recHex, fx.AckReceiptHex)
		}
		return umaispool.VerifyDescriptorReceipt(receiverPub, ref, fx.AckReceiptHex)
	}())

	res.record("signed_put_and_ack_wire_frames", func() error {
		var attID [16]byte
		attRaw, _ := hex.DecodeString(fx.AttemptIDHex)
		copy(attID[:], attRaw)
		sigRaw, _ := hex.DecodeString(fx.ObjectSignatureHex)
		putEnc, err := umaispool.EncodePutFrame(umaispool.PutFrame{
			DescriptorRef:   ref,
			AttemptID:       attID,
			TotalChunks:     1,
			ObjectSignature: sigRaw,
		})
		if err != nil {
			return err
		}
		if hex.EncodeToString(putEnc) != fx.PutSignedFrameHex {
			return fmt.Errorf("PUT frame mismatch: got %x, want %s", putEnc, fx.PutSignedFrameHex)
		}

		recRaw, _ := hex.DecodeString(fx.AckReceiptHex)
		ackEnc, err := umaispool.EncodeAckFrame(umaispool.AckFrame{
			Key: umaispool.MessageKey{
				SenderID:   fx.SenderID,
				ReceiverID: fx.ReceiverID,
				MessageID:  fx.MessageID,
			},
			DescriptorRef: ref,
			Receipt:       recRaw,
		})
		if err != nil {
			return err
		}
		if hex.EncodeToString(ackEnc) != fx.AckSignedFrameHex {
			return fmt.Errorf("ACK frame mismatch: got %x, want %s", ackEnc, fx.AckSignedFrameHex)
		}
		return nil
	}())

	res.record("reject_signature_without_part_digests", func() error {
		noDigBytes, _ := hex.DecodeString(fx.UnsignedNoDigestDescriptorCBOR)
		if _, err := umaispool.SignDescriptor(senderPriv, noDigBytes); !errors.Is(err, umaispool.ErrMissingPartDigests) {
			return fmt.Errorf("expected ErrMissingPartDigests, got %v", err)
		}
		return nil
	}())

	res.record("reject_wrong_expected_identity_and_tampered_bytes", func() error {
		if err := umaispool.VerifyDescriptor(senderPub, "wrong-sender", fx.ReceiverID, descBytes, fx.ObjectSignatureHex); !errors.Is(err, umaispool.ErrInvalidSignature) {
			return fmt.Errorf("expected ErrInvalidSignature for wrong sender, got %v", err)
		}
		badSigBytes, _ := hex.DecodeString(fx.ObjectSignatureHex)
		badSigBytes[0] ^= 0xff
		if err := umaispool.VerifyDescriptor(senderPub, fx.SenderID, fx.ReceiverID, descBytes, hex.EncodeToString(badSigBytes)); !errors.Is(err, umaispool.ErrInvalidSignature) {
			return fmt.Errorf("expected ErrInvalidSignature for tampered signature, got %v", err)
		}
		badRecBytes, _ := hex.DecodeString(fx.AckReceiptHex)
		badRecBytes[0] ^= 0xff
		if err := umaispool.VerifyDescriptorReceipt(receiverPub, ref, hex.EncodeToString(badRecBytes)); !errors.Is(err, umaispool.ErrInvalidReceipt) {
			return fmt.Errorf("expected ErrInvalidReceipt for tampered receipt, got %v", err)
		}
		return nil
	}())

	return res
}

// -----------------------------------------------------------------------------
// Suite 6: Live Bidirectional mTLS 1.3 Reference Endpoint Exchange
// -----------------------------------------------------------------------------

func verifyLiveMTLSExchangeSuite(fixturesDir string) suiteResult {
	res := suiteResult{Suite: "umai-0.2-live-mtls13-bidirectional-e2e"}
	fx, err := loadTLSFixture(fixturesDir)
	if err != nil {
		res.record("load_tls_fixture", err)
		return res
	}
	fixedNow := func() time.Time { return time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC) }

	dirA, err := os.MkdirTemp("", "umai-conf-a-*")
	if err != nil {
		res.record("mktemp_a", err)
		return res
	}
	defer os.RemoveAll(dirA)

	dirB, err := os.MkdirTemp("", "umai-conf-b-*")
	if err != nil {
		res.record("mktemp_b", err)
		return res
	}
	defer os.RemoveAll(dirB)

	pubA, privA, _ := ed25519.GenerateKey(nil)
	pubB, privB, _ := ed25519.GenerateKey(nil)

	storeA, err := umaispool.NewStorage(dirA, 16<<20)
	if err != nil {
		res.record("init_store_a", err)
		return res
	}
	storeB, err := umaispool.NewStorage(dirB, 16<<20)
	if err != nil {
		res.record("init_store_b", err)
		return res
	}
	_ = storeA.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		PrivateKey:    privA,
		PeerPublicKey: pubB,
	})
	_ = storeB.SetSigningConfig(umaispool.SigningConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		PrivateKey:    privB,
		PeerPublicKey: pubA,
	})

	epAFix := fx.Endpoints["app-a"]
	epBFix := fx.Endpoints["app-b"]
	mtlsHostB, _ := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", []byte(epBFix.CertPEM), []byte(epBFix.KeyPEM), []byte(fx.CACertPEM))
	mtlsEmbA, _ := umaispool.ParseMTLSConfigFromPEM("app-a", "app-b", []byte(epAFix.CertPEM), []byte(epAFix.KeyPEM), []byte(fx.CACertPEM))
	mtlsHostB.Now = fixedNow
	mtlsEmbA.Now = fixedNow

	runMTLS := func(epHostB, epEmbA *umaispool.Endpoint) (umaispool.SessionStats, umaispool.SessionStats, error) {
		rawHost, rawEmb := makeDuplexPipe()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		var cHost, cEmb *tls.Conn
		var errH, errE error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			cHost, errH = umaispool.EstablishMTLSStream(ctx, rawHost, umaispool.TLSRoleHost, mtlsHostB)
		}()
		go func() {
			defer wg.Done()
			cEmb, errE = umaispool.EstablishMTLSStream(ctx, rawEmb, umaispool.TLSRoleEmbedded, mtlsEmbA)
		}()
		wg.Wait()
		if errH != nil || errE != nil {
			if errH != nil {
				return umaispool.SessionStats{}, umaispool.SessionStats{}, errH
			}
			return umaispool.SessionStats{}, umaispool.SessionStats{}, errE
		}

		var stB, stA umaispool.SessionStats
		wg.Add(2)
		go func() {
			defer wg.Done()
			stB, errH = epHostB.RunSyncSession(ctx, cHost)
			_ = rawHost.Close()
			_ = cHost.Close()
		}()
		go func() {
			defer wg.Done()
			stA, errE = epEmbA.RunSyncSession(ctx, cEmb)
			_ = rawEmb.Close()
			_ = cEmb.Close()
		}()
		wg.Wait()
		if errH != nil {
			return stB, stA, errH
		}
		return stB, stA, errE
	}

	// 1. Bidirectional signed delivery + HELLO/descriptor appData + oversize refusal in one mTLS 1.3 session
	binPrincipal := []byte{0x00, 0xff, 0xfe, 0x80, 0x41, 0x42}
	msgAtoB, err := storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:         "c0000000-0000-4000-8000-000000000001",
		SenderID:   "app-a",
		ReceiverID: "app-b",
		AppData:    []byte("opaque-msg-meta-a-to-b"),
		Payload:    umaispool.EmptyPayload(),
		Attachments: []umaispool.AttachmentReader{
			{Name: "Report.bin", MediaType: "application/octet-stream", Reader: bytes.NewReader([]byte("alpha-to-beta-attachment"))},
		},
	})
	if err != nil {
		res.record("publish_a_to_b", err)
		return res
	}
	_, err = storeA.CreateOutbox(umaispool.OutboxRequest{
		ID:         "c0000000-0000-4000-8000-000000000002",
		SenderID:   "app-a",
		ReceiverID: "app-b",
		Payload:    umaispool.BytesPayload(bytes.Repeat([]byte("X"), 8192)), // Exceeds B's 4096-byte MaxMessageBytes
	})
	if err != nil {
		res.record("publish_oversize_a_to_b", err)
		return res
	}
	msgBtoA, err := storeB.CreateOutbox(umaispool.OutboxRequest{
		ID:         "c0000000-0000-4000-8000-000000000003",
		SenderID:   "app-b",
		ReceiverID: "app-a",
		Payload:    umaispool.BytesPayload(binPrincipal),
	})
	if err != nil {
		res.record("publish_b_to_a", err)
		return res
	}

	limitsA := umaispool.DefaultTransferLimits()
	limitsB := umaispool.DefaultTransferLimits()
	limitsB.MaxMessageBytes = 4096

	epA, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-a",
		PeerIdentity:  "app-b",
		HelloAppData:  []byte("hello-from-a"),
		Limits:        limitsA,
		Source:        storeA,
		Sink:          storeA,
	})
	epB, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
		LocalIdentity: "app-b",
		PeerIdentity:  "app-a",
		HelloAppData:  []byte("hello-from-b"),
		Limits:        limitsB,
		Source:        storeB,
		Sink:          storeB,
	})

	stB, stA, err := runMTLS(epB, epA)
	res.record("bidirectional_signed_delivery_and_limit_refusal", func() error {
		if err != nil {
			return err
		}
		if !bytes.Equal(stB.PeerHelloAppData, []byte("hello-from-a")) || !bytes.Equal(stA.PeerHelloAppData, []byte("hello-from-b")) {
			return fmt.Errorf("PeerHelloAppData mismatch: B saw %q, A saw %q", stB.PeerHelloAppData, stA.PeerHelloAppData)
		}
		if len(stB.Accepted) != 1 || len(stA.Accepted) != 1 {
			return fmt.Errorf("expected 1 accepted on each side, got B=%d A=%d", len(stB.Accepted), len(stA.Accepted))
		}
		if len(stA.Refusals) != 1 || stA.Refusals[0].Outcome != umaispool.OutcomeLimitExceeded || stA.Refusals[0].LimitName != "max_message_bytes" {
			return fmt.Errorf("expected LIMIT_EXCEEDED refusal on A, got %+v", stA.Refusals)
		}
		gotBin, err := storeA.ReadInboxPrincipalByKey(msgBtoA.MessageKey())
		if err != nil || !bytes.Equal(gotBin, binPrincipal) {
			return fmt.Errorf("binary principal mismatch on A: err=%v", err)
		}
		deliveredOnB, err := storeB.GetInboxMessageByKey(msgAtoB.MessageKey())
		if err != nil || !bytes.Equal(deliveredOnB.AppData, []byte("opaque-msg-meta-a-to-b")) {
			return fmt.Errorf("delivered descriptor appData mismatch on B: err=%v got=%q", err, deliveredOnB.AppData)
		}
		return nil
	}())

	// 2. Delete B's inbox copy, simulate unretired/restored sender copy of msgAtoB, and verify repeat ACK without re-importing
	res.record("repeat_ack_after_inbox_deletion_and_conflict_rejection", func() error {
		if err := storeB.DeleteInboxMessageByKey(msgAtoB.MessageKey()); err != nil {
			return fmt.Errorf("DeleteInboxMessageByKey: %w", err)
		}
		dirA2, err := os.MkdirTemp("", "umai-conf-a2-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dirA2)
		storeA2, err := umaispool.NewStorage(dirA2, 16<<20)
		if err != nil {
			return err
		}
		_ = storeA2.SetSigningConfig(umaispool.SigningConfig{
			LocalIdentity: "app-a",
			PeerIdentity:  "app-b",
			PrivateKey:    privA,
			PeerPublicKey: pubB,
		})
		if _, err := storeA2.CreateOutbox(umaispool.OutboxRequest{
			ID:         msgAtoB.ID,
			SenderID:   "app-a",
			ReceiverID: "app-b",
			AppData:    []byte("opaque-msg-meta-a-to-b"),
			Payload:    umaispool.EmptyPayload(),
			Attachments: []umaispool.AttachmentReader{
				{Name: "Report.bin", MediaType: "application/octet-stream", Reader: bytes.NewReader([]byte("alpha-to-beta-attachment"))},
			},
		}); err != nil {
			return err
		}

		epA2, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
			LocalIdentity: "app-a",
			PeerIdentity:  "app-b",
			Limits:        limitsA,
			Source:        storeA2,
			Sink:          storeA2,
		})
		_, stA2, err := runMTLS(epB, epA2)
		if err != nil {
			return err
		}
		if len(stA2.Retired) != 1 || stA2.ChunkFramesSent != 0 {
			return fmt.Errorf("expected repeat ACK retirement with 0 chunks resent, got retired=%d chunks=%d", len(stA2.Retired), stA2.ChunkFramesSent)
		}
		inboxB, _ := storeB.ListInbox()
		if len(inboxB) != 0 {
			return fmt.Errorf("deleted inbox message was re-imported on repeat ACK (%d items)", len(inboxB))
		}

		// Conflicting DescriptorRef under the same MessageKey MUST receive CONFLICT and MUST NOT retire A3's outbox
		dirA3, err := os.MkdirTemp("", "umai-conf-a3-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dirA3)
		storeA3, _ := umaispool.NewStorage(dirA3, 16<<20)
		_ = storeA3.SetSigningConfig(umaispool.SigningConfig{
			LocalIdentity: "app-a",
			PeerIdentity:  "app-b",
			PrivateKey:    privA,
			PeerPublicKey: pubB,
		})
		_, _ = storeA3.CreateOutbox(umaispool.OutboxRequest{
			ID:         msgAtoB.ID,
			SenderID:   "app-a",
			ReceiverID: "app-b",
			Payload:    umaispool.BytesPayload([]byte("tampered-different-bytes")),
		})
		epA3, _ := umaispool.NewEndpoint(umaispool.EndpointConfig{
			LocalIdentity: "app-a",
			PeerIdentity:  "app-b",
			Limits:        limitsA,
			Source:        storeA3,
			Sink:          storeA3,
		})
		_, stA3, err := runMTLS(epB, epA3)
		if err != nil {
			return err
		}
		if len(stA3.Retired) != 0 || len(stA3.Refusals) != 1 || stA3.Refusals[0].Outcome != umaispool.OutcomeConflict {
			return fmt.Errorf("expected CONFLICT refusal and 0 retired on conflicting DescriptorRef, got retired=%d refusals=%+v", len(stA3.Retired), stA3.Refusals)
		}
		return nil
	}())

	return res
}

// Command umai-spool provides a standalone producer CLI for publishing immutable
// UMAI 0.2 byte messages into a versioned spool directory without touching server-owned internal state.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/umai-protocol/umai/pkg/umaispool"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage(stderr)
		if len(args) == 0 {
			return 2
		}
		return 0
	}

	switch args[0] {
	case "publish":
		return runPublish(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "umai-spool: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: umai-spool <command> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  publish    Stage a complete byte message in <dataDir>/prepare/ and atomically publish it to <dataDir>/outbox/")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Run 'umai-spool publish -h' for publish flags.")
}

func runPublish(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("publish", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dataDir         string
		msgID           string
		exchangeScope   string
		payloadStr      string
		payloadFile     string
		emptyPayload    bool
		payloadType     string
		payloadName     string
		attachPaths     stringSliceFlag
		attachTypes     stringSliceFlag
		maxPayloadBytes int64
		maxAttachBytes  int64
		senderID        string
		receiverID      string
		signingKeyFile  string
		signingKeyEnv   string
		allowUnsigned   bool
	)

	defaultScope := os.Getenv("UMAI_EXCHANGE_SCOPE")
	if defaultScope == "" {
		defaultScope = umaispool.DefaultExchangeScope
	}

	fs.StringVar(&dataDir, "data", "", "Path to the UMAI v2 spool root directory (required)")
	fs.StringVar(&msgID, "id", "", "Explicit Message ID (auto-generated UUIDv4 if omitted)")
	fs.StringVar(&exchangeScope, "scope", defaultScope, "Bilateral exchange scope (or UMAI_EXCHANGE_SCOPE)")
	fs.StringVar(&payloadStr, "payload", "", "Inline principal payload string (exact UTF-8 bytes; unparsed)")
	fs.StringVar(&payloadFile, "payload-file", "", "Path to principal payload file (exact raw bytes)")
	fs.BoolVar(&emptyPayload, "empty-payload", false, "Explicitly publish a 0-byte principal payload")
	fs.StringVar(&payloadType, "payload-type", "", "Optional parameterless media_type for principal part")
	fs.StringVar(&payloadName, "payload-name", "", "Optional display name for principal part")
	fs.Var(&attachPaths, "attach", "Path to an attachment file (repeatable)")
	fs.Var(&attachTypes, "attach-type", "Optional media_type for an attachment as <filename>=<type/subtype> (repeatable)")
	fs.Int64Var(&maxPayloadBytes, "max-payload-bytes", 100*1024*1024, "Maximum size of principal payload in bytes")
	fs.Int64Var(&maxAttachBytes, "max-attachment-bytes", 100*1024*1024, "Maximum size per attachment in bytes")
	fs.StringVar(&senderID, "sender", os.Getenv("UMAI_LOCAL_IDENTITY"), "Local sender identity (or UMAI_LOCAL_IDENTITY)")
	fs.StringVar(&receiverID, "receiver", os.Getenv("UMAI_PEER_IDENTITY"), "Intended peer receiver identity (or UMAI_PEER_IDENTITY)")
	fs.StringVar(&signingKeyFile, "signing-key-file", "", "Path to file containing hex-encoded Ed25519 private key")
	fs.StringVar(&signingKeyEnv, "signing-key-env", "UMAI_SIGNING_PRIVATE_KEY", "Environment variable containing hex-encoded Ed25519 private key")
	fs.BoolVar(&allowUnsigned, "unsigned", false, "Publish without a standalone Ed25519 object signature")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "umai-spool publish: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	if strings.TrimSpace(dataDir) == "" {
		fmt.Fprintln(stderr, "umai-spool publish: -data <dir> is required")
		return 2
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	payloadSourceCount := 0
	if setFlags["payload"] {
		payloadSourceCount++
	}
	if setFlags["payload-file"] {
		payloadSourceCount++
	}
	if setFlags["empty-payload"] && emptyPayload {
		payloadSourceCount++
	}
	if payloadSourceCount == 0 {
		fmt.Fprintln(stderr, "umai-spool publish: missing payload source: specify exactly one of -payload, -payload-file, or -empty-payload")
		return 2
	}
	if payloadSourceCount > 1 {
		fmt.Fprintln(stderr, "umai-spool publish: specify at most one of -payload, -payload-file, or -empty-payload")
		return 2
	}

	var openFiles []*os.File
	defer func() {
		for _, f := range openFiles {
			_ = f.Close()
		}
	}()

	var payloadSrc umaispool.PayloadSource
	switch {
	case setFlags["empty-payload"] && emptyPayload:
		payloadSrc = umaispool.EmptyPayload()
	case setFlags["payload"]:
		payloadSrc = umaispool.BytesPayload([]byte(payloadStr))
	case setFlags["payload-file"]:
		if payloadFile == "" {
			fmt.Fprintln(stderr, "umai-spool publish: -payload-file path must not be empty")
			return 2
		}
		pf, err := os.Open(payloadFile)
		if err != nil {
			fmt.Fprintf(stderr, "umai-spool publish: opening payload file %q: %v\n", payloadFile, err)
			return 1
		}
		openFiles = append(openFiles, pf)
		fi, err := pf.Stat()
		if err != nil {
			fmt.Fprintf(stderr, "umai-spool publish: stating payload file %q: %v\n", payloadFile, err)
			return 1
		}
		if !fi.Mode().IsRegular() {
			fmt.Fprintf(stderr, "umai-spool publish: payload file %q must be a regular file\n", payloadFile)
			return 2
		}
		payloadSrc = umaispool.ReaderPayload(pf)
	}

	if payloadType != "" {
		cleanPT, err := umaispool.ValidateMediaType(payloadType)
		if err != nil {
			fmt.Fprintf(stderr, "umai-spool publish: invalid -payload-type %q: %v\n", payloadType, err)
			return 2
		}
		payloadSrc = payloadSrc.WithMediaType(cleanPT)
	}
	if payloadName != "" {
		if err := umaispool.ValidatePartDisplayName(payloadName); err != nil {
			fmt.Fprintf(stderr, "umai-spool publish: invalid -payload-name %q: %v\n", payloadName, err)
			return 2
		}
		payloadSrc = payloadSrc.WithDisplayName(payloadName)
	}

	var signing *umaispool.SigningConfig
	if !allowUnsigned {
		var privHex string
		if signingKeyFile != "" {
			b, err := os.ReadFile(signingKeyFile)
			if err != nil {
				fmt.Fprintf(stderr, "umai-spool publish: reading signing key file: %v\n", err)
				return 1
			}
			privHex = strings.TrimSpace(string(b))
		} else if signingKeyEnv != "" {
			privHex = strings.TrimSpace(os.Getenv(signingKeyEnv))
		}
		_, privKey, err := umaispool.ParsePrivateKey(privHex)
		if err != nil {
			fmt.Fprintf(stderr, "umai-spool publish: signing key error (set %s, pass -signing-key-file, or pass -unsigned): %v\n", signingKeyEnv, err)
			return 2
		}
		signing = &umaispool.SigningConfig{
			LocalIdentity: senderID,
			PeerIdentity:  receiverID,
			ExchangeScope: exchangeScope,
			PrivateKey:    privKey,
		}
	}

	typeMap := make(map[string]string, len(attachTypes))
	for _, spec := range attachTypes {
		eq := strings.IndexByte(spec, '=')
		if eq <= 0 || eq == len(spec)-1 {
			fmt.Fprintf(stderr, "umai-spool publish: invalid -attach-type %q (expected <filename>=<type/subtype>)\n", spec)
			return 2
		}
		attName := spec[:eq]
		if err := umaispool.ValidatePartDisplayName(attName); err != nil {
			fmt.Fprintf(stderr, "umai-spool publish: invalid attachment name in -attach-type %q: %v\n", spec, err)
			return 2
		}
		cleanType, err := umaispool.ValidateMediaType(spec[eq+1:])
		if err != nil {
			fmt.Fprintf(stderr, "umai-spool publish: invalid media_type in -attach-type %q: %v\n", spec, err)
			return 2
		}
		if _, exists := typeMap[attName]; exists {
			fmt.Fprintf(stderr, "umai-spool publish: duplicate -attach-type for %q\n", attName)
			return 2
		}
		typeMap[attName] = cleanType
	}

	attachments := make([]umaispool.AttachmentReader, 0, len(attachPaths))
	seenAttachNames := make(map[string]bool, len(attachPaths))
	for _, p := range attachPaths {
		f, err := os.Open(p)
		if err != nil {
			fmt.Fprintf(stderr, "umai-spool publish: opening attachment %q: %v\n", p, err)
			return 1
		}
		openFiles = append(openFiles, f)
		fi, err := f.Stat()
		if err != nil {
			fmt.Fprintf(stderr, "umai-spool publish: stating attachment %q: %v\n", p, err)
			return 1
		}
		if !fi.Mode().IsRegular() {
			fmt.Fprintf(stderr, "umai-spool publish: attachment %q must be a regular file\n", p)
			return 2
		}
		baseName := filepath.Base(p)
		if err := umaispool.ValidatePartDisplayName(baseName); err != nil {
			fmt.Fprintf(stderr, "umai-spool publish: invalid attachment name %q: %v\n", baseName, err)
			return 2
		}
		seenAttachNames[baseName] = true
		attachments = append(attachments, umaispool.AttachmentReader{
			Name:      baseName,
			MediaType: typeMap[baseName],
			Reader:    f,
		})
	}
	for name := range typeMap {
		if !seenAttachNames[name] {
			fmt.Fprintf(stderr, "umai-spool publish: -attach-type specified for %q which was not passed via -attach\n", name)
			return 2
		}
	}

	msg, err := umaispool.Publish(umaispool.PublishRequest{
		DataDir:           dataDir,
		ID:                msgID,
		SenderID:          senderID,
		ReceiverID:        receiverID,
		ExchangeScope:     exchangeScope,
		Payload:           payloadSrc,
		Attachments:       attachments,
		MaxPayloadSize:    maxPayloadBytes,
		MaxAttachmentSize: maxAttachBytes,
		Signing:           signing,
		AllowUnsigned:     allowUnsigned,
	})
	if err != nil {
		fmt.Fprintf(stderr, "umai-spool publish: %v\n", err)
		return 1
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(msg); err != nil {
		fmt.Fprintf(stderr, "umai-spool publish: encoding output: %v\n", err)
		return 1
	}
	return 0
}

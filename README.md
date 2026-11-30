# UMAI 0.2 — User-Mediated Application Interoperability

[![Go 1.23+](https://img.shields.io/badge/go-1.23+-blue.svg)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Status: Experimental 0.2](https://img.shields.io/badge/Status-Experimental%200.2%20(Wire%20v2)-orange.svg)](SPEC.md)

A minimal, vendor-neutral open-source protocol for exchanging immutable opaque byte messages and attachments between independent web applications over an end-to-end mutually authenticated **TLS 1.3** stream relayed through an active user's browser.

---

## 1. What UMAI Is

**UMAI** stands for **User-Mediated Application Interoperability** *(Japanese **うまい**)*.

It enables two independent web applications running on different origins to exchange arbitrary binary/structured payloads and multiple attachments without direct server-to-server network routes, VPNs, API gateways, cloud message brokers, or cross-origin HTTP (`CORS`).

### Key Properties of UMAI 0.2 (`Wire Version 2`)
- **End-to-End Protected Tunnel (`umai-mtls-1`):** Both backends establish a mutually authenticated **TLS 1.3** connection (`ECDSA P-256`, 0-RTT and session tickets disabled, `urn:umai:endpoint:<id>` SAN URI verification on both local and peer certs, bound to `HELLO.EndpointID`) carried across two same-origin HTTPS sessions and a browser `MessagePort`. The browser sees only bounded ciphertext `ArrayBuffer` slices.
- **Mandatory Ed25519 Object Signatures & Receipts (`UMAI-SIG-V2` / `UMAI-ACK-V2`):** Every message carries mandatory per-part SHA-256 digests and an Ed25519 object signature, and every durable commit issues a signed Ed25519 receipt—kept cryptographically separate from mTLS transport keys, with multi-key rotation (`AdditionalPeerPublicKeys`).
- **Exact Opaque Byte Semantics & Opaque `appData`:** Every message is keyed by `MessageKey(senderID, receiverID, messageID)` and consists of one mandatory principal part (`0` or more raw bytes—empty `0 B`, binary, or serialized JSON), `0..50` ordered attachments, and `0..256` bytes of opaque `descriptor.appData` described by a compact deterministic CBOR Descriptor v1 (`<= 64 KiB`) and a 32-byte `DescriptorRef`.
- **Explicit Per-Direction Flow Control (`FRAME_CREDIT`):** Each browser direction allows one outstanding relay frame (`2 MiB` default) across `MessagePort`, releasing credit only after the receiving backend buffers the bytes (`HTTP 200`). Ordinary same-origin HTTPS requests (`fetch` + `X-UMAI-CSRF: 1` on all relay routes including `/read`) suffice—no WebSockets required.
- **Pre-Body Admission, Streaming & Single-Owner Resume:** Receivers enforce logical message, chunk, and staging limits *before* body transfer (`GET` / `REFUSE`), stream large chunks without whole-chunk allocation, and coordinate single-owner multi-chunk attempts with stalled-owner idle eviction and sequential single-chunk resume across disconnects (verified past `5 GiB > 2^32`).
- **Optional Carriage Gates & Timed Session Deferrals:** Any authenticated session may carry any message by default (`nil` gates), or endpoints may plug in `OfferPolicy` and `AdmissionPolicy` over local `Principal.Context`, peer `HELLO.appData` (`0..256` B), `OfferFacts`, and `descriptor.appData`—with explicit `Carry`, `NotThisSession`, `RetryAfter(d)` (sender-managed per-session timer), and receiver-only permanent `Refuse(code)`.
- **Append-Only Acceptance Ledger & Zero External Dependencies:** O(1) append-only `accepted.ndjson` rebuilt in memory on startup (`pkg/umaispool/ledger.go`), pure Go standard library (`pkg/umaispool`, `cmd/umai-spool`, `cmd/umai-conformance`) with deterministic `//go:embed` browser scripts (`js/umai.js`, `js/umai-spool.js`).

```text
Trusted Backend A                                               Trusted Backend B
Source / Sink (Spool or Custom DB)                              Source / Sink (Spool or Custom DB)
       |                                                               |
UMAI Endpoint  <--- HELLO, OFFER, GET, PUT, CHUNK, ACK, REFUSE ---> UMAI Endpoint
Inner mTLS 1.3 <========= Mutual TLS 1.3 ("umai-mtls-1") =========> Inner mTLS 1.3
       |                                                               |
Same-Origin HTTPS <-> Browser A <=== MessagePort ===> Browser B <-> Same-Origin HTTPS
                      (umai.js)    + FRAME_CREDIT     (umai.js)
```

---

## 2. Shortest Working Example (Two-Origin mTLS 1.3 Demo)

Run two independent applications locally (`127.0.0.1:8081` embedded peer and `127.0.0.1:8082` host page) using explicit `-demo` loopback credentials:

```bash
# 1. Build the demo servers, external spool CLI, and conformance runner
mkdir -p bin
go build -o bin/app-a ./examples/app-a
go build -o bin/app-b ./examples/app-b
go build -o bin/umai-spool ./cmd/umai-spool
go build -o bin/umai-conformance ./cmd/umai-conformance

# 2. Terminal 1 — Start Application A (Embedded / Companion Peer, TLS Server)
./bin/app-a -demo -addr 127.0.0.1:8081 -data ./tmp-data-a -peer http://127.0.0.1:8082

# 3. Terminal 2 — Start Application B (Host Page, TLS Client)
./bin/app-b -demo -addr 127.0.0.1:8082 -data ./tmp-data-b \
  -peer http://127.0.0.1:8081 -embed-url "http://127.0.0.1:8081?embedded=true"
```

1. Sign in at `http://127.0.0.1:8081` and `http://127.0.0.1:8082` (`admin` / `umai123` in loopback `-demo` mode).
2. Create a message with binary attachments on either side—or publish externally from the command line into `./tmp-data-a/outbox/` (Ed25519 signing is mandatory):
   ```bash
   ./bin/umai-spool publish \
     -data ./tmp-data-a \
     -sender app-a -receiver app-b \
     -payload '{"invoice":"INV-2026-01"}' -payload-type application/json \
     -attach ./README.md -attach-type README.md=text/markdown \
     -signing-key-file /path/to/app-a.ed25519.hex
   ```
3. Application B and Application A automatically negotiate inner mTLS 1.3 over the browser relay (`iframe` or `window.open` companion window when third-party cookies are blocked), verify part SHA-256 digests, commit atomically to `inbox/`, and retire the sender's `outbox/` copy upon verified `ACK`.

---

## 3. Conformance & Test Suite

Run the standalone conformance runner against the language-independent fixture corpus in [`testdata/fixtures/`](testdata/fixtures/) plus live bidirectional mTLS 1.3 verification:

```bash
# Validate all portable fixture suites + live mTLS 1.3 bidirectional conformance
go run ./cmd/umai-conformance

# Emit machine-readable JSON conformance report
go run ./cmd/umai-conformance -json

# Run Go unit, carriage gates, admission, mTLS relay, multi-chunk handover, and race tests
go test -short -race -count=1 ./...

# Run full suite (including 5 GiB 64-bit streaming & real headless Chrome 2-origin HTTPS relay)
go test -count=1 ./...

# Run browser relay & HTTP byte-adapter JS unit tests (11 test groups)
node tests/umai_js_test.js
```

### Reference Benchmarks (Apple Darwin `amd64`, Go 1.25)

| Scenario | Configuration | Peak Backend Heap Delta | Relay / Index Footprint | Result |
|---|---|---|---|---|
| **50 MiB slow-receiver single chunk** | `C = 50 MiB`, `N = 1`, streamed body | `0.26 MiB` | `32 KiB` pipe buffer | Zero whole-chunk allocation |
| **50 MiB over 16 KiB relay + mid-chunk drop** | `16 KiB` outer frames, drop @ `22 MiB` (`-race`) | `2.58 MiB` | `64 KiB` peak relay queue | Resumed cleanly on fresh mTLS path |
| **64 MiB multi-chunk control** | `C = 4 MiB`, `W = 4`, `16` chunks over mTLS 1.3 (synthetic source/sink) | `1.16 MiB` | `8 B` progress bitset | Byte-identical commit & `ACK` |
| **5 GiB (`> 2^32`) 64-bit transfer** | `C = 4 MiB`, `W = 4`, `1,280` chunks over mTLS 1.3 (synthetic source/sink) | `2.98 MiB` | `160 B` progress bitset | Verified across `4 GiB` boundary |
| **Real headless Chrome 2-origin HTTPS** | Third-party cookies blocked → companion window | — | `~20 KiB` peak relay queue | Bidirectional mTLS 1.3 sync |
| **Accepted ledger (`accepted.ndjson`)** | Append-only NDJSON, O(1) commit + startup index rebuild | — | `~330–450 B/record` | O(1) `O_APPEND` + `fsync` per commit |

---

## 4. Repository Structure & Documentation Map

```text
.
├── SPEC.md                                 # Normative UMAI 0.2 wire, framing, mTLS 1.3 & conformance spec
├── INTEGRATION_GUIDE.md                    # 3 adopter paths, custom sinks, spool_format: 2 & ops guide
├── SECURITY.md                             # Threat model, mTLS/Ed25519 key rotation & disclosure policy
├── js/
│   ├── umai.js                             # Reusable browser relay (Wire v2, MessagePort + FRAME_CREDIT)
│   └── umai-spool.js                       # Same-origin HTTPS byte-relay adapter (/relay/{open,read,write,close})
├── pkg/umaispool/                          # Zero-dependency Go reference endpoint, mTLS, coordinator & spool v2
├── cmd/
│   ├── umai-spool/                         # Standalone atomic producer CLI for spool_format: 2
│   └── umai-conformance/                   # Portable fixture & live mTLS 1.3 conformance runner
├── testdata/fixtures/                      # Language-independent CBOR, framing, P-256 mTLS & Ed25519 vectors
├── internal/demoapp/ & examples/app-{a,b}/ # Reference two-origin demo applications
├── deploy/Caddyfile.example                # Two-domain HTTPS reverse-proxy configuration
└── tests/                                  # Go & JS protocol, security, Chrome, 5 GiB & ledger test suites
```

- **Protocol Implementers:** Start with [`SPEC.md`](SPEC.md) and [`testdata/fixtures/`](testdata/fixtures/).
- **Application Integrators & Operators:** Follow [`INTEGRATION_GUIDE.md`](INTEGRATION_GUIDE.md) and [`SECURITY.md`](SECURITY.md).
- **Experimental Status Note:** UMAI `0.2` is labelled **Experimental** pending validation against an independent non-Go endpoint built strictly from `SPEC.md` and `testdata/fixtures/` (see [`SPEC.md` §11.1](SPEC.md)).

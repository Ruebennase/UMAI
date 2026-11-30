# UMAI 0.2 Integration & Operations Guide

This guide covers adopting **UMAI 0.2** (`Browser Wire Version 2`) in production web applications: choosing an integration path, working with the versioned filesystem spool (`spool_format: 2`) or custom database sinks, using optional carriage gates (`OfferPolicy` / `AdmissionPolicy`) and opaque `appData`, surfacing accepted content and peer limit refusals in your UI, managing mTLS 1.3 and Ed25519 keys, and deploying behind reverse proxies and load balancers.

---

## 1. Three Short Adopter Paths

### Path A — Two-Origin Spool & Protected Browser Relay (Out-of-the-Box Go + JS)

Use `pkg/umaispool.Handler` on your Go backend together with `js/umai.js` and `js/umai-spool.js` in the browser when you want zero-dependency durable spooling, mTLS 1.3 termination, and automatic retry/handover out of the box.

#### 1. Backend Mounting (`pkg/umaispool`)
```go
storage, err := umaispool.NewStorage("/var/lib/umai/app-b", 100<<20)
if err != nil {
    log.Fatal(err) // Fails closed if directory contains legacy 0.1 or non-UMAI files
}
if err := storage.SetSigningConfig(umaispool.SigningConfig{
    LocalIdentity: "app-b",
    PeerIdentity:  "app-a",
    PrivateKey:    ownEd25519Priv,
    PeerPublicKey: peerEd25519Pub,
}); err != nil {
    log.Fatal(err)
}

mtlsCfg, err := umaispool.ParseMTLSConfigFromPEM("app-b", "app-a", certPEM, keyPEM, peerCAPEM)
if err != nil {
    log.Fatal(err)
}

handler, err := umaispool.NewHandler(umaispool.HandlerConfig{
    Storage:     storage,
    RoutePrefix: "/umai",
    ListenAddr:  "127.0.0.1:8082",
    Relay: &umaispool.RelayConfig{
        MTLS:         mtlsCfg,
        FixedTLSRole: umaispool.TLSRoleHost, // "host" initiates TLS; "embedded" accepts TLS
        Limits:       umaispool.DefaultTransferLimits(),
        // OfferPolicy and AdmissionPolicy are optional (nil means Carry every message).
        OfferPolicy: nil,
        AdmissionPolicy: func(local umaispool.Principal, peerHelloAppData []byte, f umaispool.OfferFacts, msgAppData []byte) umaispool.AdmissionDecision {
            // Optional receiver carriage gate: Carry, NotThisSession, RetryAfter(d), or Refuse(code)
            return umaispool.AdmissionCarry()
        },
        OnRefusal: func(ev umaispool.RefusalEvent) {
            log.Printf("peer refused %s: code=%s retry=%s limit=%s",
                ev.Key.MessageID, ev.Outcome, ev.Retry, ev.LimitName)
        },
    },
    Authorizer: func(r *http.Request, op umaispool.Operation) (umaispool.Principal, error) {
        user, sessID, ok := authenticateRequest(r) // Plug in your existing OIDC/SAML/cookie session
        if !ok {
            return umaispool.Principal{}, umaispool.ErrUnauthorized
        }
        // Spool HTTP read routes (OpOutboxList, OpOutboxRead, OpInboxRead) are governed strictly here:
        if (op == umaispool.OpOutboxList || op == umaispool.OpOutboxRead || op == umaispool.OpInboxRead) && !user.CanReadSpool {
            return umaispool.Principal{}, umaispool.ErrForbidden
        }
        return umaispool.Principal{
            Subject:      user.ID,
            SessionKey:   sessID,
            Context:      user, // Local backend context ONLY — never serialized or sent on the wire
            HelloAppData: nil,  // Optional deterministic 0..256 opaque bytes sent once in HELLO
        }, nil
    },
})
if err != nil {
    log.Fatal(err)
}
handler.RegisterRoutes(mux)
umaispool.ServeClientScripts(mux, "") // Serves deterministic //go:embed /js/umai.js & /js/umai-spool.js
// On user logout, call handler.RevokeSession(sessID) to immediately terminate active relay paths.
```

#### 2. Browser Relay Bootstrap (`js/umai.js` + `js/umai-spool.js`)
```html
<script src="/js/umai.js"></script>
<script src="/js/umai-spool.js"></script>
<script>
  const relayAdapter = UMAI.createHttpRelayAdapter({ baseUrl: '/umai' });

  // Host application (embeds peer in an iframe OR opens a companion window when 3P cookies are blocked)
  const relay = new UMAI.UmaiRelay({
    role: 'host',
    peerOrigin: 'https://app-a.example.org',
    iframe: document.getElementById('peer-sync-frame'), // Or pass peerWindow / call relay.setPeerWindow(win)
    relay: relayAdapter,
    onStatusChange: ({ state, detail }) => console.log('UMAI relay state:', state, detail),
  });
  relay.start();

  // Companion-window fallback when third-party cookies block iframe authentication:
  document.getElementById('open-companion-btn')?.addEventListener('click', () => {
    const win = window.open('https://app-a.example.org/sync.html', 'umai-peer');
    if (win) relay.setPeerWindow(win);
  });
</script>
```
On the embedded/companion peer (`https://app-a.example.org`), instantiate `new UMAI.UmaiRelay({ role: 'embedded', peerOrigin: 'https://app-b.example.net', relay: relayAdapter })` and call `relay.start()`.

---

### Path B — Custom `MessageSource` & `MessageSink` (Database / Object Store Integration)

You do **not** need the filesystem spool to use Go's mTLS 1.3 relay, framing, work leases, and recovery engine. Pass custom `MessageSource` and `MessageSink` implementations to `RelayConfig` or `EndpointConfig`.

#### Behavioural Contracts (`pkg/umaispool/sink.go`)
- **`MessageSource`:**
  - `SourceCapabilities() SourceCapabilities` (`CanReplayRanges: true` for seekable/re-readable blobs)
  - `ListEligible(cursor string, maxCount, maxBytes int) ([]OfferedMessage, string, error)` — Return bounded pages of pending outbox messages in deterministic order.
  - `StreamRange(key MessageKey, expectedRef [32]byte, offset, length uint64, w io.Writer) error` — Verify `DescriptorRef` still matches `expectedRef` and stream `[offset, offset+length)` across `principal || attachment_0 || ...`.
  - `Retire(ack AckConfirmation) error` — Verify `(ack.Key, ack.DescriptorRef)` and `UMAI-ACK-V2` before marking the outbox row delivered.
- **`MessageSink` & `SinkAttempt`:**
  - `SinkCapabilities() SinkCapabilities` — Set `RequiresOrderedRanges: true` if your sink streams sequentially (`AttemptCoordinator` automatically clamps `W = 1` and delivers chunks `0 .. N-1` in order on one session), or `false` if your sink writes random-access offsets across replacement paths.
  - `LookupAcceptance(keys []MessageKey) (map[MessageKey]LookupResult, error)` — Batch lookup against your durable acceptance table (`UNIQUE(sender_id, receiver_id, message_id)`).
  - `BeginAttempt(attemptID [16]byte, canonicalDescBytes []byte, chunkSize uint64, sigHex string) (SinkAttempt, error)` — Reserve transient staging quota (`ErrQuotaUnavailable` when full) and return a private `SinkAttempt`. Ed25519 signature verification is always enforced at the endpoint before commit (`PeerSigningPublicKey` / `PeerSigningPublicKeys` / `VerifyObjectSignature`).
  - `SinkAttempt.WriteChunk(chunkIndex uint64, r io.Reader) error`, `Commit() (CommitResult, error)`, and `Abort() error`.

> [!IMPORTANT]
> **Transaction & Staging Ownership Rule**
>
> Your `SinkAttempt` owns private staging. **Never** trigger irreversible external side effects (sending emails, firing webhooks, mutating live business records) inside `WriteChunk`: chunks may arrive out of order, retry across reconnections, or abort on `AttemptTTL` expiry. Make the message visible to downstream business logic **only** inside `Commit()` after verifying declared byte lengths and part SHA-256 digests. If `Commit()` encounters an ambiguous database timeout, return `umaispool.ErrAcceptanceUnknown` (`ACCEPTANCE_UNKNOWN`) and reconcile durable state in `LookupAcceptance` before deleting staging or re-executing side effects.

See `umaispool.NewMemorySink` in [`pkg/umaispool/sink.go`](pkg/umaispool/sink.go) and `TestEndpoint_ContractParity_SpoolAndMemorySink` in [`tests/admission_and_endpoint_test.go`](tests/admission_and_endpoint_test.go) for a complete reference ordered custom sink tested alongside `Storage`.

---

### Path C — Independent Wire Implementation from `SPEC.md` & `testdata/fixtures/`

Teams implementing UMAI 0.2 in another language (e.g. Rust, Java, C#, Python, or Node.js) can reuse `js/umai.js` and `js/umai-spool.js` **verbatim** in the browser by implementing:
1. The 5 same-origin HTTP byte-relay routes (`/relay/open`, `/read`, `/write`, `/wake`, `/close`) specified in [`SPEC.md` §7.3](SPEC.md);
2. Standard TLS 1.3 (`ALPN "umai-mtls-1"`, 0-RTT and session tickets disabled, mutual X.509 cert + `urn:umai:endpoint:<id>` SAN URI verification) per [`SPEC.md` §7.1](SPEC.md);
3. Deterministic CBOR Descriptor v1 (`<= 64 KiB`, including `0..256`-byte `appData`) and the 5-byte length-delimited inner frames (`0x01`..`0x07`) per [`SPEC.md` §§2, 6, 8, 9](SPEC.md).

Validate your implementation against the portable JSON test vectors in [`testdata/fixtures/`](testdata/fixtures/) and run the Go reference conformance runner as an oracle or live peer:
```bash
go run ./cmd/umai-conformance -fixtures ./testdata/fixtures
```

---

## 2. Versioned Filesystem Spool Contract (`spool_format: 2`)

External producer processes (cron jobs, ERP exporters, document generators) and inbox consumers can interact with `<dataDir>` safely without linking Go code by following the version 2 directory contract:

```text
<dataDir>/
├── format.json                       # {"spool_format": 2} (initialized only in empty/new dir)
├── accepted.ndjson                   # Append-only NDJSON acceptance ledger (retained after inbox deletion!)
├── prepare/                          # Producer-owned temporary staging before atomic publish
├── outbox/
│   └── m-<sha256_message_key>/       # Immutable published outgoing snapshot
│       ├── descriptor.cbor           # Canonical CBOR Descriptor v1 bytes (includes descriptor.appData)
│       ├── meta.json                 # {"spool_format":2,"descriptor_ref":"...","created_at":"...","signature":"..."}
│       └── parts/
│           ├── part-0000.bin         # Exact raw bytes of mandatory principal payload (0 B if empty)
│           ├── part-0001.bin         # Exact raw bytes of parts[1] (attachment 0)
│           └── part-NNNN.bin         # Exact raw bytes of parts[N] (displayName lives in descriptor.cbor)
├── .staging/                         # Receiver-owned private uncommitted chunk staging
├── .committing/                      # Receiver-owned crash-recoverable commit journal
└── inbox/
    └── m-<sha256_message_key>/       # Complete verified delivered snapshot (same layout as outbox/m-*/)
```

### Producer & Consumer Operational Rules
1. **External Atomic Publication:** Prefer the standalone CLI (`cmd/umai-spool publish`), which enforces explicit payload selection (`-payload`, `-payload-file`, or `-empty-payload`), optional `-app-data-hex`, streams SHA-256 digests, signs `UMAI-SIG-V2`, `fsync`s all files and directories under `<dataDir>/prepare/`, and atomically renames the completed directory to `<dataDir>/outbox/m-<hash>/`:
   ```bash
   ./bin/umai-spool publish \
     -data /var/lib/umai/app-a \
     -sender app-a -receiver app-b \
     -payload-file ./order.bin -payload-type application/octet-stream \
     -attach ./Contract.pdf -attach-type Contract.pdf=application/pdf \
     -signing-key-file /etc/umai/app-a.ed25519.hex
   ```
   The running `RelayManager` discovers external drops automatically via its **single shared periodic scan** (`OutboxScanInterval`, default `1 s`)—browser `/read` polls never scan disk.
2. **Consuming & Removing Inbox Messages:** Once a directory appears under `<dataDir>/inbox/m-<hash>/`, all parts are verified and committed. Your consumer reads `descriptor.cbor` and `parts/part-*.bin`, imports them into your business system, and removes the whole `inbox/m-<hash>/` directory in one operation (`storage.DeleteInboxMessageByKey(key)` or atomic move out of `inbox/` + `rm -rf`). **Never edit or truncate `accepted.ndjson`**: keeping `accepted.ndjson` intact allows the receiver to re-issue valid signed `ACK`s if a previous `ACK` was lost in transit.
3. **Single-Owner Assumption & Ledger Scaling (`pkg/umaispool/ledger.go`):** One `Storage` process owns `<dataDir>` on a POSIX/atomic-rename local filesystem (do not share one `<dataDir>` across uncoordinated NFS/SMB writers). Acceptance commits append one JSON line (`O_APPEND` + `fsync` = **O(1)** per commit) to `accepted.ndjson` and rebuild the in-memory `acceptedRecords` map on startup (safely truncating any torn trailing line from an abrupt crash). If your deployment outgrows an in-memory map (e.g., millions of records or multi-node shared storage), implement `MessageSink` (see `pkg/umaispool/sink.go` and `pkg/umaispool/ledger.go`) backed by SQLite WAL or PostgreSQL while keeping the wire protocol unchanged.

---

## 3. Carriage Gates, Application Data & Handling Peer Refusals

### Optional Carriage Gates (`OfferPolicy` & `AdmissionPolicy`)
By default (`OfferPolicy == nil` and `AdmissionPolicy == nil`), any authenticated session between A and B carries all queued messages between A and B. Applications that want session-based filtering or timed deferrals configure one or both gates:

- **Local vs. Wire Data Separation:**
  - `Principal.Context` (`any`): Arbitrary local backend session object (e.g., user/group structs). Passed to your local gates; **never** serialized, logged, or transmitted by UMAI.
  - `Principal.HelloAppData` (`[]byte`, `0..256` bytes): The exact bytes your side sends once in `HELLO` at session start. **Important:** `HelloAppData` MUST be deterministic for a given app session—if `Authorizer` returns a different `Subject` or `HelloAppData` on a later poll, UMAI cleanly closes the path (`410 Gone`) so the browser reopens a fresh session and exchanges a new `HELLO`.
  - `OutboxRequest.AppData` / `PublishRequest.AppData` (`[]byte`, `0..256` bytes): Per-message opaque bytes stored inside `descriptor.cbor` and covered by `DescriptorRef` and `UMAI-SIG-V2`.
- **Sender Decisions (`OfferDecision`):** `OfferCarry()`, `OfferNotThisSession()`, or `OfferRetryAfter(d)` (`1 s <= d <= 24 h`).
- **Receiver Decisions (`AdmissionDecision`):** `AdmissionCarry()`, `AdmissionNotThisSession()`, `AdmissionRetryAfter(d)` (`1 s <= d <= 24 h`), or `AdmissionRefuse(code)` (permanent refusal). Only the sender maintains a single per-session retry timer in memory; when a `RetryAfter` deadline elapses, `OfferPolicy` and `AdmissionPolicy` are consulted afresh.

### Accessing Accepted Content & Actionable Refusal Feedback
Because `/umai/relay/*` carries **encrypted mTLS ciphertext only**, browser JavaScript never reads plaintext messages from the relay. Expose accepted business records through your application's **own authenticated HTTP API** (or govern `GET /outbox*` and `GET /inbox*` strictly via `Authorizer` operations `OpOutboxList`, `OpOutboxRead`, and `OpInboxRead`).

When a receiver rejects or defers an offered descriptor prior to body transfer (e.g., `OutcomeLimitExceeded` or `OutcomePolicyRefused`), the sender invokes `OnRefusal(RefusalEvent)` without deleting the outbox item:
- `ev.Outcome`: e.g. `LIMIT_EXCEEDED` (`3`) or `POLICY_REFUSED` (`2`)
- `ev.Retry`: `NEVER` (`1`), `OTHER_SESSION` (`2`), or `AFTER` (`3`, with `*ev.RetryAfterSeconds`)
- `ev.LimitName` & `*ev.PermittedValue`: e.g. `"max_message_bytes"` = `16777216` (`16 MiB`)

---

## 4. Key Provisioning & Rotation

Each endpoint requires:
1. An **ECDSA P-256 X.509 leaf certificate** carrying Extended Key Usage `ServerAuth, ClientAuth` and a Subject Alternative Name `URI` of `urn:umai:endpoint:<localID>` (see `umaispool.GenerateP256CA` and `umaispool.IssueP256EndpointCert` in [`pkg/umaispool/mtls.go`](pkg/umaispool/mtls.go), or standard `openssl` PKI tooling).
2. A **PEM bundle of CA root(s)** trusted to issue the peer's certificate (`UMAI_TLS_PEER_CA_FILE`).
3. A mandatory 32-byte **Ed25519** private seed (`UMAI_SIGNING_PRIVATE_KEY`) and the peer's 32-byte Ed25519 public key (`UMAI_PEER_PUBLIC_KEY`; plus optional `AdditionalPeerPublicKeys` during rotation), kept separate from the ECDSA P-256 mTLS keys.

See [`SECURITY.md` §2](SECURITY.md) for zero-downtime leaf/CA certificate rotation, `RevokedCerts` / `RevokedSPKISHA256` emergency revocation, and Ed25519 key rotation across historical receipts.

---

## 5. Stateless Web Applications, Load Balancers & Failover

Ordinary business routes (`/dashboard`, `/cases`, SQL/S3 APIs) can scale horizontally across stateless web replicas. However, **one live inner TLS 1.3 connection (`path_id`) owns in-memory AEAD traffic secrets, sequence numbers, and bounded byte queues inside one Go `tls.Conn` instance**—a shared SQL database or TLS session ticket cannot migrate an already-open TLS stream mid-flight to a different process.

### Supported Deployment Topologies
1. **Reference Single-Handler Routing (Simplest):** Configure your ingress/reverse proxy (e.g. Caddy, Envoy, NGINX, ALB path rule—see [`deploy/Caddyfile.example`](deploy/Caddyfile.example)) to route `/umai/relay/*` to one long-running UMAI handler instance per site while load-balancing all other routes across replicas. Make sure `flush_interval -1` (unbuffered streaming/long-polling) is set on `/umai/relay/*`.
2. **Adopter-Managed Multi-Handler Replication:** Sites running multiple UMAI handler replicas MUST:
   - Route `/relay/{path_id}/{read,write,wake,close}` consistently to the replica that created `path_id` (via sticky path-ID prefix/cookie routing or internal RPC forwarding);
   - Re-verify local user authorization (`Authorizer`) on every request; and
   - Back `MessageSource` / `MessageSink` with shared transactional storage so concurrent or failover replicas agree atomically on `(MessageKey, DescriptorRef)` acceptance.
3. **Failover & Short-Lived Platform Limits:** If a handler process restarts mid-transfer, active `/relay/{path_id}/*` polls return `410 Gone` (or disconnect), the browser closes the stale `generation` and opens a fresh mTLS 1.3 connection, `LookupAcceptance` reconciles any already-committed messages via repeat `ACK`, and unfinished transfers restart cleanly. Platforms that terminate every HTTP process after a few hundred milliseconds without any long-lived worker/durable-object owner cannot hold a live inner TLS 1.3 stream across long-polls and are outside the scope of the `umai-mtls-1` live-stream binding.

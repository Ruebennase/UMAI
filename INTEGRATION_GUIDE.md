# UMAI 0.2 Integration & Operations Guide

This guide covers adopting **UMAI 0.2** (`Browser Wire Version 2`) in production web applications: choosing an integration path, working with the versioned filesystem spool (`spool_format: 2`) or custom database sinks, surfacing accepted content and peer limit refusals in your UI, managing mTLS 1.3 and Ed25519 keys, and deploying behind reverse proxies and load balancers.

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
        MTLS:          mtlsCfg,
        FixedTLSRole:  umaispool.TLSRoleHost, // "host" initiates TLS; "embedded" accepts TLS
        Limits:        umaispool.DefaultTransferLimits(),
        ScopeResolver: umaispool.BlindCourierScopeResolver, // Explicit: "*" blind-courier, or custom group/pairing resolver
        AdmissionPolicy: func(p umaispool.Principal, desc umaispool.Descriptor, _ [32]byte) umaispool.AdmissionPolicyDecision {
            // Optionally filter or temporarily defer messages for this session (RetryAfterBackoff):
            return umaispool.AdmissionPolicyDecision{Admit: true}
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
        return umaispool.Principal{
            Subject:    user.ID,
            SessionKey: sessID,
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
  const adapter = UMAI.createHttpRelayAdapter({ baseUrl: '/umai' });

  // Host application (embeds peer in an iframe OR opens a companion window when 3P cookies are blocked)
  const relay = new UMAI.UmaiRelay({
    role: 'host',
    peerOrigin: 'https://app-a.example.org',
    iframe: document.getElementById('peer-sync-frame'), // Or pass peerWindow / call relay.setPeerWindow(win)
    adapter,
    onStatusChange: (state, detail) => console.log('UMAI relay state:', state, detail),
  });
  relay.start();

  // Companion-window fallback when third-party cookies block iframe authentication:
  document.getElementById('open-companion-btn')?.addEventListener('click', () => {
    const win = window.open('https://app-a.example.org/sync.html', 'umai-peer');
    if (win) relay.setPeerWindow(win);
  });
</script>
```
On the embedded/companion peer (`https://app-a.example.org`), instantiate `new UMAI.UmaiRelay({ role: 'embedded', peerOrigin: 'https://app-b.example.net', adapter })` and call `relay.start()`.

---

### Path B — Custom `MessageSource` & `MessageSink` (Database / Object Store Integration)

You do **not** need the filesystem spool to use Go's mTLS 1.3 relay, framing, work leases, and recovery engine. Pass custom `MessageSource` and `MessageSink` implementations to `RelayConfig` or `EndpointConfig`.

#### Behavioural Contracts (`pkg/umaispool/sink.go`)
- **`MessageSource`:**
  - `SourceCapabilities() SourceCapabilities` (`CanReplayRanges: true` for seekable/re-readable blobs)
  - `ListEligible(allowedScopes []string, cursor string, maxCount, maxBytes int) ([]OfferedMessage, string, error)` — Filter eligible messages strictly by `allowedScopes` at the query layer!
  - `StreamRange(key ScopedKey, expectedRef [32]byte, offset, length uint64, w io.Writer) error` — Verify `DescriptorRef` still matches `expectedRef` and stream `[offset, offset+length)` across `principal || attachment_0 || ...`.
  - `Retire(ack AckConfirmation) error` — Verify `(ack.Key, ack.DescriptorRef)` (and signed receipt if required) before marking the outbox row delivered.
- **`MessageSink` & `SinkAttempt`:**
  - `SinkCapabilities() SinkCapabilities` — Set `RequiresOrderedRanges: true` if your sink streams sequentially (`AttemptCoordinator` automatically clamps `W = 1` and delivers chunks `0 .. N-1` in order on one session), or `false` if your sink writes random-access offsets across concurrent/replacement paths.
  - `LookupAcceptance(keys []ScopedKey) (map[ScopedKey]LookupResult, error)` — Batch lookup against your durable acceptance table (`UNIQUE(sender_id, receiver_id, exchange_scope, message_id)`).
  - `BeginAttempt(attemptID [16]byte, canonicalDescBytes []byte, chunkSize uint64, sigHex string) (SinkAttempt, error)` — Reserve transient staging quota (`ErrQuotaUnavailable` when full) and return a private `SinkAttempt`. Ed25519 signature verification is always enforced at the endpoint before commit (`PeerSigningPublicKey` / `PeerSigningPublicKeys` / `VerifyObjectSignature`).
  - `SinkAttempt.WriteChunk(chunkIndex uint64, r io.Reader) error`, `Commit() (CommitResult, error)`, and `Abort() error`.

> [!IMPORTANT]
> **Transaction & Staging Ownership Rule**
>
> Your `SinkAttempt` owns private staging. **Never** trigger irreversible external side effects (sending emails, firing webhooks, mutating live business records) inside `WriteChunk`: chunks may arrive out of order, retry across reconnections, or abort on `AttemptTTL` expiry. Make the message visible to downstream business logic **only** inside `Commit()` after verifying declared byte lengths and part SHA-256 digests. If `Commit()` encounters an ambiguous database timeout, return `umaispool.ErrAcceptanceUnknown` (`ACCEPTANCE_UNKNOWN`) and reconcile durable state in `LookupAcceptance` before deleting staging or re-executing side effects.

See `umaispool.NewMemorySink` in [`pkg/umaispool/sink.go`](pkg/umaispool/sink.go) and `TestEndpoint_CustomMemorySink_Parity` in [`tests/admission_and_endpoint_test.go`](tests/admission_and_endpoint_test.go) for a complete reference ordered custom sink tested alongside `Storage`.

---

### Path C — Independent Wire Implementation from `SPEC.md` & `testdata/fixtures/`

Teams implementing UMAI 0.2 in another language (e.g. Rust, Java, C#, Python, or Node.js) can reuse `js/umai.js` and `js/umai-spool.js` **verbatim** in the browser by implementing:
1. The 5 same-origin HTTP byte-relay routes (`/relay/open`, `/read`, `/write`, `/wake`, `/close`) specified in [`SPEC.md` §7.3](SPEC.md);
2. Standard TLS 1.3 (`ALPN "umai-mtls-1"`, 0-RTT disabled, mutual X.509 cert + `urn:umai:endpoint:<id>` SAN URI verification) per [`SPEC.md` §7.1](SPEC.md);
3. Deterministic CBOR Descriptor v1 (`<= 64 KiB`) and the 5-byte length-delimited inner frames (`0x01`..`0x07`) per [`SPEC.md` §§2, 6, 8, 9](SPEC.md).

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
│   └── m-<sha256_scoped_key>/        # Immutable published outgoing snapshot
│       ├── descriptor.cbor           # Canonical CBOR Descriptor v1 bytes
│       ├── meta.json                 # {"spool_format":2,"descriptor_ref":"...","created_at":"...","signature":"..."}
│       └── parts/
│           ├── part-0000.bin         # Exact raw bytes of mandatory principal payload (0 B if empty)
│           ├── part-0001.bin         # Exact raw bytes of parts[1] (attachment 0)
│           └── part-NNNN.bin         # Exact raw bytes of parts[N] (displayName lives in descriptor.cbor)
├── .staging/                         # Receiver-owned private uncommitted chunk staging
├── .committing/                      # Receiver-owned crash-recoverable commit journal
└── inbox/
    └── m-<sha256_scoped_key>/        # Complete verified delivered snapshot (same layout as outbox/m-*/)
```

### Producer & Consumer Operational Rules
1. **External Atomic Publication:** Prefer the standalone CLI (`cmd/umai-spool publish`), which enforces explicit payload selection (`-payload`, `-payload-file`, or `-empty-payload`), streams SHA-256 digests, signs `UMAI-SIG-V2` when configured, `fsync`s all files and directories under `<dataDir>/prepare/`, and atomically renames the completed directory to `<dataDir>/outbox/m-<hash>/`:
   ```bash
   ./bin/umai-spool publish \
     -data /var/lib/umai/app-a \
     -sender app-a -receiver app-b -scope user:alice \
     -payload-file ./order.bin -payload-type application/octet-stream \
     -attach ./Contract.pdf -attach-type Contract.pdf=application/pdf \
     -signing-key-file /etc/umai/app-a.ed25519.hex
   ```
   The running `RelayManager` discovers external drops automatically via its **single shared periodic scan** (`OutboxScanInterval`, default `1 s`)—browser `/read` polls never scan disk.
2. **Consuming & Removing Inbox Messages:** Once a directory appears under `<dataDir>/inbox/m-<hash>/`, all parts are verified and committed. Your consumer reads `descriptor.cbor` and `parts/part-*.bin`, imports them into your business system, and removes the whole `inbox/m-<hash>/` directory in one operation (`storage.DeleteInboxMessageScoped(key)` or atomic move out of `inbox/` + `rm -rf`). **Never edit or truncate `accepted.ndjson`**: keeping `accepted.ndjson` intact allows the receiver to re-issue valid signed `ACK`s if a previous `ACK` was lost in transit.
3. **Single-Owner Assumption & Ledger Scaling (`pkg/umaispool/ledger.go`):** One `Storage` process owns `<dataDir>` on a POSIX/atomic-rename local filesystem (do not share one `<dataDir>` across uncoordinated NFS/SMB writers). Acceptance commits append one JSON line (`O_APPEND` + `fsync` = **O(1)** per commit) to `accepted.ndjson` and rebuild the in-memory `acceptedRecords` map on startup (safely truncating any torn trailing line from an abrupt crash). If your deployment outgrows an in-memory map (e.g., millions of records or multi-node shared storage), implement `MessageSink` (see `pkg/umaispool/sink.go` and `pkg/umaispool/ledger.go`) backed by SQLite WAL or PostgreSQL while keeping the wire protocol unchanged.

---

## 3. Frontend Content Access & Handling Peer Limit Refusals

### Accessing Accepted Content from Your Frontend
Because `/umai/relay/*` carries **encrypted mTLS ciphertext only**, browser JavaScript never reads plaintext messages from the relay. Instead, expose accepted business records through your application's **own authenticated HTTP API** after backend commit:
1. Subscribe to `RelayConfig.OnAccepted(key, descriptorRef)` (or poll/push via your app's own notification channel) to index newly committed `inbox/` messages into your application database under the owning user/tenant.
2. Serve part previews or downloads from your own controller after checking application-level read permissions, setting `X-Content-Type-Options: nosniff` and `Content-Disposition: attachment` for untrusted binary/document parts.
3. If a user edits a received document to send a revision back, publish the edited content as a **new `messageID`** (Rule 1 immutability).

### Actionable Feedback & Manual Pickup When a Peer Declines Large Transfers
When a receiver rejects an offered descriptor prior to body transfer (for example, `OutcomeLimitExceeded` on `max_message_bytes` or `max_chunks_per_message`), the sender endpoint invokes `OnRefusal(RefusalEvent)` without deleting the outbox item:
- `ev.Outcome`: e.g. `LIMIT_EXCEEDED` (`3`) or `POLICY_REFUSED` (`2`)
- `ev.Retry`: `NEVER` (`1`) or `BACKOFF` (`2`)
- `ev.LimitName` & `*ev.PermittedValue`: e.g. `"max_message_bytes"` = `16777216` (`16 MiB`)

**Recommended UI pattern:** Record the refusal status on the outgoing business item so the sender's UI displays a clear, actionable message (*"Application B declined automatic transfer because the 42 MiB package exceeds its 16 MiB limit"*) alongside an optional authenticated manual download/pickup link on Application A—while never allowing a peer's advertised value to raise your own local limits.

---

## 4. Key Provisioning, Rotation & Authorization Policies

### Provisioning ECDSA P-256 mTLS & Ed25519 Keys
Each endpoint requires:
1. An **ECDSA P-256 X.509 leaf certificate** carrying Extended Key Usage `ServerAuth, ClientAuth` and a Subject Alternative Name `URI` of `urn:umai:endpoint:<localID>` (see `umaispool.GenerateP256CA` and `umaispool.IssueP256EndpointCert` in [`pkg/umaispool/mtls.go`](pkg/umaispool/mtls.go), or standard `openssl` PKI tooling).
2. A **PEM bundle of CA root(s)** trusted to issue the peer's certificate (`UMAI_TLS_PEER_CA_FILE`).
3. A mandatory 32-byte **Ed25519** private seed (`UMAI_SIGNING_PRIVATE_KEY`) and the peer's 32-byte Ed25519 public key (`UMAI_PEER_PUBLIC_KEY`; plus optional `AdditionalPeerPublicKeys` during rotation), kept separate from the ECDSA P-256 mTLS keys.

See [`SECURITY.md` §2](SECURITY.md) for zero-downtime leaf/CA certificate rotation, `RevokedCerts` / `RevokedSPKISHA256` emergency revocation, and Ed25519 key rotation across historical receipts.

### Explicit Scope Authorization & Session Policies (`ScopeResolver` + `AdmissionPolicy`)
`RelayConfig.ScopeResolver` is mandatory (there is no silent username-equality default):
- **Blind-Courier Mode (`BlindCourierScopeResolver` → `"*"`):** Recommended default for independent organizations with separate user directories. The authenticated user's browser carries encrypted mTLS bytes between both backends without requiring matching usernames; each receiver enforces per-session filtering or temporary deferral (`AdmissionPolicyFunc` returning `RetryAfterBackoff`) and routes accepted messages to local recipients/groups.
- **Federated Subject Mode (`SharedSubjectScopeResolver` → `"user:<subject>"`):** Use **only** when both applications share a federated identity provider (OIDC/SAML) guaranteeing identical `Subject` IDs for the same person.
- **Custom Pairing / Group Scopes & `RelayOnly` Credentials:** Map principals to explicit bilateral pairing tokens or group scopes (`"group:finance"`, `"pair:<id>"`). To let dedicated kiosk/carrier sessions relay encrypted mTLS traffic without reading plaintext UI routes, return `Principal{Subject: "carrier-1", RelayOnly: true}` from `Authorizer`; `Handler` blocks `RelayOnly` principals (`403 Forbidden`) from all non-relay routes automatically.

---

## 5. Stateless Web Applications, Load Balancers & Failover

Ordinary business routes (`/dashboard`, `/cases`, SQL/S3 APIs) can scale horizontally across stateless web replicas. However, **one live inner TLS 1.3 connection (`path_id`) owns in-memory AEAD traffic secrets, sequence numbers, and bounded byte queues inside one Go `tls.Conn` instance**—a shared SQL database or TLS session ticket cannot migrate an already-open TLS stream mid-flight to a different process.

### Supported Deployment Topologies
1. **Reference Single-Handler Routing (Simplest):** Configure your ingress/reverse proxy (e.g. Caddy, Envoy, NGINX, ALB path rule—see [`deploy/Caddyfile.example`](deploy/Caddyfile.example)) to route `/umai/relay/*` to one long-running UMAI handler instance per site while load-balancing all other routes across replicas. Make sure `flush_interval -1` (unbuffered streaming/long-polling) is set on `/umai/relay/*`.
2. **Adopter-Managed Multi-Handler Replication:** Sites running multiple UMAI handler replicas MUST:
   - Route `/relay/{path_id}/{read,write,wake,close}` consistently to the replica that created `path_id` (via sticky path-ID prefix/cookie routing or internal RPC forwarding);
   - Re-verify local user authorization (`Authorizer`) on every request; and
   - Back `MessageSource` / `MessageSink` with shared transactional storage so concurrent or failover replicas agree atomically on `(ScopedKey, DescriptorRef)` acceptance.
3. **Failover & Short-Lived Platform Limits:** If a handler process restarts mid-transfer, active `/relay/{path_id}/*` polls return `410 Gone` (or disconnect), the browser closes the stale `generation` and opens a fresh mTLS 1.3 connection, `LookupAcceptance` reconciles any already-committed messages via repeat `ACK`, and unfinished transfers restart cleanly. Platforms that terminate every HTTP process after a few hundred milliseconds without any long-lived worker/durable-object owner cannot hold a live inner TLS 1.3 stream across long-polls and are outside the scope of the `umai-mtls-1` live-stream binding.

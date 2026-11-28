# Security Model, Key Lifecycle & Disclosure Policy (UMAI 0.2)

This document defines the threat model, cryptographic architecture, authorization boundaries, key provisioning/rotation procedures, backup invariants, and vulnerability disclosure policy for **UMAI 0.2** (Experimental, Browser Wire Version 2).

---

## 1. Layered Trust Architecture

UMAI connects two independent backend services across an active user's web browser without requiring direct server-to-server network routes, VPNs, or cross-origin HTTP (`CORS`). Security is enforced in four distinct layers so the browser acts strictly as a bounded ciphertext courier:

```text
Backend Endpoint A                                                Backend Endpoint B
+---------------------------------+                               +---------------------------------+
| Application Policy & Sink/Spool |                               | Application Policy & Sink/Spool |
| Ed25519 Sign/Verify (Optional)  |<==== UMAI-SIG-V2 / ACK-V2 ===>| Ed25519 Sign/Verify (Optional)  |
| Inner mTLS 1.3 ("umai-mtls-1")  |<==== End-to-End TLS 1.3 =====>| Inner mTLS 1.3 ("umai-mtls-1")  |
+---------------------------------+                               +---------------------------------+
        ^                                                                         ^
        | Same-Origin HTTPS (/relay/*)                                            | Same-Origin HTTPS (/relay/*)
        | Session Cookie + X-UMAI-CSRF                                            | Session Cookie + X-UMAI-CSRF
        v                                                                         v
+---------------------------------+        MessageChannel         +---------------------------------+
| Browser Context A (umai.js v2)  |<=== Encrypted ArrayBuffers ==>| Browser Context B (umai.js v2)  |
| Origin + Window Pinning         |     + Per-Dir FRAME_CREDIT    | Origin + Window Pinning         |
+---------------------------------+                               +---------------------------------+
```

### What Each Layer Protects Against

| Threat / Adversary | Mitigation in UMAI 0.2 |
|---|---|
| **Curious or compromised browser JS inspecting messages** | All UMAI `HELLO`, `OFFER`, `GET`, `PUT`, `CHUNK`, `ACK`, and `REFUSE` frames travel inside an end-to-end **TLS 1.3** tunnel between the two backends. Message IDs, `exchangeScope`s, attachment filenames, media types, and payload bytes are encrypted before leaving the sender backend. |
| **Browser altering, reordering, truncating, or replaying frames** | TLS 1.3 AEAD record authentication detects any bit modification, reordering, or truncation. **0-RTT / Early Data is disabled** on both ends. On any uncertain HTTP write or sequence gap (`X-UMAI-Seq`), the path closes (`409`/`410` + `PATH_CLOSE`) rather than replaying ciphertext. |
| **Impersonation by an unauthorized peer backend** | Inner TLS 1.3 enforces mutual X.509 authentication (`RequireAndVerifyClientCert`), chain validation against configured peer Root CAs, Extended Key Usage checks, serial revocation checks, and exact X.509 Subject Alternative Name URI binding (`urn:umai:endpoint:<peerID>`). Handshake failure closes the stream before any UMAI frame is sent. |
| **Cross-user message leakage ("John carrying Bill's mailbox")** | Under the default **User-Scoped** policy, each backend derives permitted `exchangeScope`s from its own authenticated session (`"user:<subject>"`) on every HTTP request and intersects scopes inside mTLS `HELLO`. Mismatched logins yield an empty scope intersection and exchange zero offers. |
| **Relay-only / pooled worker reading plaintext** | Operators configuring explicit `PoolGrant` carriage assign `Principal{RelayOnly: true}`. `RelayOnly` principals are permitted `OpRelay` (encrypted TLS byte carriage) ONLY and receive `403 Forbidden` on all plaintext/application routes. |
| **Memory or disk exhaustion from untrusted headers/chunks** | Outer relay frames (`<= 2 MiB` default, `8 MiB` cap) and per-path backend queues (`4 MiB`/direction) are bounded via per-direction `FRAME_CREDIT = 1`. Inner frame headers (`<= 64 KiB` control, `<= 256 B` `CHUNK`) are checked *before* allocation, and logical sizes are admitted via `AdmitTransfer` *before* body transfer. |
| **Forged acceptance or premature sender deletion** | `ACK` (`0x06`) is emitted exclusively by the trusted receiver backend inside mTLS after durable commit (`accepted.json` / sink commit). Senders verify `(ScopedKey, DescriptorRef)` (and `UMAI-ACK-V2` receipt when configured) before retiring outbox snapshots. |

---

## 2. Cryptographic Profiles & Key Lifecycle

### 2.1 Inner Mutual TLS 1.3 (`umai-mtls-1`)
- **Mandatory Parameters:** TLS 1.3 (`0x0304`) only; TLS 1.2 and earlier rejected; 0-RTT disabled; ALPN `"umai-mtls-1"`; ECDSA P-256 (`secp256r1`) with SHA-256 recommended for universal standard-library interoperability.
- **Endpoint SAN URI Binding:** Every leaf certificate MUST contain a Subject Alternative Name `URI` matching the peer's provisioned logical identity:
  - `urn:umai:endpoint:<endpointID>` when `<endpointID>` is a bare token (e.g. `urn:umai:endpoint:app-a`), or
  - `<endpointID>` verbatim when `<endpointID>` starts with `https://` or `urn:`.
- **Certificate Rotation & Revocation:**
  1. **Routine Leaf Rotation:** Issue a new leaf certificate under the existing trusted CA carrying the identical SAN URI (`urn:umai:endpoint:<id>`), deploy `UMAI_TLS_CERT_FILE` / `UMAI_TLS_KEY_FILE`, and reload the handler. New browser relay paths negotiate with the new leaf seamlessly.
  2. **Root CA Rotation:** Distribute a PEM bundle containing `[currentRootCA, nextRootCA]` in `UMAI_TLS_PEER_CA_FILE` to the peer before switching leaf issuance to `nextRootCA`; remove `currentRootCA` after all old leaves expire.
  3. **Emergency Revocation:** Add compromised certificate serial numbers to `MTLSConfig.RevokedSerials` (or rotate the trusted peer CA bundle) and close active relay paths (`Handler.Close()` / process reload). `BuildTLSConfig` rejects revoked serials during `VerifyPeerCertificate` before any UMAI bytes flow.

### 2.2 Standalone Object Signatures & Receipts (`UMAI-SIG-V2` / `UMAI-ACK-V2`)
When `RequireSignedMessages` is enabled, messages and durable receipts carry standalone Ed25519 signatures bound to `DescriptorRef = SHA-256("UMAI descriptor 1\x00" || canonical_descriptor_cbor)`:
- **Object Signature (`44`-byte input):** `Ed25519.Sign(senderPriv, "UMAI-SIG-V2\x00" || DescriptorRef)`. Requires non-null 32-byte SHA-256 digests on every part (`parts[0..m]`), authenticating both metadata and every byte of content.
- **Acceptance Receipt (`44`-byte input):** `Ed25519.Sign(receiverPriv, "UMAI-ACK-V2\x00" || DescriptorRef)`. Persisted in `accepted.json` so repeat `ACK`s remain cryptographically verifiable even after inbox files are deleted.
- **Ed25519 Key Rotation:**
  1. Provision the new Ed25519 key pair on the rotating endpoint.
  2. Configure the peer to accept both `[newPublicKey, retiringPublicKey]` during the transition window while signing new outbound messages/receipts with `newPrivateKey`.
  3. Drain pending outbox messages signed under the retiring key before removing `retiringPublicKey` from live admission; retain historical public keys in audit archives if offline verification of old `accepted.json` receipts is required.

### 2.3 Loopback Demo Credential Guardrails
`internal/demoapp` includes deterministic loopback Ed25519 keys, bundled loopback mTLS 1.3 certificates, and a default demo password strictly for local evaluation (`-demo`). `NewServer` refuses to start with any of those built-in demo credentials (Ed25519 keys, mTLS certificates, or default password) whenever `-demo` is omitted OR whenever `ListenAddr`, `PeerOrigin`, or `PeerEmbedURL` references any non-loopback host.

---

## 3. Browser, HTTP & Storage Hardening

1. **Cross-Origin Window & Port Binding (`js/umai.js`):**
   - Rejects `"*"`, `"null"`, and non-HTTP(S) origins.
   - Verifies both `event.origin === peerOrigin` and `event.source === expectedPeerWindow` on bootstrap.
   - Enforces `version === 2` on all window and `MessagePort` frames; `0.1` (`version: 1`) frames fail closed immediately.
   - Enforces `data instanceof ArrayBuffer` and `1 <= data.byteLength <= maxRelayFrameBytes` before forwarding to the local backend.
2. **Same-Origin HTTP Relay (`js/umai-spool.js` & `pkg/umaispool`):**
   - Sends `X-UMAI-CSRF: 1`, `credentials: "include"`, and `redirect: "error"` on same-origin `/relay/*` calls.
   - Re-authenticates the local session (`Authorizer`) on every `/relay/open`, `/read`, `/write`, `/wake`, and `/close` request, binding each `path_id` to its authenticated owner (`Subject` + `SessionKey`).
   - Browser `/read` long-polls never trigger filesystem outbox scans; outbox discovery runs on a single shared backend timer.
3. **Filesystem Spool Safety & Untrusted Content Handling (`spool_format: 2`):**
   - `format.json` (`{"spool_format": 2}`) prevents accidental writes into legacy `0.1` or unrelated directories.
   - Storage paths (`m-<sha256>` and `parts/part-NNNN.bin`) are server-generated; sender-supplied `displayName` values are never used as filesystem paths.
   - Principal and attachment bytes are opaque and untrusted: applications serving downloaded parts to browsers MUST set `X-Content-Type-Options: nosniff`, `Content-Disposition: attachment`, and restrictive `Content-Security-Policy` headers, and MUST validate schemas before business use.

---

## 4. Backup, Restore & Residual Considerations

- **Deduplication & Backup Ordering:** At-most-once receiver acceptance relies on `accepted.json` (or a custom sink's durable acceptance table). Operators MUST retain acceptance records indefinitely by default (even after deleting `inbox/` files) and MUST back up/restore acceptance history at least as recently as `inbox/` and `outbox/`. Restoring a receiver without its recent acceptance history removes deduplication protection for messages accepted during that missing interval.
- **Liveness & Traffic Analysis:** UMAI is user-mediated: an inactive or disconnected browser halts delivery (delayed availability, never silent corruption). Although plaintext metadata and content are hidden inside TLS 1.3, a browser context can observe the timing and coarse ciphertext sizes of `ArrayBuffer` frames traversing `MessagePort`.

---

## 5. Production Hardening Checklist

- [ ] Terminate outer HTTPS (TLS 1.2+/1.3) with HSTS (`Strict-Transport-Security`) on both application origins (`deploy/Caddyfile.example`).
- [ ] Provision unique ECDSA P-256 leaf certificates (`urn:umai:endpoint:<id>`) and dedicated CA trust bundles (`UMAI_TLS_CERT_FILE`, `UMAI_TLS_KEY_FILE`, `UMAI_TLS_PEER_CA_FILE`) for inner mTLS 1.3.
- [ ] Enable `RequireSignedMessages: true` with unique Ed25519 keys (`UMAI_SIGNING_PRIVATE_KEY`, `UMAI_PEER_PUBLIC_KEY`) when persistent object signatures and receipts are required.
- [ ] Never pass `-demo` or `UMAI_DEMO=1` outside isolated loopback testing.
- [ ] Configure `HandlerConfig.Authorizer` and `RelayConfig.ScopeResolver` so each authenticated user maps strictly to authorized `exchangeScope`s (avoiding shared global scopes unless explicitly intended).
- [ ] Route `/relay/*` to the owner-pinned UMAI handler instance when running behind a multi-replica load balancer.
- [ ] Never log payload/attachment bytes, private keys, session cookies, or raw receipts.

---

## 6. Vulnerability Disclosure Procedure

Please **do not** report suspected cryptographic, TLS-binding, authorization, or parser/memory-safety vulnerabilities in public GitHub issues.

1. **Private Report:** Submit a private report via GitHub Security Advisories on the repository (or contact the maintainers privately via the security contact listed in repository metadata), including:
   - Affected component (`SPEC.md` section, `pkg/umaispool`, `js/umai.js`, or `js/umai-spool.js`) and commit hash;
   - Minimal reproduction steps or fixture vector demonstrating the issue; and
   - Impact assessment (confidentiality, integrity, authorization bypass, or resource exhaustion).
2. **Response & Remediation Targets:**
   - **Acknowledgement:** Within **5 business days**.
   - **Triage & Fix Plan:** Within **14 calendar days**.
   - **Coordinated Disclosure:** Public advisory, regression test vector in `testdata/fixtures/`, and specification errata published once a fix is available (typically within **45–90 days**).

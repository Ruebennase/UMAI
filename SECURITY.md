# Security Model, Key Lifecycle & Disclosure Policy (UMAI 0.2)

This document defines the threat model, cryptographic architecture, authorization boundaries, key provisioning/rotation procedures, backup invariants, and vulnerability disclosure policy for **UMAI 0.2** (Experimental, Browser Wire Version 2).

---

## 1. Layered Trust Architecture

UMAI connects two independent backend services across an active user's web browser without requiring direct server-to-server network routes, VPNs, or cross-origin HTTP (`CORS`). Security is enforced in four distinct layers so the browser acts strictly as a bounded ciphertext courier:

```text
Backend Endpoint A                                                Backend Endpoint B
+---------------------------------+                               +---------------------------------+
| Application Policy & Sink/Spool |                               | Application Policy & Sink/Spool |
| Ed25519 Sign/Verify (Mandatory) |<==== UMAI-SIG-V2 / ACK-V2 ===>| Ed25519 Sign/Verify (Mandatory) |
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
| **Impersonation by an unauthorized peer backend** | Inner TLS 1.3 enforces mutual X.509 authentication (`RequireAndVerifyClientCert`), chain validation against configured peer Root CAs, Extended Key Usage checks, `SessionTicketsDisabled: true`, serial / `(IssuerRaw, Serial)` / SPKI SHA-256 revocation checks, local & peer SAN URI verification (`urn:umai:endpoint:<id>`), and binding of `HELLO.EndpointID` to the TLS peer leaf SAN. Handshake failure closes the stream before any UMAI frame is sent. |
| **Cross-user authorization & independent organizations** | `RelayConfig.ScopeResolver` is **mandatory** (fails closed if omitted; no silent username-equality default). Independent organizations without a shared IdP use `BlindCourierScopeResolver` (`"*"`)—where the authenticated browser acts strictly as a blind ciphertext courier and receiver endpoints apply `AdmissionPolicyFunc(principal, desc, descRef)` (including temporary per-session deferral via `RetryAfterBackoff`) and local recipient routing—or explicit bilateral account/group scopes. `SharedSubjectScopeResolver` (`"user:<subject>"`) MUST ONLY be used when both origins share a federated identity provider guaranteeing identical `Subject` IDs for the same person. |
| **Relay-only / carriage-only credential reading plaintext** | Operators configuring carriage-only sessions assign `Principal{RelayOnly: true}`. `RelayOnly` principals are permitted `OpRelay` (encrypted TLS byte carriage) ONLY and receive `403 Forbidden` on all plaintext/application routes. |
| **Memory, path-slot, or disk exhaustion** | Outer relay frames (`<= 2 MiB` default, `8 MiB` cap), per-path backend queues (`4 MiB`/direction), per-subject active path caps (`MaxPathsPerSubject = 8`), global path caps (`MaxActivePaths = 64`), idle path reaping (`IdleTimeout`), and pre-body `X-UMAI-Seq`/concurrency checks prevent resource exhaustion. Inner frame headers (`<= 64 KiB` control, `<= 256 B` `CHUNK`) are checked *before* allocation, and logical sizes are admitted via `AdmitTransfer` *before* body transfer. |
| **Forged acceptance or premature sender deletion** | `ACK` (`0x06`) is emitted exclusively by the trusted receiver backend inside mTLS after durable commit (`accepted.ndjson` / sink commit) with a mandatory `UMAI-ACK-V2` Ed25519 receipt. Senders verify peer, scope, `(ScopedKey, DescriptorRef)`, and `UMAI-ACK-V2` before retiring outbox snapshots. |

---

## 2. Cryptographic Profiles & Key Lifecycle

### 2.1 Inner Mutual TLS 1.3 (`umai-mtls-1`)
- **Mandatory Parameters:** TLS 1.3 (`0x0304`) only; TLS 1.2 and earlier rejected; 0-RTT and TLS session tickets disabled (`SessionTicketsDisabled: true`); ALPN `"umai-mtls-1"`; ECDSA P-256 (`secp256r1`) with SHA-256 recommended for universal standard-library interoperability.
- **Endpoint SAN URI Binding:** Every leaf certificate MUST contain a Subject Alternative Name `URI` matching its provisioned logical identity (`MTLSConfig.Validate()` enforces this for the local leaf cert, `BuildTLSConfig` enforces it for the peer leaf cert, and `Endpoint` binds `HELLO.EndpointID` to the authenticated TLS peer leaf SAN):
  - `urn:umai:endpoint:<endpointID>` when `<endpointID>` is a bare token (e.g. `urn:umai:endpoint:app-a`), or
  - `<endpointID>` verbatim when `<endpointID>` starts with `https://` or `urn:`.
- **Certificate Rotation & Revocation:**
  1. **Routine Leaf Rotation:** Issue a new leaf certificate under the existing trusted CA carrying the identical SAN URI (`urn:umai:endpoint:<id>`), deploy `UMAI_TLS_CERT_FILE` / `UMAI_TLS_KEY_FILE`, and reload the handler. New browser relay paths negotiate with the new leaf seamlessly.
  2. **Root CA Rotation:** Distribute a PEM bundle containing `[currentRootCA, nextRootCA]` in `UMAI_TLS_PEER_CA_FILE` to the peer before switching leaf issuance to `nextRootCA`; remove `currentRootCA` after all old leaves expire.
  3. **Emergency Revocation:** Revoke compromised certificates via `MTLSConfig.RevokedCerts` (`(IssuerRaw, Serial)` — multi-CA safe), `MTLSConfig.RevokedSPKISHA256` (public key hash), or `MTLSConfig.RevokedSerials`, and close active relay paths (`Handler.Close()` / process reload). `BuildTLSConfig` rejects revoked certificates during `VerifyPeerCertificate` before any UMAI bytes flow.

### 2.2 Mandatory Standalone Object Signatures & Receipts (`UMAI-SIG-V2` / `UMAI-ACK-V2`)
Every UMAI 0.2 message and durable acceptance receipt carries mandatory **Ed25519** signatures bound to `DescriptorRef = SHA-256("UMAI descriptor 1\x00" || canonical_descriptor_cbor)`, kept cryptographically separate from mTLS ECDSA P-256 transport keys:
- **Object Signature (`44`-byte input):** `Ed25519.Sign(senderPriv, "UMAI-SIG-V2\x00" || DescriptorRef)`. Requires non-null 32-byte SHA-256 digests on every part (`parts[0..m]`), authenticating both metadata and every byte of content. Unsigned or unverified messages always fail closed before commit.
- **Acceptance Receipt (`44`-byte input):** `Ed25519.Sign(receiverPriv, "UMAI-ACK-V2\x00" || DescriptorRef)`. Persisted in `accepted.ndjson` so repeat `ACK`s remain cryptographically verifiable even after inbox files are deleted.
- **Ed25519 Key Rotation:**
  1. Provision the new Ed25519 key pair on the rotating endpoint.
  2. Configure the peer with `SigningConfig.AdditionalPeerPublicKeys` (and `EndpointConfig.PeerSigningPublicKeys` / `RelayConfig.PeerSigningPublicKeys`) to accept both `[activePublicKey, retiringPublicKey]` during the transition window while signing new outbound messages/receipts with `newPrivateKey`.
  3. Drain pending outbox messages signed under the retiring key before removing `retiringPublicKey` from live admission; retain historical public keys in audit archives if offline verification of old `accepted.ndjson` receipts is required.

### 2.3 Loopback Demo Credential Guardrails
`internal/demoapp` includes deterministic loopback Ed25519 keys, bundled loopback mTLS 1.3 certificates, and a default demo password strictly for local evaluation (`-demo`). `NewServer` refuses to start with any of those built-in demo credentials (including any certificate issued by the bundled demo/test CA) whenever `-demo` is omitted OR whenever `ListenAddr`, `PeerOrigin`, or `PeerEmbedURL` references any non-loopback host.

---

## 3. Browser, HTTP & Storage Hardening

1. **Cross-Origin Window & Port Binding (`js/umai.js`):**
   - Rejects `"*"`, `"null"`, and non-HTTP(S) origins.
   - Verifies both `event.origin === peerOrigin` and `event.source === expectedPeerWindow` on bootstrap.
   - Enforces `version === 2` on all window and `MessagePort` frames; `0.1` (`version: 1`) frames fail closed immediately.
   - Enforces `data instanceof ArrayBuffer` and `1 <= data.byteLength <= maxRelayFrameBytes` before forwarding to the local backend.
2. **Same-Origin HTTP Relay (`js/umai-spool.js` & `pkg/umaispool`):**
   - Sends `X-UMAI-CSRF: 1`, `credentials: "include"`, and `redirect: "error"` on **all** same-origin `/relay/*` calls (including `GET /relay/{path_id}/read` to prevent cross-site GET stream draining).
   - Re-authenticates the local session (`Authorizer`) and re-checks complete scope authorization on every `/relay/open`, `/read`, `/write`, `/wake`, and `/close` request, binding each `path_id` to its authenticated owner (`Subject` + `SessionKey`).
   - Enforces `IdleTimeout` reaping, `MaxPathsPerSubject`, pre-body `X-UMAI-Seq` + single-writer checks, and immediate teardown on logout (`Handler.RevokeSession(sessionKey)`).
   - Browser `/read` long-polls never trigger filesystem outbox scans; outbox discovery runs on a single shared backend timer.
3. **Filesystem Spool Safety & Untrusted Content Handling (`spool_format: 2`):**
   - `format.json` (`{"spool_format": 2}`) prevents accidental writes into legacy `0.1` or unrelated directories.
   - Storage paths (`m-<sha256>` and `parts/part-NNNN.bin`) are server-generated; sender-supplied `displayName` values reject C0/C1 controls and Unicode format/Bidi override characters (`unicode.Cf`) and are never used as filesystem paths.
   - Principal and attachment bytes are opaque and untrusted: downloads emit `X-Content-Type-Options: nosniff`, RFC 5987 `Content-Disposition: attachment; filename="..."; filename*=UTF-8''...`, and `Content-Security-Policy: default-src 'none'; sandbox` (reverse proxies MUST NOT overwrite route-specific CSP).

---

## 4. Backup, Restore & Residual Considerations

- **Deduplication & Backup Ordering:** At-most-once receiver acceptance relies on `accepted.ndjson` (or a custom sink's durable acceptance table). Operators MUST retain acceptance records indefinitely by default (even after deleting `inbox/` files) and MUST back up/restore acceptance history at least as recently as `inbox/` and `outbox/`. Restoring a receiver without its recent acceptance history removes deduplication protection for messages accepted during that missing interval.
- **Liveness, Traffic Analysis & Honest Preconditions:** UMAI is user-mediated: an inactive or disconnected browser halts delivery (delayed availability, never silent corruption). Although plaintext metadata and content are hidden inside TLS 1.3, a browser context can observe the timing and coarse ciphertext sizes of `ArrayBuffer` frames traversing `MessagePort`. Furthermore, `SharedSubjectScopeResolver` assumes a federated IdP across both origins; independent organizations with separate user directories MUST use `BlindCourierScopeResolver` (`"*"`) plus application-level routing/admission policies or explicit bilateral pairing tokens.

---

## 5. Production Hardening Checklist

- [ ] Terminate outer HTTPS (TLS 1.2+/1.3) with HSTS (`Strict-Transport-Security`) on both application origins (`deploy/Caddyfile.example`) without overwriting backend route-specific `sandbox` CSP headers.
- [ ] Provision unique ECDSA P-256 leaf certificates (`urn:umai:endpoint:<id>`) and dedicated CA trust bundles (`UMAI_TLS_CERT_FILE`, `UMAI_TLS_KEY_FILE`, `UMAI_TLS_PEER_CA_FILE`) for inner mTLS 1.3.
- [ ] Provision unique Ed25519 keys (`UMAI_SIGNING_PRIVATE_KEY`, `UMAI_PEER_PUBLIC_KEY`) for mandatory `UMAI-SIG-V2` object signatures and `UMAI-ACK-V2` receipts (use `AdditionalPeerPublicKeys` during rotation).
- [ ] Never pass `-demo` or `UMAI_DEMO=1` outside isolated loopback testing.
- [ ] Configure `HandlerConfig.Authorizer`, `RelayConfig.ScopeResolver` (e.g. `BlindCourierScopeResolver` or explicit pairing/group scopes; `SharedSubjectScopeResolver` ONLY with federated SSO), and `Handler.RevokeSession(sessionID)` on logout.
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

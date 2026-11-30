# UMAI 0.2 Specification

**User-Mediated Application Interoperability**  
**Document Revision:** `0.2` (Experimental Draft)  
**Browser Relay Wire Discriminator:** `version = 2`  
**Logical Descriptor Format Version:** `1`  

### Status of This Document
This document specifies **UMAI 0.2**, an experimental, vendor-neutral protocol for exchanging complete, immutable byte messages between independent backend services over a mutually authenticated TLS 1.3 connection relayed through an active user's web browser.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html)) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html) when, and only when, they appear in all capitals, as shown here.

---

## 1. Document Revision, Wire Discriminators & Capability Table

UMAI separates the human-readable specification revision from concrete wire format discriminators so independent layers evolve unambiguously and fail closed on incompatible versions:

| Artifact / Layer | Identifier / Discriminator | Allowed Value in UMAI 0.2 | Fail-Closed Rule |
|---|---|---|---|
| **Specification Document** | Document revision | `"0.2"` (experimental) | Informational label for conformance reporting; never parsed on the wire. |
| **Browser Relay Envelope** | `protocol` / `version` | `"UMAI"` / `2` | Any peer or relay encountering `version != 2` (including `0.1` `version: 1`) MUST reject the frame and close the path. |
| **Logical Message Descriptor** | Leading CBOR array element | `1` (unsigned integer) | Any endpoint encountering a descriptor version `!= 1` MUST reject the descriptor before staging or admission. |
| **Inner mTLS Framing** | Greeting / operation table | `2` (inside TLS 1.3) | Unknown version, profile, or required capability MUST fail closed before exchanging `OFFER`s. |
| **Reference Spool Directory** | `format.json` `spool_format` | `2` | Implementations MUST initialize `format.json` only in a new or empty directory and MUST refuse to write to legacy (`0.1`) or unrecognized non-empty directories. |

### 1.1 Logical Operations
Every UMAI message exchange preserves four receiver-controlled logical operations carried exclusively over authenticated peer-to-peer channels:

| Operation | Direction | Authority & Semantics |
|---|---|---|
| `OFFER` | Sender → Receiver | Advertises bounded pages of eligible, immutable message descriptors passing the sender's optional carriage gate. |
| `GET` | Receiver → Sender | Admits a specific offered descriptor, attempt, and working chunk size within agreed resource bounds prior to body transfer (or refuses with a typed limit/policy code and explicit retry class). |
| `PUT` | Sender → Receiver | Delivers the solicited message body as zero or more bounded chunks across the contiguous logical byte stream `[0, totalContentBytes)`. |
| `ACK` | Receiver → Sender | Asserts durable technical acceptance of `(senderID, receiverID, messageID, descriptorRef)` so the sender MAY retire its outbox snapshot. |

---

## 2. Logical Identity, Application Data, Exact Byte Model & Bounded Descriptor Grammar

### 2.1 Logical Message Identity (`MessageKey`)
A message's logical acceptance identity is the 3-tuple:

```text
MessageKey = (senderID, receiverID, messageID)
```

1. **Immutability (Rule 1):** Once published, a message's `senderID`, `receiverID`, `messageID`, `appData`, principal payload bytes, attachment count, attachment order, attachment display names, declared media types, and attachment bytes are **immutable**. Any change to content or metadata constitutes a distinct message and MUST use a new `messageID`.
2. **Endpoint Isolation:** Two distinct `(senderID, receiverID)` pairs MAY safely use the same `messageID` without colliding.
3. **Identifier & Text Rules:**
   - `senderID`: Valid UTF-8 text string of `1..256` bytes (`senderID != receiverID`), containing no ASCII control characters (`0x00..0x1F` or `0x7F`) and no leading or trailing ASCII whitespace (`0x20`, `0x09`, `0x0A`, `0x0D`).
   - `receiverID`: Valid UTF-8 text string of `1..256` bytes (`senderID != receiverID`), subject to the same character rules as `senderID`.
   - `messageID`: Restricted ASCII string of `1..128` bytes matching `^[a-zA-Z0-9._-]{1,128}$`, excluding `"."`, `".."`, and any string containing `".."`. Producers MUST generate random identifiers with at least 64 bits of cryptographic entropy; the reference implementation generates RFC 9562 UUIDv4 strings (`36` ASCII characters, 122 random bits).

### 2.2 Opaque Byte Parts & Message Layout
Every UMAI message consists of:
1. **One mandatory principal part (`parts[0]`):** `0` or more exact opaque bytes (`byteLength >= 0`). Zero bytes (`byteLength == 0`) is a valid, explicit empty principal payload. UMAI imposes **no** UTF-8, JSON, or schema requirement on principal bytes; arbitrary binary bytes and unparsed JSON bytes are preserved bit-for-bit.
2. **Zero or more ordered attachments (`parts[1..k]`, `0 <= k <= 50`):** Each attachment has an exact `byteLength >= 0`, a mandatory non-empty `displayName`, an optional parameterless `mediaType`, and an optional 32-byte `sha256` digest.

**Contiguous Logical Content Stream:**  
The principal payload followed by the ordered attachments forms one logical byte sequence of length:

$$L = \text{totalContentBytes} = \sum_{p \in \text{parts}} p.\text{byteLength}$$

Empty parts (`byteLength == 0`) occupy zero bytes in `[0, L)` while retaining their entries in `parts`. All serialization, character encoding, schema validation, and rendering safety belong to the consuming application.

### 2.3 Application Data (`descriptor.appData` and `HELLO.appData`)
UMAI carries two opaque application-data byte strings governed by identical wire rules:
- Each field is a definite-length CBOR byte string (`bstr`) of `0 .. 256` bytes (`MaxAppDataBytes = 256`).
- Decoders MUST verify the byte-string length (`<= 256`) **before** allocating memory.
- UMAI compares `appData` byte-for-byte at most, **never parses** it, and **never logs** it. No CBOR maps exist anywhere in the UMAI profile.
- `descriptor.appData`: Per message (`0 .. 256` bytes). Carried inside `descriptor`, and therefore covered by `DescriptorRef`, `UMAI-SIG-V2`, and `UMAI-ACK-V2`.
- `HELLO.appData`: Per session, per side (`0 .. 256` bytes). Each endpoint sends `HELLO.appData` once in its `HELLO` frame at session start; there is no mid-session update frame.

Wire visibility and authentication properties:
- Both `descriptor.appData` and `HELLO.appData` are visible to both backends and `descriptor.appData` is stored by the receiver inside `descriptor.cbor`.
- Both fields are invisible to the browser (carried inside the inner mTLS 1.3 tunnel).
- `descriptor.appData` is signed by the sender (`UMAI-SIG-V2`, verified at `PUT` before commit).
- `HELLO.appData` and, at `OFFER` time, `descriptor.appData` are authenticated by mTLS 1.3 only.

### 2.4 Deterministic CBOR Descriptor Encoding
UMAI encodes logical message descriptors using the **Core Deterministic Encoding Requirements** of CBOR ([RFC 8949 §4.2.1](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1)):
- Definite-length arrays, byte strings, and text strings ONLY (indefinite-length items MUST be rejected).
- Shortest-form unsigned integers ONLY (overlong integer headers such as `0x18 0x01` for `1` MUST be rejected).
- No maps, negative integers, floating-point values, tags, or booleans; only CBOR `null` (`0xf6`) is permitted from major type 7.
- Strict valid UTF-8 on all text strings (`major type 3`).
- Zero trailing bytes after the root `descriptor` array.

```text
descriptor = [1, senderID, receiverID, messageID, totalContentBytes, parts, appData]
parts      = [principal, *attachment]
part       = [byteLength, displayNameOrNull, mediaTypeOrNull, sha256BytesOrNull]
```

#### Hard Field Bounds & Validation Rules

| Field | CBOR Type | Normative Bound & Validation Rules |
|---|---|---|
| Encoded `descriptor` | Byte slice | `1 .. 65,536` bytes (`MaxDescriptorBytes = 64 KiB`). Decoders MUST check total byte length before decoding. |
| `descriptor[0]` | `uint` | Exact value `1` (`0x01`). |
| `senderID` | `tstr` | `1 .. 256` UTF-8 bytes; valid UTF-8; no control chars (`<= 0x1F`, `0x7F`); no leading/trailing ASCII whitespace; `senderID != receiverID`. |
| `receiverID` | `tstr` | `1 .. 256` UTF-8 bytes; same character rules as `senderID`; `receiverID != senderID`. |
| `messageID` | `tstr` | `1 .. 128` ASCII bytes matching `^[a-zA-Z0-9._-]{1,128}$`, excluding `"."`, `".."`, and any `".."` substring. |
| `totalContentBytes` | `uint` | `0 .. 9,007,199,254,740,991` (`2^53 - 1`, `MaxSafeContentBytes`). MUST equal the checked sum of all `part.byteLength` values. |
| `parts` | `array` | `1 .. 51` elements (`parts[0]` = principal; `parts[1..50]` = up to `50` attachments). Empty `parts` (`0x80`) MUST be rejected. |
| `part.byteLength` | `uint` | `0 .. 9,007,199,254,740,991` (`2^53 - 1`). |
| `part.displayNameOrNull` | `tstr` / `null` | Principal (`parts[0]`): `null` (`0xf6`) OR valid display name. Attachment (`parts[1..k]`): MUST NOT be `null`; `1 .. 255` UTF-8 bytes, valid UTF-8, no `/`, `\`, C0/C1/DEL control chars (`<= 0x1F`, `0x7F`, `0x80..0x9F`), or Unicode format/Bidi characters (`unicode.Cf`), not `"."` or `".."`, and containing no `".."`. Duplicate attachment names (compared by **exact UTF-8 bytes** without Unicode or case normalization) MUST be rejected. |
| `part.mediaTypeOrNull` | `tstr` / `null` | `null` (`0xf6`) when absent, OR `1 .. 127` ASCII bytes in canonical lowercase `type/subtype` syntax without parameters (`;` forbidden), where both `type` and `subtype` match `^[a-z0-9][a-z0-9!#$&-^_.+]*$`. Empty string `""` or uppercase characters in wire CBOR MUST be rejected as non-canonical. |
| `part.sha256BytesOrNull` | `bstr` / `null` | `null` (`0xf6`) OR a 32-byte CBOR byte string (`0x58 0x20 <32 raw SHA-256 bytes>`). Any other byte-string length MUST be rejected. |
| `appData` | `bstr` | `0 .. 256` raw bytes (`MaxAppDataBytes = 256`; empty encodes as `0x40`, never `null`). Length MUST be checked before allocation. |

### 2.5 Stable Descriptor Reference (`DescriptorRef`)
Throughout an exchange, admission grant, acceptance record, and `ACK`, a descriptor is identified by its 32-byte **Descriptor Reference**:

```text
DescriptorRef = SHA-256("UMAI descriptor 1" || 0x00 || exact_descriptor_cbor_bytes)
```

- `DescriptorRef` hashes the compact metadata (including `descriptor.appData`) once and deliberately excludes transfer attempt IDs, working chunk sizes, browser session handles, and ephemeral TLS state so retries or handovers can use a different chunk size while referencing the identical logical message.
- Every endpoint MUST verify any non-null `sha256Bytes` part digest against the received part bytes before committing.
- Standalone object signatures (`UMAI-SIG-V2`) are mandatory and REQUIRE non-null `sha256Bytes` on every part in `parts`.

### 2.6 Size Units & Accounting
Implementations MUST distinguish and enforce the following byte quantities separately:

| Quantity | Unit Definition | Protocol Hard Ceiling |
|---|---|---|
| **Logical Content Bytes (`totalContentBytes` / `L`)** | Exact sum of `principal` and `attachment` raw content bytes. Excludes `appData`, CBOR descriptors, UMAI frame headers, TLS records, and HTTP headers. | `2^53 - 1` bytes (`9,007,199,254,740,991`); further bounded per deployment by `maxMessageBytes`. |
| **Descriptor Bytes** | Length of the canonical CBOR-encoded `descriptor`. | `65,536` bytes (`64 KiB`). |
| **Application Data Bytes (`appData`)** | Length of `descriptor.appData` or `HELLO.appData`. | `256` bytes (`MaxAppDataBytes`). |
| **UMAI Chunk Content Bytes (`C`)** | Raw content slice length within `[0, L)` carried by one UMAI `PUT` chunk (`0 <= i < N`, final chunk `<= C`). | Bounded by agreed `maxChunkBytes` and `maxChunksPerMessage`. |
| **Inner UMAI Frame Bytes** | Length-delimited frame header + CBOR control/chunk header + chunk body over the mTLS 1.3 stream. | Control frames bounded separately (`<= 64 KiB` + paged `OFFER` limits); chunk bodies streamed without whole-chunk allocation. |
| **Outer Browser Relay Frame Bytes** | Raw TLS ciphertext `ArrayBuffer` transferred in one `MessagePort` / HTTPS relay read or write. | Bounded independently by each browser relay and HTTP handler (`maxRelayFrameBytes`). |

---

## 3. Normative First Fixtures (Descriptor v1)

The portable test corpus in `testdata/fixtures/descriptor_v1.json` contains machine-readable positive and negative vectors.

### Fixture 1 — Minimal Empty Principal, Zero Attachments, Empty `appData`
- **Logical value:**
  ```json
  [1, "A", "B", "00000000-0000-4000-8000-000000000001", 0, [[0, null, null, null]], h'']
  ```
- **Canonical CBOR bytes (hex):**
  ```text
  870161416142782430303030303030302d303030302d343030302d383030302d30303030303030303030303100818400f6f6f640
  ```
- **Expected `DescriptorRef` (hex):**
  ```text
  a5401b13c9d5b9d314421a9dbebece19ad5376ef38996ec98110cc478280ba43
  ```

### Fixture 2 — Non-UTF-8 Binary Principal (`00fffe80`), `appData`, and Case-Distinct Attachments with SHA-256 Digests
- **Logical value:**
  - `senderID`: `"svc-alpha"`, `receiverID`: `"svc-beta"`, `messageID`: `"msg-bin-0002"`, `totalContentBytes`: `9`, `appData`: `6d73672d6170702d64617461` (`"msg-app-data"`)
  - `parts[0]` (principal): `4` bytes (`00fffe80`), `displayName = null`, `mediaType = "application/octet-stream"`, `sha256 = 13d4f9fcd30a4862a0fde55022c8758b429e42a7c886250d002b8e1fa0d7b8c3`
  - `parts[1]` (attachment 1): `5` bytes (`255044462d` / `"%PDF-"`), `displayName = "Report.pdf"`, `mediaType = "application/pdf"`, `sha256 = 38523c087796e5d5dd1cf9bad1fb026781a838dd9dd2cf8af58b9f6502a46778`
  - `parts[2]` (attachment 2): `0` bytes, `displayName = "report.pdf"`, `mediaType = null`, `sha256 = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Canonical CBOR bytes (hex):**
  ```text
  8701697376632d616c706861687376632d626574616c6d73672d62696e2d3030303209838404f678186170706c69636174696f6e2f6f637465742d73747265616d582013d4f9fcd30a4862a0fde55022c8758b429e42a7c886250d002b8e1fa0d7b8c384056a5265706f72742e7064666f6170706c69636174696f6e2f706466582038523c087796e5d5dd1cf9bad1fb026781a838dd9dd2cf8af58b9f6502a4677884006a7265706f72742e706466f65820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8554c6d73672d6170702d64617461
  ```
- **Expected `DescriptorRef` (hex):**
  ```text
  998d423ad27abb8832bca9fb7744e5273f197af699c36afe86018578d18173ca
  ```

### Fixture 3 — 64-Bit Offset Beyond 32-Bit Unsigned Limit (`5 GiB = 5,368,709,120` Bytes)
- **Logical value:**
  ```json
  [1, "A", "B", "00000000-0000-4000-8000-000000000003", 5368709120, [[0, null, null, null], [5368709120, "dataset.tar", "application/x-tar", null]], h'']
  ```
- **Canonical CBOR bytes (hex):**
  ```text
  870161416142782430303030303030302d303030302d343030302d383030302d3030303030303030303030331b0000000140000000828400f6f6f6841b00000001400000006b646174617365742e746172716170706c69636174696f6e2f782d746172f640
  ```
- **Expected `DescriptorRef` (hex):**
  ```text
  92a2e5227d766373947365934dab3239ad8492a5c5c4a5cf36296221771f110c
  ```

---

## 4. Durable Acceptance, Conflict Policy & Lost-ACK Reconciliation

1. **At-Most-Once Durable Acceptance per `MessageKey`:**
   - A receiver records durable acceptance keyed by `MessageKey = (senderID, receiverID, messageID)`, storing `(DescriptorRef, AcceptedAtUTC, AckReceipt)` only **after** all declared part bytes and `UMAI-SIG-V2` are verified and durably committed (or recoverable from `.committing/`).
   - **Matching Retry / Lost `ACK` (Rule 5):** When an `OFFER` or duplicate delivery presents an already-accepted `MessageKey` with the **same `DescriptorRef`**, the receiver MUST NOT re-import the message and MUST return the durable acceptance result (`ACK`)—even if a downstream application consumer has already removed the delivered files from `inbox/`.
   - **Conflicting Binding (`409 Conflict`):** When an `OFFER` or delivery presents an already-accepted `MessageKey` with a **different `DescriptorRef`**, the receiver MUST report a conflict, MUST preserve the original acceptance record unmodified, and MUST NOT issue an `ACK` for the conflicting `DescriptorRef`.
   - **Verified Sender Retirement (Rule 6):** A sender MUST verify that an incoming `ACK` matches both the outbox message's `MessageKey` and its published `DescriptorRef` (plus a valid `UMAI-ACK-V2` receipt) before deleting the outbox snapshot. An `ACK` carrying a stale or conflicting `DescriptorRef` MUST NOT retire a different message snapshot.
2. **Separation of Technical Acceptance from Business Processing:**
   - `ACK` confirms durable technical custody at the receiving endpoint; it does not imply business workflow approval, indefinite content retention, or a statutory/legal delivery receipt. Receiver admission policy remains application-owned (refusals produce no `ACK`).

---

## 5. Reference Spool Version 2 File Layout (`pkg/umaispool`)

The reference filesystem spool enforces an explicit format marker and separates UMAI metadata from raw part bytes using server-generated storage filenames:

1. **Root Format Marker (`<dataDir>/format.json`):**
   - Contains `{"spool_format": 2}`.
   - Initialized **only** when `<dataDir>` does not exist or is completely empty.
   - If `<dataDir>` is non-empty and lacks `format.json` (such as a UMAI `0.1` spool directory or an unrelated directory) or declares an unsupported `spool_format`, both `NewStorage` and `Publish` (`cmd/umai-spool`) MUST stop before writing and return a format error.
2. **Message Directory Naming:**
   - Each message snapshot in `outbox/`, `.committing/`, and `inbox/` is stored under `m-<sha256("UMAI-SPOOL-KEY-V2\x00" || length_prefixed(senderID, receiverID, messageID))>/`.
3. **Inside Each Message Directory (`m-<hash>/`):**
   - `descriptor.cbor`: Exact canonical CBOR bytes of `descriptor` (including `descriptor.appData`).
   - `meta.json`: Spool-local operational metadata (`spool_format`, `descriptor_ref`, `created_at`, `accepted_at`, `signature`, `ack_receipt`).
   - `parts/part-0000.bin`: Exact raw bytes of the mandatory principal payload (`0` bytes when empty).
   - `parts/part-0001.bin` .. `parts/part-NNNN.bin`: Exact raw bytes of `parts[1..N]` in descriptor order, avoiding host filesystem case-sensitivity or Unicode normalization collisions while preserving exact display names in `descriptor.cbor`.
4. **Producer Ownership & Atomic Publication:**
   - External producers (`umaispool.Publish` and `cmd/umai-spool publish`) require an explicit payload source (`EmptyPayload()`, `BytesPayload(...)`, `ReaderPayload(...)`, `JSONPayload(...)`, or CLI `-payload` / `-payload-file` / `-empty-payload`), optional `AppData` (`-app-data-hex`), and mandatory Ed25519 signing keys, stage files inside `<dataDir>/prepare/`, `fsync` all part files, `descriptor.cbor`, `meta.json`, and parent directories, and atomically rename the completed directory into `<dataDir>/outbox/m-<hash>/`.

---

## 6. Inner UMAI Stream Framing, Carriage Gates, Receiver Admission & Stable Outcomes

All UMAI peer-to-peer operations travel over an authenticated, ordered bidirectional byte stream (mTLS 1.3 in production deployments). Application framing is strictly length-delimited and independent of underlying TLS record or read boundaries.

### 6.1 Outer Frame Envelope
Every UMAI frame begins with a fixed 5-byte binary prefix:

```text
+-----------------+---------------------------+-------------------------+
| frame_type : u8 | header_len : u32 big-end  | header_cbor_bytes (...) |
+-----------------+---------------------------+-------------------------+
```

- `frame_type`: 1-byte operation discriminator (`0x01`..`0x07`). Unknown codes MUST fail closed and terminate the stream.
- `header_len`: 4-byte unsigned big-endian byte length of `header_cbor_bytes`.
  - For control frames (`0x01`..`0x04`, `0x06`, `0x07`), `1 <= header_len <= 65,536` (`MaxControlFrameBytes = 64 KiB`).
  - For `CHUNK` frames (`0x05`), `1 <= header_len <= 256` (`MaxChunkHeaderBytes = 256` bytes), followed immediately on the stream by exactly `chunkByteLen` raw content bytes.
  - Endpoints MUST check `header_len` against the frame ceiling **before** allocating a header buffer, and MUST validate `(attemptID, descriptorRef, chunkIndex, chunkByteLen)` against the admitted range **before** reading the raw `CHUNK` body.

### 6.2 Inner Frame Types & Deterministic CBOR Headers

All frame headers use RFC 8949 §4.2.1 Core Deterministic CBOR with exact array arities and zero trailing bytes:

| Code | Name | CBOR Header Tuple | Field Rules |
|---|---|---|---|
| `0x01` | `HELLO` | `[2, profileID, endpointID, appData, maxMessageBytes, maxChunkBytes, maxChunksPerMessage, maxInFlightChunks]` | Wire version `2`; `profileID = "umai-mtls-1"`; `endpointID` (`1..256` UTF-8 bytes); `appData` (`0..256` byte `bstr`, length checked before allocation); positive `uint64` transfer budgets (`<= 2^53 - 1`). Stream fails closed if version `!= 2`, profile unsupported, or peer identity mismatches provisioning / TLS leaf SAN. |
| `0x02` | `OFFER` | `[pageIndex, hasMore, descriptors]` | `pageIndex` (`uint64`); `hasMore` (`bool` `0xf4`/`0xf5`); `descriptors` (`0..64` raw canonical descriptor `bstr` items, where `0` is valid only when `pageIndex == 0 && !hasMore`; total frame header `<= 64 KiB`). |
| `0x03` | `GET` | `[descriptorRef, attemptID, admittedChunkBytes, startChunkIdx, chunkCount]` | `descriptorRef` (`32`-byte `bstr`); `attemptID` (`16`-byte `bstr`); `admittedChunkBytes` (`C >= 1`); `startChunkIdx` (`uint64`); `chunkCount` (`0` when `L == 0`, else `>= 1` within `[0, N)`). |
| `0x04` | `PUT` | `[descriptorRef, attemptID, totalChunks, objectSigOrNull]` | Confirms solicited `(descriptorRef, attemptID)` and total message chunks `N`. `objectSigOrNull` is `null` (`0xf6`) or raw object signature `bstr` (`1..512` bytes; `64` bytes for `UMAI-SIG-V2`). When `L == 0` (`N == 0`), `PUT` completes delivery with zero `CHUNK` frames. |
| `0x05` | `CHUNK` | `[descriptorRef, attemptID, chunkIndex, chunkByteLen]` + `raw bytes` | `0 <= chunkIndex < N`; `chunkByteLen == min(C, L - chunkIndex * C)`. Followed immediately by `chunkByteLen` raw bytes streamed from/into `[chunkIndex * C, chunkIndex * C + chunkByteLen)`. |
| `0x06` | `ACK` | `[senderID, receiverID, messageID, descriptorRef, receiptOrNull]` | Confirms durable technical acceptance of `(MessageKey, descriptorRef)`. `receiptOrNull` is `null` (`0xf6`) or raw receipt `bstr` (`1..512` bytes; `64` bytes for `UMAI-ACK-V2`). |
| `0x07` | `REFUSE` | `[senderID, receiverID, messageID, descriptorRef, attemptIDOrNull, outcomeCode, retryClass, retryAfterSecondsOrNull, limitNameOrNull, permittedValOrNull]` | Reports a typed refusal or attempt termination. `attemptIDOrNull` is `null` or `16`-byte `bstr`; `retryClass` is `1` (`NEVER`), `2` (`OTHER_SESSION`), or `3` (`AFTER`); `retryAfterSecondsOrNull` is `uint64` in `1..86400` iff `retryClass == 3`, and `null` (`0xf6`) otherwise; `limitNameOrNull` is `null` or ASCII token (`<= 64` bytes); `permittedValOrNull` is `null` or `uint64`. |

### 6.3 Admission Math & Chunk Range Calculation
Given a candidate descriptor with `L = totalContentBytes` (`0 <= L <= 2^53 - 1`), sender limits `(M_S, C_S, K_S)`, and receiver limits `(M_R, C_R, K_R)`:

1. **Logical Message Limit (`max_message_bytes`):** Let $M = \min(M_S, M_R)$. Require $L \le M$.
2. **Working Chunk Size (`C`):** Let $C = \min(C_S, C_R)$, requiring $C \ge 1$.
3. **Required Chunk Count (`N`) & Cap (`max_chunks_per_message`):**
   - If $L = 0$, $N = 0$.
   - If $L > 0$, $N = 1 + \lfloor (L - 1) / C \rfloor$.
   - Let $K = \min(K_S, K_R)$ ($K \ge 1$). Require $N \le K$. (Note: when $K = 1$, any non-empty message with $L \le C$ requires $N = 1$ and is admitted; $L = C + 1$ requires $N = 2$ and MUST be refused prior to body transfer.)
4. **Exact Range Mapping:** For chunk index $i$ ($0 \le i < N$), its byte offset in `principal || attachment_0 || ...` is $\text{offset} = i \times C$ and its exact byte length is $\min(C, L - i \times C)$ (using checked 64-bit arithmetic prior to indexing).

### 6.4 Optional Carriage Gates, Retry Classes & Sender-Only Session Timers

Any authenticated session between endpoints A and B MAY carry any message for `(A, B)`, subject only to two optional application carriage gates (`nil` means `Carry`):

- **Validated Offer Summary (`OfferFacts`):**
  - `Key`: `MessageKey{SenderID, ReceiverID, MessageID}`
  - `Ref`: `[32]byte` (`DescriptorRef`)
  - `TotalBytes`: `uint64` (`totalContentBytes`)
  - `Parts`: `int` (`len(parts)`)
- **Sender Gate (`OfferPolicy`):** Invoked before each candidate message is included in an `OFFER` frame, receiving `(localPrincipalSnapshot, peerHelloAppData, offerFacts, descriptor.appData)` and returning an `OfferDecision`:
  - `Carry`: Include the descriptor in `OFFER`.
  - `NotThisSession`: Skip for the remainder of this live session; other or later sessions MAY carry it.
  - `RetryAfter(d)`: Skip now; arm this session's sender timer (`1 s <= d <= 86,400 s`, clamped) and re-consult `OfferPolicy` before offering once `d` has elapsed.
- **Receiver Gate (`AdmissionPolicy`):** Invoked on each offered descriptor (after checking whether `(MessageKey, DescriptorRef)` is already durably accepted) before issuing `GET`, receiving `(localPrincipalSnapshot, peerHelloAppData, offerFacts, descriptor.appData)` and returning an `AdmissionDecision`:
  - `Carry`: Proceed to resource-limit admission and `GET`.
  - `NotThisSession`: Emit `REFUSE` with `outcomeCode = POLICY_REFUSED (2)`, `retryClass = OTHER_SESSION (2)`, `retryAfterSecondsOrNull = null`.
  - `RetryAfter(d)`: Emit `REFUSE` with `outcomeCode = POLICY_REFUSED (2)`, `retryClass = AFTER (3)`, `retryAfterSecondsOrNull = clamp(ceil(d), 1, 86400)`. The receiver keeps no per-message timer state.
  - `Refuse(code)`: Permanent refusal (`retryClass = NEVER (1)`, `retryAfterSecondsOrNull = null`). Only the receiver can emit a permanent protocol refusal.
- **Timer Ownership & Re-Evaluation Invariants:**
  - Only the sender keeps deferral timers: at most **one** in-memory timer per live session, armed to the earliest pending `RetryAfter` deadline across both local `OfferRetryAfter` decisions and received `REFUSE{AFTER, d}` frames. Timers are never persisted across sessions; a new session starts clean.
  - When a deadline passes, the message becomes eligible again on that live session: the sender MUST consult `OfferPolicy` again before sending `OFFER`, and if re-offered, the receiver's `AdmissionPolicy` decides afresh.

### 6.5 Stable Refusal & Recovery Outcome Codes

| `outcomeCode` | Name | Default `retryClass` (`retryAfterSeconds`) | Meaning |
|---|---|---|---|
| `1` | `PROFILE_REFUSED` | `1` (`NEVER`, `null`) | Unsupported or disallowed profile/capability. |
| `2` | `POLICY_REFUSED` | `1` (`NEVER`, `null`), `2` (`OTHER_SESSION`, `null`), or `3` (`AFTER`, `1..86400`) | Receiver application `AdmissionPolicy` declined or deferred the descriptor. |
| `3` | `LIMIT_EXCEEDED` | `1` (`NEVER`, `null`) | Exceeds `max_message_bytes`, `max_part_bytes`, `max_chunk_bytes`, or `max_chunks_per_message` (reported in `limitNameOrNull` / `permittedValOrNull`). |
| `4` | `QUOTA_UNAVAILABLE` | `3` (`AFTER`, `5`) | Active attempt count, single-owner busy lease, or transient staging byte budget (`max_staging_bytes`) is temporarily full; live session automatically retries after `5 s`. |
| `5` | `INVALID_DATA` | `1` (`NEVER`, `null`) | Invalid descriptor/signature, range length mismatch, or SHA-256 part digest mismatch. |
| `6` | `CONFLICT` | `1` (`NEVER`, `null`) | `MessageKey` already accepted with a different `DescriptorRef`, or conflicting chunk bytes delivered for an occupied range. |
| `7` | `ATTEMPT_EXPIRED` | `3` (`AFTER`, `5`) | Uncommitted attempt expired; private staging released for a fresh attempt. |
| `8` | `STORAGE_FAILURE` | `3` (`AFTER`, `5`) | Storage I/O failure prior to commit; message remains unaccepted. |
| `9` | `ACCEPTANCE_UNKNOWN` | `3` (`AFTER`, `5`) | Durability commit entered an unresolved state; outcome MUST be reconciled from durable state before deleting staging or retiring the sender's copy. |

### 6.6 Normative Inner-Wire Fixtures
Machine-readable wire frame and admission vectors are published in `testdata/fixtures/framing_and_admission_v2.json`, covering `HELLO` (both empty and populated `appData`), `OFFER`, `GET`, `PUT` (`0400000036845820a5401b13...00f6`), `CHUNK`, `ACK`, and `REFUSE` (`NEVER`, `OTHER_SESSION`, and `AFTER`).

---

## 7. Protected Browser Relay (`version: 2`), `FRAME_CREDIT`, and mTLS 1.3 Binding

Two backend UMAI endpoints without a direct network route exchange the inner stream of Section 6 over a live, mutually authenticated **TLS 1.3** tunnel carried across two authenticated browser contexts connected by a `MessageChannel` / `MessagePort`.

### 7.1 Deterministic TLS 1.3 Roles & Mutual Peer Verification (`umai-mtls-1`)
1. **Deterministic Role Assignment:**
   - The **host** browser context's backend (`role = "host"`) MUST initiate the inner TLS connection (`tls.Client`).
   - The **embedded** (`<iframe>`) or **companion** (`window.open` / `window.opener`) browser context's backend (`role = "embedded"`) MUST accept the inner TLS connection (`tls.Server`).
   - Once the mTLS 1.3 handshake and `HELLO` frame exchange complete, **either** backend MAY send the first `OFFER` and UMAI messages in both directions simultaneously.
2. **TLS 1.3 Parameters:**
   - Protocol version MUST be **TLS 1.3** (`0x0304`) exclusively; TLS 1.2 and earlier MUST be rejected.
   - **0-RTT / Early Data** and **TLS session tickets** MUST be disabled in both directions so replayed outer relay frames can never replay UMAI operations.
   - ALPN protocol identifier MUST be `"umai-mtls-1"`.
   - Mutual X.509 authentication is mandatory (`RequireAndVerifyClientCert` on the TLS server; root CA + leaf verification on both peers). Interoperability fixtures (`testdata/fixtures/tls_p256_v2.json`) use **ECDSA P-256** (`secp256r1`) keys with SHA-256 signatures.
3. **Peer Endpoint Identity Binding:**
   - For a logical endpoint identity `E`, its canonical SAN URI is `E` itself when `E` starts with `https://` or `urn:`, and `urn:umai:endpoint:<E>` otherwise.
   - Both TLS peers MUST verify during the TLS handshake that the peer leaf certificate chains to a configured trusted CA for that peer, is valid at current UTC time, is not revoked, and carries the expected SAN URI for the provisioned peer identity, and MUST verify that `HELLO.endpointID` matches that authenticated SAN identity. Handshake or `HELLO` mismatch MUST terminate the path before any `OFFER` bytes are sent or processed.

### 7.2 Cross-Origin Browser Bootstrap & `FRAME_CREDIT` Flow Control (`js/umai.js`)
All browser control and port messages carry `protocol: "UMAI"` and `version: 2`:

1. **Window Bootstrap (`window.postMessage`):**
   - Both contexts MUST reject wildcard (`"*"`), `"null"`, or non-HTTP(S) origins, and MUST check both `event.origin === expectedPeerOrigin` and `event.source === expectedPeerWindow` (`iframe.contentWindow`, explicit `peerWindow`, `window.parent`, or `window.opener`).
   - Embedded/companion context posts `{ protocol: "UMAI", version: 2, type: "READY", nonce }`.
   - Host context allocates a fresh `MessageChannel` and monotonic integer `generation`, posting `{ protocol: "UMAI", version: 2, type: "INIT", generation, nonce }` with transferable `[channel.port2]`.
   - Embedded/companion context binds `port2` and replies on the port with `{ protocol: "UMAI", version: 2, type: "INIT_ACK", generation, maxFrameBytes }`.
   - After each browser context opens its local backend relay path (`POST /relay/open`) and learns its backend's `max_frame_bytes`, it computes `localMaxFrameBytes = min(browserMaxFrameBytes, backendMaxFrameBytes)` and posts `{ protocol: "UMAI", version: 2, type: "PATH_LIMIT", generation, maxFrameBytes: localMaxFrameBytes }` on the port. Neither side starts outbound reads (`GET /relay/{path_id}/read?max_bytes=...`) until it has learned both its own backend's limit and the peer's `PATH_LIMIT`, clamping outgoing frames to `min(localMaxFrameBytes, peerMaxFrameBytes)` so every transferred `RELAY_FRAME` fits the receiving backend's limit in each direction.
2. **Independent Per-Direction `FRAME_CREDIT` on `MessagePort`:**
   - Each browser context maintains **1** initial frame credit in its outbound relay direction (`outboundCredit = 1`) and tracks monotonic sequence numbers `outSeq = 1, 2, ...` and `expectedInSeq = 1, 2, ...` bound to `generation`.
   - **Outbound (`own backend -> MessagePort`):** Only while `outboundCredit === 1` may the browser read the next bounded slice (`1..maxRelayFrameBytes`, default `2,097,152` bytes / `2 MiB`) of encrypted TLS bytes from its own backend. On receiving bytes, it sets `outboundCredit = 0` and transfers the `ArrayBuffer` zero-copy on the port:
     `{ protocol: "UMAI", version: 2, type: "RELAY_FRAME", generation, seq: outSeq, data: arrayBuffer }`.
     It MUST NOT pull the next backend slice in that direction until it receives matching `FRAME_CREDIT`.
   - **Inbound (`MessagePort -> own backend`):** Completely independent of `outboundCredit` (allowing both directions to progress concurrently during the TLS 1.3 handshake and bidirectional transfers). Upon receiving `RELAY_FRAME`, the browser checks `generation`, `!inboundBusy`, `seq === expectedInSeq`, `data instanceof ArrayBuffer`, and `1 <= data.byteLength <= maxRelayFrameBytes`, then writes `data` sequentially to its own backend.
   - **Releasing Credit:** Once the receiving browser's own backend confirms (`HTTP 200`) that those bytes have been accepted into its bounded TLS input buffer, the browser posts:
     `{ protocol: "UMAI", version: 2, type: "FRAME_CREDIT", generation, ackSeq: seq }`.
     Note: `FRAME_CREDIT` releases browser relay buffer capacity only; UMAI message `ACK` (`0x06`) remains an authenticated backend-to-backend assertion inside mTLS after durable sink commit.
   - **Clean Path Close vs. Ambiguous Write:** If `/read` or `/write` returns `410 Gone` (`{ closed: true }`, such as when the backend closes the path cleanly after `HelloAppData` changes), the browser closes the current `generation` without reporting a user-visible error and reconnects cleanly under a fresh `generation`. If a backend write fails with a network/HTTP error or sequence/size violation, the browser sends `PATH_CLOSE`, closes its local backend path, discards buffered relay state, and reconnects under a fresh `generation` without ever replaying TLS bytes.

### 7.3 Same-Origin HTTP(S) Byte-Stream Mapping (`js/umai-spool.js` & `pkg/umaispool`)
The reference browser-to-own-backend adapter uses ordinary same-origin HTTP(S) requests (no WebSocket requirement) with `credentials: "include"`, `redirect: "error"`, and `X-UMAI-CSRF: 1` on **all** `/relay/*` requests (including `GET /relay/{path_id}/read` so cross-site simple GET requests cannot drain an active stream):

| Route (under `<prefix>`) | Method | Purpose & Semantics |
|---|---|---|
| `/relay/open` | `POST` | Authenticates caller (`OpRelay`), snapshots `(Principal.Context, Principal.HelloAppData)`, resolves TLS role (`"host"` or `"embedded"`), enforces `MaxPathsPerSubject` & `MaxActivePaths`, starts one backend mTLS + `Endpoint` stream instance, and returns `{ path_id, role, max_frame_bytes, poll_timeout_ms }`. |
| `/relay/{path_id}/read` | `GET` | Requires `X-UMAI-CSRF: 1`, re-verifies `Authorizer`, long-polls up to `poll_timeout_ms` for outbound TLS bytes: returns `200 OK` (`application/octet-stream`, `1..max_frame_bytes` bytes) immediately when available, `204 No Content` on normal idle timeout (browser renews while open), or `410 Gone` when the stream has closed. **Never triggers an outbox filesystem scan.** |
| `/relay/{path_id}/write` | `POST` | Re-verifies `Authorizer`, single in-flight write, and `X-UMAI-Seq` (`1, 2, ...`) *before* reading the request body, enforces `max_frame_bytes`, copies raw TLS bytes into the path's bounded input buffer (`<= 4 MiB` default), and returns `200 OK` (`{"accepted_seq": seq}`). Sequence mismatch, concurrent write, or overflow closes the path (`409`/`410`). |
| `/relay/{path_id}/wake` | `POST` | Optional authenticated hint after local UI message creation to wake active sender sessions. |
| `/relay/{path_id}/close` | `POST` | Verifies owner and idempotently closes `path_id` and its mTLS instance (browser sends best-effort `keepalive: true` on `pagehide`). |

### 7.4 Relay Principal Snapshot, `HelloAppData` Determinism & HTTP Spool Route Authorization
1. **Session `Principal` Snapshot (`Context` & `HelloAppData`):**
   - On `/relay/open`, `Authorizer(r, OpRelay)` returns a `Principal` containing `Subject`, optional `SessionKey`, `Context any` (local backend session context—never serialized, logged, or transmitted by UMAI), and `HelloAppData []byte` (`0..256` bytes sent in this side's `HELLO`).
   - The relay snapshots `Principal` when opening `path_id`; `OfferPolicy` and `AdmissionPolicy` always receive this immutable snapshot for the lifetime of that session.
   - On every subsequent `/read`, `/write`, `/wake`, and `/close` request, `lookupOwnedRelayPath` re-invokes `Authorizer(r, OpRelay)`: if the principal's `Subject` or `HelloAppData` differs from the path's snapshot, the backend closes the path cleanly (`410 Gone`) so the browser reopens a fresh path and exchanges a new `HELLO`. `HelloAppData` MUST therefore be deterministic for a given application session, or paths will close repeatedly.
   - Logout (`Handler.RevokeSession(sessionKey)`) or `ErrUnauthorized` immediately closes owned paths.
2. **HTTP Spool Read Routes Governed Strictly by `Authorizer` Operations:**
   - Plaintext HTTP spool read routes (`GET /outbox` → `OpOutboxList`, `GET /outbox/{id}*` → `OpOutboxRead`, `GET /inbox*` → `OpInboxRead`) are governed **exclusively** by `Authorizer(r, op)` (plus `Principal.RelayOnly`, which rejects all non-`OpRelay` routes with `403 Forbidden`), with no fallback to relay or carriage policies.
3. **Backend-Owned Outbox Discovery & Idle Reaping:**
   - Each spool runs **at most one** shared configurable periodic scan across all active relay paths (plus optional in-process wakeup on `CreateOutbox`), and reaps abandoned relay paths after `IdleTimeout`.

---

## 8. Multi-Chunk Scheduling, Single-Owner Attempts, Resume & 64-Bit Range Addressing

The exact same inner framing (`GET`, `PUT`, `CHUNK`, `ACK`, `REFUSE`) scales from 0-chunk and 1-chunk transfers to multi-chunk and multi-gigabyte messages (`L <= 2^53 - 1`, including offsets `>= 2^32`).

### 8.1 Single-Owner Attempts, Windowed Range Grants & Idle Eviction
1. **Exclusive Single-Owner Model:**
   - At most one live session owns a given uncommitted `(MessageKey, DescriptorRef)` attempt at any instant. If another healthy session offers the same message while the current owner is making active progress, the receiver replies `REFUSE(QUOTA_UNAVAILABLE, AFTER, 5)` rather than splitting chunks across concurrent tabs.
   - After `HELLO`, let $W = \min(\text{maxInFlightChunks}_S, \text{maxInFlightChunks}_R)$ ($W \ge 1$). Ordered sinks (`RequiresOrderedRanges == true`) force $W = 1$ in ascending chunk order (`0, 1, ..., N-1`).
2. **Progress-Tracked Idle Eviction & `AttemptTTL`:**
   - Every active attempt tracks monotonic `lastActivity`, refreshed continuously as chunk bytes stream in (so healthy slow writers are never evicted).
   - If an owner stalls with no byte progress for `OwnerIdleTimeout` (default `30 s`), ownership is revoked (and a replacement session MAY evict the stalled owner and resume from the first uncompleted chunk). A late chunk arriving from an evicted owner MUST fail closed (`ErrWireProtocol`) without touching `SinkAttempt`.
   - Each paused uncommitted attempt expires after `AttemptTTL` (default `5 min`), aborting its `SinkAttempt` and releasing `.staging/` quota.
3. **Idempotent `PUT` Confirmation:**
   - Each `GET` fulfillment sends `PUT(descriptorRef, attemptID, totalChunks, objectSig)` followed by the solicited `CHUNK` frames. Receivers MUST verify the mandatory `UMAI-SIG-V2` signature on the first `PUT` before accepting chunks and MUST fail closed on any conflicting repeated `PUT`.

### 8.2 Connection Interruption, Single-Chunk Resume & Backend Restart
1. **Mid-Chunk Path Drop & Sequential Resume:**
   - A `CHUNK` range is marked complete in the coordinator's compact progress bitset **only** after all `expectedLen` bytes of that chunk are written into private staging.
   - If a live browser tab or mTLS connection drops partway through chunk $i$, the coordinator immediately releases ownership while preserving all previously verified chunks of `attemptID` up to `AttemptTTL`.
   - When a replacement connection for the same `(MessageKey, DescriptorRef)` connects (with `maxChunkBytes >= C`), the coordinator resumes `attemptID` and issues `GET` starting from the first missing chunk $i$.
2. **Duplicate Chunks & Single Finalizer:**
   - Identical duplicate chunk bytes contribute at most once; conflicting bytes at an already-verified range fail closed with `CONFLICT` (`6`).
   - `SinkAttempt.Commit()` executes at most once per attempt; re-offers arriving while `Commit()` is in flight attach as observers and receive the identical terminal `ACK`.
3. **Backend Process Restart:**
   - On backend process restart, the store replays `accepted.ndjson` (safely truncating any torn trailing line), resolves pending `.committing/` commits (verifying existing inbox copies before deleting `.committing/`), and discards uncommitted `.staging/` directories; reconnecting peers reconcile committed messages via repeat `ACK` or restart uncommitted transfers cleanly under a fresh `attemptID`.

### 8.3 64-Bit Multi-Chunk Fixtures
Normative 64-bit (`5 GiB > 2^32`) descriptor and multi-chunk range vectors are published in `testdata/fixtures/multichunk_and_64bit_v2.json`.

### 8.4 Truncated Frames, Unknown Codes & State-Transition Violations
1. **Truncated Frames & Premature EOF:** Any stream closure before reading all `5` prefix bytes, all `header_len` CBOR header bytes, or all `chunkByteLen` raw body bytes of an in-flight `CHUNK` MUST be treated as an incomplete transport drop. The receiver MUST NOT mark the interrupted `chunkIndex` complete and MUST release its active work lease without committing.
2. **Unknown Frame Codes or Out-of-Order Greeting:** Any frame arriving prior to a valid `HELLO` (`0x01`), a second `HELLO` on the same stream, an unknown `frame_type` (`0x00` or `>= 0x08`), non-canonical CBOR encoding, or trailing header bytes MUST fail closed immediately and terminate the stream.
3. **Unsolicited `PUT` or `CHUNK`:** A receiver MUST reject and close the stream if a peer sends `PUT` or `CHUNK` for an unknown, expired, or unleased `(attemptID, chunkIndex)` or declares a `chunkByteLen` that differs from $\min(C, L - \text{chunkIndex} \times C)$.

---

## 9. Mandatory Standalone Object Signatures & Signed Receipts (`UMAI-SIG-V2` / `UMAI-ACK-V2`)

While mTLS 1.3 (`umai-mtls-1`) authenticates live peer endpoints in transit, every UMAI 0.2 message and durable acceptance receipt MUST also carry **Ed25519** ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html)) signatures bound to `DescriptorRef` (kept separate from the ECDSA P-256 mTLS transport keys).

### 9.1 Standalone Object Signature (`UMAI-SIG-V2`)
1. **Mandatory Part Digests:** Every published descriptor MUST carry a non-null 32-byte `sha256` digest on **every** entry in `descriptor.parts` (`parts[0..m]`). Signing or verifying a descriptor with any `null` part digest MUST fail closed (`INVALID_DATA`). Because `DescriptorRef` commits to the canonical CBOR descriptor (including `senderID`, `receiverID`, `messageID`, `totalContentBytes`, part order, display names, media types, every part's SHA-256 digest, and `descriptor.appData`), signing `DescriptorRef` authenticates the entire message metadata, `descriptor.appData`, and all part bytes without re-buffering content in memory.
2. **Exact Signed Byte Sequence (`44` bytes):**
   ```text
   sig_input = "UMAI-SIG-V2" || 0x00 || DescriptorRef
   signature = Ed25519.Sign(sender_private_key, sig_input)   // 64 raw bytes
   ```
3. **Wire & Spool Encoding:**
   - On the inner UMAI wire (`PUT` frame field `objectSigOrNull`), the signature is carried as a 64-byte CBOR byte string (`0x58 0x40 <64 raw bytes>`).
   - In spool metadata (`meta.json`), it is stored as 128 lowercase hexadecimal ASCII characters.
4. **Verification Rule:** The receiver MUST verify `Ed25519.Verify(peer_public_key, sig_input, signature)` against its configured peer verification key set AND confirm `descriptor.senderID == expectedPeerIdentity` and `descriptor.receiverID == localIdentity` **before** committing the attempt. Missing verifier configuration MUST fail closed.

### 9.2 Standalone Acceptance Receipt (`UMAI-ACK-V2`)
1. **Direct Binding to `DescriptorRef`:** UMAI `0.2` binds durable receiver acceptance directly to the 32-byte `DescriptorRef`.
2. **Exact Signed Byte Sequence (`44` bytes):**
   ```text
   ack_input = "UMAI-ACK-V2" || 0x00 || DescriptorRef
   receipt   = Ed25519.Sign(receiver_private_key, ack_input) // 64 raw bytes
   ```
3. **Wire, Persistence & Key Rotation:**
   - On the inner UMAI wire (`ACK` frame field `receiptOrNull`), `receipt` is carried as a 64-byte CBOR byte string (`0x58 0x40 <64 raw bytes>`).
   - A receiver MUST persist `receipt` in its durable acceptance ledger (`accepted.ndjson`) so lost-`ACK` reconciliations return the original signed receipt even after inbox content deletion.
   - During Ed25519 key rotation, endpoints verify incoming signatures and historical receipts against an ordered verification set `[activePeerPublicKey, ...additionalPeerPublicKeys]` while signing new outbound descriptors and receipts with the active private key.

### 9.3 Normative Ed25519 Signature & Receipt Vectors
Machine-readable RFC 8032 vectors over Section 3 Fixture 2 (`DescriptorRef = 998d423ad27abb8832bca9fb7744e5273f197af699c36afe86018578d18173ca`) are published in `testdata/fixtures/signatures_ed25519_v2.json`:
- `sender_ed25519_public_hex`: `fa7598dcb1009b162d004dde6f2c8d7f2c70a8f3e0bc293b470df236fd8382f4`
- `object_signature_hex`: `0104107c327a8040a7e0c1d3bce4183c814c62c3d81ccd7c429ad50b3df67ea6a3c243a6ca308b3cc0005b680fdeca312b57818e1bc19780810b85ef486f4e05`
- `receiver_ed25519_public_hex`: `de58313da113b3c880f2fc0cc662694256d743c64b37f68c030bf1daa860fd39`
- `ack_receipt_hex`: `4bf6af10362a61895495f83a521c2bf1bde041b728932bb8cacd6e893ac59721bbe2987b8a3a042e002aea451d67858ddfbe20aea66c6f9390345fec52d1610f`

---

## 10. Unified Configuration, Bounds, Limits & Timeouts Reference

### 10.1 Mandatory Protocol Parsing & Structural Bounds (Non-Negotiable)

| Parameter | Unit | Normative Bound | Enforcement Point |
|---|---|---|---|
| `MaxSafeContentBytes` | Logical content bytes (`L`) | `9,007,199,254,740,991` (`2^53 - 1`) | Descriptor decode & admission |
| `MaxDescriptorBytes` | Canonical CBOR bytes | `65,536` (`64 KiB`) | Pre-decode length check |
| `MaxAppDataBytes` | Raw opaque bytes | `256` | Pre-allocation check in `HELLO` & descriptor |
| `MaxPartsPerMessage` | Part entries (`1 + attachments`) | `51` (`1` principal + `0..50` attachments) | Descriptor decode & producer |
| `MaxIdentityBytes` | UTF-8 bytes | `256` | `HELLO`, descriptor, `ACK`, `REFUSE` |
| `MaxMessageIDBytes` | Restricted ASCII bytes | `128` | Descriptor, `ACK`, `REFUSE` |
| `MaxPartNameBytes` | UTF-8 bytes | `255` | Descriptor & producer |
| `MaxMediaTypeLen` | Lowercase ASCII bytes | `127` | Descriptor & producer |
| `MaxControlFrameBytes` | CBOR header bytes | `65,536` (`64 KiB`) | Pre-allocation check in `ReadFrameHeader` |
| `MaxChunkHeaderBytes` | CBOR header bytes | `256` | Pre-allocation check in `ReadFrameHeader` |
| `MaxOfferPageCount` | Descriptors per `OFFER` | `64` | `OFFER` encode/decode |
| `MaxOfferPageBytes` | Packed descriptor bytes | `49,152` (`48 KiB`) | Sender `OFFER` pagination |
| `MaxSignatureWireBytes` | Raw signature/receipt bytes | `512` (`64` for Ed25519) | `PUT` & `ACK` decode |
| `MaxLimitNameBytes` | ASCII bytes | `64` | `REFUSE` encode/decode |
| `MaxRetryAfterSeconds` | Seconds | `86,400` (`24 h`, min `1 s`) | `REFUSE` encode/decode & gate clamping |
| `MaxRelayFrameBytesCap` | Outer TLS ciphertext bytes | `8,388,608` (`8 MiB`) | Browser `MessagePort` & HTTP `/relay/*/write` |

### 10.2 Configurable Endpoint Limits, Attempt Selection & Timeouts

| Parameter | Unit | Owner | Reference Default | Attempt Selection / Behaviour |
|---|---|---|---|---|
| `maxMessageBytes` | Logical content bytes (`L`) | Both endpoints | `50 MiB` (`52,428,800` B) | $M = \min(M_S, M_R)$; refuses with `LIMIT_EXCEEDED` (`max_message_bytes`) before body transfer if $L > M$. |
| `maxChunkBytes` | Logical chunk bytes (`C`) | Both endpoints | `4 MiB` (`4,194,304` B) | $C = \min(C_S, C_R)$ ($C \ge 1$). |
| `maxChunksPerMessage` | Chunk count (`N`) | Both endpoints | `16` (`1` for single-chunk profile) | $K = \min(K_S, K_R)$; refuses with `LIMIT_EXCEEDED` (`max_chunks_per_message`) before body transfer if $N > K$. |
| `maxInFlightChunks` | Chunks per live connection (`W`) | Both endpoints + sink | `1` (`4` in bulk profile) | $W = \min(W_S, W_R)$, clamped to `1` if `SinkCapabilities.RequiresOrderedRanges == true`. |
| `maxActiveAttempts` | Uncommitted receiver attempts | Receiver sink | `16` | Refuses with `QUOTA_UNAVAILABLE` (`AFTER`, `5 s`) when full. |
| `maxStagingBytes` | Reserved uncommitted content bytes | Receiver sink | `256 MiB` (`268,435,456` B) | Refuses with `QUOTA_UNAVAILABLE` (`AFTER`, `5 s`) when exceeded. |
| `maxRelayFrameBytes` | Outer TLS ciphertext bytes | Browser + own HTTP relay | `2 MiB` (`2,097,152` B) | Independent of `C`; `1` outstanding frame per direction (`FRAME_CREDIT = 1`). |
| `maxBufferedBytesPerDir` | Per-path backend TLS queue bytes | Own HTTP relay | `4 MiB` (`4,194,304` B) | Bounds in-memory TLS ciphertext per relay direction; overflow closes path (`410`). |
| `maxActivePaths` | Concurrent live relay paths | Own HTTP relay | `64` (`8` per subject) | Rejects excess `/relay/open` requests (`503`) without disturbing active paths; reaps idle paths after `IdleTimeout`. |
| `ownerIdleTimeout` | Monotonic duration | Receiver coordinator | `30 s` | Stalled single-owner attempt becomes evictable for replacement resume after idle timeout (refreshed on byte progress). |
| `attemptTTL` | Monotonic idle duration | Receiver coordinator | `5 min` | Uncommitted idle attempt aborts and releases `.staging/` quota after expiry. |
| `relayPollTimeout` | Monotonic duration | Own HTTP relay | `15 s` | `GET /relay/{id}/read` returns `204 No Content` on idle timeout; browser renews while open. |
| `outboxScanInterval` | Monotonic duration | Sender spool manager | `1 s` | Single shared outbox scan schedule across all active relay paths. |

### 10.3 Operational Logging Hygiene
Implementations MUST NOT write raw principal bytes, attachment content, `HELLO.appData`, `descriptor.appData`, `Principal.Context`, private keys, session tokens, or raw `UMAI-ACK-V2` / `UMAI-SIG-V2` byte values to operational logs or browser error messages. Diagnostic logs SHOULD record only `MessageKey`, `DescriptorRef` (hex), `attemptID` (hex), `OutcomeCode`, `RetryClass`, and numeric byte/chunk counters.

---

## 11. Experimental Stability Status, Conformance, Changelog & Extension Policy

### 11.1 Experimental Status & Gate to Stable Draft
UMAI `0.2` is published as an **Experimental Draft**. Two deployed instances of the same Go reference implementation establish *integration*, not *standard interoperability*. UMAI `0.2` will remain labelled **Experimental** until at least one independent non-Go endpoint implemented strictly from `SPEC.md` and `testdata/fixtures/` completes bidirectional interoperability testing (including mTLS 1.3 role reversal, limit refusals, mid-chunk interruption, and post-deletion lost-`ACK` recovery) with any discovered specification ambiguities resolved in errata.

### 11.2 Portable Conformance Corpus & Runner
Third-party implementers validate wire compliance using `testdata/fixtures/` and `cmd/umai-conformance`:
1. `testdata/fixtures/descriptor_v1.json`: Positive and negative Core Deterministic CBOR descriptors (empty principal, non-UTF-8 binary principal, `0`/`256`/`257`-byte `appData` bounds, case-distinct attachments, `5 GiB` 64-bit lengths, non-canonical rejections).
2. `testdata/fixtures/framing_and_admission_v2.json`: Exact outer+inner wire bytes for `HELLO`, `OFFER`, `GET`, `PUT`, `CHUNK`, `ACK`, and `REFUSE` (`NEVER`, `OTHER_SESSION`, `AFTER`), plus pre-body `AdmitTransfer` boundary vectors.
3. `testdata/fixtures/tls_p256_v2.json`: Public ECDSA P-256 Root CA, `urn:umai:endpoint:<id>` leaf certificates, untrusted rogue CA, mismatched SAN URI intruder, and revoked serial vectors.
4. `testdata/fixtures/multichunk_and_64bit_v2.json`: Multi-chunk `5 GiB` descriptor, `GET` window at the `4 GiB` (`2^32`) boundary, and 64-bit `CHUNK` range mappings.
5. `testdata/fixtures/signatures_ed25519_v2.json`: Independent RFC 8032 `UMAI-SIG-V2` and `UMAI-ACK-V2` signatures, receipts, and signed `PUT`/`ACK` frames.

### 11.3 Errata, Security Reporting & Profile Review Policy
- **Errata & Ambiguities:** Specification errata and test-vector discrepancies SHOULD be filed in the repository issue tracker referencing the exact `SPEC.md` section and fixture name.
- **Security Reporting:** Suspected protocol, TLS binding, or reference-implementation vulnerabilities MUST follow the coordinated disclosure procedure in `SECURITY.md` rather than public issues.
- **Review Rule for New Profiles & Extensions:** Every proposed profile (e.g., alternative post-quantum TLS/signature suites or non-HTTP local stream bindings) MUST provide:
  1. A concrete multi-organization adopter requirement not satisfied by `umai-mtls-1`;
  2. Deterministic wire encodings, capability negotiation, and fail-closed downgrade behaviour;
  3. A security and memory/disk exhaustion analysis; and
  4. Reproducible positive and negative byte vectors under `testdata/fixtures/`.

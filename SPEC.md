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
| `OFFER` | Sender → Receiver | Advertises bounded pages of eligible, immutable message descriptors authorized for the active exchange scope. |
| `GET` | Receiver → Sender | Admits a specific offered descriptor, attempt, and working chunk size within agreed resource bounds prior to body transfer (or refuses with a typed limit/policy code). |
| `PUT` | Sender → Receiver | Delivers the solicited message body as zero or more bounded chunks across the contiguous logical byte stream `[0, totalContentBytes)`. |
| `ACK` | Receiver → Sender | Asserts durable technical acceptance of `(senderID, receiverID, exchangeScope, messageID, descriptorRef)` so the sender MAY retire its outbox snapshot. |

---

## 2. Logical Identity, Exact Byte Model & Bounded Descriptor Grammar

### 2.1 Scoped Logical Message Identity
A message's logical acceptance identity is the 4-tuple:

```text
ScopedKey = (senderID, receiverID, exchangeScope, messageID)
```

1. **Immutability (Rule 1):** Once published, a message's `senderID`, `receiverID`, `exchangeScope`, `messageID`, principal payload bytes, attachment count, attachment order, attachment display names, declared media types, and attachment bytes are **immutable**. Any change to content or metadata constitutes a distinct message and MUST use a new `messageID`.
2. **Tenant & Context Isolation:** `exchangeScope` is a bilateral namespace mapped by each endpoint to its local tenant, mailbox, case, or queue authorization policy. Two distinct exchange scopes MAY safely use the same `messageID` without colliding.
3. **Identifier & Text Rules:**
   - `senderID`: Valid UTF-8 text string of `1..256` bytes (`senderID != receiverID`), containing no ASCII control characters (`0x00..0x1F` or `0x7F`) and no leading or trailing ASCII whitespace (`0x20`, `0x09`, `0x0A`, `0x0D`).
   - `receiverID`: Valid UTF-8 text string of `1..256` bytes (`senderID != receiverID`), subject to the same character rules as `senderID`.
   - `exchangeScope`: Valid UTF-8 text string of `1..256` bytes, subject to the same character rules as `senderID`.
   - `messageID`: Restricted ASCII string of `1..128` bytes matching `^[a-zA-Z0-9._-]{1,128}$`, excluding `"."`, `".."`, and any string containing `".."`. Producers MUST generate random identifiers with at least 64 bits of cryptographic entropy; the reference implementation generates RFC 9562 UUIDv4 strings (`36` ASCII characters, 122 random bits).

### 2.2 Opaque Byte Parts & Message Layout
Every UMAI message consists of:
1. **One mandatory principal part (`parts[0]`):** `0` or more exact opaque bytes (`byteLength >= 0`). Zero bytes (`byteLength == 0`) is a valid, explicit empty principal payload. UMAI imposes **no** UTF-8, JSON, or schema requirement on principal bytes; arbitrary binary bytes and unparsed JSON bytes are preserved bit-for-bit.
2. **Zero or more ordered attachments (`parts[1..k]`, `0 <= k <= 50`):** Each attachment has an exact `byteLength >= 0`, a mandatory non-empty `displayName`, an optional parameterless `mediaType`, and an optional 32-byte `sha256` digest.

**Contiguous Logical Content Stream:**  
The principal payload followed by the ordered attachments forms one logical byte sequence of length:

$$L = \text{totalContentBytes} = \sum_{p \in \text{parts}} p.\text{byteLength}$$

Empty parts (`byteLength == 0`) occupy zero bytes in `[0, L)` while retaining their entries in `parts`. All serialization, character encoding, schema validation, and rendering safety belong to the consuming application.

### 2.3 Deterministic CBOR Descriptor Encoding
UMAI encodes logical message descriptors using the **Core Deterministic Encoding Requirements** of CBOR ([RFC 8949 §4.2.1](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1)):
- Definite-length arrays, byte strings, and text strings ONLY (indefinite-length items MUST be rejected).
- Shortest-form unsigned integers ONLY (overlong integer headers such as `0x18 0x01` for `1` MUST be rejected).
- No maps, negative integers, floating-point values, tags, or booleans; only CBOR `null` (`0xf6`) is permitted from major type 7.
- Strict valid UTF-8 on all text strings (`major type 3`).
- Zero trailing bytes after the root `descriptor` array.

```text
descriptor = [1, senderID, receiverID, exchangeScope, messageID, totalContentBytes, parts]
parts      = [principal, *attachment]
part       = [byteLength, displayNameOrNull, mediaTypeOrNull, sha256BytesOrNull]
```

#### Hard Field Bounds & Validation Rules

| Field | CBOR Type | Normative Bound & Validation Rules |
|---|---|---|
|Encoded `descriptor`| Byte slice | `1 .. 65,536` bytes (`MaxDescriptorBytes = 64 KiB`). Decoders MUST check total byte length before decoding. |
| `descriptor[0]` | `uint` | Exact value `1` (`0x01`). |
| `senderID` | `tstr` | `1 .. 256` UTF-8 bytes; valid UTF-8; no control chars (`<= 0x1F`, `0x7F`); no leading/trailing ASCII whitespace; `senderID != receiverID`. |
| `receiverID` | `tstr` | `1 .. 256` UTF-8 bytes; same character rules as `senderID`; `receiverID != senderID`. |
| `exchangeScope` | `tstr` | `1 .. 256` UTF-8 bytes; valid UTF-8; no control chars (`<= 0x1F`, `0x7F`); no leading/trailing ASCII whitespace. |
| `messageID` | `tstr` | `1 .. 128` ASCII bytes matching `^[a-zA-Z0-9._-]{1,128}$`, excluding `"."`, `".."`, and any `".."` substring. |
| `totalContentBytes` | `uint` | `0 .. 9,007,199,254,740,991` (`2^53 - 1`, `MaxSafeContentBytes`). MUST equal the checked sum of all `part.byteLength` values. |
| `parts` | `array` | `1 .. 51` elements (`parts[0]` = principal; `parts[1..50]` = up to `50` attachments). Empty `parts` (`0x80`) MUST be rejected. |
| `part.byteLength` | `uint` | `0 .. 9,007,199,254,740,991` (`2^53 - 1`). |
| `part.displayNameOrNull` | `tstr` / `null` | Principal (`parts[0]`): `null` (`0xf6`) OR valid display name. Attachment (`parts[1..k]`): MUST NOT be `null`; `1 .. 255` UTF-8 bytes, valid UTF-8, no `/`, `\`, or control chars (`<= 0x1F`, `0x7F`), not `"."` or `".."`, and containing no `".."`. Duplicate attachment names (compared by **exact UTF-8 bytes** without Unicode or case normalization) MUST be rejected. |
| `part.mediaTypeOrNull` | `tstr` / `null` | `null` (`0xf6`) when absent, OR `1 .. 127` ASCII bytes in canonical lowercase `type/subtype` syntax without parameters (`;` forbidden), where both `type` and `subtype` match `^[a-z0-9][a-z0-9!#$&-^_.+]*$`. Empty string `""` or uppercase characters in wire CBOR MUST be rejected as non-canonical. |
| `part.sha256BytesOrNull` | `bstr` / `null` | `null` (`0xf6`) OR a 32-byte CBOR byte string (`0x58 0x20 <32 raw SHA-256 bytes>`). Any other byte-string length MUST be rejected. |

### 2.4 Stable Descriptor Reference (`DescriptorRef`)
Throughout an exchange, admission grant, acceptance record, and `ACK`, a descriptor is identified by its 32-byte **Descriptor Reference**:

```text
DescriptorRef = SHA-256("UMAI descriptor 1" || 0x00 || exact_descriptor_cbor_bytes)
```

- `DescriptorRef` hashes the compact metadata once and deliberately excludes transfer attempt IDs, working chunk sizes, browser session handles, and ephemeral TLS state so retries or handovers can use a different chunk size while referencing the identical logical message.
- Every endpoint MUST verify any non-null `sha256Bytes` part digest against the received part bytes before committing.
- The reference spool computes and includes 32-byte SHA-256 digests for the principal and every attachment by default on publication. When a custom source omits `sha256Bytes` (`null`) under an allowed profile, transit integrity relies on mTLS 1.3 and exact declared byte coverage; however, acceptance lookups after inbox content deletion can only detect substitutions that alter the descriptor (not same-length byte substitutions published under a forged identical descriptor without digests). Standalone object signatures (`UMAI-SIG-V2`) REQUIRE non-null `sha256Bytes` on every part in `parts`.

### 2.5 Size Units & Accounting
Implementations MUST distinguish and enforce the following byte quantities separately:

| Quantity | Unit Definition | Protocol Hard Ceiling |
|---|---|---|
| **Logical Content Bytes (`totalContentBytes` / `L`)** | Exact sum of `principal` and `attachment` raw content bytes. Excludes CBOR descriptors, UMAI frame headers, TLS records, and HTTP headers. | `2^53 - 1` bytes (`9,007,199,254,740,991`); further bounded per deployment by `maxMessageBytes`. |
| **Descriptor Bytes** | Length of the canonical CBOR-encoded `descriptor`. | `65,536` bytes (`64 KiB`). |
| **UMAI Chunk Content Bytes (`C`)** | Raw content slice length within `[0, L)` carried by one UMAI `PUT` chunk (`0 <= i < N`, final chunk `<= C`). | Bounded by agreed `maxChunkBytes` and `maxChunksPerMessage`. |
| **Inner UMAI Frame Bytes** | Length-delimited frame header + CBOR control/chunk header + chunk body over the mTLS 1.3 stream. | Control frames bounded separately (e.g. `<= 64 KiB` + paged `OFFER` limits); chunk bodies streamed without whole-chunk allocation. |
| **Outer Browser Relay Frame Bytes** | Raw TLS ciphertext `ArrayBuffer` transferred in one `MessagePort` / HTTPS relay read or write. | Bounded independently by each browser relay and HTTP handler (`maxRelayFrameBytes`). |

---

## 3. Normative First Fixtures (Descriptor v1)

The portable test corpus in `testdata/fixtures/descriptor_v1.json` contains machine-readable positive and negative vectors generated independently of the Go reference implementation.

### Fixture 1 — Minimal Empty Principal, Zero Attachments
- **Logical value:**
  ```json
  [1, "A", "B", "x", "00000000-0000-4000-8000-000000000001", 0, [[0, null, null, null]]]
  ```
- **Canonical CBOR bytes (hex):**
  ```text
  8701614161426178782430303030303030302d303030302d343030302d383030302d30303030303030303030303100818400f6f6f6
  ```
- **Expected `DescriptorRef` (hex):**
  ```text
  74f4b1eb7781bb72be396dd923997f824e9c341412b58b1b93e45d7cd45c50b7
  ```

### Fixture 2 — Non-UTF-8 Binary Principal (`00fffe80`) + Case-Distinct Attachments with SHA-256 Digests
- **Logical value:**
  - `senderID`: `"svc-alpha"`, `receiverID`: `"svc-beta"`, `exchangeScope`: `"tenant-42"`, `messageID`: `"msg-bin-0002"`, `totalContentBytes`: `9`
  - `parts[0]` (principal): `4` bytes (`00fffe80`), `displayName = null`, `mediaType = "application/octet-stream"`, `sha256 = 13d4f9fcd30a4862a0fde55022c8758b429e42a7c886250d002b8e1fa0d7b8c3`
  - `parts[1]` (attachment 1): `5` bytes (`255044462d` / `"%PDF-"`), `displayName = "Report.pdf"`, `mediaType = "application/pdf"`, `sha256 = 38523c087796e5d5dd1cf9bad1fb026781a838dd9dd2cf8af58b9f6502a46778`
  - `parts[2]` (attachment 2): `0` bytes, `displayName = "report.pdf"`, `mediaType = null`, `sha256 = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Canonical CBOR bytes (hex):**
  ```text
  8701697376632d616c706861687376632d626574616974656e616e742d34326c6d73672d62696e2d3030303209838404f678186170706c69636174696f6e2f6f637465742d73747265616d582013d4f9fcd30a4862a0fde55022c8758b429e42a7c886250d002b8e1fa0d7b8c384056a5265706f72742e7064666f6170706c69636174696f6e2f706466582038523c087796e5d5dd1cf9bad1fb026781a838dd9dd2cf8af58b9f6502a4677884006a7265706f72742e706466f65820e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  ```
- **Expected `DescriptorRef` (hex):**
  ```text
  80b53d388cac57ab049b30f83d6074fece18b922b81ca66c5d4ba5bb08e9d0a8
  ```

### Fixture 3 — 64-Bit Offset Beyond 32-Bit Unsigned Limit (`5 GiB = 5,368,709,120` Bytes)
- **Logical value:**
  ```json
  [1, "A", "B", "large-transfer", "00000000-0000-4000-8000-000000000003", 5368709120, [[0, null, null, null], [5368709120, "dataset.tar", "application/x-tar", null]]]
  ```
- **Canonical CBOR bytes (hex):**
  ```text
  8701614161426e6c617267652d7472616e73666572782430303030303030302d303030302d343030302d383030302d3030303030303030303030331b0000000140000000828400f6f6f6841b00000001400000006b646174617365742e746172716170706c69636174696f6e2f782d746172f6
  ```
- **Expected `DescriptorRef` (hex):**
  ```text
  aa6197cbb6c2b3dfbd52942d0f1321c8a91b0733092aef2e83d8a669f56e1599
  ```

---

## 4. Durable Acceptance, Conflict Policy & Lost-ACK Reconciliation

1. **At-Most-Once Durable Acceptance per `ScopedKey`:**
   - A receiver records durable acceptance keyed by `ScopedKey = (senderID, receiverID, exchangeScope, messageID)`, storing `(DescriptorRef, AcceptedAtUTC, optional AckReceipt)` only **after** all declared part bytes are verified and durably committed (or recoverable from `.committing/`).
   - **Matching Retry / Lost `ACK` (Rule 5):** When an `OFFER` or duplicate delivery presents an already-accepted `ScopedKey` with the **same `DescriptorRef`**, the receiver MUST NOT re-import the message and MUST return the durable acceptance result (`ACK`)—even if a downstream application consumer has already removed the delivered files from `inbox/`.
   - **Conflicting Binding (`409 Conflict`):** When an `OFFER` or delivery presents an already-accepted `ScopedKey` with a **different `DescriptorRef`**, the receiver MUST report a conflict, MUST preserve the original acceptance record unmodified, and MUST NOT issue an `ACK` for the conflicting `DescriptorRef`.
   - **Verified Sender Retirement (Rule 6):** A sender MUST verify that an incoming `ACK` matches both the outbox message's `ScopedKey` and its published `DescriptorRef` before deleting the outbox snapshot. An `ACK` carrying a stale or conflicting `DescriptorRef` MUST NOT retire a different message snapshot.
2. **Separation of Technical Acceptance from Business Processing:**
   - `ACK` confirms durable technical custody at the receiving endpoint; it does not imply business workflow approval, indefinite content retention, or a statutory/legal delivery receipt. Receiver admission policy remains application-owned (refusals produce no `ACK`).

---

## 5. Reference Spool Version 2 File Layout (`pkg/umaispool`)

The reference filesystem spool enforces an explicit format marker and separates UMAI metadata from raw part bytes using server-generated storage filenames:

1. **Root Format Marker (`<dataDir>/format.json`):**
   - Contains `{"spool_format": 2}`.
   - Initialized **only** when `<dataDir>` does not exist or is completely empty.
   - If `<dataDir>` is non-empty and lacks `format.json` (such as a UMAI `0.1` spool directory or an unrelated directory) or declares an unsupported `spool_format`, both `NewStorage` and `Publish` (`cmd/umai-spool`) MUST stop before writing and return a format error.
2. **Scoped Directory Naming:**
   - Each message snapshot in `outbox/`, `.committing/`, and `inbox/` is stored under `m-<sha256("UMAI-SPOOL-KEY-V2\x00" || length_prefixed(senderID, receiverID, exchangeScope, messageID))>/`.
3. **Inside Each Message Directory (`m-<hash>/`):**
   - `descriptor.cbor`: Exact canonical CBOR bytes of `descriptor`.
   - `meta.json`: Spool-local operational metadata (`spool_format`, `descriptor_ref`, `created_at`, `accepted_at`, optional `signature`, optional `ack_receipt`).
   - `parts/part-0000.bin`: Exact raw bytes of the mandatory principal payload (`0` bytes when empty).
   - `parts/part-0001.bin` .. `parts/part-NNNN.bin`: Exact raw bytes of `parts[1..N]` in descriptor order, avoiding host filesystem case-sensitivity or Unicode normalization collisions while preserving exact display names in `descriptor.cbor`.
4. **Producer Ownership & Atomic Publication:**
   - External producers (`umaispool.Publish` and `cmd/umai-spool publish`) require an explicit payload source (`EmptyPayload()`, `BytesPayload(...)`, `ReaderPayload(...)`, `JSONPayload(...)`, or CLI `-payload` / `-payload-file` / `-empty-payload`), stage files inside `<dataDir>/prepare/`, `fsync` all part files, `descriptor.cbor`, `meta.json`, and parent directories, and atomically rename the completed directory into `<dataDir>/outbox/m-<hash>/`.

*(Note: Sections covering the live mTLS 1.3 browser relay wire framing, HTTPS byte-stream mapping, `FRAME_CREDIT` `MessagePort` flow control, and multi-chunk range leases will be expanded normatively in Increments 2–4.)*

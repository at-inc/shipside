# Shipside wire format and verification algorithm (v1)

Status: normative. The key words MUST, MUST NOT, SHOULD and MAY are as in RFC 2119.

This document is the contract between every Shipside component: the four verifiers (Rust, TypeScript, Swift, C++), the signer tools, the workflows and the monitor. Every verifier MUST give the same accept or reject result, and on reject the same error code, for every input. The shared test vectors in `vectors/v1/` pin that behaviour; where this text and the vectors disagree, that is a bug to fix in one of them, never a licence to diverge.

## 1. Overview

A Shipside **bundle** is one self-contained file that a client verifies offline:

```text
bundle
 ├─ root[]    TUF root metadata, newest last (key rotation chain after the client's trusted root)
 ├─ targets   TUF top-level targets metadata: product delegations and approved builders
 └─ release   the release statement for one product version
```

Each of the three parts is an **envelope**: a DSSE envelope (payload type, payload bytes, signatures) extended with a **Rekor inclusion proof** for an entry recording the same signing digest. Signatures are ECDSA P-256 over SHA-256, made by hardware keys (YubiKey PIV slot 9c or an Apple Secure Enclave key). The verifier holds a trusted root compiled into the binary (or the latest one it verified and stored), a little state (versions seen, a version floor) and the current time.

## 2. Shipside JSON

Every JSON document in Shipside (bundle, payloads, Rekor bodies) MUST be **Shipside JSON**, a strict subset of RFC 8259:

- The document is a sequence of bytes. Outside string literals only the bytes of the grammar and the whitespace bytes 0x20, 0x09, 0x0A, 0x0D appear. The top-level value MUST be an object. Whitespace MAY appear before and after the top-level value and between tokens.
- **Strings** contain only printable ASCII, bytes 0x20 to 0x7E. A literal `"` is written `\"` and a literal `\` is written `\\`. No other escape is allowed (`\n`, `A`, `\/` are errors). Bytes outside 0x20-0x7E inside a string are errors. Consequently no Shipside string can carry control characters, bidirectional overrides, homoglyphs or any non-ASCII text, which keeps every value safe to display.
- **Numbers** are non-negative integers written `0` or `[1-9][0-9]*`, with a value of at most 9007199254740991 (2^53 - 1). Minus signs, fractions, exponents and leading zeros are errors.
- **Literals** `true` and `false` are allowed. `null` is an error.
- **Objects** MUST NOT contain the same key twice. Keys are strings as above.
- Nesting depth (objects and arrays) MUST NOT exceed 32. The top-level object is depth 1.

**Canonical form** of a value (equal to RFC 8785 JCS output for this subset): no whitespace; object members sorted by key in ascending byte order; arrays in order; strings as above (only `\"` and `\\` escapes); integers in shortest decimal form; `true`, `false`.

A **payload** (the bytes inside an envelope) MUST be Shipside JSON and MUST be byte-for-byte equal to the canonical form of its own parse. A verifier MUST check this by re-serializing. Bundles and Rekor bodies need only be Shipside JSON; they need not be canonical.

### Encodings

- **hex**: lowercase `[0-9a-f]`, even length. A decoder MUST reject uppercase.
- **base64**: RFC 4648 standard alphabet with `=` padding, no line breaks or whitespace. A decoder MUST reject any input that does not re-encode to exactly the same string (this rejects missing padding, non-zero trailing bits and stray characters in one rule).
- **timestamp**: exactly `YYYY-MM-DDTHH:MM:SSZ` (20 bytes), proleptic Gregorian, UTC, month 01-12, day valid for the month (leap years per the Gregorian rule), hour 00-23, minute and second 00-59, year 1970-9999. It denotes a Unix time in seconds.
- **id**: `[a-z0-9][a-z0-9-]{0,63}`. Used for product, channel and delegated role names.

## 3. Keys

A key object is Shipside JSON:

```json
{"keytype":"ecdsa","keyval":{"public":"04…"},"scheme":"ecdsa-sha2-nistp256","x-shipside-hardware":"yubikey-piv"}
```

- `keytype` MUST be `"ecdsa"` and `scheme` MUST be `"ecdsa-sha2-nistp256"`.
- `keyval.public` MUST be 130 hex characters: an uncompressed SEC1 P-256 point `04 || X || Y`, and the point MUST be on the curve and not the identity. (TUF's reference implementation stores PEM here; Shipside uses hex so payloads stay single-line ASCII. Tools convert.)
- `x-shipside-hardware` is OPTIONAL, one of `"yubikey-piv"`, `"secure-enclave"`, `"dev"`. Verifiers do not act on it; ceremonies and the signer tools do.
- Unknown members are allowed in a key object and are part of its key id.
- The **key id** is `hex(SHA-256(canonical(key object)))`. Wherever a key object is stored under a key id (the `keys` maps of root and targets), the verifier MUST recompute the id and fail with `E_KEYID` on a mismatch.

**Signatures** are ASN.1 DER `ECDSA-Sig-Value` over the signing digest (§4), parsed with exactly this grammar, any deviation making the signature invalid (it then simply does not count):

```text
30 L  02 Lr r  02 Ls s        L = Lr + Ls + 4, L < 0x80 (single-byte lengths only), nothing after s
r, s: minimal big-endian two's-complement (no leading 00 unless the next byte is >= 0x80; never negative),
      1 <= Lr, Ls <= 33, and 1 <= r, s <= n - 1 where n is the P-256 group order
```

High-S signatures (s > n/2) are valid: Secure Enclave and YubiKey produce them. Verifiers MUST NOT require low-S.

**Threshold counting.** Given a set of signatures, a role's `keyids`, a key map, a holder map (§3.1) and a threshold, a role key **signed** when at least one signature names that key's id in `keyid` and verifies; the count is the number of **distinct holders** of the signed keys (a holder is resolved from the key's 65-byte point, never from its key id). A signature whose `keyid` is not in the role's `keyids`, or whose `sig` is not valid base64 or not valid DER, or that does not verify, contributes nothing and is not an error. The role is satisfied if count >= threshold. Counting by key id instead of by point would let one key listed under two ids (for example with two `x-shipside-hardware` labels) count twice; counting keys instead of holders would let one person with two keys count twice (`spec/tla/Threshold.tla`, rows `Count key ids` and `Count keys instead of holders`). The **counted keys** of a check (used for Rekor, §7.5) are all signed role keys, as points.

### 3.1 Holders

A **holder** is one person (or, for the break-glass key, one sealed device). A holder enrols one or two keys, for example a laptop Secure Enclave key and a YubiKey used from a phone, and still counts once.

- A root MAY carry a **holder registry**, `x-shipside.holders`: an object mapping a holder id (§2 id) to `{"keys": [<key id>, …]}` with 1 or 2 key ids, each present in the root's `keys`, plus the OPTIONAL members `"rootOnly": true` (the holder's keys may appear only in `roles.root`: the break-glass key, CEREMONY §6) and `"recovery": true` (this root version replaces every key of the holder without the holder's consent, §7.3 step 2.5). Unknown members are allowed.
- The registry is checked as part of §5.1 (`E_SCHEMA`): no holder has more than 2 distinct points or zero keys; no point appears under two holders (also not through two key ids); every key in `keys` is under exactly one holder; a `rootOnly` holder's keys appear in no role other than `roles.root`.
- With a registry, the **holder of a point** is the holder it is listed under. Every key of `roles.root` and `roles.targets`, and every key of every delegated role in targets (resolved by point), MUST be under a holder of the governing root; a key with no holder is `E_SCHEMA` (step 3 of §7.3 checks delegations against the root).
- Without a registry (roots made before holders existed), every point is its own holder, which is exactly the distinct-point counting of earlier versions.
- Key objects MAY carry `"x-shipside-review": "full"` (the key is used on a machine where the signer reviews the full diff locally and, where a product requires it, rebuilds). A delegated role MAY carry `"x-shipside-full-review": [<channel id>, …]`: for a release on a listed channel, at least one signed key of that role MUST have `x-shipside-review = "full"` in `delegations.keys`, or the role is not satisfied (`E_RELEASE_SIGNATURES`).

## 4. Envelopes

```json
{
  "payloadType": "application/vnd.shipside.release.v1+json",
  "payload": "<base64 payload bytes>",
  "signatures": [{"keyid": "<hex key id>", "sig": "<base64 DER signature>"}],
  "rekor": {
    "logIndex": 123456789,
    "leafIndex": 98765,
    "treeSize": 99000,
    "rootHash": "<hex 32 bytes>",
    "hashes": ["<hex 32 bytes>", "…"],
    "body": "<base64 Rekor entry body>",
    "checkpoint": "<base64 signed checkpoint note>"
  }
}
```

- `payloadType` is one of:
  - `application/vnd.tuf+json` for root and targets metadata (DSSE envelopes for TUF metadata as in TAP 17 and python-tuf's `SimpleEnvelope`);
  - `application/vnd.shipside.release.v1+json` for release statements.
- `signatures` has 1 to 16 elements, each an object with string members `keyid` and `sig` (other members ignored).
- The **signing digest** is `SHA-256(PAE(payloadType, payload))`, with DSSE's pre-authentication encoding:
  `"DSSEv1" SP len(payloadType) SP payloadType SP len(payload) SP payload`, where `len` is the byte length in ASCII decimal and `SP` is 0x20. The payload type is therefore bound into every signature and every log entry: a release statement can never be replayed as TUF metadata or the reverse.
- The **release id** of a release is `hex(signing digest)` of its envelope. Predecessor links, Rekor entries, git tags and the monitor all use this one value.
- `rekor.logIndex` is the log's global index, informational only (links, the monitor). `leafIndex` is the index inside the tree the proof is for. Verifiers check `leafIndex`, `treeSize`, `rootHash`, `hashes`, `body` and `checkpoint`.

### 4.1 Rekor entry

`body` decodes to the entry body as stored by Rekor, a `hashedrekord` v0.0.1:

```json
{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{
  "data":{"hash":{"algorithm":"sha256","value":"<hex signing digest>"}},
  "signature":{"content":"<base64 DER signature>","publicKey":{"content":"<base64 of a PEM SPKI public key>"}}}}
```

The entry is **for** an envelope when it is Shipside JSON with `kind = "hashedrekord"`, `apiVersion = "0.0.1"`, `spec.data.hash.algorithm = "sha256"` and `spec.data.hash.value` equal to the hex signing digest. The entry is **under** a key when `spec.signature.publicKey.content` decodes (base64) to a PEM document

```text
-----BEGIN PUBLIC KEY-----\n<base64 lines>\n-----END PUBLIC KEY-----[\n]
```

whose base64 lines, concatenated, decode to the 91-byte P-256 SPKI `3059301306072a8648ce3d020106082a8648ce3d030107034200 || point`, and `spec.signature.content` is a valid DER signature (§3) by that point over the signing digest. Anyone holding a signature can upload such an entry, so who uploads does not matter; what matters is that the entry's key is one of the envelope's counted signers. Publishing tools log **every** counted signer's signature (one entry each), so the monitor can date an envelope by the entry that completed its threshold rather than by an early partial signature.

### 4.2 Inclusion proof

Leaf hash: `SHA-256(0x00 || body bytes)`. Node hash: `SHA-256(0x01 || left || right)`. The proof is checked with the RFC 9162 §2.1.3.2 algorithm:

```text
if leafIndex >= treeSize: fail
fn = leafIndex; sn = treeSize - 1; r = leaf hash
for p in hashes:
    if sn == 0: fail
    if fn is odd or fn == sn:
        r = node(p, r)
        if fn is even: while fn is even and fn != 0: fn >>= 1; sn >>= 1
    else:
        r = node(r, p)
    fn >>= 1; sn >>= 1
succeed iff sn == 0 and r == rootHash
```

`hashes` has at most 64 elements, each 32 bytes of hex.

### 4.3 Checkpoint

`checkpoint` decodes to a signed note (C2SP signed-note, as Rekor serves it):

```text
<origin>\n<treeSize in decimal>\n<rootHash in base64>\n[<other lines>\n]\n— <name> <base64(keyhint[4] || DER signature)>\n
```

- The note is split at the first occurrence of the two bytes `\n\n`. The **text** is everything before that point plus one `\n`. There MUST be at least three text lines.
- Line 1 MUST match one log in the trusted root's `x-shipside.logs` (§5.1). For an `origin` entry, the entire line MUST equal that origin byte for byte. For a `rekorV1` entry, the line MUST be the exact ASCII string `rekor.sigstore.dev - ` followed by the tree ID in canonical ASCII decimal (1 through 9223372036854775807 inclusive, no leading zeros or signs). Line 2 MUST equal `treeSize` in decimal (no leading zeros). Line 3 MUST decode (base64) to `rootHash`.
- After the blank line, each line beginning with the UTF-8 bytes `E2 80 94 20` (em dash, space) is a signature line: the name runs to the last space, then base64 of a 4-byte key hint followed by a DER signature. The key hint of a log key is the first 4 bytes of `SHA-256(SPKI DER)`. The checkpoint is valid if at least one signature line has the log's key hint and a valid DER signature (§3) by the log key over `SHA-256(text)`, including the entire origin line. For a `rekorV1` entry, that same signature line MUST also have the exact name `rekor.sigstore.dev`. Other lines are ignored.
- The note MAY end with or without a final `\n`; signature lines are split on `\n`.

## 5. TUF metadata (the Shipside profile)

Shipside uses TUF for roles, keys, thresholds and rotation. Root and targets metadata are TUF 1.0 documents, carried in DSSE envelopes (§4) instead of TUF's own signature wrapper. Both MUST be canonical payloads. Unknown members are allowed and ignored by verifiers unless listed here.

**Profile differences from TUF 1.0** (rationale in `DESIGN.md` §D3):

- There are no snapshot and timestamp roles. Every key in the system is offline, held by a human in hardware; an online key is operator-controlled and adds nothing against Shipside's adversary. Consistency and freshness come from the Rekor inclusion proof on every envelope, the expiry of root and targets, and the verifier's stored versions and floor.
- A delegation's `paths` are matched exactly against the product id; no glob patterns, no `path_hash_prefixes`.
- Delegated roles do not sign their own targets metadata; they sign release statements (§6).

### 5.1 Root

```json
{"_type":"root","spec_version":"1.0.31","version":1,"expires":"2028-11-25T00:00:00Z","consistent_snapshot":false,
 "keys":{"<keyid>":{…key object…}},
 "roles":{"root":{"keyids":["…"],"threshold":2},"targets":{"keyids":["…"],"threshold":2}},
 "x-shipside":{"logs":[{"origin":"rekor.sigstore.dev - 1193050959916656506","public":"04…"}]}}
```

Required, with types: `_type = "root"`; `version` integer >= 1; `expires` timestamp; `keys` object mapping key id to key object (§3); `roles.root` and `roles.targets`, each with `keyids` (1 to 16 strings, no duplicates, each present in `keys`) and `threshold` (integer, 1 <= threshold <= number of keyids); `x-shipside.logs` (1 to 8 objects, each with a `public` 130-hex P-256 point and exactly one of `origin` (non-empty string) or `rekorV1` (literal string `rekor.sigstore.dev`)). Other roles in `roles` are ignored. `x-shipside.holders` is OPTIONAL (§3.1); signer tools always write it.

A root can explicitly authorize Rekor v1 tree changes with `{"rekorV1":"rekor.sigstore.dev","public":"04…"}`. The pinned key authenticates each old or new tree ID under that service (§4.3). A key change still requires explicit authorization. An existing `origin` never implies this policy. The previous root's logs must authenticate the next root's checkpoint (§7.3), so a new root cannot authorize its own transition. Older readers reject the service entry because it lacks `origin`.

### 5.2 Targets

```json
{"_type":"targets","spec_version":"1.0.31","version":4,"expires":"2027-11-25T00:00:00Z","targets":{},
 "delegations":{"keys":{"<keyid>":{…}},"roles":[
   {"name":"cave","keyids":["…"],"threshold":2,"paths":["cave"],"terminating":true}]},
 "x-shipside":{"builders":[
   {"id":"github:at-inc/shipside/.github/workflows/build.yml@<40-hex commit>","products":["cave"],"kind":"github-actions","github":{…}}]}}
```

Required, with types: `_type = "targets"`; `version` integer >= 1; `expires` timestamp; `delegations.keys` key map (§3); `delegations.roles` an array (0 to 64) of objects with `name` (id), `keyids` and `threshold` as for root roles but resolved in `delegations.keys`, `paths` (array of 1 to 64 strings) and `terminating` (boolean); `x-shipside.builders` an array (0 to 64) of objects each with `id` (string, 1 to 256 bytes, unique within the array) and `products` (array of ids). The `targets` member and the remaining builder members are not read by verifiers; signer tools use the builder members to check provenance (§8).

Role names in `delegations.roles` MUST be unique, and no product id may appear in the `paths` of more than one role or twice in one role (`E_SCHEMA`); a document in which a role could hide behind another is never valid. The **delegation for a product** is the one role whose `paths` contains the product id as an exact string.

A builder is **approved for a product** when some element of `x-shipside.builders` has that `id` and lists the product in `products`.

### 5.3 Builder definitions (read by signer tools, the bot and the monitor)

Verifiers read only `id` and `products`. Signer tools refuse to sign unless the builder entry is one of these two kinds, well formed, and the provenance matches it (§8).

`github-actions`: a reusable workflow on GitHub-hosted runners, attested with GitHub Artifact Attestations.

```json
{"id":"github:at-inc/shipside/.github/workflows/build.yml@<40 hex>","kind":"github-actions","products":["cave"],
 "github":{"workflow":"at-inc/shipside/.github/workflows/build.yml","commit":"<40 hex>",
           "issuer":"https://token.actions.githubusercontent.com","runnerEnvironment":"github-hosted",
           "modes":[{"runner":"ubuntu-24.04-arm","docker":true}],"sigstore":"github"}}
```

- `id` MUST equal `"github:" + github.workflow + "@" + github.commit`.
- `github.modes` is an array of 1 to 4 objects `{"runner": "<label>", "docker": true|false}`: the build modes the signers approved for this builder. The reusable workflow attests a `build-manifest.json` `{"runner", "docker", "hostedRunner", "inputsSha256"}` alongside the artifacts; signer tools require its mode to be listed here and `hostedRunner` to be `true` (the attest job checks through the Actions API that the build job ran on a GitHub-hosted runner).
- `github.sigstore` is `"public-good"` (Fulcio and Rekor of the Sigstore public-good instance; public repositories) or `"github"` (GitHub's own Sigstore instance with RFC 3161 timestamps; private repositories).
- Provenance is a Sigstore bundle (v0.3 JSON) whose leaf certificate has: Issuer (OID 1.3.6.1.4.1.57264.1.8) = `github.issuer`; Build Signer URI (…1.9) starting with `https://github.com/` + `github.workflow` + `@`; Build Signer Digest (…1.10) = `github.commit`; Runner Environment (…1.11) = `github.runnerEnvironment`; Source Repository URI (…1.12) = the statement's `source.repository`; Source Repository Digest (…1.13) = the statement's `source.commit`. Its DSSE payload is an in-toto Statement v1 with predicate type `https://slsa.dev/provenance/v1` and a subject whose `digest.sha256` is the artifact's `sha256`.

`dsse-key`: a self-hosted builder that signs provenance with its own hardware-held key.

```json
{"id":"dsse:aside-build-1@<64 hex image digest>","kind":"dsse-key","products":["browser"],
 "dsse":{"image":"<64 hex>","keys":["04…"],"threshold":1}}
```

- `id` MUST equal `"dsse:" + <name> + "@" + dsse.image`.
- Provenance is a Shipside envelope (§4) with payload type `application/vnd.in-toto+json`, an in-toto Statement v1 payload (predicate type `https://slsa.dev/provenance/v1`, `predicate.runDetails.builder.id` equal to the builder `id`, `predicate.buildDefinition.resolvedDependencies` naming `source.repository` at `source.commit`), at least `dsse.threshold` distinct signatures by `dsse.keys`, and a Rekor proof (§7.5) under one of them, checked against the trusted root's logs. The payload is a Shipside payload (canonical Shipside JSON, §2), so the same envelope code opens it.

### 5.4 Product policies (read by signer tools)

`x-shipside.products` in targets is OPTIONAL: an object mapping a product id to its signing policy. Verifiers ignore it. Because it is inside the signed targets, an operator cannot change a policy without the threshold. Signer tools apply the policy of the newest verified targets:

```json
"x-shipside": {"products": {"cave": {"rebuild": {
  "channels": ["production"],
  "command": ["enclave/build-eif.sh"],
  "env": {"PROFILE": "channel", "VAULT_RELEASE_VERSION": "sequence"},
  "compare": {"kind": "nitro-pcrs", "path": "enclave/out/pcrs.json"}}}}}
```

- `rebuild` makes the signer tool rebuild before signing for the listed `channels`. Each signer rebuilds from a checkout at `source.commit`: the tool refuses unless the working tree is clean and `HEAD` equals `source.commit`. The command, given as argv, runs from the checkout root, so the script is part of the reviewed source. `env` maps variable names to statement members; only `channel`, `sequence`, `product` and `version` may be named. The tool refuses to sign unless the rebuild succeeds and its output matches the statement.
- `compare.kind = "nitro-pcrs"`: the file at `path` is JSON with `PCR0`, `PCR1` and `PCR2` (hex, any case), and all three MUST equal `custom.nitro` (Appendix A.1). `compare.kind = "sha256"`: `compare.artifacts` maps artifact names to paths, and each file MUST hash to that artifact's `sha256`.
- For a channel not listed, the rebuild is optional (`--rebuild`) and provenance (§8 step 4) is still checked.

## 6. Release statement

Payload type `application/vnd.shipside.release.v1+json`. The schema is closed: a member not listed here, at any level outside `custom`, is `E_SCHEMA`.

```json
{
  "_type": "shipside/release/v1",
  "product": "cave",
  "channel": "production",
  "version": "1.4.0",
  "sequence": 17,
  "floor": 12,
  "artifacts": [{"name": "cave.eif", "sha256": "<hex>", "size": 412345678}],
  "source": {
    "repository": "https://github.com/example-org/cave",
    "commit": "<40 hex>",
    "previousCommit": "<40 hex, or empty for the first release>",
    "ref": "refs/tags/v1.4.0"
  },
  "builder": {
    "id": "github:at-inc/shipside/.github/workflows/build.yml@<40 hex>",
    "provenance": [{"artifact": "cave.eif", "sha256": "<hex of the provenance bundle file>"}]
  },
  "predecessors": ["<release id>"],
  "custom": {"pcr0": "…", "pcr1": "…", "pcr2": "…"}
}
```

| Member | Rule |
| --- | --- |
| `_type` | exactly `shipside/release/v1` |
| `product`, `channel` | id |
| `version` | string, 1 to 64 bytes; for display only, never compared |
| `sequence` | integer >= 1; strictly increasing per product and channel; the only ordering verifiers use |
| `floor` | integer, 0 <= floor <= sequence; after accepting this release a verifier refuses any sequence below it |
| `artifacts` | 1 to 64 objects; `name` matches `[A-Za-z0-9._-]{1,128}`, is not `.` or `..`, and is unique; `sha256` 64 hex; `size` integer |
| `source.repository` | string 9 to 256 bytes starting with `https://` |
| `source.commit` | 40 hex |
| `source.previousCommit` | 40 hex, or the empty string when `predecessors` is empty |
| `source.ref` | string, 0 to 256 bytes |
| `builder.id` | string, 1 to 256 bytes |
| `builder.provenance` | 0 to 64 objects; `artifact` names an element of `artifacts`; `sha256` 64 hex |
| `predecessors` | 0 to 16 strings, each 64 hex, no duplicates: release ids of the releases this one succeeds (CAVE: the releases allowed to forward keys to it) |
| `custom` | object; product-defined; verifiers return it as canonical bytes and do not interpret it |

`source.commit` together with `source.previousCommit` is the range a signer reviews. `previousCommit` MUST be the `source.commit` of a predecessor; signer tools check it (§8), verifiers cannot (they do not hold the predecessor).

## 7. Bundle and verification

### 7.1 Bundle

```json
{"mediaType":"application/vnd.shipside.bundle.v1+json","root":[…envelopes…],"targets":{…envelope…},"release":{…envelope…},"attachments":{…}}
```

`root` is an array of 0 to 64 envelopes, oldest first. `attachments` is OPTIONAL and ignored by verifiers (signer tools put provenance bundles there, keyed by artifact name, as base64). A bundle MUST NOT exceed 8 MiB, and a decoded payload MUST NOT exceed 1 MiB (`E_PARSE`).

### 7.2 Inputs and outputs

Inputs:

- `trustedRoot`: the payload bytes of a root metadata document the verifier trusts without checking signatures (compiled in, or the newest root it stored after an earlier successful verification);
- `state`: `rootVersion`, `targetsVersion` (highest versions this verifier accepted before; 0 if none) and `floor` (lowest acceptable sequence for this product and channel; 0 if none). Callers that require a strict upgrade pass `floor = installed sequence + 1`. Callers combine their compiled-in floor with their stored floor by taking the maximum;
- `now`: the current Unix time in seconds, from a clock the verifier trusts (the Nitro hypervisor clock in an enclave, the system clock on a device);
- `product`, `channel`: what the caller is installing.

On success the verifier returns the release id, the statement's members (with `custom` as canonical bytes), the payload bytes of the newest root (to store as the next `trustedRoot`) and the new state: `rootVersion` = that root's version, `targetsVersion` = the targets version, `floor` = max(`state.floor`, statement `floor`). Callers MUST persist the new state only after they have finished installing.

Verification happens when a release is accepted (install, update, key forwarding), not each time an installed artifact is loaded, so an expired root or targets stops new releases but never stops software already installed.

### 7.3 Algorithm

The verifier MUST perform these steps in this order and return the error code of the first failing check. Each step names its code.

1. **Parse.** Parse the bundle as Shipside JSON; on failure `E_PARSE`. Check `mediaType`, that `root` is an array of at most 64 elements, that `targets` and `release` are objects: `E_SCHEMA`. Parse `trustedRoot` as a payload (Shipside JSON, canonical: `E_PARSE` / `E_NONCANONICAL`) and check it against §5.1 (`E_SCHEMA`, `E_KEYID`). Call it `R`.

2. **Root chain.** For each envelope `e` in `root`, in order:
   1. Open `e` (§7.4) with type `application/vnd.tuf+json`, giving payload `P`; check `P` against §5.1 (`E_SCHEMA`, `E_KEYID`).
   2. If `P.version <= R.version`, skip `e`.
   3. If `P.version != R.version + 1`: `E_ROOT_VERSION`.
   4. Count `e`'s signatures against `R.roles.root` with `R.keys` and `R`'s holders, and against `P.roles.root` with `P.keys` and `P`'s holders; both MUST meet their thresholds: `E_ROOT_SIGNATURES`.
   5. **Holder rules** (`E_HOLDERS`), checked when `P` has a holder registry. Let a signature on `e` be *valid by* a point when it names a key id of that point (in `R.keys` or `P.keys`) and verifies.
      - **Proof of possession:** every point in `P.keys` that is not in `R.keys` has a valid signature on `e`.
      - **No moves:** a point present in both `R` and `P` with a registry in both is under the same holder id in both.
      - **Holder consent:** for every holder `H` of `P` that also exists in `R`'s registry and whose set of points in `P` contains a point not in `H`'s set in `R`: either some point of `H` in `R` has a valid signature on `e`, or `P` marks `H` with `"recovery": true` and `H`'s points in `P` and in `R` are disjoint (the holder lost every key; the other holders' threshold approves it, and the marker records it). A holder that only loses keys needs no consent.

      When `R` has no registry and `P` has one (the first root with holders), the step is a naming of the existing signers and MUST NOT change who they are: every point of `R` is in `P`; no holder of `P` contains two points of `R`; every point of `R` has a valid signature on `e` (each existing signer agrees to the holder it is named under, which also gives consent to any key grouped with it); every new point has proof of possession; `recovery` does not apply. A holder of `P` made only of new points is a new signer (`spec/tla/Threshold.tla`, rows `First holder registry (no consent check, FORMAT 7.3 step 2.5)` and `First registry drops or merges a legacy key`).
      - **No renames:** a root that removes a holder of `R` and adds a holder not in `R` in the same version is `E_HOLDERS`; replacing a person's keys keeps their holder id and uses consent or `recovery`, and adding or removing a person takes separate root versions.
      - **Recovery marker is fresh:** `recovery: true` on `H` in `P` excuses consent only if `H` was not marked `recovery` in `R`.
      - **History:** across every root the verifier walks (from its trusted root onward), a point is only ever under one holder id; a point that was under `H` and reappears under another holder in any later root is `E_HOLDERS`; likewise a holder id, once removed, never reappears in a later root (`E_HOLDERS`: a new person gets a new id, so a reader can never mistake them for the old one). Consent is given by any point of the holder in `R`, including a point that `P` removes: a signer who retires the key they sign with still consents for their holder. Signer tools and the monitor apply this over the whole ledger history: a signer tool verifies the ledger's root chain from version 1 up to its pinned root (the chain must start at the root version 1 whose digest the signer recorded at enrolment from the ceremony record, and end at exactly the pinned root's bytes) and uses that history too.
   6. Check `e.rekor` (§7.5) with the keys counted by the check against `R` (the old root's keys only) and the logs of `R`. An entry under a key that only the new root lists is `E_REKOR_SIGNER`: a monitor watching the old keys would never see that rotation (`Rotation.tla`, row `Root entry under any counted key (rejected: entry under a key only the new root lists)`).
   7. `R := P`.

   Then: `R.expires` MUST be later than `now` (`now < expires`): `E_ROOT_EXPIRED`. `R.version >= state.rootVersion`: `E_ROOT_ROLLBACK`.

3. **Targets.** Open `targets` with type `application/vnd.tuf+json`, payload `T`; check §5.2 (`E_SCHEMA`, `E_KEYID`). If `R` has a holder registry, every key of every delegated role in `T` MUST be (by point) under a holder of `R` that is not `rootOnly`: `E_SCHEMA`. Count signatures against `R.roles.targets` with `R.keys` and `R`'s holders: `E_TARGETS_SIGNATURES`. Check `targets.rekor` with the counted keys and `R`'s logs. `now < T.expires`: `E_TARGETS_EXPIRED`. `T.version >= state.targetsVersion`: `E_TARGETS_ROLLBACK`.

4. **Release.** Open `release` with type `application/vnd.shipside.release.v1+json`, payload `S`; check §6 (`E_SCHEMA`). Then:
   1. `S.product == product`: `E_PRODUCT`; `S.channel == channel`: `E_CHANNEL`.
   2. Find the delegation for `S.product` in `T`: `E_NO_DELEGATION`.
   3. Count signatures against that role with `T.delegations.keys` and `R`'s holders, including its `x-shipside-full-review` rule (§3.1): `E_RELEASE_SIGNATURES`.
   4. Check `release.rekor` with the counted keys and `R`'s logs.
   5. `S.builder.id` approved for `S.product` in `T`: `E_BUILDER`.
   6. `S.sequence >= state.floor`: `E_FLOOR`.

5. Return success.

### 7.4 Opening an envelope

1. The envelope MUST be an object with string `payloadType`, string `payload`, an array `signatures` of 1 to 16 objects each with string `keyid` and string `sig`, and an object `rekor`: `E_SCHEMA`.
2. `payloadType` MUST equal the expected type: `E_PAYLOAD_TYPE`.
3. `payload` MUST be valid base64 (§2): `E_SCHEMA`. The decoded bytes MUST be Shipside JSON of at most 1 MiB (`E_PARSE`) and canonical (`E_NONCANONICAL`).
4. The signing digest is computed (§4).

### 7.5 Checking a Rekor proof

Given `rekor`, the signing digest, the set of counted keys (points) and the trusted logs:

1. `rekor` MUST have integer `logIndex`, `leafIndex`, `treeSize`; hex `rootHash` of 32 bytes; `hashes` an array of at most 64 hex strings of 32 bytes; base64 `body`; base64 `checkpoint`: `E_SCHEMA`.
2. `body` MUST decode to Shipside JSON that is an entry for the digest (§4.1): `E_REKOR_ENTRY`.
3. The entry MUST be under one of the counted keys (§4.1), with a valid signature by it over the digest: `E_REKOR_SIGNER`.
4. The inclusion proof MUST verify (§4.2): `E_REKOR_INCLUSION`.
5. The checkpoint MUST be valid for one of the trusted logs and match `treeSize` and `rootHash` (§4.3): `E_REKOR_CHECKPOINT`.

### 7.6 Error codes

| Code | Meaning |
| --- | --- |
| `E_PARSE` | not Shipside JSON, or over a size limit |
| `E_NONCANONICAL` | a payload is not in canonical form |
| `E_SCHEMA` | a member is missing, has the wrong type or violates a rule in §3-§7 |
| `E_KEYID` | a key is stored under an id that is not its hash |
| `E_PAYLOAD_TYPE` | envelope of the wrong type |
| `E_ROOT_VERSION` | root chain not consecutive |
| `E_ROOT_SIGNATURES` | a new root lacks the old or its own root threshold |
| `E_HOLDERS` | a new root adds a key without its proof of possession, moves a key to another holder, or changes a holder's keys without that holder's consent or a recovery marker |
| `E_ROOT_EXPIRED` | newest root expired |
| `E_ROOT_ROLLBACK` | newest root older than one accepted before |
| `E_TARGETS_SIGNATURES` | targets lacks the root's targets threshold |
| `E_TARGETS_EXPIRED` | targets expired |
| `E_TARGETS_ROLLBACK` | targets older than one accepted before |
| `E_PRODUCT` | release is for another product |
| `E_CHANNEL` | release is for another channel |
| `E_NO_DELEGATION` | targets delegates no role for the product |
| `E_RELEASE_SIGNATURES` | release lacks the product role's threshold |
| `E_BUILDER` | builder not approved for the product |
| `E_FLOOR` | sequence below the floor |
| `E_REKOR_ENTRY` | log entry missing, malformed or for another digest |
| `E_REKOR_SIGNER` | log entry not under a counted signer |
| `E_REKOR_INCLUSION` | inclusion proof does not verify |
| `E_REKOR_CHECKPOINT` | checkpoint unknown, mismatched or badly signed |
| `E_ARTIFACT` | (artifact check, §7.7) artifact not listed, or wrong size or digest |

Verifiers MUST NOT crash, hang or allocate unboundedly on any input; every failure is one of these codes.

### 7.7 Artifacts

After verification, a caller checks each artifact it installs: the byte length equals `size` and `SHA-256` equals `sha256` for the artifact of that `name`. Every verifier library offers this check (`verifyArtifact(statement, name, bytes)` or a digest form) and refuses an artifact the statement does not list, a wrong size or a wrong digest with `E_ARTIFACT`.

## 8. What signer tools check before signing

Verifiers check signatures, thresholds, logs, builders and versions. Humans sign only after their own tool checked, from bytes it fetched and parsed itself and never from text supplied by a server, the ledger, chat or CI.

### 8.1 Signer state

A signer tool holds, per channel, its own **pinned root** (configured at enrollment from the ceremony record, never taken from the ledger, a link or a command line pasted from chat) and a **signer state** it updates only after a successful review: for every root and targets version it verified, that version's signing digest; and for each product the newest release (sequence and release id) it verified. A ledger envelope whose version is recorded with a different digest is refused. When the tool signs root or targets version N it records N's digest as a pending floor, so a ledger that later withholds that version is refused. Metadata reviews (§8.3) run the same log search as release reviews, under every root and targets key of every verified root. The tool's home is the user's account home from the system user database; environment variables that relocate it are refused. Pinned roots (including the first pin of a channel), log endpoints and the dev/staging marking of a channel change only interactively (a terminal confirmation; never from arguments alone), a channel is marked dev or staging only while its state is empty, and a key that appears in any non-dev pinned root is never used with dev overrides. Before choosing the newest release (§8.2 step 2), the tool also learns of releases it did not review itself: it searches the log for every entry under every key of the product's role (in every verified targets version) and requires each entry's digest to be the release id of a ledger release whose bundle verifies, or the signing digest of a verified root or targets envelope. Any other entry stops the review (`E_UNEXPLAINED`), and a tool that cannot reach the log refuses to sign. Log endpoints come from the tool's own configuration, keyed by the log's origin and public key; overrides from the command line (a different log URL, a local dev log, a trusted root) are accepted only for dev and staging channels. Without this, a release signed by the other honest signer and the compromised key, then hidden from the ledger, would let this signer link to an older release and miss a regression (`Review.tla`, row `Signer state lacks a release the other signer signed (ledger hides it)`).

The tool establishes **current trust** by verifying the ledger's root chain and newest targets from the pinned root at the real time, with the signer state as `rootVersion` / `targetsVersion` floors (an operator who deletes newer metadata from the ledger is refused, not believed).

### 8.2 Release statements

1. the statement is canonical and well-formed (§6); the tool displays only parsed fields;
2. the predecessor link, against the **newest** release:
   - a ledger bundle counts (as a candidate or as the explanation of a log entry) only if its statement's product, channel and sequence equal its path; a bundle at another path is refused, not ignored;
   - the newest release of the product and channel is the highest-sequence release in the ledger whose bundle verifies (every directory is listed, without scan limits), its sequence MUST be at least the one in the signer state (`E_STALE`), and no log-explained release may have a sequence at or above it other than itself;
   - `predecessors` MUST contain the newest release's id, `previousCommit` MUST equal its `source.commit`, and `sequence` MUST be greater than its sequence;
   - a predecessor's bundle is verified either under current trust (its release envelope against the current targets' delegation, with expiry ignored), or by its release id being the one recorded in the signer state; a predecessor that verifies only under old trust is refused (a revoked key plus one current key could otherwise mint one);
   - an empty `predecessors` list (a first release) is refused unless the signer passes an explicit first-release flag after seeing a warning;
3. the commit range: `previousCommit` is an ancestor of `commit` in `source.repository` (GitHub compare API: status `ahead`), the predecessor's `source.repository` is the same, and the tool links the compare view for review;
4. provenance, for every artifact: the provenance bundle in the release's attachments hashes to `builder.provenance[].sha256`; it verifies against the builder's definition in the current targets (for `github-actions`: Fulcio certificate chain to the pinned Sigstore root, OIDC issuer, Build Signer URI and Build Signer Digest equal to the approved reusable workflow and commit, Runner Environment `github-hosted`, Source Repository URI equal to `source.repository`, Source Repository Digest equal to `source.commit`, the DSSE signature by the certificate key, and the signature time inside the certificate's validity proven by a Rekor entry or an RFC 3161 timestamp from the pinned authority; and the attested `build-manifest.json` (same identity) whose `runner` and `docker` are an allowed mode of the builder (§5.3) and whose `hostedRunner` is `true`, and which is the one subject named `build-manifest.json` **of the same attestation** as the artifact, with a matching digest (two calls of the builder in one run share an identity, so a manifest from another attestation proves nothing about this artifact); for `dsse-key`: the DSSE signature by the builder's listed keys and its Rekor entry); and its in-toto subject digest equals the artifact's `sha256`;
5. `floor` is not above `sequence`;
6. the product policy (§5.4): when it requires a rebuild for the statement's channel, the rebuild matches. A product whose approved builder for the statement is `dsse-key` MUST have a rebuild policy covering the channel, or the tool refuses (a self-hosted builder runs on infrastructure the operator controls). A tool that cannot rebuild (the iOS app) refuses to sign when a rebuild is required and says to sign on a machine that can.

The rebuild runs only after the human has seen the review summary and confirmed it, from a fresh clone at `source.commit`, with git hooks and filesystem monitors disabled. The build is the release's own code and may fetch more, so for production channels it MUST NOT run on the account that holds the signer's pinned roots, state or keys: the signer runs `shipside-signer rebuild` on a separate machine or disposable VM that holds no signer material, and passes the outputs file it writes to `sign --rebuild-output FILE`, which compares it with the statement. Rebuilding on the signer's own account is allowed only for dev and staging channels. Signer tools write signature files without following symbolic links and refuse a ledger path that contains one.

**Channel binding.** Root and targets payloads carry `x-shipside.channel` (an id). Signer tools sign a root or targets payload only if its `x-shipside.channel` equals the channel being signed for, and refuse to pin a root that shares a key with any verified root of another channel; one payload can therefore never collect signatures under two channels. Verifiers ignore the member (channel separation for clients comes from separate roots and the statement's `channel`).

### 8.3 Root and targets metadata

A tool signs a new root or targets version N only after it:

1. verified version N-1 from the pinned root under current trust (§8.1) — never a previous version read unverified from the ledger. An N-1 that meets its threshold only under an older root (not the current one) is accepted only if its signing digest is recorded in the signer state; otherwise the tool refuses (a revoked key plus one current key could forge it);
2. displayed the complete new document (every key with its full key id, every role, every delegation and builder) and a structured diff against the verified N-1, including, for every product, the effective delegation (§5.2) before and after;
3. checked that the signer's own key is in the role whose threshold this signature is meant to meet (the old root's root role for a root; the root's targets role for targets), and refused otherwise;
4. for a root: when the signer's own holder gains a key (the signer's holder is resolved in the old root and in the new root, so a signer retiring the very key they sign with is still asked), shown a separate warning and required the signer to type the first 8 characters of the new key's id as shown on the new device (the signature is that holder's consent, so it must not be given for a key the signer does not hold); labelled every added holder as a new signer to confirm on a ceremony call; shown every holder change (keys added, removed or replaced per holder, holders added or removed, `recovery` markers, `rootOnly` holders) and checked the holder rules of §7.3 step 2.5 against the signatures collected so far, saying which signatures are still required (the new key's own proof of possession; the holder's consent);
5. for a root that adds a key: checked its enrolment evidence in the ledger at `trust/enrolment/<key id>/`. For `yubikey-piv` keys this is the PIV attestation certificate for slot 9c and the device's intermediate certificate (`attest.pem`, `intermediate.pem`): the chain MUST verify to a Yubico attestation root pinned in the tool, through intermediates that are also pinned in the tool (only the device's own `intermediate.pem` comes from the ledger), the attested public key MUST equal the key, and the attested policies MUST be PIN policy ONCE or ALWAYS and touch policy ALWAYS. For `secure-enclave` keys no third-party attestation exists; the tool requires `x-shipside-hardware: "secure-enclave"` and accepts it only on the signer's own confirmation for their own holder (above) or on the other holders' confirmation at a ceremony call; a ledger file is not evidence. Shipside signer tools create Secure Enclave keys only with user presence. The tool refuses any other hardware value outside dev channels.

Each of these refusals is local: a tool that cannot check something refuses to sign.

## 9. Ledger layout

A ledger is a git repository (or directory) that records every signed envelope so the monitor can explain every log entry:

```text
trust/root/<version>.json                    root envelope (with its rekor proof)
trust/targets/<version>.json                 targets envelope
trust/<root|targets>/<version>.payload.json  draft payload awaiting signatures (canonical)
trust/<root|targets>/sigs/<version>/<keyid>.json  signatures on a draft
releases/<product>/<channel>/<sequence>/
  statement.json                             payload bytes (canonical)
  sigs/<keyid>.json                          {"keyid": "…", "sig": "<base64 DER>"}
  provenance/<artifact>.sigstore.json        builder provenance (Sigstore bundle or DSSE)
  build-manifest.json                        github-actions builders: the attested build manifest, also listed in the statement's artifacts (signer tools check its size and sha256 against that entry)
  bundle.json                                the assembled bundle
```

Signer tools verify a predecessor's bundle for its signatures, thresholds and log proofs with `now = 0` (historical check: the predecessor's metadata may have expired since), and the current trust with the real time.

Git tags `shipside/<product>/<channel>/<sequence>`, `shipside/root/<version>` and `shipside/targets/<version>` point at the commit that adds the corresponding envelope. The monitor pins the root and walks the verified chain. It searches every log listed by any verified root, mapping each listed log (origin and key) to an endpoint from its own configuration and treating a listed log without an endpoint as a finding; any change to a root's log list is a finding too. The governing root of a targets or release envelope is the newest root **logged before it** (log order, not git history, which the operator controls); an envelope that verifies only under an older root than its governing root is a finding, so one signed by a revoked key plus a current key after the rotation is caught however its tag is placed. it watches every key that appears in any verified root or targets version (root, targets and every delegated role). A log entry under a watched key is **explained** exactly when its digest is the signing digest of an envelope that (a) is stored at its own path above (`trust/…/<version>.json` or `releases/…/bundle.json`, never inside `attachments` or elsewhere) in a commit a `shipside/…` tag points at, and (b) verifies under the chain: a root or targets envelope meets its thresholds, a release bundle passes §7.3 with expiry ignored. Every other entry is a finding, and so is a release whose counted signatures come from fewer than 2 distinct holders, every holder change (a recovery marker, a holder added or removed, the first registry, a key added to a holder, any point ever under two holders), (resolved with the governing root's registry), an entry from a log the trusted root does not list, a tag whose envelope does not verify, and a release whose `predecessors` does not contain the previous published release of its product and channel (a fork).

## Appendix A. Product profiles

A profile fixes the shape of `custom` for a kind of product so every verifier can expose it typed. The core algorithm (§7.3) does not change; a verifier that implements a profile offers an accessor that parses `custom` strictly and fails with `E_SCHEMA` when it does not match. Callers that rely on a profile MUST use the accessor rather than reading `custom` themselves.

### A.1 `nitro`: AWS Nitro Enclave images

```json
"custom": {"nitro": {"pcr0": "<96 hex>", "pcr1": "<96 hex>", "pcr2": "<96 hex>"}}
```

- `custom` has exactly the member `nitro`; `nitro` has exactly `pcr0`, `pcr1`, `pcr2`, each 96 lowercase hex characters (SHA-384 measurements of the enclave image file).
- `sequence` is the release version compiled into the image (so it moves the PCRs). Successor rules (key forwarding, D14): the successor's `predecessors` contains the giver's release id and its `sequence` is greater than the giver's.
- The image file (`.eif`) is listed in `artifacts`; attestation compares PCRs, so the PCRs, not the file digest, are what the enclave and its clients check against an attestation document.
- An attestation binds a release by carrying the 32-byte release id (§4) in its `user_data`.
- Staging images are released on channel `staging` under a separate dev root (D9); production images compile in only the production root and request channel `production`.

## Appendix B. Clarifications (normative)

These settle points the text above left open; the vectors follow them.

1. Within one document, every schema check runs before any key id check: a document with both a schema error and a key id mismatch fails with `E_SCHEMA`.
2. Unknown members are allowed (and ignored) in key objects including `keyval`, in TUF metadata, in the bundle, in envelopes, in signature objects and in the `rekor` object. Only the release statement (§6, outside `custom`) is closed.
3. `source.previousCommit` MUST be 40 hex when `predecessors` is non-empty. When `predecessors` is empty it MAY be 40 hex (a product's first release under Shipside that continues an earlier history) or empty; signer tools warn in both cases.
4. Rekor codes: a `body` that is not valid base64 is `E_SCHEMA`; a body that is not Shipside JSON, is not a `hashedrekord` v0.0.1 entry or records another digest is `E_REKOR_ENTRY`; a missing or malformed `spec.signature`, a malformed PEM, a key that is not a counted signer or a signature that does not verify is `E_REKOR_SIGNER`.
5. PEM: base64 lines may have any non-zero length; empty lines between header and footer are an error (`E_REKOR_SIGNER`); line breaks are `\n` only.
6. The 1 MiB payload limit also applies to `trustedRoot` (`E_PARSE`).
7. Checkpoints: try every matching trusted log (§4.3). Only exact `origin` entries ignore the signature line's name.
8. RFC 9162 inclusion alone does not bind `treeSize` (some proofs verify under several sizes); the checkpoint check (§4.3) is what binds it, which is why both are required.
9. A checkpoint signature line is `— <name> <base64>` with a non-empty name (no spaces inside it) and exactly one space before the base64; a line without a name (`— <base64>`) is ignored like any other non-matching line.
10. A present `x-shipside-hardware` outside `"yubikey-piv"`, `"secure-enclave"`, `"dev"` is `E_SCHEMA`.
11. Every member in the §6 table, including `custom`, is REQUIRED.
12. Size limits are inclusive: 8 MiB = 8388608 bytes, 1 MiB = 1048576 bytes; a size equal to the limit is accepted.
13. The payload size limit applies to the decoded bytes, after the base64 check: invalid base64 is `E_SCHEMA` first, an oversized decoded payload `E_PARSE`.
14. `dsse-key` builder provenance: `dsse.keys` are bare points, so signatures are matched to keys by trying each listed point (the signature's `keyid` is ignored); the count is the number of distinct listed points with a verifying signature, compared with `dsse.threshold`.
15. Delegations (§5.2): duplicate role names are `E_SCHEMA`, and no string may appear more than once among all roles' `paths` (within one role or across roles), whether or not it is a valid id.
16. CLIs read `trustedRoot` and bundle files byte for byte; no tool strips or adds whitespace or newlines.
17. Holders (§3.1), order within one root document: first every other schema check (`E_SCHEMA`), then the key id checks (`E_KEYID`), then the holder registry checks (`E_SCHEMA`), which need the recomputed key ids to resolve points. A key id listed by a holder but absent from `keys` is `E_SCHEMA` in that last pass.
18. Holder details (§3.1): shape checks of the registry (holder id syntax, 1 to 2 key ids per holder, no key id twice under one holder, `rootOnly` and `recovery` booleans where absent means false) are part of the first schema pass; only checks that need resolved points (a listed key id absent from `keys`, a point under two holders, a key under no holder decided by point, a `rootOnly` point in `roles.targets`) run in the last pass. `x-shipside-review` other than `"full"` is `E_SCHEMA`; `x-shipside-full-review` is an array of 0 to 16 ids.
19. Once a root has a holder registry, every later root MUST have one: a root chain step from a root with a registry to one without is `E_HOLDERS` (otherwise a rotation could drop the registry and let one person's two keys count twice).
20. `rootOnly` scope: a `rootOnly` holder's keys MUST NOT appear in `roles.targets` or in any delegated role; other members of `roles` are not checked. A holder that is `rootOnly` in `R` MUST stay `rootOnly` in every later root (removing the flag is `E_HOLDERS`), so the break-glass key can never be promoted into a release role.
21. The full-review rule looks at the key object of the key id that the verifying signature names (in `delegations.keys`), not at other key ids of the same point.

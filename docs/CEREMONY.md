# Key ceremony guide

This guide covers every change to who can sign: the first enrollment, replacing a lost key, adding or removing a signer, changing a threshold, renewing expiry, and the break-glass YubiKey. Every procedure ends in a new root or targets version that is signed, logged in Rekor and tagged, so the monitor can explain it (FORMAT §9). Read `spec/DESIGN.md` D1, D3 and D13 first.

Commands below use `shipside` (the release tooling in `tools/`) and `shipside-signer` (the macOS signer CLI in `swift/`). The [iOS app](../ios/README.md#add-an-iphone-to-a-second-channel) can sign roots with an iPhone Secure Enclave key. Use the Mac CLI for targets.

## Rules for every ceremony

- All signers on one video call, cameras on. Each shares their screen while they act.
- Everyone works from the same commit of this repository: each runs `git rev-parse HEAD` and reads it aloud.
- Each signer builds the signer CLI from that commit themselves, and signs it ad hoc with the smart card entitlement (without it CryptoTokenKit hides every YubiKey from the tool: "CryptoTokenKit smart card services are not available"):

  ```bash
  cd swift && swift build -c release
  codesign -f -s - --entitlements shipside-signer.entitlements .build/release/shipside-signer
  ```

  Read `Sources/ShipsideSigning` and `Sources/shipside-signer` before trusting them.
- Every key id and every payload digest that matters is read aloud by its owner and written down by the others. A difference stops the ceremony.
- Nothing produced during a ceremony is secret: key objects, payloads, signatures and Rekor proofs are all public. PINs, PUKs and management keys are secret and never typed anywhere but the device's own prompt or `ykman`.
- Never upload a test payload to the public Rekor. It is permanent, and the monitor would rightly flag it. Rehearse with a dev root (`shipside trust init --dev`) and the dev log.

## 1. Enrollment (first ceremony)

### 1.1 Create the keys (each signer, on their own hardware)

Accepted hardware: a YubiKey 5 (firmware 5.3 or newer) or an Apple Secure Enclave (a Mac with Apple silicon or a T2 chip, or an iPhone). Nothing else.

**Secure Enclave on a Mac**

```bash
swift/.build/release/shipside-signer keygen --label release
```

The key is created inside the Secure Enclave with user presence required for every signature. The file under `~/.shipside-signer/` is only a handle that this Mac's Secure Enclave can use; copying it copies nothing usable elsewhere. If the Mac is lost or wiped, so is the key (§2 replaces it).

**Secure Enclave on an iPhone**: Shipside Signer app → Keys → enter the channel → Create Secure Enclave key (Face ID). Use a different key for each channel.

**YubiKey** (with `ykman`):

```bash
ykman piv reset                                      # only for a new or repurposed key
ykman piv access change-pin                          # default 123456 → your PIN
ykman piv access change-puk                          # default 12345678 → your PUK
ykman piv access change-management-key --generate --protect   # random key, stored PIN-protected on the device
ykman piv keys generate --algorithm ECCP256 --pin-policy ALWAYS --touch-policy ALWAYS 9c pub.pem
ykman piv keys attest 9c attest.pem
ykman piv certificates export f9 intermediate.pem
```

(`shipside-signer attest --yubikey --out <dir>` writes the same two files.) Check the attestation against Yubico's attestation roots, downloaded from Yubico's website on the call, with their SHA-256 compared between two signers and with the digests pinned in `swift/Sources/ShipsideSignerCore/YubicoPins.swift`. Firmware before 5.7.4 chains to "Yubico PIV Root CA Serial 263751" directly; 5.7.4 and later chain to "Yubico Attestation Root 1" through two published intermediates (`ykman info` shows the firmware):

```bash
curl -sSfO https://developers.yubico.com/PKI/yubico-piv-ca-1.pem        # firmware before 5.7.4
curl -sSfO https://developers.yubico.com/PKI/yubico-ca-1.pem            # firmware 5.7.4 and later
curl -sSfO https://developers.yubico.com/PKI/yubico-intermediate.pem
openssl x509 -in yubico-ca-1.pem -outform DER | shasum -a 256          # compare aloud
cat intermediate.pem yubico-intermediate.pem > chain.pem
openssl verify -CAfile yubico-ca-1.pem -untrusted chain.pem attest.pem   # or -CAfile yubico-piv-ca-1.pem -untrusted intermediate.pem
openssl x509 -in attest.pem -noout -pubkey | diff - <(openssl pkey -pubin -in pub.pem)
openssl asn1parse -in attest.pem | grep -A1 41482.3.8      # PIN/touch policy: [HEX DUMP]:0302 = PIN ALWAYS, touch ALWAYS
```

Keep `attest.pem` and `intermediate.pem` with the ceremony record. Then read the key object:

```bash
swift/.build/release/shipside-signer pubkey --yubikey
```

Each signer prints their key object and key id. Each reads the **whole** key id aloud (64 hex characters, in groups of four); the others write it down and compare it character by character with the payload in §1.3. A partial comparison is not enough: unknown members in a key object change the key id cheaply, so a prefix and suffix can be ground.

Each signer then configures their tool with the pinned root for the channel (`shipside-signer config --channel production --root trust/root/1.payload.json`, after §1.3), so later reviews never take the root from the ledger or a pasted command. The first pin is interactive: the tool shows the root's sha256 and asks for the channel name and the first 8 hex characters; compare them with the ceremony record. A root pinned at version 1 is also the channel's **genesis root**, the anchor from which the tool verifies the ledger's root history.

### 1.1a Pin the Yubico attestation roots (once, before any YubiKey is enrolled)

Signer tools check every YubiKey's attestation against Yubico's attestation certificates, pinned in the tool's source (`swift/Sources/ShipsideSignerCore/YubicoPins.swift`, each certificate with the SHA-256 of its DER): the two roots "Yubico PIV Root CA Serial 263751" (firmware before 5.7.4) and "Yubico Attestation Root 1" (5.7.4 and later), and the five intermediates a device's f9 certificate may chain through (Attestation Intermediate A 1 and B 1, PIV Attestation A 1, B 1 and B2 1). A device's f9 certificate is the only certificate taken from the ledger; every other link must be pinned. Without the pins the tools refuse any root that adds a YubiKey. Two signers each download the certificates on their own machines from developers.yubico.com/PKI (`yubico-piv-ca-1.pem`, `yubico-ca-1.pem`, `yubico-intermediate.pem`), compare the SHA-256 of each DER aloud with the pinned digests, and everyone rebuilds the signer tool from the reviewed commit that pins them.

### 1.2 Pin the transparency log

One signer fetches the log's public key and current origin; a second does the same on their own machine; they compare:

```bash
curl -s https://rekor.sigstore.dev/api/v1/log/publicKey | openssl pkey -pubin -noout -text
curl -s https://rekor.sigstore.dev/api/v1/log | jq -r .signedTreeHead | head -1     # the origin line
```

For a new service whose readers support §5.1, use `--rekor-v1 <hex point>` in place of the exact `--log` below to authorize future numeric tree IDs signed by the same Rekor v1 key. Review the explicit `rekorV1` field and key together. A root pinned to the retired tree still needs a transition logged under its existing policy.

### 1.3 Root version 1 and targets version 1

`shipside trust init` writes both draft payloads in one step: `trust/root/1.payload.json` (holders, thresholds, logs) and `trust/targets/1.payload.json` (product delegations, approved builders, product policies). It never signs. One signer prepares the inputs; everyone checks them.

The approved builder (§5.3). The commit is the one the product repository's release workflow pins in `uses: at-inc/shipside/.github/workflows/build.yml@<commit>`, and the mode is the one that workflow runs:

```bash
shipside trust builder github --workflow at-inc/shipside/.github/workflows/build.yml --commit <pinned commit> \
  --products cave --sigstore public-good --mode ubuntu-24.04-arm,docker > builders/github-build.json
```

`--sigstore` names the Sigstore instance that signs the builder's attestations, and that is decided by the visibility of the product repository that calls the builder: `public-good` (Fulcio and the public Rekor log) for a public repository, `github` (GitHub's own instance, with RFC 3161 timestamps) for a private one. The signer apps check provenance only against the instance the builder entry names, so when a product repository changes visibility, its builder entry needs a targets update before its next release.

The product policy (FORMAT §5.4). For CAVE, production signers rebuild the enclave image from the statement's commit on a separate machine and compare the three PCRs before signing, because the docker build mode alone is not trusted. `cave-policy.json`:

```json
{"rebuild": {"channels": ["production"], "command": ["tools/build.sh"],
  "compare": {"kind": "nitro-pcrs", "path": "enclave/out/pcrs.json"}}}
```

`tools/build.sh` reads the channel and sequence from the committed `cave-release.json`. They are compiled into the image, so a checkout that disagrees with the statement produces different PCRs and the comparison fails.

Write the payloads:

```bash
shipside trust init --ledger . --channel production \
  --holder signer-a=a-mac.key.json,a-yubikey.key.json --holder signer-b=b-mac.key.json,b-iphone.key.json --holder signer-c=c-mac.key.json \
  --root-threshold 2 --targets-threshold 2 \
  --log "rekor.sigstore.dev - <origin id>=<hex point>" --days 730 \
  --role cave --role-key a-mac.key.json+full --role-key a-yubikey.key.json --role-key b-mac.key.json+full --role-key b-iphone.key.json \
  --role-key c-mac.key.json+full --role-threshold 2 --role-full-review production \
  --builder builders/github-build.json --product-policy cave=cave-policy.json --targets-days 365
```

(Holder ids and key file names are placeholders.) Each signer is one **holder** with one or two keys, for example a Mac Secure Enclave key for full reviews and a YubiKey for signing from a phone; thresholds count holders, so a signer's two keys together still count once (FORMAT §3.1, DESIGN D16). `KEY+full` marks a key used where the signer reviews the full diff and rebuilds; `--role-full-review production` requires one such key among a production release's signatures. Before signing, each holder checks that their key ids, and only theirs, are under their holder id, and that `x-shipside.products.cave` in the targets payload is the policy above. YubiKey enrolment evidence (`attest.pem`, `intermediate.pem` from §1.1) goes to `trust/enrolment/<key id>/`; the signer tools refuse to sign a root that adds a YubiKey without it. Add the break-glass key now if you use one (§6).

Each signer signs the root, then the targets; the tool shows the whole parsed content before asking for the touch or Face ID:

```bash
swift/.build/release/shipside-signer sign-metadata --ledger . --channel production --kind root --version 1 (--label release | --yubikey)
swift/.build/release/shipside-signer sign-metadata --ledger . --channel production --kind targets --version 1 (--label release | --yubikey)
```

A root version 1 has no predecessor, so it needs only its own threshold; it is still signed and logged so the monitor sees it. For each kind, upload one signature to Rekor, assemble the envelope and tag it:

```bash
shipside rekor upload --ledger . --kind root --version 1
shipside trust envelope --ledger . --kind root --version 1        # writes trust/root/1.json
shipside rekor upload --ledger . --kind targets --version 1
shipside trust envelope --ledger . --kind targets --version 1     # writes trust/targets/1.json
git tag shipside/root/1 && git tag shipside/targets/1 && git push --tags
```

### 1.4 Changing products, builders or policies later

`shipside trust bump targets --ledger . --channel production` writes the next targets version from the newest published one, so delegations, builders and product policies carry over. It takes the same `--role`, `--builder`, `--revoke-builder`, `--product-policy P=FILE` and `--remove-product-policy P` options. Sign, upload, envelope and tag it as above. A new builder commit needs a new targets version before the product repository pins it.

### 1.5 Compile the root into the verifiers

The canonical payload `trust/root/1.payload.json` is what clients and enclaves compile in as `trustedRoot`. Its SHA-256 goes into each product's release notes; every product updates in one change set. Production builds compile in only the production root; dev builds only the dev root (D9).

### 1.6 Rehearse a release on the dev root

Run `tools/e2e-dev.sh` once on each signer's machine, then one dev release end to end with real hardware keys enrolled into a dev root. Do not use the production root for rehearsals.

## 2. Replacing a lost or compromised key

1. Enroll the replacement key (§1.1). For a compromised key, also check the monitor's issues for entries under it.
2. Write root version N+1: the old key out, the new key in, in every role it held. Bump `version`; keep or shorten `expires`.
3. Signatures needed: the root threshold of version N (the remaining old keys) **and** the root threshold of version N+1 (which may include the new key) (D13). With three signers and one key lost, the two remaining signers satisfy both.
4. Write targets version M+1 with the same change in every product role. Sign with the root's targets threshold of root N+1.
   The signers of targets M+1 must be ones whose tools already verified and recorded targets M (every enrolled signer's tool does so at each review). A newly enrolled replacement key's owner pins the root and reviews afterwards; their tool refuses to sign a targets version whose predecessor it never recorded under an older root (FORMAT §8.3).
5. Upload, assemble, tag both. Clients pick up the new root from the next bundle they receive; the root chain in each bundle carries them forward.
6. A signer who pins the new root directly (for example the owner of the replacement key) pins version N+1 together with the genesis root, root version 1's payload from the ceremony record: `shipside-signer config --channel production --root trust/root/<N+1>.payload.json --genesis <root v1 payload>`. The tool shows the genesis root's sha256 and asks for its first 8 hex characters; compare them with the record from §1.3. The tool verifies the ledger's chain from that genesis root to the pinned root (FORMAT §7.3 step 2.5, History) and refuses a ledger whose root 1 differs. A tool configured before genesis roots were recorded refuses until the signer runs `shipside-signer config --channel production --genesis <root v1 payload>` once.

If two keys are lost at once, the remaining signer alone cannot meet a threshold of 2. Use the break-glass key (§6). Without one, the only way forward is a new root compiled into new client builds, which every user must install.

## 2a. Enrolling a second key for a signer

A signer who wants a second key (say a YubiKey for the phone next to their Mac key) does it through a root change; nobody can add a key in another signer's name.

1. Create the key on the new hardware (§1.1) and put its enrolment evidence under `trust/enrolment/<key id>/`.
2. Write root N+1 with the key added to that signer's holder (`shipside trust bump --kind root --add-key signer-a=a-yubikey.key.json`). A holder may have at most two keys.
3. Signatures needed, all checked by every verifier (FORMAT §7.3 step 2.5):
   - the old root threshold (two holders) and the new root threshold;
   - **proof of possession**: the new key itself signs root N+1;
   - **holder consent**: one of the signer's existing keys signs root N+1 (it may also be one of the two threshold signatures).
4. If the signer should also sign releases with the new key, write targets M+1 adding it to the product roles (it must be registered in the root first). For products whose role requires a fully reviewed signature on a channel (`x-shipside-full-review`, for example an enclave's production channel), mark the laptop key `x-shipside-review: "full"`; a phone-only approval then never ships such a release on its own.
5. Upload, assemble and tag as usual.

## 2b. Losing one of a signer's two keys

The signer still holds their other key, so nothing is urgent: they keep counting as one holder.

1. Write root N+1 removing the lost key (and targets M+1 removing it from product roles). Removing a key needs no consent beyond the usual thresholds.
2. Sign with the old and new root thresholds; the signer may sign with their remaining key.
3. To replace the lost key, follow §2a (the remaining key gives consent).

If a signer loses **both** keys, follow §2: the other holders write a root that replaces the signer's keys and marks the holder `"recovery": true` (`shipside trust bump --kind root --recover signer-a=new.key.json`). The marker is mandatory when the holder cannot consent, and every signer's diff and the monitor show it. The new key still signs as proof of possession.

## 3. Adding or removing a signer

Same as §2: a new root version (and a new targets version for product roles) signed by the old threshold and the new threshold. Adding a fourth signer at threshold 2 means any two of four can release; consider raising the threshold (§4) at the same time.

## 4. Changing a threshold

Write root N+1 with the new thresholds. It needs the old root threshold (old keys) and the new root threshold (new keys and thresholds). Never lower a threshold to 1 (D1). Product role thresholds change in a targets version.

## 5. Renewing expiry

Root expires after at most two years and targets after at most one (D3). An expired root or targets stops new releases everywhere (installed software keeps running). Renew one month ahead: same metadata, `version` + 1, new `expires`, the usual signatures. Put the dates in the team calendar at every ceremony.

## 6. Break-glass YubiKey

A break-glass key lets the team recover when two signers lose their keys at once. Its custody must never let one person act alone.

- It is a YubiKey enrolled like any other (§1.1, attestation checked), registered as its own holder with `"rootOnly": true` (`--root-only break-glass`), listed **in the root role only**, never in targets or product roles; verifiers reject a root or targets that uses it anywhere else. It cannot sign a release or a builder approval directly; it can only help sign a new root.
- **Enrollment by a non-signer.** A person who is not a signer (the custodian's witness) resets the key and sets a random PIN, PUK and management key, generated with dice or a random generator whose output is never on camera. The signers watch the procedure (hands, devices, envelope), not the values: the witness writes PIN and PUK on a card face down and seals it in a tamper-evident envelope on camera. No signer ever sees the PIN or PUK.
- **Split custody, none held by a signer.** The key goes in a tamper-evident bag in a safe controlled by a custodian who is not a signer; the PIN envelope goes to a second non-signer custodian. Bag and envelope serial numbers are in the ceremony record. Using G requires both custodians and one signer, all on a recorded call.
- If the team cannot staff two non-signer custodians, raise the root threshold to 3 instead (root keys {A, B, C, G}): normal root changes then need all three signers, or two plus G, and G with one signer is never enough.
- Using it is a root change like any other: logged, tagged, visible to the monitor. An unexpected root change under the break-glass key is an incident.
- Check the bag, the envelope and the key's attestation once a year at the expiry renewal (§5), and re-seal.

## 7. Ceremony record

After each ceremony, commit `ceremonies/<date>.md` to the ledger with: who attended (roles, not necessarily names in a public ledger), the commit of this repository used, every key id with its hardware kind, YubiKey attestation files, the payload digests signed, the Rekor log indices, the tags created, and the next expiry dates.

# Shipside Signer (iOS)

A SwiftUI app (iOS 17+) for reviewing and signing Shipside releases and root changes on a phone. It runs the signer checks in FORMAT §8 and signs with a Secure Enclave key (Face ID). Release signing also supports a YubiKey over NFC, USB-C or Lightning. It depends on the local Swift package in `../swift` (ShipsideVerify, ShipsideProvenance, ShipsideSigning) and on Yubico's YubiKit.

## Build

The Xcode project is generated from `project.yml` with [XcodeGen](https://github.com/yonaskolb/XcodeGen). The generated `ShipsideSigner.xcodeproj` is small and deterministic, so it is committed; after editing `project.yml`, regenerate it and commit both:

```sh
cd ios
xcodegen generate
xcodebuild -project ShipsideSigner.xcodeproj -scheme ShipsideSigner \
  -destination 'platform=iOS Simulator,name=iPhone 18 Pro' test
```

To build for a device, copy `Local.xcconfig.example` to `Local.xcconfig` (git-ignored) and set `DEVELOPMENT_TEAM`. NFC tag reading needs a paid developer team with the NFC capability.

## Add an iPhone to a second channel

1. Update the app in place with the same signing team, bundle ID and Keychain access. In **Keys**, compare **Original key** with the full ID from your previous ceremony. The app keeps the original Keychain item in place. If it is missing, check the app identity and biometrics before proceeding.
2. In **Settings → Pin a root**, enter the channel (for example `example-channel`) and its canonical version 1 root payload from the independent ceremony record. Check the SHA-256 and every key ID with the signers. Keep the original pin as the chain advances. For a private ledger, configure a read-only GitHub token.
3. In **Keys**, enter the channel and select **Create Secure Enclave key**. Each channel has a separate Keychain account. Creation never replaces an existing item. Open the new key and use **Copy key object** to give the public JSON to the ceremony host. Compare the full key ID on the call. The membership display refers to the pinned version only.
4. The host prepares the next root in the channel ledger following [the second-key procedure](../docs/CEREMONY.md#2a-enrolling-a-second-key-for-a-signer). For example, from the ledger directory with the agreed public file in place, run the following command.

   ```sh
   shipside trust bump root --ledger . --channel example-channel --add-key signer-a=keys/signer-a-iphone.key.json
   ```

5. The host makes the draft available at a GitHub commit including the ledger history. In **Root** select the pinned channel, enter the proposed version, and use the ledger base URL, for example `https://raw.githubusercontent.com/<owner>/<ledger>/<40-hex-commit>`. Select **Review root**. The app runs the same metadata checks as the Mac CLI, including the log search. Compare the changes, holders, full IDs and signing digest on the call.
6. Sign the draft with the new iPhone key to prove possession. The existing Mac key must also sign to consent, and a different holder must sign to meet the two-person threshold. When approving a new key for your holder, check the new device and type the first eight characters of its key ID. For other holders’ new Secure Enclave keys, confirm the IDs on the call. Type the digest prefix and authorize with Face ID.
7. Save or share the signature JSON for `trust/root/sigs/<version>/<keyid>.json`. The host collects signatures, logs, assembles, publishes and tags the root. Confirm publication before erasing the Mac. The app records pending approvals locally and refuses conflicting versions. A root signature does not grant product signing rights. Use the Mac CLI for targets changes.

To replace a Mac later, keep the registered iPhone key, replace only the Mac key in the proposed root and use **Root** on the phone to consent. The new Mac proves possession and a second holder signs. Update the relevant product roles in targets. Each holder counts once.

## Release signing

The **Review** tab selects eligible Secure Enclave keys by channel and product role. A release that requires an independent rebuild still requires the [Mac workflow](../docs/OPERATOR.md). The app exports signatures for submission by the operator and uses read-only access to GitHub.

1. **Input.** The app takes a link `shipside://review?ledger=<https URL>&product=<id>&channel=<id>&sequence=<n>&release=<64 hex>[&pr=<n>]` (from the release bot's message) or the same values from a form. Every value is treated as an untrusted hint. The values are validated and used only to choose which files to fetch. They are never displayed.
2. **Fetch.** From the ledger (FORMAT §9) the app fetches the statement payload, the newest `trust/root` and `trust/targets` envelopes, the predecessor `bundle.json` files and the provenance attachments. The optional read-only GitHub token is kept in the Keychain. It is sent only to `api.github.com` and `raw.githubusercontent.com`, never to a ledger host taken from a link. Redirects are refused.
3. **Verify** (FORMAT §8.1 and §8.2). The app runs the shared review, ShipsideSignerCore's `reviewRelease`, which the macOS CLI also uses. It injects:
   - the ledger: `GitHubLedger`. It resolves the ref to one commit, lists every directory from that commit's recursive git tree, and reads files from the raw URL at that commit. A truncated tree is refused with `A_LEDGER_TRUNCATED`, so the listing is never silently partial.
   - the log endpoints: `https://<host>` for every log of the pinned root and of every root this signer verified before (the state's `rootLogs`), keyed by origin and key. A log first listed by a root the app has not verified yet has no endpoint, and the review refuses with `E_LOG`.
   - the GitHub compare check;
   - a provenance checker (ShipsideProvenance).

   The shared review checks:
   - the release id against the link;
   - current trust from the channel's **pinned root**. That root is compiled in (`ShipsideSigner/Resources/TrustedRoots/root-<channel>.json`) or pinned in Settings after the app shows every key id and you retype the channel. It is never taken from a link or the ledger.
   - consistency with the **signer state** (per-version digests and the newest release per product), kept in the Keychain;
   - that every ledger directory is listed, with no scan limit, and that each bundle is at its own path (`E_MISPLACED`);
   - the log search (`E_UNEXPLAINED`, `E_LOG`);
   - the link to the newest verified release (`E_STALE`, and a recorded release must not be replaced at the same sequence);
   - the commit range;
   - provenance and the build manifest;
   - the product policy.

   On top of that, the app refuses when:
   - a rebuild is planned: "rebuild required: sign with shipside-signer on a Mac";
   - the stored signer state is unreadable (`A_STATE_CORRUPT`, a hard error with no silent reset);
   - it is a first release that has not been confirmed a second time.

   The signer state is saved only after a review in which every check passed. It is saved by reloading the stored state under a lock and merging forward-only with the core's `record`, so concurrent reviews don't lose each other's updates. A failed save is shown (`A_STATE_NOT_SAVED`) and blocks signing until it succeeds. Before saving, the keys of every verified root are compared with other channels' pinned roots and the root keys in their signer states (DESIGN D9, `A_SHARED_KEYS`).
4. **Display.** The screen shows only values the app parsed itself, plus fixed text. The shared review's text lines are never displayed: they can quote ledger listings and error text. Its structured results are shown instead: failure codes, per-artifact provenance, the chosen predecessor and the compare status. Shipside strings are printable ASCII and are rendered with `Text(verbatim:)`. Errors appear as codes with fixed explanations (`Core/AppError.swift`). Text from links, servers, HTTP bodies and chat never reaches the screen. Commit, compare and pull-request links are built from the parsed repository and commits. Before opening one, the app shows its host and path and asks for confirmation.
5. **Sign.** Signing is possible only after every check has passed and the user confirms. The app signs the release id and checks the signature with ShipsideVerify. It outputs the signature file `{"keyid":"…","sig":"…"}` and the one-line form `shipside-sig/v1 <release id> <key id> <base64 sig>`, which can be copied, shared or posted to the pull request.

Keys:

- **Secure Enclave**: created in the app with CryptoKit, access control `.privateKeyUsage + .biometryCurrentSet`, so Face ID is required for every signature. Only the encrypted key handle is kept in the Keychain.
- **YubiKey PIV slot 9c**: uses the ShipsideSigning YubiKit backend over NFC or a wired connection. The PIN is typed into a secure field, passed to VERIFY PIN, and never logged or stored.

The Keys screen shows the key object JSON and the key id for the key ceremony.

## DEV mode (DEBUG builds only)

In a DEBUG build, Settings has a "Dev mode" toggle that enables the following:

- a software P-256 key labelled `"x-shipside-hardware": "dev"`, for the Simulator, which has no Secure Enclave;
- the DEV trust root for channel `dev`;
- the DEV sample ledger, with a "Review DEV sample" button on the review form, a DEV Sigstore trust (a test Fulcio CA and TSA standing in for GitHub's instance) and a DEV log (`devlog/entries.jsonl`, read by ShipsideSignerCore's `DevlogDirectory`) standing in for Rekor.

The sample lives in `TestData/DevData` and is regenerated with `python3 -I TestData/generate_ledger.py`, which requires the `cryptography` package and OpenSSL 3.4 or newer. Release builds exclude `DevData`, and all DEV code is compiled only under `#if DEBUG`.

## Tests

`ShipsideSignerTests` covers:

- channel key separation, duplicate insert refusal, root signatures for consent and proof of possession, Mac replacement, and refusals for stale state or an unavailable log;
- deep-link and repository parsing, ledger paths, and token scoping;
- the review pipeline against the DEV ledger: a passing review, plus refusals for a tampered statement, a release id mismatch, a missing or tampered predecessor, a commit range that is not ahead, a provenance digest mismatch, missing provenance, expired trust and a missing root;
- an end-to-end case: review, sign with a DEV key, then check with ShipsideVerify that the signature file parses, the signature verifies over the release id, and it counts toward a role listing the key.

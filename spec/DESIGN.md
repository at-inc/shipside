# Shipside design decisions

Each decision names the threat it answers (see `THREAT-MODEL.md`) and, where one exists, the formal model row that shows why the alternative was rejected (`tla/`, results in `tla/results.md`). The goal throughout: an attacker who fully controls the operator's infrastructure (CI, GitHub organization administration, the build cache, the deploy role, the chat workspace, the update server) can stop releases, but can never make a client or an enclave accept an artifact that two signers did not approve, and can never do so out of public view.

## D1. The root of trust is a 2-of-3 human threshold with hardware keys

Every release, every builder change and every key change is a statement signed by two of three people, each with a key that cannot leave its hardware: a YubiKey (PIV slot 9c, P-256, touch policy ALWAYS) or an Apple Secure Enclave key (user presence required). Nothing else is accepted as a signer key; the ceremony checks this (YubiKey attestation certificate against Yubico's PIV root; Secure Enclave key creation witnessed on a call) because no verifier can tell a software key from a hardware one. One key is never enough (`Threshold.tla`, row `Threshold 1`).

## D2. Humans review source and check provenance; approved builders do the building

Rebuilding every artifact on each signer's machine does not scale (a Chromium build takes about ten hours). Instead:

- Only SLSA Build L3 builders are allowed: a reusable GitHub Actions workflow on GitHub-hosted runners with GitHub Artifact Attestations, or a self-hosted builder whose image and signing key are listed.
- A builder is identified by its definition pinned by content: `github:<owner>/<repo>/<workflow path>@<40-hex commit>`. A builder is approved by listing it in the targets metadata, which takes the same 2-of-3 threshold and goes to Rekor. Changing the workflow file creates a new commit, so a new builder id, so a new approval. A builder referenced by branch or tag would let anyone who can push to that ref change the builder without approval (`Builder.tla`, row `Builder pinned by ref`).
- The builder binds source commit to artifact digest through signed provenance. Each signer's own tool verifies the provenance (certificate identity, workflow commit, source repository and commit, subject digest, transparency) before the human signs, and the statement records the digest of each provenance bundle so anyone can re-check later.
- Clients and enclaves do not parse X.509 or Sigstore bundles. They check that the statement is signed by the product role, logged, and names a builder approved for the product (`E_BUILDER`). Keeping X.509 out of four verifier languages keeps them small enough to audit; the provenance check happens at the two places where a decision is made (the signers' tools) and at the independent monitor and bot.
- What a human reviews is the range `previousCommit..commit`, which the tool proves is linked to the predecessor release and is a forward range in the repository. Skipping the link would let a compromised CI hide commits outside the shown range (`Review.tla`, row `Range not linked to predecessor`).

## D3. No online keys: no snapshot or timestamp roles

TUF's snapshot and timestamp roles protect against mix-and-match and freeze attacks using online keys. In Shipside every online key would be held by the operator, which is the adversary. Instead:

- every envelope carries a Rekor inclusion proof, so a published-but-hidden version cannot exist without leaving a public trace;
- root and targets expire (root after at most two years, targets after at most one), so a frozen client eventually stops accepting new releases instead of being kept on old trust forever (deny service, never disclose);
- verifiers store the highest root and targets versions and a release floor, and refuse anything older.

`Freshness.tla` checks that an online timestamp key held by the operator gives no property that the offline design lacks (row `Online timestamp key`), and that dropping expiry lets a frozen client keep a revoked key forever (row `No expiry`).

## D4. Every envelope is in Rekor, under a key that signed it

The release, the targets (builder approvals, product roles) and every root go to Rekor as `hashedrekord` entries for the signing digest, under one of the signers' keys with that signer's signature. Verifiers require the inclusion proof and a checkpoint signed by a log key from the trusted root. The entry's key must be one of the keys that counted toward the threshold, so the monitor, which watches the signer keys, sees every accepted envelope. An entry under any other key (for example a CI key) would let an accepted release stay invisible to a monitor that watches signer keys (`ReleaseChain.tla`, row `Log entry under any key`).

Who uploads the entry does not matter: the entry content is fixed by the signer's signature, so the workflow uploads it, one entry per counted signature. The monitor dates an envelope by the entry that completes its threshold, so a signature logged early by one key cannot make a later forgery look older than a root rotation. If the workflow refuses, any signer can (`shipside-signer rekor`).

## D5. One digest names a release

The release id is the DSSE signing digest `SHA-256(PAE(payloadType, payload))`. It is what signers sign, what Rekor records, what predecessors reference, what git tags explain and what the monitor matches. There is no second "statement hash" to confuse with it. The payload type is inside the digest, so a release statement can never be presented as TUF metadata.

## D6. A tiny, strict JSON

Payloads are canonical, printable-ASCII-only JSON with integers only, and verifiers check canonical form by re-serializing. Base64 and hex decoders reject anything that does not re-encode identically. This closes the classic divergence bugs between parsers in different languages (duplicate keys, number precision, Unicode escapes, lenient base64) and means any field is safe to display on a signer's screen: no control characters, no bidirectional overrides, no lookalike characters.

## D7. Thresholds count distinct public keys

A threshold counts distinct 65-byte points, never key ids or signatures. Key ids are hashes of key objects that may carry labels, so one key could appear under two ids (`Threshold.tla`, row `Count key ids`).

## D8. Slack is the approval UX and an untrusted second verifier, never an approver

The team works in Slack, so that is where a release must reach the signers quickly, and where an independent check is most visible. The "Shipside Releases" bot therefore has two jobs:

1. **Approval UX.** For each draft it posts the release id, product, version, sequence and commit range, a link to the review (GitHub compare view), and deep links that open the signer: `shipside://review?ledger=<url>&release=<release id>` for the iOS app, and the exact CLI command. Everything in that message is a hint. The iOS app and the CLI fetch the statement bytes themselves from the ledger, recompute the release id, and show only what they parsed; if the bytes do not hash to the release id in the link they refuse. Slack never carries a signature that counts: signatures are made on the signer's device and travel as files or PR comments, and they verify or not on their own.
2. **Untrusted verifier.** At each step (draft, each signature, threshold, Rekor, deploy) the bot re-runs the whole check independently (the TypeScript verifier over the bundle, `gh attestation verify` plus the builder policy over each provenance bundle, the ledger link to the predecessor) and posts its verdict. Its "OK" is never required for anything and never sufficient; its "FAIL" is an alarm for humans.

Why not let Slack approve (an "Approve" button)? Then whoever controls the workspace or the bot token could release. Why not keep it a bare notifier? Then signers would have to watch GitHub, and a release would sit unsigned; and the bot's independent check is a cheap second opinion that catches a broken pipeline before a human spends review time. `ReleaseChain.tla`, row `Slack approval counts`, shows that counting a chat approval lets a compromised workspace ship.

Recipients: the repository variable `SLACK_NOTIFY_USERS`. Until the team decides otherwise it holds one maintainer.

## D9. Channels have separate roots

Production and staging (or dev) are separate trust roots with separate keys; a production client compiles in only the production root, and every statement names its channel, which the caller passes. A staging release can never be accepted as production even if someone copies its bytes (`E_CHANNEL`, and its signatures do not count under the production root).

## D10. Verification at acceptance, expiry only for new acceptances

A verifier runs when a release is accepted (install, update, an enclave forwarding keys to a successor), never when an installed artifact is loaded. An expired root or targets therefore stops new releases (deny service) and never bricks installed software.

## D11. Sequence numbers and floors, not version strings

Products use different version schemes (semver, four-part Chromium versions). Verifiers only compare `sequence`, an integer that strictly increases per product and channel. A release may raise `floor`, after which verifiers that accepted it refuse anything older (a security fix that must not be downgraded). Without floors an operator can serve an old, valid, vulnerable release (`Freshness.tla`, row `No floor`).

## D12. Builders cannot sign for themselves

The reusable builder workflow runs the product's build in one job with no token permissions and no `id-token`, and creates the attestation in a separate job that only downloads the built artifact, re-hashes it and attests it. Build steps therefore never hold a credential that could attest an arbitrary digest. Every action is pinned by commit SHA, caches are never restored, inputs are fetched only by hash (`shipside.inputs.json`, any mismatch fails the build), and no secret is passed to the build job. Signing keys of the humans never touch CI.

## D13. Root rotation needs both the old and the new root threshold, and is logged under an old key

A new root is accepted only if signed by the old root's threshold and by its own (TUF 5.3.4 and 5.3.5). The old threshold is what stops an outsider (or one signer) from writing a root. The new threshold does not stop two colluding old signers, who can simply sign a root of their own keys with those keys; what it prevents is a root whose keys nobody holds, which would lock every client out for good (`Rotation.tla`, rows `New root on old threshold only` and `New root on new threshold only`). The rotation's log entry must be under a key counted by the old root's check, so a monitor that watches the keys it already knows sees every rotation; an entry under a key that only the new root lists would hide a takeover by two colluding old signers (`Rotation.tla`, row `Root entry under any counted key (rejected: entry under a key only the new root lists)`).

## D14. Key forwarding between releases (CAVE)

An enclave hands its service keys only to a successor whose bundle verifies under the trusted root, whose `predecessors` contains the giver's release id, whose `sequence` is greater, and which proves with a fresh attestation that it runs the measured image in the statement (`custom.pcr0` to `pcr2`). Product-specific checks like the PCRs live in `custom` and in the product's own code; the shared verifier returns them. `KeyForward.tla` ports invariants E2 and L5 of the vault design.

## D15. Rekor v1 `hashedrekord` today

The public Rekor v1 log (`rekor.sigstore.dev`) accepts `hashedrekord` v0.0.1 entries with ECDSA P-256 keys and signs checkpoints with an ECDSA P-256 key. Rekor v2 (tile-based, `hashedrekord` v0.0.2) is a planned format extension: a new `rekor` object version, and new log entries in the root's `x-shipside.logs`.

## D16. Thresholds count holders, and a holder may enrol two keys

A signer often needs two ways to sign: a laptop for full reviews and rebuilds, and a phone with a YubiKey when away from it. Enrolling both as separate keys would let one person meet a 2-of-3 threshold alone. Shipside therefore groups keys by **holder** in the signed root (FORMAT §3.1): a holder has one or two keys, and thresholds count distinct holders (`Threshold.tla`, row `Count keys instead of holders`).

- A key belongs to exactly one holder (row `Key shared by two holders`), and a holder never has more than two keys (row `Holder with three keys`), so the per-person attack surface stays bounded.
- Holder membership changes only through a root change, with the usual old and new thresholds (D13) and three extra rules checked by every verifier: a new key proves possession by signing the root that adds it (row `Add key without proof of possession`); adding or replacing a key under a holder needs one of that holder's existing keys (row `Add key without holder consent`), so two other holders cannot quietly give a third person a key in someone else's name; and a key never moves between holders, not even by leaving in one root and returning under another holder in a later one (row `Key moved across two root versions`). A holder is never renamed: removing one holder and adding another in the same root would replace a person's keys with neither consent nor marker (row `Holder rename without recovery`).
- A holder id, once removed, is never reused, so an id always names the same person (`Threshold.tla`, row `Holder id reused`).
- When a holder has lost every key, the other holders replace them with a root that carries an explicit `recovery` marker, which the monitor and every signer's diff show (row `Recovery without marker`). A marker excuses consent only in the root that sets it; a marker copied forward from the previous root does not (row `Recovery marker reused`).
- The break-glass key is a `rootOnly` holder: it counts toward root changes only and never appears in targets or product roles (row `Break-glass holder counts toward targets`).
- A product role can demand that at least one counted signature come from a key marked `review: full` for given channels (an enclave's production channel, where the signer must rebuild): a phone-only approval never ships such a release alone. This does not prove that an honest person rebuilt: a compromised signer's own full-review key satisfies it; the honest second holder's own review (and, for enclaves, their own off-machine rebuild) is what protects against that.
- Keys stay hardware-only. YubiKey enrolment is checked against Yubico's PIV attestation (touch ALWAYS); Secure Enclave keys have no third-party attestation on macOS and are created only by Shipside's tools, which require user presence, under a witnessed ceremony.
- Roots without a registry keep working: each key is then its own holder. The first root with a registry only names the existing signers: every legacy key stays, each in its own holder, and signs it (`Threshold.tla`, rows `First holder registry (no consent check, FORMAT 7.3 step 2.5)` and `First registry drops or merges a legacy key`; a legacy key under two holders is the row `Key shared by two holders`).

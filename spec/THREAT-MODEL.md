# Shipside threat model

## Goal

A client (a device, a browser component updater, an enclave forwarding its keys) accepts a release only if two of three signers approved exactly that release, it was built by a builder those signers approved, and the approval is publicly logged. Every attacker below, alone or together with any other attacker in the same table that is marked as operator-side, can at most **deny service**: stop, delay or hide releases. None can make a client accept an unapproved artifact, and none can make a client accept an approved one out of public view.

## Assumptions

- The cryptography is sound: ECDSA P-256, SHA-256, the RFC 9162 Merkle tree.
- The transparency log (Rekor) is append-only and serves one consistent history to everyone. Shipside does not trust the log to be available, and does not need it to be honest about anything but append-only consistency, which the public monitors of the log check (witnessing). A forked log would let one release be hidden from the Shipside monitor; see "Rekor" below.
- GitHub (the service, its OIDC issuer for Actions, its hosted runners and its Artifact Attestations / Sigstore instance) is not malicious. GitHub accounts, organization settings, repository administration, workflow files, caches, secrets and third-party actions are attack surface.
- Signer hardware does what it claims: a YubiKey PIV key or a Secure Enclave key cannot be extracted, and signs only with the user present (touch, Face ID, Touch ID or password).
- The verifier's own platform (the device OS, the browser binary, the enclave image measured by the attestation) is intact. Shipside protects what a platform installs next, not the platform it runs on.
- Clients' clocks are roughly right for expiry. A client whose clock is wrong fails closed (wrong in the past: accepts metadata that should have expired, which only delays the effect of a key revocation until its clock recovers; wrong in the future: refuses everything).

## Actors and what they can do

| Actor (compromised) | Can | Cannot | Why |
| --- | --- | --- | --- |
| CI job of a product repository (any workflow other than the pinned builder) | Draft any statement, open PRs, upload any file to the ledger, refuse to run, upload Rekor entries for signatures it has | Get a statement signed by two signers; make a client accept an unsigned or under-signed bundle | Signers' tools parse and check statements themselves (FORMAT §8); clients check thresholds against keys in the trusted root and targets (§7.3) |
| A build step inside the pinned builder (a malicious dependency, a poisoned input) | Produce a bad artifact from the right commit | Attest an artifact the build did not produce; hide that it built from that commit | The attestation is made in a separate job that holds the only `id-token` permission and re-hashes the artifact (D12); inputs are fetched by hash only, so a poisoned input must be committed in the reviewed range |
| Repository or organization administrator on GitHub | Edit workflows, change branch protection, add collaborators, read and replace secrets, delete branches and tags, rewrite the ledger | Change the approved builder (the builder id pins the workflow file by commit; a new commit is a new, unapproved builder); forge a signature; remove a log entry | D2, D4; verifiers never read GitHub state |
| Workflow editor (anyone who can push a workflow file) | Same as CI | Same as CI | Same |
| Third-party GitHub Action, compromised upstream | Nothing new | Run in our workflows at a new version | Every action is pinned by commit SHA (D12); a changed builder is a new builder id |
| Cache poisoning | Nothing | Influence a build | No workflow restores a cache (D12) |
| Repository secrets (chat bot token, deploy dispatch token) | Post chat messages; trigger the deploy hook | Sign; approve | No secret is a signing key; human keys never touch CI |
| An approved builder itself (e.g. a GitHub-hosted runner image compromise, or a self-hosted builder's machine) | Attest a malicious artifact as built from the stated commit | Do it without two signers signing the resulting statement; do it unseen | This is the residual trust in the builder (D2). Mitigations: reproducible products can be rebuilt by anyone from the logged commit (external verification guide); the provenance is logged and its digest is in the signed statement, so a later audit can identify every artifact a compromised builder produced; the builder can be removed in a targets update |
| Self-hosted builder operator (operator-controlled infrastructure) | Run any image under the builder's key and attest anything | Get a release signed: signer tools refuse a `dsse-key` builder unless the product's signed policy makes every signer rebuild and compare (FORMAT §8.2 step 6) | Provenance from operator infrastructure proves nothing against this adversary, so the human rebuild is what binds commit to artifact |
| One signer key | Sign anything; upload a log entry for its own signature | Reach the threshold of two; avoid the monitor | Threshold 2 counted by distinct holders (D1, D7, D16); a lone signed statement's log entry has no git tag and the monitor alarms (D4) |
| One signer with both of their keys (laptop and YubiKey), or a thief of both | Sign anything as that one holder | Reach a threshold of two; add a third key for themselves; enrol a key in another signer's name | Thresholds count holders; holders have at most two keys; a key added under a holder needs that holder's consent and its own proof of possession, through a root change the other holders must approve (D16) |
| Two holders against a third | Replace the third holder's keys (as for any lost key) | Do it silently | A replacement without the holder's consent needs an explicit `recovery` marker in the root, which every signer's diff and the monitor show (D16) |
| Two signer keys (collusion or two compromises) | Release anything: approve a builder, rotate the targets, sign a malicious release | Do it out of public view | Every accepted envelope carries a log inclusion proof under a counted signer key; the monitor watches those keys and opens an issue for any entry no tag explains (D4). This is the residual trust in the humans |
| Three signer keys | Same as two, including replacing the root | Same | Same |
| The ledger (its host, its history) | Present stale or doctored metadata and releases to signers | Make a signer review against older trust or a stale predecessor | Signer tools hold their own pinned root and signer state (FORMAT §8.1), verify the previous metadata version before diffing (§8.3), and require linking to the newest verified release (§8.2) |
| Chat workspace, bot token, bot code | Post fake "OK", hide or delay messages, post deep links to other statements | Count as an approval; make a signer's tool show text it did not parse from the statement bytes; make a signature that counts | D8: the signer app and CLI fetch the statement themselves, recompute the release id, display only parsed values and sign only on the human's hardware |
| Update server, CDN, ledger host (e.g. an Omaha server, an S3 bucket) | Serve old bundles, withhold new ones, serve garbage | Serve a bundle clients accept unless it is genuine and at or above their floor and stored versions | §7.3 rollback checks; expiry of root (2 years) and targets (1 year) bounds a freeze (D3) |
| Deploy role and infrastructure (cloud account admin, instance root) | Deploy any artifact to its own machines; stop services | Make an enclave forward keys to it, or a client seal secrets to it | The enclave and clients verify (D14, KeyForward.tla); deploying is not accepting |
| Network attacker | Same as update server | Same | Same |
| Rekor operator | Refuse entries (deny service), go offline | Insert an entry a counted signer did not sign; remove one already proven to a client | Entries are signed by signers; inclusion is proven against a checkpoint signed by the log key in the trusted root. A forked view (one history to the client, another to the monitor) is the case the log's own witnesses and monitors exist for; Shipside relies on them and lists log key rotation as a root change |
| Fulcio / GitHub's Sigstore instance (assumed honest) | If it were compromised: issue certificates that make provenance look right | Make a release pass without two signers | Provenance is checked by the signers' tools; clients rely on the signers (D2) |

## Residual risks and what limits them

1. **Two signers.** Two keys can ship anything. Limited by: hardware keys with user presence, the monitor making every signed release public, and the review step showing exactly the source range linked to the previous release.
2. **The builder.** An approved builder that lies produces a signed release of a bad artifact, because signers check provenance instead of rebuilding. Limited by: L3 isolation between build and attestation, pinned definitions, logged provenance, removal through a targets update, and rebuilds by anyone for reproducible products.
3. **Freeze within the expiry window.** An update server can keep a client on old but valid metadata until root or targets expire. A revoked signer key stays trusted by a frozen client until then: a single revoked key still cannot release, but a revoked key together with one more compromised key can, until the old metadata expires (`Freshness.tla`, witness `WitnessFrozenClientWindow`). Expiry bounds this window; it does not close it.
4. **First trust.** A client's first root is compiled in; an attacker who controls the binary a user first installs is out of scope (the platform assumption).
5. **A release verifier says what may run, not who may call it.** When the released artifact is a network service (an enclave, a server), every release can be genuine and still be called with full authority by anyone who can reach it. Shipside's guarantee ends at "this exact build was approved"; it cannot see this gap. Such products authenticate their callers with keys pinned inside the signed artifact itself (so the release signature covers them through the artifact digest or the enclave measurements), never with keys taken from deploy-time configuration, refuse dev keys in production builds, and check the compiled-in caller keys against the expected set before each deploy. For example, an enclave can require every call to carry a signature from a caller key compiled into its image, and user-scoped calls to carry a capability from a separate compiled-in key.
6. **Availability.** Every protection above fails closed. Shipside does not try to keep releases flowing under attack; it keeps them honest.

## Mapping to checks

| Property | Where it is enforced | Model |
| --- | --- | --- |
| Threshold of distinct hardware keys | FORMAT §3 threshold counting, §7.3 steps 2-4 | `Threshold.tla` |
| Builder approval, pinned by content | §5.2-5.3, §7.3 step 4.5, §8 step 4 | `Builder.tla` |
| Public visibility of every accepted envelope | §4.1, §7.5, monitor (§9) | `ReleaseChain.tla` |
| Honest review range | §6 `previousCommit`, §8 steps 2-3 | `Review.tla` |
| No rollback, bounded freeze | §7.3 rollback and floor checks, expiry | `Freshness.tla` |
| Root rotation | §7.3 step 2 | `Rotation.tla` |
| Key forwarding and device sealing (CAVE) | D14, product code | `KeyForward.tla` |

The model names and rows are those in `tla/README.md`; `tla/check.py` checks them.

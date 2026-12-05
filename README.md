# Shipside

Shipside is the release chain Aside uses for the software that touches your credentials: the CAVE enclave (the confidential server that holds vault keys), the password manager extension, the daemon, and the Aside browser itself. This repository holds its specification, its formal models, its verifiers and its signing tools, so that anyone can check how it works and check releases themselves.

## The promise

No release under Shipside reaches your device or our enclave unless **two different people** on the team approved it with **hardware keys**, the build came from a **known source commit** on a **builder those people approved**, and the release is **recorded in a public transparency log**. If any of that is missing, your software refuses the update. Someone who takes over our build servers, our GitHub organization, our update servers or our chat can stop releases; they cannot ship one.

Where this applies today, and what is still planned, is under [Where it is used](#where-it-is-used).

## What this protects you from

| If… | …then | Because |
| --- | --- | --- |
| one engineer, or one engineer's laptop, is compromised | nothing ships | Every release needs two different people. Each person may enrol up to two hardware keys (say a laptop and a phone), and they still count as one person. |
| our CI or a build cache is hacked | nothing ships | Signers do not trust CI. Their own tools fetch the release, check it, and show only what they parsed themselves. Builds never restore caches, and their inputs are pinned by hash. |
| a GitHub admin changes a workflow, or a third-party action is compromised | nothing ships | The builder is identified by the exact commit of its workflow file. A changed workflow is a new builder that the two signers have not approved, so clients refuse its output. Every action is pinned by commit. |
| a signing key is stolen | nothing ships with it alone | One key, or both keys of one person, never meets the threshold. A replaced key is rotated out through signed metadata. |
| a server tries to give just you a different build | your software refuses it, or it becomes public | Your software checks the signatures, the approved builder and a proof that the release is in the public log. A release made only for you would still have to be signed by two people and logged, where an independent monitor flags any entry that no published release explains. |
| a server keeps serving you an old release | your software refuses anything older than what it already accepted | Verifiers store the newest versions they accepted. A release can also raise a floor so that older, vulnerable versions are refused. Signed metadata expires, so a server cannot freeze you on old trust forever. |

What it does **not** cover, honestly:

- **Two signers colluding.** Two of the three signers can release anything. They cannot do it in secret: every accepted release is in the public log under their keys, and the monitor raises an alarm for anything that was not published. That makes collusion detectable, not impossible.
- **Your first install.** The first copy of the trust root is compiled into the software you download. If that download itself was tampered with, everything after it trusts the wrong root.
- **A lying builder.** Signers check the builder's signed provenance instead of rebuilding every artifact (a browser build takes hours). If an approved builder lies, signers are deceived. For the enclave's production releases, the planned policy also has each signer rebuild the image independently and compare its measurements before signing.
- **Who may call a service.** Shipside proves which build runs. A network service such as the enclave must separately authenticate its callers, with keys built into the signed image.
- The rest is in [spec/THREAT-MODEL.md](spec/THREAT-MODEL.md) under "Residual risks".

## How it works

```mermaid
flowchart LR
  S[Source commit] --> B[Approved builder<br/>SLSA Build L3]
  B --> P[Signed provenance<br/>GitHub Artifact Attestations]
  P --> R[Release statement]
  R --> Q[2 of 3 people sign<br/>YubiKey / Secure Enclave]
  Q --> L[Rekor transparency log<br/>inclusion proof]
  T[TUF metadata<br/>keys, roles, thresholds, expiry] --> V
  L --> V[Client verifier<br/>offline check]
  M[Independent monitor] -. watches .-> L
```

- **A quorum of people, not keys.** Each signer is a *holder* with one or two hardware keys. A release needs two of three holders. Keys are either a **YubiKey** (PIV slot 9c, touch required for every signature) or an **Apple Secure Enclave** key (Touch ID or Face ID for every signature). No software keys.
- **TUF** (The Update Framework) metadata says which keys exist, which roles they hold, how many are needed, and when the metadata expires. Changing any of that is itself a signed change that needs the old and the new quorum, and a new key must prove possession and get its holder's consent.
- **SLSA Build L3 builders.** SLSA is a standard for build integrity; level 3 means the build runs on isolated hosted machines and the build steps never hold the credential that signs the provenance. Shipside's builder is a GitHub Actions workflow on GitHub-hosted runners that produces **GitHub Artifact Attestations**: a signed record binding the artifact's digest to the source commit and the exact workflow commit. The builder itself is approved by the quorum.
- **Sigstore Rekor** is a public, append-only transparency log. Every release and every change to keys or builders is logged there, and each release carries a proof of inclusion that clients check **offline**.
- **DSSE envelopes** (Dead Simple Signing Envelope) wrap every signed document, so a signature over one kind of document can never be reused for another.
- **Formal models.** The trust points are modelled in **TLA+** and checked with the TLC model checker. Each rejected design is kept as a "mutant" that the checker shows to fail, so the reasons for every rule are machine-checked.
- **Four independent verifiers.** Rust (for the enclave), TypeScript (extensions and daemon), Swift (iOS and macOS) and C++ (the browser's component updater) are written separately from the same specification and must give identical results on a shared set of test vectors.

## Verify it yourself

You need a release bundle, the trusted root it should verify against, and one of the verifiers in this repository.

```bash
# 1. Verify the bundle (any of the four verifiers; Rust shown)
cd rust && cargo run --release -p shipside-verify-cli -- \
  --bundle bundle.json --trusted-root root.payload.json --product cave --channel production
# prints {"ok":true,"releaseId":"…","sequence":…} or {"ok":false,"error":"E_…"}
```

```bash
# 2. Look the release up in the public log (the release id is the logged digest)
curl -s -X POST https://rekor.sigstore.dev/api/v1/index/retrieve \
  -H 'content-type: application/json' -d '{"hash":"sha256:<releaseId>"}'
```

```bash
# 3. Check the builder's provenance for an artifact
gh attestation verify <artifact> --bundle provenance.sigstore.json \
  --repo <owner>/<repo> --signer-workflow at-inc/shipside/.github/workflows/build.yml
```

Then compare the artifact's SHA-256 with the statement and review the source range it names. [docs/VERIFY.md](docs/VERIFY.md) walks through every step, including how to get the trusted root and how to run the monitor yourself.

## Where it is used

| Product | Status |
| --- | --- |
| CAVE enclave (staging) | Uses Shipside, with development signing keys, today |
| CAVE enclave (production) | The key ceremony on 2026-12-04 enrolled the signers' hardware keys; production root 1 and targets 1 are in [at-inc/shipside-ledger](https://github.com/at-inc/shipside-ledger). The first production release is next |
| Password manager extension, daemon | Planned: the TypeScript verifier is ready; the components will verify Shipside bundles before installing an update |
| Aside browser | Planned: the C++ verifier and its integration notes ([cpp/INTEGRATION.md](cpp/INTEGRATION.md)) are ready; the browser and its component updater will adopt it |
| Public source | This repository, the production ledger ([at-inc/shipside-ledger](https://github.com/at-inc/shipside-ledger)) and the enclave source ([at-inc/cave](https://github.com/at-inc/cave)) are public |
| Holder counting (two keys per person) | In all four verifiers, covered by the shared test vectors |

Until a product's row says otherwise, the promise above applies only to the products marked as using Shipside today.

## Further reading

- [spec/FORMAT.md](spec/FORMAT.md): the normative format and verification algorithm
- [spec/DESIGN.md](spec/DESIGN.md): the design decisions and the rejected alternatives
- [spec/THREAT-MODEL.md](spec/THREAT-MODEL.md): who can do what, and the residual risks
- [spec/tla/](spec/tla/): the formal models (`python3 spec/tla/check.py`)
- [docs/CEREMONY.md](docs/CEREMONY.md): how signers enrol, replace and rotate keys
- [docs/OPERATOR.md](docs/OPERATOR.md): how releases are run
- [docs/VERIFY.md](docs/VERIFY.md): verifying a release from scratch

Repository layout: `spec/`, `vectors/` (shared test vectors), `rust/`, `ts/`, `swift/` (verifier, signing backends, macOS signer CLI), `ios/` (iOS signer app), `cpp/`, `tools/` (release tooling, monitor, chat bot), `docs/`.

## Reporting a security issue

Please email **security@asidehq.com** with details and, if you can, a reproduction. Do not open a public issue for a vulnerability.

Licensed under the [Apache License 2.0](LICENSE).

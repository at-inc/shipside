# Verifying a release from scratch

This guide is for anyone outside the release team who wants to check a Shipside release independently: a user, an auditor, a researcher. You need the release's bundle, the trusted root, and one of the verifiers in this repository (or your own implementation of `spec/FORMAT.md`). You do not need to trust the project's servers, CI or chat.

## 1. Get the inputs

- **The bundle**: `releases/<product>/<channel>/<sequence>/bundle.json` from the project's ledger repository (for Aside's production channel, [at-inc/shipside-ledger](https://github.com/at-inc/shipside-ledger)), at the tag `shipside/<product>/<channel>/<sequence>`. A product may also serve it next to its download (for example next to a browser component package).
- **The trusted root**: the root payload compiled into the product. Take it from the product's source at the release tag, or from the ledger at `trust/root/1.payload.json`, and compare its SHA-256 with the one published in the product's release notes and in at least one place you trust independently (a signer's public post, a mirror). The root is the one thing you must get right; everything else is checked against it.
- **The artifact**: the file you downloaded.

## 2. Verify the bundle

With any of the verifiers (all four give identical results; pick the one you can build):

```bash
# Rust
cargo run --release -p shipside-verify-cli -- --bundle bundle.json --trusted-root root.payload.json --product cave --channel production
# TypeScript
npx --prefix ts shipside-verify --bundle bundle.json --trusted-root root.payload.json --product cave --channel production
# C++
make -C cpp && cpp/bin/shipside-verify --bundle bundle.json --trusted-root root.payload.json --product cave --channel production
# Swift (macOS)
swift run --package-path swift shipside-signer verify --bundle bundle.json --trusted-root root.payload.json --product cave --channel production
```

Each prints one line, for example `{"ok":true,"releaseId":"…","sequence":17,"newState":{…}}`. This proves:

- the release statement is signed by at least the product role's threshold of distinct keys, the role is delegated by targets metadata signed by the root's targets threshold, and every root after your trusted root is signed by both the previous and its own root threshold;
- each of those envelopes is included in the transparency log under one of the keys that signed it, proven by a checkpoint signed by the log key pinned in the root;
- the builder named in the statement is approved for the product;
- root and targets have not expired.

Add `--root-version`, `--targets-version` and `--floor` if you want the rollback checks a long-running client makes.

## 3. Check the artifact

The statement lists every artifact with its size and SHA-256:

```bash
shasum -a 256 <artifact>; wc -c < <artifact>
```

Both must match an entry in the statement's `artifacts` (decode the release payload from the bundle: `jq -r .release.payload bundle.json | base64 -d | jq .`).

## 4. Look the entries up in the public log

The release id printed above is the log entry's digest. Search for it at https://search.sigstore.dev (hash search), or:

```bash
curl -s -X POST https://rekor.sigstore.dev/api/v1/index/retrieve -H 'content-type: application/json' \
  -d '{"hash":"sha256:<release id>"}'
```

The entry's public key must be one of the signer keys in the targets' product role. Every release appears there; a release that is not logged is not accepted by any verifier.

## 5. Check the builder's provenance

Signers checked this before signing; you can check it too. The bundle's `attachments` hold the provenance for each artifact, and the statement's `builder.provenance` holds each file's SHA-256. For a GitHub Actions builder:

```bash
jq -r '.attachments["<artifact>"]' bundle.json | base64 -d > provenance.sigstore.json
shasum -a 256 provenance.sigstore.json        # equals builder.provenance[].sha256
gh attestation verify <artifact> --bundle provenance.sigstore.json \
  --repo <owner>/<repo> --signer-workflow at-inc/shipside/.github/workflows/build.yml --format json
```

`--repo` is the product's source repository (`source.repository`); `--signer-workflow` is the workflow in the builder id. Then compare in the output: the Build Signer Digest equals the commit in the builder id (the builder id and its definition are in the targets metadata, `x-shipside.builders`); the Source Repository Digest equals `source.commit`; the runner environment is `github-hosted`.

## 6. Review the source

`source.previousCommit..source.commit` in `source.repository` is exactly what the signers reviewed. Open `https://github.com/<owner>/<repo>/compare/<previousCommit>...<commit>`. For products with reproducible builds, check out `source.commit` and rebuild with the product's documented command; the artifact digest must match.

## 7. Watch for releases nobody announced

The monitor (`tools/`, `shipside monitor`) lists every log entry under every signer key that ever appeared in the root or targets, and flags any digest that no `shipside/…` tag in the ledger explains. Anyone can run it, and running it from an account the project does not control is the point:

```bash
cd tools && npm ci && npx shipside monitor --ledger <path to a clone of the ledger>
```

A flagged entry means two signers signed something the project did not publish (or one signer signed something alone). Report it publicly.

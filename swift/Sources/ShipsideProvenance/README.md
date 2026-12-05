# ShipsideProvenance

Verifies builder provenance for Shipside signer tools (FORMAT §5.3, §8 step 4). Verifiers do not use this module; only the signer tools (macOS CLI, iOS app), the bot and the monitor do (DESIGN D2).

```swift
let report = try Provenance.verify(bundle: provenanceFile, artifactSHA256: artifact.sha256,
                                   builderEntry: builder.canonicalBytes,
                                   sourceRepository: s.source.repository, sourceCommit: s.source.commit,
                                   trust: builderSigstore == "github" ? .github : .publicGood,
                                   shipsideLogs: verified.root.logs,   // needed for dsse-key
                                   buildManifest: manifestBytes)       // needed for github-actions
// report.runner, report.docker, report.hostedRunner: the attested build mode
```

Errors are `ProvenanceError` with a fixed `code` (`ProvenanceCode`, see `Errors.swift`). `detail` is for logs only. Never show it as trusted text.

## What is checked

`github-actions` builders use one Sigstore bundle v0.3 JSON, or JSON Lines of up to 16 bundles (a "bundle set"). Each bundle is a DSSE envelope with one signature, and every bundle in the set must pass steps 2 to 7.

1. The builder entry is canonical Shipside JSON, `id == "github:" + workflow + "@" + commit`, issuer `https://token.actions.githubusercontent.com`, runner `github-hosted`, `github.modes` has 1 to 4 `{runner, docker}` entries, and `sigstore` names the trust passed in.
2. The DSSE signature (PAE) verifies with the leaf certificate key.
3. Signing time:
   - `public-good`: a Rekor v1 `dsse` 0.0.1 entry from a pinned log. Its body must record this payload hash, signature and certificate. Its signed entry timestamp must verify with the log key. Its inclusion proof (RFC 9162) must verify against a checkpoint signed by the same key. The signing time is the entry's `integratedTime`.
   - `github`: an RFC 3161 token (TimeStampResp or bare ContentInfo). This means CMS SignedData over TSTInfo, `messageDigest` over the eContent, an ECDSA signature over the signed attributes, a signer certificate that chains to a pinned TSA root, and `messageImprint` equal to SHA-256 of the DSSE signature. The signer certificate's only extended key usage must be timeStamping, marked critical. The signing time is `genTime`.
4. The signing time is inside the leaf certificate's validity.
5. The leaf chains to a pinned Fulcio root whose `validFor` covers the signing time. This uses SecTrust with only that anchor, the basic X.509 policy, no network, and the verify date set to the signing time. The leaf must also have key usage digitalSignature and EKU codeSigning.
6. The Fulcio extensions are parsed from the leaf DER and matched: 1.8 issuer, 1.9 Build Signer URI (prefix `https://github.com/<workflow>@`), 1.10 workflow commit, 1.11 runner, 1.12 `source.repository` and 1.13 `source.commit`.
7. The payload is an in-toto Statement v1 with predicate `https://slsa.dev/provenance/v1`. One bundle in the set has a subject whose `digest.sha256` is the artifact digest.
8. The build manifest (`build-manifest.json`, passed as bytes) is a subject of the same attestation as the artifact. That attestation has exactly one subject named `build-manifest.json`, and its digest equals the manifest bytes' SHA-256. A build output that merely has the same bytes under another name does not count. A manifest attested in another bundle is refused, even with the same certificate identity: two builds in one workflow run share that identity. Its `{runner, docker}` must be one of `github.modes`, and `hostedRunner` must be `true` (`P_MANIFEST`). The report exposes the manifest.

Bundles and trusted roots are parsed with JSONSerialization after a scan that rejects duplicate keys, invalid UTF-8 and deep nesting.

`dsse-key` builders use a Shipside envelope with payload type `application/vnd.in-toto+json`. The module checks the distinct-point threshold over `dsse.keys` and the Rekor proof against the Shipside root's logs, both with ShipsideVerify primitives. It also checks `runDetails.builder.id`, that one `resolvedDependencies` entry names the source repository and has `digest.gitCommit` equal to the source commit (both in the same entry), and the subject digest.

Not supported: Rekor v2 (tile-based) entries, the deprecated `intoto` entry kind, and bundle versions before v0.3. Public-good bundles that carry only RFC 3161 timestamps and no Rekor v1 entry are refused.

## Trust roots (Resources/)

| File | Instance | Contents |
| --- | --- | --- |
| `trusted_root_public_good.json` | Sigstore public-good | Fulcio roots and intermediates, Rekor v1 key (`rekor.sigstore.dev`, ECDSA P-256), plus a Rekor v2 Ed25519 key (ignored), CT logs (ignored) and a TSA |
| `trusted_root_github.json` | GitHub (`fulcio.githubapp.com`, `timestamp.githubapp.com`) | Fulcio chains and TSA chains, each with a `validFor` window |

Source: `gh attestation trusted-root` (GitHub CLI). It prints one JSON line per instance, public-good first and GitHub second. The CLI takes these from the Sigstore TUF repositories, so they are authenticated by Sigstore's and GitHub's TUF roots.

To refresh:

```sh
gh attestation trusted-root > /tmp/roots.jsonl
sed -n 1p /tmp/roots.jsonl > Resources/trusted_root_public_good.json
sed -n 2p /tmp/roots.jsonl > Resources/trusted_root_github.json
swift test --filter ShipsideProvenanceTests
```

Review the diff before you commit it. New Fulcio or TSA chains appear as new entries with their own `validFor`, and old entries stay so that old bundles still verify. A refresh changes what the signer tools trust, so it goes through review like any other code change.

## Test fixtures (Tests/ShipsideProvenanceTests/Fixtures)

- `cli-cli-v2.105.0-provenance.sigstore.json`: the real public-good SLSA provenance attestation for cli/cli v2.105.0, from `gh api repos/cli/cli/attestations/sha256:<digest>`. The response's `bundle_url` points to snappy-compressed JSON. `cli-cli-v2.105.0-artifact.sha256` is the digest of `gh_2.105.0_linux_amd64.tar.gz`. The asset binary is not committed.
- `cli-cli-v2.105.0-release.sigstore.json`: the real GitHub-instance release attestation for the same release, signed by GitHub, with an RFC 3161 timestamp. It exercises the GitHub TSA and Fulcio chain with real data.
- `synthetic/`: test PKI made by `synthetic/generate.py`, which runs OpenSSL with throwaway keys. It covers the full github-actions RFC 3161 path, build manifests (same attestation; a bundle set that passes only when the manifest shares the artifact's attestation; a separately attested manifest, refused; another run; a mode not approved; not hosted), a TSA certificate with a non-critical EKU, dsse-key, and their negative cases.

The real cli/cli bundle attests no build manifest, so its test checks every step except step 8, and the full call is expected to fail with `P_MANIFEST`.

- Optional local fixture: a real github-actions bundle from GitHub's instance. Real attestations from private repositories carry repository names, numeric ids and run URLs, so none is committed. `RealGitHubInstanceTests` runs the full path when `SHIPSIDE_GITHUB_INSTANCE_FIXTURES` points at a directory with such a bundle, and is skipped otherwise. The full path covers the RFC 3161 TSA, the GitHub Fulcio chain, the extensions, the manifest as the named subject of the same attestation, and `hostedRunner`. Its negative cases are a wrong source commit or repository, a wrong builder commit, a mode not approved, another manifest, the wrong instance and a tampered digest.

  To produce a fixture from a run of the builder in any private repository that uses it:

  ```sh
  mkdir fx && cd fx
  gh run download <run-id> -R <owner>/<repo> -n shipside-provenance        # provenance.sigstore.json
  gh run download <run-id> -R <owner>/<repo> -n shipside-build-manifest    # build-manifest.json
  gh run download <run-id> -R <owner>/<repo> -n shipside-outputs -D out && (cd out && sha256sum *) > digests.txt && rm -r out
  cat > expected.json <<'JSON'
  {"workflow": "<owner>/shipside/.github/workflows/build.yml", "workflowCommit": "<40 hex>",
   "repository": "https://github.com/<owner>/<repo>", "sourceCommit": "<40 hex>", "runner": "<runner label>", "docker": true}
  JSON
  SHIPSIDE_GITHUB_INSTANCE_FIXTURES=$PWD swift test --filter RealGitHubInstanceTests
  ```

  Keep the directory outside the repository.

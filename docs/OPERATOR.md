# Operator guide

How a product team runs releases through Shipside. Nothing here is trusted by clients: an operator who gets any of it wrong can delay releases, never ship one (see `spec/THREAT-MODEL.md`).

## Pieces

| Piece | Where | Trusted by clients? |
| --- | --- | --- |
| Reusable builder workflow | `.github/workflows/build.yml` in this repository, pinned by commit by each product | Only through its approval in targets (D2) |
| Product release workflow | a copy of `.github/workflows/release.yml` in the product repository | No |
| Ledger | a git repository (FORMAT §9): trust metadata, statements, signatures, bundles, tags | No: it stores signed data |
| Collect and publish workflows | `collect.yml`, `publish.yml` | No |
| Chat bot | `shipside bot` (`tools/`), from the workflows | No (D8) |
| Monitor | `monitor.yml`, ideally in a separate organization | It raises alarms; it never gates |
| Signers | three people with hardware keys, `shipside-signer` or the iOS app | Yes: two of them are the root of trust |

## One release

1. **Build.** The product's `release.yml` runs (manually or on a tag). It calls `at-inc/shipside/.github/workflows/build.yml@<commit>` (the approved builder id names that commit). The build job runs the product's build script with no credentials and only hash-pinned inputs (`shipside.inputs.json`); the attest job re-hashes the outputs and creates GitHub Artifact Attestations.
2. **Draft.** `shipside draft` writes `releases/<product>/<channel>/<sequence>/statement.json` and the provenance bundles, links the previous release of the same product and channel (`predecessors`, `previousCommit`), and opens a pull request `shipside/<product>/<channel>/<sequence>`. The bot DMs the signers: release id, version, commit range, an independent check, the iOS deep link and the CLI command.
3. **Review and sign.** Each signer opens the deep link (iOS) or runs `shipside-signer sign …` (macOS). The tool refuses unless the statement is well formed, the predecessor link and commit range check out, and the provenance of every artifact matches the approved builder. Signatures arrive as `sigs/<keyid>.json` commits or as `shipside-sig/v1 …` PR comments; `collect.yml` verifies and commits them. The bot reports n of t.
4. **Publish.** At the threshold, `publish.yml` uploads one signer's signature to Rekor (public Rekor for production; the dev log for dev and staging), fetches the inclusion proof, assembles the bundle, checks it with the TypeScript and Rust verifiers (and any other available), commits it, tags `shipside/<product>/<channel>/<sequence>`, and fires the deploy hook.
5. **Deploy.** The hook (`repository_dispatch`, event `shipside-release`) only tells the deploy side where the bundle is. The deploy side and every client verify the bundle themselves. For components delivered through an Omaha server, serve the bundle next to the package; the browser verifies it before unpacking (`cpp/INTEGRATION.md`).

Merge the release pull request after publishing so the ledger's default branch has the bundle; the tag is what the monitor reads.

## Repository settings

- Variables: `SLACK_NOTIFY_USERS` (comma-separated chat member ids that receive DMs).
- Secrets: `SLACK_BOT_TOKEN` (bot scopes `chat:write`, `im:write`), optional `SLACK_RELEASE_WEBHOOK`, optional `SHIPSIDE_DEPLOY_TOKEN` (fine-grained, `actions: write` / repository dispatch on the deploy repository only). None of these can sign.
- Branch protection on the ledger's default branch: pull requests required, no force pushes, tags `shipside/*` protected. These protect availability and history, not safety.
- Environments: none needed for safety. Add required reviewers to a deploy environment if you want a human to press "deploy".

## Changing the builder

A change to `build.yml` (including bumping a pinned action) is a new commit, hence a new builder id that no client accepts yet:

1. Merge the change to this repository; note the commit.
2. Write a builder entry for it (FORMAT §5.3) and a new targets version that adds it (keep the old one until a release from the new builder is out, then remove it in a later targets version).
3. Signers review the workflow diff between the two builder commits, then sign the targets version (`shipside-signer sign-metadata --kind targets`), which shows them which builders are added and removed.
4. Point the product's `release.yml` at the new commit.

## Monitor

`monitor.yml` runs `shipside monitor` on a schedule. Run the authoritative copy in an organization the release operators do not administer (a fork in a separate account, with its own chat webhook), so a compromised operator cannot silence it. On a finding it opens an issue and sends a chat alarm. Every finding is an incident until explained: an entry under a signer key whose digest no tag explains means someone signed something that was not published through the ledger.

## Incidents

| Symptom | Meaning | Action |
| --- | --- | --- |
| Bot says "Independent check failed" | The draft or a signature does not verify | Do not sign; find out why |
| Monitor finding | A signer key signed an unpublished payload | Treat the key(s) as compromised; replace (`CEREMONY.md` §2); publish the finding |
| Clients report `E_ROOT_EXPIRED` / `E_TARGETS_EXPIRED` | Expiry was not renewed | Renew (`CEREMONY.md` §5); installed software keeps running meanwhile |
| Clients report `E_BUILDER` | A release names a builder not in the clients' targets | Publish the targets version that approves it, or rebuild with an approved builder |
| Publish fails at Rekor | The log is down or refused the entry | Retry later; a signer can upload with `shipside-signer rekor-upload` |

## Products with a mandatory rebuild

When the signed product policy (`x-shipside.products.<product>.rebuild`, FORMAT §5.4) requires a rebuild for a channel, each signer rebuilds the release on a machine that holds none of their signer material (a separate computer or a disposable VM), because the build is the release's own code:

```bash
# on the rebuild machine
shipside-signer rebuild --source-url https://github.com/<owner>/<repo> --commit <source.commit> \
  --product <p> --channel <c> --sequence <n> --version <v> --policy-from trust/targets/<N>.payload.json --out rebuild-<n>.json
# on the signer's machine
shipside-signer sign … --rebuild-output rebuild-<n>.json
```

`sign` checks that the outputs file names the same release and the same policy, and compares its values (for example the Nitro PCRs) with the statement. The iOS app refuses such releases; sign them on a Mac. Dev and staging channels may rebuild in-process.

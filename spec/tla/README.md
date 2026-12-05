# Shipside formal models

TLA+ models of the release-signing chain in `../FORMAT.md` and `../DESIGN.md`. Each model is small and checks one group of decisions. Every design decision the prose calls rejected is a mutant row that makes the property it protects FAIL, and the recommended design passes every property.

```sh
python3 spec/tla/check.py              # quick: about 60 s
python3 spec/tla/check.py Rotation     # one model; Rotation@3 resumes at row 3
```

Set `TLA_JAVA` (a Java 11+ binary) and `TLA_JAR` (`tla2tools.jar`) if they are not at the defaults in `check.py`. The script exits 0 when every cell and witness matches, 1 when any differs, and 2 when TLC errors or a run exceeds 300 s. The latest output is in `results.md`.

## How `check.py` works

Each row is one design, written as a set of constants, with an expected `pass` or `FAIL` per property. Rows whose names start with "Recommended", and rows marked full, have every cell checked. Other (mutant) rows check only the cells they are expected to FAIL; their other cells print "(pass)". All expected-pass properties of a row are checked in one TLC run, and if that run fails each one is rerun alone. Each expected FAIL gets its own run. Non-vacuity witnesses are invariants that must be violated: each shows that the behaviour a property restricts can actually happen, for example that a release is accepted at all. `--full` checks every cell of every row.

## Adversary

The adversary is the same in every model unless a row says otherwise. It controls CI, GitHub organization administration (workflow edits on any branch, triggering runs), caches, the deploy role, the update server (so it chooses what bundle every client sees, and when), the ledger (what it shows, where, and what it hides), the chat workspace and the bot token, and it holds its own CI signing key. It also holds one signer key, and two in the rows named "Two signers collude". Honest signers sign only what their review and tools accept. The transparency log is append-only and honest: an entry under a key exists only if that key signed the digest, but anyone can upload it, so the adversary decides which entries exist. GitHub's OIDC and attestation service is honest, except in the row `Compromised builder`.

## What is abstracted

- **Cryptography is perfect.** Signatures cannot be forged, hashes do not collide, and a release id names exactly one statement. Parsing, canonical JSON, encodings and error codes (D5, D6, FORMAT §2-§4, §7.6) are left to the shared test vectors.
- **Time is discrete and short** (0..3 in Freshness). Clocks are trusted (D10, FORMAT §7.2).
- **One product, one channel.** Channels (D9) are separate roots, so they reduce to the product check. Root and targets follow the same version and expiry rules and are modelled as one metadata chain in Freshness. Rotation models one root step.
- **Each model takes one step,** except Threshold. A client accepts, an enclave forwards once, a root rotates once; Threshold allows two root changes, so moves across versions and stale markers are reachable. The properties are about each acceptance on its own, so longer chains repeat the same step.
- **The monitor** (FORMAT §9) is modelled by what it watches and what it accepts as an explanation. In ReleaseChain, an accepted release is seen when the monitor raises a finding, or when the release's log entry is under a watched key and the release is at its own ledger path (the public release record). The recommended monitor walks the verified chain from the ledger's paths, so it watches every delegated key, and explains an entry only by a verified envelope at its own path. In Rotation, a rotation is seen when its entry is under a key the monitor already watches. Git tags, the ledger's history and the alarm workflow are not modelled.
- **The ledger** is the adversary's. In Review it may hide the newest release. A signer's state (FORMAT §8.1) is modelled as the highest release sequence that signer verified.
- **Builds:** digest `dc` is by definition what the approved builder outputs for the stated commit and its pinned inputs. Build steps may run code nobody reviewed line by line, using whatever credential the job holds.
- **Hardware keys and the ceremony** (D1) are assumed. The keys of the intended new root really belong to their holders.
- **Holders** (Threshold): each key belongs to one person. Honest people recognise their own keys but cannot tell other people's key bytes apart. An honest person approves a root change only when four things hold:
  - every holder that contains one of their keys contains only their keys, and no key they hold is dropped unless they retire it;
  - every new holder is a person the team admitted, or the renamed holder of a person who lost all their keys;
  - outside the first registry, every holder marked `recovery` belongs to a person who lost all their keys, and the new keys are that person's own (checked on the recovery call). An unmarked replacement is approved on trust, because the verifier then demands consent;
  - the break-glass entry is unchanged.

  Other key additions to an existing holder are approved on trust; the verifier's consent rule protects those. For the first registry (a legacy root without one, keys a1, b1, c1, g), each legacy key's person checks only their own entry and any new signer. The break-glass key G signs only on the request of an honest person who approves the change. Up to two root changes are accepted. Releases are checked as state predicates over every release the adversary could get accepted in the current root.

## Model map

| Model | Checks | Rows (besides Recommended) |
| --- | --- | --- |
| `Threshold.tla` | thresholds counted by holder, the holder rules for root changes, and one delegation per product (FORMAT §3, §3.1, §5.2, §7.3 steps 2.4-2.5 and 3) | `Threshold 1`, `Count key ids`, `Count keys instead of holders`, `Count signatures`, `Key shared by two holders`, `Holder with three keys`, `Add key without holder consent`, `Add key without proof of possession`, `Recovery without marker`, `Break-glass holder counts toward targets`, `Recovery marker reused`, `Holder rename without recovery`, `Holder id reused`, `Key moved across two root versions`, `Duplicate delegation names allowed`, `First holder registry (no consent check, FORMAT 7.3 step 2.5)`, `First registry drops or merges a legacy key`, `Two signers collude`. Recommended runs three times: the adversary holds both keys of one holder; it holds one compromised key; or the client starts from a legacy root and the first registry is pinned |
| `ReleaseChain.tla` | who counts toward a release, delegation to a new key through a targets version, and whether the monitor sees every accepted release (FORMAT §4.1, §7.5, §9) | `Log entry under any key`, `No log check`, `Slack approval counts`, `Two signers collude`, `Two signers collude, log entry under any key`, `Monitor watches root keys and explains by any tagged envelope, two signers collude`, `Monitor watches only root keys, two signers collude`, `Monitor explains by any tagged envelope, two signers collude` |
| `Builder.tla` | builder approval, pinning, who can attest, runner routing, and dsse-key builders (FORMAT §5.2-5.4, §7.3 step 4.5, §8.2 items 4 and 6) | `Builder pinned by ref`, `Builder approved without the threshold`, `Build job holds the attestation credential`, `Build job restores caches`, `No hosted-runner check`, `dsse-key without rebuild`, `Compromised builder`, `Two signers collude` |
| `Review.tla` | the commit range a signer reviews, against the newest release, with signer state (FORMAT §6, §8.1, §8.2 items 2-3) | `Range not linked to predecessor`, `Predecessor any earlier release`, `No signer state (ledger hides newer releases)`, `Signer state lacks a release the other signer signed (ledger hides it)`, `Range not checked to be forward`, `Two signers collude` |
| `Freshness.tla` | expiry, stored versions, floors, and no online key (FORMAT §7.2, §7.3 steps 2-4) | `Online timestamp key`, `Online timestamp key instead of expiry`, `No expiry`, `No floor`, `Versions not stored` |
| `Rotation.tla` | root rotation (FORMAT §7.3 step 2) | `Root entry under any counted key (rejected: entry under a key only the new root lists)`, `New root on old threshold only`, `New root on new threshold only`, `Two signers collude`, `Two signers collude, root entry under any counted key` |
| `KeyForward.tla` | handing keys to a successor enclave (E2) and sealing by clients (L5) | `Forwarding without the predecessor check`, `... without the sequence check`, `... without predecessor and sequence checks`, `Without attestation binding`, `Client without floor`, `Two signers collude`, `No log check, two signers collude` |

In `Threshold.tla`, `DuplicateKeyIds` lists the compromised point c1 under a second key id, in every row; only the row `Count key ids` lets it count twice. The row `Duplicate delegation names allowed` is a different attack: a targets draft puts a second role named like the product's role in front of it. A signer who reviews roles by name sees only the honest role, while verifiers use the first match, a single adversary key.

## Properties

| Property | Model | Meaning | FORMAT check | DESIGN |
| --- | --- | --- | --- | --- |
| `ThresholdDistinctHolders` | Threshold | every accepted release was signed by keys of at least two distinct people, and every root change by at least two distinct parties (the break-glass key counts there only). The adversary is one party, or two when two signers collude | §3 holder counting, §3.1, §5.2 one delegation per product; §7.3 steps 2.4, 3, 4.3 | D1, D7, D16 |
| `NoKeyUnderHonestHolder` | Threshold | a holder named for an honest person, or holding one of its keys, holds only that person's keys: the adversary never gets a key under an honest holder, and an honest key never counts for another holder | §3.1 registry checks; §7.3 step 2.5 consent, proof of possession, no moves, first registry | D16 |
| `AtMostTwoKeys` | Threshold | no holder of the trusted root has more than two keys | §3.1 registry checks | D16 |
| `RecoveryMarked` | Threshold | a root change that gives a holder, or a person under a new holder id, a key without consent carries a recovery marker set in that root, which every diff and the monitor show | §3.1 `recovery`, §7.3 step 2.5 consent, no renames, fresh marker | D16 |
| `HolderIdSamePerson` | Threshold | a holder id that ever denoted an honest person denotes only that person, in every root the client walked, so no reader mistakes a newcomer or the adversary for someone who left | §7.3 step 2.5 history (ids never reused), no renames | D16 |
| `KeyStaysWithHolder` | Threshold | a point is only ever under one holder id across the roots the client walked, so every past signature keeps its holder | §3.1 one holder per point; §7.3 step 2.5 history | D16 |
| `ThresholdDistinctKeys` | ReleaseChain | every accepted release meets its role's threshold with distinct keys (a chat approval is not a key) | §3 threshold counting; §7.3 step 4.3 | D8 |
| `NoBadAccepted` | Threshold, ReleaseChain | nothing is accepted without an honest signer; fails only if two signers collude | as above | D1 |
| `AcceptedIsVisible` | ReleaseChain | the monitor sees every accepted release: it is in the public release record under a watched key, or the monitor reports a finding | §4.1, §7.5 steps 2-3 (`E_REKOR_SIGNER`), §9 monitor | D4 |
| `BuilderApproved` | Builder | what produced the accepted artifact is what the threshold approved (the workflow w1 on a GitHub-hosted runner, or the dsse-key image) | §5.2-5.3 builders and modes, §7.3 step 4.5 (`E_BUILDER`), §8.2 item 4 | D2, D12 |
| `BuiltFromStatedCommit` | Builder | the accepted digest is the approved builder's output for the stated commit, unless the builder or two signers are compromised | §8.2 item 4 (provenance subject, source digest, `hostedRunner`), item 6 (dsse-key rebuild) | D2, D12 |
| `ReviewCoversRelease` | Review | an honest signer was shown every change since the newest published release | §6 `previousCommit`, §8.1 signer state, §8.2 items 2-3 | D2 |
| `NoHiddenChange` | Review | no accepted release contains a change an honest reviewer would refuse | as above | D2 |
| `NoRollbackBelowFloor` | Freshness | never accept a sequence below the highest floor accepted | §7.3 step 4.6 (`E_FLOOR`), §7.2 state | D11 |
| `NoTrustRollback` | Freshness | never accept under older metadata than accepted before | §7.3 steps 2, 3 (`E_ROOT_ROLLBACK`, `E_TARGETS_ROLLBACK`) | D3 |
| `RevocationBounded` | Freshness | a frozen client stops counting a revoked key once the metadata that listed it expires | §7.3 steps 2, 3 (`E_ROOT_EXPIRED`, `E_TARGETS_EXPIRED`) | D3, D10 |
| `SignersSuffice` | Freshness | whatever the signers signed, and the client's own state and clock allow, is accepted; no key the operator holds can veto it | §5 profile: no snapshot or timestamp role | D3 |
| `NoRootTakeover` | Rotation | the adversary never controls the trusted root; fails only if two old signers collude | §7.3 step 2.4, old root's threshold | D13 |
| `NoLockout` | Rotation | the trusted root's own keys can meet its threshold | §7.3 step 2.4, new root's threshold | D13 |
| `RootChangesVisible` | Rotation | every rotation is logged under a key of the root it replaces, which the monitor already watches | §7.3 step 2.5 | D4, D13 |
| `ForwardOnlyToSuccessor` | KeyForward | E2: keys go only to a successor that is threshold-signed, logged under a counted signer, lists the giver as predecessor, has a greater sequence, and attests to the statement's measurements | §6 `predecessors`, `sequence`, `custom` | D14 |
| `SealOnlyAfterReleaseTest` | KeyForward | L5: a client seals or installs only after the same test, with its floor in place of the predecessor and sequence checks | §7.3, §7.2 floor | D14, D11 |
| `SecretsOnlyInCurrentCode` | KeyForward | E1: no secret reaches the adversary's code or a superseded release; fails only if two signers collude | as above | D14 |
| `BadCodeOnlyInPublic` | KeyForward | E1/E3: if the adversary's code gets secrets, a statement for exactly that code is in the log under a counted signer | §7.5 | D4, D14 |

## Ported vault invariants

`KeyForward.tla` takes the release-chain invariants of the vault design and generalises them from that one enclave to any product.

- **E1**: secrets never leave measured code without a public trace. This is `SecretsOnlyInCurrentCode` (never) and `BadCodeOnlyInPublic` (only in public).
- **E2**: the forwarding test. This is `ForwardOnlyToSuccessor`.
- **E3**: a monitor sees every log entry under the release keys. This is `BadCodeOnlyInPublic` here, and `AcceptedIsVisible` and `RootChangesVisible` elsewhere. Reproducible builds, the other half of E3, are not modelled.
- **L5**: clients test before sealing. This is `SealOnlyAfterReleaseTest`.

As in the vault's COLLUDE row, two colluding signers can give keys to bad code, but only in public view. Removing the log check is what hides it.

## What the models show beyond the prose

1. **Root log entries (FORMAT §7.3 step 2.5).** If a new root's entry may be under any counted key of either check, the adversary, who uploads it, puts it under a key only the new root lists, and a monitor that watches the old root's keys never sees the rotation. With two colluding old signers this hides a root takeover (rows 2 and 6 of Rotation). FORMAT now requires a key counted by the old root's check, as the recommended row does.
2. **What the new-root threshold buys (D13).** D13 says that accepting a root on the old threshold alone "would let two old keys install a root that a single new key controls". Requiring the new threshold as well does not stop that: colluders who write a root of their own key also sign with it (rows `Two signers collude`). The new-threshold check prevents installing a root whose keys nobody holds, which would lock clients out permanently (`New root on old threshold only` fails `NoLockout`). The old-threshold check is the one that prevents a takeover by anyone holding fewer than two old keys.
3. **The predecessor and sequence checks (D14).** Either check alone already stops forwarding to an old, superseded release: dropping both fails `SecretsOnlyInCurrentCode`. Dropping one fails only E2 itself. For that, `KeyForward.tla` lets CI choose the `predecessors` and `sequence` of honestly signed statements, without credit for the signer tools' order checks (FORMAT §8.2 item 2). With those tool checks and one compromised key, the sequence check is implied, because predecessor ids are hashes and so point back in time.
4. **The freeze window (D3).** A client that never sees v2 still accepts a release signed by a revoked key plus one currently compromised key until v1 expires (`WitnessFrozenClientWindow` is reached in the recommended design). Expiry bounds this window but does not close it.
5. **Signer state covers only what this signer verified (FORMAT §8.1).** The recommended Review row assumes the reviewing signer's state already holds the newest release. That holds when the signer co-signed it, or its tool verified it since. A release needs only one honest signer, though. If the newest release was signed by the other honest signer and the compromised key, and the ledger hides it, this signer's state is not stale. It then links to the older release and misses a regression (row `Signer state lacks a release the other signer signed (ledger hides it)` fails both properties). The monitor reports the result as a fork after it is published, so it is visible but not prevented. Closing it before signing needs the tool to learn of the newest release from somewhere the operator cannot edit. Options are a log search under the role's keys, or every signer's tool verifying every published release.
6. **The monitor needs both halves of FORMAT §9.** With two colluding signers who delegate the product to a new key through a targets version, a monitor that watches only the root's keys misses the release. So does a monitor that walks the chain but accepts an envelope hidden in a tagged bundle's attachments as an explanation: the new targets never reaches the chain it walks. Each half alone fails `AcceptedIsVisible`.
7. **The first holder registry (FORMAT §7.3 step 2.5, last paragraph).** The trusted root has no registry and the new root is the first with one. With no consent check at all, the adversary needs only its compromised key and a signer who approves additions to others on trust: it enrols its own key next to an honest legacy key, then releases alone (row `First holder registry (no consent check, FORMAT 7.3 step 2.5)`). The rule committed in d912027 required consent only for a holder that groups a legacy key with a new one. That still let a draft merge the adversary's legacy key into an honest person's holder, or drop a legacy signer, since neither adds a new key (row `First registry drops or merges a legacy key` fails `NoKeyUnderHonestHolder` and `RecoveryMarked`). Requiring proof of possession does not help, because the adversary holds the key it adds. FORMAT now pins the first registry: every legacy key stays, each in its own holder, and every legacy key signs. Each legacy person signs only an entry that holds only their own key, so no draft can rename or regroup them; the recommended first-registry row passes. A legacy key placed under two holders is caught only by the schema rule (row `Key shared by two holders`). Outside the first registry, the history and consent rules already stop sharing an existing key.
8. **Renames, stale markers and moves (D16).** Each of these holder rules has its own row. A rename replaces a person's keys with neither consent nor marker (row `Holder rename without recovery`). A marker copied forward from the previous root would excuse a second, unmarked recovery (row `Recovery marker reused`). A key that leaves one holder and returns under another in a later root is caught only by the history rule; consecutive "no moves" checks miss it (row `Key moved across two root versions`, an honest retired device handed to a new signer). A removed holder id that reappears would let a later root give a departed person's name to someone else (row `Holder id reused`: B leaves, then new signer D is enrolled under the id B, which fails `HolderIdSamePerson` and `NoKeyUnderHonestHolder`). The same re-add with the adversary's key is a candidate too, but honest people refuse it: a key they cannot attribute to an admitted person is never enrolled as a new signer. Consent may come from a key the root retires: in the candidate `rotA`, A swaps a1 for a2, a1 signs for A, and the recommended rows accept it (`WitnessNoKeyRotation` is reached).

   Without the marker requirement (row `Recovery without marker`), the damage goes beyond visibility. Other people approve an unmarked outright replacement on trust, because the marker is how they know to check it on a call. Disjoint keys then excuse consent, so the adversary's key replaces B's: the row fails five properties.
9. **Holder rules and two colluders (D16).** Two colluding signers meet every threshold, so they can mark a "recovery" of an honest holder and replace its keys with their own. The marker makes it visible (`RecoveryMarked` passes), but afterwards one of them releases alone under two holder names (row `Two signers collude` fails `ThresholdDistinctHolders` and `NoKeyUnderHonestHolder`). Likewise, a compromised key of a two-key holder can consent to replacing that holder's other key; the candidate `replC2` is accepted in the one-compromised-key row. The model's honest-holder property excludes that holder, since the adversary already counts as it, but a holder who suspects one key should revoke both.
10. **An online timestamp key adds no safety (D3).** Every safety cell is identical to the recommended row, because the operator holds the key and signs whatever freshness it likes. It breaks `SignersSuffice`: the operator can then veto any release, including one fetched from a mirror. Used instead of expiry, it also loses `RevocationBounded`.

## Not modelled

- Byte-level verification, Rekor inclusion proofs and checkpoints: perfect, or taken as the honest log.
- Artifact checks after verification (FORMAT §7.7).
- Channels (D9) and the payload-type binding (D5).
- A dsse-key builder's own signature threshold (FORMAT Appendix B item 14): its key is taken as the operator's.
- Liveness in general. Availability appears only as `SignersSuffice` and `NoLockout`.
- Reproducible builds, the ledger's contents and the monitor's alarm workflow.
- The signing ceremony and the hardware origin of keys (D1).

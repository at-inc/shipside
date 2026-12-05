# TLC results

Output of `python3 spec/tla/check.py` (quick mode, TLC 2026.11.19.180144, 2026-11-26): 66 rows and 18 witnesses, about 60 s on a laptop. Of 280 cells, 122 are FAIL and 60 pass, all as expected; the other 98 print "(pass)", meaning expected to pass but not checked in quick mode. Mutant rows check only the cells they are expected to fail, unless the row is marked full in `check.py`. For `Threshold.tla`, every "(pass)" cell was also checked once by direct TLC runs on 2026-11-26, and each matched. Every witness was reached. `--full` (every cell of every row) has not been run. Regenerate after any model change.

### Threshold (quick)

| Design | ThresholdDistinctHolders | NoKeyUnderHonestHolder | AtMostTwoKeys | RecoveryMarked | KeyStaysWithHolder | HolderIdSamePerson | NoBadAccepted |
|---|---|---|---|---|---|---|---|
| Recommended: count holders, holder rules (adversary holds both keys of one holder) | pass | pass | pass | pass | pass | pass | pass |
| Recommended: count holders, holder rules (adversary holds one compromised key) | pass | pass | pass | pass | pass | pass | pass |
| Recommended: first holder registry pinned to the legacy signers | pass | pass | pass | pass | pass | pass | pass |
| Threshold 1 | FAIL | FAIL | (pass) | (pass) | (pass) | FAIL | FAIL |
| Count key ids | FAIL | FAIL | (pass) | (pass) | (pass) | FAIL | FAIL |
| Count keys instead of holders | FAIL | FAIL | (pass) | (pass) | (pass) | FAIL | FAIL |
| Count signatures | FAIL | FAIL | (pass) | (pass) | (pass) | FAIL | FAIL |
| Key shared by two holders | FAIL | FAIL | (pass) | (pass) | FAIL | (pass) | FAIL |
| Holder with three keys | (pass) | (pass) | FAIL | (pass) | (pass) | (pass) | (pass) |
| Add key without holder consent | FAIL | FAIL | (pass) | FAIL | (pass) | FAIL | FAIL |
| Add key without proof of possession | FAIL | FAIL | (pass) | FAIL | (pass) | FAIL | (pass) |
| Recovery without marker | FAIL | FAIL | (pass) | FAIL | (pass) | FAIL | FAIL |
| Recovery marker reused | (pass) | (pass) | (pass) | FAIL | (pass) | (pass) | (pass) |
| Holder rename without recovery | (pass) | (pass) | (pass) | FAIL | (pass) | (pass) | (pass) |
| Holder id reused | (pass) | FAIL | (pass) | (pass) | (pass) | FAIL | (pass) |
| Key moved across two root versions | (pass) | (pass) | (pass) | (pass) | FAIL | (pass) | (pass) |
| Break-glass holder counts toward targets | FAIL | (pass) | (pass) | (pass) | (pass) | (pass) | (pass) |
| Duplicate delegation names allowed | FAIL | (pass) | (pass) | (pass) | (pass) | (pass) | FAIL |
| First holder registry (no consent check, FORMAT 7.3 step 2.5) | FAIL | FAIL | (pass) | FAIL | (pass) | FAIL | FAIL |
| First registry drops or merges a legacy key | (pass) | FAIL | (pass) | FAIL | (pass) | FAIL | (pass) |
| Two signers collude | FAIL | FAIL | pass | pass | pass | FAIL | FAIL |

### ReleaseChain (quick)

| Design | ThresholdDistinctKeys | AcceptedIsVisible | NoBadAccepted |
|---|---|---|---|
| Recommended: log entry under a counted signer, chat never approves, monitor walks the verified chain | pass | pass | pass |
| Log entry under any key | (pass) | FAIL | (pass) |
| No log check | (pass) | FAIL | (pass) |
| Slack approval counts | FAIL | (pass) | FAIL |
| Two signers collude | pass | pass | FAIL |
| Two signers collude, log entry under any key | (pass) | FAIL | FAIL |
| Monitor watches root keys and explains by any tagged envelope, two signers collude | (pass) | FAIL | FAIL |
| Monitor watches only root keys, two signers collude | (pass) | FAIL | FAIL |
| Monitor explains by any tagged envelope, two signers collude | (pass) | FAIL | FAIL |

### Builder (quick)

| Design | BuilderApproved | BuiltFromStatedCommit |
|---|---|---|
| Recommended: pinned by commit, approved in targets, separate attest job checks the hosted runner, dsse-key rebuilt | pass | pass |
| Builder pinned by ref | FAIL | FAIL |
| Builder approved without the threshold | FAIL | FAIL |
| Build job holds the attestation credential | pass | FAIL |
| Build job restores caches | pass | FAIL |
| No hosted-runner check | FAIL | FAIL |
| dsse-key without rebuild | FAIL | FAIL |
| Compromised builder | FAIL | FAIL |
| Two signers collude | FAIL | FAIL |

### Review (quick)

| Design | ReviewCoversRelease | NoHiddenChange |
|---|---|---|
| Recommended: signer state, linked to the newest verified release, forward range | pass | pass |
| Range not linked to predecessor | FAIL | FAIL |
| Predecessor any earlier release | FAIL | FAIL |
| No signer state (ledger hides newer releases) | FAIL | FAIL |
| Signer state lacks a release the other signer signed (ledger hides it) | FAIL | FAIL |
| Range not checked to be forward | FAIL | FAIL |
| Two signers collude | FAIL | FAIL |

### Freshness (quick)

| Design | NoRollbackBelowFloor | NoTrustRollback | RevocationBounded | SignersSuffice |
|---|---|---|---|---|
| Recommended: expiry, stored versions, floor, no online key | pass | pass | pass | pass |
| Online timestamp key | pass | pass | pass | FAIL |
| Online timestamp key instead of expiry | (pass) | (pass) | FAIL | FAIL |
| No expiry | (pass) | (pass) | FAIL | (pass) |
| No floor | FAIL | (pass) | (pass) | (pass) |
| Versions not stored | (pass) | FAIL | (pass) | (pass) |

### Rotation (quick)

| Design | NoRootTakeover | NoLockout | RootChangesVisible |
|---|---|---|---|
| Recommended: old and new thresholds, entry under an old-root signer | pass | pass | pass |
| Root entry under any counted key (rejected: entry under a key only the new root lists) | (pass) | (pass) | FAIL |
| New root on old threshold only | (pass) | FAIL | (pass) |
| New root on new threshold only | FAIL | (pass) | FAIL |
| Two signers collude | FAIL | pass | pass |
| Two signers collude, root entry under any counted key | FAIL | (pass) | FAIL |

### KeyForward (quick)

| Design | ForwardOnlyToSuccessor | SealOnlyAfterReleaseTest | SecretsOnlyInCurrentCode | BadCodeOnlyInPublic |
|---|---|---|---|---|
| Recommended: E2 test at the enclave, same test plus floor at clients | pass | pass | pass | pass |
| Forwarding without the predecessor check | FAIL | pass | pass | pass |
| Forwarding without the sequence check | FAIL | pass | pass | pass |
| Forwarding without predecessor and sequence checks | FAIL | (pass) | FAIL | (pass) |
| Without attestation binding | FAIL | FAIL | FAIL | FAIL |
| Client without floor | (pass) | FAIL | FAIL | (pass) |
| Two signers collude | pass | pass | FAIL | pass |
| No log check, two signers collude | FAIL | FAIL | FAIL | FAIL |

### Non-vacuity (each must be violated)

- Threshold WitnessNeverAccepted: reached
- Threshold WitnessNoSecondKey: reached
- Threshold WitnessNoRecovery: reached
- Threshold WitnessNoNewHolder: reached
- Threshold WitnessNoSecondRootChange: reached
- Threshold WitnessNoFirstRegistry: reached
- Threshold WitnessNoKeyRotation: reached
- Threshold WitnessNoLeaver: reached
- ReleaseChain WitnessNeverAccepted: reached
- ReleaseChain WitnessNeverDelegated: reached
- Builder WitnessNeverAccepted: reached
- Builder WitnessNeverEdited: reached
- Review WitnessNeverAccepted: reached
- Freshness WitnessNeverFixed: reached
- Freshness WitnessFrozenClientWindow: reached
- Rotation WitnessNeverRotated: reached
- KeyForward WitnessNeverForwarded: reached
- KeyForward WitnessNeverSealed: reached

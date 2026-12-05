# Shipside specification

| Document | Status | Contents |
| --- | --- | --- |
| [FORMAT.md](FORMAT.md) | normative | Shipside JSON, keys, envelopes, Rekor proofs, the TUF profile, the release statement, the bundle, the verification algorithm and its error codes, what signer tools check, the ledger layout |
| [DESIGN.md](DESIGN.md) | informative | Decisions D1-D15 and the rejected alternatives, each tied to a formal model row |
| [THREAT-MODEL.md](THREAT-MODEL.md) | informative | Assumptions, every actor and what it can and cannot do, residual risks |
| [tla/](tla/) | informative, checked | TLA+ models of the trust points with one mutant per rejected design; `python3 tla/check.py` (quick mode) |

The vectors in `../vectors/v1/` are part of the contract: every verifier must reproduce every expected result exactly.

Products that embed Shipside keep their own product rules (for example an enclave's attestation measurements in `custom`) in their own specifications and link here for the release chain.

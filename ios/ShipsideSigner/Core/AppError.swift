import Foundation
import ShipsideProvenance
import ShipsideVerify

/// Every failure the app reports is a code from a closed set with a fixed explanation. Text from
/// the link, the ledger, GitHub, HTTP bodies or chat is never part of what the UI shows.
struct AppError: Error, Equatable, Identifiable {
    let code: String
    var id: String { code }

    init(_ code: String) { self.code = code }

    static let link = AppError("A_LINK")
    static let ledgerURL = AppError("A_LEDGER_URL")
    static let network = AppError("A_NETWORK")
    static let http = AppError("A_HTTP")
    static let notFound = AppError("A_NOT_FOUND")
    static let tooLarge = AppError("A_TOO_LARGE")
    static let releaseId = AppError("A_RELEASE_ID")
    static let hintMismatch = AppError("A_HINT_MISMATCH")
    static let noTrustedRoot = AppError("A_NO_TRUSTED_ROOT")
    static let predecessorMissing = AppError("A_PREDECESSOR_MISSING")
    static let predecessorLink = AppError("A_PREDECESSOR_LINK")
    static let sequence = AppError("A_SEQUENCE")
    static let repository = AppError("A_REPOSITORY")
    static let range = AppError("A_RANGE")
    static let provenanceMissing = AppError("A_PROVENANCE_MISSING")
    static let provenanceDigest = AppError("A_PROVENANCE_DIGEST")
    static let builderEntry = AppError("A_BUILDER_ENTRY")
    static let firstRelease = AppError("A_FIRST_RELEASE")
    static let keyNotInRole = AppError("A_KEY_NOT_IN_ROLE")
    static let signer = AppError("A_SIGNER")
    static let wrongPIN = AppError("A_WRONG_PIN")
    static let pinBlocked = AppError("A_PIN_BLOCKED")
    static let keychain = AppError("A_KEYCHAIN")
    static let cancelled = AppError("A_CANCELLED")
    static let unavailable = AppError("A_UNAVAILABLE")
    static let rebuildRequired = AppError("A_REBUILD_REQUIRED")
    static let policy = AppError("A_POLICY")
    static let stale = AppError("E_STALE")
    static let manifest = AppError("A_MANIFEST")
    static let rootEnrollment = AppError("A_ROOT_ENROLLMENT")
    static let unexplained = AppError("E_UNEXPLAINED")
    static let logUnreachable = AppError("A_LOG_UNREACHABLE")
    static let stateCorrupt = AppError("A_STATE_CORRUPT")
    static let reviewFailed = AppError("A_REVIEW_FAILED")
    static let ledgerTruncated = AppError("A_LEDGER_TRUNCATED")
    static let sharedKeys = AppError("A_SHARED_KEYS")
    static let stateNotSaved = AppError("A_STATE_NOT_SAVED")

    static func verify(_ e: ShipsideError) -> AppError { AppError(e.rawValue) }

    /// A code from a closed vocabulary: `[A-Z][A-Z0-9_]*`, at most 40 bytes.
    static func isCode(_ s: String) -> Bool {
        !s.isEmpty && s.utf8.count <= 40 && s.utf8.first.map { $0 >= 0x41 && $0 <= 0x5A } == true
            && s.utf8.allSatisfy { ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x5F }
    }
    static func provenance(_ e: ProvenanceError) -> AppError { AppError(e.code) }

    /// Fixed explanation for the code. Unknown codes get a generic text.
    var explanation: String { AppError.explanations[code] ?? "Verification failed." }

    static let explanations: [String: String] = [
        "A_LINK": "The review link is malformed. Only shipside://review links with valid parameters are accepted.",
        "A_LEDGER_URL": "The ledger address must be an https URL without credentials, query or fragment.",
        "A_NETWORK": "The ledger or GitHub could not be reached.",
        "A_HTTP": "The server answered with an unexpected HTTP status.",
        "A_NOT_FOUND": "A required ledger file does not exist.",
        "A_TOO_LARGE": "A downloaded file exceeds the size limit.",
        "A_RELEASE_ID": "The statement bytes do not hash to the release id in the link. Do not sign.",
        "A_HINT_MISMATCH": "The statement's product, channel or sequence differs from the link.",
        "A_NO_TRUSTED_ROOT": "This app has no trusted root for the statement's channel.",
        "A_PREDECESSOR_MISSING": "A listed predecessor, or the newest release, is missing from the ledger or does not verify under current trust or the signer state.",
        "A_PREDECESSOR_LINK": "The statement does not extend the newest verified release: its predecessors must contain it, its previous commit must be that release's commit, in the same repository.",
        "A_SEQUENCE": "The sequence is not higher than the newest verified release's, or the floor is above the sequence.",
        "A_REPOSITORY": "The source repository is not a github.com repository URL.",
        "A_RANGE": "GitHub does not report the previous commit as an ancestor of the commit (compare status is not \"ahead\").",
        "A_PROVENANCE_MISSING": "An artifact has no provenance attachment.",
        "A_PROVENANCE_DIGEST": "A provenance attachment does not hash to the digest recorded in the statement.",
        "A_BUILDER_ENTRY": "The statement's builder is not defined in the current targets metadata.",
        "A_FIRST_RELEASE": "First release: no verified release precedes it, so there is no commit range to link. Review the whole source tree; signing needs an extra confirmation.",
        "A_KEY_NOT_IN_ROLE": "The selected key is not listed in the product role; its signature will not count.",
        "A_SIGNER": "The signing key failed or produced a signature that does not verify.",
        "A_WRONG_PIN": "Wrong YubiKey PIN.",
        "A_PIN_BLOCKED": "The YubiKey PIN is blocked.",
        "A_KEYCHAIN": "The key could not be stored or loaded.",
        "A_CANCELLED": "Cancelled.",
        "A_UNAVAILABLE": "This signer is not available on this device.",
        "A_REBUILD_REQUIRED": "rebuild required: sign with shipside-signer on a Mac",
        "A_POLICY": "The product policy in the targets metadata is malformed.",
        "E_STALE": "The review no longer matches the latest recorded state. Check the ledger and start a fresh review.",
        "A_MANIFEST": "The build manifest (build-manifest.json) is missing from the statement or the ledger, or does not match the statement.",
        "E_UNEXPLAINED": "The transparency log holds an entry under a product-role key that is neither a verified ledger release nor a verified root or targets version. A release may be hidden from the ledger. Do not sign; alert the other signers.",
        "A_LOG_UNREACHABLE": "The transparency log could not be searched, so hidden releases cannot be ruled out.",
        "A_STATE_CORRUPT": "The signer state stored on this device for this channel is unreadable. Signing is refused. Do not delete it to continue: compare with the other signers and re-enroll the channel's root only after the ceremony record confirms it.",
        "A_REVIEW_FAILED": "One or more release checks (FORMAT §8.2) failed. Run shipside-signer review on a Mac for the details. Do not sign.",
        "E_LOG": "The transparency log could not be searched, or a pinned log has no configured endpoint, so hidden releases cannot be ruled out. Do not sign.",
        "E_MISPLACED": "The ledger holds a release bundle at a path that does not match its own product, channel and sequence. Do not sign.",
        "E_STATE_MISMATCH": "The ledger holds a root or targets version, or a release, that differs from the one this app recorded. The ledger was rewritten. Do not sign.",
        "E_STATEMENT": "The statement is missing, not canonical Shipside JSON, or not a release statement.",
        "E_HINT": "The statement is for another product, channel or sequence than the link.",
        "E_RELEASE_ID": "The statement bytes do not hash to the release id in the link. Do not sign.",
        "E_TRUST": "Root and targets do not verify from the pinned root (see the verifier code below).",
        "E_PREDECESSOR_LINK": "The statement does not extend the newest verified release: its predecessors must contain it and its previous commit must be that release's commit.",
        "E_PREDECESSOR_TRUST": "A predecessor verifies only under old trust and is not the release this app recorded.",
        "E_FIRST_RELEASE": "A first release needs explicit confirmation, and is refused if a release of this product and channel exists.",
        "E_SEQUENCE": "The sequence is not above the newest verified release's.",
        "E_REPOSITORY": "The source repository is not a github.com repository, or differs from the predecessor's.",
        "E_RANGE": "GitHub does not report the previous commit as an ancestor of the commit (compare status is not \"ahead\"), or the check failed.",
        "E_OFFLINE": "The commit range could not be checked offline.",
        "E_MANIFEST": "The build manifest (build-manifest.json) is missing, does not match the statement, uses a mode the builder does not list, or did not run on a GitHub-hosted runner.",
        "E_PROVENANCE": "Provenance does not verify for an artifact (see the code below).",
        "E_PROVENANCE_MISSING": "An artifact has no provenance file, or the statement lists none for it.",
        "E_PROVENANCE_DIGEST": "A provenance file does not hash to the digest recorded in the statement.",
        "E_MANIFEST_UNCONFIRMED": "The provenance check did not confirm the attested build manifest.",
        "E_PROVENANCE_OTHER": "Provenance could not be checked.",
        "E_POLICY": "The product policy in the targets metadata is malformed.",
        "E_DSSE_NO_REBUILD": "The builder is self-hosted (dsse-key) and the product policy requires no rebuild: refused.",
        "E_REBUILD": "rebuild required: sign with shipside-signer on a Mac",
        "A_LEDGER_TRUNCATED": "GitHub returned only part of the ledger's file list (truncated tree), so hidden releases cannot be ruled out. Do not sign; review on a Mac with a full clone.",
        "A_SHARED_KEYS": "This root shares a key with another channel's pinned or recorded root. Channels must have separate keys (DESIGN D9). Do not sign.",
        "A_STATE_NOT_SAVED": "The review passed, but the signer state could not be saved to the Keychain. Signing is disabled until it is saved; try saving again.",
        "E_HOLDERS": "A root or targets version breaks the holder rules (FORMAT §3.1): a key moved between holders, was added without its holder's consent or proof of possession, or a holder has too many keys.",
        "A_GENESIS_REQUIRED": "This device needs the channel’s original version 1 pin to verify the entire history. Consult the ceremony host.",
        "A_ROOT_REVIEW": "Root verification failed. Check the draft version, pinned channel and ceremony record with the host before retrying.",
        "A_ROOT_KEY": "No eligible iPhone key. Check the selected channel and the public key in the draft with the ceremony host.",
        "A_ROOT_ENROLLMENT": "The root could not be pinned: it is not a valid canonical root, or this channel has a compiled-in root.",

        "E_PARSE": "A document is not Shipside JSON or exceeds a size limit.",
        "E_NONCANONICAL": "A payload is not in canonical form.",
        "E_SCHEMA": "A document violates the Shipside schema.",
        "E_KEYID": "A key is stored under an id that is not its hash.",
        "E_PAYLOAD_TYPE": "An envelope has the wrong payload type.",
        "E_ROOT_VERSION": "The root chain is not consecutive.",
        "E_ROOT_SIGNATURES": "A new root lacks the old or its own root threshold.",
        "E_ROOT_EXPIRED": "The newest root has expired.",
        "E_ROOT_ROLLBACK": "The root is older than one this app accepted before.",
        "E_TARGETS_SIGNATURES": "The targets metadata lacks the root's targets threshold.",
        "E_TARGETS_EXPIRED": "The targets metadata has expired.",
        "E_TARGETS_ROLLBACK": "The targets metadata is older than one this app accepted before.",
        "E_PRODUCT": "The release is for another product.",
        "E_CHANNEL": "The release is for another channel.",
        "E_NO_DELEGATION": "The targets metadata delegates no role for this product.",
        "E_RELEASE_SIGNATURES": "A release lacks the product role's threshold.",
        "E_BUILDER": "The builder is not approved for this product.",
        "E_FLOOR": "The sequence is below the floor.",
        "E_REKOR_ENTRY": "A transparency log entry is missing, malformed or for another digest.",
        "E_REKOR_SIGNER": "A transparency log entry is not under a counted signer.",
        "E_REKOR_INCLUSION": "A transparency log inclusion proof does not verify.",
        "E_REKOR_CHECKPOINT": "A transparency log checkpoint is unknown, mismatched or badly signed.",
        "E_ARTIFACT": "An artifact is not listed, or has the wrong size or digest.",

        "P_BUNDLE": "The provenance file is not a well-formed attestation.",
        "P_BUILDER": "The builder definition is malformed or of an unsupported kind.",
        "P_TRUST": "The provenance uses a Sigstore instance other than the builder's, or trust material is missing.",
        "P_CERT_CHAIN": "The provenance certificate does not chain to the pinned Sigstore root.",
        "P_ISSUER": "The provenance certificate was not issued for GitHub Actions.",
        "P_WORKFLOW": "The provenance was signed by another workflow than the approved builder.",
        "P_WORKFLOW_COMMIT": "The provenance was signed by another commit of the builder workflow.",
        "P_RUNNER": "The provenance was not produced on a GitHub-hosted runner.",
        "P_SOURCE_REPOSITORY": "The provenance is for another source repository.",
        "P_SOURCE_COMMIT": "The provenance is for another source commit.",
        "P_SIGNATURE": "The provenance signature does not verify.",
        "P_STATEMENT": "The provenance is not SLSA provenance v1 for this builder.",
        "P_SUBJECT": "The provenance does not name this artifact's digest.",
        "P_TLOG": "The provenance's transparency log entry is missing or does not verify.",
        "P_TIMESTAMP": "The provenance's RFC 3161 timestamp is missing or does not verify.",
        "P_TIME": "The provenance was signed outside its certificate's validity.",
        "P_MANIFEST": "The build manifest is not attested by the same workflow run, uses a build mode the builder does not list, or did not run on a GitHub-hosted runner.",
    ]
}

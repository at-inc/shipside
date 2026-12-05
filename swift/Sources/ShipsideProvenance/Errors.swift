import Foundation

/// Error codes of `Provenance.verify`. Each code has a fixed meaning so a UI can explain it
/// without showing any text taken from the bundle.
public enum ProvenanceCode {
    /// The bundle is not a well-formed Sigstore bundle v0.3 (or Shipside envelope for `dsse-key`).
    public static let bundle = "P_BUNDLE"
    /// The builder entry is malformed or of an unsupported kind.
    public static let builder = "P_BUILDER"
    /// The builder entry names a different Sigstore instance than the trust passed in.
    public static let trust = "P_TRUST"
    /// The leaf certificate does not chain to a pinned Fulcio root at the signing time.
    public static let chain = "P_CERT_CHAIN"
    /// The certificate's OIDC issuer differs from the builder's.
    public static let issuer = "P_ISSUER"
    /// The Build Signer URI is not the builder's workflow.
    public static let workflow = "P_WORKFLOW"
    /// The Build Signer Digest is not the builder's workflow commit.
    public static let workflowCommit = "P_WORKFLOW_COMMIT"
    /// The runner environment differs from the builder's.
    public static let runner = "P_RUNNER"
    /// The Source Repository URI differs from the statement's `source.repository`.
    public static let sourceRepository = "P_SOURCE_REPOSITORY"
    /// The Source Repository Digest differs from the statement's `source.commit`.
    public static let sourceCommit = "P_SOURCE_COMMIT"
    /// The DSSE signature does not verify (or the builder's key threshold is not met).
    public static let signature = "P_SIGNATURE"
    /// The DSSE payload is not an in-toto Statement v1 with SLSA provenance v1.
    public static let statement = "P_STATEMENT"
    /// No in-toto subject has the artifact's SHA-256.
    public static let subject = "P_SUBJECT"
    /// The transparency log entry is missing, for other content, or its proofs do not verify.
    public static let tlog = "P_TLOG"
    /// The RFC 3161 timestamp is missing or does not verify against the pinned authority.
    public static let timestamp = "P_TIMESTAMP"
    /// The attested `build-manifest.json` is missing, not attested under the artifact's identity,
    /// in a build mode the builder does not list, or not from a GitHub-hosted runner.
    public static let manifest = "P_MANIFEST"
    /// The proven signing time is outside the certificate's validity window.
    public static let time = "P_TIME"
}

/// Internal failure with a code and a short technical detail (never shown in the iOS UI).
enum ProvenanceFailure: Error {
    case unsupportedKey
    case unsupportedAlgorithm
    case fail(String, String)

    var asPublic: ProvenanceError {
        switch self {
        case .unsupportedKey: return ProvenanceError(code: ProvenanceCode.bundle, detail: "unsupported public key")
        case .unsupportedAlgorithm: return ProvenanceError(code: ProvenanceCode.bundle, detail: "unsupported algorithm")
        case let .fail(code, detail): return ProvenanceError(code: code, detail: detail)
        }
    }
}

func fail(_ code: String, _ detail: String) -> ProvenanceFailure {
    .fail(code, detail)
}

/// Runs `body`, mapping any non-provenance error (DER, JSON) to `code`.
func mapping<T>(_ code: String, _ what: String, _ body: () throws -> T) throws -> T {
    do {
        return try body()
    } catch let e as ProvenanceFailure {
        throw e
    } catch {
        throw fail(code, "\(what): \(error)")
    }
}

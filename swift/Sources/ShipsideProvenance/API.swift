import Foundation
import ShipsideVerify

/// Values proven by a verified provenance attestation.
public struct ProvenanceReport: Sendable {
    /// The builder entry's `id`.
    public let builderId: String
    /// Build Signer URI (github-actions) or the builder id (dsse-key).
    public let signerURI: String
    /// Build Signer Digest, the workflow commit (github-actions), or the image digest (dsse-key).
    public let signerDigest: String
    public let sourceRepository: String
    public let sourceCommit: String
    public let runnerEnvironment: String
    /// The proven signing time: Rekor integrated time or RFC 3161 genTime (github-actions);
    /// the builder's `finishedOn`, or the Unix epoch when absent (dsse-key, nothing to prove).
    public let signedAt: Date
    /// How the signature was made public or timestamped, e.g. `rekor rekor.sigstore.dev logIndex 1`.
    public let transparency: String
    /// The attested build manifest (github-actions; nil for dsse-key): runner label, Docker mode
    /// and the hosted-runner check, already matched against the builder's `github.modes`.
    public let buildManifest: BuildManifest?

    /// Runner label from the build manifest (github-actions).
    public var runner: String? { buildManifest?.runner }
    /// Docker mode from the build manifest (github-actions).
    public var docker: Bool? { buildManifest?.docker }
    /// Hosted-runner check from the build manifest (github-actions; always true when verified).
    public var hostedRunner: Bool? { buildManifest?.hostedRunner }
}

public struct ProvenanceError: Error, Sendable {
    /// One of `ProvenanceCode`.
    public let code: String
    /// Technical detail for logs. Never display it as trusted text.
    public let detail: String

    public init(code: String, detail: String) {
        self.code = code
        self.detail = detail
    }
}

public enum Provenance {
    /// Verifies a provenance bundle for one artifact against an approved builder (FORMAT §5.3, §8 step 4).
    ///
    /// - `bundle`: the provenance file (Sigstore bundle v0.3 JSON for `github-actions`, a Shipside
    ///   envelope for `dsse-key`).
    /// - `builderEntry`: canonical Shipside JSON of the builder object from the targets metadata.
    /// - `sourceRepository`, `sourceCommit`: the statement's `source.repository` and `source.commit`.
    /// - `trust`: the Sigstore instance named by the builder's `github.sigstore`.
    ///
    /// Without `buildManifest`, `github-actions` builders fail with `P_MANIFEST` (FORMAT §8.2.4);
    /// use the full overload.
    public static func verify(
        bundle: Data,
        artifactSHA256: [UInt8],
        builderEntry: Data,
        sourceRepository: String,
        sourceCommit: String,
        trust: SigstoreTrust
    ) throws -> ProvenanceReport {
        try verify(bundle: bundle, artifactSHA256: artifactSHA256, builderEntry: builderEntry,
                   sourceRepository: sourceRepository, sourceCommit: sourceCommit, trust: trust,
                   shipsideLogs: nil, buildManifest: nil)
    }

    /// The full check.
    ///
    /// - `bundle`: for `github-actions`, one Sigstore bundle or JSON Lines of up to 16 bundles
    ///   (the "bundle set"); every bundle must verify against the builder and the source.
    /// - `shipsideLogs`: the trusted Shipside root's `x-shipside.logs` (`Verified.root.logs`),
    ///   which a `dsse-key` builder's Rekor proof is checked against (required for `dsse-key`).
    /// - `buildManifest`: the bytes of `build-manifest.json` (required for `github-actions`). Its
    ///   SHA-256 must be a subject of the same attestation as the artifact (FORMAT §8.2: two builds
    ///   in one workflow run share a certificate identity, so a separately attested manifest is
    ///   refused); its `{runner, docker}` must be in `github.modes` and `hostedRunner` must be true.
    public static func verify(
        bundle: Data,
        artifactSHA256: [UInt8],
        builderEntry: Data,
        sourceRepository: String,
        sourceCommit: String,
        trust: SigstoreTrust,
        shipsideLogs: [TransparencyLog]?,
        buildManifest: Data? = nil
    ) throws -> ProvenanceReport {
        do {
            let entry: JSONValue
            switch ShipsideJSON.parsePayload(Array(builderEntry)) {
            case .success(let v): entry = v
            case .failure(let e): throw fail(ProvenanceCode.builder, "builder entry: \(e.rawValue)")
            }
            guard artifactSHA256.count == 32 else { throw fail(ProvenanceCode.subject, "artifact digest is not 32 bytes") }
            switch entry["kind"]?.stringValue {
            case "github-actions":
                return try GitHubActionsVerifier.verify(
                    bundle: bundle, artifactSHA256: artifactSHA256, buildManifest: buildManifest,
                    builder: GitHubActionsBuilder(entry),
                    sourceRepository: sourceRepository, sourceCommit: sourceCommit, trust: trust)
            case "dsse-key":
                let builder = try DSSEKeyBuilder(entry)
                guard let logs = shipsideLogs, !logs.isEmpty else {
                    throw fail(ProvenanceCode.trust, "dsse-key builders need the Shipside root's transparency logs")
                }
                return try DSSEKeyVerifier.verify(
                    bundle: bundle, artifactSHA256: artifactSHA256, builder: builder,
                    sourceRepository: sourceRepository, sourceCommit: sourceCommit, logs: logs)
            default:
                throw fail(ProvenanceCode.builder, "unsupported builder kind")
            }
        } catch let e as ProvenanceFailure {
            throw e.asPublic
        } catch let e as ProvenanceError {
            throw e
        } catch {
            throw ProvenanceError(code: ProvenanceCode.bundle, detail: "\(error)")
        }
    }
}

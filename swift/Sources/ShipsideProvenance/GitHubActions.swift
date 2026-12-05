import Foundation
import ShipsideVerify

/// A `github-actions` builder definition (FORMAT §5.3).
struct GitHubActionsBuilder {
    static let issuer = "https://token.actions.githubusercontent.com"
    static let runnerEnvironment = "github-hosted"

    struct Mode: Equatable {
        let runner: String
        let docker: Bool
    }

    let id: String
    let workflow: String
    let commit: String
    let issuer: String
    let runnerEnvironment: String
    let sigstore: String
    let modes: [Mode]

    init(_ v: JSONValue) throws {
        let code = ProvenanceCode.builder
        guard v["kind"]?.stringValue == "github-actions",
              let id = v["id"]?.stringValue,
              let g = v["github"], g.objectValue != nil,
              let workflow = g["workflow"]?.stringValue,
              let commit = g["commit"]?.stringValue,
              let issuer = g["issuer"]?.stringValue,
              let runner = g["runnerEnvironment"]?.stringValue,
              let sigstore = g["sigstore"]?.stringValue,
              let modeValues = g["modes"]?.arrayValue
        else { throw fail(code, "github-actions builder is missing members") }
        guard commit.count == 40, Hex.decode(commit) != nil else { throw fail(code, "workflow commit is not 40 hex") }
        // owner/repo/path, with the path under .github/workflows/.
        let parts = workflow.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count >= 5, parts.allSatisfy({ !$0.isEmpty }), parts[2] == ".github", parts[3] == "workflows",
              !workflow.contains("@") else {
            throw fail(code, "workflow is not owner/repo/.github/workflows/<file>")
        }
        guard id == "github:" + workflow + "@" + commit else { throw fail(code, "builder id does not match its workflow and commit") }
        // FORMAT §8: only GitHub's OIDC issuer and GitHub-hosted runners are acceptable.
        guard issuer == Self.issuer else { throw fail(code, "builder issuer is not GitHub Actions") }
        guard runner == Self.runnerEnvironment else { throw fail(code, "builder runner environment is not github-hosted") }
        guard sigstore == "public-good" || sigstore == "github" else { throw fail(code, "unknown sigstore instance") }
        // FORMAT §5.3: 1 to 4 approved build modes {runner, docker}.
        guard (1...4).contains(modeValues.count) else { throw fail(code, "github.modes must have 1 to 4 entries") }
        var modes: [Mode] = []
        for m in modeValues {
            guard let r = m["runner"]?.stringValue, !r.isEmpty, let d = m["docker"]?.boolValue else {
                throw fail(code, "github.modes entry is not {runner, docker}")
            }
            modes.append(Mode(runner: r, docker: d))
        }
        self.id = id
        self.workflow = workflow
        self.commit = commit
        self.issuer = issuer
        self.runnerEnvironment = runner
        self.sigstore = sigstore
        self.modes = modes
    }
}

/// The `build-manifest.json` the reusable workflow attests next to the artifacts (FORMAT §5.3).
public struct BuildManifest: Equatable, Sendable {
    /// Runner label the build job ran on, e.g. `ubuntu-24.04-arm`.
    public let runner: String
    /// Whether the build used the runner's Docker daemon and network (`docker: true` mode).
    public let docker: Bool
    /// The attest job's check, through the Actions API, that the build job ran on a GitHub-hosted runner.
    public let hostedRunner: Bool
    /// SHA-256 of the build's input file (`shipside.inputs.json`), hex.
    public let inputsSha256: String

    /// The in-toto subject name the manifest must have in the artifact's attestation.
    static let subjectName = "build-manifest.json"

    static func parse(_ data: Data) throws -> BuildManifest {
        let code = ProvenanceCode.manifest
        guard data.count <= 64 * 1024 else { throw fail(code, "build manifest too large") }
        let v: JSONValue
        switch ShipsideJSON.parse(Array(data)) {
        case .success(let x): v = x
        case .failure(let e): throw fail(code, "build manifest: \(e.rawValue)")
        }
        guard let runner = v["runner"]?.stringValue, !runner.isEmpty,
              let docker = v["docker"]?.boolValue,
              let hosted = v["hostedRunner"]?.boolValue,
              let inputs = v["inputsSha256"]?.stringValue, Hex.decode(inputs, count: 32) != nil
        else { throw fail(code, "build manifest lacks runner, docker, hostedRunner or inputsSha256") }
        return BuildManifest(runner: runner, docker: docker, hostedRunner: hosted, inputsSha256: inputs)
    }
}

/// The certificate identity of one verified attestation.
struct AttestationIdentity: Equatable {
    let issuer: String
    let signerURI: String
    let signerDigest: String
    let runnerEnvironment: String
    let sourceRepository: String
    let sourceCommit: String
    /// Run Invocation URI (1.21), when present: ties attestations to one workflow run.
    let runInvocation: String?
}

/// One Sigstore bundle verified against the builder and the source.
struct VerifiedAttestation {
    let identity: AttestationIdentity
    /// Hex SHA-256 digests of the in-toto subjects.
    var subjects: Set<String> { Set(namedSubjects.map(\.digest)) }
    /// The in-toto subjects as (name, hex SHA-256 digest); name is "" when absent.
    let namedSubjects: [(name: String, digest: String)]
    let signedAt: Date
    let transparency: String
}

enum GitHubActionsVerifier {
    static let maxBundles = 16

    static func verify(bundle data: Data, artifactSHA256: [UInt8], buildManifest: Data?, builder: GitHubActionsBuilder,
                       sourceRepository: String, sourceCommit: String, trust: SigstoreTrust) throws -> ProvenanceReport {
        if let e = trust.loadError { throw fail(ProvenanceCode.trust, e) }
        guard builder.sigstore == trust.instance else {
            throw fail(ProvenanceCode.trust, "builder uses another Sigstore instance")
        }
        // Every bundle in the file (one bundle, or JSON Lines of several) must verify.
        let attestations = try splitBundles(data).map {
            try verifyOne($0, builder: builder, sourceRepository: sourceRepository, sourceCommit: sourceCommit, trust: trust)
        }
        let want = hex(artifactSHA256)
        guard artifactSHA256.count == 32, attestations.contains(where: { $0.subjects.contains(want) }) else {
            throw fail(ProvenanceCode.subject, "no subject has the artifact digest")
        }

        // The build manifest must be a subject of the SAME attestation as the artifact (two
        // builds in one workflow run share a certificate identity), bound by NAME and digest:
        // exactly one subject named build-manifest.json, whose digest is the manifest's. A build
        // output that happens to have the manifest's bytes does not count.
        guard let manifestBytes = buildManifest else { throw fail(ProvenanceCode.manifest, "build manifest missing") }
        let manifestDigest = hex(sha256(manifestBytes))
        let candidates = attestations.filter { $0.subjects.contains(want) }
        guard let main = candidates.first(where: { a in
            let named = a.namedSubjects.filter { $0.name == BuildManifest.subjectName }
            return named.count == 1 && named[0].digest == manifestDigest
        }) else {
            throw fail(ProvenanceCode.manifest,
                       "the artifact's attestation does not have exactly one build-manifest.json subject with the manifest's digest")
        }
        let manifest = try BuildManifest.parse(manifestBytes)
        guard builder.modes.contains(GitHubActionsBuilder.Mode(runner: manifest.runner, docker: manifest.docker)) else {
            throw fail(ProvenanceCode.manifest, "build mode is not approved for the builder")
        }
        guard manifest.hostedRunner else { throw fail(ProvenanceCode.manifest, "build did not run on a GitHub-hosted runner") }

        let id = main.identity
        return ProvenanceReport(
            builderId: builder.id, signerURI: id.signerURI, signerDigest: id.signerDigest,
            sourceRepository: id.sourceRepository, sourceCommit: id.sourceCommit, runnerEnvironment: id.runnerEnvironment,
            signedAt: main.signedAt, transparency: main.transparency, buildManifest: manifest
        )
    }

    /// A single bundle, or JSON Lines of up to 16 bundles (as `gh attestation download` writes).
    static func splitBundles(_ data: Data) throws -> [Data] {
        if (try? LooseJSON.object(data)) != nil { return [data] }
        let lines = data.split(separator: 0x0A, omittingEmptySubsequences: true)
            .map { Data($0) }
            .filter { !$0.allSatisfy { $0 == 0x20 || $0 == 0x0D || $0 == 0x09 } }
        guard !lines.isEmpty, lines.count <= maxBundles else {
            throw fail(ProvenanceCode.bundle, "provenance is neither a bundle nor JSON Lines of up to 16 bundles")
        }
        return lines
    }

    static func verifyOne(_ data: Data, builder: GitHubActionsBuilder, sourceRepository: String, sourceCommit: String,
                          trust: SigstoreTrust) throws -> VerifiedAttestation {
        let bundle = try SigstoreBundle(json: data)
        let leaf = bundle.leaf

        // 1. DSSE signature by the certificate key.
        let hash: HashAlgorithm
        switch leaf.publicKey {
        case .p256: hash = .sha256
        case .p384: hash = .sha384
        }
        guard leaf.publicKey.verify(signature: bundle.signature, message: pae(bundle.payloadType, bundle.payload), hash: hash) else {
            throw fail(ProvenanceCode.signature, "DSSE signature does not verify with the certificate key")
        }

        // 2. Signing time, proven by the transparency log (public-good) or a timestamp (GitHub).
        let signedAt: Date
        let transparency: String
        if trust.instance == "public-good" {
            guard !bundle.tlogEntries.isEmpty else { throw fail(ProvenanceCode.tlog, "bundle has no transparency log entry") }
            var lastError: Error?
            var proven: RekorV1.Proven?
            for entry in bundle.tlogEntries {
                do { proven = try RekorV1.verify(entry: entry, bundle: bundle, logs: trust.logs); break } catch { lastError = error }
            }
            guard let p = proven else { throw lastError! }
            signedAt = p.integratedTime
            transparency = "rekor \(p.log.host) logIndex \(p.logIndex)"
        } else {
            guard !bundle.rfc3161Timestamps.isEmpty else {
                throw fail(ProvenanceCode.timestamp, "bundle has no RFC 3161 timestamp")
            }
            var lastError: Error?
            var proven: RFC3161.Proven?
            for ts in bundle.rfc3161Timestamps {
                do {
                    proven = try RFC3161.verify(ts, over: bundle.signature, authorities: trust.timestampAuthorities)
                    break
                } catch { lastError = error }
            }
            guard let p = proven else { throw lastError! }
            signedAt = p.genTime
            transparency = "rfc3161 \(p.authority.name)"
        }
        guard leaf.isValid(at: signedAt) else {
            throw fail(ProvenanceCode.time, "signing time is outside the certificate validity")
        }

        // 3. Certificate chain to a pinned Fulcio root, at the signing time.
        guard ChainValidator.validate(leaf: leaf, authorities: trust.fulcio, at: signedAt) != nil else {
            throw fail(ProvenanceCode.chain, "certificate does not chain to a pinned Fulcio root")
        }
        try mapping(ProvenanceCode.chain, "leaf usage") {
            guard try leaf.hasDigitalSignatureUsage() == true,
                  try leaf.extendedKeyUsages()?.contains(OID.ekuCodeSigning) == true else {
                throw fail(ProvenanceCode.chain, "certificate is not for code signing")
            }
        }

        // 4. Fulcio identity extensions against the builder and the statement's source.
        func ext(_ oid: String, _ code: String) throws -> String {
            let v = try mapping(code, "certificate extension \(oid)") { try leaf.fulcioString(oid) }
            guard let v else { throw fail(code, "certificate lacks extension \(oid)") }
            return v
        }
        let issuer = try ext(OID.fulcioIssuerV2, ProvenanceCode.issuer)
        guard issuer == builder.issuer else { throw fail(ProvenanceCode.issuer, "OIDC issuer differs") }
        let signerURI = try ext(OID.fulcioBuildSignerURI, ProvenanceCode.workflow)
        guard signerURI.hasPrefix("https://github.com/" + builder.workflow + "@") else {
            throw fail(ProvenanceCode.workflow, "build signer is another workflow")
        }
        let signerDigest = try ext(OID.fulcioBuildSignerDigest, ProvenanceCode.workflowCommit)
        guard signerDigest == builder.commit else { throw fail(ProvenanceCode.workflowCommit, "workflow commit differs") }
        let runner = try ext(OID.fulcioRunnerEnvironment, ProvenanceCode.runner)
        guard runner == builder.runnerEnvironment else { throw fail(ProvenanceCode.runner, "runner environment differs") }
        let repo = try ext(OID.fulcioSourceRepositoryURI, ProvenanceCode.sourceRepository)
        guard repo == sourceRepository else { throw fail(ProvenanceCode.sourceRepository, "source repository differs") }
        let commit = try ext(OID.fulcioSourceRepositoryDigest, ProvenanceCode.sourceCommit)
        guard commit == sourceCommit else { throw fail(ProvenanceCode.sourceCommit, "source commit differs") }
        let run = try mapping(ProvenanceCode.bundle, "run invocation") { try leaf.fulcioString(OID.fulcioRunInvocationURI) }

        // 5. The in-toto statement and its subjects.
        guard bundle.payloadType == InToto.payloadType else { throw fail(ProvenanceCode.statement, "payload type is not in-toto") }
        let statement = try mapping(ProvenanceCode.statement, "in-toto statement") { try LooseJSON.object(Data(bundle.payload)) }
        let subjects = try InToto.subjects(statement)

        return VerifiedAttestation(
            identity: AttestationIdentity(issuer: issuer, signerURI: signerURI, signerDigest: signerDigest,
                                          runnerEnvironment: runner, sourceRepository: repo, sourceCommit: commit,
                                          runInvocation: run),
            namedSubjects: subjects, signedAt: signedAt, transparency: transparency)
    }
}

enum InToto {
    static let payloadType = "application/vnd.in-toto+json"
    static let statementType = "https://in-toto.io/Statement/v1"
    static let slsaProvenance = "https://slsa.dev/provenance/v1"

    /// Checks `_type` and `predicateType` and returns the subjects as (name, `digest.sha256`).
    static func subjects(_ s: [String: Any]) throws -> [(name: String, digest: String)] {
        guard s["_type"] as? String == statementType else { throw fail(ProvenanceCode.statement, "not an in-toto Statement v1") }
        guard s["predicateType"] as? String == slsaProvenance else { throw fail(ProvenanceCode.statement, "predicate is not SLSA provenance v1") }
        guard let subjects = s["subject"] as? [[String: Any]], !subjects.isEmpty, subjects.count <= 4096 else {
            throw fail(ProvenanceCode.statement, "statement has no subjects")
        }
        return subjects.compactMap { subj in
            guard let d = (subj["digest"] as? [String: Any])?["sha256"] as? String else { return nil }
            return (name: subj["name"] as? String ?? "", digest: d)
        }
    }
}

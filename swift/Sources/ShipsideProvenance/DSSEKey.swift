import Foundation
import ShipsideVerify

/// A `dsse-key` builder definition (FORMAT §5.3): a self-hosted builder with listed keys.
struct DSSEKeyBuilder {
    let id: String
    let name: String
    let image: String
    let points: [[UInt8]]
    let threshold: UInt64

    init(_ v: JSONValue) throws {
        let code = ProvenanceCode.builder
        guard v["kind"]?.stringValue == "dsse-key",
              let id = v["id"]?.stringValue,
              let d = v["dsse"], d.objectValue != nil,
              let image = d["image"]?.stringValue,
              let keys = d["keys"]?.arrayValue,
              let threshold = d["threshold"]?.integerValue
        else { throw fail(code, "dsse-key builder is missing members") }
        guard Hex.decode(image, count: 32) != nil else { throw fail(code, "image is not 64 hex") }
        let prefix = "dsse:", suffix = "@" + image
        guard id.hasPrefix(prefix), id.hasSuffix(suffix), id.count > prefix.count + suffix.count else {
            throw fail(code, "builder id does not match its image")
        }
        let name = String(id.dropFirst(prefix.count).dropLast(suffix.count))
        guard !name.contains("@") else { throw fail(code, "builder name contains @") }
        var points: [[UInt8]] = []
        for k in keys {
            guard let h = k.stringValue, let p = Hex.decode(h, count: 65), ShipsideCrypto.publicKey(point: p) != nil else {
                throw fail(code, "builder key is not a P-256 point")
            }
            guard !points.contains(p) else { throw fail(code, "duplicate builder key") }
            points.append(p)
        }
        guard (1...16).contains(points.count), threshold >= 1, threshold <= UInt64(points.count) else {
            throw fail(code, "builder threshold out of range")
        }
        self.id = id
        self.name = name
        self.image = image
        self.points = points
        self.threshold = threshold
    }
}

enum DSSEKeyVerifier {
    static func verify(bundle data: Data, artifactSHA256: [UInt8], builder: DSSEKeyBuilder,
                       sourceRepository: String, sourceCommit: String, logs: [TransparencyLog]) throws -> ProvenanceReport {
        let json: JSONValue
        switch ShipsideJSON.parse(Array(data)) {
        case .success(let v): json = v
        case .failure(let e): throw fail(ProvenanceCode.bundle, "envelope: \(e.rawValue)")
        }
        let env: OpenedEnvelope
        switch Envelope.open(json, expectedType: InToto.payloadType) {
        case .success(let e): env = e
        case .failure(let e): throw fail(ProvenanceCode.bundle, "envelope: \(e.rawValue)")
        }

        // Distinct-point threshold over the builder's keys (FORMAT §3: count distinct points,
        // never key ids). FORMAT §5.3 lists dsse-key keys as bare points, so a signature's
        // `keyid` is not used to select the key: each listed point counts once if any
        // signature verifies by it.
        var counted = Set<[UInt8]>()
        for p in builder.points {
            for sig in env.signatures {
                guard let der = Base64.decode(sig.sig) else { continue }
                if ShipsideCrypto.verify(derSignature: der, point: p, digest: env.signingDigest) {
                    counted.insert(p)
                    break
                }
            }
        }
        guard UInt64(counted.count) >= builder.threshold else {
            throw fail(ProvenanceCode.signature, "builder key threshold not met")
        }
        let proof: RekorProof
        switch RekorProof.check(env.rekor, digest: env.signingDigest, countedPoints: counted, logs: logs) {
        case .success(let p): proof = p
        case .failure(let e): throw fail(ProvenanceCode.tlog, "rekor: \(e.rawValue)")
        }

        // in-toto Statement v1 with SLSA provenance naming this builder and the source.
        let s = env.payloadJSON
        guard s["_type"]?.stringValue == InToto.statementType,
              s["predicateType"]?.stringValue == InToto.slsaProvenance,
              let predicate = s["predicate"]
        else { throw fail(ProvenanceCode.statement, "not an in-toto SLSA provenance v1 statement") }
        guard predicate["runDetails"]?["builder"]?["id"]?.stringValue == builder.id else {
            throw fail(ProvenanceCode.statement, "provenance names another builder")
        }
        // resolvedDependencies must name source.repository AT source.commit: one entry whose
        // uri is the repository and whose digest.gitCommit is the commit.
        let deps = predicate["buildDefinition"]?["resolvedDependencies"]?.arrayValue ?? []
        func namesRepository(_ d: JSONValue) -> Bool {
            guard let uri = d["uri"]?.stringValue else { return false }
            let bare = uri.hasPrefix("git+") ? String(uri.dropFirst(4)) : uri
            return bare == sourceRepository || bare.hasPrefix(sourceRepository + "@")
        }
        guard deps.contains(where: namesRepository) else {
            throw fail(ProvenanceCode.sourceRepository, "provenance does not name the source repository")
        }
        guard deps.contains(where: { namesRepository($0) && $0["digest"]?["gitCommit"]?.stringValue == sourceCommit }) else {
            throw fail(ProvenanceCode.sourceCommit, "provenance does not name the source repository at the source commit")
        }
        let want = Hex.encode(artifactSHA256)
        guard artifactSHA256.count == 32,
              let subjects = s["subject"]?.arrayValue,
              subjects.contains(where: { $0["digest"]?["sha256"]?.stringValue == want }) else {
            throw fail(ProvenanceCode.subject, "no subject has the artifact digest")
        }

        // The builder may record when it finished; there is no certificate window to prove.
        var signedAt = Date(timeIntervalSince1970: 0)
        if let finished = predicate["runDetails"]?["metadata"]?["finishedOn"]?.stringValue, let t = try? rfc3339(finished) {
            signedAt = t
        }
        return ProvenanceReport(
            builderId: builder.id, signerURI: builder.id, signerDigest: builder.image,
            sourceRepository: sourceRepository, sourceCommit: sourceCommit, runnerEnvironment: "self-hosted",
            signedAt: signedAt, transparency: "rekor logIndex \(proof.logIndex)", buildManifest: nil
        )
    }
}

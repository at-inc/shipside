import Foundation

/// The parts of a Sigstore bundle v0.3 (protobuf JSON) used for GitHub Artifact Attestations.
struct SigstoreBundle {
    struct TlogEntry {
        let logIndex: Int64
        let logID: [UInt8]
        let kind: String
        let version: String
        let integratedTime: Int64
        let signedEntryTimestamp: [UInt8]?
        let canonicalizedBodyBase64: String
        let canonicalizedBody: [UInt8]
        let proof: InclusionProof?
    }

    struct InclusionProof {
        let logIndex: Int64
        let treeSize: Int64
        let rootHash: [UInt8]
        let hashes: [[UInt8]]
        let checkpoint: String
    }

    let leaf: Certificate
    let payloadType: String
    let payload: [UInt8]
    let signature: [UInt8]
    let tlogEntries: [TlogEntry]
    let rfc3161Timestamps: [[UInt8]]

    static let mediaTypes: Set<String> = [
        "application/vnd.dev.sigstore.bundle.v0.3+json",
        "application/vnd.dev.sigstore.bundle+json;version=0.3",
    ]

    init(json data: Data) throws {
        try self = mapping(ProvenanceCode.bundle, "sigstore bundle") {
            let b = try LooseJSON.object(data)
            guard SigstoreBundle.mediaTypes.contains(try b.str("mediaType")) else {
                throw fail(ProvenanceCode.bundle, "unsupported bundle media type")
            }
            let vm = try b.obj("verificationMaterial")
            // v0.3 carries exactly the leaf certificate (no chain, no public key hint).
            guard vm["x509CertificateChain"] == nil, vm["publicKey"] == nil else {
                throw fail(ProvenanceCode.bundle, "v0.3 bundles carry a single certificate")
            }
            let leaf = try Certificate(der: vm.obj("certificate").bytes("rawBytes"))

            guard b["messageSignature"] == nil else { throw fail(ProvenanceCode.bundle, "expected a DSSE envelope") }
            let env = try b.obj("dsseEnvelope")
            let sigs = try env.objs("signatures")
            guard sigs.count == 1 else { throw fail(ProvenanceCode.bundle, "expected exactly one DSSE signature") }

            var entries: [TlogEntry] = []
            for t in (vm["tlogEntries"] as? [[String: Any]]) ?? [] {
                let kv = try t.obj("kindVersion")
                var proof: InclusionProof?
                if let p = t["inclusionProof"] as? [String: Any] {
                    proof = InclusionProof(
                        logIndex: try p.int64("logIndex"),
                        treeSize: try p.int64("treeSize"),
                        rootHash: try p.bytes("rootHash"),
                        hashes: try p.arr("hashes").map {
                            guard let s = $0 as? String, let d = Data(base64Encoded: s) else { throw LooseJSONError("hash") }
                            return Array(d)
                        },
                        checkpoint: try p.obj("checkpoint").str("envelope")
                    )
                }
                let bodyB64 = try t.str("canonicalizedBody")
                entries.append(TlogEntry(
                    logIndex: try t.int64("logIndex"),
                    logID: try t.obj("logId").bytes("keyId"),
                    kind: try kv.str("kind"),
                    version: try kv.str("version"),
                    integratedTime: try t.int64("integratedTime"),
                    signedEntryTimestamp: try (t["inclusionPromise"] as? [String: Any])?.bytes("signedEntryTimestamp"),
                    canonicalizedBodyBase64: bodyB64,
                    canonicalizedBody: try t.bytes("canonicalizedBody"),
                    proof: proof
                ))
            }
            let tsv = (vm["timestampVerificationData"] as? [String: Any]) ?? [:]
            let stamps = try ((tsv["rfc3161Timestamps"] as? [[String: Any]]) ?? []).map { try $0.bytes("signedTimestamp") }

            return SigstoreBundle(
                leaf: leaf,
                payloadType: try env.str("payloadType"),
                payload: try env.bytes("payload"),
                signature: try sigs[0].bytes("sig"),
                tlogEntries: entries,
                rfc3161Timestamps: stamps
            )
        }
    }

    private init(leaf: Certificate, payloadType: String, payload: [UInt8], signature: [UInt8],
                 tlogEntries: [TlogEntry], rfc3161Timestamps: [[UInt8]]) {
        self.leaf = leaf
        self.payloadType = payloadType
        self.payload = payload
        self.signature = signature
        self.tlogEntries = tlogEntries
        self.rfc3161Timestamps = rfc3161Timestamps
    }
}

/// DSSE pre-authentication encoding.
func pae(_ payloadType: String, _ payload: [UInt8]) -> [UInt8] {
    let t = Array(payloadType.utf8)
    return Array("DSSEv1 \(t.count) ".utf8) + t + Array(" \(payload.count) ".utf8) + payload
}

func hex<C: Collection>(_ bytes: C) -> String where C.Element == UInt8 {
    bytes.map { String(format: "%02x", $0) }.joined()
}

/// PEM-armoured DER (CERTIFICATE or PUBLIC KEY), lenient about line length, strict about labels.
func pemDecode(_ bytes: [UInt8], label: String) -> [UInt8]? {
    guard let s = String(bytes: bytes, encoding: .ascii) else { return nil }
    let begin = "-----BEGIN \(label)-----", end = "-----END \(label)-----"
    var lines = s.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    while lines.last == "" { lines.removeLast() }
    guard lines.count >= 3, lines.first == begin, lines.last == end else { return nil }
    let b64 = lines.dropFirst().dropLast().joined()
    return Data(base64Encoded: b64).map(Array.init)
}

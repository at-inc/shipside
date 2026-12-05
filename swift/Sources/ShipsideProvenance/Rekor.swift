import CryptoKit
import Foundation

/// Rekor v1 checks for Sigstore bundle tlog entries (public-good instance).
enum RekorV1 {
    struct Proven {
        let integratedTime: Date
        let log: PinnedLog
        let logIndex: Int64
    }

    /// Verifies one tlog entry for the bundle: the body is a `dsse` v0.0.1 entry for this
    /// envelope and certificate, the signed entry timestamp verifies with the pinned log key,
    /// and the inclusion proof verifies against a checkpoint signed by the same key.
    static func verify(entry: SigstoreBundle.TlogEntry, bundle: SigstoreBundle, logs: [PinnedLog]) throws -> Proven {
        let code = ProvenanceCode.tlog
        guard let log = logs.first(where: { $0.logID == entry.logID }) else {
            throw fail(code, "tlog entry from a log that is not pinned")
        }
        guard entry.kind == "dsse", entry.version == "0.0.1" else {
            throw fail(code, "unsupported tlog entry kind")
        }
        guard entry.integratedTime > 0 else { throw fail(code, "tlog entry has no integrated time") }
        let integrated = Date(timeIntervalSince1970: TimeInterval(entry.integratedTime))
        guard log.covers(integrated) else { throw fail(code, "log key not valid at the integrated time") }

        try checkBody(entry: entry, bundle: bundle)

        // Signed entry timestamp: the log's signature over the canonical JSON of the entry.
        guard let set = entry.signedEntryTimestamp else { throw fail(code, "missing signed entry timestamp") }
        let setPayload = "{\"body\":\"\(entry.canonicalizedBodyBase64)\",\"integratedTime\":\(entry.integratedTime)," +
            "\"logID\":\"\(hex(entry.logID))\",\"logIndex\":\(entry.logIndex)}"
        guard entry.canonicalizedBodyBase64.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7F && $0 != 0x22 && $0 != 0x5C }),
              log.key.verify(signature: set, message: Array(setPayload.utf8), hash: .sha256) else {
            throw fail(code, "signed entry timestamp does not verify")
        }

        // Inclusion proof and checkpoint.
        guard let proof = entry.proof else { throw fail(code, "missing inclusion proof") }
        guard proof.rootHash.count == 32, proof.hashes.count <= 64, proof.hashes.allSatisfy({ $0.count == 32 }),
              proof.logIndex >= 0, proof.treeSize > 0 else {
            throw fail(code, "malformed inclusion proof")
        }
        let leaf = sha256([0x00] + entry.canonicalizedBody)
        guard merkleInclusion(leaf: leaf, index: UInt64(proof.logIndex), size: UInt64(proof.treeSize),
                              hashes: proof.hashes, root: proof.rootHash) else {
            throw fail(code, "inclusion proof does not verify")
        }
        try checkCheckpoint(proof.checkpoint, log: log, treeSize: proof.treeSize, rootHash: proof.rootHash)
        return Proven(integratedTime: integrated, log: log, logIndex: entry.logIndex)
    }

    /// The `dsse` v0.0.1 body must record this envelope's payload, signature and certificate.
    static func checkBody(entry: SigstoreBundle.TlogEntry, bundle: SigstoreBundle) throws {
        let code = ProvenanceCode.tlog
        try mapping(code, "tlog body") {
            let body = try LooseJSON.object(Data(entry.canonicalizedBody))
            guard try body.str("kind") == "dsse", try body.str("apiVersion") == "0.0.1" else {
                throw fail(code, "tlog body kind differs from the entry")
            }
            let spec = try body.obj("spec")
            let payloadHash = try spec.obj("payloadHash")
            guard try payloadHash.str("algorithm") == "sha256",
                  try payloadHash.str("value") == hex(sha256(bundle.payload)) else {
                throw fail(code, "tlog body is for another payload")
            }
            let sigs = try spec.objs("signatures")
            guard sigs.count == 1 else { throw fail(code, "tlog body signature count differs") }
            guard try sigs[0].bytes("signature") == bundle.signature else {
                throw fail(code, "tlog body is for another signature")
            }
            guard let verifier = pemDecode(try sigs[0].bytes("verifier"), label: "CERTIFICATE"),
                  verifier == bundle.leaf.der else {
                throw fail(code, "tlog body is for another certificate")
            }
        }
    }

    /// C2SP signed note as served by Rekor v1.
    static func checkCheckpoint(_ note: String, log: PinnedLog, treeSize: Int64, rootHash: [UInt8]) throws {
        let code = ProvenanceCode.tlog
        let bytes = Array(note.utf8)
        guard let split = findDoubleNewline(bytes) else { throw fail(code, "checkpoint has no signature block") }
        let text = Array(bytes[..<split]) + [0x0A]
        let lines = String(decoding: bytes[..<split], as: UTF8.self).split(separator: "\n", omittingEmptySubsequences: false)
        guard lines.count >= 3 else { throw fail(code, "checkpoint too short") }
        let origin = String(lines[0])
        guard origin == log.host || origin.hasPrefix(log.host + " - ") else {
            throw fail(code, "checkpoint origin is not the pinned log")
        }
        guard String(lines[1]) == String(treeSize) else { throw fail(code, "checkpoint tree size differs") }
        guard let root = Data(base64Encoded: String(lines[2])), Array(root) == rootHash else {
            throw fail(code, "checkpoint root hash differs")
        }
        let hint = Array(log.logID.prefix(4))
        let sigBlock = String(decoding: bytes[(split + 2)...], as: UTF8.self)
        for line in sigBlock.split(separator: "\n") where line.hasPrefix("\u{2014} ") {
            guard let space = line.lastIndex(of: " "),
                  let raw = Data(base64Encoded: String(line[line.index(after: space)...])),
                  raw.count > 4, Array(raw.prefix(4)) == hint else { continue }
            if log.key.verify(signature: Array(raw.dropFirst(4)), message: text, hash: .sha256) {
                return
            }
        }
        throw fail(code, "checkpoint is not signed by the pinned log key")
    }

    private static func findDoubleNewline(_ b: [UInt8]) -> Int? {
        guard b.count >= 2 else { return nil }
        for i in 0..<(b.count - 1) where b[i] == 0x0A && b[i + 1] == 0x0A { return i }
        return nil
    }
}

func sha256<C: Collection>(_ bytes: C) -> [UInt8] where C.Element == UInt8 {
    Array(SHA256.hash(data: Data(bytes)))
}

/// RFC 9162 §2.1.3.2 inclusion proof verification.
func merkleInclusion(leaf: [UInt8], index: UInt64, size: UInt64, hashes: [[UInt8]], root: [UInt8]) -> Bool {
    guard index < size else { return false }
    var fn = index, sn = size - 1
    var r = leaf
    for p in hashes {
        if sn == 0 { return false }
        if fn & 1 == 1 || fn == sn {
            r = sha256([0x01] + p + r)
            if fn & 1 == 0 {
                while fn & 1 == 0 && fn != 0 { fn >>= 1; sn >>= 1 }
            }
        } else {
            r = sha256([0x01] + r + p)
        }
        fn >>= 1
        sn >>= 1
    }
    return sn == 0 && r == root
}

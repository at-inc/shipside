import CryptoKit

/// RFC 9162 Merkle tree hashing and inclusion proofs (FORMAT §4.2).
public enum Merkle {
    public static func leafHash<C: Collection>(_ body: C) -> [UInt8] where C.Element == UInt8 {
        ShipsideCrypto.sha256([0x00] + Array(body))
    }

    public static func nodeHash(_ left: [UInt8], _ right: [UInt8]) -> [UInt8] {
        ShipsideCrypto.sha256([0x01] + left + right)
    }

    /// RFC 9162 §2.1.3.2 inclusion proof verification.
    public static func verifyInclusion(leafHash: [UInt8], leafIndex: UInt64, treeSize: UInt64,
                                       hashes: [[UInt8]], rootHash: [UInt8]) -> Bool {
        guard leafIndex < treeSize else { return false }
        var fn = leafIndex
        var sn = treeSize - 1
        var r = leafHash
        for p in hashes {
            if sn == 0 { return false }
            if fn & 1 == 1 || fn == sn {
                r = nodeHash(p, r)
                if fn & 1 == 0 {
                    while fn & 1 == 0 && fn != 0 {
                        fn >>= 1
                        sn >>= 1
                    }
                }
            } else {
                r = nodeHash(r, p)
            }
            fn >>= 1
            sn >>= 1
        }
        return sn == 0 && r == rootHash
    }
}

/// A Rekor proof object (FORMAT §4) after schema checks.
public struct RekorProof: Sendable {
    public let logIndex: UInt64
    public let leafIndex: UInt64
    public let treeSize: UInt64
    public let rootHash: [UInt8]
    public let hashes: [[UInt8]]
    public let body: [UInt8]
    public let checkpoint: [UInt8]

    /// FORMAT §7.5 step 1: `.schema`.
    public static func parse(_ v: JSONValue) -> Result<RekorProof, ShipsideError> {
        guard case .object(let m) = v,
              let logIndex = m["logIndex"]?.integerValue,
              let leafIndex = m["leafIndex"]?.integerValue,
              let treeSize = m["treeSize"]?.integerValue,
              case .string(let rootHex)? = m["rootHash"], let rootHash = Hex.decode(rootHex, count: 32),
              case .array(let hashValues)? = m["hashes"], hashValues.count <= 64,
              case .string(let bodyB64)? = m["body"], let body = Base64.decode(bodyB64),
              case .string(let cpB64)? = m["checkpoint"], let checkpoint = Base64.decode(cpB64)
        else { return .failure(.schema) }
        var hashes: [[UInt8]] = []
        for hv in hashValues {
            guard case .string(let h) = hv, let d = Hex.decode(h, count: 32) else { return .failure(.schema) }
            hashes.append(d)
        }
        return .success(RekorProof(logIndex: logIndex, leafIndex: leafIndex, treeSize: treeSize,
                                   rootHash: rootHash, hashes: hashes, body: body, checkpoint: checkpoint))
    }

    /// FORMAT §7.5: checks the proof for `digest`, signed by one of `countedPoints`, logged in one of `logs`.
    public static func check(_ v: JSONValue, digest: SHA256Digest, countedPoints: Set<[UInt8]>,
                             logs: [TransparencyLog]) -> Result<RekorProof, ShipsideError> {
        let proof: RekorProof
        switch parse(v) {
        case .failure(let e): return .failure(e)
        case .success(let p): proof = p
        }
        // 2. An entry for the digest.
        guard case .success(let entry) = ShipsideJSON.parse(proof.body),
              entry["kind"] == .string("hashedrekord"),
              entry["apiVersion"] == .string("0.0.1"),
              let hash = entry["spec"]?["data"]?["hash"],
              hash["algorithm"] == .string("sha256"),
              hash["value"] == .string(Hex.encode(Array(digest)))
        else { return .failure(.rekorEntry) }
        // 3. Under one of the counted keys, with a valid signature by it.
        guard let sigObj = entry["spec"]?["signature"],
              case .string(let pemB64)? = sigObj["publicKey"]?["content"],
              let pem = Base64.decode(pemB64),
              let point = ShipsideCrypto.pointFromPEM(pem),
              countedPoints.contains(point),
              case .string(let sigB64)? = sigObj["content"],
              let der = Base64.decode(sigB64),
              ShipsideCrypto.verify(derSignature: der, point: point, digest: digest)
        else { return .failure(.rekorSigner) }
        // 4. Inclusion.
        guard Merkle.verifyInclusion(leafHash: Merkle.leafHash(proof.body), leafIndex: proof.leafIndex,
                                     treeSize: proof.treeSize, hashes: proof.hashes, rootHash: proof.rootHash)
        else { return .failure(.rekorInclusion) }
        // 5. Checkpoint.
        guard Checkpoint.verify(proof.checkpoint, treeSize: proof.treeSize, rootHash: proof.rootHash, logs: logs)
        else { return .failure(.rekorCheckpoint) }
        return .success(proof)
    }

    /// The hashedrekord v0.0.1 entry body for a signing digest, signature and signer point.
    public static func hashedRekordBody(digest: [UInt8], derSignature: [UInt8], point: [UInt8]) -> JSONValue {
        .object([
            "apiVersion": .string("0.0.1"),
            "kind": .string("hashedrekord"),
            "spec": .object([
                "data": .object(["hash": .object(["algorithm": .string("sha256"), "value": .string(Hex.encode(digest))])]),
                "signature": .object([
                    "content": .string(Base64.encode(derSignature)),
                    "publicKey": .object(["content": .string(Base64.encode(Array(ShipsideCrypto.pem(point: point).utf8)))]),
                ]),
            ]),
        ])
    }
}

private extension TransparencyLog {
    func matchesOrigin(_ bytes: ArraySlice<UInt8>) -> Bool {
        guard isRekorV1 else { return bytes.elementsEqual(origin.utf8) }
        let prefix = (origin + " - ").utf8
        guard bytes.starts(with: prefix) else { return false }
        let shard = bytes.dropFirst(prefix.count)
        guard shard.count <= 19, let id = Int64(String(decoding: shard, as: UTF8.self)), id > 0 else { return false }
        return shard.elementsEqual(String(id).utf8)
    }
}

/// C2SP signed-note checkpoints (FORMAT §4.3).
public enum Checkpoint {
    static let emDashSpace: [UInt8] = [0xE2, 0x80, 0x94, 0x20]

    /// The signed text of a note (everything before the first blank line, plus one `\n`) and the
    /// lines after it, or nil if there is no blank line.
    public static func split(_ note: [UInt8]) -> (text: [UInt8], signatureLines: [ArraySlice<UInt8>])? {
        var i = 0
        while i + 1 < note.count {
            if note[i] == 0x0A && note[i + 1] == 0x0A { break }
            i += 1
        }
        guard i + 1 < note.count else { return nil }
        let text = Array(note[0...i])  // includes the first \n
        let rest = note[(i + 2)...]
        return (text, rest.split(separator: 0x0A, omittingEmptySubsequences: false))
    }

    public static func verify(_ note: [UInt8], treeSize: UInt64, rootHash: [UInt8], logs: [TransparencyLog]) -> Bool {
        guard let (text, sigLines) = split(note) else { return false }
        let lines = text.dropLast().split(separator: 0x0A, omittingEmptySubsequences: false)
        guard lines.count >= 3 else { return false }
        let candidates = logs.filter { $0.matchesOrigin(lines[0]) }
        guard !candidates.isEmpty,
              Array(lines[1]) == Array(String(treeSize).utf8),
              let decodedRoot = Base64.decode(bytes: Array(lines[2])), decodedRoot == rootHash
        else { return false }
        let textDigest = SHA256.hash(data: text)
        for line in sigLines {
            guard line.count > 4, Array(line.prefix(4)) == emDashSpace else { continue }
            // `— <name> <base64>`: a non-empty name without spaces, exactly one space (FORMAT B.9).
            let parts = line.dropFirst(4).split(separator: 0x20, omittingEmptySubsequences: false)
            guard parts.count == 2, !parts[0].isEmpty else { continue }
            let b64 = Array(parts[1])
            guard let blob = Base64.decode(bytes: b64), blob.count > 4 else { continue }
            let hint = Array(blob.prefix(4))
            let der = Array(blob.dropFirst(4))
            for log in candidates where log.keyHint == hint {
                if log.isRekorV1 && !parts[0].elementsEqual(log.origin.utf8) { continue }
                if ShipsideCrypto.verify(derSignature: der, point: log.point, digest: textDigest) { return true }
            }
        }
        return false
    }
}

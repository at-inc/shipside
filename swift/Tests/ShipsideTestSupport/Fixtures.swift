import CryptoKit
import Foundation
import ShipsideVerify

/// Builds complete, valid Shipside bundles with software keys and an in-memory Rekor-like log,
/// so tests can mutate one thing at a time.
public struct TestKey {
    public let priv: P256.Signing.PrivateKey
    public let hardware: String?

    public init(hardware: String? = "dev") {
        priv = P256.Signing.PrivateKey()
        self.hardware = hardware
    }

    public var point: [UInt8] { Array(priv.publicKey.x963Representation) }
    public var object: KeyObject { KeyObject.make(point: point, hardware: hardware) }
    public var id: String { object.keyId }

    public func sign(_ digest: SHA256Digest) -> [UInt8] {
        ShipsideCrypto.encodeDERSignature(raw: Array(try! priv.signature(for: digest).rawRepresentation))
    }

    /// The same signature with s replaced by n - s.
    public func signHighS(_ digest: SHA256Digest) -> [UInt8] {
        var raw = Array(try! priv.signature(for: digest).rawRepresentation)
        let s = Array(raw[32..<64])
        raw.replaceSubrange(32..<64, with: subtract(ShipsideCrypto.groupOrder, s))
        return ShipsideCrypto.encodeDERSignature(raw: raw)
    }
}

public func subtract(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
    var r = [UInt8](repeating: 0, count: 32)
    var borrow = 0
    for i in stride(from: 31, through: 0, by: -1) {
        var d = Int(a[i]) - Int(b[i]) - borrow
        if d < 0 { d += 256; borrow = 1 } else { borrow = 0 }
        r[i] = UInt8(d)
    }
    return r
}

public enum TestMerkle {
    public static func largestPowerOfTwoBelow(_ n: Int) -> Int {
        var k = 1
        while k << 1 < n { k <<= 1 }
        return k
    }

    public static func root(_ leaves: ArraySlice<[UInt8]>) -> [UInt8] {
        if leaves.count == 1 { return leaves.first! }
        let k = largestPowerOfTwoBelow(leaves.count)
        let s = leaves.startIndex
        return Merkle.nodeHash(root(leaves[s..<(s + k)]), root(leaves[(s + k)...]))
    }

    public static func path(_ m: Int, _ leaves: ArraySlice<[UInt8]>) -> [[UInt8]] {
        if leaves.count == 1 { return [] }
        let k = largestPowerOfTwoBelow(leaves.count)
        let s = leaves.startIndex
        if m < k {
            return path(m, leaves[s..<(s + k)]) + [root(leaves[(s + k)...])]
        }
        return path(m - k, leaves[(s + k)...]) + [root(leaves[s..<(s + k)])]
    }
}

public struct TestLog {
    public init() {}
    public let key = TestKey(hardware: nil)
    public let origin = "rekor.test - 1"
    public var json: JSONValue { .object(["origin": .string(origin), "public": .string(Hex.encode(key.point))]) }
    public var log: TransparencyLog { TransparencyLog(origin: origin, point: key.point) }

    public func checkpoint(treeSize: Int, rootHash: [UInt8], origin: String? = nil, signer: TestKey? = nil,
                    name: String = "rekor.test") -> [UInt8] {
        let text = Array("\(origin ?? self.origin)\n\(treeSize)\n\(Base64.encode(rootHash))\n".utf8)
        let k = signer ?? key
        let hint = Array(ShipsideCrypto.sha256(ShipsideCrypto.spki(point: k.point)).prefix(4))
        let sig = k.sign(SHA256.hash(data: text))
        return text + Array("\n— \(name) \(Base64.encode(hint + sig))\n".utf8)
    }

    /// A `rekor` object proving `body` at index `leafIndex` of a tree of `treeSize` leaves.
    public func proof(body: [UInt8], leafIndex: Int = 5, treeSize: Int = 11) -> JSONValue {
        var leaves: [[UInt8]] = (0..<treeSize).map { i in Merkle.leafHash(Array("other \(i)".utf8)) }
        leaves[leafIndex] = Merkle.leafHash(body)
        let rootHash = TestMerkle.root(leaves[...])
        let hashes = TestMerkle.path(leafIndex, leaves[...])
        return .object([
            "logIndex": .integer(UInt64(1000 + leafIndex)),
            "leafIndex": .integer(UInt64(leafIndex)),
            "treeSize": .integer(UInt64(treeSize)),
            "rootHash": .string(Hex.encode(rootHash)),
            "hashes": .array(hashes.map { .string(Hex.encode($0)) }),
            "body": .string(Base64.encode(body)),
            "checkpoint": .string(Base64.encode(checkpoint(treeSize: treeSize, rootHash: rootHash))),
        ])
    }
}

public func canon(_ v: JSONValue) -> [UInt8] { ShipsideJSON.canonical(v) }

public func keyMap(_ keys: [TestKey]) -> JSONValue {
    .object(Dictionary(keys.map { ($0.id, $0.object.json) }, uniquingKeysWith: { a, _ in a }))
}

public func roleJSON(_ keys: [TestKey], _ threshold: UInt64) -> JSONValue {
    .object(["keyids": .array(keys.map { .string($0.id) }), "threshold": .integer(threshold)])
}

/// A world with a root (3 keys, 2 of 3), targets (same keys), a product role (3 keys, 2 of 3) and a log.
/// Hands out increasing log positions, so envelopes logged later have higher leaf indices.
public final class LogClock {
    var n = 0
    public init() {}
    public func next() -> (Int, Int) {
        n += 1
        return (n, n + 6)
    }
}

public struct World {
    public init() {}
    /// When set, every envelope is logged at the next position (otherwise all at leaf 5 of 11).
    public var logClock: LogClock?
    public var log = TestLog()
    public var rootKeys = [TestKey(hardware: "yubikey-piv"), TestKey(hardware: "secure-enclave"), TestKey()]
    public var releaseKeys = [TestKey(hardware: "yubikey-piv"), TestKey(hardware: "secure-enclave"), TestKey()]
    public let now: UInt64 = 1_800_000_000  // 2027-01-15
    public let builderId = "github:example/shipside/.github/workflows/build.yml@" + String(repeating: "a", count: 40)

    public func rootValue(version: UInt64 = 1, keys: [TestKey]? = nil, threshold: UInt64 = 2,
                   expires: String = "2030-01-01T00:00:00Z", channel: String = "production", logs: [JSONValue]? = nil) -> JSONValue {
        let k = keys ?? rootKeys
        return .object([
            "_type": .string("root"), "spec_version": .string("1.0.31"), "version": .integer(version),
            "expires": .string(expires), "consistent_snapshot": .bool(false),
            "keys": keyMap(k),
            "roles": .object(["root": roleJSON(k, threshold), "targets": roleJSON(k, threshold)]),
            "x-shipside": .object(["logs": .array(logs ?? [log.json]), "channel": .string(channel)]),
        ])
    }

    public func targetsValue(version: UInt64 = 1, expires: String = "2029-01-01T00:00:00Z",
                      products: [String] = ["cave"], builderProducts: [String] = ["cave"]) -> JSONValue {
        .object([
            "_type": .string("targets"), "spec_version": .string("1.0.31"), "version": .integer(version),
            "expires": .string(expires), "targets": .object([:]),
            "delegations": .object([
                "keys": keyMap(releaseKeys),
                "roles": .array([.object([
                    "name": .string("cave"), "keyids": .array(releaseKeys.map { .string($0.id) }),
                    "threshold": .integer(2), "paths": .array(products.map { .string($0) }), "terminating": .bool(true),
                ])]),
            ]),
            "x-shipside": .object(["builders": .array([.object([
                "id": .string(builderId), "products": .array(builderProducts.map { .string($0) }),
                "kind": .string("github-actions"),
            ])])]),
        ])
    }

    public func statementValue(product: String = "cave", channel: String = "production", sequence: UInt64 = 17,
                        floor: UInt64 = 12, builder: String? = nil) -> JSONValue {
        .object([
            "_type": .string("shipside/release/v1"), "product": .string(product), "channel": .string(channel),
            "version": .string("1.4.0"), "sequence": .integer(sequence), "floor": .integer(floor),
            "artifacts": .array([.object(["name": .string("cave.eif"),
                                          "sha256": .string(Hex.encode(ShipsideCrypto.sha256(Array("artifact".utf8)))),
                                          "size": .integer(8)])]),
            "source": .object(["repository": .string("https://github.com/example/cave"),
                               "commit": .string(String(repeating: "b", count: 40)),
                               "previousCommit": .string(String(repeating: "c", count: 40)),
                               "ref": .string("refs/tags/v1.4.0")]),
            "builder": .object(["id": .string(builder ?? builderId),
                                "provenance": .array([.object(["artifact": .string("cave.eif"),
                                                               "sha256": .string(String(repeating: "d", count: 64))])])]),
            "predecessors": .array([.string(String(repeating: "e", count: 64))]),
            "custom": .object(["nitro": .object(["pcr0": .string(String(repeating: "0", count: 96)),
                                                 "pcr1": .string(String(repeating: "1", count: 96)),
                                                 "pcr2": .string(String(repeating: "2", count: 96))])]),
        ])
    }

    /// An envelope signed by `signers` (key id override optional), with a Rekor proof under `rekorSigner`.
    public func envelope(type: String, payload: [UInt8], signers: [TestKey], keyIdFor: ((TestKey) -> String)? = nil,
                  rekorSigner: TestKey? = nil, highS: Bool = false,
                  mutateBody: ((inout JSONValue) -> Void)? = nil,
                  mutateRekor: ((inout [String: JSONValue]) -> Void)? = nil) -> JSONValue {
        let digest = ShipsideCrypto.signingDigest(payloadType: type, payload: payload)
        let sigs: [JSONValue] = signers.map { k in
            .object(["keyid": .string(keyIdFor?(k) ?? k.id),
                     "sig": .string(Base64.encode(highS ? k.signHighS(digest) : k.sign(digest)))])
        }
        let rk = rekorSigner ?? signers[0]
        var body = RekorProof.hashedRekordBody(digest: Array(digest), derSignature: rk.sign(digest), point: rk.point)
        mutateBody?(&body)
        let (leafIndex, treeSize) = logClock?.next() ?? (5, 11)
        var rekor = log.proof(body: canon(body), leafIndex: leafIndex, treeSize: treeSize).objectValue!
        mutateRekor?(&rekor)
        return .object(["payloadType": .string(type), "payload": .string(Base64.encode(payload)),
                        "signatures": .array(sigs), "rekor": .object(rekor)])
    }

    public func bundle(root: [JSONValue] = [], targets: JSONValue? = nil, release: JSONValue? = nil) -> Data {
        let t = targets ?? envelope(type: PayloadType.tuf, payload: canon(targetsValue()), signers: Array(rootKeys[0..<2]))
        let r = release ?? envelope(type: PayloadType.release, payload: canon(statementValue()),
                                    signers: Array(releaseKeys[0..<2]))
        return Data(canon(.object(["mediaType": .string(Bundle.mediaType), "root": .array(root),
                                   "targets": t, "release": r])))
    }

    public func inputs(trustedRoot: [UInt8]? = nil, state: ShipsideState = ShipsideState(), now: UInt64? = nil,
                product: String = "cave", channel: String = "production") -> VerifyInputs {
        VerifyInputs(trustedRoot: Data(trustedRoot ?? canon(rootValue())), state: state, now: now ?? self.now,
                     product: product, channel: channel)
    }
}

extension Result {
    public var error: Failure? {
        if case .failure(let e) = self { return e }
        return nil
    }
}

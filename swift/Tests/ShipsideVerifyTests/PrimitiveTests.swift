import CryptoKit
import XCTest
@testable import ShipsideVerify
import ShipsideTestSupport

final class JSONTests: XCTestCase {
    func ok(_ s: String) -> JSONValue? {
        if case .success(let v) = ShipsideJSON.parse(Array(s.utf8)) { return v }
        return nil
    }

    func testAccepts() {
        XCTAssertEqual(ok("{}"), .object([:]))
        XCTAssertEqual(ok(" \t\r\n{ \"a\" : [ 1 , true , false , \"x\\\"\\\\y\" ] } \n"),
                       .object(["a": .array([.integer(1), .bool(true), .bool(false), .string("x\"\\y")])]))
        XCTAssertEqual(ok("{\"n\":9007199254740991}"), .object(["n": .integer(9_007_199_254_740_991)]))
        XCTAssertEqual(ok("{\"n\":0}"), .object(["n": .integer(0)]))
        XCTAssertEqual(ok("{\"\":\"\"}"), .object(["": .string("")]))
    }

    func testRejects() {
        let bad = [
            "", " ", "[]", "\"x\"", "1", "true", "{", "}", "{}{}", "{} x", "{\"a\":1,}", "{\"a\":1 \"b\":2}",
            "{\"a\":null}", "{\"a\":-1}", "{\"a\":01}", "{\"a\":1.0}", "{\"a\":1e2}", "{\"a\":1E2}",
            "{\"a\":9007199254740992}", "{\"a\":99999999999999999999}", "{\"a\":\"\\n\"}", "{\"a\":\"\\u0041\"}",
            "{\"a\":\"\\/\"}", "{\"a\":\"\t\"}", "{\"a\":\"\u{7F}\"}", "{\"a\":\"é\"}", "{\"a\":1,\"a\":2}",
            "{\"a\":[1,]}", "{\"a\":tru}", "{\"a\":True}", "{'a':1}", "{\"a\":\"x}", "{\u{0C}}", "{\"a\":+1}",
        ]
        for s in bad {
            XCTAssertEqual(ShipsideJSON.parse(Array(s.utf8)).error, .parse, "should reject: \(s.debugDescription)")
        }
        XCTAssertEqual(ShipsideJSON.parse([0x7B, 0x00, 0x7D]).error, .parse)
        XCTAssertEqual(ShipsideJSON.parse([0x7B, 0x22, 0xFF, 0x22, 0x3A, 0x31, 0x7D]).error, .parse)
    }

    func testDepth() {
        func nested(_ depth: Int) -> String {
            // depth 1 is the top-level object; the rest are arrays.
            "{\"a\":" + String(repeating: "[", count: depth - 1) + String(repeating: "]", count: depth - 1) + "}"
        }
        XCTAssertNotNil(ok(nested(32)))
        XCTAssertNil(ok(nested(33)))
        XCTAssertNil(ok("{\"a\":" + String(repeating: "[", count: 100_000)))  // no stack overflow
    }

    func testCanonical() {
        let v = ok("{ \"b\":1, \"a\":{\"z\":[true,false],\"A\":\"q\\\"\"}, \"_\":0 }")!
        XCTAssertEqual(ShipsideJSON.canonicalString(v), "{\"_\":0,\"a\":{\"A\":\"q\\\"\",\"z\":[true,false]},\"b\":1}")
        XCTAssertEqual(ShipsideJSON.parsePayload(Array("{\"a\":1}".utf8)).error, nil)
        XCTAssertEqual(ShipsideJSON.parsePayload(Array("{\"a\": 1}".utf8)).error, .nonCanonical)
        XCTAssertEqual(ShipsideJSON.parsePayload(Array("{\"b\":1,\"a\":1}".utf8)).error, .nonCanonical)
        XCTAssertEqual(ShipsideJSON.parsePayload(Array("{\"a\":1}\n".utf8)).error, .nonCanonical)
        XCTAssertEqual(ShipsideJSON.parsePayload(Array("{\"a\":1".utf8)).error, .parse)
        // Byte order, not locale order: uppercase before lowercase, "-" before digits.
        let w = ok("{\"b\":1,\"B\":1,\"a-\":1,\"a0\":1}")!
        XCTAssertEqual(ShipsideJSON.canonicalString(w), "{\"B\":1,\"a-\":1,\"a0\":1,\"b\":1}")
    }
}

final class EncodingTests: XCTestCase {
    func testHex() {
        XCTAssertEqual(Hex.decode("00ff10"), [0x00, 0xFF, 0x10])
        XCTAssertEqual(Hex.decode(""), [])
        XCTAssertNil(Hex.decode("0"))
        XCTAssertNil(Hex.decode("FF"))
        XCTAssertNil(Hex.decode("0g"))
        XCTAssertNil(Hex.decode("abcd", count: 1))
        XCTAssertEqual(Hex.encode([0xAB, 0x01]), "ab01")
    }

    func testBase64() {
        XCTAssertEqual(Base64.decode(""), [])
        XCTAssertEqual(Base64.decode("Zg=="), Array("f".utf8))
        XCTAssertEqual(Base64.decode("Zm8="), Array("fo".utf8))
        XCTAssertEqual(Base64.decode("Zm9v"), Array("foo".utf8))
        XCTAssertEqual(Base64.decode("+/+/"), [0xFB, 0xFF, 0xBF])
        for bad in ["Zg", "Zg=", "Zh==", "Zm9=", "Zm9v\n", " Zm9v", "Zm9v=", "Z===", "====", "Zg==Zg==", "Zm-v", "Zm_v", "Z=g="] {
            XCTAssertNil(Base64.decode(bad), bad)
        }
        for n in 0..<40 {
            let bytes = (0..<n).map { UInt8(truncatingIfNeeded: $0 * 37 + 11) }
            XCTAssertEqual(Base64.decode(Base64.encode(bytes)), bytes)
            XCTAssertEqual(Base64.encode(bytes), Data(bytes).base64EncodedString())
        }
    }

    func testTimestamp() {
        XCTAssertEqual(Timestamp.parse("1970-01-01T00:00:00Z"), 0)
        XCTAssertEqual(Timestamp.parse("2028-11-25T00:00:00Z"), 1_858_723_200)
        XCTAssertEqual(Timestamp.parse("2000-02-29T23:59:59Z"), 951_868_799)
        XCTAssertEqual(Timestamp.parse("9999-12-31T23:59:59Z"), 253_402_300_799)
        for bad in ["1969-12-31T23:59:59Z", "2001-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2024-13-01T00:00:00Z",
                    "2024-00-01T00:00:00Z", "2024-04-31T00:00:00Z", "2024-01-01T24:00:00Z", "2024-01-01T00:60:00Z",
                    "2024-01-01T00:00:60Z", "2024-01-01 00:00:00Z", "2024-01-01T00:00:00", "2024-01-01T00:00:00z",
                    "2024-01-01T00:00:00.0Z", "+024-01-01T00:00:00Z", "2024-1-01T00:00:00Z"] {
            XCTAssertNil(Timestamp.parse(bad), bad)
        }
        XCTAssertNotNil(Timestamp.parse("2024-02-29T00:00:00Z"))
        XCTAssertEqual(Timestamp.format(1_858_723_200), "2028-11-25T00:00:00Z")
        for t: UInt64 in [0, 951_868_799, 253_402_300_799, 1_234_567_890] {
            XCTAssertEqual(Timestamp.parse(Timestamp.format(t)), t)
        }
    }

    func testIds() {
        for good in ["a", "0", "cave", "a-b", "a-", String(repeating: "a", count: 64)] { XCTAssertTrue(ShipsideID.isValid(good), good) }
        for bad in ["", "-a", "A", "a_b", "a.b", "a b", String(repeating: "a", count: 65)] { XCTAssertFalse(ShipsideID.isValid(bad), bad) }
    }
}

final class CryptoTests: XCTestCase {
    func testPAE() {
        XCTAssertEqual(String(decoding: ShipsideCrypto.pae(payloadType: "t", payload: Array("{}".utf8)), as: UTF8.self),
                       "DSSEv1 1 t 2 {}")
        let d = ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.release, payload: Array("{}".utf8))
        XCTAssertEqual(d, ShipsideCrypto.sha256(Array("DSSEv1 40 application/vnd.shipside.release.v1+json 2 {}".utf8)))
    }

    func testDERStrict() {
        let key = TestKey()
        let digest = SHA256.hash(data: Data("x".utf8))
        let der = key.sign(digest)
        XCTAssertNotNil(ShipsideCrypto.parseDERSignature(der))
        XCTAssertTrue(ShipsideCrypto.verify(derSignature: der, point: key.point, digest: digest))
        // High-S is valid.
        let high = key.signHighS(digest)
        XCTAssertTrue(ShipsideCrypto.verify(derSignature: high, point: key.point, digest: digest))
        // Trailing byte, long-form length, wrong tags, length mismatch.
        XCTAssertNil(ShipsideCrypto.parseDERSignature(der + [0]))
        var longForm = der
        longForm.insert(0x81, at: 1)
        XCTAssertNil(ShipsideCrypto.parseDERSignature(longForm))
        var badTag = der
        badTag[0] = 0x31
        XCTAssertNil(ShipsideCrypto.parseDERSignature(badTag))
        var badLen = der
        badLen[1] &+= 1
        XCTAssertNil(ShipsideCrypto.parseDERSignature(badLen))

        func make(_ r: [UInt8], _ s: [UInt8]) -> [UInt8] {
            let body = [0x02, UInt8(r.count)] + r + [0x02, UInt8(s.count)] + s
            return [0x30, UInt8(body.count)] + body
        }
        let one: [UInt8] = [0x01]
        XCTAssertNotNil(ShipsideCrypto.parseDERSignature(make(one, one)))
        XCTAssertNil(ShipsideCrypto.parseDERSignature(make([0x00], one)))  // zero
        XCTAssertNil(ShipsideCrypto.parseDERSignature(make([0x00, 0x01], one)))  // non-minimal
        XCTAssertNil(ShipsideCrypto.parseDERSignature(make([0x80], one)))  // negative
        XCTAssertNotNil(ShipsideCrypto.parseDERSignature(make([0x00, 0x80], one)))
        XCTAssertNil(ShipsideCrypto.parseDERSignature(make([0x00] + ShipsideCrypto.groupOrder, one)))  // r = n
        var nMinus1 = ShipsideCrypto.groupOrder
        nMinus1[31] -= 1
        XCTAssertNotNil(ShipsideCrypto.parseDERSignature(make([0x00] + nMinus1, one)))
        XCTAssertNil(ShipsideCrypto.parseDERSignature(make([0x01] + [UInt8](repeating: 0, count: 32), one)))  // > 32 bytes
        XCTAssertNil(ShipsideCrypto.parseDERSignature(make([], one)))
    }

    func testDERRoundTripAndPoints() {
        for _ in 0..<50 {
            let key = TestKey()
            let digest = SHA256.hash(data: Data(UUID().uuidString.utf8))
            let raw = Array(try! key.priv.signature(for: digest).rawRepresentation)
            let der = ShipsideCrypto.encodeDERSignature(raw: raw)
            XCTAssertEqual(ShipsideCrypto.parseDERSignature(der), raw)
            XCTAssertEqual(der, Array(try! P256.Signing.ECDSASignature(rawRepresentation: raw).derRepresentation))
        }
        var p = TestKey().point
        XCTAssertNotNil(ShipsideCrypto.publicKey(point: p))
        p[64] ^= 1
        XCTAssertNil(ShipsideCrypto.publicKey(point: p))
        XCTAssertNil(ShipsideCrypto.publicKey(point: [0x04] + [UInt8](repeating: 0, count: 64)))
    }

    func testPEM() {
        let p = TestKey().point
        let pem = Array(ShipsideCrypto.pem(point: p).utf8)
        XCTAssertEqual(ShipsideCrypto.pointFromPEM(pem), p)
        XCTAssertEqual(ShipsideCrypto.pointFromPEM(Array(pem.dropLast())), p)  // no final newline
        let b64 = Base64.encode(ShipsideCrypto.spki(point: p))
        let oneLine = "-----BEGIN PUBLIC KEY-----\n\(b64)\n-----END PUBLIC KEY-----\n"
        XCTAssertEqual(ShipsideCrypto.pointFromPEM(Array(oneLine.utf8)), p)
        let shortLines = "-----BEGIN PUBLIC KEY-----\n\(b64.prefix(5))\n\(b64.dropFirst(5))\n-----END PUBLIC KEY-----"
        XCTAssertEqual(ShipsideCrypto.pointFromPEM(Array(shortLines.utf8)), p)
        for bad in [
            "-----BEGIN PUBLIC KEY-----\n\n\(b64)\n-----END PUBLIC KEY-----\n",
            "-----BEGIN PUBLIC KEY-----\r\n\(b64)\r\n-----END PUBLIC KEY-----\r\n",
            "-----BEGIN PUBLIC KEY-----\n\(b64)\n-----END PUBLIC KEY-----\n\n",
            "-----BEGIN PUBLIC KEY-----\(b64)\n-----END PUBLIC KEY-----\n",
            "-----BEGIN EC PUBLIC KEY-----\n\(b64)\n-----END EC PUBLIC KEY-----\n",
            " -----BEGIN PUBLIC KEY-----\n\(b64)\n-----END PUBLIC KEY-----\n",
        ] {
            XCTAssertNil(ShipsideCrypto.pointFromPEM(Array(bad.utf8)), bad.debugDescription)
        }
    }
}

final class MerkleTests: XCTestCase {
    func testInclusionAllPositions() {
        for n in 1...33 {
            let leaves = (0..<n).map { Merkle.leafHash(Array("leaf \($0)".utf8)) }
            let root = TestMerkle.root(leaves[...])
            for m in 0..<n {
                let path = TestMerkle.path(m, leaves[...])
                XCTAssertTrue(Merkle.verifyInclusion(leafHash: leaves[m], leafIndex: UInt64(m), treeSize: UInt64(n),
                                                     hashes: path, rootHash: root), "n=\(n) m=\(m)")
                XCTAssertFalse(Merkle.verifyInclusion(leafHash: leaves[m], leafIndex: UInt64(m), treeSize: UInt64(n),
                                                      hashes: path + [root], rootHash: root))
                if m + 1 < n {
                    XCTAssertFalse(Merkle.verifyInclusion(leafHash: leaves[m], leafIndex: UInt64(m + 1),
                                                          treeSize: UInt64(n), hashes: path, rootHash: root))
                }
            }
        }
        XCTAssertFalse(Merkle.verifyInclusion(leafHash: [], leafIndex: 0, treeSize: 0, hashes: [], rootHash: []))
        let l = Merkle.leafHash([1])
        XCTAssertTrue(Merkle.verifyInclusion(leafHash: l, leafIndex: 0, treeSize: 1, hashes: [], rootHash: l))
        XCTAssertFalse(Merkle.verifyInclusion(leafHash: l, leafIndex: 1, treeSize: 1, hashes: [], rootHash: l))
    }

    func testCheckpoint() {
        let log = TestLog()
        let root = ShipsideCrypto.sha256([1, 2, 3])
        let cp = log.checkpoint(treeSize: 42, rootHash: root)
        XCTAssertTrue(Checkpoint.verify(cp, treeSize: 42, rootHash: root, logs: [log.log]))
        XCTAssertTrue(Checkpoint.verify(Array(cp.dropLast()), treeSize: 42, rootHash: root, logs: [log.log]))
        XCTAssertFalse(Checkpoint.verify(cp, treeSize: 43, rootHash: root, logs: [log.log]))
        XCTAssertFalse(Checkpoint.verify(cp, treeSize: 42, rootHash: ShipsideCrypto.sha256([9]), logs: [log.log]))
        XCTAssertFalse(Checkpoint.verify(cp, treeSize: 42, rootHash: root, logs: [TestLog().log]))
        XCTAssertFalse(Checkpoint.verify(log.checkpoint(treeSize: 42, rootHash: root, origin: "other"),
                                         treeSize: 42, rootHash: root, logs: [log.log]))
        XCTAssertFalse(Checkpoint.verify(log.checkpoint(treeSize: 42, rootHash: root, signer: TestKey()),
                                         treeSize: 42, rootHash: root, logs: [log.log]))
        // Every log with a matching origin is tried.
        let other = TransparencyLog(origin: log.origin, point: TestKey().point)
        XCTAssertTrue(Checkpoint.verify(cp, treeSize: 42, rootHash: root, logs: [other, log.log]))
        // Names: any non-empty name without spaces; nameless and spaced lines are ignored (B.9).
        XCTAssertTrue(Checkpoint.verify(log.checkpoint(treeSize: 42, rootHash: root, name: "x"),
                                        treeSize: 42, rootHash: root, logs: [log.log]))
        XCTAssertFalse(Checkpoint.verify(log.checkpoint(treeSize: 42, rootHash: root, name: "a b"),
                                         treeSize: 42, rootHash: root, logs: [log.log]))
        XCTAssertFalse(Checkpoint.verify(log.checkpoint(treeSize: 42, rootHash: root, name: ""),
                                         treeSize: 42, rootHash: root, logs: [log.log]))
        // Extra text lines and unrelated signature lines are fine; leading zeros in the size are not.
        var text = cp
        let firstBlank = (0..<(text.count - 1)).first { text[$0] == 0x0A && text[$0 + 1] == 0x0A }!
        let sigPart = Array(text[(firstBlank + 2)...])
        text = Array("\(log.origin)\n42\n\(Base64.encode(root))\nextra line\n".utf8)
        let hint = log.log.keyHint
        let sig = log.key.sign(SHA256.hash(data: text))
        let withExtra = text + Array("\n— junk AAAA\nnot a signature\n— rekor.test \(Base64.encode(hint + sig))\n".utf8)
        XCTAssertTrue(Checkpoint.verify(withExtra, treeSize: 42, rootHash: root, logs: [log.log]))
        _ = sigPart
        XCTAssertFalse(Checkpoint.verify(log.checkpoint(treeSize: 42, rootHash: root), treeSize: 42, rootHash: root, logs: []))
        let zeroPadded = Array("\(log.origin)\n042\n\(Base64.encode(root))\n".utf8)
        let zs = log.key.sign(SHA256.hash(data: zeroPadded))
        XCTAssertFalse(Checkpoint.verify(zeroPadded + Array("\n— r \(Base64.encode(hint + zs))\n".utf8),
                                         treeSize: 42, rootHash: root, logs: [log.log]))
        XCTAssertFalse(Checkpoint.verify(Array("a\n1\n".utf8), treeSize: 1, rootHash: root, logs: [log.log]))
    }
}

final class DelegationSchemaTests: XCTestCase {
    let w = World()

    func targets(_ roles: [JSONValue]) -> ShipsideError? {
        var t = w.targetsValue().objectValue!
        var d = t["delegations"]!.objectValue!
        d["roles"] = .array(roles)
        t["delegations"] = .object(d)
        return TargetsMetadata.parse(.object(t)).error
    }

    func role(_ name: String, _ paths: [String], _ w: World) -> JSONValue {
        .object(["name": .string(name), "keyids": .array([.string(w.releaseKeys[0].id)]), "threshold": .integer(1),
                 "paths": .array(paths.map { .string($0) }), "terminating": .bool(true)])
    }

    func testUniqueRolesAndProducts() {
        XCTAssertNil(targets([role("cave", ["cave"], w), role("browser", ["browser", "other"], w)]))
        XCTAssertEqual(targets([role("cave", ["cave"], w), role("cave", ["browser"], w)]), .schema)  // duplicate name
        XCTAssertEqual(targets([role("cave", ["cave"], w), role("shadow", ["cave"], w)]), .schema)  // product in two roles
        XCTAssertEqual(targets([role("cave", ["cave", "cave"], w)]), .schema)  // twice in one role
    }
}

final class ProfileAndArtifactTests: XCTestCase {
    func statement(custom: JSONValue) -> ReleaseStatement {
        var v = World().statementValue().objectValue!
        v["custom"] = custom
        return try! ReleaseStatement.parse(.object(v)).get()
    }

    func testNitro() {
        let w = World()
        let s = try! ReleaseStatement.parse(w.statementValue()).get()
        let n = try! nitroMeasurements(s).get()
        XCTAssertEqual(n.pcr0, [UInt8](repeating: 0x00, count: 48))
        XCTAssertEqual(n.pcr1, [UInt8](repeating: 0x11, count: 48))
        XCTAssertEqual(n.pcr2, [UInt8](repeating: 0x22, count: 48))
        let h = JSONValue.string(String(repeating: "a", count: 96))
        let bad: [JSONValue] = [
            .object([:]),
            .object(["nitro": .object(["pcr0": h, "pcr1": h])]),
            .object(["nitro": .object(["pcr0": h, "pcr1": h, "pcr2": h, "pcr3": h])]),
            .object(["nitro": .object(["pcr0": h, "pcr1": h, "pcr2": h]), "x": .integer(1)]),
            .object(["nitro": .object(["pcr0": h, "pcr1": h, "pcr2": .string(String(repeating: "A", count: 96))])]),
            .object(["nitro": .object(["pcr0": h, "pcr1": h, "pcr2": .string(String(repeating: "a", count: 94))])]),
            .object(["nitro": .object(["pcr0": h, "pcr1": h, "pcr2": .integer(1)])]),
            .object(["pcr0": h, "pcr1": h, "pcr2": h]),
        ]
        for c in bad { XCTAssertEqual(nitroMeasurements(statement(custom: c)).error, .schema) }
        XCTAssertNotNil(try? nitroMeasurements(statement(custom: .object(["nitro": .object(["pcr0": h, "pcr1": h, "pcr2": h])]))).get())
    }

    func testArtifact() {
        let s = try! ReleaseStatement.parse(World().statementValue()).get()
        XCTAssertNil(verifyArtifact(s, name: "cave.eif", bytes: Data("artifact".utf8)).error)
        XCTAssertEqual(verifyArtifact(s, name: "other", bytes: Data("artifact".utf8)).error, .artifact)
        XCTAssertEqual(verifyArtifact(s, name: "cave.eif", bytes: Data("artifacT".utf8)).error, .artifact)
        XCTAssertEqual(verifyArtifact(s, name: "cave.eif", bytes: Data("artifact!".utf8)).error, .artifact)
    }

    func testStatementSchema() {
        let w = World()
        func check(_ mutate: (inout [String: JSONValue]) -> Void) -> ShipsideError? {
            var v = w.statementValue().objectValue!
            mutate(&v)
            return ReleaseStatement.parse(.object(v)).error
        }
        XCTAssertNil(check { _ in })
        XCTAssertEqual(check { $0["extra"] = .integer(1) }, .schema)
        XCTAssertEqual(check { $0.removeValue(forKey: "custom") }, .schema)
        XCTAssertEqual(check { $0["floor"] = .integer(18) }, .schema)
        XCTAssertEqual(check { $0["sequence"] = .integer(0); $0["floor"] = .integer(0) }, .schema)
        XCTAssertEqual(check { $0["version"] = .string("") }, .schema)
        XCTAssertEqual(check { $0["product"] = .string("Cave") }, .schema)
        XCTAssertEqual(check { $0["artifacts"] = .array([]) }, .schema)
        XCTAssertEqual(check { v in
            var src = v["source"]!.objectValue!
            src["previousCommit"] = .string("")
            v["source"] = .object(src)
        }, .schema)  // empty previousCommit needs empty predecessors
        XCTAssertNil(check { v in
            var src = v["source"]!.objectValue!
            src["previousCommit"] = .string("")
            v["source"] = .object(src)
            v["predecessors"] = .array([])
        })
        XCTAssertNil(check { v in v["predecessors"] = .array([]) })  // 40-hex previousCommit with no predecessors (B.3)
        XCTAssertEqual(check { v in
            var src = v["source"]!.objectValue!
            src["repository"] = .string("http://github.com/x")
            v["source"] = .object(src)
        }, .schema)
        XCTAssertEqual(check { v in
            var b = v["builder"]!.objectValue!
            b["provenance"] = .array([.object(["artifact": .string("nope"), "sha256": .string(String(repeating: "d", count: 64))])])
            v["builder"] = .object(b)
        }, .schema)
        XCTAssertEqual(check { v in
            let e = JSONValue.string(String(repeating: "e", count: 64))
            v["predecessors"] = .array([e, e])
        }, .schema)
        XCTAssertEqual(check { v in
            var a = v["artifacts"]!.arrayValue![0].objectValue!
            a["name"] = .string("a/b")
            v["artifacts"] = .array([.object(a)])
        }, .schema)
        XCTAssertNil(check { v in v["custom"] = .object(["anything": .array([.bool(true)])]) })
        for bad in [".", ".."] {
            XCTAssertEqual(check { v in
                var a = v["artifacts"]!.arrayValue![0].objectValue!
                a["name"] = .string(bad)
                v["artifacts"] = .array([.object(a)])
                v["builder"] = .object(["id": .string("b"), "provenance": .array([])])
            }, .schema, bad)
        }
        XCTAssertNil(check { v in
            var a = v["artifacts"]!.arrayValue![0].objectValue!
            a["name"] = .string("...")
            v["artifacts"] = .array([.object(a)])
            v["builder"] = .object(["id": .string("b"), "provenance": .array([])])
        })
    }
}

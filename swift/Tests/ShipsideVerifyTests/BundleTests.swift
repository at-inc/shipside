import CryptoKit
import XCTest
@testable import ShipsideVerify
import ShipsideTestSupport

final class BundleTests: XCTestCase {
    let w = World()

    func verify(_ bundle: Data, _ inputs: VerifyInputs? = nil) -> Result<Verified, ShipsideError> {
        verifyBundle(bundle, inputs ?? w.inputs())
    }

    func release(_ s: JSONValue? = nil, signers: [TestKey]? = nil, keyIdFor: ((TestKey) -> String)? = nil,
                 rekorSigner: TestKey? = nil, highS: Bool = false,
                 mutateBody: ((inout JSONValue) -> Void)? = nil,
                 mutateRekor: ((inout [String: JSONValue]) -> Void)? = nil) -> JSONValue {
        w.envelope(type: PayloadType.release, payload: canon(s ?? w.statementValue()),
                   signers: signers ?? Array(w.releaseKeys[0..<2]), keyIdFor: keyIdFor, rekorSigner: rekorSigner,
                   highS: highS, mutateBody: mutateBody, mutateRekor: mutateRekor)
    }

    func targets(_ t: JSONValue? = nil, signers: [TestKey]? = nil) -> JSONValue {
        w.envelope(type: PayloadType.tuf, payload: canon(t ?? w.targetsValue()), signers: signers ?? Array(w.rootKeys[0..<2]))
    }

    func testValid() throws {
        let v = try verify(w.bundle(), w.inputs(state: ShipsideState(rootVersion: 1, targetsVersion: 1, floor: 3))).get()
        let payload = canon(w.statementValue())
        XCTAssertEqual(v.releaseId, ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.release, payload: payload))
        XCTAssertEqual(v.statementPayload, payload)
        XCTAssertEqual(v.rootPayload, canon(w.rootValue()))
        XCTAssertEqual(v.newState, ShipsideState(rootVersion: 1, targetsVersion: 1, floor: 12))
        XCTAssertEqual(v.statement.sequence, 17)
        XCTAssertEqual(v.statement.customCanonical, canon(w.statementValue()["custom"]!))
        let high = try verify(verify2(highS: true)).get()
        XCTAssertEqual(high.statement.product, "cave")
        // State floor above the statement's floor is kept.
        XCTAssertEqual(try verify(w.bundle(), w.inputs(state: ShipsideState(floor: 15))).get().newState.floor, 15)
    }

    func verify2(highS: Bool) -> Data { w.bundle(release: release(highS: highS)) }

    func testParseAndSchema() {
        XCTAssertEqual(verify(Data("{".utf8)).error, .parse)
        XCTAssertEqual(verify(Data(repeating: 0x20, count: (8 << 20) + 1)).error, .parse)
        XCTAssertEqual(verify(Data("{\"mediaType\":\"x\"}".utf8)).error, .schema)
        var b = try! ShipsideJSON.parse(w.bundle()).get().objectValue!
        b["root"] = .object([:])
        XCTAssertEqual(verify(Data(canon(.object(b)))).error, .schema)
        b = try! ShipsideJSON.parse(w.bundle()).get().objectValue!
        b["extra"] = .integer(1)  // unknown bundle members are ignored
        XCTAssertNil(verify(Data(canon(.object(b)))).error)
        // Bundles need not be canonical.
        let spaced = String(decoding: w.bundle(), as: UTF8.self).replacingOccurrences(of: ",\"", with: " ,\n\"")
        XCTAssertNil(verify(Data(spaced.utf8)).error)
        XCTAssertEqual(verify(w.bundle(), w.inputs(trustedRoot: Array("{ }".utf8))).error, .nonCanonical)
        XCTAssertEqual(verify(w.bundle(), w.inputs(trustedRoot: Array("x".utf8))).error, .parse)
        XCTAssertEqual(verify(w.bundle(), w.inputs(trustedRoot: canon(.object(["_type": .string("root")])))).error, .schema)
    }

    func testKeyIds() {
        var root = w.rootValue().objectValue!
        var keys = root["keys"]!.objectValue!
        let (id, obj) = keys.first!
        keys.removeValue(forKey: id)
        keys[String(repeating: "0", count: 64)] = obj
        root["keys"] = .object(keys)
        XCTAssertEqual(verify(w.bundle(), w.inputs(trustedRoot: canon(.object(root)))).error, .schema)  // role key missing
        // A pure key id mismatch.
        var root2 = w.rootValue().objectValue!
        var keys2 = root2["keys"]!.objectValue!
        keys2["ab"] = w.rootKeys[0].object.json
        root2["keys"] = .object(keys2)
        XCTAssertEqual(verify(w.bundle(), w.inputs(trustedRoot: canon(.object(root2)))).error, .keyId)
        // Schema before key ids (B.1).
        root2["version"] = .integer(0)
        XCTAssertEqual(verify(w.bundle(), w.inputs(trustedRoot: canon(.object(root2)))).error, .schema)
        // Unknown members in key objects count toward the id.
        var k = w.rootKeys[0].object.json.objectValue!
        k["note"] = .string("x")
        XCTAssertNotEqual(keyId(.object(k)), w.rootKeys[0].id)
        XCTAssertNil(KeyObject.parse(.object(k)).error)
        k["x-shipside-hardware"] = .string("tpm")
        XCTAssertEqual(KeyObject.parse(.object(k)).error, .schema)
    }

    func testEnvelopeOpen() {
        var env = release().objectValue!
        env["payloadType"] = .string(PayloadType.tuf)
        XCTAssertEqual(verify(w.bundle(release: .object(env))).error, .payloadType)
        env = release().objectValue!
        env["payload"] = .string("not base64")
        XCTAssertEqual(verify(w.bundle(release: .object(env))).error, .schema)
        env = release().objectValue!
        env["signatures"] = .array([])
        XCTAssertEqual(verify(w.bundle(release: .object(env))).error, .schema)
        env = release().objectValue!
        env.removeValue(forKey: "rekor")
        XCTAssertEqual(verify(w.bundle(release: .object(env))).error, .schema)
        // Non-canonical payload.
        let spaced = Array(String(decoding: canon(w.statementValue()), as: UTF8.self).replacingOccurrences(of: ":", with: ": ").utf8)
        let nc = w.envelope(type: PayloadType.release, payload: spaced, signers: Array(w.releaseKeys[0..<2]))
        XCTAssertEqual(verify(w.bundle(release: nc)).error, .nonCanonical)
        // Over 1 MiB.
        let big = canon(.object(["x": .string(String(repeating: "a", count: 1 << 20))]))
        let bigEnv = w.envelope(type: PayloadType.release, payload: big, signers: [w.releaseKeys[0]])
        XCTAssertEqual(verify(w.bundle(release: bigEnv)).error, .parse)
    }

    func testRootChain() {
        let newKeys = [TestKey(), TestKey(), TestKey()]
        var w2 = w
        w2.rootKeys = newKeys
        let v2 = canon(w2.rootValue(version: 2))
        let good = w.envelope(type: PayloadType.tuf, payload: v2, signers: Array(w.rootKeys[0..<2]) + Array(newKeys[0..<2]))
        let t2 = w.envelope(type: PayloadType.tuf, payload: canon(w.targetsValue()), signers: Array(newKeys[1..<3]))
        let v = try? verify(w.bundle(root: [good], targets: t2)).get()
        XCTAssertEqual(v?.newState.rootVersion, 2)
        XCTAssertEqual(v?.rootPayload, v2)
        // Old targets signatures no longer count under the new root.
        XCTAssertEqual(verify(w.bundle(root: [good])).error, .targetsSignatures)
        // Only the old threshold, only the new threshold.
        let oldOnly = w.envelope(type: PayloadType.tuf, payload: v2, signers: Array(w.rootKeys[0..<2]) + [newKeys[0]])
        XCTAssertEqual(verify(w.bundle(root: [oldOnly], targets: t2)).error, .rootSignatures)
        let newOnly = w.envelope(type: PayloadType.tuf, payload: v2, signers: [w.rootKeys[0]] + Array(newKeys[0..<2]))
        XCTAssertEqual(verify(w.bundle(root: [newOnly], targets: t2)).error, .rootSignatures)
        // Skipped version.
        let v3 = w.envelope(type: PayloadType.tuf, payload: canon(w2.rootValue(version: 3)),
                            signers: Array(w.rootKeys[0..<2]) + Array(newKeys[0..<2]))
        XCTAssertEqual(verify(w.bundle(root: [v3], targets: t2)).error, .rootVersion)
        // Older or equal versions are skipped (but still opened and checked).
        let same = w.envelope(type: PayloadType.tuf, payload: canon(w.rootValue()), signers: [w.rootKeys[0]])
        XCTAssertNil(verify(w.bundle(root: [same])).error)
        // Rollback and expiry.
        XCTAssertEqual(verify(w.bundle(), w.inputs(state: ShipsideState(rootVersion: 2))).error, .rootRollback)
        XCTAssertEqual(verify(w.bundle(), w.inputs(now: Timestamp.parse("2030-01-01T00:00:00Z")!)).error, .rootExpired)
        // The Rekor entry of a new root must be under a key counted against the old root.
        let underNew = w.envelope(type: PayloadType.tuf, payload: v2, signers: Array(w.rootKeys[0..<2]) + Array(newKeys[0..<2]),
                                  rekorSigner: newKeys[1])
        XCTAssertEqual(verify(w.bundle(root: [underNew], targets: t2)).error, .rekorSigner)
        let underOld = w.envelope(type: PayloadType.tuf, payload: v2, signers: Array(w.rootKeys[0..<2]) + Array(newKeys[0..<2]),
                                  rekorSigner: w.rootKeys[1])
        XCTAssertNil(verify(w.bundle(root: [underOld], targets: t2)).error)
    }

    func testTargets() {
        XCTAssertEqual(verify(w.bundle(targets: targets(signers: [w.rootKeys[0]]))).error, .targetsSignatures)
        XCTAssertEqual(verify(w.bundle(targets: targets(signers: Array(w.releaseKeys[0..<2])))).error, .targetsSignatures)
        XCTAssertEqual(verify(w.bundle(), w.inputs(now: Timestamp.parse("2029-01-01T00:00:00Z")!)).error, .targetsExpired)
        XCTAssertEqual(verify(w.bundle(), w.inputs(state: ShipsideState(targetsVersion: 2))).error, .targetsRollback)
        var t = w.targetsValue().objectValue!
        t["x-shipside"] = .object([:])
        XCTAssertEqual(verify(w.bundle(targets: targets(.object(t)))).error, .schema)
        // Unknown members in TUF metadata are ignored.
        t = w.targetsValue().objectValue!
        t["x-other"] = .bool(true)
        XCTAssertNil(verify(w.bundle(targets: targets(.object(t)))).error)
    }

    func testRelease() {
        XCTAssertEqual(verify(w.bundle(), w.inputs(product: "other")).error, .product)
        XCTAssertEqual(verify(w.bundle(), w.inputs(channel: "staging")).error, .channel)
        XCTAssertEqual(verify(w.bundle(targets: targets(w.targetsValue(products: ["cave2"])))).error, .noDelegation)
        XCTAssertEqual(verify(w.bundle(release: release(signers: [w.releaseKeys[0]]))).error, .releaseSignatures)
        XCTAssertEqual(verify(w.bundle(release: release(signers: Array(w.rootKeys[0..<2])))).error, .releaseSignatures)
        XCTAssertEqual(verify(w.bundle(targets: targets(w.targetsValue(builderProducts: ["other"])))).error, .builder)
        XCTAssertEqual(verify(w.bundle(release: release(w.statementValue(builder: "github:x")))).error, .builder)
        XCTAssertEqual(verify(w.bundle(), w.inputs(state: ShipsideState(floor: 18))).error, .floor)
        XCTAssertNil(verify(w.bundle(), w.inputs(state: ShipsideState(floor: 17))).error)
        var s = w.statementValue().objectValue!
        s["extra"] = .integer(1)
        XCTAssertEqual(verify(w.bundle(release: release(.object(s)))).error, .schema)
    }

    func testThresholdCountsPoints() {
        // One key listed under two ids (different labels) must count once.
        let k = w.releaseKeys[0]
        let alias = KeyObject.make(point: k.point, hardware: "secure-enclave")
        var t = w.targetsValue().objectValue!
        var d = t["delegations"]!.objectValue!
        var keys = d["keys"]!.objectValue!
        keys[alias.keyId] = alias.json
        d["keys"] = .object(keys)
        d["roles"] = .array([.object(["name": .string("cave"), "keyids": .array([.string(k.id), .string(alias.keyId), .string(w.releaseKeys[1].id)]),
                                      "threshold": .integer(2), "paths": .array([.string("cave")]), "terminating": .bool(true)])])
        t["delegations"] = .object(d)
        let tEnv = targets(.object(t))
        let twoIds = release(signers: [k, k], keyIdFor: { _ in "" })
        // Build signatures by hand: same key, both ids.
        var env = twoIds.objectValue!
        let digest = ShipsideCrypto.signingDigest(payloadType: PayloadType.release, payload: canon(w.statementValue()))
        env["signatures"] = .array([
            .object(["keyid": .string(k.id), "sig": .string(Base64.encode(k.sign(digest)))]),
            .object(["keyid": .string(alias.keyId), "sig": .string(Base64.encode(k.sign(digest)))]),
        ])
        env["rekor"] = release().objectValue!["rekor"]
        XCTAssertEqual(verify(w.bundle(targets: tEnv, release: .object(env))).error, .releaseSignatures)
        // Garbage signatures and unknown key ids are ignored, not errors.
        env["signatures"] = .array([
            .object(["keyid": .string("nope"), "sig": .string("AAAA")]),
            .object(["keyid": .string(k.id), "sig": .string("!!")]),
            .object(["keyid": .string(k.id), "sig": .string(Base64.encode(k.sign(digest))), "extra": .integer(1)]),
            .object(["keyid": .string(w.releaseKeys[1].id), "sig": .string(Base64.encode(w.releaseKeys[1].sign(digest)))]),
        ])
        XCTAssertNil(verify(w.bundle(targets: tEnv, release: .object(env))).error)
    }

    func testRekorV1Service() {
        let host = "rekor.sigstore.dev", pub = w.log.json["public"]!
        let pin: JSONValue = .object(["rekorV1": .string(host), "public": pub])
        for invalid: JSONValue in [
            .object(["rekorV1": .string(host), "origin": .string(w.log.origin), "public": pub]),
            .object(["rekorV1": .string("other.example"), "public": pub]),
            .object(["rekorV1": .bool(true), "public": pub]),
            .object(["rekorV1": .string(host), "public": .string("04")]),
        ] {
            XCTAssertEqual(RootMetadata.parse(w.rootValue(logs: [invalid])).error, .schema)
        }
        func checkpoint(_ origin: String, name: String = "rekor.sigstore.dev", key: TestKey? = nil)
            -> (inout [String: JSONValue]) -> Void {
            { proof in
                let hash = Hex.decode(proof["rootHash"]!.stringValue!)!
                let note = self.w.log.checkpoint(treeSize: 11, rootHash: hash, origin: origin, signer: key, name: name)
                proof["checkpoint"] = .string(Base64.encode(note))
            }
        }
        let signers = Array(w.rootKeys.prefix(2))
        let payload = canon(w.rootValue(version: 2, logs: [pin]))
        let rotation = w.envelope(type: PayloadType.tuf, payload: payload, signers: signers)
        let t = w.envelope(type: PayloadType.tuf, payload: canon(w.targetsValue()), signers: signers,
                           mutateRekor: checkpoint(host + " - 1"))
        let r = release(mutateRekor: checkpoint(host + " - 9223372036854775807"))
        XCTAssertNil(verify(w.bundle(root: [rotation], targets: t, release: r)).error)
        // The new root cannot authorize its own proof, and an exact pin never follows the service.
        let early = w.envelope(type: PayloadType.tuf, payload: payload, signers: signers, mutateRekor: checkpoint(host + " - 2"))
        XCTAssertEqual(verify(w.bundle(root: [early], targets: t, release: r)).error, .rekorCheckpoint)
        let exact = w.rootValue(logs: [.object(["origin": .string(host + " - 1"), "public": pub])])
        XCTAssertEqual(verify(w.bundle(targets: t, release: r), w.inputs(trustedRoot: canon(exact))).error, .rekorCheckpoint)
        let inputs = w.inputs(trustedRoot: payload)
        func reject(_ origin: String, name: String = "rekor.sigstore.dev", key: TestKey? = nil) {
            let bad = release(mutateRekor: checkpoint(origin, name: name, key: key))
            XCTAssertEqual(verify(w.bundle(targets: t, release: bad), inputs).error, .rekorCheckpoint, origin)
        }
        reject(host)
        reject(host + ".example - 1")
        for shard in ["", "0", "01", "+1", "-1", "1 ", "1x", "9223372036854775808"] { reject(host + " - " + shard) }
        reject(host + " - 2", name: "other")
        reject(host + " - 2", key: TestKey())
    }

    func testRekor() {
        // Entry for another digest.
        XCTAssertEqual(verify(w.bundle(release: release(mutateBody: { b in
            var o = b.objectValue!
            o["kind"] = .string("rekord")
            b = .object(o)
        }))).error, .rekorEntry)
        XCTAssertEqual(verify(w.bundle(release: release(mutateBody: { b in
            b = RekorProof.hashedRekordBody(digest: [UInt8](repeating: 1, count: 32), derSignature: [1], point: self.w.releaseKeys[0].point)
        }))).error, .rekorEntry)
        XCTAssertEqual(verify(w.bundle(release: release(mutateRekor: { r in
            r["body"] = .string(Base64.encode(Array("not json".utf8)))
        }))).error, .rekorEntry)
        XCTAssertEqual(verify(w.bundle(release: release(mutateRekor: { r in r["body"] = .string("@@@@") }))).error, .schema)
        XCTAssertEqual(verify(w.bundle(release: release(mutateRekor: { r in r["hashes"] = .array([.string("00")]) }))).error, .schema)
        XCTAssertEqual(verify(w.bundle(release: release(mutateRekor: { r in r.removeValue(forKey: "logIndex") }))).error, .schema)
        // Unknown rekor members are ignored.
        XCTAssertNil(verify(w.bundle(release: release(mutateRekor: { r in r["x"] = .integer(1) }))).error)
        // Under a key that signed but did not count (not in the role), or a third role key that did not sign.
        XCTAssertEqual(verify(w.bundle(release: release(rekorSigner: w.releaseKeys[2]))).error, .rekorSigner)
        XCTAssertEqual(verify(w.bundle(release: release(rekorSigner: TestKey()))).error, .rekorSigner)
        // Bad signature in the entry.
        XCTAssertEqual(verify(w.bundle(release: release(mutateBody: { b in
            var o = b.objectValue!
            var spec = o["spec"]!.objectValue!
            var sig = spec["signature"]!.objectValue!
            sig["content"] = .string(Base64.encode(TestKey().sign(SHA256.hash(data: Data()))))
            spec["signature"] = .object(sig)
            o["spec"] = .object(spec)
            b = .object(o)
        }))).error, .rekorSigner)
        XCTAssertEqual(verify(w.bundle(release: release(mutateBody: { b in
            var o = b.objectValue!
            var spec = o["spec"]!.objectValue!
            spec.removeValue(forKey: "signature")
            o["spec"] = .object(spec)
            b = .object(o)
        }))).error, .rekorSigner)
        // Inclusion.
        XCTAssertEqual(verify(w.bundle(release: release(mutateRekor: { r in r["leafIndex"] = .integer(4) }))).error, .rekorInclusion)
        XCTAssertEqual(verify(w.bundle(release: release(mutateRekor: { r in r["leafIndex"] = .integer(11) }))).error, .rekorInclusion)
        XCTAssertEqual(verify(w.bundle(release: release(mutateRekor: { r in
            r["rootHash"] = .string(String(repeating: "0", count: 64))
        }))).error, .rekorInclusion)
        // Checkpoint.
        XCTAssertEqual(verify(w.bundle(release: release(mutateRekor: { r in
            let root = Hex.decode(r["rootHash"]!.stringValue!)!
            r["checkpoint"] = .string(Base64.encode(self.w.log.checkpoint(treeSize: 11, rootHash: root, signer: TestKey())))
        }))).error, .rekorCheckpoint)
        XCTAssertEqual(verify(w.bundle(release: release(mutateRekor: { r in
            let root = Hex.decode(r["rootHash"]!.stringValue!)!
            r["checkpoint"] = .string(Base64.encode(self.w.log.checkpoint(treeSize: 11, rootHash: root, origin: "x")))
        }))).error, .rekorCheckpoint)
    }

    /// Signer tools check predecessors historically with now = 0 (FORMAT §9): expiry is skipped,
    /// signatures, thresholds and log proofs are not.
    func testHistoricalCheckSkipsOnlyExpiry() {
        let late = Timestamp.parse("2031-01-01T00:00:00Z")!
        XCTAssertEqual(verify(w.bundle(), w.inputs(now: late)).error, .rootExpired)
        XCTAssertNil(verify(w.bundle(), w.inputs(now: 0)).error)
        XCTAssertEqual(verify(w.bundle(release: release(signers: [w.releaseKeys[0]])), w.inputs(now: 0)).error, .releaseSignatures)
        XCTAssertEqual(verify(w.bundle(targets: targets(signers: [w.rootKeys[0]])), w.inputs(now: 0)).error, .targetsSignatures)
        XCTAssertEqual(verify(w.bundle(release: release(mutateRekor: { r in r["leafIndex"] = .integer(4) })), w.inputs(now: 0)).error,
                       .rekorInclusion)
    }

    func testNeverCrashesOnMutations() {
        // Flip bytes across a valid bundle: every outcome is a code or success, never a crash.
        let good = Array(w.bundle())
        var rng = SystemRandomNumberGenerator()
        for _ in 0..<300 {
            var b = good
            for _ in 0..<3 { b[Int.random(in: 0..<b.count, using: &rng)] = UInt8.random(in: 0...255, using: &rng) }
            _ = verify(Data(b))
        }
    }
}

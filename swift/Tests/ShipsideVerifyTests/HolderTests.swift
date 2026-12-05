import CryptoKit
import XCTest
@testable import ShipsideVerify
import ShipsideTestSupport

/// Holder-based threshold counting and the holder rules (FORMAT §3.1, §7.3 steps 2.4-2.5, 3, 4.3).
final class HolderTests: XCTestCase {
    var w = World()

    /// A root with `holders` mapping holder id to keys.
    func root(version: UInt64, keys: [TestKey], rootRole: [TestKey], targetsRole: [TestKey]? = nil, threshold: UInt64 = 2,
              holders: [String: [TestKey]]?, flags: [String: [String: JSONValue]] = [:]) -> JSONValue {
        var ext: [String: JSONValue] = ["logs": .array([w.log.json]), "channel": .string("production")]
        if let holders {
            ext["holders"] = .object(holders.mapValues { ks in
                var o: [String: JSONValue] = ["keys": .array(ks.map { .string($0.id) })]
                return .object(o.merging([:]) { a, _ in a })
            })
            for (id, f) in flags {
                var o = ext["holders"]!.objectValue![id]!.objectValue!
                for (k, v) in f { o[k] = v }
                var all = ext["holders"]!.objectValue!
                all[id] = .object(o)
                ext["holders"] = .object(all)
            }
        }
        return .object([
            "_type": .string("root"), "spec_version": .string("1.0.31"), "version": .integer(version),
            "expires": .string("2030-01-01T00:00:00Z"), "consistent_snapshot": .bool(false), "keys": keyMap(keys),
            "roles": .object(["root": roleJSON(rootRole, threshold), "targets": roleJSON(targetsRole ?? rootRole, threshold)]),
            "x-shipside": .object(ext),
        ])
    }

    func schema(_ v: JSONValue) -> ShipsideError? { RootMetadata.parse(v).error }

    func testRegistrySchema() {
        let (a1, a2, b, c, extra) = (TestKey(), TestKey(), TestKey(), TestKey(), TestKey())
        let keys = [a1, a2, b, c]
        XCTAssertNil(schema(root(version: 1, keys: keys, rootRole: [a1, a2, b, c], holders: ["alice": [a1, a2], "bob": [b], "carol": [c]])))
        XCTAssertNil(schema(root(version: 1, keys: keys, rootRole: keys, holders: nil)))  // legacy
        // Three keys under one holder; zero keys; a key under two holders; a key under none; unknown key id.
        XCTAssertEqual(schema(root(version: 1, keys: keys, rootRole: keys, holders: ["alice": [a1, a2, b], "carol": [c]])), .schema)
        XCTAssertEqual(schema(root(version: 1, keys: keys, rootRole: keys, holders: ["alice": [], "x": [a1, a2], "bob": [b], "carol": [c]])), .schema)
        XCTAssertEqual(schema(root(version: 1, keys: keys, rootRole: keys, holders: ["alice": [a1, a2], "bob": [b, a1], "carol": [c]])), .schema)
        XCTAssertEqual(schema(root(version: 1, keys: keys, rootRole: keys, holders: ["alice": [a1, a2], "bob": [b]])), .schema)
        XCTAssertEqual(schema(root(version: 1, keys: keys, rootRole: keys, holders: ["alice": [a1, a2], "bob": [b], "carol": [extra]])), .schema)
        // The same point under two holders through two key ids.
        let alias = KeyObject.make(point: b.point, hardware: "secure-enclave")
        var v = root(version: 1, keys: keys, rootRole: keys, holders: ["alice": [a1, a2], "bob": [b], "carol": [c]]).objectValue!
        var km = v["keys"]!.objectValue!
        km[alias.keyId] = alias.json
        v["keys"] = .object(km)
        var ext = v["x-shipside"]!.objectValue!
        var hs = ext["holders"]!.objectValue!
        hs["dave"] = .object(["keys": .array([.string(alias.keyId)])])
        ext["holders"] = .object(hs)
        v["x-shipside"] = .object(ext)
        XCTAssertEqual(schema(.object(v)), .schema)
        // rootOnly keys only in roles.root.
        XCTAssertNil(schema(root(version: 1, keys: keys, rootRole: keys, targetsRole: [a1, a2, b],
                                 holders: ["alice": [a1, a2], "bob": [b], "glass": [c]], flags: ["glass": ["rootOnly": .bool(true)]])))
        XCTAssertEqual(schema(root(version: 1, keys: keys, rootRole: keys, targetsRole: keys,
                                   holders: ["alice": [a1, a2], "bob": [b], "glass": [c]], flags: ["glass": ["rootOnly": .bool(true)]])), .schema)
        XCTAssertEqual(schema(root(version: 1, keys: keys, rootRole: keys,
                                   holders: ["alice": [a1, a2], "bob": [b], "carol": [c]], flags: ["carol": ["recovery": .string("yes")]])), .schema)
        // B.18: shape errors are in the first pass (before key ids); resolution errors in the last.
        var bad = root(version: 1, keys: keys, rootRole: keys, holders: ["alice": [a1, a2, b, c]]).objectValue!
        var bk = bad["keys"]!.objectValue!
        bk["00"] = a1.object.json
        bad["keys"] = .object(bk)
        XCTAssertEqual(schema(.object(bad)), .schema)  // three key ids: shape
        var bad2 = root(version: 1, keys: keys, rootRole: keys, holders: ["alice": [a1, a2], "bob": [b], "carol": [extra]]).objectValue!
        bad2["keys"] = .object(bk.merging(bad2["keys"]!.objectValue!) { a, _ in a })
        XCTAssertEqual(schema(.object(bad2)), .keyId)  // unknown key id: resolution, after key ids
        XCTAssertEqual(schema(root(version: 1, keys: keys, rootRole: keys, holders: ["alice": [a1, a1], "bob": [b], "carol": [c], "x": [a2]])), .schema)
        XCTAssertEqual(schema(root(version: 1, keys: keys, rootRole: keys, holders: ["Alice": [a1, a2], "bob": [b], "carol": [c]])), .schema)
        // x-shipside-review other than "full".
        var kv = a1.object.json.objectValue!
        kv["x-shipside-review"] = .string("partial")
        XCTAssertEqual(KeyObject.parse(.object(kv)).error, .schema)
        kv["x-shipside-review"] = .string("full")
        XCTAssertNil(KeyObject.parse(.object(kv)).error)
    }

    func testCountingByHolder() throws {
        let (a1, a2, b) = (TestKey(), TestKey(), TestKey())
        let r = try RootMetadata.parse(root(version: 1, keys: [a1, a2, b], rootRole: [a1, a2, b], holders: ["alice": [a1, a2], "bob": [b]])).get()
        let digest = SHA256.hash(data: Data("x".utf8))
        func sigs(_ ks: [TestKey]) -> [EnvelopeSignature] { ks.map { EnvelopeSignature(keyid: $0.id, sig: Base64.encode($0.sign(digest))) } }
        let both = Threshold.count(signatures: sigs([a1, a2]), role: r.rootRole, keys: r.keys, holders: r.holderResolver, digest: digest)
        XCTAssertEqual(both.holders.count, 1)
        XCTAssertEqual(both.points.count, 2)
        XCTAssertFalse(Threshold.isMet(both, role: r.rootRole))
        XCTAssertTrue(Threshold.isMet(Threshold.count(signatures: sigs([a2, b]), role: r.rootRole, keys: r.keys,
                                                      holders: r.holderResolver, digest: digest), role: r.rootRole))
        // Legacy: distinct points.
        let legacy = try RootMetadata.parse(root(version: 1, keys: [a1, a2, b], rootRole: [a1, a2, b], holders: nil)).get()
        XCTAssertTrue(Threshold.isMet(Threshold.count(signatures: sigs([a1, a2]), role: legacy.rootRole, keys: legacy.keys,
                                                      holders: legacy.holderResolver, digest: digest), role: legacy.rootRole))
    }

    func validPoints(_ env: JSONValue, _ old: RootMetadata, _ new: RootMetadata) -> Set<[UInt8]> {
        let opened = try! Envelope.open(env, expectedType: PayloadType.tuf).get()
        return Threshold.validPoints(signatures: opened.signatures, keyMaps: [old.keys, new.keys], digest: opened.signingDigest)
    }

    func testHolderRules() throws {
        let (a, b, c, a2, n) = (TestKey(), TestKey(), TestKey(), TestKey(), TestKey())
        let v1 = try RootMetadata.parse(root(version: 1, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a], "bob": [b], "carol": [c]])).get()
        func check(_ new: JSONValue, signers: [TestKey]) throws -> String? {
            let p = try RootMetadata.parse(new).get()
            let env = w.envelope(type: PayloadType.tuf, payload: canon(new), signers: signers)
            return holderRuleViolation(old: v1, new: p, validPoints: validPoints(env, v1, p))
        }
        // Alice adds a second key: needs its proof of possession and alice's consent.
        let add = root(version: 2, keys: [a, a2, b, c], rootRole: [a, b, c], holders: ["alice": [a, a2], "bob": [b], "carol": [c]])
        XCTAssertNil(try check(add, signers: [a, a2, b]))
        XCTAssertNotNil(try check(add, signers: [a, b]))           // no proof of possession
        XCTAssertNotNil(try check(add, signers: [a2, b, c]))       // no consent from alice
        // A key moves from bob to alice.
        let move = root(version: 2, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a, b], "carol": [c]])
        XCTAssertNotNil(try check(move, signers: [a, b, c]))
        // Recovery: carol lost her key; the others replace it with a marker.
        let rec = root(version: 2, keys: [a, b, n], rootRole: [a, b, n], holders: ["alice": [a], "bob": [b], "carol": [n]],
                       flags: ["carol": ["recovery": .bool(true)]])
        XCTAssertNil(try check(rec, signers: [a, b, n]))
        let noMarker = root(version: 2, keys: [a, b, n], rootRole: [a, b, n], holders: ["alice": [a], "bob": [b], "carol": [n]])
        XCTAssertNotNil(try check(noMarker, signers: [a, b, n]))
        // Recovery while keeping an old key is not recovery.
        let partial = root(version: 2, keys: [a, b, c, n], rootRole: [a, b, c], holders: ["alice": [a], "bob": [b], "carol": [c, n]],
                           flags: ["carol": ["recovery": .bool(true)]])
        XCTAssertNotNil(try check(partial, signers: [a, b, n]))
        // B.20: a rootOnly holder stays rootOnly.
        let glass = try RootMetadata.parse(root(version: 1, keys: [a, b, c], rootRole: [a, b, c], targetsRole: [a, b],
                                                holders: ["alice": [a], "bob": [b], "glass": [c]], flags: ["glass": ["rootOnly": .bool(true)]])).get()
        let promoted = try RootMetadata.parse(root(version: 2, keys: [a, b, c], rootRole: [a, b, c], targetsRole: [a, b],
                                                   holders: ["alice": [a], "bob": [b], "glass": [c]])).get()
        XCTAssertNotNil(holderRuleViolation(old: glass, new: promoted, validPoints: [a.point, b.point, c.point]))
        // No renames: carol removed and dave added in one root.
        let renamed = root(version: 2, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a], "bob": [b], "dave": [c]])
        XCTAssertNotNil(try check(renamed, signers: [a, b, c]))
        let renamed2 = root(version: 2, keys: [a, b, n], rootRole: [a, b, n], holders: ["alice": [a], "bob": [b], "dave": [n]])
        XCTAssertNotNil(try check(renamed2, signers: [a, b, n]))
        // Recovery must be fresh.
        let recovered = try RootMetadata.parse(rec).get()
        let n2 = TestKey()
        let again = root(version: 3, keys: [a, b, n2], rootRole: [a, b, n2], holders: ["alice": [a], "bob": [b], "carol": [n2]],
                         flags: ["carol": ["recovery": .bool(true)]])
        let ap = try RootMetadata.parse(again).get()
        let report = evaluateHolderRules(old: recovered, new: ap, validPoints: [a.point, b.point, n2.point])
        XCTAssertFalse(report.holds)
        XCTAssertEqual(report.ineffectiveRecovery.count, 1)
        // History: a key removed from carol and later added under bob.
        var history = HolderHistory()
        recordHolderHistory(&history, root: v1)
        let later = root(version: 3, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a], "bob": [b, c]])
        let lp = try RootMetadata.parse(later).get()
        let between = try RootMetadata.parse(root(version: 2, keys: [a, b], rootRole: [a, b], holders: ["alice": [a], "bob": [b]])).get()
        XCTAssertNil(holderRuleViolation(old: between, new: lp, validPoints: [a.point, b.point, c.point]))
        XCTAssertNotNil(holderRuleViolation(old: between, new: lp, validPoints: [a.point, b.point, c.point], history: history))
        // A removed holder id never reappears (History).
        var removedHistory = HolderHistory()
        recordHolderHistory(&removedHistory, root: v1)
        let noCarol = try RootMetadata.parse(root(version: 2, keys: [a, b], rootRole: [a, b], holders: ["alice": [a], "bob": [b]])).get()
        recordHolderStep(&removedHistory, from: v1, to: noCarol)
        XCTAssertEqual(removedHistory.removed, ["carol"])
        let carolAgain = try RootMetadata.parse(root(version: 3, keys: [a, b, n], rootRole: [a, b, n], holders: ["alice": [a], "bob": [b], "carol": [n]])).get()
        XCTAssertNotNil(holderRuleViolation(old: noCarol, new: carolAgain, validPoints: [a.point, b.point, n.point], history: removedHistory))
        XCTAssertNil(holderRuleViolation(old: noCarol, new: carolAgain, validPoints: [a.point, b.point, n.point]))
        // B.19: dropping the registry.
        XCTAssertNotNil(try check(root(version: 2, keys: [a, b, c], rootRole: [a, b, c], holders: nil), signers: [a, b, c]))
        // Removing a key needs no consent.
        let remove = root(version: 2, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a], "bob": [b], "carol": [c]])
        XCTAssertNil(try check(remove, signers: [a, b]))
        // First root with holders: new keys still need proof of possession, no consent check.
        let legacy = try RootMetadata.parse(root(version: 1, keys: [a, b, c], rootRole: [a, b, c], holders: nil)).get()
        let first = root(version: 2, keys: [a, a2, b, c], rootRole: [a, b, c], holders: ["alice": [a, a2], "bob": [b], "carol": [c]])
        let fp = try RootMetadata.parse(first).get()
        // alice groups old key a with new key a2: a must consent (FORMAT §7.3 step 2.5, last paragraph).
        XCTAssertNotNil(holderRuleViolation(old: legacy, new: fp, validPoints: validPoints(w.envelope(type: PayloadType.tuf, payload: canon(first), signers: [b, a2]), legacy, fp)))
        // Every existing key signs the first registry (it names its holder and consents to grouping).
        XCTAssertNotNil(holderRuleViolation(old: legacy, new: fp, validPoints: validPoints(w.envelope(type: PayloadType.tuf, payload: canon(first), signers: [a, b, a2]), legacy, fp)))
        XCTAssertNil(holderRuleViolation(old: legacy, new: fp, validPoints: validPoints(w.envelope(type: PayloadType.tuf, payload: canon(first), signers: [a, b, c, a2]), legacy, fp)))
        // A new signer (only new points) needs its proof of possession only.
        let newHolder = root(version: 2, keys: [a, b, c, n], rootRole: [a, b, c], holders: ["alice": [a], "bob": [b], "carol": [c], "nina": [n]])
        let nh = try RootMetadata.parse(newHolder).get()
        XCTAssertNil(holderRuleViolation(old: legacy, new: nh, validPoints: validPoints(w.envelope(type: PayloadType.tuf, payload: canon(newHolder), signers: [a, b, c, n]), legacy, nh)))
        // Grouping two existing keys, or dropping one, never verifies.
        let grouped = root(version: 2, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a, b], "carol": [c]])
        let gp = try RootMetadata.parse(grouped).get()
        XCTAssertNotNil(holderRuleViolation(old: legacy, new: gp, validPoints: [a.point, b.point, c.point]))
        let dropped = root(version: 2, keys: [a, b], rootRole: [a, b], holders: ["alice": [a], "bob": [b]])
        let dp = try RootMetadata.parse(dropped).get()
        XCTAssertNotNil(holderRuleViolation(old: legacy, new: dp, validPoints: [a.point, b.point, c.point]))
        XCTAssertNotNil(holderRuleViolation(old: legacy, new: fp, validPoints: validPoints(w.envelope(type: PayloadType.tuf, payload: canon(first), signers: [b, c]), legacy, fp)))
    }

    /// End to end: E_HOLDERS in the root chain; delegated keys must be under non-rootOnly holders; full review.
    func testBundleWithHolders() throws {
        let (a, b, c) = (w.rootKeys[0], w.rootKeys[1], w.rootKeys[2])
        let rk = w.releaseKeys
        let holders: [String: [TestKey]] = ["alice": [a, rk[0]], "bob": [b, rk[1]], "carol": [c, rk[2]]]
        // Root v1 lists the release keys too (holders cover every key in `keys`); roles stay root keys.
        let v1 = root(version: 1, keys: [a, b, c] + rk, rootRole: [a, b, c], holders: holders)
        let inputs = w.inputs(trustedRoot: canon(v1))
        let t = w.envelope(type: PayloadType.tuf, payload: canon(w.targetsValue()), signers: [a, b])
        XCTAssertNil(verifyBundle(w.bundle(targets: t), inputs).error)
        // Two keys of one holder (alice's root key and alice's release key) do not make 2 holders.
        let rel = w.envelope(type: PayloadType.release, payload: canon(w.statementValue()), signers: [rk[0]])
        XCTAssertNil(verifyBundle(w.bundle(targets: t, release: w.envelope(type: PayloadType.release, payload: canon(w.statementValue()),
                                                                             signers: [rk[0], rk[1]])), inputs).error)
        XCTAssertEqual(verifyBundle(w.bundle(targets: t, release: rel), inputs).error, .releaseSignatures)
        // A delegated key under no holder of the root.
        let legacyRoot = root(version: 1, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a], "bob": [b], "carol": [c]])
        XCTAssertEqual(verifyBundle(w.bundle(targets: t), w.inputs(trustedRoot: canon(legacyRoot))).error, .schema)
        // A root change without proof of possession: E_HOLDERS.
        let n = TestKey()
        let v2 = root(version: 2, keys: [a, b, c, n] + rk, rootRole: [a, b, c], holders: ["alice": [a, rk[0]], "bob": [b, rk[1]], "carol": [c, rk[2]], "nina": [n]])
        let noPoP = w.envelope(type: PayloadType.tuf, payload: canon(v2), signers: [a, b])
        XCTAssertEqual(verifyBundle(w.bundle(root: [noPoP], targets: t), inputs).error, .holders)
        let withPoP = w.envelope(type: PayloadType.tuf, payload: canon(v2), signers: [a, b, n])
        XCTAssertNil(verifyBundle(w.bundle(root: [withPoP], targets: t), inputs).error)
        // x-shipside-full-review on production: a counted signature from a `review: full` key is required.
        var tv = w.targetsValue().objectValue!
        var d = tv["delegations"]!.objectValue!
        var role = d["roles"]!.arrayValue![0].objectValue!
        role["x-shipside-full-review"] = .array([.string("production")])
        d["roles"] = .array([.object(role)])
        tv["delegations"] = .object(d)
        let tFull = w.envelope(type: PayloadType.tuf, payload: canon(.object(tv)), signers: [a, b])
        let r2 = w.envelope(type: PayloadType.release, payload: canon(w.statementValue()), signers: [rk[0], rk[1]])
        XCTAssertEqual(verifyBundle(w.bundle(targets: tFull, release: r2), inputs).error, .releaseSignatures)
    }
}

import Foundation
import XCTest
import ShipsideSignerCore
import ShipsideSigning
import ShipsideTestSupport
import ShipsideVerify

/// Regression tests for the final independent check.
final class FinalReviewTests: XCTestCase {
    func rootDigest(_ payload: [UInt8]) -> String {
        Hex.encode(ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.tuf, payload: payload))
    }

    func metadata(_ f: LedgerFixture, _ kind: String, _ version: UInt64, _ state: ShipsideSignerState,
                  channel: String = "production") async -> MetadataReview {
        await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: kind, version: version, trustedRoot: f.pinnedRoot,
                                                   state: state, channel: channel, logSource: f.logSource), now: f.w.now)
    }

    /// A signs targets v2 (revoking release key r2). The ledger withholds targets v2; r1 (current) and
    /// r2 (revoked by v2) sign release 17 under targets v1. A then reviews 18 -> 17.
    func testWithheldTargetsIsRefused() async throws {
        let f = try LedgerFixture()
        let (r0, r1, r2) = (f.w.releaseKeys[0], f.w.releaseKeys[1], f.w.releaseKeys[2])
        let t1 = try f.writeTargets(version: 1)
        let id16 = try f.publish(sequence: 16, commit: f.commit("1"), targetsEnvelope: t1, signers: [r0, r1])
        var state = ShipsideSignerState(roots: [1: rootDigest(f.pinnedRoot)], targets: [1: f.digest(t1)],
                                        releases: ["cave": SignerReleaseRecord(sequence: 16, releaseId: id16)])
        let t2Payload = canon(f.targetsValue(version: 2, releaseKeys: [r0, r1, TestKey()]))
        try f.write("trust/targets/2.payload.json", t2Payload)
        let mr = await metadata(f, "targets", 2, state)
        XCTAssertTrue(mr.passed, mr.render())
        state = mr.updatedState(state)
        XCTAssertEqual(state.pendingTargets, [2: rootDigest(t2Payload)])
        XCTAssertEqual(ShipsideSignerState.parse(state.json), state)
        // Signing the same targets v2 again is fine.
        let again = await metadata(f, "targets", 2, state)
        XCTAssertTrue(again.passed, again.render())

        try FileManager.default.removeItem(at: f.dir.appendingPathComponent("trust/targets/2.payload.json"))
        let id17 = try f.publish(sequence: 17, commit: f.commit("2"), previousCommit: f.commit("1"), predecessors: [id16],
                                 targetsEnvelope: t1, signers: [r1, r2])
        try f.draft(sequence: 18, commit: f.commit("3"), previousCommit: f.commit("2"), predecessors: [id17])
        let rel = await reviewRelease(f.request(sequence: 18, state: state), services: f.services())
        XCTAssertFalse(rel.passed)
        XCTAssertTrue(rel.codes.contains("E_STALE"), rel.failures.joined())
        // Targets v3 cannot be signed before v2 is seen either.
        try f.write("trust/targets/3.payload.json", canon(f.targetsValue(version: 3)))
        let m3 = await metadata(f, "targets", 3, state)
        XCTAssertTrue(m3.codes.contains("E_STALE"), m3.failures.joined())
        // A different targets v2 in the ledger: E_STATE_MISMATCH.
        try f.writeTargets(version: 2, releaseKeys: [TestKey(), TestKey(), TestKey()])
        let rel2 = await reviewRelease(f.request(sequence: 18, state: state), services: f.services())
        XCTAssertTrue(rel2.codes.contains("E_STATE_MISMATCH"), rel2.failures.joined())
        // The signed v2, published: pending clears.
        let t2 = f.w.envelope(type: PayloadType.tuf, payload: t2Payload, signers: Array(f.w.rootKeys[0..<2]))
        try f.write("trust/targets/2.json", canon(t2))
        let trust = try await f.ledger.currentTrust(pinnedRoot: f.pinnedRoot, state: state, now: f.w.now)
        var after = state
        after.record(roots: trust.rootDigests, targets: [2: trust.targetsDigest], product: nil, release: nil)
        XCTAssertTrue(after.pendingTargets.isEmpty)
    }

    /// FORMAT §8.1 channel binding: metadata is signed only for the channel it names.
    func testChannelBinding() async throws {
        let f = try LedgerFixture()
        try f.writeTargets(version: 1)
        var t2 = f.targetsValue(version: 2).objectValue!
        var ext = t2["x-shipside"]!.objectValue!
        ext["channel"] = .string("staging")
        t2["x-shipside"] = .object(ext)
        try f.write("trust/targets/2.payload.json", canon(.object(t2)))
        let r = await metadata(f, "targets", 2, ShipsideSignerState())
        XCTAssertFalse(r.passed)
        XCTAssertTrue(r.failures.joined().contains("not bound to channel production"), r.failures.joined())
        ext.removeValue(forKey: "channel")
        t2["x-shipside"] = .object(ext)
        try f.write("trust/targets/2.payload.json", canon(.object(t2)))
        let r2 = await metadata(f, "targets", 2, ShipsideSignerState())
        XCTAssertTrue(r2.failures.joined().contains("missing"), r2.failures.joined())
        // A root bound to another channel cannot be pinned for this one.
        let home = SignerHome(directory: f.dir.appendingPathComponent("home"))
        XCTAssertThrowsError(try home.pinRoot(channel: "staging", payload: f.pinnedRoot, replace: false, devOrStaging: false))
    }

    /// A root sharing a key with any verified root of another channel cannot be pinned.
    func testSharedKeysAcrossChannelsAreRefused() throws {
        let f = try LedgerFixture()
        let home = SignerHome(directory: f.dir.appendingPathComponent("home"))
        _ = try home.pinRoot(channel: "production", payload: f.pinnedRoot, replace: false, devOrStaging: false)
        var w = World()
        w.rootKeys[1] = f.w.rootKeys[0]  // one production key reused
        XCTAssertThrowsError(try home.pinRoot(channel: "staging", payload: canon(w.rootValue(channel: "staging")),
                                              replace: false, devOrStaging: false))
        // Keys of later verified production roots (recorded in its state) count too.
        let later = TestKey()
        var state = ShipsideSignerState()
        var w2 = f.w
        w2.rootKeys = [f.w.rootKeys[1], f.w.rootKeys[2], later]
        state.recordRoots([try RootMetadata.parse(w2.rootValue(version: 2)).get()])
        try home.save(state, channel: "production")
        var w3 = World()
        w3.rootKeys[0] = later
        XCTAssertThrowsError(try home.pinRoot(channel: "staging", payload: canon(w3.rootValue(channel: "staging")),
                                              replace: false, devOrStaging: false))
        XCTAssertTrue(try home.rootPoints(otherThan: "staging").contains(later.point))
        XCTAssertNoThrow(try home.pinRoot(channel: "staging", payload: canon(World().rootValue(channel: "staging")),
                                          replace: false, devOrStaging: false))
    }

    /// A targets envelope counts only under its governing root (the newest root logged before it).
    func testTargetsOnlyUnderGoverningRoot() async throws {
        let f = try LedgerFixture()
        let (a, b, c) = (f.w.rootKeys[0], f.w.rootKeys[1], f.w.rootKeys[2])
        let t1 = try f.writeTargets(version: 1)  // logged first, under root v1
        var w2 = f.w
        w2.rootKeys = [a, b, TestKey()]
        let root2 = f.w.envelope(type: PayloadType.tuf, payload: canon(w2.rootValue(version: 2)),
                                 signers: [a, b, w2.rootKeys[2]], rekorSigner: a)
        try f.write("trust/root/2.json", canon(root2))
        // Logged after root v2, but meets only root v1's targets role (b + revoked c).
        let forged = f.w.envelope(type: PayloadType.tuf, payload: canon(f.targetsValue(version: 2)), signers: [b, c], rekorSigner: c)
        try f.write("trust/targets/2.json", canon(forged))
        let ex = try await f.ledger.explanation(pinnedRoot: f.pinnedRoot, channel: "production", state: ShipsideSignerState())
        XCTAssertTrue(ex.envelopeDigests.contains(f.digest(t1)))
        XCTAssertFalse(ex.envelopeDigests.contains(f.digest(forged)))
        XCTAssertEqual(ex.targets.map(\.version), [1])
    }

    /// The log search covers the logs of every verified root, not only the current one.
    func testLogsOfEveryVerifiedRoot() throws {
        let w = World()
        let r1 = try RootMetadata.parse(w.rootValue()).get()
        var w2 = w
        w2.log = TestLog()
        let r2 = try RootMetadata.parse(w2.rootValue(version: 2)).get()
        let onlyNew = ChannelConfig(logs: [LogEndpoint(origin: w2.log.origin, point: w2.log.key.point, url: "https://new.example")])
        XCTAssertThrowsError(try LogScan.fetchers(.configured(onlyNew), roots: [r1, r2]))
        let both = ChannelConfig(logs: onlyNew.logs + [LogEndpoint(origin: w.log.origin, point: w.log.key.point, url: "https://old.example")])
        XCTAssertEqual(try LogScan.fetchers(.configured(both), roots: [r1, r2]).map(\.name).sorted(),
                       ["https://new.example", "https://old.example"])
    }

    func testRekorV1EndpointAndReview() throws {
        let f = try LedgerFixture(), host = "rekor.sigstore.dev"
        let pub = f.w.log.json["public"]!
        let pin: JSONValue = .object(["rekorV1": .string(host), "public": pub])
        let payload = f.w.rootValue(logs: [pin])
        let root = try RootMetadata.parse(payload).get()
        let home = SignerHome(directory: f.dir.appendingPathComponent("home"))
        _ = try home.pinRoot(channel: "production", payload: canon(payload), replace: false, devOrStaging: false)
        let cfg = try home.config(channel: "production")
        XCTAssertEqual(try LogScan.fetchers(.configured(cfg), roots: [root, root]).map(\.name), ["https://" + host])
        var state = ShipsideSignerState()
        state.recordRoots([root])
        XCTAssertEqual(ShipsideSignerState.parse(state.json)?.rootLogs, [LogEndpointKey(origin: host, point: f.w.log.key.point)])
        // An exact pin for the same endpoint and key still represents a different trust decision.
        let exact = try RootMetadata.parse(f.w.rootValue(logs: [.object(["origin": .string(host), "public": pub])])).get()
        XCTAssertTrue(MetadataDiff.show(root: root).contains { $0.contains("log rekorV1 " + host) })
        XCTAssertTrue(MetadataDiff.root(old: exact, new: root).contains { $0.hasPrefix("+ log rekorV1 " + host) })
    }

    /// The signer's home comes from the user database, not the environment.
    func testHomeIgnoresTheEnvironment() {
        let pw = String(cString: getpwuid(getuid())!.pointee.pw_dir!)
        setenv("CFFIXED_USER_HOME", "/tmp/planted", 1)
        setenv("HOME", "/tmp/planted", 1)
        defer {
            unsetenv("CFFIXED_USER_HOME")
            setenv("HOME", pw, 1)
        }
        XCTAssertEqual(userHomeDirectory().path, pw)
        XCTAssertEqual(SignerHome.default.directory.path, pw + "/.shipside-signer")
        XCTAssertTrue(relocatingEnvironmentVariables.contains("CFFIXED_USER_HOME"))
    }
}

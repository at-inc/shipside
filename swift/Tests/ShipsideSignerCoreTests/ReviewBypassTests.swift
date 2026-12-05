import Foundation
import XCTest
import ShipsideSignerCore
import ShipsideTestSupport
import ShipsideVerify

/// Regression tests for the bypasses an independent review reproduced (FORMAT §8.1, §8.2 step 2, §8.3.1).
final class ReviewBypassTests: XCTestCase {
    /// Root v2 rotated out key C. An attacker holding C (revoked) and B (current) forges targets v2
    /// (delegating cave to their key K) that meets only root v1's targets role, and puts it in the
    /// ledger. Honest A is asked to sign targets v3.
    func testForgedPreviousUnderOldRootIsRefused() async throws {
        let f = try LedgerFixture()
        let (a, b, c) = (f.w.rootKeys[0], f.w.rootKeys[1], f.w.rootKeys[2])
        try f.writeTargets(version: 1)
        var w2 = f.w
        let d = TestKey()
        w2.rootKeys = [a, b, d]
        let root2 = f.w.envelope(type: PayloadType.tuf, payload: canon(w2.rootValue(version: 2)), signers: [a, b, d], rekorSigner: a)
        try f.write("trust/root/2.json", canon(root2))
        let k = TestKey()
        let evilKeys = [k, f.w.releaseKeys[1], f.w.releaseKeys[2]]
        let forged = f.w.envelope(type: PayloadType.tuf, payload: canon(f.targetsValue(version: 2, releaseKeys: evilKeys)),
                                  signers: [b, c], rekorSigner: c)
        try f.write("trust/targets/2.json", canon(forged))
        try f.write("trust/targets/3.payload.json", canon(f.targetsValue(version: 3, releaseKeys: evilKeys)))
        let r = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "targets", version: 3, trustedRoot: f.pinnedRoot,
                                                           state: .floors(root: 2, targets: 2), channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertFalse(r.passed, "forged targets v2 under a revoked key must not be accepted as N-1")
        XCTAssertTrue(r.failures.joined().contains("only under root v1"), r.failures.joined())
        // A signer whose state recorded a different (genuine) targets v2 refuses the ledger's one outright.
        let genuine = String(repeating: "7", count: 64)
        let r2 = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "targets", version: 3, trustedRoot: f.pinnedRoot,
                                                            state: ShipsideSignerState(targets: [2: genuine]), channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertFalse(r2.passed)
        XCTAssertTrue(r2.failures.joined().contains("E_STATE_MISMATCH"), r2.failures.joined())
    }

    /// B (honest) and C (compromised) signed cave/17 (a fix). The operator moves its bundle to
    /// releases/cave/production/999/ and asks A to sign cave/18 linked to cave/16.
    func testRelocatedReleaseIsRefused() async throws {
        let f = try LedgerFixture()
        let t = try f.writeTargets(version: 1)
        let k = f.w.releaseKeys
        let id16 = try f.publish(sequence: 16, commit: f.commit("1"), targetsEnvelope: t, signers: [k[0], k[1]])
        let id17 = try f.publish(sequence: 17, commit: f.commit("3"), previousCommit: f.commit("1"), predecessors: [id16],
                                 targetsEnvelope: t, signers: [k[1], k[2]])
        let fm = FileManager.default
        try fm.createDirectory(at: f.dir.appendingPathComponent("releases/cave/production/999"), withIntermediateDirectories: true)
        try fm.moveItem(at: f.dir.appendingPathComponent("releases/cave/production/17/bundle.json"),
                        to: f.dir.appendingPathComponent("releases/cave/production/999/bundle.json"))
        try fm.removeItem(at: f.dir.appendingPathComponent("releases/cave/production/17"))
        try f.logEntry(digest: Hex.decode(id16)!, key: k[0])
        try f.logEntry(digest: Hex.decode(id17)!, key: k[1])
        try f.draft(sequence: 18, commit: f.commit("2"), previousCommit: f.commit("1"), predecessors: [id16])
        let r = await reviewRelease(f.request(sequence: 18), services: f.services())
        XCTAssertFalse(r.passed, "release 17 relocated to 999 must not explain its log entry")
        XCTAssertTrue(r.codes.contains("E_MISPLACED"), r.failures.joined())
        // Moved to a non-numeric directory instead: refused too (every directory is listed).
        try fm.createDirectory(at: f.dir.appendingPathComponent("releases/cave/production/hidden"), withIntermediateDirectories: true)
        try fm.moveItem(at: f.dir.appendingPathComponent("releases/cave/production/999/bundle.json"),
                        to: f.dir.appendingPathComponent("releases/cave/production/hidden/bundle.json"))
        let r2 = await reviewRelease(f.request(sequence: 18), services: f.services())
        XCTAssertTrue(r2.codes.contains("E_MISPLACED"), r2.failures.joined())
        // Deleted: the log entry is unexplained.
        try fm.removeItem(at: f.dir.appendingPathComponent("releases/cave/production/hidden"))
        let r3 = await reviewRelease(f.request(sequence: 18), services: f.services())
        XCTAssertTrue(r3.codes.contains("E_UNEXPLAINED"), r3.failures.joined())
        // At its own path, it is the newest release: 18 must link to it.
        _ = try f.publish(sequence: 17, commit: f.commit("3"), previousCommit: f.commit("1"), predecessors: [id16],
                          targetsEnvelope: t, signers: [k[1], k[2]])
        let r4 = await reviewRelease(f.request(sequence: 18), services: f.services())
        XCTAssertEqual(r4.newest?.sequence, 17)
        XCTAssertTrue(r4.failures.joined().contains("do not contain the newest release \(id17)"), r4.failures.joined())
    }

    /// A ledger envelope whose version the state records with another digest is refused.
    func testRecordedDigestsAreEnforced() async throws {
        let f = try LedgerFixture()
        let t = try f.writeTargets(version: 1)
        let id16 = try f.publish(sequence: 16, commit: f.commit("1"), targetsEnvelope: t)
        try f.draft(sequence: 17, commit: f.commit("2"), previousCommit: f.commit("1"), predecessors: [id16])
        let ok = await reviewRelease(f.request(), services: f.services())
        XCTAssertTrue(ok.passed, ok.failures.joined(separator: "\n"))
        let state = ok.updatedState(ShipsideSignerState())
        let again = await reviewRelease(f.request(state: state), services: f.services())
        XCTAssertTrue(again.passed, again.failures.joined(separator: "\n"))
        // The operator replaces targets v1 by another document with the same version.
        try f.writeTargets(version: 1, releaseKeys: [TestKey(), TestKey(), TestKey()])
        let r = await reviewRelease(f.request(state: state), services: f.services())
        XCTAssertFalse(r.passed)
        XCTAssertTrue(r.codes.contains("E_STATE_MISMATCH"), r.failures.joined())
        // A different pinned root than the one recorded at v1 is refused too.
        var other = state
        other.roots[1] = String(repeating: "0", count: 64)
        let r2 = await reviewRelease(f.request(state: other), services: f.services())
        XCTAssertTrue(r2.codes.contains("E_STATE_MISMATCH"), r2.failures.joined())
    }

    func testVersionOneStateIsMigrated() throws {
        let old: JSONValue = .object(["rootVersion": .integer(3), "targetsVersion": .integer(7),
                                      "releases": .object(["cave": .object(["sequence": .integer(5), "releaseId": .string(String(repeating: "a", count: 64))])])])
        let s = try XCTUnwrap(ShipsideSignerState.parse(old))
        XCTAssertEqual(s.rootVersion, 3)
        XCTAssertEqual(s.targetsVersion, 7)
        XCTAssertTrue(s.roots.isEmpty && s.targets.isEmpty)
        XCTAssertEqual(s.releases["cave"]?.sequence, 5)
        // Round trip in the new format keeps the floors.
        XCTAssertEqual(ShipsideSignerState.parse(s.json), s)
        XCTAssertNil(ShipsideSignerState.parse(.object(["format": .integer(9), "releases": .object([:])])))
    }

    func testOverridesOnlyForDevChannels() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("shipside-home-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let home = SignerHome(directory: dir)
        let w = World()
        _ = try home.pinRoot(channel: "production", payload: canon(w.rootValue()), replace: false, devOrStaging: false)
        XCTAssertFalse(try home.config(channel: "production").devOrStaging)
        XCTAssertThrowsError(try home.pinRoot(channel: "production", payload: canon(w.rootValue()), replace: true, devOrStaging: true))
        _ = try home.pinRoot(channel: "staging", payload: canon(World().rootValue(channel: "staging")), replace: false, devOrStaging: true)
        XCTAssertTrue(try home.config(channel: "staging").devOrStaging)
        // Log endpoints are set by origin; the key comes from the pinned root.
        try home.setLog(channel: "production", origin: w.log.origin, url: "https://rekor.example")
        XCTAssertEqual(try home.config(channel: "production").endpoint(for: w.log.log), "https://rekor.example")
        XCTAssertThrowsError(try home.setLog(channel: "production", origin: "unknown - 1", url: "https://x"))
        XCTAssertThrowsError(try home.setLog(channel: "production", origin: w.log.origin, url: "http://rekor.example"))
    }
}

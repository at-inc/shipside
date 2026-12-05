import Foundation
import XCTest
import ShipsideSignerCore
import ShipsideTestSupport
import ShipsideVerify

/// Regression tests for the third independent review.
final class ReviewBypass2Tests: XCTestCase {
    func rootDigest(_ payload: [UInt8]) -> String {
        Hex.encode(ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.tuf, payload: payload))
    }

    /// A signer co-signs root v2 (rotating out c). The ledger then withholds root v2, and targets v2
    /// forged by b (current) + c (revoked) is offered as N-1 under a "current" root v1.
    func testWithheldRootIsRefused() async throws {
        let f = try LedgerFixture()
        let (a, b, c) = (f.w.rootKeys[0], f.w.rootKeys[1], f.w.rootKeys[2])
        let t1 = try f.writeTargets(version: 1)
        var state = ShipsideSignerState(roots: [1: rootDigest(f.pinnedRoot)], targets: [1: f.digest(t1)])
        var w2 = f.w
        let d = TestKey()
        w2.rootKeys = [a, b, d]
        let root2Payload = canon(w2.rootValue(version: 2))
        try f.write("trust/root/2.payload.json", root2Payload)
        let rr = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "root", version: 2, trustedRoot: f.pinnedRoot,
                                                            state: state, channel: "production", logSource: f.logSource, devChannel: true), now: f.w.now)
        XCTAssertTrue(rr.passed, rr.render())
        state = rr.updatedState(state)  // after signing: root v2 is a pending floor
        XCTAssertEqual(state.pendingRoots, [2: rootDigest(root2Payload)])
        XCTAssertEqual(ShipsideSignerState.parse(state.json), state)
        // Signing the same root v2 again is fine; a different v2 or v3 before v2 is seen is not.
        let again = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "root", version: 2, trustedRoot: f.pinnedRoot,
                                                               state: state, channel: "production", logSource: f.logSource, devChannel: true), now: f.w.now)
        XCTAssertTrue(again.passed, again.render())

        // The ledger withholds root v2; b and c forge targets v2 under root v1.
        try FileManager.default.removeItem(at: f.dir.appendingPathComponent("trust/root/2.payload.json"))
        let k = TestKey()
        let evil = [k, f.w.releaseKeys[1], f.w.releaseKeys[2]]
        let forged = f.w.envelope(type: PayloadType.tuf, payload: canon(f.targetsValue(version: 2, releaseKeys: evil)),
                                  signers: [b, c], rekorSigner: c)
        try f.write("trust/targets/2.json", canon(forged))
        try f.write("trust/targets/3.payload.json", canon(f.targetsValue(version: 3, releaseKeys: evil)))
        let r = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "targets", version: 3, trustedRoot: f.pinnedRoot,
                                                           state: state, channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertFalse(r.passed, r.render())
        XCTAssertTrue(r.codes.contains("E_STALE"), r.failures.joined())

        // A release review stops too.
        try f.draft(sequence: 1, commit: f.commit("2"), previousCommit: "", predecessors: [])
        let rel = await reviewRelease(f.request(sequence: 1, state: state, firstRelease: true), services: f.services())
        XCTAssertTrue(rel.codes.contains("E_STALE"), rel.failures.joined())

        // Root v2 published with a different digest than the one signed: E_STATE_MISMATCH.
        var w3 = f.w
        w3.rootKeys = [a, b, TestKey()]
        let other = f.w.envelope(type: PayloadType.tuf, payload: canon(w3.rootValue(version: 2)),
                                 signers: [a, b] + [w3.rootKeys[2]], rekorSigner: a)
        try f.write("trust/root/2.json", canon(other))
        let r2 = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "targets", version: 3, trustedRoot: f.pinnedRoot,
                                                            state: state, channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertTrue(r2.codes.contains("E_STATE_MISMATCH"), r2.failures.joined())
    }

    /// Without any state, the log reveals the withheld root: an entry under a root key that no
    /// verified envelope explains stops metadata review (FORMAT §8.1).
    func testMetadataReviewSearchesTheLog() async throws {
        let f = try LedgerFixture()
        let (a, b, c) = (f.w.rootKeys[0], f.w.rootKeys[1], f.w.rootKeys[2])
        let t1 = try f.writeTargets(version: 1)
        var w2 = f.w
        w2.rootKeys = [a, b, TestKey()]
        let root2 = canon(w2.rootValue(version: 2))
        try f.logEntry(digest: Hex.decode(f.digest(t1))!, key: a)          // explained: targets v1
        try f.logEntry(digest: Hex.decode(rootDigest(root2))!, key: a)     // root v2, withheld
        let forged = f.w.envelope(type: PayloadType.tuf, payload: canon(f.targetsValue(version: 2)), signers: [b, c], rekorSigner: c)
        try f.write("trust/targets/2.json", canon(forged))
        try f.write("trust/targets/3.payload.json", canon(f.targetsValue(version: 3)))
        let r = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "targets", version: 3, trustedRoot: f.pinnedRoot,
                                                           state: ShipsideSignerState(), channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertFalse(r.passed)
        XCTAssertTrue(r.codes.contains("E_UNEXPLAINED"), r.failures.joined())
        // An unreachable log refuses.
        let r2 = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "targets", version: 3, trustedRoot: f.pinnedRoot,
                                                            state: ShipsideSignerState(), channel: "production",
                                                            logSource: .fetchers([DevlogDirectory(directory: f.dir.appendingPathComponent("none").path)])), now: f.w.now)
        XCTAssertTrue(r2.codes.contains("E_LOG"), r2.failures.joined())
    }

    /// Marking a channel dev needs an empty state; production keys are known for the D9 check.
    func testDevGate() throws {
        let f = try LedgerFixture()
        let home = SignerHome(directory: f.dir.appendingPathComponent("home"))
        let stable = canon(f.w.rootValue(channel: "stable"))
        _ = try home.pinRoot(channel: "stable", payload: stable, replace: false, devOrStaging: false)
        try home.save(ShipsideSignerState(roots: [1: rootDigest(stable)]), channel: "stable")
        XCTAssertThrowsError(try home.pinRoot(channel: "stable", payload: stable, replace: false, devOrStaging: true))
        XCTAssertFalse(try home.config(channel: "stable").devOrStaging)
        // A fresh channel can be marked (the CLI asks for a TTY confirmation first).
        let devWorld = World()
        _ = try home.pinRoot(channel: "staging", payload: canon(devWorld.rootValue(channel: "staging")), replace: false, devOrStaging: true)
        XCTAssertTrue(try home.config(channel: "staging").devOrStaging)
        let prodPoints = try home.nonDevPinnedRootPoints()
        XCTAssertTrue(prodPoints.contains(f.w.rootKeys[0].point))
        XCTAssertFalse(prodPoints.contains(devWorld.rootKeys[0].point))
    }
}

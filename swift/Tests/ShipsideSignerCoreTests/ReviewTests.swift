import Foundation
import XCTest
import ShipsideSignerCore
import ShipsideSigning
import ShipsideTestSupport
import ShipsideVerify

final class ReleaseReviewTests: XCTestCase {
    func standard() throws -> (LedgerFixture, String) {
        let f = try LedgerFixture()
        let t = try f.writeTargets(version: 1)
        let id16 = try f.publish(sequence: 16, commit: f.commit("1"), targetsEnvelope: t)
        try f.draft(sequence: 17, commit: f.commit("2"), previousCommit: f.commit("1"), predecessors: [id16])
        return (f, id16)
    }

    func failures(_ r: ReleaseReview) -> String { r.failures.joined(separator: "\n") }

    func testHappyPath() async throws {
        let (f, id16) = try standard()
        let r = await reviewRelease(f.request(), services: f.services())
        XCTAssertTrue(r.passed, failures(r))
        XCTAssertEqual(r.newest, SignerReleaseRecord(sequence: 16, releaseId: id16))
        XCTAssertNil(r.rebuild)
        let s = r.updatedState(ShipsideSignerState())
        let t1 = try await f.ledger.json("trust/targets/1.json")
        XCTAssertEqual(s.roots, [1: rootPayloadDigestForTests(f.pinnedRoot)])
        XCTAssertEqual(s.targets, [1: f.digest(t1)])
        XCTAssertEqual(s.releases, ["cave": SignerReleaseRecord(sequence: 16, releaseId: id16)])
        XCTAssertEqual(s.rootKeys, Set(f.w.rootKeys.map { Hex.encode($0.point) }))
        XCTAssertEqual(s.rootLogs, [LogEndpointKey(origin: f.w.log.origin, point: f.w.log.key.point)])
        XCTAssertEqual(s.rootVersion, 1)
        XCTAssertEqual(s.targetsVersion, 1)
        XCTAssertTrue(r.render().contains("REVIEW PASSED"))
    }

    func testStaleLedgerIsRefused() async throws {
        let (f, _) = try standard()
        let state = ShipsideSignerState.floors(root: 1, targets: 1,
                                releases: ["cave": SignerReleaseRecord(sequence: 18, releaseId: String(repeating: "9", count: 64))])
        let r = await reviewRelease(f.request(state: state), services: f.services())
        XCTAssertFalse(r.passed)
        XCTAssertTrue(r.codes.contains("E_STALE"), failures(r))
        // A ledger that removed newer targets than the signer saw is refused too.
        let r2 = await reviewRelease(f.request(state: .floors(root: 1, targets: 2)), services: f.services())
        XCTAssertTrue(failures(r2).contains("E_TARGETS_ROLLBACK"), failures(r2))
    }

    func testPredecessorMustBeTheNewest() async throws {
        let f = try LedgerFixture()
        let t = try f.writeTargets(version: 1)
        let id15 = try f.publish(sequence: 15, commit: f.commit("1"), targetsEnvelope: t)
        let id16 = try f.publish(sequence: 16, commit: f.commit("3"), previousCommit: f.commit("1"), predecessors: [id15], targetsEnvelope: t)
        try f.draft(sequence: 17, commit: f.commit("2"), previousCommit: f.commit("1"), predecessors: [id15])
        let r = await reviewRelease(f.request(), services: f.services())
        XCTAssertFalse(r.passed)
        XCTAssertTrue(failures(r).contains("do not contain the newest release \(id16)"), failures(r))
        XCTAssertTrue(failures(r).contains("previousCommit"), failures(r))
    }

    func testPredecessorUnderOldTrustNeedsTheState() async throws {
        let f = try LedgerFixture()
        let oldTargets = try f.writeTargets(version: 1)
        let id16 = try f.publish(sequence: 16, commit: f.commit("1"), targetsEnvelope: oldTargets)
        // Targets v2 replaces the product role's keys: release 16 no longer verifies under current trust.
        let newKeys = [TestKey(), TestKey(), TestKey()]
        try f.writeTargets(version: 2, releaseKeys: newKeys)
        try f.draft(sequence: 17, commit: f.commit("2"), previousCommit: f.commit("1"), predecessors: [id16])
        let r = await reviewRelease(f.request(), services: f.services())
        XCTAssertFalse(r.passed)
        XCTAssertTrue(failures(r).contains("only under old trust"), failures(r))
        let state = ShipsideSignerState.floors(root: 1, targets: 1, releases: ["cave": SignerReleaseRecord(sequence: 16, releaseId: id16)])
        let r2 = await reviewRelease(f.request(state: state), services: f.services())
        XCTAssertTrue(r2.passed, failures(r2))
    }

    func testFirstReleaseNeedsTheFlag() async throws {
        let f = try LedgerFixture()
        try f.writeTargets(version: 1)
        try f.draft(sequence: 1, commit: f.commit("2"), previousCommit: "", predecessors: [])
        let r = await reviewRelease(f.request(sequence: 1), services: f.services())
        XCTAssertFalse(r.passed)
        XCTAssertTrue(failures(r).contains("--first-release"), failures(r))
        let r2 = await reviewRelease(f.request(sequence: 1, firstRelease: true), services: f.services())
        XCTAssertTrue(r2.passed, failures(r2))
        XCTAssertTrue(r2.warnings.contains { $0.contains("FIRST RELEASE") })
        // An empty predecessors list while a release exists is refused even with the flag.
        let t = try await f.ledger.json("trust/targets/1.json")
        try f.publish(sequence: 1, commit: f.commit("1"), targetsEnvelope: t)
        try FileManager.default.removeItem(atPath: f.path("releases/cave/production/1/statement.json"))
        try f.draft(sequence: 2, commit: f.commit("2"), previousCommit: "", predecessors: [])
        let r3 = await reviewRelease(f.request(sequence: 2, firstRelease: true), services: f.services())
        XCTAssertFalse(r3.passed)
    }

    func testCommitRangeAndRepository() async throws {
        let (f, _) = try standard()
        let r = await reviewRelease(f.request(), services: f.services(compare: "diverged"))
        XCTAssertTrue(failures(r).contains("not \"ahead\""), failures(r))
        var req = f.request()
        req.offline = true
        let r2 = await reviewRelease(req, services: f.services())
        XCTAssertTrue(failures(r2).contains("OFFLINE"), failures(r2))
    }

    func testBuildManifest() async throws {
        for (mutate, expect) in [
            ({ (m: inout [String: JSONValue]) in m["hostedRunner"] = .bool(false) }, "hostedRunner is not true"),
            ({ (m: inout [String: JSONValue]) in m["runner"] = .string("self-hosted") }, "not one of the builder's approved modes"),
            ({ (m: inout [String: JSONValue]) in m["docker"] = .bool(false) }, "not one of the builder's approved modes"),
            ({ (m: inout [String: JSONValue]) in m.removeValue(forKey: "hostedRunner") }, "hostedRunner is not true"),
        ] {
            let f = try LedgerFixture()
            mutate(&f.manifest)
            let t = try f.writeTargets(version: 1)
            let id16 = try f.publish(sequence: 16, commit: f.commit("1"), targetsEnvelope: t)
            try f.draft(sequence: 17, commit: f.commit("2"), previousCommit: f.commit("1"), predecessors: [id16])
            let r = await reviewRelease(f.request(), services: f.services())
            XCTAssertTrue(failures(r).contains(expect), "\(expect): \(failures(r))")
        }
        // Missing from the statement, and bytes that do not match it.
        let (f, id16) = try standard()
        try f.draft(sequence: 17, commit: f.commit("2"), previousCommit: f.commit("1"), predecessors: [id16], withManifest: false)
        let r = await reviewRelease(f.request(), services: f.services())
        XCTAssertTrue(failures(r).contains("lists no build-manifest.json"), failures(r))
        let (g, gid) = try standard()
        try g.draft(sequence: 17, commit: g.commit("2"), previousCommit: g.commit("1"), predecessors: [gid])
        try g.write("releases/cave/production/17/build-manifest.json", Array("{}".utf8))
        let r2 = await reviewRelease(g.request(), services: g.services())
        XCTAssertTrue(failures(r2).contains("does not match the statement"), failures(r2))
    }

    func testDSSEKeyBuilderNeedsAMandatoryRebuild() async throws {
        let f = try LedgerFixture()
        f.builderKind = "dsse-key"
        let t = try f.writeTargets(version: 1)
        let id16 = try f.publish(sequence: 16, commit: f.commit("1"), targetsEnvelope: t)
        try f.draft(sequence: 17, commit: f.commit("2"), previousCommit: f.commit("1"), predecessors: [id16], withManifest: false)
        let r = await reviewRelease(f.request(), services: f.services())
        XCTAssertTrue(failures(r).contains("dsse-key"), failures(r))
    }

    func testStatementReadByteForByte() async throws {
        let (f, id16) = try standard()
        let s = try f.draft(sequence: 17, commit: f.commit("2"), previousCommit: f.commit("1"), predecessors: [id16])
        try f.write("releases/cave/production/17/statement.json", s + [0x0A])
        let r = await reviewRelease(f.request(), services: f.services())
        XCTAssertTrue(failures(r).contains("E_NONCANONICAL"), failures(r))
    }

    /// A mandatory rebuild runs from a fresh clone, with the env mapping, and must match `custom.nitro`.
    func testPlannedRebuildInFreshClone() async throws {
        let src = FileManager.default.temporaryDirectory.appendingPathComponent("shipside-src-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: src) }
        try FileManager.default.createDirectory(at: src, withIntermediateDirectories: true)
        let pcr = String(repeating: "ab", count: 48)
        let script = """
        #!/bin/sh
        set -eu
        mkdir -p out
        [ "$PROFILE" = production ] || exit 3
        printf '{"HashAlgorithm":"Sha384 { ... }","PCR0":"%s","PCR1":"%s","PCR2":"%s"}' "\(pcr.uppercased())" "\(pcr)" "\(pcr)" > out/pcrs.json
        """
        try Data(script.utf8).write(to: src.appendingPathComponent("build.sh"))
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: src.appendingPathComponent("build.sh").path)
        // A hook that would run on checkout if hooks were not disabled.
        func git(_ args: String...) throws -> String {
            let r = try Rebuild.git(["-C", src.path, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"] + args)
            XCTAssertEqual(r.status, 0, args.joined(separator: " "))
            return String(decoding: r.output, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        _ = try git("init", "-q")
        _ = try git("add", "build.sh")
        _ = try git("commit", "-q", "-m", "build")
        let head = try git("rev-parse", "HEAD")

        let f = try LedgerFixture()
        f.products = .object(["cave": .object(["rebuild": .object([
            "channels": .array([.string("production")]), "command": .array([.string("./build.sh")]),
            "env": .object(["PROFILE": .string("channel")]),
            "compare": .object(["kind": .string("nitro-pcrs"), "path": .string("out/pcrs.json")]),
        ])])])
        let t = try f.writeTargets(version: 1)
        let id16 = try f.publish(sequence: 16, commit: f.commit("1"), targetsEnvelope: t)
        let nitro: JSONValue = .object(["nitro": .object(["pcr0": .string(pcr), "pcr1": .string(pcr), "pcr2": .string(pcr)])])
        try f.draft(sequence: 17, commit: head, previousCommit: f.commit("1"), predecessors: [id16], custom: nitro)
        // Production: the release's own build never runs on the signer's account.
        let prod = await reviewRelease(f.request(), services: f.services())
        XCTAssertFalse(prod.passed)
        XCTAssertNil(prod.rebuild)
        XCTAssertTrue(failures(prod).contains("--rebuild-output"), failures(prod))
        var devOnly = prod
        devOnly.rebuild = try RebuildPolicy.from(targets: prod.trust!.targets, product: "cave").get()!
        XCTAssertFalse(runPlannedRebuild(&devOnly, cloneURL: src.path, inherited: ["PATH": "/usr/bin:/bin"]))
        // Dev/staging: in-process is allowed.
        var dev = f.request()
        dev.inProcessRebuildAllowed = true
        var r = await reviewRelease(dev, services: f.services())
        XCTAssertTrue(r.passed, failures(r))
        XCTAssertEqual(r.rebuildSource, "in-process on this account (dev/staging channel)")
        XCTAssertNotNil(r.rebuild)
        XCTAssertTrue(r.rebuildMandatory)
        XCTAssertTrue(runPlannedRebuild(&r, cloneURL: src.path, inherited: ["PATH": "/usr/bin:/bin"]), failures(r))
        XCTAssertTrue(r.passed && r.rebuild == nil, failures(r))

        // Mismatching PCRs refuse.
        let other: JSONValue = .object(["nitro": .object(["pcr0": .string(pcr), "pcr1": .string(pcr), "pcr2": .string(String(repeating: "cd", count: 48))])])
        try f.draft(sequence: 17, commit: head, previousCommit: f.commit("1"), predecessors: [id16], custom: other)
        var r2 = await reviewRelease(dev, services: f.services())
        XCTAssertFalse(runPlannedRebuild(&r2, cloneURL: src.path, inherited: ["PATH": "/usr/bin:/bin"]))
        XCTAssertTrue(failures(r2).contains("PCR2 MISMATCH"), failures(r2))
        // A commit that is not in the repository refuses.
        try f.draft(sequence: 17, commit: f.commit("2"), previousCommit: f.commit("1"), predecessors: [id16], custom: nitro)
        var r3 = await reviewRelease(dev, services: f.services())
        XCTAssertFalse(runPlannedRebuild(&r3, cloneURL: src.path, inherited: ["PATH": "/usr/bin:/bin"]))
    }
}

final class MetadataReviewTests: XCTestCase {
    func testTargetsAgainstVerifiedPrevious() async throws {
        let f = try LedgerFixture()
        try f.writeTargets(version: 1)
        let newKeys = [TestKey(), TestKey(), TestKey()]
        try f.write("trust/targets/2.payload.json", canon(f.targetsValue(version: 2, releaseKeys: newKeys)))
        let r = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "targets", version: 2, trustedRoot: f.pinnedRoot,
                                                     state: ShipsideSignerState(), channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertTrue(r.passed, r.failures.joined(separator: "\n"))
        let text = r.render()
        XCTAssertTrue(text.contains("~ product cave: role cave"), text)
        for k in newKeys { XCTAssertTrue(text.contains("+ delegation key \(k.id)"), text) }
        for k in f.w.releaseKeys { XCTAssertTrue(text.contains("- delegation key \(k.id)"), text) }
        XCTAssertNotNil(r.roleKeyId(for: f.w.rootKeys[0].point))  // targets role of the root
        XCTAssertNil(r.roleKeyId(for: newKeys[0].point))
        XCTAssertEqual(r.updatedState(ShipsideSignerState()).targetsVersion, 1)
        XCTAssertEqual(r.updatedState(ShipsideSignerState()).rootVersion, 1)
    }

    /// Root 1 -> root 2 replaces a lost targets key; targets 1 (signed under root 1) is N-1 for targets 2.
    func testTargetsAfterRootRotationReplacingAKey() async throws {
        let f = try LedgerFixture()
        let t1 = try f.writeTargets(version: 1)  // signed by root keys 0 and 1 under root v1
        var w2 = f.w
        let replacement = TestKey()
        w2.rootKeys = [replacement, f.w.rootKeys[1], f.w.rootKeys[2]]  // key 0 lost, replaced
        let root2 = f.w.envelope(type: PayloadType.tuf, payload: canon(w2.rootValue(version: 2)),
                                 signers: [f.w.rootKeys[1], f.w.rootKeys[2], replacement], rekorSigner: f.w.rootKeys[1])
        try f.write("trust/root/2.json", canon(root2))
        try f.write("trust/targets/2.payload.json", canon(f.targetsValue(version: 2)))
        // Targets v1 meets its threshold only under root v1: without a record of it, refused (§8.3.1).
        let refused = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "targets", version: 2, trustedRoot: f.pinnedRoot,
                                                                 state: ShipsideSignerState(), channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertFalse(refused.passed)
        XCTAssertTrue(refused.failures.joined().contains("only under root v1"), refused.failures.joined())
        // A signer that verified targets v1 before (and recorded its digest) accepts it.
        let state = ShipsideSignerState(targets: [1: f.digest(t1)])
        let r = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "targets", version: 2, trustedRoot: f.pinnedRoot,
                                                     state: state, channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertTrue(r.passed, r.failures.joined(separator: "\n"))
        XCTAssertTrue(r.lines.contains { $0.contains("verified targets v1 under root v1") }, r.render())
        // The new targets is checked against the current root's (v2) targets role.
        XCTAssertTrue(r.requiredRoleName.contains("root v2"))
        XCTAssertNotNil(r.roleKeyId(for: replacement.point))
        XCTAssertNil(r.roleKeyId(for: f.w.rootKeys[0].point))
        XCTAssertEqual(r.updatedState(state).rootVersion, 2)
        XCTAssertEqual(r.updatedState(state).targets, [1: f.digest(t1)])
        // An unverified root 2 (old threshold not met) is never used: targets 1 still verifies under
        // root 1, but trust then ends at root 1 and the replacement key does not count.
        let g = try LedgerFixture()
        try g.writeTargets(version: 1)
        var w3 = g.w
        w3.rootKeys = [replacement, g.w.rootKeys[1], TestKey()]
        let bad = g.w.envelope(type: PayloadType.tuf, payload: canon(w3.rootValue(version: 2)),
                               signers: [g.w.rootKeys[1], replacement, w3.rootKeys[2]], rekorSigner: g.w.rootKeys[1])
        try g.write("trust/root/2.json", canon(bad))
        try g.write("trust/targets/2.payload.json", canon(g.targetsValue(version: 2)))
        let r2 = await reviewMetadata(MetadataReviewRequest(ledger: g.ledger, kind: "targets", version: 2, trustedRoot: g.pinnedRoot,
                                                      state: ShipsideSignerState(), channel: "production", logSource: g.logSource), now: g.w.now)
        XCTAssertFalse(r2.passed)
        XCTAssertTrue(r2.failures.joined().contains("E_ROOT_SIGNATURES"), r2.failures.joined())
    }

    func testUnverifiedPreviousIsRefused() async throws {
        let f = try LedgerFixture()
        try f.writeTargets(version: 1, signers: [f.w.rootKeys[0]])  // below threshold
        try f.write("trust/targets/2.payload.json", canon(f.targetsValue(version: 2)))
        let r = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "targets", version: 2, trustedRoot: f.pinnedRoot,
                                                     state: ShipsideSignerState(), channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertFalse(r.passed)
        XCTAssertTrue(r.failures.joined().contains("does not meet the targets threshold"), r.failures.joined())
        // Missing N-1.
        let g = try LedgerFixture()
        try g.write("trust/targets/3.payload.json", canon(g.targetsValue(version: 3)))
        try g.writeTargets(version: 1)
        let r2 = await reviewMetadata(MetadataReviewRequest(ledger: g.ledger, kind: "targets", version: 3, trustedRoot: g.pinnedRoot,
                                                      state: ShipsideSignerState(), channel: "production", logSource: g.logSource), now: g.w.now)
        XCTAssertFalse(r2.passed)
    }

    func testDuplicateDelegationIsRefusedAsSchema() async throws {
        let f = try LedgerFixture()
        try f.writeTargets(version: 1)
        let k = f.w.releaseKeys
        let role = { (name: String) -> JSONValue in
            .object(["name": .string(name), "keyids": .array([.string(k[0].id)]), "threshold": .integer(1),
                     "paths": .array([.string("cave")]), "terminating": .bool(true)])
        }
        try f.write("trust/targets/2.payload.json", canon(f.targetsValue(version: 2, roles: .array([role("cave"), role("cave")]))))
        let r = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "targets", version: 2, trustedRoot: f.pinnedRoot,
                                                     state: ShipsideSignerState(), channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertTrue(r.failures.joined().contains("E_SCHEMA"), r.failures.joined())
        try f.write("trust/targets/2.payload.json", canon(f.targetsValue(version: 2, roles: .array([role("cave"), role("other")]))))
        let r2 = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "targets", version: 2, trustedRoot: f.pinnedRoot,
                                                      state: ShipsideSignerState(), channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertTrue(r2.failures.joined().contains("E_SCHEMA"), r2.failures.joined())
    }

    func testRootRotationNeedsAnOldRootKey() async throws {
        let f = try LedgerFixture()
        var w2 = f.w
        w2.rootKeys = [f.w.rootKeys[1], f.w.rootKeys[2], TestKey()]
        try f.write("trust/root/2.payload.json", canon(w2.rootValue(version: 2)))
        let r = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "root", version: 2, trustedRoot: f.pinnedRoot,
                                                     state: ShipsideSignerState(), channel: "production", logSource: f.logSource, devChannel: true), now: f.w.now)
        XCTAssertTrue(r.passed, r.failures.joined(separator: "\n"))
        XCTAssertNotNil(r.roleKeyId(for: f.w.rootKeys[0].point))  // in the old root role
        XCTAssertNil(r.roleKeyId(for: w2.rootKeys[2].point))       // only in the new one: refused
        XCTAssertTrue(r.render().contains("+ root key \(w2.rootKeys[2].id)"))
        XCTAssertTrue(r.render().contains("- root key \(f.w.rootKeys[0].id)"))
        // Root v1 only if it is the pinned root.
        try f.write("trust/root/1.payload.json", canon(w2.rootValue(version: 1)))
        let r1 = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "root", version: 1, trustedRoot: f.pinnedRoot,
                                                      state: ShipsideSignerState(), channel: "production", logSource: f.logSource, devChannel: true), now: f.w.now)
        XCTAssertFalse(r1.passed)
        // A signer that already saw root v3 refuses to sign v2.
        let r3 = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "root", version: 2, trustedRoot: f.pinnedRoot,
                                                      state: .floors(root: 3, targets: 0), channel: "production", logSource: f.logSource, devChannel: true), now: f.w.now)
        XCTAssertFalse(r3.passed)
    }
}

final class SignerHomeTests: XCTestCase {
    func testPinnedRootAndState() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("shipside-home-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let home = SignerHome(directory: dir)
        let w = World()
        XCTAssertNil(try home.pinnedRoot(channel: "production"))
        _ = try home.pinRoot(channel: "production", payload: canon(w.rootValue()), replace: false, devOrStaging: false)
        XCTAssertEqual(try home.pinnedRoot(channel: "production"), canon(w.rootValue()))
        XCTAssertThrowsError(try home.pinRoot(channel: "production", payload: canon(World().rootValue()), replace: false, devOrStaging: false))
        XCTAssertThrowsError(try home.pinRoot(channel: "production", payload: Array("{}".utf8), replace: true, devOrStaging: false))
        XCTAssertThrowsError(try home.pinRoot(channel: "production", payload: canon(w.rootValue()), replace: true, devOrStaging: true))
        XCTAssertThrowsError(try home.pinRoot(channel: "../x", payload: canon(w.rootValue()), replace: true, devOrStaging: false))
        let attrs = try FileManager.default.attributesOfItem(atPath: home.pinnedRootPath(channel: "production"))
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)

        var s = try home.state(channel: "production")
        XCTAssertEqual(s, ShipsideSignerState())
        let a = String(repeating: "a", count: 64), b = String(repeating: "b", count: 64), c = String(repeating: "c", count: 64)
        s.record(roots: [1: a, 2: b], targets: [5: c], product: "cave", release: SignerReleaseRecord(sequence: 9, releaseId: a))
        s.record(roots: [2: c], targets: [4: a], product: "cave", release: SignerReleaseRecord(sequence: 8, releaseId: b))
        s.record(roots: [:], targets: [:], product: "cave", release: SignerReleaseRecord(sequence: 9, releaseId: c))
        XCTAssertEqual(s, ShipsideSignerState(roots: [1: a, 2: b], targets: [4: a, 5: c],
                                              releases: ["cave": SignerReleaseRecord(sequence: 9, releaseId: a)]))
        XCTAssertEqual(s.rootConflict(version: 2, digest: c), b)
        XCTAssertNil(s.rootConflict(version: 2, digest: b))
        XCTAssertEqual(s.rootVersion, 2)
        XCTAssertEqual(s.targetsVersion, 5)
        try home.save(s, channel: "production")
        XCTAssertEqual(try home.state(channel: "production"), s)
        XCTAssertEqual(try home.state(channel: "staging"), ShipsideSignerState())
        try Data("garbage".utf8).write(to: URL(fileURLWithPath: home.statePath(channel: "production")))
        XCTAssertThrowsError(try home.state(channel: "production"))
    }
}

final class LogScanTests: XCTestCase {
    func setup() throws -> (LedgerFixture, String, JSONValue) {
        let f = try LedgerFixture()
        let t = try f.writeTargets(version: 1)
        let id16 = try f.publish(sequence: 16, commit: f.commit("1"), targetsEnvelope: t)
        try f.draft(sequence: 17, commit: f.commit("2"), previousCommit: f.commit("1"), predecessors: [id16])
        return (f, id16, t)
    }

    func testExplainedEntriesPass() async throws {
        let (f, id16, t) = try setup()
        let k = f.w.releaseKeys
        try f.logEntry(digest: Hex.decode(id16)!, key: k[0])
        try f.logEntry(digest: Hex.decode(id16)!, key: k[1])
        // A role key that also signed the targets envelope is explained by it.
        let targetsId = try Envelope.open(t, expectedType: PayloadType.tuf).get().signingDigestBytes
        try f.logEntry(digest: targetsId, key: k[2])
        // An entry for the release under review is explained too.
        let draftId = await reviewRelease(f.request(), services: f.services()).digest
        try f.logEntry(digest: draftId, key: k[0])
        // Unrelated keys are not searched.
        try f.logEntry(digest: [UInt8](repeating: 7, count: 32), key: TestKey())
        let r = await reviewRelease(f.request(), services: f.services())
        XCTAssertTrue(r.passed, r.failures.joined(separator: "\n"))
        XCTAssertTrue(r.lines.contains { $0.contains("log: 4 entries under 3 cave role keys") }, r.render())
    }

    /// The honest co-signer and a compromised key signed release 17' and hid it from the ledger.
    func testHiddenReleaseIsUnexplained() async throws {
        let (f, _, _) = try setup()
        try f.logEntry(digest: [UInt8](repeating: 9, count: 32), key: f.w.releaseKeys[1])
        let r = await reviewRelease(f.request(), services: f.services())
        XCTAssertFalse(r.passed)
        XCTAssertTrue(r.codes.contains("E_UNEXPLAINED"), r.failures.joined())
        XCTAssertNil(r.newest)  // the review stopped before choosing the newest release
    }

    func testKeysOfEveryVerifiedTargetsVersionAreSearched() async throws {
        let (f, _, _) = try setup()
        let oldKey = f.w.releaseKeys[0]
        try f.writeTargets(version: 2, releaseKeys: [f.w.releaseKeys[1], f.w.releaseKeys[2], TestKey()])
        try f.logEntry(digest: [UInt8](repeating: 5, count: 32), key: oldKey)  // removed from the role in v2
        let r = await reviewRelease(f.request(), services: f.services())
        XCTAssertTrue(r.codes.contains("E_UNEXPLAINED"), r.failures.joined())
    }

    func testForgedEntriesAndUnreachableLogs() async throws {
        let (f, _, _) = try setup()
        // An entry whose signature is not by the key it names is not an entry under that key.
        let k = f.w.releaseKeys[0]
        let digest = [UInt8](repeating: 3, count: 32)
        let wrongSig = ShipsideCrypto.encodeDERSignature(raw: Array(try TestKey().priv.signature(for: RawSHA256Digest(digest)!).rawRepresentation))
        let body = canon(RekorProof.hashedRekordBody(digest: digest, derSignature: wrongSig, point: k.point))
        try FileManager.default.createDirectory(at: f.devlogDir, withIntermediateDirectories: true)
        try Data(canon(.object(["body": .string(Base64.encode(body))])) + [0x0A]).write(to: f.devlogDir.appendingPathComponent("entries.jsonl"))
        let r = await reviewRelease(f.request(), services: f.services())
        XCTAssertTrue(r.passed, r.failures.joined(separator: "\n"))
        // No log: refuse.
        var req = f.request()
        req.logSource = .fetchers([DevlogDirectory(directory: f.dir.appendingPathComponent("missing").path)])
        let r2 = await reviewRelease(req, services: f.services())
        XCTAssertFalse(r2.passed)
        XCTAssertTrue(r2.codes.contains("E_LOG"))
        // A trusted log without a configured endpoint: refuse.
        req.logSource = .configured(ChannelConfig())
        let r3 = await reviewRelease(req, services: f.services())
        XCTAssertFalse(r3.passed)
        XCTAssertTrue(r3.codes.contains("E_LOG"), r3.failures.joined())
        XCTAssertTrue(r3.failures.joined().contains("no endpoint configured"), r3.failures.joined())
        // Endpoints are keyed by origin and key: the same origin with another key does not match.
        let log = f.w.log.log
        XCTAssertNotNil(ChannelConfig(logs: [LogEndpoint(origin: log.origin, point: log.point, url: "https://x")]).endpoint(for: log))
        XCTAssertNil(ChannelConfig(logs: [LogEndpoint(origin: log.origin, point: TestKey().point, url: "https://x")]).endpoint(for: log))
        XCTAssertEqual(ChannelConfig.defaultURL(origin: "rekor.sigstore.dev - 1193050959916656506"), "https://rekor.sigstore.dev")
        XCTAssertNil(ChannelConfig.defaultURL(origin: "shipside-dev-log - 0"))
    }
}

func rootPayloadDigestForTests(_ payload: [UInt8]) -> String {
    Hex.encode(ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.tuf, payload: payload))
}

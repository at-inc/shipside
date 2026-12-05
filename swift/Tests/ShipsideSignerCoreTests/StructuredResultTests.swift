import Foundation
import XCTest
import ShipsideSignerCore
import ShipsideTestSupport
import ShipsideVerify

/// The structured results an app can show without displaying any text built from outside data.
final class StructuredResultTests: XCTestCase {
    struct FailingProvenance: ProvenanceChecking {
        func verify(bundle: Data, artifactSHA256: [UInt8], builder: BuilderEntry, sourceRepository: String,
                    sourceCommit: String, logs: [TransparencyLog], buildManifest: Data?) throws -> ProvenanceSummary {
            throw ProvenanceCheckError(code: "P_SUBJECT", detail: "subject digest differs")
        }
    }

    func testPassingReviewIsStructured() async throws {
        let f = try LedgerFixture()
        let t = try f.writeTargets(version: 1)
        let id16 = try f.publish(sequence: 16, commit: f.commit("1"), targetsEnvelope: t)
        try f.draft(sequence: 17, commit: f.commit("2"), previousCommit: f.commit("1"), predecessors: [id16])
        let r = await reviewRelease(f.request(), services: f.services())
        XCTAssertTrue(r.passed, r.failures.joined(separator: "\n"))
        XCTAssertTrue(r.failureCodes.isEmpty)
        XCTAssertEqual(Set(r.provenance.keys), ["cave.eif", "build-manifest.json"])
        XCTAssertEqual(r.provenance["cave.eif"]?.manifestHostedRunner, true)
        XCTAssertEqual(r.newestStatement?.sequence, 16)
        XCTAssertEqual(r.newestStatement?.source.commit, f.commit("1"))
        XCTAssertEqual(r.newestAcceptance, .currentTrust)
        XCTAssertEqual(r.compareStatus, "ahead")
    }

    func testEveryFailureHasAFixedCode() async throws {
        let f = try LedgerFixture()
        let t = try f.writeTargets(version: 1)
        let id16 = try f.publish(sequence: 16, commit: f.commit("1"), targetsEnvelope: t)
        try f.draft(sequence: 17, commit: f.commit("2"), previousCommit: f.commit("9"), predecessors: [id16])
        var req = f.request()
        req.expectedReleaseId = String(repeating: "0", count: 64)
        let services = ReviewServices(now: { f.w.now }, compare: LedgerFixture.FakeCompare(status: "weird\u{202E}"),
                                      provenance: FailingProvenance())
        let r = await reviewRelease(req, services: services)
        XCTAssertFalse(r.passed)
        XCTAssertEqual(r.failureCodes.count, r.failures.count)
        XCTAssertEqual(r.failureDetails.count, r.failures.count)
        let known = Set(ReviewCode.allCases.map(\.rawValue))
        XCTAssertTrue(r.failureCodes.allSatisfy(known.contains), "\(r.failureCodes)")
        XCTAssertTrue(r.codes.isSuperset(of: ["E_RELEASE_ID", "E_PREDECESSOR_LINK", "E_RANGE", "E_PROVENANCE"]), "\(r.codes)")
        XCTAssertEqual(r.provenanceFailures["cave.eif"], "P_SUBJECT")
        XCTAssertTrue(r.provenance.isEmpty)
        XCTAssertEqual(r.compareStatus, "unknown")
        // Current-trust failures carry the verifier code.
        let g = try LedgerFixture()
        try g.writeTargets(version: 1, signers: [g.w.rootKeys[0]])
        try g.draft(sequence: 1, commit: g.commit("2"), previousCommit: "", predecessors: [])
        let r2 = await reviewRelease(g.request(sequence: 1, firstRelease: true), services: g.services())
        XCTAssertEqual(r2.failureCodes, ["E_TRUST"])
        XCTAssertEqual(r2.failureDetails, ["E_TARGETS_SIGNATURES"])
    }
}

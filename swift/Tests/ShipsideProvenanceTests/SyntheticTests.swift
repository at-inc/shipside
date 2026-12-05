import Foundation
import ShipsideVerify
import XCTest
@testable import ShipsideProvenance

/// Synthetic fixtures (Fixtures/synthetic/generate.py): a test Fulcio CA and TSA standing in
/// for GitHub's Sigstore instance, so the full github-actions RFC 3161 path runs end to end,
/// and a dsse-key builder with a one-leaf test log.
final class SyntheticTests: XCTestCase {
    struct Values: Decodable {
        struct DSSE: Decodable { let id, image, point: String }
        struct Log: Decodable { let origin, point: String }
        let workflow, workflowCommit, repository, sourceCommit, artifactSHA256: String
        let dsseBuilder: DSSE
        let log: Log
    }

    static func synthetic(_ name: String) -> Data { Fixture.data("synthetic/" + name) }
    static let values = try! JSONDecoder().decode(Values.self, from: synthetic("values.json"))
    static let trust = try! SigstoreTrust(instance: "github", trustedRootJSON: synthetic("trusted_root.json"))

    var v: Values { Self.values }

    func builder(commit: String? = nil, modes: [(String, Bool)] = [("ubuntu-24.04-arm", false)]) -> Data {
        Fixture.githubBuilder(workflow: v.workflow, commit: commit ?? v.workflowCommit, sigstore: "github", modes: modes)
    }

    func verify(_ file: String, builder: Data? = nil, commit: String? = nil, artifact: String? = nil,
                trust: SigstoreTrust? = nil, manifest: String? = "manifest-ok.json") throws -> ProvenanceReport {
        try Provenance.verify(bundle: Self.synthetic(file), artifactSHA256: Hex.decode(artifact ?? v.artifactSHA256)!,
                              builderEntry: builder ?? self.builder(), sourceRepository: v.repository,
                              sourceCommit: commit ?? v.sourceCommit, trust: trust ?? Self.trust,
                              shipsideLogs: nil, buildManifest: manifest.map(Self.synthetic))
    }

    func testRFC3161PathVerifies() throws {
        let r = try verify("github-ok.sigstore.json")
        XCTAssertEqual(r.signerDigest, v.workflowCommit)
        XCTAssertEqual(r.sourceRepository, v.repository)
        XCTAssertEqual(r.sourceCommit, v.sourceCommit)
        XCTAssertEqual(r.transparency, "rfc3161 test.invalid")
        XCTAssertTrue(abs(r.signedAt.timeIntervalSinceNow) < 10 * 365 * 86400)
        XCTAssertEqual(r.runner, "ubuntu-24.04-arm")
        XCTAssertEqual(r.docker, false)
        XCTAssertEqual(r.hostedRunner, true)
        XCTAssertEqual(r.buildManifest?.inputsSha256, String(repeating: "4", count: 64))
    }

    func testManifestInSeparateBundleOfTheSetIsRefused() {
        // Same certificate identity, separate attestation: could be another build of the same run.
        assertCode(ProvenanceCode.manifest) { try verify("github-set.sigstore.jsonl") }
    }

    func testBundleSetWithManifestInTheArtifactsAttestation() throws {
        let r = try verify("github-set-together.sigstore.jsonl")
        XCTAssertEqual(r.runner, "ubuntu-24.04-arm")
    }

    func testManifestFromAnotherRunIsRefused() {
        assertCode(ProvenanceCode.manifest) { try verify("github-set-other-run.sigstore.jsonl") }
    }

    func testManifestDigestUnderAnotherNameIsRefused() {
        // A declared output whose bytes equal the manifest is not the manifest.
        assertCode(ProvenanceCode.manifest) { try verify("github-manifest-misnamed.sigstore.json") }
    }

    func testTwoManifestSubjectsAreRefused() {
        assertCode(ProvenanceCode.manifest) { try verify("github-manifest-twice.sigstore.json") }
        assertCode(ProvenanceCode.manifest) { try verify("github-manifest-twice.sigstore.json", manifest: "manifest-docker.json") }
    }

    func testManifestMissing() {
        assertCode(ProvenanceCode.manifest) { try verify("github-ok.sigstore.json", manifest: nil) }
    }

    func testManifestNotAttested() {
        // manifest-docker.json is not a subject of github-ok.
        assertCode(ProvenanceCode.manifest) { try verify("github-ok.sigstore.json", manifest: "manifest-docker.json") }
    }

    func testManifestModeNotApproved() {
        assertCode(ProvenanceCode.manifest) { try verify("github-docker-mode.sigstore.json", manifest: "manifest-docker.json") }
        // Approving the docker mode makes the same bundle acceptable.
        XCTAssertNoThrow(try verify("github-docker-mode.sigstore.json",
                                    builder: builder(modes: [("ubuntu-24.04-arm", false), ("ubuntu-24.04-arm", true)]),
                                    manifest: "manifest-docker.json"))
        // A runner label that is not listed.
        assertCode(ProvenanceCode.manifest) { try verify("github-ok.sigstore.json", builder: builder(modes: [("ubuntu-24.04", false)])) }
    }

    func testManifestNotHostedRunner() {
        assertCode(ProvenanceCode.manifest) { try verify("github-unhosted.sigstore.json", manifest: "manifest-unhosted.json") }
    }

    func testTSACertificateNeedsCriticalTimeStampingEKU() throws {
        let soft = try SigstoreTrust(instance: "github", trustedRootJSON: Self.synthetic("trusted_root_noncritical_tsa.json"))
        assertCode(ProvenanceCode.timestamp) { try verify("github-ok.sigstore.json", trust: soft) }
    }

    func testExpiredCertificate() {
        assertCode(ProvenanceCode.time) { try verify("github-expired.sigstore.json") }
    }

    func testWrongIssuerInCertificate() {
        assertCode(ProvenanceCode.issuer) { try verify("github-wrong-issuer.sigstore.json") }
    }

    func testRogueCA() {
        assertCode(ProvenanceCode.chain) { try verify("github-rogue-ca.sigstore.json") }
    }

    func testUnpinnedTSA() {
        assertCode(ProvenanceCode.timestamp) { try verify("github-other-tsa.sigstore.json") }
    }

    func testRealGitHubRootsDoNotTrustSyntheticCA() {
        assertCode(ProvenanceCode.timestamp) { try verify("github-ok.sigstore.json", trust: .github) }
    }

    func testWrongWorkflowCommit() {
        assertCode(ProvenanceCode.workflowCommit) { try verify("github-ok.sigstore.json", builder: builder(commit: String(repeating: "c", count: 40))) }
    }

    func testWrongSourceCommit() {
        assertCode(ProvenanceCode.sourceCommit) { try verify("github-ok.sigstore.json", commit: String(repeating: "d", count: 40)) }
    }

    func testWrongSubject() {
        assertCode(ProvenanceCode.subject) { try verify("github-ok.sigstore.json", artifact: String(repeating: "e", count: 64)) }
    }

    func testMissingTimestamp() {
        let stripped = Fixture.edited(Self.synthetic("github-ok.sigstore.json")) { b in
            var vm = b["verificationMaterial"] as! [String: Any]
            vm["timestampVerificationData"] = ["rfc3161Timestamps": []]
            b["verificationMaterial"] = vm
        }
        assertCode(ProvenanceCode.timestamp) {
            try Provenance.verify(bundle: stripped, artifactSHA256: Hex.decode(v.artifactSHA256)!, builderEntry: builder(),
                                  sourceRepository: v.repository, sourceCommit: v.sourceCommit, trust: Self.trust)
        }
    }

    // MARK: dsse-key

    func dsseBuilder(threshold: UInt64 = 1, image: String? = nil) -> Data {
        let img = image ?? v.dsseBuilder.image
        let value: JSONValue = .object([
            "id": .string("dsse:test-builder@" + img),
            "kind": .string("dsse-key"),
            "products": .array([.string("app")]),
            "dsse": .object([
                "image": .string(img),
                "keys": .array([.string(v.dsseBuilder.point)]),
                "threshold": .integer(threshold),
            ]),
        ])
        return Data(ShipsideJSON.canonical(value))
    }

    var logs: [TransparencyLog] { [TransparencyLog(origin: v.log.origin, point: Hex.decode(v.log.point)!)] }

    func verifyDSSE(builder: Data? = nil, commit: String? = nil, artifact: String? = nil,
                    logs: [TransparencyLog]? = nil, bundle: Data? = nil) throws -> ProvenanceReport {
        try Provenance.verify(bundle: bundle ?? Self.synthetic("dsse-key.json"), artifactSHA256: Hex.decode(artifact ?? v.artifactSHA256)!,
                              builderEntry: builder ?? dsseBuilder(), sourceRepository: v.repository,
                              sourceCommit: commit ?? v.sourceCommit, trust: .publicGood, shipsideLogs: logs ?? self.logs)
    }

    func testDSSEKeyVerifies() throws {
        let r = try verifyDSSE()
        XCTAssertEqual(r.builderId, v.dsseBuilder.id)
        XCTAssertEqual(r.signerDigest, v.dsseBuilder.image)
        XCTAssertEqual(r.transparency, "rekor logIndex 7")
        XCTAssertEqual(r.signedAt, try rfc3339("2026-11-01T12:00:00Z"))
        XCTAssertNil(r.buildManifest)
    }

    func testDSSEKeyNeedsLogs() {
        assertCode(ProvenanceCode.trust) {
            try Provenance.verify(bundle: Self.synthetic("dsse-key.json"), artifactSHA256: Hex.decode(v.artifactSHA256)!,
                                  builderEntry: dsseBuilder(), sourceRepository: v.repository,
                                  sourceCommit: v.sourceCommit, trust: .publicGood)
        }
    }

    func testDSSEKeyThresholdNotMet() {
        // Threshold 2 is out of range with one key: the builder entry itself is refused.
        assertCode(ProvenanceCode.builder) { try verifyDSSE(builder: dsseBuilder(threshold: 2)) }
    }

    func testDSSEKeyOtherBuilderId() {
        assertCode(ProvenanceCode.statement) { try verifyDSSE(builder: dsseBuilder(image: String(repeating: "4", count: 64))) }
    }

    func testDSSEKeyRepositoryAndCommitInDifferentEntries() {
        assertCode(ProvenanceCode.sourceCommit) { try verifyDSSE(bundle: Self.synthetic("dsse-key-split-deps.json")) }
    }

    func testDSSEKeyWrongSourceCommit() {
        assertCode(ProvenanceCode.sourceCommit) { try verifyDSSE(commit: String(repeating: "f", count: 40)) }
    }

    func testDSSEKeyWrongSubject() {
        assertCode(ProvenanceCode.subject) { try verifyDSSE(artifact: String(repeating: "0", count: 64)) }
    }

    func testDSSEKeyUnknownLog() {
        let other = [TransparencyLog(origin: "other - 1", point: Hex.decode(v.log.point)!)]
        assertCode(ProvenanceCode.tlog) { try verifyDSSE(logs: other) }
    }

    func testDSSEKeyTamperedSignature() {
        let tampered = Fixture.edited(Self.synthetic("dsse-key.json")) { b in
            var sigs = b["signatures"] as! [[String: Any]]
            var raw = Data(base64Encoded: sigs[0]["sig"] as! String)!
            raw[raw.count - 2] ^= 1
            sigs[0]["sig"] = raw.base64EncodedString()
            b["signatures"] = sigs
        }
        assertCode(ProvenanceCode.signature) { try verifyDSSE(bundle: tampered) }
    }
}

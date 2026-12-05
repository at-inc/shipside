import Foundation
import ShipsideVerify
import XCTest
@testable import ShipsideProvenance

/// Optional local fixture for the full github-actions path on GitHub's Sigstore instance
/// (private repository, RFC 3161 timestamp). Real attestations from private repositories carry
/// repository names, numeric ids and run URLs, so none is committed. Point
/// `SHIPSIDE_GITHUB_INSTANCE_FIXTURES` at a directory holding:
///
/// - `provenance.sigstore.json`: the bundle from a run of the Shipside build workflow;
/// - `build-manifest.json`: its attested build manifest;
/// - `digests.txt`: `sha256sum` output for the built outputs (the binaries are not needed);
/// - `expected.json`: `{"workflow", "workflowCommit", "repository", "sourceCommit", "runner", "docker"}`.
///
/// See Sources/ShipsideProvenance/README.md for how to produce one. Without the variable these
/// tests are skipped.
final class RealGitHubInstanceTests: XCTestCase {
    struct Expected: Decodable {
        let workflow, workflowCommit, repository, sourceCommit, runner: String
        let docker: Bool
    }

    var dir: URL!
    var expected: Expected!
    var bundle: Data!
    var manifest: Data!
    var digests: [String: [UInt8]] = [:]

    override func setUpWithError() throws {
        guard let path = ProcessInfo.processInfo.environment["SHIPSIDE_GITHUB_INSTANCE_FIXTURES"], !path.isEmpty else {
            throw XCTSkip("SHIPSIDE_GITHUB_INSTANCE_FIXTURES is not set: no local GitHub-instance fixture (see the ShipsideProvenance README)")
        }
        dir = URL(fileURLWithPath: path, isDirectory: true)
        expected = try JSONDecoder().decode(Expected.self, from: Data(contentsOf: dir.appendingPathComponent("expected.json")))
        bundle = try Data(contentsOf: dir.appendingPathComponent("provenance.sigstore.json"))
        manifest = try Data(contentsOf: dir.appendingPathComponent("build-manifest.json"))
        for line in String(decoding: try Data(contentsOf: dir.appendingPathComponent("digests.txt")), as: UTF8.self).split(separator: "\n") {
            let parts = line.split(separator: " ", omittingEmptySubsequences: true)
            guard parts.count == 2, let d = Hex.decode(String(parts[0]), count: 32) else { continue }
            digests[String(parts[1])] = d
        }
        XCTAssertFalse(digests.isEmpty, "digests.txt lists no outputs")
    }

    func builder(commit: String? = nil, modes: [(String, Bool)]? = nil) -> Data {
        Fixture.githubBuilder(workflow: expected.workflow, commit: commit ?? expected.workflowCommit, sigstore: "github",
                              modes: modes ?? [(expected.runner, expected.docker)])
    }

    var anyArtifact: [UInt8] { digests[digests.keys.sorted()[0]]! }

    func verify(artifact: [UInt8]? = nil, builder: Data? = nil, sourceRepository: String? = nil, sourceCommit: String? = nil,
                manifest: Data?? = .none, trust: SigstoreTrust = .github) throws -> ProvenanceReport {
        try Provenance.verify(bundle: bundle, artifactSHA256: artifact ?? anyArtifact, builderEntry: builder ?? self.builder(),
                              sourceRepository: sourceRepository ?? expected.repository,
                              sourceCommit: sourceCommit ?? expected.sourceCommit, trust: trust,
                              shipsideLogs: nil, buildManifest: manifest ?? self.manifest)
    }

    func testEveryOutputVerifiesEndToEnd() throws {
        for name in digests.keys.sorted() {
            let r = try verify(artifact: digests[name]!)
            XCTAssertEqual(r.builderId, "github:\(expected.workflow)@\(expected.workflowCommit)")
            XCTAssertTrue(r.signerURI.hasPrefix("https://github.com/\(expected.workflow)@"))
            XCTAssertEqual(r.signerDigest, expected.workflowCommit)
            XCTAssertEqual(r.sourceRepository, expected.repository)
            XCTAssertEqual(r.sourceCommit, expected.sourceCommit)
            XCTAssertEqual(r.runnerEnvironment, "github-hosted")
            XCTAssertTrue(r.transparency.hasPrefix("rfc3161 "), r.transparency)
            XCTAssertEqual(r.runner, expected.runner)
            XCTAssertEqual(r.docker, expected.docker)
            XCTAssertEqual(r.hostedRunner, true)
        }
        // The manifest itself is an attested artifact too.
        XCTAssertEqual(try verify(artifact: sha256(manifest)).hostedRunner, true)
    }

    func testComponentsOfTheRealPath() throws {
        let b = try SigstoreBundle(json: bundle)
        XCTAssertTrue(b.tlogEntries.isEmpty)
        XCTAssertFalse(b.rfc3161Timestamps.isEmpty)
        let ts = try RFC3161.verify(b.rfc3161Timestamps[0], over: b.signature, authorities: SigstoreTrust.github.timestampAuthorities)
        XCTAssertTrue(b.leaf.isValid(at: ts.genTime))
        XCTAssertNotNil(ChainValidator.validate(leaf: b.leaf, authorities: SigstoreTrust.github.fulcio, at: ts.genTime))
        XCTAssertEqual(try b.leaf.fulcioString(OID.fulcioSourceRepositoryDigest), expected.sourceCommit)
        XCTAssertEqual(try b.leaf.fulcioString(OID.fulcioBuildSignerDigest), expected.workflowCommit)
    }

    func testWrongSourceCommit() {
        assertCode(ProvenanceCode.sourceCommit) { try verify(sourceCommit: String(repeating: "0", count: 40)) }
    }

    func testWrongSourceRepository() {
        assertCode(ProvenanceCode.sourceRepository) { try verify(sourceRepository: expected.repository + "-other") }
    }

    func testWrongBuilderCommit() {
        assertCode(ProvenanceCode.workflowCommit) { try verify(builder: builder(commit: String(repeating: "1", count: 40))) }
    }

    func testBuildModeNotApproved() {
        assertCode(ProvenanceCode.manifest) { try verify(builder: builder(modes: [(expected.runner, !expected.docker)])) }
        assertCode(ProvenanceCode.manifest) { try verify(builder: builder(modes: [(expected.runner + "-other", expected.docker)])) }
    }

    func testManifestThatIsNotTheAttestedOne() {
        // The same content with other bytes (a trailing space) is not the attested subject.
        assertCode(ProvenanceCode.manifest) { try verify(manifest: .some(manifest + Data(" ".utf8))) }
        assertCode(ProvenanceCode.manifest) { try verify(manifest: .some(nil)) }
    }

    func testPublicGoodTrustRefusesGitHubInstanceBundle() {
        assertCode(ProvenanceCode.trust) { try verify(trust: .publicGood) }
    }

    func testTamperedSubjectDigest() {
        var d = anyArtifact
        d[0] ^= 1
        assertCode(ProvenanceCode.subject) { try verify(artifact: d) }
    }
}

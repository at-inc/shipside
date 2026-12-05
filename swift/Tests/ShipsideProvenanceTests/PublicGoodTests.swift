import Foundation
import ShipsideVerify
import XCTest
@testable import ShipsideProvenance

/// Real fixture: the SLSA provenance attestation GitHub Actions made (Sigstore public-good:
/// Fulcio plus Rekor v1) for the release assets of cli/cli v2.105.0, and the digest of one asset.
enum Fixture {
    static let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures")

    static func data(_ name: String) -> Data {
        try! Data(contentsOf: dir.appendingPathComponent(name))
    }

    static var cliBundle: Data { data("cli-cli-v2.105.0-provenance.sigstore.json") }
    static var cliReleaseBundle: Data { data("cli-cli-v2.105.0-release.sigstore.json") }
    static var cliArtifact: [UInt8] {
        let line = String(decoding: data("cli-cli-v2.105.0-artifact.sha256"), as: UTF8.self)
        return Hex.decode(String(line.prefix(64)))!
    }

    static let cliRepository = "https://github.com/cli/cli"
    static let cliCommit = "e1219499a578b69e3437adaa31cd60614e23c802"
    static let cliWorkflow = "cli/cli/.github/workflows/deployment.yml"

    static func githubBuilder(workflow: String = cliWorkflow, commit: String = cliCommit,
                              sigstore: String = "public-good",
                              issuer: String = "https://token.actions.githubusercontent.com",
                              modes: [(String, Bool)] = [("ubuntu-24.04-arm", false)]) -> Data {
        let v: JSONValue = .object([
            "id": .string("github:\(workflow)@\(commit)"),
            "kind": .string("github-actions"),
            "products": .array([.string("gh")]),
            "github": .object([
                "workflow": .string(workflow),
                "commit": .string(commit),
                "issuer": .string(issuer),
                "runnerEnvironment": .string("github-hosted"),
                "sigstore": .string(sigstore),
                "modes": .array(modes.map { .object(["runner": .string($0.0), "docker": .bool($0.1)]) }),
            ]),
        ])
        return Data(ShipsideJSON.canonical(v))
    }

    /// Re-serializes a bundle after `edit` (JSONSerialization; fine for tampering tests).
    static func edited(_ bundle: Data, _ edit: (inout [String: Any]) -> Void) -> Data {
        var obj = try! JSONSerialization.jsonObject(with: bundle) as! [String: Any]
        edit(&obj)
        return try! JSONSerialization.data(withJSONObject: obj, options: [.withoutEscapingSlashes, .sortedKeys])
    }
}

func assertCode(_ code: String, file: StaticString = #filePath, line: UInt = #line, _ body: () throws -> Any) {
    do {
        _ = try body()
        XCTFail("expected \(code), verification succeeded", file: file, line: line)
    } catch let e as ProvenanceError {
        XCTAssertEqual(e.code, code, e.detail, file: file, line: line)
    } catch {
        XCTFail("unexpected error \(error)", file: file, line: line)
    }
}

final class PublicGoodTests: XCTestCase {
    func verifyCLI(bundle: Data = Fixture.cliBundle, artifact: [UInt8] = Fixture.cliArtifact,
                   builder: Data = Fixture.githubBuilder(), repository: String = Fixture.cliRepository,
                   commit: String = Fixture.cliCommit, trust: SigstoreTrust = .publicGood) throws -> ProvenanceReport {
        try Provenance.verify(bundle: bundle, artifactSHA256: artifact, builderEntry: builder,
                              sourceRepository: repository, sourceCommit: commit, trust: trust)
    }

    func testTrustRootsLoad() {
        XCTAssertNil(SigstoreTrust.publicGood.loadError)
        XCTAssertNil(SigstoreTrust.github.loadError)
        XCTAssertEqual(SigstoreTrust.publicGood.fulcio.count, 2)
        XCTAssertEqual(SigstoreTrust.publicGood.logs.map(\.host), ["rekor.sigstore.dev"])
        XCTAssertFalse(SigstoreTrust.github.fulcio.isEmpty)
        XCTAssertFalse(SigstoreTrust.github.timestampAuthorities.isEmpty)
    }

    func testRealAttestationVerifies() throws {
        // Everything except the build manifest (cli/cli's workflow does not attest one).
        let builder = try GitHubActionsBuilder(ShipsideJSON.parsePayload(Array(Fixture.githubBuilder())).get())
        let a = try GitHubActionsVerifier.verifyOne(Fixture.cliBundle, builder: builder, sourceRepository: Fixture.cliRepository,
                                                    sourceCommit: Fixture.cliCommit, trust: .publicGood)
        XCTAssertTrue(a.subjects.contains(Hex.encode(Fixture.cliArtifact)))
        XCTAssertEqual(a.identity.signerURI, "https://github.com/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk")
        XCTAssertEqual(a.identity.signerDigest, Fixture.cliCommit)
        XCTAssertEqual(a.identity.sourceRepository, Fixture.cliRepository)
        XCTAssertEqual(a.identity.sourceCommit, Fixture.cliCommit)
        XCTAssertEqual(a.identity.runnerEnvironment, "github-hosted")
        XCTAssertEqual(a.identity.runInvocation, "https://github.com/cli/cli/actions/runs/44202191449/attempts/1")
        XCTAssertEqual(a.signedAt, Date(timeIntervalSince1970: 1_794_961_009))
        XCTAssertEqual(a.transparency, "rekor rekor.sigstore.dev logIndex 3956723819")
    }

    func testRealAttestationWithoutManifestIsRefused() {
        assertCode(ProvenanceCode.manifest) { try verifyCLI() }
        // A manifest that is not among the attestation's subjects.
        assertCode(ProvenanceCode.manifest) {
            try Provenance.verify(bundle: Fixture.cliBundle, artifactSHA256: Fixture.cliArtifact, builderEntry: Fixture.githubBuilder(),
                                  sourceRepository: Fixture.cliRepository, sourceCommit: Fixture.cliCommit, trust: .publicGood,
                                  shipsideLogs: nil,
                                  buildManifest: Data(#"{"docker":false,"hostedRunner":true,"inputsSha256":"\#(String(repeating: "4", count: 64))","runner":"ubuntu-24.04-arm"}"#.utf8))
        }
    }

    func testBuilderWithoutModesIsRefused() {
        assertCode(ProvenanceCode.builder) { try verifyCLI(builder: Fixture.githubBuilder(modes: [])) }
    }

    func testTamperedPayload() {
        let tampered = Fixture.edited(Fixture.cliBundle) { b in
            var env = b["dsseEnvelope"] as! [String: Any]
            var payload = Data(base64Encoded: env["payload"] as! String)!
            payload[payload.count / 2] ^= 0x01
            env["payload"] = payload.base64EncodedString()
            b["dsseEnvelope"] = env
        }
        assertCode(ProvenanceCode.signature) { try verifyCLI(bundle: tampered) }
    }

    func testWrongWorkflowCommit() {
        let builder = Fixture.githubBuilder(commit: String(repeating: "a", count: 40))
        assertCode(ProvenanceCode.workflowCommit) { try verifyCLI(builder: builder) }
    }

    func testWrongWorkflow() {
        let builder = Fixture.githubBuilder(workflow: "cli/cli/.github/workflows/other.yml")
        assertCode(ProvenanceCode.workflow) { try verifyCLI(builder: builder) }
    }

    func testWrongSourceCommit() {
        assertCode(ProvenanceCode.sourceCommit) { try verifyCLI(commit: String(repeating: "b", count: 40)) }
    }

    func testWrongSourceRepository() {
        assertCode(ProvenanceCode.sourceRepository) { try verifyCLI(repository: "https://github.com/cli/cli2") }
    }

    func testWrongSubjectDigest() {
        var digest = Fixture.cliArtifact
        digest[0] ^= 0xFF
        assertCode(ProvenanceCode.subject) { try verifyCLI(artifact: digest) }
    }

    func testWrongIssuerInBuilderIsRefused() {
        let builder = Fixture.githubBuilder(issuer: "https://accounts.example.com")
        assertCode(ProvenanceCode.builder) { try verifyCLI(builder: builder) }
    }

    func testWrongTrustInstance() {
        assertCode(ProvenanceCode.trust) { try verifyCLI(trust: .github) }
        assertCode(ProvenanceCode.trust) { try verifyCLI(builder: Fixture.githubBuilder(sigstore: "github")) }
    }

    func testTamperedIntegratedTime() {
        // Moving the log time (for example to after the certificate expired) breaks the SET.
        let tampered = Fixture.edited(Fixture.cliBundle) { b in
            var vm = b["verificationMaterial"] as! [String: Any]
            var entries = vm["tlogEntries"] as! [[String: Any]]
            entries[0]["integratedTime"] = "1794962000"
            vm["tlogEntries"] = entries
            b["verificationMaterial"] = vm
        }
        assertCode(ProvenanceCode.tlog) { try verifyCLI(bundle: tampered) }
    }

    func testTamperedInclusionProof() {
        let tampered = Fixture.edited(Fixture.cliBundle) { b in
            var vm = b["verificationMaterial"] as! [String: Any]
            var entries = vm["tlogEntries"] as! [[String: Any]]
            var proof = entries[0]["inclusionProof"] as! [String: Any]
            var hashes = proof["hashes"] as! [String]
            hashes.swapAt(0, 1)
            proof["hashes"] = hashes
            entries[0]["inclusionProof"] = proof
            vm["tlogEntries"] = entries
            b["verificationMaterial"] = vm
        }
        assertCode(ProvenanceCode.tlog) { try verifyCLI(bundle: tampered) }
    }

    func testMissingTlogEntry() {
        let stripped = Fixture.edited(Fixture.cliBundle) { b in
            var vm = b["verificationMaterial"] as! [String: Any]
            vm["tlogEntries"] = []
            b["verificationMaterial"] = vm
        }
        assertCode(ProvenanceCode.tlog) { try verifyCLI(bundle: stripped) }
    }

    func testDuplicateKeyIsRejected() {
        var text = String(decoding: Fixture.cliBundle, as: UTF8.self)
        text = text.replacingOccurrences(of: "{\"mediaType\":", with: "{\"mediaType\":\"x\",\"mediaType\":")
        assertCode(ProvenanceCode.bundle) { try verifyCLI(bundle: Data(text.utf8)) }
    }

    func testNonCanonicalBuilderEntry() {
        let builder = Data(" ".utf8) + Fixture.githubBuilder()
        assertCode(ProvenanceCode.builder) { try verifyCLI(builder: builder) }
    }

    func testCertificateExtensions() throws {
        let bundle = try SigstoreBundle(json: Fixture.cliBundle)
        XCTAssertEqual(try bundle.leaf.fulcioString(OID.fulcioIssuerV2), "https://token.actions.githubusercontent.com")
        XCTAssertEqual(try bundle.leaf.fulcioString(OID.fulcioRunnerEnvironment), "github-hosted")
        XCTAssertEqual(try bundle.leaf.fulcioString(OID.fulcioSourceRepositoryDigest), Fixture.cliCommit)
    }

    func testChainRejectedOutsideValidity() throws {
        let bundle = try SigstoreBundle(json: Fixture.cliBundle)
        let inside = Date(timeIntervalSince1970: 1_794_961_009)
        XCTAssertNotNil(ChainValidator.validate(leaf: bundle.leaf, authorities: SigstoreTrust.publicGood.fulcio, at: inside))
        // After the 10-minute certificate expired, the chain does not validate.
        let after = bundle.leaf.notAfter.addingTimeInterval(1)
        XCTAssertNil(ChainValidator.validate(leaf: bundle.leaf, authorities: SigstoreTrust.publicGood.fulcio, at: after))
        // Nor does it validate against another instance's roots.
        XCTAssertNil(ChainValidator.validate(leaf: bundle.leaf, authorities: SigstoreTrust.github.fulcio, at: inside))
    }
}

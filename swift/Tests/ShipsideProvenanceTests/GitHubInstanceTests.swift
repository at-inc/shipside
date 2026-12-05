import Foundation
import ShipsideVerify
import XCTest
@testable import ShipsideProvenance

/// Real fixture for the GitHub Sigstore instance: the release attestation GitHub itself signed
/// for cli/cli v2.105.0 (initiator "github"). It is not SLSA build provenance and its leaf has
/// no Fulcio workflow identity, so it exercises the cryptographic half of the GitHub path:
/// the RFC 3161 timestamp against the pinned GitHub TSA, the leaf chain to the pinned GitHub
/// Fulcio root at the timestamp's genTime, and the DSSE signature. A full github-actions
/// fixture from a private repository is pending (see the module README); the synthetic tests
/// cover the full path.
final class GitHubInstanceTests: XCTestCase {
    func testRealRFC3161TimestampAndChain() throws {
        let bundle = try SigstoreBundle(json: Fixture.cliReleaseBundle)
        XCTAssertTrue(bundle.tlogEntries.isEmpty)
        XCTAssertEqual(bundle.rfc3161Timestamps.count, 1)
        let proven = try RFC3161.verify(bundle.rfc3161Timestamps[0], over: bundle.signature,
                                        authorities: SigstoreTrust.github.timestampAuthorities)
        XCTAssertTrue(bundle.leaf.isValid(at: proven.genTime))
        XCTAssertNotNil(ChainValidator.validate(leaf: bundle.leaf, authorities: SigstoreTrust.github.fulcio, at: proven.genTime))
        XCTAssertNil(ChainValidator.validate(leaf: bundle.leaf, authorities: SigstoreTrust.publicGood.fulcio, at: proven.genTime))
        XCTAssertTrue(bundle.leaf.publicKey.verify(signature: bundle.signature,
                                                   message: pae(bundle.payloadType, bundle.payload), hash: .sha256))
    }

    func testRFC3161OverOtherSignatureFails() throws {
        let bundle = try SigstoreBundle(json: Fixture.cliReleaseBundle)
        var other = bundle.signature
        other[other.count - 1] ^= 1
        XCTAssertThrowsError(try RFC3161.verify(bundle.rfc3161Timestamps[0], over: other,
                                                authorities: SigstoreTrust.github.timestampAuthorities))
    }

    func testRFC3161FromUnpinnedAuthorityFails() throws {
        let bundle = try SigstoreBundle(json: Fixture.cliReleaseBundle)
        XCTAssertThrowsError(try RFC3161.verify(bundle.rfc3161Timestamps[0], over: bundle.signature,
                                                authorities: SigstoreTrust.publicGood.timestampAuthorities))
    }

    func testTamperedTimestampTokenFails() throws {
        let bundle = try SigstoreBundle(json: Fixture.cliReleaseBundle)
        var token = bundle.rfc3161Timestamps[0]
        // Flip a byte inside TSTInfo (genTime region): messageDigest no longer matches.
        let parsed = try RFC3161.parse(token)
        let offset = parsed.tstInfo.endIndex - 3
        token[offset] ^= 0x01
        XCTAssertThrowsError(try RFC3161.verify(token, over: bundle.signature,
                                                authorities: SigstoreTrust.github.timestampAuthorities))
    }

    func testFullVerifyRefusesReleaseAttestationAsProvenance() {
        // Same Sigstore instance, but the leaf has no workflow identity: refused.
        let builder = Fixture.githubBuilder(sigstore: "github")
        assertCode(ProvenanceCode.issuer) {
            try Provenance.verify(bundle: Fixture.cliReleaseBundle, artifactSHA256: Fixture.cliArtifact, builderEntry: builder,
                                  sourceRepository: Fixture.cliRepository, sourceCommit: Fixture.cliCommit, trust: .github)
        }
    }
}

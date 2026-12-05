import CryptoKit
import Foundation
import ShipsideSignerCore
import ShipsideSigning
import ShipsideVerify
import XCTest
@testable import ShipsideSigner

/// End to end: the app's review pipeline fetches the DEV sample draft from a ledger, verifies
/// it, and the app's signing step signs it with a DEV key. The output is then checked with
/// ShipsideVerify alone: the signature file parses, the signature verifies over the release id,
/// and it counts toward a role that lists the key.
final class EndToEndTests: XCTestCase {
    func testReviewSignAndVerify() async throws {
        let review = await Sample.runner().run(try Sample.request())
        XCTAssertTrue(review.isSignable)

        let signer = SoftwareDevSigner()
        let out = try await Signing.sign(review, with: signer)
        XCTAssertEqual(out.releaseId, Sample.values.release2)
        XCTAssertEqual(out.keyId, signer.keyId)
        XCTAssertEqual(signer.keyObject.hardware, "dev")

        // Signature file: canonical Shipside JSON {"keyid","sig"}.
        guard case .success(let file) = ShipsideJSON.parsePayload(Array(out.fileContent.utf8)) else { return XCTFail("file") }
        XCTAssertEqual(file["keyid"]?.stringValue, signer.keyId)
        let der = try XCTUnwrap(Base64.decode(try XCTUnwrap(file["sig"]?.stringValue)))

        // Verifies over the signing digest recomputed from the statement bytes in the ledger.
        let fetched = try await Sample.ledger.read("releases/demo/dev/2/statement.json")
        let statement = try XCTUnwrap(fetched)
        let digest = ShipsideCrypto.signingDigest(payloadType: PayloadType.release, payload: Array(statement))
        XCTAssertEqual(Hex.encode(Array(digest)), Sample.values.release2)
        XCTAssertTrue(ShipsideCrypto.verify(derSignature: der, point: signer.publicPoint, digest: digest))

        // Threshold counting (FORMAT §3) counts it for a role listing this key.
        let role = Role(keyids: [signer.keyId], threshold: 1)
        let counted = Threshold.countedPoints(signatures: [EnvelopeSignature(keyid: signer.keyId, sig: Base64.encode(der))],
                                              role: role, keys: [signer.keyId: signer.keyObject], digest: digest)
        XCTAssertTrue(Threshold.isMet(counted, role: role))
        // ...and not for the product role (the DEV key is not listed): the app warns about this.
        XCTAssertFalse(review.roleKeyIds().contains(out.keyId))

        // PR comment form.
        XCTAssertEqual(out.comment, "shipside-sig/v1 \(Sample.values.release2) \(signer.keyId) \(Base64.encode(der))")
    }

    func testRefusesToSignFailedReview() async throws {
        let review = await Sample.runner(compare: StubCompare("behind")).run(try Sample.request())
        XCTAssertFalse(review.isSignable)
        do {
            _ = try await Signing.sign(review, with: SoftwareDevSigner())
            XCTFail("signed a failed review")
        } catch let e as AppError {
            XCTAssertEqual(e, .signer)
        }
    }

    func testRefusesIfBytesChangedAfterReview() async throws {
        var review = await Sample.runner().run(try Sample.request())
        let n = review.statementPayload.count
        review.core?.payload[n - 2] ^= 1
        do {
            _ = try await Signing.sign(review, with: SoftwareDevSigner())
            XCTFail("signed changed bytes")
        } catch let e as AppError {
            XCTAssertEqual(e, .releaseId)
        }
    }

    func testBadSignerIsRejected() async throws {
        struct WrongKeySigner: ShipsideSigner {
            let other = SoftwareDevSigner()
            let claimed = SoftwareDevSigner()
            var publicPoint: [UInt8] { claimed.publicPoint }
            var hardware: String { "dev" }
            func sign(digest: [UInt8]) async throws -> [UInt8] { try await other.sign(digest: digest) }
        }
        let review = await Sample.runner().run(try Sample.request())
        do {
            _ = try await Signing.sign(review, with: WrongKeySigner())
            XCTFail("accepted a signature by another key")
        } catch let e as AppError {
            XCTAssertEqual(e, .signer)
        }
    }

    #if DEBUG
    func testDevKeyPersistsInKeychain() throws {
        DevKey.delete()
        let a = try DevKey.loadOrCreate()
        let b = try XCTUnwrap(DevKey.load())
        XCTAssertEqual(a.keyId, b.keyId)
        DevKey.delete()
    }
    #endif
}

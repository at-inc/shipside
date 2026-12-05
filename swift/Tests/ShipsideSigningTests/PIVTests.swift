import CryptoKit
import XCTest
@testable import ShipsideSigning
import ShipsideVerify

final class PIVTests: XCTestCase {
    func hex(_ s: String) -> [UInt8] { Hex.decode(s.replacingOccurrences(of: " ", with: "").lowercased())! }

    func testCommands() throws {
        XCTAssertEqual(PIV.selectCommand(), hex("00 A4 04 00 05 A0 00 00 03 08 00"))
        XCTAssertEqual(try PIV.verifyPINCommand(pin: "123456"), hex("00 20 00 80 08 31 32 33 34 35 36 FF FF"))
        XCTAssertEqual(try PIV.verifyPINCommand(pin: "12345678"), hex("00 20 00 80 08 31 32 33 34 35 36 37 38"))
        XCTAssertThrowsError(try PIV.verifyPINCommand(pin: "12345"))
        XCTAssertThrowsError(try PIV.verifyPINCommand(pin: "123456789"))
        XCTAssertEqual(PIV.getMetadataCommand(), hex("00 F7 00 9C 00"))
        let digest = [UInt8](0..<32)
        let cmd = try PIV.signCommand(digest: digest)
        XCTAssertEqual(Array(cmd.prefix(11)), hex("00 87 11 9C 26 7C 24 82 00 81 20"))
        XCTAssertEqual(Array(cmd[11..<43]), digest)
        XCTAssertEqual(cmd.last, 0x00)
        XCTAssertEqual(cmd.count, 44)
        XCTAssertThrowsError(try PIV.signCommand(digest: [1, 2, 3]))
        XCTAssertEqual(PIV.getResponseCommand(le: 0x10), hex("00 C0 00 00 10"))
    }

    func testTLV() {
        XCTAssertEqual(PIV.parseTLVs(hex("01 01 11 02 02 03 02")), [PIV.TLV(tag: 1, value: [0x11]), PIV.TLV(tag: 2, value: [3, 2])])
        XCTAssertEqual(PIV.parseTLVs(hex("04 81 02 AA BB")), [PIV.TLV(tag: 4, value: [0xAA, 0xBB])])
        XCTAssertEqual(PIV.parseTLVs(hex("04 82 00 01 AA")), [PIV.TLV(tag: 4, value: [0xAA])])
        XCTAssertNil(PIV.parseTLVs(hex("04 03 AA")))
        XCTAssertNil(PIV.parseTLVs(hex("04")))
        XCTAssertNil(PIV.parseTLVs(hex("04 83 00 00 01 AA")))
    }

    /// A fake YubiKey that answers like PIV slot 9c with a software P-256 key and chains long responses.
    final class FakeCard {
        let key = P256.Signing.PrivateKey()
        let pin = "123456"
        var verified = false
        var pending: [UInt8] = []
        var log: [[UInt8]] = []
        var chunk = 40

        func respond(_ data: [UInt8], sw: UInt16 = 0x9000) -> [UInt8] {
            if data.count > chunk {
                pending = Array(data[chunk...])
                return Array(data[..<chunk]) + [0x61, UInt8(min(pending.count, 255))]
            }
            return data + [UInt8(sw >> 8), UInt8(sw & 0xFF)]
        }

        func transmit(_ apdu: [UInt8]) -> [UInt8] {
            log.append(apdu)
            switch (apdu[1], apdu[2], apdu[3]) {
            case (0xA4, 0x04, 0x00):
                return [0x90, 0x00]
            case (0x20, 0x00, 0x80):
                let p = Array(apdu[5..<13]).filter { $0 != 0xFF }
                if p == Array(pin.utf8) { verified = true; return [0x90, 0x00] }
                return [0x63, 0xC2]
            case (0xF7, 0x00, 0x9C):
                let point = Array(key.publicKey.x963Representation)
                let pub: [UInt8] = [0x86, 0x41] + point
                return respond([0x01, 0x01, 0x11, 0x02, 0x02, 0x03, 0x02, 0x03, 0x01, 0x01, 0x04, UInt8(pub.count)] + pub)
            case (0x87, 0x11, 0x9C):
                guard verified else { return [0x69, 0x82] }
                verified = false  // PIN policy ALWAYS
                let digest = Array(apdu[11..<43])
                let sig = try! key.signature(for: RawSHA256Digest(digest)!).derRepresentation
                let inner: [UInt8] = [0x82, UInt8(sig.count)] + Array(sig)
                return respond([0x7C, UInt8(inner.count)] + inner)
            case (0xC0, 0x00, 0x00):
                let out = pending
                pending = []
                return respond(out)
            default:
                return [0x6D, 0x00]
            }
        }
    }

    func testClientAgainstFakeCard() async throws {
        let card = FakeCard()
        let client = PIVClient { card.transmit($0) }
        try await client.select()
        let md = try await client.metadata()
        XCTAssertEqual(md.point, Array(card.key.publicKey.x963Representation))
        XCTAssertEqual(md.touchPolicyName, "always")
        XCTAssertEqual(md.pinPolicyName, "always")
        XCTAssertEqual(md.origin, 1)
        XCTAssertTrue(card.log.contains { $0[1] == 0xC0 }, "the metadata response is chained")

        let digest = ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.release, payload: Array("{}".utf8))
        do {
            _ = try await client.sign(digest: digest)
            XCTFail("signing without PIN must fail")
        } catch {}
        do {
            try await client.verifyPIN("654321")
            XCTFail("wrong PIN must fail")
        } catch let e as SignerError {
            XCTAssertEqual(e, .wrongPIN(retriesLeft: 2))
        }
        try await client.verifyPIN("123456")
        let der = try await client.sign(digest: digest)
        XCTAssertTrue(ShipsideCrypto.verify(derSignature: der, point: md.point, digest: RawSHA256Digest(digest)!))
    }

    func testCannedResponses() throws {
        // A real-shaped GENERAL AUTHENTICATE response: 7C 46 82 44 <DER>.
        // r with the top bit set (gets a 00 sign byte), s without: 30 45 02 21 00 <r> 02 20 <s>.
        let der = ShipsideCrypto.encodeDERSignature(raw: [UInt8](repeating: 0x9A, count: 32) + [UInt8](repeating: 0x1B, count: 32))
        XCTAssertEqual(Array(der.prefix(5)), hex("30 45 02 21 00"))
        let resp = [0x7C, UInt8(der.count + 2), 0x82, UInt8(der.count)] + der
        XCTAssertEqual(try PIV.parseSignResponse(resp), der)
        XCTAssertThrowsError(try PIV.parseSignResponse([0x7D, 0x00]))
        XCTAssertThrowsError(try PIV.parseSignResponse(resp + [0x00]))
        XCTAssertThrowsError(try PIV.parseMetadata(hex("01 01 07")))  // RSA 2048
        XCTAssertThrowsError(try PIV.parseMetadata(hex("01 01 11 04 03 86 01 04")))  // bad point
        XCTAssertEqual(PIV.statusError(0x9000, operation: "x"), nil)
        XCTAssertEqual(PIV.statusError(0x6983, operation: "verify"), .pinBlocked)
        XCTAssertEqual(PIV.statusError(0x63C0, operation: "verify"), .wrongPIN(retriesLeft: 0))
        XCTAssertEqual(PIV.Response(raw: [0x01, 0x61, 0x10]), PIV.Response(data: [0x01], sw: 0x6110))
        XCTAssertNil(PIV.Response(raw: [0x90]))
    }

    func testExchangeIsBounded() async {
        do {
            _ = try await PIV.exchange([0, 0, 0, 0, 0]) { _ in [0x61, 0x01] + [] }
            XCTFail("an endless chain must fail")
        } catch {}
    }

    func testSoftwareSignerAndSignatureFile() async throws {
        let s = SoftwareDevSigner()
        let digest = [UInt8](repeating: 7, count: 32)
        let der = try await s.signChecked(digest: digest)
        XCTAssertNotNil(ShipsideCrypto.parseDERSignature(der))
        XCTAssertEqual(s.keyObject.hardware, "dev")
        let file = signatureFile(keyId: s.keyId, der: der)
        let v = try ShipsideJSON.parsePayload(file).get()
        XCTAssertEqual(v["keyid"], .string(s.keyId))
        XCTAssertEqual(v["sig"], .string(Base64.encode(der)))
    }
}

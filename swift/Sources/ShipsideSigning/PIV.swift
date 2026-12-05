import Foundation
import ShipsideVerify

/// PIV (NIST SP 800-73-4) APDUs and TLV parsing for a YubiKey's slot 9c with an ECC P-256 key,
/// independent of the transport so it can be tested with canned responses.
public enum PIV {
    public static let aid: [UInt8] = [0xA0, 0x00, 0x00, 0x03, 0x08]
    public static let slotSignature: UInt8 = 0x9C
    public static let algorithmECCP256: UInt8 = 0x11

    /// A response APDU: data and status word.
    public struct Response: Equatable {
        public let data: [UInt8]
        public let sw: UInt16

        public init(data: [UInt8], sw: UInt16) {
            self.data = data
            self.sw = sw
        }

        public init?(raw: [UInt8]) {
            guard raw.count >= 2 else { return nil }
            data = Array(raw.dropLast(2))
            sw = UInt16(raw[raw.count - 2]) << 8 | UInt16(raw[raw.count - 1])
        }

        public var sw1: UInt8 { UInt8(sw >> 8) }
        public var sw2: UInt8 { UInt8(sw & 0xFF) }
    }

    // MARK: Commands

    /// SELECT the PIV application: `00 A4 04 00 05 A0 00 00 03 08 00`.
    public static func selectCommand() -> [UInt8] {
        [0x00, 0xA4, 0x04, 0x00, UInt8(aid.count)] + aid + [0x00]
    }

    /// VERIFY the application PIN: `00 20 00 80 08 <PIN padded with FF>`.
    public static func verifyPINCommand(pin: String) throws -> [UInt8] {
        let p = Array(pin.utf8)
        guard (6...8).contains(p.count) else { throw SignerError.invalidPIN }
        return [0x00, 0x20, 0x00, 0x80, 0x08] + p + [UInt8](repeating: 0xFF, count: 8 - p.count)
    }

    /// GET METADATA for a slot (YubiKey firmware 5.3+): `00 F7 00 <slot> 00`.
    public static func getMetadataCommand(slot: UInt8 = slotSignature) -> [UInt8] {
        [0x00, 0xF7, 0x00, slot, 0x00]
    }

    /// GENERAL AUTHENTICATE, sign a 32-byte digest with the ECCP256 key in slot 9c:
    /// `00 87 11 9C 26 7C 24 82 00 81 20 <digest> 00`.
    public static func signCommand(digest: [UInt8], slot: UInt8 = slotSignature) throws -> [UInt8] {
        guard digest.count == 32 else { throw SignerError.badDigest }
        let inner: [UInt8] = [0x82, 0x00, 0x81, 0x20] + digest
        let data: [UInt8] = [0x7C, UInt8(inner.count)] + inner
        return [0x00, 0x87, algorithmECCP256, slot, UInt8(data.count)] + data + [0x00]
    }

    /// ATTEST the key in a slot (YubiKey): `00 F9 <slot> 00 00`; the response is the attestation certificate (DER).
    public static func attestCommand(slot: UInt8 = slotSignature) -> [UInt8] {
        [0x00, 0xF9, slot, 0x00, 0x00]
    }

    /// The object id of the attestation intermediate (slot f9) certificate: Yubico's 0x5FFF01 (0x5FC101 is the
    /// card authentication certificate of slot 9e).
    public static let attestationCertificateObject: [UInt8] = [0x5F, 0xFF, 0x01]

    /// GET DATA for a PIV object: `00 CB 3F FF 05 5C 03 <id> 00`.
    public static func getDataCommand(object: [UInt8]) -> [UInt8] {
        [0x00, 0xCB, 0x3F, 0xFF, UInt8(object.count + 2), 0x5C, UInt8(object.count)] + object + [0x00]
    }

    /// Parses a certificate object `53 L (70 L <cert DER> 71 01 <compression> FE 00)` to the DER.
    public static func parseCertificateObject(_ data: [UInt8]) throws -> [UInt8] {
        guard let outer = parseTLVs(data), outer.count == 1, outer[0].tag == 0x53,
              let inner = parseTLVs(outer[0].value), let cert = inner.first(where: { $0.tag == 0x70 })
        else { throw SignerError.card("malformed certificate object") }
        if let info = inner.first(where: { $0.tag == 0x71 }), info.value.first ?? 0 != 0 {
            throw SignerError.card("the certificate object is compressed")
        }
        return cert.value
    }

    /// GET RESPONSE for `le` more bytes: `00 C0 00 00 <le>`.
    public static func getResponseCommand(le: UInt8) -> [UInt8] {
        [0x00, 0xC0, 0x00, 0x00, le]
    }

    // MARK: Exchange with chaining

    /// Sends `command` and follows `61 xx` (more data, GET RESPONSE) and `6C xx` (wrong Le, resend)
    /// until a final status. Bounded so a misbehaving card cannot loop forever.
    public static func exchange(_ command: [UInt8],
                                transmit: ([UInt8]) async throws -> [UInt8]) async throws -> Response {
        var data: [UInt8] = []
        var next = command
        for _ in 0..<64 {
            guard let r = Response(raw: try await transmit(next)) else { throw SignerError.card("short response") }
            data += r.data
            switch r.sw1 {
            case 0x61:
                next = getResponseCommand(le: r.sw2)
            case 0x6C:
                guard next.count >= 5 else { throw SignerError.card("unexpected 6C") }
                next = Array(next.dropLast()) + [r.sw2]
                data = []
            default:
                return Response(data: data, sw: r.sw)
            }
            if data.count > 65536 { throw SignerError.card("response too long") }
        }
        throw SignerError.card("too many chained responses")
    }

    /// Maps a final status word to an error (nil for 9000).
    public static func statusError(_ sw: UInt16, operation: String) -> SignerError? {
        switch sw {
        case 0x9000: return nil
        case 0x6983: return .pinBlocked
        case 0x63C0...0x63CF:
            return operation == "verify" ? .wrongPIN(retriesLeft: Int(sw & 0x0F)) : .card("\(operation): status 63Cx")
        case 0x6982: return .card("\(operation): security status not satisfied (PIN not verified, or no touch)")
        case 0x6A82: return .card("\(operation): no key in slot 9c, or object not found")
        case 0x6A80: return .card("\(operation): incorrect data")
        case 0x6D00: return .card("\(operation): instruction not supported (GET METADATA needs YubiKey firmware 5.3 or later)")
        default: return .card("\(operation): status \(String(format: "%04X", sw))")
        }
    }

    // MARK: TLV

    /// One BER-TLV with a single-byte tag (all PIV tags used here are single bytes).
    public struct TLV: Equatable {
        public let tag: UInt8
        public let value: [UInt8]
    }

    /// Parses a sequence of single-byte-tag BER-TLVs with definite lengths (short, 81 or 82 forms).
    public static func parseTLVs<C: Collection>(_ bytes: C) -> [TLV]? where C.Element == UInt8 {
        let b = Array(bytes)
        var out: [TLV] = []
        var p = 0
        while p < b.count {
            let tag = b[p]
            p += 1
            guard p < b.count else { return nil }
            var len = Int(b[p])
            p += 1
            if len == 0x81 {
                guard p < b.count else { return nil }
                len = Int(b[p])
                p += 1
            } else if len == 0x82 {
                guard p + 1 < b.count else { return nil }
                len = Int(b[p]) << 8 | Int(b[p + 1])
                p += 2
            } else if len > 0x80 {
                return nil
            }
            guard p + len <= b.count else { return nil }
            out.append(TLV(tag: tag, value: Array(b[p..<(p + len)])))
            p += len
        }
        return out
    }

    /// Parses a GENERAL AUTHENTICATE response `7C L 82 L <DER signature>` to the DER signature.
    public static func parseSignResponse(_ data: [UInt8]) throws -> [UInt8] {
        guard let outer = parseTLVs(data), outer.count == 1, outer[0].tag == 0x7C,
              let inner = parseTLVs(outer[0].value), let sig = inner.first(where: { $0.tag == 0x82 })
        else { throw SignerError.card("malformed GENERAL AUTHENTICATE response") }
        return sig.value
    }

    /// Slot metadata from GET METADATA.
    public struct SlotMetadata: Equatable {
        public let algorithm: UInt8
        public let pinPolicy: UInt8?
        public let touchPolicy: UInt8?
        /// 1 = generated on the device, 2 = imported.
        public let origin: UInt8?
        /// The 65-byte point.
        public let point: [UInt8]

        public var touchPolicyName: String {
            switch touchPolicy {
            case 1: return "never"
            case 2: return "always"
            case 3: return "cached"
            default: return "default"
            }
        }

        public var pinPolicyName: String {
            switch pinPolicy {
            case 1: return "never"
            case 2: return "once"
            case 3: return "always"
            default: return "default"
            }
        }
    }

    /// Parses a GET METADATA response: 01 algorithm, 02 policy (PIN, touch), 03 origin,
    /// 04 public key (for EC, `86 41 04 || X || Y`).
    public static func parseMetadata(_ data: [UInt8]) throws -> SlotMetadata {
        guard let tlvs = parseTLVs(data) else { throw SignerError.card("malformed metadata") }
        func value(_ t: UInt8) -> [UInt8]? { tlvs.first { $0.tag == t }?.value }
        guard let alg = value(0x01), alg.count == 1 else { throw SignerError.card("metadata without algorithm") }
        guard alg[0] == algorithmECCP256 else {
            throw SignerError.card("slot 9c holds algorithm \(String(format: "%02X", alg[0])), not ECC P-256 (11)")
        }
        let policy = value(0x02)
        let origin = value(0x03)
        guard let pub = value(0x04), let pubTLVs = parseTLVs(pub),
              let point = pubTLVs.first(where: { $0.tag == 0x86 })?.value,
              ShipsideCrypto.publicKey(point: point) != nil
        else { throw SignerError.card("metadata without a valid P-256 public key") }
        return SlotMetadata(algorithm: alg[0],
                            pinPolicy: (policy?.count ?? 0) >= 1 ? policy![0] : nil,
                            touchPolicy: (policy?.count ?? 0) >= 2 ? policy![1] : nil,
                            origin: origin?.first, point: point)
    }
}

/// PIV operations over any APDU transport (CryptoTokenKit on macOS, tests with canned responses).
public struct PIVClient {
    public let transmit: ([UInt8]) async throws -> [UInt8]

    public init(transmit: @escaping ([UInt8]) async throws -> [UInt8]) {
        self.transmit = transmit
    }

    func run(_ command: [UInt8], _ operation: String) async throws -> [UInt8] {
        let r = try await PIV.exchange(command, transmit: transmit)
        if let e = PIV.statusError(r.sw, operation: operation) { throw e }
        return r.data
    }

    public func select() async throws {
        _ = try await run(PIV.selectCommand(), "select")
    }

    public func verifyPIN(_ pin: String) async throws {
        _ = try await run(try PIV.verifyPINCommand(pin: pin), "verify")
    }

    public func metadata() async throws -> PIV.SlotMetadata {
        try PIV.parseMetadata(try await run(PIV.getMetadataCommand(), "get metadata"))
    }

    public func sign(digest: [UInt8]) async throws -> [UInt8] {
        try PIV.parseSignResponse(try await run(try PIV.signCommand(digest: digest), "sign"))
    }

    /// The slot 9c attestation certificate (DER).
    public func attestation() async throws -> [UInt8] {
        try await run(PIV.attestCommand(), "attest")
    }

    /// The attestation intermediate (slot f9) certificate (DER).
    public func attestationIntermediate() async throws -> [UInt8] {
        try PIV.parseCertificateObject(try await run(PIV.getDataCommand(object: PIV.attestationCertificateObject), "get data"))
    }
}

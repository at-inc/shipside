import CryptoKit
import Foundation

/// Payload types (FORMAT §4).
public enum PayloadType {
    public static let tuf = "application/vnd.tuf+json"
    public static let release = "application/vnd.shipside.release.v1+json"
}

/// A 32-byte digest that CryptoKit signs and verifies as-is (`signature(for:)` and
/// `isValidSignature(_:for:)` over a `Digest` do not hash again).
public struct RawSHA256Digest: Digest, Sendable {
    public static var byteCount: Int { 32 }
    public let bytes: [UInt8]

    public init?(_ bytes: [UInt8]) {
        guard bytes.count == 32 else { return nil }
        self.bytes = bytes
    }

    public init(_ digest: SHA256Digest) {
        self.bytes = Array(digest)
    }

    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try bytes.withUnsafeBytes(body)
    }

    public func makeIterator() -> IndexingIterator<[UInt8]> { bytes.makeIterator() }

    public var description: String { "RawSHA256Digest(\(Hex.encode(bytes)))" }
}

public enum ShipsideCrypto {
    /// The P-256 group order n, big-endian.
    public static let groupOrder: [UInt8] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
    ]

    /// DER prefix of a P-256 SubjectPublicKeyInfo; the 65-byte point follows.
    public static let spkiPrefix: [UInt8] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
        0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ]

    /// DSSE pre-authentication encoding: `"DSSEv1" SP len(type) SP type SP len(payload) SP payload`.
    public static func pae<C: Collection>(payloadType: String, payload: C) -> [UInt8] where C.Element == UInt8 {
        let t = Array(payloadType.utf8)
        var out = Array("DSSEv1 \(t.count) ".utf8)
        out.append(contentsOf: t)
        out.append(contentsOf: Array(" \(payload.count) ".utf8))
        out.append(contentsOf: payload)
        return out
    }

    /// The signing digest `SHA-256(PAE(payloadType, payload))` as a CryptoKit digest, to pass to
    /// `isValidSignature(_:for:)` / `signature(for:)` which use a digest as-is (no second hash).
    public static func signingDigest<C: Collection>(payloadType: String, payload: C) -> SHA256Digest where C.Element == UInt8 {
        SHA256.hash(data: pae(payloadType: payloadType, payload: payload))
    }

    /// The signing digest as 32 bytes. Its hex is the release id of a release envelope.
    public static func signingDigestBytes<C: Collection>(payloadType: String, payload: C) -> [UInt8] where C.Element == UInt8 {
        Array(signingDigest(payloadType: payloadType, payload: payload))
    }

    public static func sha256<C: Collection>(_ bytes: C) -> [UInt8] where C.Element == UInt8 {
        Array(SHA256.hash(data: Array(bytes)))
    }

    /// Wraps 32 raw digest bytes (for example a signing digest read from a file) as a CryptoKit
    /// digest, so it can be verified or signed as-is.
    public static func digest(fromBytes bytes: [UInt8]) -> RawSHA256Digest? {
        RawSHA256Digest(bytes)
    }

    /// Parses an uncompressed SEC1 P-256 point (65 bytes, `04 || X || Y`) that is on the curve.
    public static func publicKey(point: [UInt8]) -> P256.Signing.PublicKey? {
        guard point.count == 65, point[0] == 0x04 else { return nil }
        return try? P256.Signing.PublicKey(x963Representation: point)
    }

    /// Parses a strict DER `ECDSA-Sig-Value` (FORMAT §3) and returns the 64-byte raw `r || s`,
    /// or nil if the encoding deviates from the grammar in any way or r, s are outside [1, n-1].
    public static func parseDERSignature(_ der: [UInt8]) -> [UInt8]? {
        guard der.count >= 8, der[0] == 0x30 else { return nil }
        let len = Int(der[1])
        guard len < 0x80, der.count == len + 2 else { return nil }
        var p = 2
        func integer() -> [UInt8]? {
            guard p + 2 <= der.count, der[p] == 0x02 else { return nil }
            let l = Int(der[p + 1])
            guard l >= 1, l <= 33, p + 2 + l <= der.count else { return nil }
            let v = Array(der[(p + 2)..<(p + 2 + l)])
            p += 2 + l
            if v[0] >= 0x80 { return nil }  // negative
            if v[0] == 0x00 && l > 1 && v[1] < 0x80 { return nil }  // non-minimal
            // Strip the sign byte, left-pad to 32 bytes.
            var mag = v
            while mag.count > 1 && mag[0] == 0 { mag.removeFirst() }
            if mag.count > 32 { return nil }
            let padded = [UInt8](repeating: 0, count: 32 - mag.count) + mag
            guard padded.contains(where: { $0 != 0 }) else { return nil }  // >= 1
            guard padded.lexicographicallyPrecedes(groupOrder) else { return nil }  // <= n - 1
            return padded
        }
        guard let r = integer(), let s = integer() else { return nil }
        guard p == der.count, len == (Int(der[3]) + Int(der[5 + Int(der[3])]) + 4) else { return nil }
        return r + s
    }

    /// Encodes raw `r || s` (64 bytes) as minimal DER.
    public static func encodeDERSignature(raw: [UInt8]) -> [UInt8] {
        precondition(raw.count == 64)
        func int(_ v: ArraySlice<UInt8>) -> [UInt8] {
            var m = Array(v)
            while m.count > 1 && m[0] == 0 { m.removeFirst() }
            if m[0] >= 0x80 { m.insert(0, at: 0) }
            return [0x02, UInt8(m.count)] + m
        }
        let body = int(raw[0..<32]) + int(raw[32..<64])
        return [0x30, UInt8(body.count)] + body
    }

    /// Verifies a DER signature by `point` over a 32-byte digest used as-is. High-S is accepted.
    public static func verify<D: Digest>(derSignature: [UInt8], point: [UInt8], digest: D) -> Bool {
        guard let raw = parseDERSignature(derSignature),
              let key = publicKey(point: point),
              let sig = try? P256.Signing.ECDSASignature(rawRepresentation: raw)
        else { return false }
        return key.isValidSignature(sig, for: digest)
    }

    /// The 91-byte SPKI DER of a P-256 point.
    public static func spki(point: [UInt8]) -> [UInt8] {
        spkiPrefix + point
    }

    /// The PEM SPKI document for a point, as Rekor stores it.
    public static func pem(point: [UInt8]) -> String {
        let b64 = Array(Base64.encode(spki(point: point)).utf8)
        var lines: [String] = []
        var i = 0
        while i < b64.count {
            let end = min(i + 64, b64.count)
            lines.append(String(decoding: b64[i..<end], as: UTF8.self))
            i = end
        }
        return "-----BEGIN PUBLIC KEY-----\n" + lines.joined(separator: "\n") + "\n-----END PUBLIC KEY-----\n"
    }

    /// Parses a PEM SPKI document (FORMAT §4.1) to the 65-byte point, or nil.
    public static func pointFromPEM(_ pem: [UInt8]) -> [UInt8]? {
        let begin = Array("-----BEGIN PUBLIC KEY-----\n".utf8)
        let end = Array("\n-----END PUBLIC KEY-----".utf8)
        guard pem.count >= begin.count + end.count, Array(pem[0..<begin.count]) == begin else { return nil }
        var tailLen = end.count
        if pem.last == 0x0A {
            guard pem.count >= begin.count + end.count + 1 else { return nil }
            tailLen += 1
        }
        let tailStart = pem.count - tailLen
        guard Array(pem[tailStart..<(tailStart + end.count)]) == end else { return nil }
        let body = pem[begin.count..<tailStart]
        // Lines of any non-zero length separated by \n only; an empty line is an error (FORMAT B.5).
        let lines = body.split(separator: 0x0A, omittingEmptySubsequences: false)
        guard lines.allSatisfy({ !$0.isEmpty }) else { return nil }
        let joined = lines.joined()
        guard let der = Base64.decode(bytes: Array(joined)), der.count == 91,
              Array(der[0..<26]) == spkiPrefix
        else { return nil }
        let point = Array(der[26...])
        return publicKey(point: point) == nil ? nil : point
    }
}

import Foundation
import Security
import ShipsideVerify

/// YubiKey PIV attestation (FORMAT §8.3 item 5): an attestation certificate for slot 9c signed by the
/// device's intermediate (slot f9) certificate, which chains to a pinned Yubico attestation root.
public enum PIVAttestation {
    /// The Yubico PIV policy extension: two bytes, PIN policy and touch policy.
    public static let policyOID = "1.3.6.1.4.1.41482.3.8"

    /// True if `issuer` is named as `child`'s issuer and its key verifies `child`'s signature.
    static func issues(_ issuer: Certificate, _ child: Certificate) throws -> Bool {
        guard issuer.subject == child.issuer else { return false }
        return try issuer.verifies(child)
    }

    public struct Result: Equatable, Sendable {
        public let point: [UInt8]
        /// 1 never, 2 once, 3 always.
        public let pinPolicy: UInt8
        /// 1 never, 2 always, 3 cached.
        public let touchPolicy: UInt8
    }

    /// Verifies attest.pem and intermediate.pem for `point` against one pinned root: signatures and
    /// names along the chain, the attested key, PIN policy ONCE or ALWAYS and touch policy ALWAYS.
    public static func verify(attestPEM: [UInt8], intermediatePEM: [UInt8], rootDER: [UInt8], point: [UInt8]) throws -> Result {
        try verify(attestPEM: attestPEM, intermediatePEM: intermediatePEM, trust: YubicoAttestationTrust(roots: [rootDER]), point: point)
    }

    /// Verifies attest.pem (slot 9c) and intermediate.pem (the device's f9 certificate) for `point` under
    /// `trust`: the f9 certificate chains to a pinned root, directly (firmware before 5.7.4) or through
    /// pinned intermediates (5.7.4 and later: f9 -> PIV Attestation B2 1 -> Attestation Intermediate B 1 ->
    /// Attestation Root 1). Only pinned certificates are links; nothing from the ledger but f9 is.
    public static func verify(attestPEM: [UInt8], intermediatePEM: [UInt8], trust: YubicoAttestationTrust, point: [UInt8]) throws -> Result {
        let attest = try Certificate.parse(try PEM.decode(attestPEM, label: "CERTIFICATE"))
        let inter = try Certificate.parse(try PEM.decode(intermediatePEM, label: "CERTIFICATE"))
        let roots = try trust.roots.map(Certificate.parse)
        let links = try trust.intermediates.map(Certificate.parse)
        var current = inter
        var anchored = false
        // At most `maxLinks` pinned intermediates between f9 and a root; each link is used once.
        var unused = links
        for _ in 0...YubicoAttestationTrust.maxLinks {
            if try roots.contains(where: { try issues($0, current) }) {
                anchored = true
                break
            }
            guard let i = try unused.firstIndex(where: { try issues($0, current) }) else { break }
            current = unused.remove(at: i)
        }
        guard anchored else {
            throw SignerCoreError("the intermediate certificate does not chain to a pinned Yubico attestation root")
        }
        guard attest.issuer == inter.subject, try inter.verifies(attest) else {
            throw SignerCoreError("the attestation certificate is not signed by the intermediate certificate")
        }
        guard attest.ecP256Point == point else {
            throw SignerCoreError("the attested public key is not this key")
        }
        guard let policy = attest.extensions[policyOID], policy.count >= 2 else {
            throw SignerCoreError("the attestation has no Yubico PIN/touch policy extension")
        }
        let r = Result(point: point, pinPolicy: policy[0], touchPolicy: policy[1])
        guard r.pinPolicy == 2 || r.pinPolicy == 3 else { throw SignerCoreError("attested PIN policy is not ONCE or ALWAYS") }
        guard r.touchPolicy == 2 else { throw SignerCoreError("attested touch policy is not ALWAYS") }
        return r
    }
}

/// PEM documents.
public enum PEM {
    public static func decode(_ bytes: [UInt8], label: String) throws -> [UInt8] {
        let text = String(decoding: bytes, as: UTF8.self)
        let begin = "-----BEGIN \(label)-----", end = "-----END \(label)-----"
        guard let b = text.range(of: begin), let e = text.range(of: end, range: b.upperBound..<text.endIndex) else {
            throw SignerCoreError("not a PEM \(label)")
        }
        let body = text[b.upperBound..<e.lowerBound].filter { !$0.isWhitespace }
        guard let der = Data(base64Encoded: String(body)) else { throw SignerCoreError("bad base64 in PEM \(label)") }
        return Array(der)
    }

    public static func encode(_ der: [UInt8], label: String) -> String {
        let b64 = Array(Base64.encode(der).utf8)
        var lines: [String] = []
        var i = 0
        while i < b64.count {
            lines.append(String(decoding: b64[i..<min(i + 64, b64.count)], as: UTF8.self))
            i += 64
        }
        return "-----BEGIN \(label)-----\n" + lines.joined(separator: "\n") + "\n-----END \(label)-----\n"
    }
}

/// A minimal DER reader for X.509.
struct DER {
    struct Node {
        let tag: UInt8
        /// The whole TLV.
        let raw: ArraySlice<UInt8>
        let value: ArraySlice<UInt8>
    }

    static func read(_ b: ArraySlice<UInt8>) throws -> (Node, ArraySlice<UInt8>) {
        guard b.count >= 2 else { throw SignerCoreError("truncated DER") }
        let s = b.startIndex
        let tag = b[s]
        var i = s + 1
        var len = Int(b[i])
        i += 1
        if len & 0x80 != 0 {
            let n = len & 0x7F
            guard n >= 1, n <= 3, i + n <= b.endIndex else { throw SignerCoreError("bad DER length") }
            len = 0
            for k in 0..<n { len = len << 8 | Int(b[i + k]) }
            i += n
        }
        guard i + len <= b.endIndex else { throw SignerCoreError("truncated DER value") }
        return (Node(tag: tag, raw: b[s..<(i + len)], value: b[i..<(i + len)]), b[(i + len)...])
    }

    static func children(_ v: ArraySlice<UInt8>) throws -> [Node] {
        var out: [Node] = []
        var rest = v
        while !rest.isEmpty {
            let (n, r) = try read(rest)
            out.append(n)
            rest = r
        }
        return out
    }

    static func oid(_ v: ArraySlice<UInt8>) -> String {
        let b = Array(v)
        guard let first = b.first else { return "" }
        var parts = [String(first / 40), String(first % 40)]
        var acc = 0
        for x in b.dropFirst() {
            acc = acc << 7 | Int(x & 0x7F)
            if x & 0x80 == 0 {
                parts.append(String(acc))
                acc = 0
            }
        }
        return parts.joined(separator: ".")
    }
}

/// The parts of an X.509 certificate the attestation check needs.
struct Certificate {
    let tbs: [UInt8]
    let signatureAlgorithm: String
    let signature: [UInt8]
    let issuer: [UInt8]
    let subject: [UInt8]
    let keyAlgorithm: String
    let keyCurve: String?
    /// The subjectPublicKey BIT STRING contents (PKCS#1 for RSA, X9.63 point for EC).
    let publicKey: [UInt8]
    let extensions: [String: [UInt8]]

    var ecP256Point: [UInt8]? {
        keyAlgorithm == "1.2.840.10045.2.1" && keyCurve == "1.2.840.10045.3.1.7" && publicKey.count == 65 ? publicKey : nil
    }

    static func bits(_ n: DER.Node) throws -> [UInt8] {
        guard n.tag == 0x03, let unused = n.value.first, unused == 0 else { throw SignerCoreError("bad BIT STRING") }
        return Array(n.value.dropFirst())
    }

    static func parse(_ der: [UInt8]) throws -> Certificate {
        let (cert, rest) = try DER.read(der[...])
        guard cert.tag == 0x30, rest.isEmpty else { throw SignerCoreError("not a certificate") }
        let top = try DER.children(cert.value)
        guard top.count == 3, top[0].tag == 0x30, top[1].tag == 0x30 else { throw SignerCoreError("not a certificate") }
        let sigAlg = try DER.children(top[1].value)
        guard let algOID = sigAlg.first, algOID.tag == 0x06 else { throw SignerCoreError("bad signature algorithm") }
        var f = try DER.children(top[0].value)
        if f.first?.tag == 0xA0 { f.removeFirst() }  // version
        guard f.count >= 6 else { throw SignerCoreError("bad tbsCertificate") }
        let spki = try DER.children(f[5].value)
        guard spki.count == 2, spki[0].tag == 0x30 else { throw SignerCoreError("bad public key info") }
        let alg = try DER.children(spki[0].value)
        guard let keyAlg = alg.first, keyAlg.tag == 0x06 else { throw SignerCoreError("bad key algorithm") }
        let curve = alg.count > 1 && alg[1].tag == 0x06 ? DER.oid(alg[1].value) : nil
        var exts: [String: [UInt8]] = [:]
        if let e = f.dropFirst(6).first(where: { $0.tag == 0xA3 }) {
            let (seq, _) = try DER.read(e.value)
            for ext in try DER.children(seq.value) {
                let parts = try DER.children(ext.value)
                guard let o = parts.first, o.tag == 0x06, let val = parts.last, val.tag == 0x04 else { continue }
                exts[DER.oid(o.value)] = Array(val.value)
            }
        }
        return Certificate(tbs: Array(top[0].raw), signatureAlgorithm: DER.oid(algOID.value), signature: try bits(top[2]),
                           issuer: Array(f[2].raw), subject: Array(f[4].raw), keyAlgorithm: DER.oid(keyAlg.value),
                           keyCurve: curve, publicKey: try bits(spki[1]), extensions: exts)
    }

    /// True if `child`'s signature verifies with this certificate's key.
    func verifies(_ child: Certificate) throws -> Bool {
        let algorithm: SecKeyAlgorithm
        switch child.signatureAlgorithm {
        case "1.2.840.113549.1.1.11": algorithm = .rsaSignatureMessagePKCS1v15SHA256
        case "1.2.840.113549.1.1.12": algorithm = .rsaSignatureMessagePKCS1v15SHA384
        case "1.2.840.10045.4.3.2": algorithm = .ecdsaSignatureMessageX962SHA256
        case "1.2.840.10045.4.3.3": algorithm = .ecdsaSignatureMessageX962SHA384
        default: throw SignerCoreError("unsupported certificate signature algorithm \(child.signatureAlgorithm)")
        }
        let type: CFString
        switch keyAlgorithm {
        case "1.2.840.113549.1.1.1": type = kSecAttrKeyTypeRSA
        case "1.2.840.10045.2.1": type = kSecAttrKeyTypeECSECPrimeRandom
        default: throw SignerCoreError("unsupported issuer key algorithm \(keyAlgorithm)")
        }
        let attrs: [CFString: Any] = [kSecAttrKeyType: type, kSecAttrKeyClass: kSecAttrKeyClassPublic]
        guard let key = SecKeyCreateWithData(Data(publicKey) as CFData, attrs as CFDictionary, nil) else {
            throw SignerCoreError("cannot load the issuer's public key")
        }
        return SecKeyVerifySignature(key, algorithm, Data(child.tbs) as CFData, Data(child.signature) as CFData, nil)
    }
}

/// The pinned Yubico attestation roots and the intermediates allowed between a device's f9
/// certificate and a root.
public struct YubicoAttestationTrust: Sendable {
    /// Firmware 5.7.4+ needs two links (PIV Attestation B2 1, Attestation Intermediate B 1).
    public static let maxLinks = 2
    public var roots: [[UInt8]]
    public var intermediates: [[UInt8]]

    public init(roots: [[UInt8]], intermediates: [[UInt8]] = []) {
        self.roots = roots
        self.intermediates = intermediates
    }
}

/// The Yubico attestation certificates this tool pins (FORMAT §8.3 item 5; the certificates and their
/// sources are in YubicoPins.swift).
public enum YubicoPIVRootCA {
    /// The pinned roots and intermediates as DER, each checked against its pinned SHA-256.
    public static func trust() throws -> YubicoAttestationTrust {
        func der(_ pin: YubicoPins.Pin) throws -> [UInt8] {
            let der = try PEM.decode(Array(pin.pem.utf8), label: "CERTIFICATE")
            guard Hex.encode(ShipsideCrypto.sha256(der)) == pin.sha256 else {
                throw SignerCoreError("the bundled \(pin.name) certificate does not match its pinned SHA-256")
            }
            return der
        }
        return YubicoAttestationTrust(roots: try YubicoPins.roots.map(der), intermediates: try YubicoPins.intermediates.map(der))
    }

    /// The pinned names and digests, for the ceremony record.
    public static var pinned: [(name: String, sha256: String)] {
        (YubicoPins.roots + YubicoPins.intermediates).map { ($0.name, $0.sha256) }
    }
}

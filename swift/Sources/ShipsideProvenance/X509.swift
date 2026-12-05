import CryptoKit
import Foundation

enum OID {
    static let ecPublicKey = "1.2.840.10045.2.1"
    static let p256 = "1.2.840.10045.3.1.7"
    static let p384 = "1.3.132.0.34"
    static let ecdsaSHA256 = "1.2.840.10045.4.3.2"
    static let ecdsaSHA384 = "1.2.840.10045.4.3.3"
    static let sha256 = "2.16.840.1.101.3.4.2.1"
    static let sha384 = "2.16.840.1.101.3.4.2.2"
    static let sha512 = "2.16.840.1.101.3.4.2.3"
    static let keyUsage = "2.5.29.15"
    static let extKeyUsage = "2.5.29.37"
    static let basicConstraints = "2.5.29.19"
    static let subjectAltName = "2.5.29.17"
    static let ekuCodeSigning = "1.3.6.1.5.5.7.3.3"
    static let ekuTimeStamping = "1.3.6.1.5.5.7.3.8"
    static let commonName = "2.5.4.3"
    static let organization = "2.5.4.10"

    // CMS / RFC 3161
    static let signedData = "1.2.840.113549.1.7.2"
    static let tstInfo = "1.2.840.113549.1.9.16.1.4"
    static let contentType = "1.2.840.113549.1.9.3"
    static let messageDigest = "1.2.840.113549.1.9.4"

    // Fulcio certificate extensions, 1.3.6.1.4.1.57264.1.* (v2: DER UTF8String values).
    static let fulcioPrefix = "1.3.6.1.4.1.57264.1."
    static let fulcioIssuerV2 = "1.3.6.1.4.1.57264.1.8"
    static let fulcioBuildSignerURI = "1.3.6.1.4.1.57264.1.9"
    static let fulcioBuildSignerDigest = "1.3.6.1.4.1.57264.1.10"
    static let fulcioRunnerEnvironment = "1.3.6.1.4.1.57264.1.11"
    static let fulcioSourceRepositoryURI = "1.3.6.1.4.1.57264.1.12"
    static let fulcioSourceRepositoryDigest = "1.3.6.1.4.1.57264.1.13"
    static let fulcioRunInvocationURI = "1.3.6.1.4.1.57264.1.21"
}

/// A public key found in a certificate or trust root.
enum PublicKey: Equatable {
    case p256([UInt8])  // 65-byte uncompressed point
    case p384([UInt8])  // 97-byte uncompressed point

    /// Parses a SubjectPublicKeyInfo.
    static func fromSPKI<C: Collection>(_ der: C) throws -> PublicKey where C.Element == UInt8 {
        try fromSPKI(node: DERNode.parse(der))
    }

    static func fromSPKI(node: DERNode) throws -> PublicKey {
        let spki = try node.elements()
        guard spki.count == 2 else { throw DERError.malformed("spki") }
        let alg = try spki[0].elements()
        guard alg.count == 2, try alg[0].oid() == OID.ecPublicKey else {
            throw ProvenanceFailure.unsupportedKey
        }
        let curve = try alg[1].oid()
        let point = Array(try spki[1].bitStringBytes())
        switch curve {
        case OID.p256:
            guard point.count == 65, point[0] == 4, (try? P256.Signing.PublicKey(x963Representation: point)) != nil else {
                throw ProvenanceFailure.unsupportedKey
            }
            return .p256(point)
        case OID.p384:
            guard point.count == 97, point[0] == 4, (try? P384.Signing.PublicKey(x963Representation: point)) != nil else {
                throw ProvenanceFailure.unsupportedKey
            }
            return .p384(point)
        default:
            throw ProvenanceFailure.unsupportedKey
        }
    }

    /// Verifies a DER ECDSA signature over `message`, hashing with `hash`.
    func verify(signature: [UInt8], message: [UInt8], hash: HashAlgorithm) -> Bool {
        let data = Data(message)
        switch self {
        case let .p256(point):
            guard let key = try? P256.Signing.PublicKey(x963Representation: point),
                  let sig = try? P256.Signing.ECDSASignature(derRepresentation: signature) else { return false }
            switch hash {
            case .sha256: return key.isValidSignature(sig, for: SHA256.hash(data: data))
            case .sha384: return key.isValidSignature(sig, for: SHA384.hash(data: data))
            case .sha512: return key.isValidSignature(sig, for: SHA512.hash(data: data))
            }
        case let .p384(point):
            guard let key = try? P384.Signing.PublicKey(x963Representation: point),
                  let sig = try? P384.Signing.ECDSASignature(derRepresentation: signature) else { return false }
            switch hash {
            case .sha256: return key.isValidSignature(sig, for: SHA256.hash(data: data))
            case .sha384: return key.isValidSignature(sig, for: SHA384.hash(data: data))
            case .sha512: return key.isValidSignature(sig, for: SHA512.hash(data: data))
            }
        }
    }
}

enum HashAlgorithm {
    case sha256, sha384, sha512

    init(digestOID: String) throws {
        switch digestOID {
        case OID.sha256: self = .sha256
        case OID.sha384: self = .sha384
        case OID.sha512: self = .sha512
        default: throw ProvenanceFailure.unsupportedAlgorithm
        }
    }

    init(signatureOID: String) throws {
        switch signatureOID {
        case OID.ecdsaSHA256: self = .sha256
        case OID.ecdsaSHA384: self = .sha384
        default: throw ProvenanceFailure.unsupportedAlgorithm
        }
    }

    func digest<C: Collection>(_ bytes: C) -> [UInt8] where C.Element == UInt8 {
        let data = Data(bytes)
        switch self {
        case .sha256: return Array(SHA256.hash(data: data))
        case .sha384: return Array(SHA384.hash(data: data))
        case .sha512: return Array(SHA512.hash(data: data))
        }
    }
}

struct Extension {
    let critical: Bool
    let value: ArraySlice<UInt8>
}

/// The parts of an X.509 v3 certificate that provenance checks need.
struct Certificate {
    let der: [UInt8]
    let tbs: ArraySlice<UInt8>
    let serial: [UInt8]
    let issuerRaw: ArraySlice<UInt8>
    let subjectRaw: ArraySlice<UInt8>
    let notBefore: Date
    let notAfter: Date
    let publicKey: PublicKey
    let signatureHash: HashAlgorithm
    let signature: [UInt8]
    let extensions: [String: Extension]

    init<C: Collection>(der bytes: C) throws where C.Element == UInt8 {
        der = Array(bytes)
        let top = try DERNode.parse(der).elements()
        guard top.count == 3 else { throw DERError.malformed("certificate") }
        tbs = top[0].raw
        let sigAlg = try top[1].elements()
        guard !sigAlg.isEmpty else { throw DERError.malformed("signature algorithm") }
        signatureHash = try HashAlgorithm(signatureOID: sigAlg[0].oid())
        signature = Array(try top[2].bitStringBytes())

        var fields = try top[0].elements()
        guard let v = fields.first, v.tag == 0xA0, try v.explicitChild().smallInteger() == 2 else {
            throw DERError.malformed("certificate must be v3")
        }
        fields.removeFirst()
        guard fields.count >= 6 else { throw DERError.malformed("tbs") }
        serial = try fields[0].unsignedInteger()
        let innerAlg = try fields[1].elements()
        guard try innerAlg.first?.oid() == sigAlg[0].oid() else { throw DERError.malformed("signature algorithm mismatch") }
        issuerRaw = try fields[2].expect(0x30).raw
        let validity = try fields[3].elements()
        guard validity.count == 2 else { throw DERError.malformed("validity") }
        notBefore = try validity[0].time()
        notAfter = try validity[1].time()
        subjectRaw = try fields[4].expect(0x30).raw
        publicKey = try PublicKey.fromSPKI(node: fields[5])

        var exts: [String: Extension] = [:]
        for f in fields.dropFirst(6) where f.tag == 0xA3 {
            for e in try f.explicitChild().elements() {
                let parts = try e.elements()
                guard parts.count == 2 || parts.count == 3 else { throw DERError.malformed("extension") }
                let oid = try parts[0].oid()
                var critical = false
                if parts.count == 3 {
                    guard parts[1].tag == 0x01, parts[1].value.count == 1 else { throw DERError.malformed("critical") }
                    critical = parts[1].value.first == 0xFF
                }
                guard exts[oid] == nil else { throw DERError.malformed("duplicate extension \(oid)") }
                exts[oid] = Extension(critical: critical, value: try parts[parts.count - 1].octetString())
            }
        }
        extensions = exts
    }

    /// A Fulcio v2 extension value (DER UTF8String inside the extension's OCTET STRING).
    func fulcioString(_ oid: String) throws -> String? {
        guard let ext = extensions[oid] else { return nil }
        return try DERNode.parse(ext.value).utf8String()
    }

    /// Extended key usage OIDs, or nil when the extension is absent.
    func extendedKeyUsages() throws -> [String]? {
        guard let ext = extensions[OID.extKeyUsage] else { return nil }
        return try DERNode.parse(ext.value).elements().map { try $0.oid() }
    }

    /// Key usage bit 0 (digitalSignature), or nil when absent.
    func hasDigitalSignatureUsage() throws -> Bool? {
        guard let ext = extensions[OID.keyUsage] else { return nil }
        let node = try DERNode.parse(ext.value)
        guard node.tag == 0x03, node.value.count >= 2 else { return false }
        return node.value[node.value.startIndex + 1] & 0x80 != 0
    }

    /// The subject commonName, for display in transparency descriptions.
    func subjectCommonName() -> String? {
        guard let rdns = try? DERNode.parse(subjectRaw).elements() else { return nil }
        for rdn in rdns {
            for atv in (try? rdn.elements(0x31)) ?? [] {
                guard let p = try? atv.elements(), p.count == 2, (try? p[0].oid()) == OID.commonName else { continue }
                return String(bytes: p[1].value, encoding: .utf8)
            }
        }
        return nil
    }

    /// Checks that `issuer` signed this certificate (no other path checks).
    func isSigned(by issuer: Certificate) -> Bool {
        issuer.publicKey.verify(signature: signature, message: Array(tbs), hash: signatureHash)
    }

    func isValid(at date: Date) -> Bool {
        date >= notBefore && date <= notAfter
    }
}

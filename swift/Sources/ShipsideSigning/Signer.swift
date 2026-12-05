import CryptoKit
import Foundation
import ShipsideVerify

/// A hardware signer: makes a DER ECDSA P-256 signature over a 32-byte signing digest, used as-is.
public protocol ShipsideSigner {
    /// The 65-byte uncompressed public point.
    var publicPoint: [UInt8] { get }
    /// `x-shipside-hardware` for this key.
    var hardware: String { get }
    /// Signs the 32-byte digest itself (no second hash) and returns ASN.1 DER `ECDSA-Sig-Value`.
    func sign(digest: [UInt8]) async throws -> [UInt8]
}

extension ShipsideSigner {
    /// The Shipside key object (FORMAT §3).
    public var keyObject: KeyObject { KeyObject.make(point: publicPoint, hardware: hardware) }
    /// `hex(SHA-256(canonical(key object)))`.
    public var keyId: String { keyObject.keyId }

    /// Signs and checks the result with ShipsideVerify before returning it: the signature must
    /// be strict DER (FORMAT §3) and verify by this key over the digest.
    public func signChecked(digest: [UInt8]) async throws -> [UInt8] {
        guard let d = RawSHA256Digest(digest) else { throw SignerError.badDigest }
        let der = try await sign(digest: digest)
        guard ShipsideCrypto.verify(derSignature: der, point: publicPoint, digest: d) else {
            throw SignerError.selfCheckFailed
        }
        return der
    }
}

public enum SignerError: Error, CustomStringConvertible, Equatable {
    case badDigest
    case selfCheckFailed
    case unavailable(String)
    case keyNotFound(String)
    case keyExists(String)
    case io(String)
    case card(String)
    case wrongPIN(retriesLeft: Int)
    case pinBlocked
    case invalidPIN

    public var description: String {
        switch self {
        case .badDigest: return "the digest to sign must be 32 bytes"
        case .selfCheckFailed: return "the signature made by the key does not verify; refusing to use it"
        case .unavailable(let s): return "signer unavailable: \(s)"
        case .keyNotFound(let s): return "key not found: \(s)"
        case .keyExists(let s): return "key already exists: \(s)"
        case .io(let s): return "I/O error: \(s)"
        case .card(let s): return "smart card error: \(s)"
        case .wrongPIN(let n): return "wrong PIN, \(n) attempts left"
        case .pinBlocked: return "PIN blocked"
        case .invalidPIN: return "a PIV PIN is 6 to 8 characters"
        }
    }
}

/// A signature file `{"keyid":"…","sig":"…"}` (FORMAT §9), as canonical Shipside JSON.
public func signatureFile(keyId: String, der: [UInt8]) -> [UInt8] {
    ShipsideJSON.canonical(.object(["keyid": .string(keyId), "sig": .string(Base64.encode(der))]))
}

/// An in-memory software P-256 key labelled `dev`, for tests and local development only.
/// It is not hardware-backed; ceremonies never enroll such a key (DESIGN D1).
public struct SoftwareDevSigner: ShipsideSigner {
    public let privateKey: P256.Signing.PrivateKey
    public var publicPoint: [UInt8] { Array(privateKey.publicKey.x963Representation) }
    public var hardware: String { "dev" }

    public init(privateKey: P256.Signing.PrivateKey = P256.Signing.PrivateKey()) {
        self.privateKey = privateKey
    }

    public func sign(digest: [UInt8]) async throws -> [UInt8] {
        try signSync(digest: digest)
    }

    /// Synchronous variant for tests.
    public func signSync(digest: [UInt8]) throws -> [UInt8] {
        guard let d = RawSHA256Digest(digest) else { throw SignerError.badDigest }
        return ShipsideCrypto.encodeDERSignature(raw: Array(try privateKey.signature(for: d).rawRepresentation))
    }
}

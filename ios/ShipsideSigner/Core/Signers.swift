import CryptoKit
import Foundation
import LocalAuthentication
import Security
import ShipsideSigning
import ShipsideVerify

/// The original, unlabelled item stays in place. Only a verified role can select it.
struct EnclaveSlot: Hashable, Identifiable {
    let channel: String?
    static let legacy = EnclaveSlot(channel: nil)
    private static let prefix = "secure-enclave-key."
    private init(channel: String?) { self.channel = channel }

    init?(_ channel: String) {
        guard ShipsideID.isValid(channel) else { return nil }
        self.channel = channel
    }

    var id: String { channel.map { Self.prefix + $0 } ?? "secure-enclave-key" }
    var title: String { channel ?? "Original key" }

    static func stored() throws -> [Self] {
        try Keychain.accounts().sorted().compactMap { name in
            if name == legacy.id { return .legacy }
            guard name.hasPrefix(prefix) else { return nil }
            return Self(String(name.dropFirst(prefix.count)))
        }
    }

    static func eligible(for channel: String, accepts: (EnclaveSlot, KeyObject) -> Bool) throws -> [Self] {
        try stored().filter { slot in
            guard slot.channel == nil || slot.channel == channel,
                  let key = try? EnclaveSigner.load(slot).keyObject else { return false }
            return accepts(slot, key)
        }
    }
}

/// Each Secure Enclave key created in this app: P-256, access control
/// `.privateKeyUsage + .biometryCurrentSet` (Face ID / Touch ID for every signature; the key
/// becomes unusable if the enrolled biometrics change). The Keychain stores only CryptoKit's
/// encrypted `dataRepresentation`, which only this device's Secure Enclave can use.
struct EnclaveSigner: ShipsideSigner {
    let key: SecureEnclave.P256.Signing.PrivateKey

    var publicPoint: [UInt8] { Array(key.publicKey.x963Representation) }
    var hardware: String { "secure-enclave" }

    static var isAvailable: Bool { SecureEnclave.isAvailable }

    static func create(_ slot: EnclaveSlot) throws -> EnclaveSigner {
        guard SecureEnclave.isAvailable else { throw AppError.unavailable }
        guard slot.channel != nil, try Keychain.read(account: slot.id) == nil else { throw AppError.keychain }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           [.privateKeyUsage, .biometryCurrentSet], &error) else {
            throw AppError.unavailable
        }
        let key: SecureEnclave.P256.Signing.PrivateKey
        do {
            key = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: false, accessControl: access)
        } catch {
            throw AppError.unavailable
        }
        try Keychain.insert(key.dataRepresentation, account: slot.id)
        return EnclaveSigner(key: key)
    }

    static func load(_ slot: EnclaveSlot, context: LAContext? = nil) throws -> EnclaveSigner {
        guard let handle = try Keychain.read(account: slot.id) else { throw AppError.keychain }
        do {
            return EnclaveSigner(key: try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: handle,
                                                                               authenticationContext: context))
        } catch {
            throw AppError.keychain
        }
    }

    func sign(digest: [UInt8]) async throws -> [UInt8] {
        guard let d = RawSHA256Digest(digest) else { throw SignerError.badDigest }
        // The Secure Enclave asks for Face ID here (the system shows NSFaceIDUsageDescription).
        let sig = try key.signature(for: d)
        return ShipsideCrypto.encodeDERSignature(raw: Array(sig.rawRepresentation))
    }
}

#if DEBUG
/// DEV builds only: a software P-256 key labelled `"x-shipside-hardware": "dev"`, for the
/// Simulator, where there is no Secure Enclave. A dev key must never be listed in a production
/// root; the ceremony refuses any key labelled dev.
enum DevKey {
    static let account = "dev-software-key"

    static func load() -> SoftwareDevSigner? {
        guard let raw = Keychain.get(account: account),
              let key = try? P256.Signing.PrivateKey(rawRepresentation: raw) else { return nil }
        return SoftwareDevSigner(privateKey: key)
    }

    static func loadOrCreate() throws -> SoftwareDevSigner {
        if let s = load() { return s }
        let key = P256.Signing.PrivateKey()
        try Keychain.set(key.rawRepresentation, account: account)
        return SoftwareDevSigner(privateKey: key)
    }

    static func delete() { Keychain.delete(account: account) }
}
#endif

/// Signing output (FORMAT §9 signature file and the one-line PR comment form).
struct SignatureOutput: Equatable {
    let releaseId: String
    let keyId: String
    let der: [UInt8]
    /// The signer's 65-byte point (for the holder shown after signing).
    var point: [UInt8] = []

    /// `{"keyid":"…","sig":"…"}`, canonical Shipside JSON.
    var fileContent: String { String(decoding: signatureFile(keyId: keyId, der: der), as: UTF8.self) }
    var fileName: String { "\(keyId).json" }
    /// `shipside-sig/v1 <release id> <key id> <base64 sig>`
    var comment: String { "shipside-sig/v1 \(releaseId) \(keyId) \(Base64.encode(der))" }
}

enum Signing {
    /// Signs the release id (the signing digest) after the review passed, checking the result
    /// with ShipsideVerify (`signChecked`) and once more here against the review's own bytes.
    static func sign(_ review: ReviewResult, with signer: ShipsideSigner,
                     firstReleaseConfirmed: Bool = false) async throws -> SignatureOutput {
        guard review.isSignable, let id = review.releaseId, let digest = review.signingDigest else { throw AppError.signer }
        // FORMAT §8.2.2: a first release needs the signer's explicit extra confirmation.
        if review.isFirstRelease && !firstReleaseConfirmed { throw AppError.firstRelease }
        // The statement bytes still hash to the reviewed id.
        let recomputed = ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.release, payload: review.statementPayload)
        guard recomputed == digest else { throw AppError.releaseId }
        let der: [UInt8]
        do {
            der = try await signer.signChecked(digest: digest)
        } catch let e as SignerError {
            switch e {
            case .wrongPIN: throw AppError.wrongPIN
            case .pinBlocked: throw AppError.pinBlocked
            default: throw AppError.signer
            }
        } catch let e as AppError {
            throw e
        } catch {
            throw AppError.signer
        }
        guard let d = RawSHA256Digest(digest), ShipsideCrypto.verify(derSignature: der, point: signer.publicPoint, digest: d) else {
            throw AppError.signer
        }
        return SignatureOutput(releaseId: id, keyId: signer.keyId, der: der, point: signer.publicPoint)
    }
}

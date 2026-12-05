import Foundation
import ShipsideVerify
import YubiKit

/// A YubiKey PIV slot 9c key through Yubico's YubiKit: NFC, USB-C and Lightning on iOS
/// (and USB on macOS). This is the backend the iOS signer app uses.
///
/// The card signs the 32-byte signing digest itself (`.prehashed(.sha256)`, no hashing on the
/// host or the card). PIN policy and touch policy are enforced by the YubiKey.
public final class YubiKitPIVSigner: ShipsideSigner {
    public let publicPoint: [UInt8]
    public var hardware: String { "yubikey-piv" }
    public let touchPolicy: PIV.SlotMetadata?
    let session: PIVSession
    let pinProvider: () async throws -> String

    init(session: PIVSession, point: [UInt8], pinProvider: @escaping () async throws -> String) {
        self.session = session
        self.publicPoint = point
        self.touchPolicy = nil
        self.pinProvider = pinProvider
    }

    /// Opens a PIV session on `connection` and reads slot 9c's public key with GET METADATA.
    public static func open(connection: SmartCardConnection,
                            pinProvider: @escaping () async throws -> String) async throws -> YubiKitPIVSigner {
        let session = try await PIVSession.makeSession(connection: connection)
        let point = try await publicKey(session: session)
        return YubiKitPIVSigner(session: session, point: point, pinProvider: pinProvider)
    }

    #if os(iOS)
    /// Opens a connection over NFC (the system NFC sheet shows `alertMessage`).
    public static func openNFC(alertMessage: String,
                               pinProvider: @escaping () async throws -> String) async throws -> YubiKitPIVSigner {
        let connection = try await NFCSmartCardConnection(alertMessage: alertMessage)
        return try await open(connection: connection, pinProvider: pinProvider)
    }
    #endif

    /// Opens a wired connection: Lightning on Lightning devices, otherwise USB-C.
    public static func openWired(pinProvider: @escaping () async throws -> String) async throws -> YubiKitPIVSigner {
        let connection = try await WiredSmartCardConnection.makeConnection()
        return try await open(connection: connection, pinProvider: pinProvider)
    }

    static func publicKey(session: PIVSession) async throws -> [UInt8] {
        let metadata = try await session.getMetadata(in: .signature)
        guard case .ec(.secp256r1) = metadata.keyType, case .ec(let ec) = metadata.publicKey else {
            throw SignerError.card("slot 9c does not hold an ECC P-256 key")
        }
        let point = Array(ec.x963)
        guard ShipsideCrypto.publicKey(point: point) != nil else {
            throw SignerError.card("slot 9c public key is not a valid P-256 point")
        }
        return point
    }

    public func sign(digest: [UInt8]) async throws -> [UInt8] {
        guard digest.count == 32 else { throw SignerError.badDigest }
        let pin = try await pinProvider()
        switch try await session.verifyPin(pin) {
        case .success: break
        case .fail(let retries): throw SignerError.wrongPIN(retriesLeft: retries)
        case .pinLocked: throw SignerError.pinBlocked
        }
        let der = try await session.sign(Data(digest), in: .signature, keyType: .ec(.secp256r1),
                                         using: .prehashed(.sha256))
        return Array(der)
    }
}

#if os(macOS)
import CryptoTokenKit
import Foundation
import ShipsideVerify

/// A YubiKey PIV slot 9c key on macOS, over CryptoTokenKit's raw smart card APDU interface.
///
/// The key is generated on the YubiKey at the ceremony with `ykman` (P-256, PIN policy ALWAYS,
/// touch policy ALWAYS); this type only reads the public key (GET METADATA) and signs
/// (VERIFY PIN, then GENERAL AUTHENTICATE). With touch policy ALWAYS the user must touch the
/// key for each signature.
public final class YubiKeyPIVSigner: ShipsideSigner {
    let card: TKSmartCard
    let client: PIVClient
    public let metadata: PIV.SlotMetadata
    public let readerName: String
    /// Called once per signature to obtain the PIN; never logged or stored.
    let pinProvider: () throws -> String

    public var publicPoint: [UInt8] { metadata.point }
    public var hardware: String { "yubikey-piv" }

    init(card: TKSmartCard, readerName: String, metadata: PIV.SlotMetadata, client: PIVClient,
         pinProvider: @escaping () throws -> String) {
        self.card = card
        self.readerName = readerName
        self.metadata = metadata
        self.client = client
        self.pinProvider = pinProvider
    }

    deinit {
        card.endSession()
    }

    /// Connects to the single YubiKey reader present, selects PIV and reads slot 9c's metadata.
    public static func connect(pinProvider: @escaping () throws -> String) async throws -> YubiKeyPIVSigner {
        guard let manager = TKSmartCardSlotManager.default else {
            throw SignerError.unavailable("CryptoTokenKit smart card services are not available")
        }
        let names = manager.slotNames.filter { $0.localizedCaseInsensitiveContains("yubi") }
        guard !names.isEmpty else { throw SignerError.unavailable("no YubiKey reader found; insert the YubiKey") }
        guard names.count == 1 else {
            throw SignerError.unavailable("more than one YubiKey is connected; leave only one inserted")
        }
        guard let slot = await manager.getSlot(withName: names[0]), let card = slot.makeSmartCard() else {
            throw SignerError.unavailable("cannot open the YubiKey reader")
        }
        let began = try await card.beginSession()
        guard began else { throw SignerError.unavailable("cannot begin a smart card session") }
        let client = PIVClient { apdu in
            Array(try await card.transmit(Data(apdu)))
        }
        do {
            try await client.select()
            let md = try await client.metadata()
            return YubiKeyPIVSigner(card: card, readerName: names[0], metadata: md, client: client,
                                    pinProvider: pinProvider)
        } catch {
            card.endSession()
            throw error
        }
    }

    /// The slot 9c attestation certificate and the f9 intermediate certificate (DER), as `ykman piv keys attest` reads them.
    public func attestation() async throws -> (attest: [UInt8], intermediate: [UInt8]) {
        try await client.select()
        return (try await client.attestation(), try await client.attestationIntermediate())
    }

    public func sign(digest: [UInt8]) async throws -> [UInt8] {
        guard digest.count == 32 else { throw SignerError.badDigest }
        try await client.select()
        var pin = try pinProvider()
        defer { pin = String(repeating: "\0", count: pin.utf8.count) }
        try await client.verifyPIN(pin)
        return try await client.sign(digest: digest)
    }
}
#endif

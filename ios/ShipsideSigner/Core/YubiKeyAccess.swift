import Foundation
import ShipsideSigning
import YubiKit

enum YubiKeyTransport: String, CaseIterable, Identifiable {
    case nfc, wired
    var id: String { rawValue }
    var title: String { self == .nfc ? "YubiKey (NFC)" : "YubiKey (USB-C / Lightning)" }
}

/// Opens a YubiKey PIV session (slot 9c), runs `body`, and closes the connection. The PIN is
/// passed through to the card in VERIFY PIN; it is never logged or stored.
enum YubiKeyAccess {
    static func with<T>(_ transport: YubiKeyTransport, pin: @escaping @Sendable () -> String,
                        _ body: (YubiKitPIVSigner) async throws -> T) async throws -> T {
        let connection: SmartCardConnection
        do {
            switch transport {
            case .nfc:
                #if os(iOS)
                connection = try await NFCSmartCardConnection(alertMessage: "Hold your YubiKey near the top of the iPhone.")
                #else
                throw AppError.unavailable
                #endif
            case .wired:
                connection = try await WiredSmartCardConnection.makeConnection()
            }
        } catch {
            throw AppError.unavailable
        }
        do {
            let signer = try await YubiKitPIVSigner.open(connection: connection, pinProvider: { pin() })
            let result = try await body(signer)
            #if os(iOS)
            if let nfc = connection as? NFCSmartCardConnection { await nfc.close(message: "Done") } else { await connection.close(error: nil) }
            #else
            await connection.close(error: nil)
            #endif
            return result
        } catch {
            await connection.close(error: error)
            throw error
        }
    }
}

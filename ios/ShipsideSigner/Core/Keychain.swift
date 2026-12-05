import Foundation
import Security

/// Generic-password Keychain items, this device only, available when unlocked.
enum Keychain {
    static let service = "dev.shipside.signer"

    static func set(_ data: Data, account: String) throws {
        delete(account: account)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: data,
        ]
        guard SecItemAdd(query as CFDictionary, nil) == errSecSuccess else { throw AppError.keychain }
    }

    static func get(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess else { return nil }
        return out as? Data
    }

    @discardableResult
    static func delete(account: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        return SecItemDelete(query as CFDictionary) == errSecSuccess
    }
}

/// The optional read-only GitHub token (settings screen). It is never displayed after saving.
enum GitHubToken {
    static let account = "github-token"

    static var value: String? {
        Keychain.get(account: account).flatMap { String(data: $0, encoding: .utf8) }
    }

    static var isSet: Bool { value != nil }

    static func save(_ token: String) throws {
        let t = token.trimmingCharacters(in: .whitespacesAndNewlines)
        // GitHub tokens are short printable ASCII; anything else is refused.
        guard !t.isEmpty, t.utf8.count <= 255, t.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7F }) else {
            throw AppError.keychain
        }
        try Keychain.set(Data(t.utf8), account: account)
    }

    static func clear() { Keychain.delete(account: account) }
}

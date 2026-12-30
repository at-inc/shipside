import Foundation
import Security

/// Generic-password Keychain items, this device only, available when unlocked.
enum Keychain {
    static let service = "dev.shipside.signer"

    static func set(_ data: Data, account: String) throws {
        // Never delete a working item before its replacement is safely stored.
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecItemNotFound { try insert(data, account: account) }
        else if status != errSecSuccess { throw AppError.keychain }
    }

    static func insert(_ data: Data, account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: data,
        ]
        guard SecItemAdd(query as CFDictionary, nil) == errSecSuccess else { throw AppError.keychain }
    }

    static func accounts() throws -> [String] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let items = result as? [[String: Any]] else { throw AppError.keychain }
        return items.compactMap { $0[kSecAttrAccount as String] as? String }
    }

    static func get(account: String) -> Data? { try? read(account: account) }

    static func read(account: String) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = out as? Data else { throw AppError.keychain }
        return data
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

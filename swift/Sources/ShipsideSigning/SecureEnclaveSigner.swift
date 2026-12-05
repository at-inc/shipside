import CryptoKit
import Foundation
import LocalAuthentication
import Security
import ShipsideVerify

/// An Apple Secure Enclave P-256 key (CryptoKit).
///
/// Production keys require user presence (Touch ID, Face ID or the device password) for every
/// signature; `dev` keys only require the device to be unlocked, so automated tests can sign
/// without a prompt. The key never leaves the Secure Enclave: what is persisted is CryptoKit's
/// `dataRepresentation`, an encrypted handle that only this device's Secure Enclave can use.
public struct SecureEnclaveSigner: ShipsideSigner {
    public let label: String
    public let isDev: Bool
    let key: SecureEnclave.P256.Signing.PrivateKey

    public var publicPoint: [UInt8] { Array(key.publicKey.x963Representation) }
    public var hardware: String { isDev ? "dev" : "secure-enclave" }

    public static var isAvailable: Bool { SecureEnclave.isAvailable }

    /// Creates a new key. Production keys use `[.privateKeyUsage, .userPresence]`.
    public static func create(label: String, dev: Bool, store: SecureEnclaveKeyStore) throws -> SecureEnclaveSigner {
        guard SecureEnclave.isAvailable else { throw SignerError.unavailable("this device has no Secure Enclave") }
        guard SecureEnclaveKeyStore.isValidLabel(label) else { throw SignerError.io("invalid label") }
        if store.exists(label: label) { throw SignerError.keyExists(store.handlePath(label: label)) }
        let flags: SecAccessControlCreateFlags = dev ? [.privateKeyUsage] : [.privateKeyUsage, .userPresence]
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(kCFAllocatorDefault,
                                                           kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                           flags, &error)
        else {
            throw SignerError.unavailable("access control: \(error.map { String(describing: $0.takeRetainedValue()) } ?? "unknown")")
        }
        let key: SecureEnclave.P256.Signing.PrivateKey
        do {
            key = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: false, accessControl: access)
        } catch {
            throw SignerError.unavailable("Secure Enclave key creation failed: \(error)")
        }
        let signer = SecureEnclaveSigner(label: label, isDev: dev, key: key)
        try store.save(label: label, handle: Array(key.dataRepresentation), keyObject: signer.keyObject)
        return signer
    }

    /// Loads a key created earlier on this device.
    public static func load(label: String, store: SecureEnclaveKeyStore,
                            context: LAContext? = nil) throws -> SecureEnclaveSigner {
        let (handle, keyObject) = try store.load(label: label)
        let key: SecureEnclave.P256.Signing.PrivateKey
        do {
            key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: Data(handle),
                                                            authenticationContext: context)
        } catch {
            throw SignerError.unavailable("cannot open the Secure Enclave key: \(error)")
        }
        guard Array(key.publicKey.x963Representation) == keyObject.point else {
            throw SignerError.io("the stored key object does not match the Secure Enclave key")
        }
        return SecureEnclaveSigner(label: label, isDev: keyObject.hardware == "dev", key: key)
    }

    public func sign(digest: [UInt8]) async throws -> [UInt8] {
        guard let d = RawSHA256Digest(digest) else { throw SignerError.badDigest }
        // signature(for: Digest) signs the digest as-is.
        let signature: P256.Signing.ECDSASignature
        do {
            signature = try key.signature(for: d)
        } catch {
            throw SignerError.unavailable("Secure Enclave signing failed: \(error)")
        }
        return ShipsideCrypto.encodeDERSignature(raw: Array(signature.rawRepresentation))
    }
}

/// Where Secure Enclave key handles live: `<dir>/<label>.se-key` (the handle, mode 0600) and
/// `<dir>/<label>.key.json` (the public key object).
public struct SecureEnclaveKeyStore {
    public let directory: URL

    public init(directory: URL) {
        self.directory = directory
    }

    #if os(macOS)
    /// `~/.shipside-signer`, with the home directory from the user database (never from the environment).
    public static var defaultStore: SecureEnclaveKeyStore {
        SecureEnclaveKeyStore(directory: userHomeDirectory().appendingPathComponent(".shipside-signer", isDirectory: true))
    }
    #endif

    public static func isValidLabel(_ label: String) -> Bool {
        ShipsideID.isValid(label)
    }

    public func handlePath(label: String) -> String {
        directory.appendingPathComponent("\(label).se-key").path
    }

    public func keyObjectPath(label: String) -> String {
        directory.appendingPathComponent("\(label).key.json").path
    }

    public func exists(label: String) -> Bool {
        FileManager.default.fileExists(atPath: handlePath(label: label))
    }

    func save(label: String, handle: [UInt8], keyObject: KeyObject) throws {
        let fm = FileManager.default
        do {
            try fm.createDirectory(at: directory, withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
            guard fm.createFile(atPath: handlePath(label: label), contents: Data(handle),
                                attributes: [.posixPermissions: 0o600])
            else { throw SignerError.io("cannot write \(handlePath(label: label))") }
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: handlePath(label: label))
            try Data(keyObject.canonicalBytes + [0x0A]).write(to: URL(fileURLWithPath: keyObjectPath(label: label)))
        } catch let e as SignerError {
            throw e
        } catch {
            throw SignerError.io("\(error)")
        }
    }

    func load(label: String) throws -> ([UInt8], KeyObject) {
        guard SecureEnclaveKeyStore.isValidLabel(label) else { throw SignerError.io("invalid label") }
        guard let handle = FileManager.default.contents(atPath: handlePath(label: label)) else {
            throw SignerError.keyNotFound(handlePath(label: label))
        }
        guard let objBytes = FileManager.default.contents(atPath: keyObjectPath(label: label)) else {
            throw SignerError.keyNotFound(keyObjectPath(label: label))
        }
        var b = Array(objBytes)
        if b.last == 0x0A { b.removeLast() }
        guard case .success(let v) = ShipsideJSON.parsePayload(b), case .success(let key) = KeyObject.parse(v) else {
            throw SignerError.io("\(keyObjectPath(label: label)) is not a canonical key object")
        }
        return (Array(handle), key)
    }
}

#if os(macOS)
/// The user's home directory from the user database (`getpwuid(getuid())->pw_dir`). Unlike
/// `FileManager.homeDirectoryForCurrentUser`, it ignores `HOME` and `CFFIXED_USER_HOME`, so a pasted
/// command cannot relocate the signer's keys, pinned roots or state.
public func userHomeDirectory() -> URL {
    guard let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir else {
        fatalError("no home directory in the user database")
    }
    return URL(fileURLWithPath: String(cString: dir), isDirectory: true)
}

/// Environment variables that relocate where Foundation looks for the user's files; the signer refuses to run with them.
public let relocatingEnvironmentVariables = ["CFFIXED_USER_HOME"]
#endif

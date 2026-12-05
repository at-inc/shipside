import ShipsideSigning
import ShipsideVerify
import SwiftUI

/// Key management for the ceremony: the key object JSON and key id of each signer key.
struct KeysView: View {
    @EnvironmentObject var model: AppModel
    @State private var enclave: KeyObject?
    @State private var yubiKey: KeyObject?
    @State private var dev: KeyObject?
    @State private var error: AppError?
    @State private var busy = false

    var body: some View {
        Form {
            Section("Secure Enclave") {
                if let k = enclave {
                    KeyObjectView(key: k)
                } else if EnclaveSigner.isAvailable {
                    Button("Create Secure Enclave key") { createEnclave() }
                    Text(verbatim: "P-256 in the Secure Enclave; every signature needs Face ID. The key cannot be exported or backed up.")
                        .font(.caption).foregroundStyle(.secondary)
                } else {
                    Text(verbatim: "This device has no Secure Enclave.").foregroundStyle(.secondary)
                }
            }
            Section("YubiKey (PIV slot 9c)") {
                if let k = yubiKey { KeyObjectView(key: k) }
                Button("Read over NFC") { Task { await readYubiKey(.nfc) } }.disabled(busy)
                Button("Read over USB-C / Lightning") { Task { await readYubiKey(.wired) } }.disabled(busy)
            }
            #if DEBUG
            if model.devMode {
                Section("DEV software key") {
                    if let k = dev {
                        KeyObjectView(key: k)
                        Button("Delete DEV key", role: .destructive) { DevKey.delete(); dev = nil }
                    } else {
                        Button("Create DEV key") { dev = try? DevKey.loadOrCreate().keyObject }
                    }
                    Text(verbatim: "Software key for the Simulator. Never list it in a production root.")
                        .font(.caption).foregroundStyle(.orange)
                }
            }
            #endif
            if let error { Section { ErrorRow(error: error) } }
        }
        .navigationTitle("Keys")
        .onAppear(perform: load)
    }

    private func load() {
        if EnclaveSigner.exists, let s = try? EnclaveSigner.load() { enclave = s.keyObject }
        #if DEBUG
        dev = DevKey.load()?.keyObject
        #endif
    }

    private func createEnclave() {
        do {
            enclave = try EnclaveSigner.create().keyObject
            error = nil
        } catch let e as AppError {
            error = e
        } catch {
            self.error = .unavailable
        }
    }

    private func readYubiKey(_ t: YubiKeyTransport) async {
        busy = true
        defer { busy = false }
        do {
            // Reading the public key needs no PIN.
            yubiKey = try await YubiKeyAccess.with(t, pin: { "" }) { $0.keyObject }
            error = nil
        } catch let e as AppError {
            error = e
        } catch {
            self.error = .unavailable
        }
    }
}

struct KeyObjectView: View {
    @EnvironmentObject var model: AppModel
    let key: KeyObject

    var body: some View {
        Field("Key id", key.keyId, mono: true)
        KeyMembershipView(point: key.point, roots: model.anchors().roots)
        Field("Key object", ShipsideJSON.canonicalString(key.json), mono: true)
        Button("Copy key object") { UIPasteboard.general.string = ShipsideJSON.canonicalString(key.json) }
        Button("Copy key id") { UIPasteboard.general.string = key.keyId }
    }
}

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @State private var token = ""
    @State private var tokenSet = GitHubToken.isSet
    @State private var error: AppError?

    var body: some View {
        Form {
            Section {
                if tokenSet {
                    Text(verbatim: "A token is stored in the Keychain.")
                    Button("Remove token", role: .destructive) { GitHubToken.clear(); tokenSet = false }
                } else {
                    SecureField("Token", text: $token).textInputAutocapitalization(.never).autocorrectionDisabled()
                    Button("Save") {
                        do { try GitHubToken.save(token); tokenSet = true; error = nil } catch { self.error = .keychain }
                        token = ""
                    }
                    .disabled(token.isEmpty)
                }
            } header: {
                Text("GitHub token (optional)")
            } footer: {
                Text(verbatim: "A read-only token (contents: read) for private ledgers and the compare API. It is sent only to api.github.com and raw.githubusercontent.com.")
            }
            PinnedRootsSection()
            #if DEBUG
            Section {
                Toggle("Dev mode", isOn: $model.devMode).accessibilityIdentifier("dev-toggle")
            } footer: {
                Text(verbatim: "DEBUG builds only: enables the DEV software key, the bundled DEV trust root (channel \"dev\") and the DEV sample ledger.")
            }
            #endif
            if let error { Section { ErrorRow(error: error) } }
        }
        .navigationTitle("Settings")
    }
}

/// For each pinned root: whether this key is registered, and as which holder (FORMAT §3.1).
struct KeyMembershipView: View {
    let point: [UInt8]
    let roots: [String: [UInt8]]

    var body: some View {
        if roots.isEmpty {
            Text(verbatim: "No pinned root: holder registration cannot be shown.").font(.caption).foregroundStyle(.secondary)
        }
        ForEach(roots.keys.sorted(), id: \.self) { channel in
            if case .success(let root) = parseTrustedRoot(roots[channel]!) {
                Field("Pinned root for \(channel) (v\(root.version))", HolderRegistry.describe(HolderRegistry(root: root).membership(of: point)))
                    .accessibilityIdentifier("membership-\(channel)")
            }
        }
    }
}

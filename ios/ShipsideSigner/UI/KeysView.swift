import ShipsideSigning
import ShipsideVerify
import SwiftUI

/// Key management for the ceremony: the key object JSON and key id of each signer key.
struct KeysView: View {
    @EnvironmentObject var model: AppModel
    @State private var slots: [EnclaveSlot] = []
    @State private var channel = ""
    @State private var creating = false
    @State private var yubiKey: KeyObject?
    @State private var dev: KeyObject?
    @State private var error: AppError?
    @State private var busy = false

    var body: some View {
        Form {
            Section {
                ForEach(slots) { slot in
                    if let key = try? EnclaveSigner.load(slot).keyObject {
                        NavigationLink {
                            Form { KeyObjectView(key: key) }.navigationTitle(slot.title)
                        } label: {
                            VStack(alignment: .leading) {
                                Text(verbatim: slot.title)
                                Text(verbatim: String(key.keyId.prefix(16)) + "…")
                                    .font(.caption.monospaced()).foregroundStyle(.secondary)
                            }
                        }
                    } else {
                        Text(verbatim: "\(slot.title) · Key unavailable").foregroundStyle(.red)
                    }
                }
                if EnclaveSigner.isAvailable {
                    TextField("Channel (e.g. production)", text: $channel)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    if let slot = EnclaveSlot(channel), slots.contains(slot) {
                        Text("This channel already has a key.").font(.caption)
                    }
                    Button("Create Secure Enclave key") { creating = true }
                        .disabled(!ShipsideID.isValid(channel) || slots.contains { $0.channel == channel })
                        .confirmationDialog("Create a key for \(channel)?", isPresented: $creating, titleVisibility: .visible) {
                            Button("Create key") { createEnclave() }
                        } message: {
                            Text("This adds a separate key on this iPhone. Share its public key with the ceremony host to enroll it.")
                        }
                } else {
                    Text("Secure Enclave unavailable on this device.").foregroundStyle(.secondary)
                }
            } header: {
                Text("Secure Enclave")
            } footer: {
                Text("Each channel needs its own key. Existing keys stay on this device. Changes to Face ID enrollment can invalidate them.")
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
        do { slots = try EnclaveSlot.stored() } catch { self.error = .keychain }
        #if DEBUG
        dev = DevKey.load()?.keyObject
        #endif
    }

    private func createEnclave() {
        do {
            guard let slot = EnclaveSlot(channel) else { return }
            _ = try EnclaveSigner.create(slot)
            slots = try EnclaveSlot.stored()
            channel = ""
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

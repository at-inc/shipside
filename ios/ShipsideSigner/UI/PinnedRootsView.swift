import ShipsideVerify
import SwiftUI

/// Pinned roots per channel (FORMAT §8.1): compiled into the app, or enrolled here from the
/// ceremony record after the user checked every key id and confirmed by retyping the channel.
struct PinnedRootsSection: View {
    @State private var compiled = PinnedRoots.compiled()
    @State private var enrolled = PinnedRoots.enrolled()
    @State private var showEnroll = false
    @State private var removing: String?

    var body: some View {
        Section {
            if compiled.isEmpty && enrolled.isEmpty {
                Text(verbatim: "No pinned root. Reviews are refused until a root is pinned for the channel.")
                    .foregroundStyle(.secondary)
            }
            ForEach(compiled.keys.sorted(), id: \.self) { c in
                rootRow(channel: c, payload: compiled[c]!, source: "compiled into the app")
            }
            ForEach(enrolled.keys.sorted().filter { compiled[$0] == nil }, id: \.self) { c in
                rootRow(channel: c, payload: enrolled[c]!, source: "pinned in this app")
                    .swipeActions { Button("Remove", role: .destructive) { removing = c } }
            }
            Button("Pin a root for a channel…") { showEnroll = true }
        } header: {
            Text("Pinned roots")
        } footer: {
            Text(verbatim: "A pinned root comes from the key ceremony record, never from a link, the ledger or chat. Removing one also clears that channel's signer state.")
        }
        .sheet(isPresented: $showEnroll, onDismiss: reload) { NavigationStack { RootEnrollmentView() } }
        .confirmationDialog("Remove the pinned root?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
                            titleVisibility: .visible) {
            Button("Remove", role: .destructive) {
                if let c = removing { PinnedRoots.remove(channel: c) }
                removing = nil
                reload()
            }
        }
    }

    private func reload() {
        compiled = PinnedRoots.compiled()
        enrolled = PinnedRoots.enrolled()
    }

    @ViewBuilder private func rootRow(channel: String, payload: [UInt8], source: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Field("Channel", channel)
            if case .success(let r) = parseTrustedRoot(payload) {
                Field("Root version", "\(r.version) (\(source))")
            } else {
                ErrorRow(error: .verify(.schema))
            }
        }
    }
}

struct RootEnrollmentView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var channel = ""
    @State private var text = ""
    @State private var parsed: RootMetadata?
    @State private var payload: [UInt8] = []
    @State private var retyped = ""
    @State private var error: AppError?

    var body: some View {
        Form {
            if let r = parsed {
                Section("Compare with the ceremony record") {
                    Field("Payload SHA-256", Hex.encode(ShipsideCrypto.sha256(payload)), mono: true)
                }
                RootSummary(root: r, channel: channel)
                Section {
                    TextField("Retype the channel to confirm", text: $retyped)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    Button("Pin this root for the channel") { pin() }
                        .disabled(retyped != channel)
                } footer: {
                    Text(verbatim: "Compare every key id above with the ceremony record before pinning.")
                }
            } else {
                Section("Channel") {
                    TextField("Channel id (e.g. production)", text: $channel)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                }
                Section("Root payload (canonical JSON from the ceremony record)") {
                    TextEditor(text: $text).font(.caption.monospaced()).frame(minHeight: 160)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                }
                Button("Check") { check() }.disabled(channel.isEmpty || text.isEmpty)
            }
            if let error { Section { ErrorRow(error: error) } }
        }
        .navigationTitle("Pin a root")
        .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
    }

    private func check() {
        error = nil
        let bytes = Array(text.trimmingCharacters(in: .newlines).utf8)
        guard ShipsideID.isValid(channel), PinnedRoots.compiled()[channel] == nil else { error = .rootEnrollment; return }
        switch parseTrustedRoot(bytes) {
        case .success(let r):
            guard r.json["x-shipside"]?["channel"] == .string(channel) else { error = .rootEnrollment; return }
            parsed = r
            payload = bytes
        case .failure(let e):
            error = .verify(e)
        }
    }

    private func pin() {
        do {
            try PinnedRoots.enroll(channel: channel, payload: payload)
            dismiss()
        } catch let e as AppError where e == .sharedKeys {
            self.error = e
        } catch {
            self.error = .rootEnrollment
        }
    }
}

/// Every key with its full key id, every role and every log of a root (parsed values only).
struct RootSummary: View {
    let root: RootMetadata
    let channel: String

    var body: some View {
        Section("Root") {
            Field("Channel", channel)
            Field("Version", String(root.version))
            Field("Expires", ShipsideVerify.Timestamp.format(root.expires))
        }
        Section("Keys") {
            ForEach(root.keys.keys.sorted(), id: \.self) { kid in
                Field("Key id (\(root.keys[kid]?.hardware ?? "no hardware label"))", kid, mono: true)
            }
        }
        Section("Roles") {
            Field("root", "\(root.rootRole.threshold) of \(root.rootRole.keyids.count): " + root.rootRole.keyids.joined(separator: " "), mono: true)
            Field("targets", "\(root.targetsRole.threshold) of \(root.targetsRole.keyids.count): " + root.targetsRole.keyids.joined(separator: " "), mono: true)
        }
        Section("Holders") {
            let registry = HolderRegistry(root: root)
            if !registry.hasRegistry {
                Text(verbatim: "No holder registry: every key counts as its own holder.").font(.caption)
            }
            ForEach(registry.holders) { h in
                VStack(alignment: .leading, spacing: 2) {
                    Field("Holder", h.id)
                    if h.rootOnly { Text(verbatim: "rootOnly: counts toward root changes only (break-glass)").font(.caption).foregroundStyle(.orange) }
                    if h.recovery { Text(verbatim: "recovery: this root replaces every key of this holder without the holder's consent").font(.caption).foregroundStyle(.red) }
                    ForEach(Array(h.keyIds.enumerated()), id: \.offset) { i, kid in
                        Field("Key \(i + 1) of \(h.keyIds.count)", kid, mono: true)
                    }
                }
            }
        }
        Section("Transparency logs") {
            ForEach(root.logs.indices, id: \.self) { i in
                Field(root.logs[i].origin, Hex.encode(root.logs[i].point), mono: true)
            }
        }
    }
}

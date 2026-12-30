import ShipsideSignerCore
import ShipsideVerify
import SwiftUI
import UniformTypeIdentifiers

struct RootSigningView: View {
    @EnvironmentObject private var model: AppModel
    @State private var channels: [String] = []
    @State private var channel = ""
    @State private var version = ""
    @State private var address = ""
    @State private var review: RootReview?
    @State private var busy = false
    @State private var error: AppError?

    var body: some View {
        Group {
            if let review {
                RootApprovalView(review: review) { self.review = nil }
            } else if channels.isEmpty {
                ContentUnavailableView("Pin a root first", systemImage: "checkmark.shield",
                    description: Text("Open Settings and pin the channel’s original root from the ceremony record."))
            } else {
                Form {
                    Section {
                        Picker("Channel", selection: $channel) {
                            ForEach(channels, id: \.self) { Text(verbatim: $0).tag($0) }
                        }
                        TextField("Proposed root version", text: $version).keyboardType(.numberPad)
                        TextField("Ledger URL", text: $address, axis: .vertical)
                            .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    } footer: {
                        Text("Use the draft’s raw.githubusercontent.com URL ending in the commit SHA. The app checks the draft against your pinned root and the transparency log.")
                    }
                    Section {
                        Button { Task { await fetch() } } label: {
                            if busy { ProgressView("Verifying root…") } else { Text("Review root") }
                        }
                        .disabled(address.isEmpty || version.isEmpty || channel.isEmpty)
                    }
                    if let error { Section { ErrorRow(error: error) } }
                }
                .disabled(busy)
            }
        }
        .navigationTitle("Root ceremony")
        .onAppear {
            channels = PinnedRoots.all().keys.sorted()
            if !channels.contains(channel) { channel = channels.first ?? "" }
        }
    }

    private func fetch() async {
        guard !busy else { return }
        guard let number = UInt64(version), number > 0, number <= ShipsideJSON.maxInteger,
              String(number) == version else { error = AppError("E_ROOT_VERSION"); return }
        busy = true
        defer { busy = false }
        error = nil
        do {
            review = try await RootReview.fetch(channel: channel, version: number, address: address,
                                                store: model.stateStore)
        } catch let e as AppError { error = e }
        catch { self.error = .signer }
    }
}

private struct RootApprovalView: View {
    @EnvironmentObject private var model: AppModel
    let review: RootReview
    let reset: () -> Void
    @State private var keys: [EnclaveSlot: KeyObject] = [:]
    @State private var selected = EnclaveSlot.legacy
    @State private var confirmation = RootReview.Confirmation()
    @State private var busy = false
    @State private var error: AppError?
    @State private var output: SignatureOutput?

    var body: some View {
        Form {
            if let output {
                RootExportView(version: review.root.version, output: output)
            } else {
                summary
                if let key = keys[selected], let role = review.signingKey(key) {
                    Section("iPhone key") {
                        if keys.count > 1 {
                            Picker("Key", selection: $selected) {
                                ForEach(keys.keys.sorted(by: { $0.id < $1.id })) { Text(verbatim: $0.title).tag($0) }
                            }
                            .onChange(of: selected) { _, _ in confirmation = .init() }
                        }
                        Field(role.proofOfPossession ? "Prove possession of new key" : "Approve as existing signer",
                              role.keyId, mono: true)
                        if let holder = holderDescription(root: review.root, point: key.point)
                            ?? review.metadata.oldRoot.flatMap({ holderDescription(root: $0, point: key.point) }) {
                            Text(verbatim: holder)
                        }
                    }
                    approval(key)
                } else {
                    Section { ErrorRow(error: AppError("A_ROOT_KEY")) }
                }
                if let error { Section { ErrorRow(error: error) } }
            }
            Section { Button(output == nil ? "Cancel review" : "Done", action: reset) }
        }
        .disabled(busy)
        .onAppear {
            guard output == nil else { return }
            do {
                let slots = try EnclaveSlot.eligible(for: review.channel) { slot, key in
                    guard let entry = review.signingKey(key) else { return false }
                    // Keep the original key for existing roles. New enrolments use a channel key.
                    return slot != .legacy || !entry.proofOfPossession
                }
                keys = try Dictionary(uniqueKeysWithValues: slots.map { ($0, try EnclaveSigner.load($0).keyObject) })
                selected = slots.first ?? .legacy
            } catch { self.error = .keychain }
        }
    }

    @ViewBuilder private var summary: some View {
        let m = review.metadata
        Section("Proposed root") {
            Field("Channel", review.channel)
            Field("Version", String(review.root.version))
            Field("Signing digest", m.digestHex, mono: true)
        }
        lines("Holder changes", MetadataDiff.holders(old: m.oldRoot, new: review.root))
        lines("Root changes", MetadataDiff.root(old: m.oldRoot, new: review.root))
        if !m.warnings.isEmpty {
            lines("Review warnings", m.warnings)
        }
        if !m.stillRequired.isEmpty { lines("Signatures still required", m.stillRequired) }
        RootSummary(root: review.root, channel: review.channel)
        Section("Complete document") {
            VerbatimText(text: ShipsideJSON.canonicalString(review.root.json), mono: true, style: .caption1)
        }
    }

    private func lines(_ title: String, _ values: [String]) -> some View {
        Section(title) {
            ForEach(values.indices, id: \.self) { i in
                VerbatimText(text: values[i], mono: true, style: .caption1)
            }
        }
    }

    @ViewBuilder private func approval(_ key: KeyObject) -> some View {
        ForEach(review.challenges(for: key)) { check in
            Section("Confirm new key") {
                Text(verbatim: check.prompt).foregroundStyle(.orange)
                Field("Key ID", check.id, mono: true)
                TextField("First 8 characters of the key ID", text: Binding(
                    get: { confirmation.keys[check.id] ?? "" },
                    set: { confirmation.keys[check.id] = $0 }))
                    .keyboardType(.asciiCapable).autocorrectionDisabled().textInputAutocapitalization(.never)
            }
        }
        Section("Confirm root") {
            Toggle("I verified the changes, holders and key IDs with the other signers.", isOn: $confirmation.approved)
            Field("Signing digest", review.metadata.digestHex, mono: true)
            TextField("First 8 characters of the digest", text: $confirmation.digest)
                .keyboardType(.asciiCapable).autocorrectionDisabled().textInputAutocapitalization(.never)
            Button { Task { await sign(key) } } label: {
                if busy { ProgressView() } else { Label("Sign root with Face ID", systemImage: "faceid") }
            }
            .disabled(!confirmation.matches(review, key: key))
        }
    }

    private func sign(_ key: KeyObject) async {
        guard !busy, selected.channel == nil || selected.channel == review.channel else { return }
        busy = true
        defer { busy = false }
        error = nil
        do {
            let signer = try EnclaveSigner.load(selected)
            guard signer.keyObject == key else { throw AppError.signer }
            output = try await review.sign(with: signer, confirmation: confirmation, store: model.stateStore,
                                           pins: PinnedRoots.all)
            if model.review?.request.channel == review.channel { model.reset() }
        } catch let e as AppError { error = e }
        catch { self.error = .signer }
    }
}

private struct RootExportView: View {
    let version: UInt64
    let output: SignatureOutput
    @State private var exporting = false
    @State private var failed = false

    var body: some View {
        Section("Root signed") {
            Field("Signing digest", output.releaseId, mono: true)
            Field("Ledger path", "trust/root/sigs/\(version)/\(output.fileName)", mono: true)
            VerbatimText(text: output.fileContent, mono: true, style: .caption1)
            Button("Save signature file") { exporting = true }
                .fileExporter(isPresented: $exporting, document: SignatureFile(content: output.fileContent),
                              contentType: .json, defaultFilename: output.keyId) { result in
                    if case .failure = result { failed = true }
                }
            if failed { Text("Couldn’t save. Try again or copy the signature.").foregroundStyle(.red) }
            Button("Copy signature JSON") { UIPasteboard.general.string = output.fileContent }
            ShareLink(item: output.fileContent) { Label("Share signature", systemImage: "square.and.arrow.up") }
            Text("Send this signature to the ceremony host. The root still needs to be assembled and published.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

private struct SignatureFile: FileDocument {
    static var readableContentTypes: [UTType] { [.json] }
    let content: String
    init(content: String) { self.content = content }
    init(configuration: ReadConfiguration) throws { throw CocoaError(.fileReadUnsupportedScheme) }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(content.utf8))
    }
}

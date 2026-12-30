import ShipsideSigning
import ShipsideVerify
import SwiftUI

enum SignerChoice: String, CaseIterable, Identifiable {
    case secureEnclave, yubiKeyNFC, yubiKeyWired, dev
    var id: String { rawValue }

    var title: String {
        switch self {
        case .secureEnclave: return "Secure Enclave (Face ID)"
        case .yubiKeyNFC: return YubiKeyTransport.nfc.title
        case .yubiKeyWired: return YubiKeyTransport.wired.title
        case .dev: return "DEV software key (not hardware)"
        }
    }

    var usesPIN: Bool { self == .yubiKeyNFC || self == .yubiKeyWired }
}

struct SignView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let review: ReviewResult
    private let slots: [EnclaveSlot]
    @State private var slot: EnclaveSlot
    @State private var choice: SignerChoice

    init(review: ReviewResult) {
        self.review = review
        let ids = review.roleKeyIds()
        let eligible = (try? EnclaveSlot.eligible(for: review.request.channel) { _, key in ids.contains(key.keyId) }) ?? []
        slots = eligible
        _slot = State(initialValue: eligible.first ?? .legacy)
        _choice = State(initialValue: eligible.isEmpty ? .yubiKeyNFC : .secureEnclave)
    }
    @State private var confirmed = false
    @State private var pin = ""
    @State private var busy = false
    @State private var error: AppError?
    @State private var output: SignatureOutput?
    @State private var keyWarning: AppError?
    @State private var firstReleaseConfirmed = false
    @State private var signedPoint: [UInt8]?

    /// The selected key when it can be read without user interaction.
    var previewKey: KeyObject? {
        switch choice {
        case .secureEnclave: return try? EnclaveSigner.load(slot).keyObject
        case .dev:
            #if DEBUG
            return DevKey.load()?.keyObject
            #else
            return nil
            #endif
        default: return nil
        }
    }

    var previewKeyId: String? { previewKey?.keyId }
    var previewPoint: [UInt8]? { previewKey?.point }

    /// "your holder: <id>" in the release channel's current verified root (FORMAT §3.1).
    @ViewBuilder func holderRow(_ point: [UInt8]) -> some View {
        if let root = review.trust?.root {
            switch HolderRegistry(root: root).membership(of: point) {
            case let .holder(id, index, count):
                Field("Your holder", "\(id) (key \(index) of \(count))").accessibilityIdentifier("your-holder")
            case let m:
                Field("Your holder", HolderRegistry.describe(m)).accessibilityIdentifier("your-holder")
            }
        }
    }

    var choices: [SignerChoice] {
        var c: [SignerChoice] = [.yubiKeyNFC, .yubiKeyWired]
        if !slots.isEmpty { c.insert(.secureEnclave, at: 0) }
        if model.isDevMode { c.append(.dev) }
        return c
    }

    var body: some View {
        Form {
            if let output {
                if let point = signedPoint { Section { holderRow(point) } }
                if let keyWarning { Section { ErrorRow(error: keyWarning) } }
                SignatureOutputView(output: output, repository: review.repository, pullRequest: review.request.pullRequest)
            } else {
                Section("Release") {
                    if let s = review.statement {
                        Field("Product / channel", "\(s.product) / \(s.channel)")
                        Field("Version, sequence", "\(s.version), \(s.sequence)")
                    }
                    Field("Release id", review.releaseId ?? "", mono: true)
                }
                Section("Key") {
                    Picker("Signer", selection: $choice) {
                        ForEach(choices) { Text(verbatim: $0.title).tag($0) }
                    }
                    .accessibilityIdentifier("signer-picker")
                    if choice == .secureEnclave && slots.count > 1 {
                        Picker("Device key", selection: $slot) {
                            ForEach(slots) { Text(verbatim: $0.title).tag($0) }
                        }
                    }
                    if choice.usesPIN {
                        SecureField("YubiKey PIN", text: $pin)
                            .textContentType(.oneTimeCode)
                            .keyboardType(.asciiCapable)
                            .privacySensitive()
                    }
                    if let kid = previewKeyId {
                        Field("Key id", kid, mono: true)
                        if let point = previewPoint { holderRow(point) }
                        if !review.roleKeyIds().contains(kid) { ErrorRow(error: .keyNotInRole) }
                    } else if choice.usesPIN {
                        Text(verbatim: "The YubiKey's key id is shown after signing.").font(.caption).foregroundStyle(.secondary)
                    }
                    if let keyWarning { ErrorRow(error: keyWarning) }
                }
                if review.isFirstRelease {
                    Section {
                        ErrorRow(error: .firstRelease)
                        Toggle(isOn: $firstReleaseConfirmed) {
                            Text(verbatim: "This is a first release with no predecessor. I reviewed the entire source tree at this commit.")
                        }
                        .accessibilityIdentifier("first-release-toggle")
                    }
                }
                Section {
                    Toggle(isOn: $confirmed) {
                        Text(verbatim: "I reviewed the commit range and the values above, and I approve this release.")
                    }
                    .accessibilityIdentifier("confirm-toggle")
                    Button {
                        Task { await sign() }
                    } label: {
                        if busy { ProgressView() } else { Text("Sign") }
                    }
                    .disabled(!confirmed || busy || !review.isSignable || (choice.usesPIN && pin.count < 6)
                              || (review.isFirstRelease && !firstReleaseConfirmed))
                    .accessibilityIdentifier("do-sign-button")
                }
                if let error { Section { ErrorRow(error: error) } }
            }
        }
        .navigationTitle("Sign")
        .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Close") { pin = ""; dismiss() } } }
        .onChange(of: choice) { _, _ in keyWarning = nil; confirmed = false }
        .onChange(of: slot) { _, _ in confirmed = false }
    }

    private func sign() async {
        busy = true
        defer { busy = false }
        error = nil
        let roleKeys = review.roleKeyIds()
        do {
            try review.checkCurrentRoot(in: model.stateStore)
            let out: SignatureOutput
            switch choice {
            case .secureEnclave:
                let signer = try EnclaveSigner.load(slot)
                guard slots.contains(slot), roleKeys.contains(signer.keyId) else { throw AppError.keyNotInRole }
                let others = ReviewCommit.otherChannelsPoints(excluding: review.request.channel,
                    store: model.stateStore, pinned: model.anchors().roots)
                guard !others.contains([]), !others.contains(signer.publicPoint) else { throw AppError.sharedKeys }
                out = try await Signing.sign(review, with: signer, firstReleaseConfirmed: firstReleaseConfirmed)
            case .yubiKeyNFC, .yubiKeyWired:
                let p = pin
                out = try await YubiKeyAccess.with(choice == .yubiKeyNFC ? .nfc : .wired, pin: { p }) { signer in
                    try await Signing.sign(review, with: signer, firstReleaseConfirmed: firstReleaseConfirmed)
                }
            case .dev:
                #if DEBUG
                out = try await Signing.sign(review, with: try DevKey.loadOrCreate(), firstReleaseConfirmed: firstReleaseConfirmed)
                #else
                throw AppError.unavailable
                #endif
            }
            pin = ""
            try review.checkCurrentRoot(in: model.stateStore)
            keyWarning = roleKeys.contains(out.keyId) ? nil : .keyNotInRole
            signedPoint = out.point
            output = out
        } catch let e as AppError {
            pin = ""
            error = e
        } catch {
            pin = ""
            self.error = .signer
        }
    }
}

struct SignatureOutputView: View {
    let output: SignatureOutput
    let repository: GitHubRepository?
    let pullRequest: UInt64?
    @State private var pendingLink: URL?

    var body: some View {
        Section("Signature file") {
            Field("File name (sigs/)", output.fileName, mono: true)
            VerbatimText(text: output.fileContent, mono: true, style: .caption1)
                .accessibilityIdentifier("signature-file")
            Button("Copy signature file") { UIPasteboard.general.string = output.fileContent }
            ShareLink(item: output.fileContent) { Label("Share…", systemImage: "square.and.arrow.up") }
        }
        Section("Pull request comment") {
            VerbatimText(text: output.comment, mono: true, style: .caption1)
                .accessibilityIdentifier("signature-comment")
            Button("Copy comment") { UIPasteboard.general.string = output.comment }
            if let repo = repository, let url = repo.pullRequestURL(pullRequest) {
                Button("Open pull request…") { pendingLink = url }
            }
        }
        .confirmLink($pendingLink)
    }
}

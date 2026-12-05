import ShipsideSignerCore
import ShipsideVerify
import SwiftUI

/// The fixed list of what the shared review (ShipsideSignerCore `reviewRelease`) checks, shown
/// as context for its result. Fixed text only.
private let checkedItems = [
    "The statement is canonical and well formed, and its bytes hash to the release id in the link",
    "Root and targets verify from the pinned root, consistent with this app's signer state",
    "Every ledger directory is examined; each bundle sits at its own product/channel/sequence path",
    "Every log entry under the product role's keys is explained by the ledger",
    "The release extends the newest verified release (predecessor, previous commit, sequence)",
    "The commit range is forward (GitHub compare: ahead), in the same repository",
    "Provenance and the attested build manifest verify for every artifact",
    "No signer-side rebuild is required (this app cannot rebuild)",
]

/// Shows only values parsed from verified bytes (printable ASCII by construction) and fixed text.
struct ReviewView: View {
    @EnvironmentObject var model: AppModel
    let review: ReviewResult
    @State private var pendingLink: URL?
    @State private var showSign = false

    var body: some View {
        List {
            resultSection
            if let s = review.statement {
                releaseSection(s)
                artifactsSection(s)
                sourceSection(s)
                builderSection(s)
                predecessorsSection(s)
                trustSection
            }
            Section {
                Button {
                    showSign = true
                } label: {
                    Label("Sign this release…", systemImage: "signature")
                }
                .disabled(!review.isSignable)
                .accessibilityIdentifier("sign-button")
                if !review.isSignable {
                    Text(verbatim: "Signing is disabled: the review did not pass.").font(.footnote).foregroundStyle(.secondary)
                }
            }
        }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) { Button("New review") { model.reset() } }
        }
        .sheet(isPresented: $showSign) { NavigationStack { SignView(review: review) } }
        .confirmLink($pendingLink)
    }

    private var resultSection: some View {
        Section("Review") {
            if review.isSignable {
                Label("All checks passed", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
                    .accessibilityIdentifier("review-passed")
            } else {
                Label("Do not sign", systemImage: "xmark.octagon.fill").foregroundStyle(.red)
                    .accessibilityIdentifier("review-failed")
                ForEach(review.problems) { ErrorRow(error: $0) }
                if review.stateSaveFailed {
                    Button("Save the signer state again") { model.retrySave() }
                        .accessibilityIdentifier("retry-save")
                }
            }
            ForEach(review.warnings) { w in
                Label {
                    ErrorRow(error: w)
                } icon: { Image(systemName: "exclamationmark.triangle.fill") }
                .foregroundStyle(.orange)
            }
            DisclosureGroup("What was checked") {
                ForEach(checkedItems, id: \.self) { Text(verbatim: $0).font(.caption) }
            }
        }
    }

    private func releaseSection(_ s: ReleaseStatement) -> some View {
        Section("Release") {
            Field("Product", s.product)
            Field("Channel", s.channel)
            Field("Version", s.version)
            Field("Sequence", String(s.sequence))
            Field("Floor", String(s.floor))
            Field("Release id", review.releaseId ?? "", mono: true)
        }
    }

    private func artifactsSection(_ s: ReleaseStatement) -> some View {
        Section("Artifacts") {
            ForEach(s.artifacts, id: \.name) { a in
                VStack(alignment: .leading, spacing: 4) {
                    VerbatimText(text: a.name, style: .headline)
                    Text(verbatim: "\(a.size) bytes").font(.caption)
                    VerbatimText(text: Hex.encode(a.sha256), mono: true, style: .caption1)
                    switch review.provenance(for: a.name) {
                    case .success(let p)?:
                        Label("Provenance verified", systemImage: "checkmark.seal.fill").foregroundStyle(.green)
                        Field("Signer", p.signerURI, mono: true)
                        Field("Signer digest", p.signerDigest, mono: true)
                        Field("Runner", p.runnerEnvironment)
                        Field("Signed at", p.signedAt.formatted(.iso8601))
                        Field("Transparency", p.transparency)
                        if let runner = p.manifestRunner, let docker = p.manifestDocker {
                            Field("Build mode (attested build-manifest.json)",
                                  "runner \(runner), docker \(docker ? "true" : "false"), GitHub-hosted \(p.manifestHostedRunner == true ? "yes" : "no")")
                        }
                    case .failure(let e)?:
                        ErrorRow(error: e)
                    case nil:
                        Text(verbatim: "Provenance not checked").font(.caption).foregroundStyle(.secondary)
                    }
                }
                .accessibilityIdentifier("artifact-\(a.name)")
            }
        }
    }

    private func sourceSection(_ s: ReleaseStatement) -> some View {
        Section("Source") {
            Field("Repository", s.source.repository, mono: true)
            Field("Ref", s.source.ref, mono: true)
            Field("Commit", s.source.commit, mono: true)
            Field("Previous commit", s.source.previousCommit.isEmpty ? "(none: first release)" : s.source.previousCommit, mono: true)
            if let status = review.core?.compareStatus { Field("GitHub compare status", status) }
            if let repo = review.repository {
                if let u = repo.commitURL(s.source.commit) {
                    Button("Open commit on GitHub") { pendingLink = u }
                }
                if !s.source.previousCommit.isEmpty, let u = repo.compareURL(s.source.previousCommit, s.source.commit) {
                    Button("Review the commit range (compare view)") { pendingLink = u }
                }
            }
        }
    }

    private func builderSection(_ s: ReleaseStatement) -> some View {
        Section("Builder") {
            Field("Builder id", s.builder.id, mono: true)
            if let kind = review.builder?.kind { Field("Kind", kind) }
        }
    }

    private func predecessorsSection(_ s: ReleaseStatement) -> some View {
        Section("Predecessors") {
            if s.predecessors.isEmpty { Text(verbatim: "None") }
            ForEach(s.predecessors, id: \.self) { p in
                VerbatimText(text: p, mono: true, style: .caption1)
            }
            if let n = review.newest {
                Field("Newest verified release in the ledger", "sequence \(n.sequence)")
                Field("Its release id", n.releaseId, mono: true)
                if let ns = review.core?.newestStatement { Field("Its commit", ns.source.commit, mono: true) }
                switch review.core?.newestAcceptance {
                case .currentTrust?: Text(verbatim: "Accepted: verifies under current trust").font(.caption)
                case .signerState?: Text(verbatim: "Accepted: the release this app recorded before").font(.caption)
                case .refused?: Text(verbatim: "Refused: verifies only under old trust").font(.caption).foregroundStyle(.red)
                case nil: EmptyView()
                }
            }
        }
    }

    private var trustSection: some View {
        Section("Trust") {
            if let t = review.trust {
                Field("Root version", String(t.root.version))
                Field("Targets version", String(t.targets.version))
                if let role = review.productRole {
                    Field("Product role threshold", "\(role.threshold) of \(role.keyids.count)")
                    ForEach(role.keyids, id: \.self) { kid in
                        Field("Product role key id", kid, mono: true)
                    }
                }
            } else {
                Text(verbatim: "Not verified")
            }
        }
    }
}

/// A label and a parsed value, wrapped without hyphenation.
struct Field: View {
    let label: String
    let value: String
    let mono: Bool

    init(_ label: String, _ value: String, mono: Bool = false) {
        self.label = label
        self.value = value
        self.mono = mono
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: label).font(.caption).foregroundStyle(.secondary)
            VerbatimText(text: value, mono: mono)
                .contextMenu { Button("Copy") { UIPasteboard.general.string = value } }
        }
    }
}

extension View {
    /// Before opening a URL, shows its host and path and asks for confirmation.
    func confirmLink(_ url: Binding<URL?>) -> some View {
        modifier(ConfirmLink(url: url))
    }
}

private struct ConfirmLink: ViewModifier {
    @Binding var url: URL?
    @Environment(\.openURL) private var openURL

    func body(content: Content) -> some View {
        content.confirmationDialog("Open link?", isPresented: Binding(get: { url != nil }, set: { if !$0 { url = nil } }),
                                   titleVisibility: .visible, presenting: url) { u in
            Button("Open \(u.host ?? "")") { openURL(u) }
            Button("Cancel", role: .cancel) {}
        } message: { u in
            Text(verbatim: "Host: \(u.host ?? "")\nPath: \(u.path)")
        }
    }
}

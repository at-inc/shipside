import SwiftUI

struct ManualEntryView: View {
    @EnvironmentObject var model: AppModel
    @State private var ledger = ""
    @State private var product = ""
    @State private var channel = ""
    @State private var sequence = ""
    @State private var release = ""
    @State private var pr = ""
    @State private var error: AppError?

    var body: some View {
        Form {
            if let e = model.linkError {
                Section("Link refused") { ErrorRow(error: e) }
            }
            Section {
                Text(verbatim: "Open a shipside://review link from the release message, or enter the values. They only select what to fetch; the app shows nothing until it has verified the fetched bytes.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Section("Release") {
                TextField("Ledger URL (https://…)", text: $ledger).textContentType(.URL).keyboardType(.URL)
                TextField("Product", text: $product)
                TextField("Channel", text: $channel)
                TextField("Sequence", text: $sequence).keyboardType(.numberPad)
                TextField("Release id (64 hex)", text: $release).font(.body.monospaced())
                TextField("Pull request number (optional)", text: $pr).keyboardType(.numberPad)
            }
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            if let error { Section { ErrorRow(error: error) } }
            Section {
                Button("Review") { submit() }.accessibilityIdentifier("review-button")
                #if DEBUG
                if model.devMode, let sample = DevData.sampleRequest {
                    Button("Review DEV sample") { model.start(sample) }.accessibilityIdentifier("dev-sample-button")
                }
                #endif
            }
        }
    }

    private func submit() {
        do {
            let r = try ReviewRequest.make(ledger: ledger, product: product, channel: channel, sequence: sequence,
                                           release: release.lowercased() == release ? release : "", pullRequest: pr)
            error = nil
            model.start(r)
        } catch let e as AppError {
            error = e
        } catch {
            self.error = .link
        }
    }
}

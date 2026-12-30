import SwiftUI

@main
struct ShipsideSignerApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .onOpenURL { model.handle(url: $0) }
        }
    }
}

struct RootView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        TabView {
            NavigationStack { ReviewTab() }
                .tabItem { Label("Review", systemImage: "checkmark.shield") }
            NavigationStack { RootSigningView() }
                .tabItem { Label("Root", systemImage: "person.badge.key.fill") }
            NavigationStack { KeysView() }
                .tabItem { Label("Keys", systemImage: "key") }
            NavigationStack { SettingsView() }
                .tabItem { Label("Settings", systemImage: "gear") }
        }
    }
}

struct ReviewTab: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Group {
            if model.isRunning {
                ProgressView("Fetching and verifying…")
            } else if let review = model.review {
                ReviewView(review: review)
            } else {
                ManualEntryView()
            }
        }
        .navigationTitle("Shipside Signer")
    }
}

/// Fixed explanation for an error code; the code is shown verbatim (it is from a closed set).
struct ErrorRow: View {
    let error: AppError

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: error.code).font(.caption.monospaced()).foregroundStyle(.red)
            Text(verbatim: error.explanation).font(.callout)
        }
        .accessibilityIdentifier("error-\(error.code)")
    }
}

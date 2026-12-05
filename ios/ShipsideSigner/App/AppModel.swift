import Foundation
import ShipsideProvenance
import ShipsideSignerCore
import ShipsideVerify
import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    @Published var review: ReviewResult?
    @Published var isRunning = false
    @Published var linkError: AppError?
    #if DEBUG
    @Published var devMode: Bool = UserDefaults.standard.bool(forKey: "devMode") {
        didSet { UserDefaults.standard.set(devMode, forKey: "devMode") }
    }
    #endif

    var isDevMode: Bool {
        #if DEBUG
        return devMode
        #else
        return false
        #endif
    }

    /// The DEV sample ledger is selected by this reserved host (DEBUG builds only).
    static let devLedgerHost = "dev-ledger.shipside.invalid"

    func handle(url: URL) {
        do {
            let request = try ReviewRequest.parse(url: url)
            linkError = nil
            start(request)
        } catch let e as AppError {
            linkError = e
        } catch {
            linkError = .link
        }
    }

    let stateStore: SignerStateStore = KeychainStateStore()

    func start(_ request: ReviewRequest) {
        isRunning = true
        review = nil
        let store = stateStore
        let state: ShipsideSignerState
        do {
            state = try store.load(channel: request.channel)
        } catch {
            // A corrupt signer state is a hard error, never a silent reset.
            review = ReviewResult(request: request, preflight: .stateCorrupt)
            isRunning = false
            return
        }
        guard let runner = makeRunner(for: request, state: state) else {
            review = ReviewResult(request: request, preflight: .ledgerURL)
            isRunning = false
            return
        }
        let pinned = PinnedRoots.all()
        Task {
            var result = await runner.run(request)
            // Signer state moves forward only after a review in which every check passed and
            // nothing remains to be done (no rebuild); a failed save is shown and blocks signing.
            ReviewCommit.apply(&result, store: store, pinned: pinned)
            self.review = result
            self.isRunning = false
        }
    }

    /// Retries saving the signer state for the shown review.
    func retrySave() {
        guard var r = review else { return }
        ReviewCommit.apply(&r, store: stateStore, pinned: PinnedRoots.all())
        review = r
    }

    func reset() {
        review = nil
        linkError = nil
    }

    func makeRunner(for request: ReviewRequest, state: ShipsideSignerState) -> ReviewRunner? {
        let now: @Sendable () -> UInt64 = { UInt64(Date().timeIntervalSince1970) }
        #if DEBUG
        if devMode, request.ledger.host == Self.devLedgerHost, let dir = DevData.directory {
            var provenance = AppProvenance()
            if let t = DevData.sigstoreTrust { provenance.sigstore["github"] = t }
            return ReviewRunner(
                ledger: DirectoryLedger(dir.appendingPathComponent("ledger").path), ledgerLabel: "DEV sample",
                logFetchers: [DevlogDirectory(directory: dir.appendingPathComponent("devlog").path)],
                services: ReviewServices(now: now, compare: DevData.Compare(), provenance: provenance),
                anchors: anchors(), state: state)
        }
        #endif
        let token = GitHubToken.value
        guard let ledger = GitHubLedger(base: request.ledger, fetcher: URLSessionFetcher(), token: token) else { return nil }
        return ReviewRunner(ledger: ledger, ledgerLabel: "ledger", logFetchers: nil,
                            services: ReviewServices(now: now, compare: GitHubCompare(token: token), provenance: AppProvenance()),
                            anchors: anchors(), state: state)
    }

    /// Pinned roots: compiled into the app or enrolled in-app (never from a link or the ledger),
    /// plus the DEV root for channel `dev` when Dev mode is on in a DEBUG build.
    func anchors() -> TrustAnchors {
        var roots = PinnedRoots.all()
        #if DEBUG
        // The DEV root is used only if it shares no key with a pinned (non-dev) root (DESIGN D9).
        if devMode, roots["dev"] == nil, let dev = DevData.root, case .success(let devRoot) = parseTrustedRoot(dev),
           PinnedRoots.points(devRoot).isDisjoint(with: ReviewCommit.otherChannelsPoints(excluding: "dev", store: stateStore, pinned: roots)) {
            roots["dev"] = dev
        }
        #endif
        return TrustAnchors(roots: roots)
    }
}

#if DEBUG
/// The DEV sample (ios/TestData, bundled in DEBUG builds as `DevData`).
enum DevData {
    static var directory: URL? { Foundation.Bundle.main.url(forResource: "DevData", withExtension: nil) }
    static var root: [UInt8]? {
        directory.flatMap { try? Data(contentsOf: $0.appendingPathComponent("dev-root.json")) }.map(Array.init)
    }
    /// DEV Sigstore trust (test Fulcio CA and TSA) standing in for GitHub's instance.
    static var sigstoreTrust: SigstoreTrust? {
        directory.flatMap { try? Data(contentsOf: $0.appendingPathComponent("sigstore-dev-trusted-root.json")) }
            .flatMap { try? SigstoreTrust(instance: "github", trustedRootJSON: $0) }
    }

    struct Compare: CompareFetching {
        func compareStatus(owner: String, repo: String, base: String, head: String) async throws -> String {
            guard let dir = DevData.directory,
                  let data = try? Data(contentsOf: dir.appendingPathComponent("github/compare-ahead.json")),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let status = obj["status"] as? String else { throw AppError.notFound }
            return status
        }
    }

    struct Values: Decodable {
        let product, channel, release2: String
    }

    static var sampleRequest: ReviewRequest? {
        guard let dir = directory, let data = try? Data(contentsOf: dir.appendingPathComponent("values.json")),
              let v = try? JSONDecoder().decode(Values.self, from: data) else { return nil }
        return try? ReviewRequest.make(ledger: "https://\(AppModel.devLedgerHost)", product: v.product, channel: v.channel,
                                       sequence: "2", release: v.release2, pullRequest: nil)
    }
}
#endif

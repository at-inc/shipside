import CryptoKit
import Foundation
import ShipsideProvenance
import ShipsideSignerCore
import ShipsideSigning
import ShipsideVerify
import XCTest
@testable import ShipsideSigner

/// The DEV sample from ios/TestData/DevData (bundled in the Debug host app).
enum Sample {
    struct Values: Decodable {
        let product, channel, repository, release1, release2, commit1, commit2, artifact2, rebuiltRelease: String
        let releaseKeyIds: [String]
    }

    static var dir: URL { Foundation.Bundle.main.url(forResource: "DevData", withExtension: nil)! }
    static var values: Values { try! JSONDecoder().decode(Values.self, from: Data(contentsOf: dir.appendingPathComponent("values.json"))) }
    static var root: [UInt8] { Array(try! Data(contentsOf: dir.appendingPathComponent("dev-root.json"))) }
    static var ledger: LedgerFetching { DirectoryLedger(dir.appendingPathComponent("ledger").path) }
    static func devlog(_ name: String = "devlog") -> LogFetching { DevlogDirectory(directory: dir.appendingPathComponent(name).path) }

    static var sigstore: SigstoreTrust {
        try! SigstoreTrust(instance: "github", trustedRootJSON: Data(contentsOf: dir.appendingPathComponent("sigstore-dev-trusted-root.json")))
    }

    static func request(release: String? = nil, product: String? = nil, sequence: String = "2", pr: String? = "17") throws -> ReviewRequest {
        try ReviewRequest.make(ledger: "https://ledger.example", product: product ?? values.product, channel: values.channel,
                               sequence: sequence, release: release ?? values.release2, pullRequest: pr)
    }

    static func runner(ledger: LedgerFetching = Sample.ledger, compare: CompareFetching = StubCompare("ahead"),
                       roots: [String: [UInt8]] = ["dev": Sample.root], now: Date = Date(),
                       state: ShipsideSignerState = ShipsideSignerState(), log: [LogFetching]? = nil,
                       realGitHubTrust: Bool = false) -> ReviewRunner {
        var provenance = AppProvenance()
        if !realGitHubTrust { provenance.sigstore["github"] = sigstore }
        let t = UInt64(now.timeIntervalSince1970)
        return ReviewRunner(ledger: ledger, ledgerLabel: "test", logFetchers: log ?? [devlog()],
                            services: ReviewServices(now: { t }, compare: compare, provenance: provenance),
                            anchors: TrustAnchors(roots: roots), state: state)
    }

    /// Drops the second release signature from a bundle: the release threshold (2) is no longer met.
    static func dropOneSignature(_ d: Data) -> Data {
        let s = String(decoding: d, as: UTF8.self)
        guard let rel = s.range(of: "\"release\":{"),
              let r = s.range(of: "\"signatures\":[{", range: rel.upperBound..<s.endIndex),
              let end = s.range(of: "},{", range: r.upperBound..<s.endIndex) else { return d }
        return Data((String(s[..<r.upperBound]) + String(s[end.upperBound...])).utf8)
    }

    static var bundle1: Data { try! Data(contentsOf: dir.appendingPathComponent("ledger/releases/demo/dev/1/bundle.json")) }
}

struct StubCompare: CompareFetching {
    let status: String
    init(_ s: String) { status = s }
    func compareStatus(owner: String, repo: String, base: String, head: String) async throws -> String { status }
}

struct UnreachableLog: LogFetching {
    var name: String { "unreachable" }
    func entryBodies(underKey point: [UInt8]) async throws -> [[UInt8]] { throw AppError.logUnreachable }
}

/// A ledger that hides, alters or adds files and listing entries.
struct EditingLedger: LedgerFetching {
    let base: LedgerFetching
    var edit: @Sendable (String, Data?) -> Data? = { _, d in d }
    var listing: @Sendable (String, [String]) -> [String] = { _, l in l }

    func read(_ path: String) async throws -> Data? { edit(path, try await base.read(path)) }
    func list(_ path: String) async throws -> [String] { listing(path, try await base.list(path)) }
}

extension ReviewResult {
    func has(_ code: String) -> Bool { problems.contains(AppError(code)) }
}

final class PipelineTests: XCTestCase {
    func testDevSampleReviewPasses() async throws {
        let r = await Sample.runner().run(try Sample.request())
        XCTAssertEqual(r.problems, [], "\(r.problems.map(\.code))")
        XCTAssertTrue(r.isSignable)
        XCTAssertFalse(r.isFirstRelease)
        XCTAssertFalse(r.rebuildRequired)
        XCTAssertEqual(r.releaseId, Sample.values.release2)
        XCTAssertEqual(r.newest?.releaseId, Sample.values.release1)
        XCTAssertEqual(r.newest?.sequence, 1)
        XCTAssertEqual(r.core?.newestAcceptance, .currentTrust)
        XCTAssertEqual(r.core?.compareStatus, "ahead")
        for a in r.statement?.artifacts ?? [] {
            guard case .success(let p)? = r.provenance(for: a.name) else { return XCTFail("provenance \(a.name)") }
            XCTAssertEqual(p.sourceCommit, Sample.values.commit2)
            XCTAssertEqual(p.manifestRunner, "ubuntu-24.04-arm")
            XCTAssertEqual(p.manifestDocker, false)
            XCTAssertEqual(p.manifestHostedRunner, true)
        }
        XCTAssertEqual(r.roleKeyIds(), Set(Sample.values.releaseKeyIds))
        let updated = try XCTUnwrap(r.core).updatedState(ShipsideSignerState())
        XCTAssertEqual(updated.releases["demo"]?.releaseId, Sample.values.release1)
        XCTAssertEqual(updated.targetsVersion, 1)
        XCTAssertEqual(r.repository?.compareURL(Sample.values.commit1, Sample.values.commit2)?.absoluteString,
                       "\(Sample.values.repository)/compare/\(Sample.values.commit1)...\(Sample.values.commit2)")
    }

    func testReviewTwiceWithRecordedStatePasses() async throws {
        let first = await Sample.runner().run(try Sample.request())
        let state = try XCTUnwrap(first.core).updatedState(ShipsideSignerState())
        let second = await Sample.runner(state: state).run(try Sample.request())
        XCTAssertTrue(second.isSignable, "\(second.problems.map(\.code))")
    }

    func testReleaseIdMismatchRefuses() async throws {
        let r = await Sample.runner().run(try Sample.request(release: String(repeating: "0", count: 64)))
        XCTAssertTrue(r.problems.contains(.releaseId))
        XCTAssertFalse(r.isSignable)
    }

    func testTamperedStatementRefuses() async throws {
        let ledger = EditingLedger(base: Sample.ledger, edit: { path, data in
            guard path.hasSuffix("demo/dev/2/statement.json"), let d = data else { return data }
            return Data(String(decoding: d, as: UTF8.self).replacingOccurrences(of: "0.2.0", with: "0.2.1").utf8)
        })
        let r = await Sample.runner(ledger: ledger).run(try Sample.request())
        XCTAssertTrue(r.problems.contains(.releaseId))
        XCTAssertFalse(r.isSignable)
    }

    func testSequenceHintMismatch() async throws {
        let r = await Sample.runner().run(try Sample.request(sequence: "1"))
        XCTAssertFalse(r.isSignable)
        XCTAssertTrue(r.problems.contains(.releaseId))
    }

    func testNoTrustedRootForChannel() async throws {
        let r = await Sample.runner(roots: [:]).run(try Sample.request())
        XCTAssertEqual(r.problems, [.noTrustedRoot])
        XCTAssertFalse(r.isSignable)
    }

    func testExpiredTrust() async throws {
        let r = await Sample.runner(now: Date(timeIntervalSince1970: 1_900_000_000)).run(try Sample.request())
        XCTAssertTrue(r.has("E_TRUST"), "\(r.problems.map(\.code))")
        XCTAssertTrue(r.has("E_ROOT_EXPIRED"))
        XCTAssertFalse(r.isSignable)
    }

    func testCompareNotAhead() async throws {
        let r = await Sample.runner(compare: StubCompare("diverged")).run(try Sample.request())
        XCTAssertTrue(r.has("E_RANGE"))
        XCTAssertFalse(r.isSignable)
    }

    // MARK: Signer state (FORMAT §8.1)

    func testStaleLedgerRefuses() async throws {
        let state = ShipsideSignerState(releases: ["demo": SignerReleaseRecord(sequence: 5, releaseId: String(repeating: "e", count: 64))])
        let r = await Sample.runner(state: state).run(try Sample.request())
        XCTAssertTrue(r.has("E_STALE"), "\(r.problems.map(\.code))")
        XCTAssertFalse(r.isSignable)
    }

    func testRecordedReleaseReplacedAtSameSequenceRefuses() async throws {
        let state = ShipsideSignerState(releases: ["demo": SignerReleaseRecord(sequence: 1, releaseId: String(repeating: "e", count: 64))])
        let r = await Sample.runner(state: state).run(try Sample.request())
        XCTAssertTrue(r.has("E_STALE"), "\(r.problems.map(\.code))")
        XCTAssertFalse(r.isSignable)
    }

    func testRecordedTargetsDigestMismatchRefuses() async throws {
        let state = ShipsideSignerState(targets: [1: String(repeating: "f", count: 64)])
        let r = await Sample.runner(state: state).run(try Sample.request())
        XCTAssertTrue(r.has("E_STATE_MISMATCH") || r.has("E_TRUST"), "\(r.problems.map(\.code))")
        XCTAssertFalse(r.isSignable)
    }

    func testTargetsRollbackAgainstSignerState() async throws {
        let state = ShipsideSignerState(targets: [2: String(repeating: "f", count: 64)])
        let r = await Sample.runner(state: state).run(try Sample.request())
        XCTAssertFalse(r.isSignable)
        XCTAssertTrue(r.has("E_TRUST") || r.has("E_STATE_MISMATCH"), "\(r.problems.map(\.code))")
    }

    func testCorruptStateIsHardError() throws {
        let store = MemoryStateStore()
        store.corrupt = ["dev"]
        XCTAssertThrowsError(try store.load(channel: "dev")) { XCTAssertEqual($0 as? AppError, .stateCorrupt) }
        // The Keychain store: an unparsable item is an error, not an empty state.
        try Keychain.set(Data("not json".utf8), account: KeychainStateStore.account("test-corrupt"))
        XCTAssertThrowsError(try KeychainStateStore().load(channel: "test-corrupt")) { XCTAssertEqual($0 as? AppError, .stateCorrupt) }
        Keychain.delete(account: KeychainStateStore.account("test-corrupt"))
        XCTAssertFalse(AppError.stateCorrupt.explanation.isEmpty)
    }

    func testKeychainStateRoundTrip() throws {
        let store = KeychainStateStore()
        let s = ShipsideSignerState(roots: [1: String(repeating: "a", count: 64)], targets: [1: String(repeating: "b", count: 64)],
                                    releases: ["p": SignerReleaseRecord(sequence: 3, releaseId: String(repeating: "c", count: 64))])
        try store.save(s, channel: "test-channel")
        XCTAssertEqual(try store.load(channel: "test-channel"), s)
        Keychain.delete(account: KeychainStateStore.account("test-channel"))
        XCTAssertEqual(try store.load(channel: "test-channel"), ShipsideSignerState())
    }

    // MARK: Ledger listing and paths (FORMAT §8.2.2)

    func testMisplacedBundleRefuses() async throws {
        // Release 1's bundle also appears at sequence 3: a bundle at another path is refused.
        let ledger = EditingLedger(base: Sample.ledger, edit: { path, data in
            path == "releases/demo/dev/3/bundle.json" ? Sample.bundle1 : data
        }, listing: { path, l in
            if path == "releases/demo/dev" { return l + ["3"] }
            if path == "releases/demo/dev/3" { return ["bundle.json"] }
            return l
        })
        let r = await Sample.runner(ledger: ledger).run(try Sample.request())
        XCTAssertTrue(r.has("E_MISPLACED"), "\(r.problems.map(\.code))")
        XCTAssertFalse(r.isSignable)
    }

    func testFarAwaySequenceIsListed() async throws {
        // A verifying release far above the draft (no scan limit): the draft no longer extends the newest.
        let ledger = EditingLedger(base: Sample.ledger, listing: { path, l in
            path == "releases/demo/dev" ? l + ["100000"] : (path == "releases/demo/dev/100000" ? ["bundle.json"] : l)
        })
        let edited = EditingLedger(base: ledger, edit: { path, data in
            path == "releases/demo/dev/100000/bundle.json" ? Sample.bundle1 : data
        })
        let r = await Sample.runner(ledger: edited).run(try Sample.request())
        XCTAssertFalse(r.isSignable)
        XCTAssertTrue(r.has("E_MISPLACED"), "\(r.problems.map(\.code))")
    }

    // MARK: Log search (FORMAT §8.1)

    func testUnexplainedLogEntryStopsReview() async throws {
        let r = await Sample.runner(log: [Sample.devlog("devlog-unexplained")]).run(try Sample.request())
        XCTAssertTrue(r.has("E_UNEXPLAINED"), "\(r.problems.map(\.code))")
        XCTAssertFalse(r.isSignable)
    }

    func testLogUnreachableRefuses() async throws {
        let r = await Sample.runner(log: [UnreachableLog()]).run(try Sample.request())
        XCTAssertTrue(r.has("E_LOG"), "\(r.problems.map(\.code))")
        XCTAssertFalse(r.isSignable)
    }

    func testHiddenLedgerReleaseIsUnexplained() async throws {
        let ledger = EditingLedger(base: Sample.ledger, listing: { path, l in path == "releases/demo/dev" ? l.filter { $0 != "1" } : l })
        let r = await Sample.runner(ledger: ledger).run(try Sample.request())
        XCTAssertTrue(r.has("E_UNEXPLAINED"), "\(r.problems.map(\.code))")
    }

    func testProductionLogConfigurationComesFromThePinnedRoot() throws {
        let root = try parseTrustedRoot(Sample.root).get()
        let cfg = ReviewRunner.config(for: root)
        XCTAssertEqual(cfg.logs.count, root.logs.count)
        XCTAssertEqual(cfg.logs.first?.url, "https://dev-log.shipside.invalid")
        XCTAssertFalse(cfg.devOrStaging)
    }

    // MARK: Predecessors

    func testTamperedPredecessorBundle() async throws {
        let ledger = EditingLedger(base: Sample.ledger, edit: { path, data in
            path.hasSuffix("demo/dev/1/bundle.json") ? data.map(Sample.dropOneSignature) : data
        })
        let r = await Sample.runner(ledger: ledger).run(try Sample.request())
        XCTAssertFalse(r.isSignable)
    }

    func testFirstReleaseNeedsConfirmation() async throws {
        var stmt = try String(contentsOf: Sample.dir.appendingPathComponent("ledger/releases/demo/dev/2/statement.json"), encoding: .utf8)
        stmt = stmt.replacingOccurrences(of: "\"predecessors\":[\"\(Sample.values.release1)\"]", with: "\"predecessors\":[]")
        stmt = stmt.replacingOccurrences(of: "\"previousCommit\":\"\(Sample.values.commit1)\"", with: "\"previousCommit\":\"\"")
        let bytes = Data(stmt.utf8)
        let id = Hex.encode(ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.release, payload: bytes))
        let ledger = EditingLedger(base: Sample.ledger, edit: { path, data in
            path.hasSuffix("demo/dev/2/statement.json") ? bytes : data
        }, listing: { path, l in path == "releases/demo/dev" ? l.filter { $0 != "1" } : l })
        let r = await Sample.runner(ledger: ledger, log: [Sample.devlog("devlog-trust-only")]).run(try Sample.request(release: id))
        XCTAssertEqual(r.problems, [], "\(r.problems.map(\.code))")
        XCTAssertTrue(r.isFirstRelease)
        XCTAssertEqual(r.warnings, [.firstRelease])
        XCTAssertTrue(r.isSignable)
        do {
            _ = try await Signing.sign(r, with: SoftwareDevSigner())
            XCTFail("signed a first release without the extra confirmation")
        } catch let e as AppError {
            XCTAssertEqual(e, .firstRelease)
        }
        let out = try await Signing.sign(r, with: SoftwareDevSigner(), firstReleaseConfirmed: true)
        XCTAssertEqual(out.releaseId, id)
    }

    func testFirstReleaseRefusedWhenLedgerHasReleases() async throws {
        var stmt = try String(contentsOf: Sample.dir.appendingPathComponent("ledger/releases/demo/dev/2/statement.json"), encoding: .utf8)
        stmt = stmt.replacingOccurrences(of: "\"predecessors\":[\"\(Sample.values.release1)\"]", with: "\"predecessors\":[]")
        let bytes = Data(stmt.utf8)
        let id = Hex.encode(ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.release, payload: bytes))
        let ledger = EditingLedger(base: Sample.ledger, edit: { path, data in path.hasSuffix("demo/dev/2/statement.json") ? bytes : data })
        let r = await Sample.runner(ledger: ledger).run(try Sample.request(release: id))
        XCTAssertFalse(r.isSignable)
    }

    // MARK: Provenance and manifest

    func testMissingBuildManifest() async throws {
        let ledger = EditingLedger(base: Sample.ledger, edit: { path, data in path.hasSuffix("demo/dev/2/build-manifest.json") ? nil : data })
        let r = await Sample.runner(ledger: ledger).run(try Sample.request())
        XCTAssertTrue(r.has("E_MANIFEST"), "\(r.problems.map(\.code))")
        XCTAssertFalse(r.isSignable)
    }

    func testAlteredBuildManifest() async throws {
        let ledger = EditingLedger(base: Sample.ledger, edit: { path, data in
            guard path.hasSuffix("demo/dev/2/build-manifest.json"), let d = data else { return data }
            return Data(String(decoding: d, as: UTF8.self).replacingOccurrences(of: "\"docker\":false", with: "\"docker\":true ").utf8)
        })
        let r = await Sample.runner(ledger: ledger).run(try Sample.request())
        XCTAssertTrue(r.has("E_MANIFEST"))
    }

    func testProvenanceDigestMismatch() async throws {
        let ledger = EditingLedger(base: Sample.ledger, edit: { path, data in
            guard path.hasSuffix("demo/dev/2/provenance/demo.tar.gz.sigstore.json"), let d = data else { return data }
            return d + Data(" ".utf8)
        })
        let r = await Sample.runner(ledger: ledger).run(try Sample.request())
        XCTAssertTrue(r.has("E_PROVENANCE"))
        XCTAssertEqual(r.provenance(for: "demo.tar.gz").flatMap { if case .failure(let e) = $0 { return e } else { return nil } },
                       AppError("E_PROVENANCE_DIGEST"))
        XCTAssertFalse(r.isSignable)
    }

    func testRealSigstoreTrustRefusesDevProvenance() async throws {
        let r = await Sample.runner(realGitHubTrust: true).run(try Sample.request())
        XCTAssertTrue(r.has("E_PROVENANCE"))
        XCTAssertTrue(r.has(ProvenanceCode.timestamp), "\(r.problems.map(\.code))")
    }

    // MARK: Rebuild (FORMAT §8.2.6)

    func testMandatoryRebuildIsRefusedInTheApp() async throws {
        let req = try Sample.request(release: Sample.values.rebuiltRelease, product: "rebuilt", sequence: "1")
        let r = await Sample.runner(log: [Sample.devlog("devlog-trust-only")]).run(req)
        XCTAssertTrue(r.rebuildRequired, "\(r.problems.map(\.code))")
        // Shown as the core's E_REBUILD (or the app's own code when a rebuild is planned in-process).
        XCTAssertTrue(r.problems.contains(.rebuildRequired) || r.has("E_REBUILD"))
        XCTAssertEqual(AppError("E_REBUILD").explanation, "rebuild required: sign with shipside-signer on a Mac")
        XCTAssertEqual(AppError.rebuildRequired.explanation, "rebuild required: sign with shipside-signer on a Mac")
        XCTAssertFalse(r.isSignable)
        do {
            _ = try await Signing.sign(r, with: SoftwareDevSigner(), firstReleaseConfirmed: true)
            XCTFail("signed a release that needs a rebuild")
        } catch let e as AppError {
            XCTAssertEqual(e, .signer)
        }
    }

    // MARK: Fetchers

    func testTokenSentOnlyToGitHub() {
        let token = "test-token-value"
        XCTAssertNil(GitHubHosts.headers(for: URL(string: "https://ledger.example/x")!, token: token)["Authorization"])
        XCTAssertNil(GitHubHosts.headers(for: URL(string: "https://raw.githubusercontent.com.evil.example/x")!, token: token)["Authorization"])
        XCTAssertEqual(GitHubHosts.headers(for: URL(string: "https://raw.githubusercontent.com/o/r/main/x")!, token: token)["Authorization"],
                       "Bearer \(token)")
    }

    func testGitHubLedgerSnapshotAndListing() async throws {
        let fake = RecordingFetcher()
        let l = try XCTUnwrap(GitHubLedger(base: URL(string: "https://raw.githubusercontent.com/o/ledger/main/sub")!, fetcher: fake, token: nil))
        try await l.prepare()
        _ = try await l.read("releases/demo/dev/2/statement.json")
        let names = try await l.list("releases/demo/dev")
        let commit = String(repeating: "1", count: 40)
        XCTAssertEqual(fake.urls, ["https://api.github.com/repos/o/ledger/commits/main",
                                   "https://api.github.com/repos/o/ledger/git/trees/\(commit)?recursive=1",
                                   "https://raw.githubusercontent.com/o/ledger/\(commit)/sub/releases/demo/dev/2/statement.json"])
        XCTAssertEqual(names.sorted(), ["1", "2"])
        let inside = try await l.list("releases/demo/dev/2")
        XCTAssertEqual(inside, ["statement.json"])
        let missing = try await l.list("trust/root")
        XCTAssertEqual(missing, [])
        await XCTAssertThrowsErrorAsync(try await l.read("../x"))
        XCTAssertNil(GitHubLedger(base: URL(string: "https://ledger.example/a/b/c")!, fetcher: fake, token: nil))
    }

    func testTruncatedTreeIsRefused() async throws {
        let fake = RecordingFetcher()
        fake.truncated = true
        let l = try XCTUnwrap(GitHubLedger(base: URL(string: "https://raw.githubusercontent.com/o/ledger/main")!, fetcher: fake, token: nil))
        do {
            try await l.prepare()
            XCTFail("a truncated tree was accepted")
        } catch let e as AppError {
            XCTAssertEqual(e, .ledgerTruncated)
        }
        // The runner reports it as the review's refusal.
        let runner = ReviewRunner(ledger: l, ledgerLabel: "t", logFetchers: [Sample.devlog()],
                                  services: ReviewServices(now: { 0 }, compare: StubCompare("ahead"), provenance: AppProvenance()),
                                  anchors: TrustAnchors(roots: ["dev": Sample.root]), state: ShipsideSignerState())
        let r = await runner.run(try Sample.request())
        XCTAssertEqual(r.problems, [.ledgerTruncated])
    }

    func testConcurrentStateUpdatesBothSurvive() async throws {
        let store = MemoryStateStore()
        let a = String(repeating: "a", count: 64), b = String(repeating: "b", count: 64)
        await withTaskGroup(of: Void.self) { g in
            g.addTask { try? store.update(channel: "dev") { var s = $0; s.record(roots: [:], targets: [1: a], product: "p", release: SignerReleaseRecord(sequence: 1, releaseId: a)); return s } }
            g.addTask { try? store.update(channel: "dev") { var s = $0; s.record(roots: [:], targets: [2: b], product: "q", release: SignerReleaseRecord(sequence: 4, releaseId: b)); return s } }
        }
        let s = try store.load(channel: "dev")
        XCTAssertEqual(s.targets, [1: a, 2: b])
        XCTAssertEqual(s.releases["p"]?.releaseId, a)
        XCTAssertEqual(s.releases["q"]?.releaseId, b)
        // Forward only: an older release does not replace a newer one.
        try store.update(channel: "dev") { var x = $0; x.record(roots: [:], targets: [:], product: "q", release: SignerReleaseRecord(sequence: 2, releaseId: a)); return x }
        XCTAssertEqual(try store.load(channel: "dev").releases["q"]?.sequence, 4)
    }

    func testFailedStateSaveBlocksSigningUntilSaved() async throws {
        var r = await Sample.runner().run(try Sample.request())
        XCTAssertTrue(r.isSignable)
        let store = MemoryStateStore()
        store.failSave = true
        ReviewCommit.apply(&r, store: store, pinned: [:])
        XCTAssertTrue(r.stateSaveFailed)
        XCTAssertFalse(r.isSignable)
        XCTAssertTrue(r.problems.contains(.stateNotSaved))
        do {
            _ = try await Signing.sign(r, with: SoftwareDevSigner())
            XCTFail("signed although the state was not saved")
        } catch let e as AppError {
            XCTAssertEqual(e, .signer)
        }
        // Saving again succeeds: signable, state and channel keys recorded.
        store.failSave = false
        ReviewCommit.apply(&r, store: store, pinned: [:])
        XCTAssertFalse(r.stateSaveFailed)
        XCTAssertTrue(r.isSignable)
        let saved = try store.load(channel: "dev")
        XCTAssertEqual(saved.releases["demo"]?.releaseId, Sample.values.release1)
        XCTAssertEqual(Set(saved.rootKeys.compactMap { Hex.decode($0, count: 65) }),
                       PinnedRoots.points(try parseTrustedRoot(Sample.root).get()))
    }

    func testKeyRecordedForAnotherChannelBlocksSigning() async throws {
        var r = await Sample.runner().run(try Sample.request())
        // A root key of this channel is recorded in another channel's signer state (DESIGN D9).
        let devPoints = PinnedRoots.points(try parseTrustedRoot(Sample.root).get())
        var prod = ShipsideSignerState()
        prod.rootKeys = [Hex.encode(devPoints.first!)]
        let store = MemoryStateStore(["production": prod])
        ReviewCommit.apply(&r, store: store, pinned: [:])
        XCTAssertTrue(r.keyConflict)
        XCTAssertFalse(r.isSignable)
        XCTAssertTrue(r.problems.contains(.sharedKeys))
        XCTAssertTrue(try store.load(channel: "dev").isEmpty)
    }

    func testKeyInAnotherChannelsPinnedRootBlocksSigning() async throws {
        var r = await Sample.runner().run(try Sample.request())
        ReviewCommit.apply(&r, store: MemoryStateStore(), pinned: ["production": Sample.root])
        XCTAssertTrue(r.keyConflict)
        XCTAssertFalse(r.isSignable)
    }

    func testUnreadableOtherChannelStateBlocksSigning() async throws {
        var r = await Sample.runner().run(try Sample.request())
        let store = MemoryStateStore()
        store.corrupt = ["production"]
        ReviewCommit.apply(&r, store: store, pinned: [:])
        XCTAssertTrue(r.keyConflict)
        XCTAssertFalse(r.isSignable)
    }

    func testLogConfigurationIncludesStateRecordedLogs() throws {
        let root = try parseTrustedRoot(Sample.root).get()
        var st = ShipsideSignerState()
        st.rootLogs = [LogEndpointKey(origin: "log2.example.org - 7", point: root.logs[0].point)]
        let cfg = ReviewRunner.config(for: root, state: st)
        XCTAssertEqual(cfg.logs.map(\.url), ["https://dev-log.shipside.invalid", "https://log2.example.org"])
    }

    func testStateUpdateRefusesCorruptStore() {
        let store = MemoryStateStore()
        store.corrupt = ["dev"]
        XCTAssertThrowsError(try store.update(channel: "dev") { $0 })
    }
}

final class RecordingFetcher: HTTPFetching, @unchecked Sendable {
    private let q = DispatchQueue(label: "rec")
    private var _urls: [String] = []
    var urls: [String] { q.sync { _urls } }
    var truncated = false
    func get(_ url: URL, headers: [String: String]) async throws -> (status: Int, body: Data) {
        q.sync { _urls.append(url.absoluteString) }
        if url.path.hasSuffix("/commits/main") { return (200, Data((String(repeating: "1", count: 40) + "\n").utf8)) }
        if url.path.contains("/git/trees/") {
            let tree = """
            {"sha":"x","truncated":\(truncated),"tree":[
              {"path":"sub","type":"tree"},{"path":"sub/releases","type":"tree"},{"path":"sub/releases/demo","type":"tree"},
              {"path":"sub/releases/demo/dev","type":"tree"},{"path":"sub/releases/demo/dev/1","type":"tree"},
              {"path":"sub/releases/demo/dev/2","type":"tree"},{"path":"sub/releases/demo/dev/2/statement.json","type":"blob"},
              {"path":"sub/releases/demo/dev/bad name","type":"tree"},{"path":"other/x","type":"blob"}]}
            """
            return (200, Data(tree.utf8))
        }
        return (200, Data("{}".utf8))
    }
    func post(_ url: URL, json: Data, headers: [String: String]) async throws -> (status: Int, body: Data) { (404, Data()) }
}

func XCTAssertThrowsErrorAsync<T>(_ expression: @autoclosure () async throws -> T, file: StaticString = #filePath, line: UInt = #line) async {
    do {
        _ = try await expression()
        XCTFail("expected an error", file: file, line: line)
    } catch {}
}

final class PinnedRootTests: XCTestCase {
    func testEnrollRejectsNonCanonicalRoot() {
        XCTAssertThrowsError(try PinnedRoots.enroll(channel: "test-enroll", payload: Array(" ".utf8) + Sample.root))
        XCTAssertNoThrow(try PinnedRoots.enroll(channel: "test-enroll", payload: Sample.root))
        XCTAssertEqual(PinnedRoots.enrolled()["test-enroll"], Sample.root)
        // D9: the same root (same keys) cannot be pinned for a second channel.
        XCTAssertThrowsError(try PinnedRoots.enroll(channel: "test-enroll-2", payload: Sample.root)) {
            XCTAssertEqual($0 as? AppError, .sharedKeys)
        }
        PinnedRoots.remove(channel: "test-enroll")
        XCTAssertNil(PinnedRoots.enrolled()["test-enroll"])
    }
}

final class DeepLinkTests: XCTestCase {
    let releaseHex = String(repeating: "ab", count: 32)

    func link(_ q: String) -> URL { URL(string: "shipside://review?\(q)")! }

    func testValidLink() throws {
        let r = try ReviewRequest.parse(url: link("ledger=https://raw.githubusercontent.com/o/ledger/main&product=cave&channel=production&sequence=17&release=\(releaseHex)&pr=42"))
        XCTAssertEqual(r.ledger.host, "raw.githubusercontent.com")
        XCTAssertEqual(r.product, "cave")
        XCTAssertEqual(r.sequence, 17)
        XCTAssertEqual(r.pullRequest, 42)
    }

    func testRejected() {
        let base = "product=cave&channel=production&sequence=17&release=\(releaseHex)"
        let bad = [
            "ledger=http://l.example&\(base)",
            "ledger=https://user:pw@l.example&\(base)",
            "ledger=https://l.example?x=1&\(base)",
            "\(base)",
            "ledger=https://l.example&\(base)&release=\(releaseHex)",
            "ledger=https://l.example&\(base)&extra=1",
            "ledger=https://l.example&product=Cave&channel=production&sequence=17&release=\(releaseHex)",
            "ledger=https://l.example&product=cave&channel=production&sequence=017&release=\(releaseHex)",
            "ledger=https://l.example&product=cave&channel=production&sequence=0&release=\(releaseHex)",
            "ledger=https://l.example&product=cave&channel=production&sequence=17&release=\(releaseHex.uppercased())",
            "ledger=https://l.example&product=cave&channel=production&sequence=17&release=abc",
            "ledger=https://l.example&\(base)&pr=-1",
        ]
        for q in bad {
            XCTAssertThrowsError(try ReviewRequest.parse(url: link(q)), q)
        }
        XCTAssertThrowsError(try ReviewRequest.parse(url: URL(string: "shipside://other?ledger=https://l.example&\(base)")!))
        XCTAssertThrowsError(try ReviewRequest.parse(url: URL(string: "https://review?ledger=https://l.example&\(base)")!))
    }

    func testRepositoryParsing() {
        XCTAssertEqual(GitHubRepository("https://github.com/example-org/app"), GitHubRepository("https://github.com/example-org/app"))
        XCTAssertNotNil(GitHubRepository("https://github.com/o/r.js"))
        for bad in ["https://github.com/o", "https://github.com/o/r/x", "https://gitlab.com/o/r", "https://github.com/o/..",
                    "https://github.com/o/r.git", "https://github.com/o%2F/r", "http://github.com/o/r", "https://github.com/o/r?x"] {
            XCTAssertNil(GitHubRepository(bad), bad)
        }
    }

    func testGitHubLedgerComponents() {
        XCTAssertTrue(GitHubLedger.isComponent("a.tar.gz"))
        XCTAssertFalse(GitHubLedger.isComponent(".."))
        XCTAssertFalse(GitHubLedger.isComponent("a b"))
        XCTAssertFalse(GitHubLedger.isComponent(""))
    }
}

/// FORMAT §3.1 holder registry adapter.
final class HolderRegistryTests: XCTestCase {
    func rootWithHolders() throws -> (RootMetadata, [String]) {
        guard case .object(var r) = try ShipsideJSON.parse(Sample.root).get(),
              case .object(let keys)? = r["keys"], case .object(var x)? = r["x-shipside"] else { throw AppError.link }
        let ids = keys.keys.sorted()
        x["holders"] = .object([
            "alice": .object(["keys": .array([.string(ids[0]), .string(ids[1])])]),
            "bob": .object(["keys": .array([.string(ids[2])]), "recovery": .bool(true)]),
        ])
        r["x-shipside"] = .object(x)
        return (try RootMetadata.parse(.object(r)).get(), ids)
    }

    func testMembershipByPoint() throws {
        let (root, ids) = try rootWithHolders()
        let reg = HolderRegistry(root: root)
        XCTAssertTrue(reg.hasRegistry)
        XCTAssertEqual(reg.holders.map(\.id), ["alice", "bob"])
        XCTAssertEqual(reg.holders[1].recovery, true)
        XCTAssertEqual(reg.holders[0].keyIds, [ids[0], ids[1]])
        XCTAssertEqual(reg.membership(of: root.keys[ids[0]]!.point), .holder(id: "alice", index: 1, count: 2))
        XCTAssertEqual(reg.membership(of: root.keys[ids[1]]!.point), .holder(id: "alice", index: 2, count: 2))
        XCTAssertEqual(reg.membership(of: root.keys[ids[2]]!.point), .holder(id: "bob", index: 1, count: 1))
        XCTAssertEqual(reg.membership(of: SoftwareDevSigner().publicPoint), .notRegistered)
        XCTAssertEqual(HolderRegistry.describe(.holder(id: "alice", index: 2, count: 2)), "holder alice, key 2 of 2")
    }

    func testRootWithoutRegistry() throws {
        let root = try parseTrustedRoot(Sample.root).get()
        let reg = HolderRegistry(root: root)
        XCTAssertFalse(reg.hasRegistry)
        XCTAssertEqual(reg.membership(of: root.keys.values.first!.point), .ownHolder)
        XCTAssertEqual(reg.membership(of: SoftwareDevSigner().publicPoint), .notRegistered)
    }
}

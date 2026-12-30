import Foundation
import ShipsideProvenance
import ShipsideSignerCore
import ShipsideSigning
import ShipsideVerify

/// The pinned roots, one per channel (DESIGN D9, FORMAT §8.1).
struct TrustAnchors {
    let roots: [String: [UInt8]]

    func root(for channel: String) -> [UInt8]? { roots[channel] }
}

/// ShipsideProvenance with the app's Sigstore trust per instance (`github.sigstore`). DEV builds
/// replace "github" with the DEV test trust. A failure keeps its P_ code.
struct AppProvenance: ProvenanceChecking {
    var sigstore: [String: SigstoreTrust] = ["public-good": .publicGood, "github": .github]

    func verify(bundle: Data, artifactSHA256: [UInt8], builder: BuilderEntry, sourceRepository: String,
                sourceCommit: String, logs: [TransparencyLog], buildManifest: Data?) throws -> ProvenanceSummary {
        let instance = builder.json["github"]?["sigstore"]?.stringValue ?? "public-good"
        guard let trust = sigstore[instance] ?? (builder.kind == "dsse-key" ? .publicGood : nil) else {
            throw ProvenanceCheckError(code: ProvenanceCode.trust, detail: "unknown Sigstore instance")
        }
        let r: ProvenanceReport
        do {
            r = try Provenance.verify(bundle: bundle, artifactSHA256: artifactSHA256, builderEntry: Data(builder.canonicalBytes),
                                      sourceRepository: sourceRepository, sourceCommit: sourceCommit, trust: trust,
                                      shipsideLogs: logs, buildManifest: buildManifest)
        } catch let e as ProvenanceError {
            throw ProvenanceCheckError(code: e.code, detail: e.detail)
        }
        return ProvenanceSummary(builderId: r.builderId, signerURI: r.signerURI, signerDigest: r.signerDigest,
                                 runnerEnvironment: r.runnerEnvironment, sourceRepository: r.sourceRepository,
                                 sourceCommit: r.sourceCommit, signedAt: r.signedAt, transparency: r.transparency,
                                 manifestRunner: r.runner, manifestDocker: r.docker, manifestHostedRunner: r.hostedRunner)
    }
}

/// The result the review screen shows: ShipsideSignerCore's §8.2 review, reduced to parsed values
/// and codes. The core's text lines are never displayed (they can quote ledger listings and
/// error text); every failure is shown as a code with a fixed explanation.
struct ReviewResult {
    let request: ReviewRequest
    /// A refusal before the shared review could run (no pinned root, corrupt state, ledger host).
    var preflight: AppError?
    var core: ReleaseReview?
    /// Set after the review: this channel's root shares a key with another channel (DESIGN D9).
    var keyConflict = false
    /// Set after the review: the signer state could not be saved; signing waits until it is.
    var stateSaveFailed = false

    var statement: ReleaseStatement? { core?.statement }
    var statementPayload: [UInt8] { core?.payload ?? [] }
    var releaseId: String? { core.flatMap { $0.releaseId.isEmpty ? nil : $0.releaseId } }
    var trust: VerifiedTrust? { core?.trust }
    var newest: SignerReleaseRecord? { core?.newest }
    var repository: GitHubRepository? { statement.flatMap { GitHubRepository($0.source.repository) } }
    var builder: BuilderEntry? { statement.flatMap { trust?.targets.builder(id: $0.builder.id) } }

    /// FORMAT §8.2.6: a rebuild is required and was not matched (the shared review fails with
    /// E_REBUILD), or one is planned in-process (dev/staging only); this app cannot run one.
    var rebuildRequired: Bool { core?.rebuild != nil || core?.codes.contains("E_REBUILD") == true }

    /// A first release: no predecessors and no verified release in the ledger.
    var isFirstRelease: Bool { statement?.predecessors.isEmpty == true && newest == nil }

    /// The shared review passed, for the release id in the link.
    var allChecksPassed: Bool {
        preflight == nil && core?.passed == true && releaseId == request.releaseId
            && statement.map { $0.product == request.product && $0.channel == request.channel && $0.sequence == request.sequence } == true
    }

    var isSignable: Bool { allChecksPassed && !rebuildRequired && !keyConflict && !stateSaveFailed }

    /// A root can be signed on another tab while a release review is open or fetching.
    func checkCurrentRoot(in store: SignerStateStore) throws {
        let state = try store.load(channel: request.channel)
        guard let core, let version = trust?.root.version, version >= state.rootVersion,
              state.pendingRoots.isEmpty, let digest = core.verifiedRoots[version],
              state.roots[version] == digest else { throw AppError.stale }
    }

    var signingDigest: [UInt8]? { releaseId.flatMap { Hex.decode($0, count: 32) } }

    var productRole: Role? {
        guard let s = statement else { return nil }
        return trust?.targets.delegation(for: s.product)?.role
    }

    func roleKeyIds() -> Set<String> { Set(productRole?.keyids ?? []) }

    /// Every reason not to sign, as codes with fixed explanations (deduplicated, in order).
    var problems: [AppError] {
        if let p = preflight { return [p] }
        guard let core else { return [.reviewFailed] }
        var out: [AppError] = []
        func add(_ e: AppError) { if !out.contains(e) { out.append(e) } }
        if let id = releaseId, id != request.releaseId { add(.releaseId) }
        if let s = statement, s.product != request.product || s.channel != request.channel || s.sequence != request.sequence {
            add(.hintMismatch)
        }
        for (i, code) in core.failureCodes.enumerated() {
            add(AppError(code))
            if i < core.failureDetails.count, let d = core.failureDetails[i], AppError.isCode(d) { add(AppError(d)) }
        }
        if rebuildRequired { add(.rebuildRequired) }
        if keyConflict { add(.sharedKeys) }
        if stateSaveFailed { add(.stateNotSaved) }
        if !core.passed && out.isEmpty { add(.reviewFailed) }
        return out
    }

    /// Provenance per artifact: the verified summary, or the failure code.
    func provenance(for artifact: String) -> Result<ProvenanceSummary, AppError>? {
        guard let core else { return nil }
        if let p = core.provenance[artifact] { return .success(p) }
        if let f = core.provenanceFailures[artifact], AppError.isCode(f) { return .failure(AppError(f)) }
        return nil
    }

    /// Warnings shown with the result (fixed texts).
    var warnings: [AppError] { isFirstRelease && core?.passed == true ? [.firstRelease] : [] }
}

/// Runs ShipsideSignerCore's `reviewRelease` (FORMAT §8.1, §8.2) for one request.
struct ReviewRunner {
    let ledger: LedgerFetching
    let ledgerLabel: String
    /// `nil` means: the endpoints configured for the pinned root's logs (production).
    let logFetchers: [LogFetching]?
    let services: ReviewServices
    let anchors: TrustAnchors
    let state: ShipsideSignerState

    func run(_ request: ReviewRequest) async -> ReviewResult {
        var result = ReviewResult(request: request)
        guard let root = anchors.root(for: request.channel) else {
            result.preflight = .noTrustedRoot
            return result
        }
        let logSource: LogSource
        if let f = logFetchers {
            logSource = .fetchers(f)
        } else {
            guard case .success(let pinned) = parseTrustedRoot(root) else {
                result.preflight = .verify(.schema)
                return result
            }
            logSource = .configured(Self.config(for: pinned, state: state))
        }
        if let prepared = ledger as? PreparedLedger {
            do {
                try await prepared.prepare()
            } catch let e as AppError {
                result.preflight = e
                return result
            } catch {
                result.preflight = .network
                return result
            }
        }
        let req = ReleaseReviewRequest(
            ledger: Ledger(source: ledger, label: ledgerLabel), product: request.product, channel: request.channel,
            sequence: request.sequence, trustedRoot: root, usingOverride: false, state: state,
            expectedReleaseId: request.releaseId,
            // A first release passes the shared review with a warning; the app then requires
            // the extra confirmation before signing (FORMAT §8.2.2).
            firstRelease: true, rebuildRequested: false, offline: false, logSource: logSource)
        result.core = await reviewRelease(req, services: services)
        return result
    }

    /// The app's log configuration: an endpoint `https://<host>` (from the origin) for every log of
    /// the pinned root and of every root this signer verified before (state `rootLogs`), keyed by
    /// origin and key (FORMAT §8.1), as the CLI configures them. A log first listed by a root this
    /// signer has not verified yet has no endpoint, and the review refuses (E_LOG) until that root
    /// is reviewed with a tool configured for it.
    static func config(for root: RootMetadata, state: ShipsideSignerState = ShipsideSignerState()) -> ChannelConfig {
        var known = root.logs.map { LogEndpointKey(origin: $0.origin, point: $0.point) }
        for l in state.rootLogs where !known.contains(l) { known.append(l) }
        return ChannelConfig(devOrStaging: false, logs: known.compactMap { log in
            ChannelConfig.defaultURL(origin: log.origin).map { LogEndpoint(origin: log.origin, point: log.point, url: $0) }
        })
    }
}

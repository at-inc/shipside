import Foundation
import ShipsideProvenance
import ShipsideSigning
import ShipsideVerify

/// What a provenance check reports (from ShipsideProvenance, or a fake in tests).
public struct ProvenanceSummary: Sendable {
    public var builderId: String
    public var signerURI: String
    public var signerDigest: String
    public var runnerEnvironment: String
    public var sourceRepository: String
    public var sourceCommit: String
    public var signedAt: Date
    public var transparency: String
    /// From the attested build manifest (github-actions), as the provenance check read it.
    public var manifestRunner: String?
    public var manifestDocker: Bool?
    public var manifestHostedRunner: Bool?

    public init(builderId: String, signerURI: String, signerDigest: String, runnerEnvironment: String,
                sourceRepository: String, sourceCommit: String, signedAt: Date, transparency: String,
                manifestRunner: String? = nil, manifestDocker: Bool? = nil, manifestHostedRunner: Bool? = nil) {
        self.builderId = builderId
        self.signerURI = signerURI
        self.signerDigest = signerDigest
        self.runnerEnvironment = runnerEnvironment
        self.sourceRepository = sourceRepository
        self.sourceCommit = sourceCommit
        self.signedAt = signedAt
        self.transparency = transparency
        self.manifestRunner = manifestRunner
        self.manifestDocker = manifestDocker
        self.manifestHostedRunner = manifestHostedRunner
    }
}

/// The GitHub compare API (FORMAT §8.2 step 3). Injectable.
public protocol CompareFetching: Sendable {
    /// The `status` of `base...head` in `owner/repo` (`"ahead"` for a forward range).
    func compareStatus(owner: String, repo: String, base: String, head: String) async throws -> String
}

/// Provenance verification (FORMAT §8.2 step 4). Injectable.
public protocol ProvenanceChecking: Sendable {
    func verify(bundle: Data, artifactSHA256: [UInt8], builder: BuilderEntry, sourceRepository: String,
                sourceCommit: String, logs: [TransparencyLog], buildManifest: Data?) throws -> ProvenanceSummary
}

/// `GET https://api.github.com/repos/{owner}/{repo}/compare/{base}...{head}`.
public struct GitHubCompare: CompareFetching {
    public let token: String?

    public init(token: String? = nil) {
        self.token = token
    }

    public func compareStatus(owner: String, repo: String, base: String, head: String) async throws -> String {
        var req = URLRequest(url: URL(string: "https://api.github.com/repos/\(owner)/\(repo)/compare/\(base)...\(head)")!)
        req.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        req.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
        req.setValue("shipside-signer", forHTTPHeaderField: "User-Agent")
        if let token { req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        let (data, resp) = try await URLSession.shared.data(for: req)
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard code == 200 else { throw SignerCoreError("GitHub compare API returned HTTP \(code)") }
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any], let status = obj["status"] as? String else {
            throw SignerCoreError("GitHub compare API returned no status")
        }
        return status
    }
}

/// ShipsideProvenance with the Sigstore instance named by the builder.
public struct SigstoreProvenance: ProvenanceChecking {
    public init() {}

    public func verify(bundle: Data, artifactSHA256: [UInt8], builder: BuilderEntry, sourceRepository: String,
                       sourceCommit: String, logs: [TransparencyLog], buildManifest: Data?) throws -> ProvenanceSummary {
        let trust: SigstoreTrust
        switch builder.kind {
        case "github-actions":
            switch builder.json["github"]?["sigstore"]?.stringValue {
            case "public-good": trust = .publicGood
            case "github": trust = .github
            default: throw ProvenanceCheckError(code: "P_TRUST", detail: "builder github.sigstore must be \"public-good\" or \"github\"")
            }
        case "dsse-key":
            trust = .publicGood  // unused: a dsse-key builder's Rekor proof is checked against the Shipside logs
        default:
            throw ProvenanceCheckError(code: "P_BUILDER", detail: "builder kind \(builder.kind ?? "(none)") is not github-actions or dsse-key (FORMAT §5.3)")
        }
        do {
            let r = try Provenance.verify(bundle: bundle, artifactSHA256: artifactSHA256, builderEntry: Data(builder.canonicalBytes),
                                          sourceRepository: sourceRepository, sourceCommit: sourceCommit, trust: trust,
                                          shipsideLogs: logs, buildManifest: buildManifest)
            return ProvenanceSummary(builderId: r.builderId, signerURI: r.signerURI, signerDigest: r.signerDigest,
                                     runnerEnvironment: r.runnerEnvironment, sourceRepository: r.sourceRepository,
                                     sourceCommit: r.sourceCommit, signedAt: r.signedAt, transparency: r.transparency,
                                     manifestRunner: r.runner, manifestDocker: r.docker, manifestHostedRunner: r.hostedRunner)
        } catch let e as ProvenanceError {
            throw ProvenanceCheckError(code: e.code, detail: safe(e.detail))
        }
    }
}

/// Outside services the review uses. The ledger and the logs are in the request.
public struct ReviewServices: Sendable {
    public var now: @Sendable () -> UInt64
    public var compare: CompareFetching
    public var provenance: ProvenanceChecking

    public init(now: @escaping @Sendable () -> UInt64, compare: CompareFetching, provenance: ProvenanceChecking) {
        self.now = now
        self.compare = compare
        self.provenance = provenance
    }

    public static func live(githubToken: String? = nil) -> ReviewServices {
        ReviewServices(now: { UInt64(Date().timeIntervalSince1970) }, compare: GitHubCompare(token: githubToken),
                       provenance: SigstoreProvenance())
    }
}

/// Restricts text from outside Shipside JSON (servers, certificates) to printable ASCII before display.
public func safe(_ s: String) -> String {
    String(s.unicodeScalars.map { ($0.value >= 0x20 && $0.value <= 0x7E) ? Character($0) : "?" })
}

/// `https://github.com/OWNER/REPO` (optionally `.git`) to (owner, repo).
public func githubRepo(_ url: String) -> (String, String)? {
    let prefix = "https://github.com/"
    guard url.hasPrefix(prefix) else { return nil }
    var rest = String(url.dropFirst(prefix.count))
    if rest.hasSuffix(".git") { rest = String(rest.dropLast(4)) }
    let parts = rest.split(separator: "/", omittingEmptySubsequences: false)
    guard parts.count == 2 else { return nil }
    let ok = { (s: Substring) in
        !s.isEmpty && s != "." && s != ".." && s.utf8.allSatisfy { c in
            (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) || c == 0x2D || c == 0x2E || c == 0x5F
        }
    }
    guard ok(parts[0]), ok(parts[1]) else { return nil }
    return (String(parts[0]), String(parts[1]))
}

public struct ReleaseReviewRequest: Sendable {
    public var ledger: Ledger
    public var product: String
    public var channel: String
    public var sequence: UInt64
    /// The root payload trust starts from: the pinned root, or an explicit (dev/staging) override.
    public var trustedRoot: [UInt8]
    public var usingOverride: Bool
    public var state: ShipsideSignerState
    public var expectedReleaseId: String?
    public var firstRelease: Bool
    public var rebuildRequested: Bool
    public var offline: Bool
    /// Where to search the log for entries under the product role's keys (FORMAT §8.1).
    public var logSource: LogSource
    /// The outputs file of `shipside-signer rebuild` run elsewhere, and where it came from (for the summary).
    public var rebuildOutput: (bytes: [UInt8], label: String)?
    /// Whether the rebuild may run on this account (dev and staging channels only, FORMAT §8.2).
    public var inProcessRebuildAllowed: Bool

    public init(ledger: Ledger, product: String, channel: String, sequence: UInt64, trustedRoot: [UInt8],
                usingOverride: Bool = false, state: ShipsideSignerState, expectedReleaseId: String? = nil,
                firstRelease: Bool = false, rebuildRequested: Bool = false, offline: Bool = false,
                logSource: LogSource, rebuildOutput: (bytes: [UInt8], label: String)? = nil,
                inProcessRebuildAllowed: Bool = false) {
        self.rebuildOutput = rebuildOutput
        self.inProcessRebuildAllowed = inProcessRebuildAllowed
        self.ledger = ledger
        self.product = product
        self.channel = channel
        self.sequence = sequence
        self.trustedRoot = trustedRoot
        self.usingOverride = usingOverride
        self.state = state
        self.expectedReleaseId = expectedReleaseId
        self.firstRelease = firstRelease
        self.rebuildRequested = rebuildRequested
        self.offline = offline
        self.logSource = logSource
    }
}

/// Fixed failure codes of a release review (`ReleaseReview.failureCodes`).
public enum ReviewCode: String, Sendable, CaseIterable {
    case statement = "E_STATEMENT"            // statement.json missing, not canonical or not a release statement
    case hint = "E_HINT"                      // the statement is not for the product/channel/sequence asked
    case releaseId = "E_RELEASE_ID"           // the statement does not hash to the expected release id
    case trust = "E_TRUST"                    // current trust does not verify (detail: verifier code)
    case stateMismatch = "E_STATE_MISMATCH"   // a ledger envelope differs from one this signer recorded
    case noDelegation = "E_NO_DELEGATION"
    case builder = "E_BUILDER"
    case misplaced = "E_MISPLACED"            // a bundle at a path that does not match its statement
    case log = "E_LOG"                        // the log cannot be searched
    case unexplained = "E_UNEXPLAINED"        // a log entry the ledger does not explain
    case stale = "E_STALE"                    // the ledger hides a newer release
    case predecessorLink = "E_PREDECESSOR_LINK"
    case predecessorTrust = "E_PREDECESSOR_TRUST"
    case firstRelease = "E_FIRST_RELEASE"     // a first release without the explicit flag
    case sequence = "E_SEQUENCE"
    case repository = "E_REPOSITORY"
    case range = "E_RANGE"                    // the commit range is not forward, or could not be checked
    case offline = "E_OFFLINE"
    case manifest = "E_MANIFEST"
    case provenance = "E_PROVENANCE"          // detail: P_ code or E_PROVENANCE_* reason
    case policy = "E_POLICY"
    case dsseNoRebuild = "E_DSSE_NO_REBUILD"
    case rebuild = "E_REBUILD"
}

/// How the chosen predecessor was accepted (FORMAT §8.2 step 2).
public enum PredecessorAcceptance: String, Sendable {
    case currentTrust
    case signerState
    case refused
}

/// A provenance failure with its code (`P_…` from ShipsideProvenance).
public struct ProvenanceCheckError: Error, CustomStringConvertible, Sendable {
    public let code: String
    public let detail: String
    public init(code: String, detail: String) {
        self.code = code
        self.detail = detail
    }
    public var description: String { "\(code) \(detail)" }
}

/// The outcome of the FORMAT §8.2 checks; the rebuild (if any) runs later, after confirmation.
public struct ReleaseReview: Sendable {
    public var lines: [String] = []
    public var failures: [String] = []
    public var warnings: [String] = []
    /// A code from `ReviewCode` for every failure, parallel to `failures`; safe to map to fixed text.
    public var failureCodes: [String] = []
    /// A sub-code for some failures, parallel to `failures`: a `ShipsideError` raw value for `E_TRUST`,
    /// a `P_` code for `E_PROVENANCE`; nil otherwise.
    public var failureDetails: [String?] = []
    /// The set of failure codes.
    public var codes: Set<String> { Set(failureCodes) }
    /// Provenance that verified, by artifact name.
    public var provenance: [String: ProvenanceSummary] = [:]
    /// Why provenance failed, by artifact name: a `P_` code from ShipsideProvenance, or `E_PROVENANCE_MISSING`,
    /// `E_PROVENANCE_DIGEST`, `E_MANIFEST_UNCONFIRMED`, `E_PROVENANCE_OTHER`.
    public var provenanceFailures: [String: String] = [:]
    /// The chosen predecessor (the newest verifying ledger release) and how it was accepted.
    public var newestStatement: ReleaseStatement?
    public var newestAcceptance: PredecessorAcceptance?
    /// The GitHub compare status, one of `ahead`, `behind`, `identical`, `diverged`, `unknown`; nil if not checked.
    public var compareStatus: String?
    public var statement: ReleaseStatement?
    public var payload: [UInt8] = []
    public var digest: [UInt8] = []
    public var releaseId: String = ""
    public var trust: VerifiedTrust?
    /// Digests that establish current trust, recorded in the state after success.
    public var verifiedRoots: [UInt64: String] = [:]
    public var verifiedTargets: [UInt64: String] = [:]
    /// The verified root chain (keys and logs are recorded in the state).
    public var verifiedRootChain: [RootMetadata] = []
    /// The newest verified ledger release (the predecessor), recorded in the state after success.
    public var newest: SignerReleaseRecord?
    /// Set when a rebuild must (or was asked to) run in-process after the human confirms (dev/staging only).
    public var rebuild: RebuildPolicy?
    public var rebuildMandatory = false
    /// Where the rebuild comparison came from, e.g. "outputs file X (shipside-signer rebuild)".
    public var rebuildSource: String?

    public var passed: Bool { failures.isEmpty && statement != nil }

    mutating func ok(_ s: String) { lines.append("  ok    " + s) }
    mutating func fail(_ s: String, code: ReviewCode, detail: String? = nil) {
        failures.append(s)
        failureCodes.append(code.rawValue)
        failureDetails.append(detail)
        lines.append("  FAIL  " + s)
    }

    /// A failure from current trust or the ledger walk: `E_STATE_MISMATCH`, or `E_TRUST` with the verifier code.
    mutating func fail(error: Error) {
        let e = error as? SignerCoreError
        if e?.code == ReviewCode.stateMismatch.rawValue {
            fail("\(error)", code: .stateMismatch)
        } else if e?.code == ReviewCode.stale.rawValue {
            fail("\(error)", code: .stale)
        } else {
            fail("\(error)", code: .trust, detail: e?.code)
        }
    }
    mutating func warn(_ s: String) { warnings.append(s); lines.append("  WARN  " + s) }
    mutating func info(_ s: String) { lines.append(s) }

    public func render() -> String {
        var out = lines
        out.append("")
        if !warnings.isEmpty {
            out.append("WARNINGS (\(warnings.count)):")
            out += warnings.map { "  ! " + $0 }
        }
        if passed {
            out.append(rebuild == nil ? "REVIEW PASSED: release id \(releaseId)"
                       : "REVIEW PASSED SO FAR: release id \(releaseId); the rebuild still has to match")
        } else {
            out.append("REVIEW FAILED (\(failures.count)); this release must not be signed:")
            out += failures.map { "  x " + $0 }
        }
        return out.joined(separator: "\n")
    }

    /// The state to store after a fully successful review (including any rebuild).
    public func updatedState(_ state: ShipsideSignerState) -> ShipsideSignerState {
        var s = state
        s.record(roots: verifiedRoots, targets: verifiedTargets, product: statement?.product, release: newest)
        s.recordRoots(verifiedRootChain)
        return s
    }
}

public func reviewRelease(_ req: ReleaseReviewRequest, services: ReviewServices) async -> ReleaseReview {
    var r = ReleaseReview()
    let now = services.now()
    let rel = req.ledger.releaseDir(product: req.product, channel: req.channel, sequence: req.sequence)
    if req.usingOverride {
        r.warn("override: trust starts from a given root, or the log is a given one, NOT this signer's configuration; the signer state is not updated")
    }

    // 1. The statement: canonical, well formed, for what was asked. Read byte for byte.
    let statement: ReleaseStatement
    do {
        let payload = try await req.ledger.bytes("\(rel)/statement.json")
        let v = try ShipsideJSON.parsePayload(payload).get()
        statement = try ReleaseStatement.parse(v).get()
        r.payload = payload
    } catch let e as ShipsideError {
        r.fail("\(rel)/statement.json: \(e.rawValue)", code: .statement)
        return r
    } catch {
        r.fail("\(error)", code: .statement)
        return r
    }
    r.statement = statement
    r.digest = ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.release, payload: r.payload)
    r.releaseId = Hex.encode(r.digest)

    r.info("Release statement (\(rel)/statement.json), parsed:")
    r.info("  release id     \(r.releaseId)")
    r.info("  product        \(statement.product)")
    r.info("  channel        \(statement.channel)")
    r.info("  version        \(statement.version)")
    r.info("  sequence       \(statement.sequence)")
    r.info("  floor          \(statement.floor)")
    r.info("  repository     \(statement.source.repository)")
    r.info("  commit         \(statement.source.commit)")
    r.info("  previousCommit \(statement.source.previousCommit.isEmpty ? "(none)" : statement.source.previousCommit)")
    r.info("  ref            \(statement.source.ref)")
    r.info("  builder        \(statement.builder.id)")
    for a in statement.artifacts {
        r.info("  artifact       \(a.name)  size \(a.size)  sha256 \(Hex.encode(a.sha256))")
    }
    for p in statement.predecessors { r.info("  predecessor    \(p)") }
    r.info("  custom         \(ShipsideJSON.canonicalString(statement.custom))")
    r.info("")
    r.info("Checks:")
    r.ok("statement is canonical Shipside JSON and matches the release schema (FORMAT §6)")
    if statement.product == req.product && statement.channel == req.channel && statement.sequence == req.sequence {
        r.ok("statement is for \(req.product)/\(req.channel)/\(req.sequence), as requested")
    } else {
        r.fail("statement is for \(statement.product)/\(statement.channel)/\(statement.sequence), not the requested \(req.product)/\(req.channel)/\(req.sequence)", code: .hint)
    }
    if let expected = req.expectedReleaseId {
        if expected == r.releaseId {
            r.ok("release id matches --release")
        } else {
            r.fail("the statement hashes to \(r.releaseId), not the --release \(safe(expected)) you were given", code: .releaseId)
        }
    }
    if statement.floor <= statement.sequence { r.ok("floor \(statement.floor) is not above sequence \(statement.sequence)") }

    // Current trust (FORMAT §8.1), with the signer state's versions and digests.
    let current: CurrentTrust
    do {
        current = try await req.ledger.currentTrust(pinnedRoot: req.trustedRoot, state: req.state, now: now)
    } catch {
        r.fail(error: error)
        return r
    }
    let trust = current.trust
    r.trust = trust
    r.verifiedRoots = current.rootDigests
    r.verifiedRootChain = current.chain.map(\.root)
    r.verifiedTargets = [trust.targets.version: current.targetsDigest]
    r.ok("current trust: root v\(trust.root.version) and targets v\(trust.targets.version) verify from the \(req.usingOverride ? "OVERRIDE" : "pinned") root, consistent with this signer's state (root v\(req.state.rootVersion), targets v\(req.state.targetsVersion))")
    let targets = trust.targets
    if let d = targets.delegation(for: statement.product) {
        r.ok("targets delegates \(statement.product) to role \(d.name) (\(d.role.threshold) of \(d.role.keyids.count))")
    } else {
        r.fail("targets v\(targets.version) delegates no role for \(statement.product)", code: .noDelegation)
    }
    if targets.isBuilderApproved(statement.builder.id, for: statement.product) {
        r.ok("builder is approved for \(statement.product) in targets v\(targets.version)")
    } else {
        r.fail("builder \(statement.builder.id) is not approved for \(statement.product) in targets v\(targets.version)", code: .builder)
    }

    // The ledger: every directory listed; bundles count only at their own path (FORMAT §8.2 step 2).
    let ex: LedgerExplanation
    do {
        ex = try await req.ledger.explanation(pinnedRoot: req.trustedRoot, channel: req.channel, state: req.state)
    } catch {
        r.fail(error: error)
        return r
    }
    if !ex.misplaced.isEmpty {
        for m in ex.misplaced { r.fail("E_MISPLACED: \(m); a bundle at another path is refused", code: .misplaced) }
        return r
    }

    // The log: every entry under the product role's keys must be explained by the ledger (FORMAT §8.1).
    let scan: LogScanResult
    do {
        let logs = try LogScan.fetchers(req.logSource, roots: current.chain.map(\.root))
        scan = await scanLog(product: statement.product, explanation: ex, extra: [r.releaseId], logs: logs)
        if scan.failures.isEmpty {
            r.ok("log: \(scan.entries) entries under \(scan.checkedKeys) \(statement.product) role keys in \(logs.map(\.name).joined(separator: ", ")); all explained by the ledger")
        } else {
            for f in scan.failures { r.fail(f, code: f.hasPrefix("E_UNEXPLAINED") ? .unexplained : .log) }
            return r
        }
    } catch {
        r.fail("log search: \(error); refusing without it", code: .log)
        return r
    }

    // 2. Predecessor link against the newest release.
    let newest = checkPredecessors(req, statement: statement, trust: trust, ledger: ex, scan: scan, into: &r)

    // 3. Commit range.
    await checkCommitRange(req, statement: statement, newest: newest, services: services, into: &r)

    // 4. Provenance, and the build manifest for github-actions builders.
    await checkProvenance(req, statement: statement, rel: rel, trust: trust, services: services, into: &r)

    // 6. Product policy: rebuild (planned here; runs after confirmation, macOS only).
    planRebuild(req, statement: statement, targets: targets, into: &r)
    return r
}

/// FORMAT §8.2 step 2. Returns the newest accepted ledger release, if any.
func checkPredecessors(_ req: ReleaseReviewRequest, statement: ReleaseStatement, trust: VerifiedTrust,
                       ledger ex: LedgerExplanation, scan: LogScanResult, into r: inout ReleaseReview) -> LedgerRelease? {
    let record = req.state.releases[req.product]
    let mine = ex.releases.values.filter { $0.product == req.product }
    func underCurrentTrust(_ x: LedgerRelease) -> Bool {
        if case .success = verifyReleaseSignatures(x.releaseEnvelope, root: trust.root, targets: trust.targets,
                                                   product: req.product, channel: req.channel) { return true }
        return false
    }
    // Two verifying bundles at one sequence cannot both be at their own path; keep it simple and refuse.
    let bySeq = Dictionary(grouping: mine, by: \.sequence)
    if let (seq, _) = bySeq.first(where: { $0.value.count > 1 }) {
        r.fail("two verifying releases at \(req.product)/\(req.channel)/\(seq)", code: .predecessorLink)
        return nil
    }
    let newest = mine.max { $0.sequence < $1.sequence }
    if let record {
        if newest == nil || newest!.sequence < record.sequence {
            r.fail("E_STALE: this signer verified \(req.product)/\(req.channel) sequence \(record.sequence) (\(record.releaseId)) before, but the newest verifying release in the ledger is \(newest.map { String($0.sequence) } ?? "none"); the ledger hides a newer release", code: .stale)
            return nil
        }
    }
    // No log-explained release at or above the newest other than the newest itself.
    if let newest {
        for id in scan.explainedReleases where id != newest.releaseId {
            if let x = ex.releases[id], x.product == req.product, x.sequence >= newest.sequence {
                r.fail("the log shows release \(id) at sequence \(x.sequence), not below the chosen newest \(newest.sequence)", code: .stale)
            }
        }
    }
    guard let newest else {
        if statement.predecessors.isEmpty {
            if req.firstRelease {
                r.warn("FIRST RELEASE of \(req.product)/\(req.channel): nothing links it to an earlier release; review the whole source at \(statement.source.commit)")
                if !statement.source.previousCommit.isEmpty {
                    r.warn("previousCommit \(statement.source.previousCommit) is set without a predecessor release; it continues a history no Shipside release vouches for")
                }
            } else {
                r.fail("FIRST RELEASE of \(req.product)/\(req.channel) (no predecessors, none in the ledger): pass --first-release to sign it after reviewing the whole source at \(statement.source.commit)", code: .firstRelease)
            }
        } else {
            r.fail("the statement names predecessors, but no release of \(req.product)/\(req.channel) in the ledger verifies", code: .predecessorLink)
        }
        return nil
    }

    let current = underCurrentTrust(newest)
    let seq = newest.sequence
    r.newest = SignerReleaseRecord(sequence: seq, releaseId: newest.releaseId)
    r.newestStatement = newest.statement
    r.newestAcceptance = current ? .currentTrust : (record?.releaseId == newest.releaseId ? .signerState : .refused)
    if current {
        r.ok("newest ledger release \(req.product)/\(req.channel)/\(seq) (\(newest.releaseId)) verifies under current trust")
    } else if record?.releaseId == newest.releaseId {
        r.ok("newest ledger release \(req.product)/\(req.channel)/\(seq) (\(newest.releaseId)) is the one this signer recorded before")
    } else {
        r.fail("newest ledger release \(req.product)/\(req.channel)/\(seq) (\(newest.releaseId)) verifies only under old trust and is not in this signer's state; refusing it as a predecessor", code: .predecessorTrust)
    }
    if let record, record.sequence == seq, record.releaseId != newest.releaseId {
        r.fail("the ledger's release at sequence \(seq) is \(newest.releaseId), but this signer recorded \(record.releaseId) there", code: .stale)
    }

    if statement.predecessors.isEmpty {
        r.fail("the statement has no predecessors, but \(req.product)/\(req.channel)/\(seq) exists; it must name \(newest.releaseId)", code: .predecessorLink)
        if req.firstRelease { r.warn("--first-release does not apply: a release of this product and channel exists") }
        return newest
    }
    if statement.predecessors.contains(newest.releaseId) {
        r.ok("predecessors contain the newest release \(newest.releaseId)")
    } else {
        r.fail("predecessors do not contain the newest release \(newest.releaseId) (sequence \(seq)): the statement forks from an older release", code: .predecessorLink)
    }
    if statement.source.previousCommit == newest.statement.source.commit {
        r.ok("previousCommit \(statement.source.previousCommit) is the newest release's commit")
    } else {
        r.fail("previousCommit \(statement.source.previousCommit.isEmpty ? "(none)" : statement.source.previousCommit) is not the newest release's commit \(newest.statement.source.commit)", code: .predecessorLink)
    }
    if statement.sequence > seq {
        r.ok("sequence \(statement.sequence) is above the newest release's \(seq)")
    } else {
        r.fail("sequence \(statement.sequence) is not above the newest release's \(seq)", code: .sequence)
    }
    for p in statement.predecessors where p != newest.releaseId {
        guard let other = ex.releases[p], other.product == req.product else {
            r.fail("predecessor \(p) has no verifying bundle at its own path in releases/\(req.product)/\(req.channel)/", code: .predecessorLink)
            continue
        }
        if underCurrentTrust(other) || record?.releaseId == p {
            r.ok("predecessor \(p) (sequence \(other.sequence)) verifies")
        } else {
            r.fail("predecessor \(p) verifies only under old trust; refused", code: .predecessorTrust)
        }
    }
    return newest
}

func checkCommitRange(_ req: ReleaseReviewRequest, statement: ReleaseStatement, newest: LedgerRelease?,
                      services: ReviewServices, into r: inout ReleaseReview) async {
    let prev = statement.source.previousCommit
    let commit = statement.source.commit
    if let newest {
        if newest.statement.source.repository == statement.source.repository {
            r.ok("the predecessor's repository is the same: \(statement.source.repository)")
        } else {
            r.fail("the predecessor's repository is \(newest.statement.source.repository), not \(statement.source.repository)", code: .repository)
        }
    }
    guard !prev.isEmpty else {
        r.warn("no commit range to check (no previousCommit)")
        return
    }
    guard let (owner, repo) = githubRepo(statement.source.repository) else {
        r.fail("cannot check the commit range: \(statement.source.repository) is not a github.com repository URL", code: .repository)
        return
    }
    r.info("  review the range at https://github.com/\(owner)/\(repo)/compare/\(prev)...\(commit)")
    if req.offline {
        r.fail("OFFLINE: the commit range \(prev)...\(commit) was NOT checked against GitHub; signing is refused", code: .offline)
        return
    }
    do {
        let status = try await services.compare.compareStatus(owner: owner, repo: repo, base: prev, head: commit)
        r.compareStatus = ["ahead", "behind", "identical", "diverged"].contains(status) ? status : "unknown"
        if status == "ahead" {
            r.ok("commit range is forward: \(commit) is ahead of \(prev) (GitHub compare)")
        } else {
            r.fail("GitHub compare status is \(safe(status)), not \"ahead\": previousCommit is not an ancestor of commit", code: .range)
        }
    } catch {
        r.fail("GitHub compare check failed: \(error)", code: .range)
    }
}

func checkProvenance(_ req: ReleaseReviewRequest, statement: ReleaseStatement, rel: String, trust: VerifiedTrust,
                     services: ReviewServices, into r: inout ReleaseReview) async {
    guard let builder = trust.targets.builder(id: statement.builder.id) else {
        r.fail("provenance: the builder is not in targets v\(trust.targets.version)", code: .builder)
        return
    }
    // github-actions: the attested build manifest (FORMAT §5.3, §9: releases/<p>/<c>/<n>/build-manifest.json).
    var manifest: [UInt8]?
    if builder.kind == "github-actions" {
        manifest = await checkBuildManifest(req, statement: statement, rel: rel, builder: builder, into: &r)
        if manifest == nil { return }
    }
    for a in statement.artifacts {
        let refs = statement.builder.provenance.filter { $0.artifact == a.name }
        guard !refs.isEmpty else {
            r.fail("provenance: the statement lists no provenance for \(a.name)", code: .provenance, detail: "E_PROVENANCE_MISSING")
            r.provenanceFailures[a.name] = "E_PROVENANCE_MISSING"
            continue
        }
        let prel = "\(rel)/provenance/\(a.name).sigstore.json"
        guard let bundle = try? await req.ledger.optionalBytes(prel) else {
            r.fail("provenance: \(prel) not found", code: .provenance, detail: "E_PROVENANCE_MISSING")
            r.provenanceFailures[a.name] = "E_PROVENANCE_MISSING"
            continue
        }
        let digest = ShipsideCrypto.sha256(bundle)
        guard refs.contains(where: { $0.sha256 == digest }) else {
            r.fail("provenance: \(a.name).sigstore.json hashes to \(Hex.encode(digest)), not the statement's builder.provenance sha256", code: .provenance, detail: "E_PROVENANCE_DIGEST")
            r.provenanceFailures[a.name] = "E_PROVENANCE_DIGEST"
            continue
        }
        do {
            let rep = try services.provenance.verify(bundle: Data(bundle), artifactSHA256: a.sha256, builder: builder,
                                                     sourceRepository: statement.source.repository,
                                                     sourceCommit: statement.source.commit, logs: trust.root.logs,
                                                     buildManifest: manifest.map { Data($0) })
            var line = "provenance for \(a.name): builder \(safe(rep.builderId)), signer \(safe(rep.signerURI)) @ \(safe(rep.signerDigest)), runner \(safe(rep.runnerEnvironment)), source \(safe(rep.sourceRepository)) @ \(safe(rep.sourceCommit)), signed \(Timestamp.format(UInt64(max(0, rep.signedAt.timeIntervalSince1970)))), \(safe(rep.transparency))"
            if builder.kind == "github-actions" {
                guard rep.manifestHostedRunner == true, let runner = rep.manifestRunner, let docker = rep.manifestDocker else {
                    r.fail("provenance for \(a.name): the provenance check did not confirm the attested build manifest", code: .provenance,
                           detail: "E_MANIFEST_UNCONFIRMED")
                    r.provenanceFailures[a.name] = "E_MANIFEST_UNCONFIRMED"
                    continue
                }
                line += ", attested build mode {runner \(safe(runner)), docker \(docker)}, hosted runner"
            }
            r.ok(line)
            r.provenance[a.name] = rep
        } catch let e as ProvenanceCheckError {
            r.fail("provenance for \(a.name): \(e)", code: .provenance, detail: e.code)
            r.provenanceFailures[a.name] = e.code
        } catch {
            r.fail("provenance for \(a.name): \(error)", code: .provenance, detail: "E_PROVENANCE_OTHER")
            r.provenanceFailures[a.name] = "E_PROVENANCE_OTHER"
        }
    }
}

/// FORMAT §5.3 / §8.2 step 4: the `build-manifest.json` of a github-actions build, read from the
/// release directory, must match its statement entry, have `hostedRunner` true and an approved mode.
/// The provenance check confirms it is attested with the artifact. Returns its bytes.
func checkBuildManifest(_ req: ReleaseReviewRequest, statement: ReleaseStatement, rel: String, builder: BuilderEntry,
                        into r: inout ReleaseReview) async -> [UInt8]? {
    let modes: [BuildMode]
    switch ManifestCheck.modes(of: builder) {
    case .failure(let e):
        r.fail("builder \(builder.id): \(e)", code: .manifest)
        return nil
    case .success(let m): modes = m
    }
    guard statement.artifact(named: ManifestCheck.name) != nil else {
        r.fail("the statement lists no \(ManifestCheck.name); a github-actions build must attest one", code: .manifest)
        return nil
    }
    let mrel = "\(rel)/\(ManifestCheck.name)"
    guard let bytes = try? await req.ledger.optionalBytes(mrel) else {
        r.fail("\(mrel) not found", code: .manifest)
        return nil
    }
    switch ManifestCheck.check(bytes: bytes, statement: statement, modes: modes) {
    case .failure(let e):
        r.fail("\(mrel): \(e)", code: .manifest)
        return nil
    case .success(let m):
        r.ok("\(ManifestCheck.name) matches the statement: runner \(m.runner), docker \(m.docker), hosted runner, inputs \(m.inputsSha256.map(safe) ?? "(not given)"); the mode is approved for the builder")
        return bytes
    }
}

func planRebuild(_ req: ReleaseReviewRequest, statement: ReleaseStatement, targets: TargetsMetadata, into r: inout ReleaseReview) {
    let builderKind = targets.builder(id: statement.builder.id)?.kind
    let policy: RebuildPolicy?
    switch RebuildPolicy.from(targets: targets, product: statement.product) {
    case .failure(let e):
        r.fail("product policy for \(statement.product) in targets v\(targets.version) is malformed: \(e)", code: .policy)
        return
    case .success(let p): policy = p
    }
    let mandatory = policy?.isMandatory(for: statement.channel) ?? false
    if builderKind == "dsse-key" && !mandatory {
        r.fail("builder \(statement.builder.id) is a dsse-key (self-hosted) builder, and the product policy does not require a rebuild for channel \(statement.channel): refusing (FORMAT §8.2 step 6)", code: .dsseNoRebuild)
    }
    guard let policy else {
        if req.rebuildRequested { r.warn("--rebuild given, but targets defines no rebuild policy for \(statement.product)") }
        return
    }
    guard mandatory || req.rebuildRequested else {
        r.info("  note  rebuild is optional for channel \(statement.channel) (use --rebuild)")
        return
    }
    r.rebuildMandatory = mandatory
    if let output = req.rebuildOutput {
        // Rebuilt elsewhere (FORMAT §8.2): compare the outputs file with the statement.
        r.rebuildSource = "outputs file \(output.label), from shipside-signer rebuild on another machine"
        r.info("  rebuild \(mandatory ? "REQUIRED" : "requested") for channel \(statement.channel): comparing the \(r.rebuildSource!)")
        switch RebuildOutput.parse(output.bytes) {
        case .failure(let e):
            r.fail("rebuild output \(output.label): \(e)", code: .rebuild)
        case .success(let out):
            do {
                for c in try out.check(statement: statement, policy: policy) {
                    if c.matches {
                        r.ok("rebuild \(c.label): statement \(c.expected) == rebuilt \(c.actual) (\(r.rebuildSource!))")
                    } else {
                        r.fail("rebuild \(c.label) MISMATCH: statement \(c.expected), rebuilt \(c.actual)", code: .rebuild)
                    }
                }
            } catch {
                r.fail("rebuild output \(output.label): \(error)", code: .rebuild)
            }
        }
        return
    }
    guard req.inProcessRebuildAllowed else {
        r.fail("a rebuild is \(mandatory ? "required" : "requested") for channel \(statement.channel), which is not dev or staging: the release's own build must not run on this account. Run shipside-signer rebuild on a separate machine or disposable VM with no signer material, and pass its outputs with --rebuild-output FILE", code: .rebuild)
        return
    }
    r.rebuild = policy
    r.rebuildSource = "in-process on this account (dev/staging channel)"
    r.info("  rebuild \(mandatory ? "REQUIRED" : "requested") for channel \(statement.channel): \(policy.command.joined(separator: " ")) in a fresh clone of \(statement.source.repository) at \(statement.source.commit), \(r.rebuildSource!); it runs after you confirm this summary")
}

#if os(macOS)
/// Runs the planned rebuild in a fresh clone and appends its checks. `cloneURL` overrides the
/// statement's repository (tests only). Returns false on any failure or mismatch. macOS only.
@discardableResult
public func runPlannedRebuild(_ r: inout ReleaseReview, cloneURL: String? = nil,
                              inherited: [String: String] = ProcessInfo.processInfo.environment) -> Bool {
    guard let policy = r.rebuild, let statement = r.statement else { return true }
    guard r.rebuildSource?.hasPrefix("in-process") == true else {
        r.fail("an in-process rebuild is allowed only for dev and staging channels", code: .rebuild)
        return false
    }
    let work = FileManager.default.temporaryDirectory.appendingPathComponent("shipside-rebuild-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: work) }
    let failuresBefore = r.failures.count
    do {
        let dir = work.appendingPathComponent("src")
        try Rebuild.freshClone(url: cloneURL ?? statement.source.repository, commit: statement.source.commit, into: dir)
        r.ok("rebuild: fresh clone at \(statement.source.commit), clean (hooks and fsmonitor disabled)")
        let env = policy.environment(statement: statement, inherited: inherited)
        for k in env.keys.sorted() where policy.env[k] != nil { r.info("  rebuild env \(k)=\(env[k]!)") }
        try Rebuild.run(policy: policy, dir: dir, environment: env, searchPath: inherited["PATH"])
        for c in try Rebuild.compare(policy: policy, statement: statement, dir: dir) {
            if c.matches {
                r.ok("rebuild \(c.label): statement \(c.expected) == rebuilt \(safe(c.actual))")
            } else {
                r.fail("rebuild \(c.label) MISMATCH: statement \(c.expected), rebuilt \(safe(c.actual))", code: .rebuild)
            }
        }
    } catch {
        r.fail("rebuild: \(error)", code: .rebuild)
    }
    r.rebuild = nil
    return r.failures.count == failuresBefore
}
#endif

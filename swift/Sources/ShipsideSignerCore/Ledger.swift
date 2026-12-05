import Foundation
import ShipsideVerify

/// Read-only access to a ledger (FORMAT §9), injectable: a local directory on macOS, the GitHub
/// contents API on iOS. Nothing it returns is trusted: every envelope and bundle is verified, and an
/// incomplete listing that hides a logged release is caught by the log search (FORMAT §8.1).
public protocol LedgerFetching: Sendable {
    /// Names of the entries (files and directories) directly inside `path` (relative, `/`-separated);
    /// empty if `path` does not exist.
    func list(_ path: String) async throws -> [String]
    /// The bytes of the file at `path`, or nil if it does not exist.
    func read(_ path: String) async throws -> Data?
}

/// A ledger in a local directory.
public struct DirectoryLedger: LedgerFetching {
    public let root: URL

    public init(_ path: String) {
        root = URL(fileURLWithPath: path, isDirectory: true)
    }

    public func list(_ path: String) async throws -> [String] {
        (try? FileManager.default.contentsOfDirectory(atPath: root.appendingPathComponent(path).path)) ?? []
    }

    public func read(_ path: String) async throws -> Data? {
        FileManager.default.contents(atPath: root.appendingPathComponent(path).path)
    }
}

/// A ledger, read through a `LedgerFetching` source.
public struct Ledger: Sendable {
    public let source: LedgerFetching
    /// How paths are shown in messages (a directory or a URL).
    public let label: String
    /// SHA-256 (hex) of root version 1's payload from the signer's configuration: anchors the chain from
    /// v1 up to a pinned root above v1 (FORMAT §7.3 step 2.5, History). Required for such pins.
    public var genesisSHA256: String?

    public init(source: LedgerFetching, label: String, genesisSHA256: String? = nil) {
        self.source = source
        self.label = label
        self.genesisSHA256 = genesisSHA256
    }

    /// A ledger in a local directory.
    public init(_ path: String) {
        self.init(source: DirectoryLedger(path), label: path)
    }

    public func releaseDir(product: String, channel: String, sequence: UInt64) -> String {
        "releases/\(product)/\(channel)/\(sequence)"
    }

    /// Versions with an envelope `trust/<kind>/<n>.json`, sorted.
    public func versions(kind: String) async throws -> [UInt64] {
        try await source.list("trust/\(kind)").compactMap { n -> UInt64? in
            guard n.hasSuffix(".json"), !n.hasSuffix(".payload.json") else { return nil }
            let stem = String(n.dropLast(5))
            guard let v = UInt64(stem), String(v) == stem else { return nil }
            return v
        }.sorted()
    }

    /// Every directory name under `releases/<product>/<channel>/` (no limit), and the canonical
    /// sequence numbers among them.
    public func sequenceDirectories(product: String, channel: String) async throws -> (all: [String], sequences: [UInt64]) {
        let names = try await source.list("releases/\(product)/\(channel)")
        let seqs = names.compactMap { n in UInt64(n).flatMap { String($0) == n ? $0 : nil } }.sorted()
        return (names.sorted(), seqs)
    }

    public func products() async throws -> [String] {
        try await source.list("releases").sorted()
    }

    public func bytes(_ rel: String) async throws -> [UInt8] {
        guard let d = try await source.read(rel) else { throw SignerCoreError("cannot read \(rel)") }
        return Array(d)
    }

    public func optionalBytes(_ rel: String) async throws -> [UInt8]? {
        try await source.read(rel).map { Array($0) }
    }

    public func json(_ rel: String) async throws -> JSONValue {
        switch ShipsideJSON.parse(try await bytes(rel)) {
        case .success(let v): return v
        case .failure(let e): throw SignerCoreError("\(rel): \(e.rawValue)")
        }
    }

    /// Root envelopes `trust/root/<n>.json` for n <= `upTo`, in version order.
    public func rootEnvelopes(upTo: UInt64 = .max) async throws -> [JSONValue] {
        var out: [JSONValue] = []
        for v in try await versions(kind: "root") where v <= upTo { out.append(try await json("trust/root/\(v).json")) }
        return out
    }

    /// The draft payload `trust/<kind>/<n>.payload.json` (byte for byte), or nil.
    public func draftPayload(kind: String, version: UInt64) async throws -> [UInt8]? {
        try await optionalBytes("trust/\(kind)/\(version).payload.json")
    }
}

/// Parses a trusted root payload or throws a readable error.
func parseRoot(_ payload: [UInt8], what: String) throws -> RootMetadata {
    switch parseTrustedRoot(payload) {
    case .success(let r): return r
    case .failure(let e): throw SignerCoreError("\(what): \(e.rawValue)", code: e.rawValue)
    }
}

/// The signing digest (hex) of a root payload, as recorded for the pinned root.
func rootPayloadDigest(_ payload: [UInt8]) -> String {
    Hex.encode(ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.tuf, payload: payload))
}

/// One verified step of the root chain.
public struct VerifiedRoot: Sendable {
    public let root: RootMetadata
    /// Signing digest (hex) of the envelope, or of the pinned payload for the first step.
    public let digest: String
    /// Where the envelope's Rekor proof places it (nil for the pinned root).
    public var logPosition: LogPosition? = nil
}

/// The authenticated position of an envelope in a log: the checkpoint origin and the leaf index the
/// inclusion proof is for. Positions in one log order envelopes in time.
public struct LogPosition: Equatable, Sendable {
    public let origin: String
    public let leafIndex: UInt64

    /// From an envelope's `rekor` object (the caller has verified the proof).
    public static func of(_ rekor: JSONValue) -> LogPosition? {
        guard case .success(let p) = RekorProof.parse(rekor),
              let nl = p.checkpoint.firstIndex(of: 0x0A)
        else { return nil }
        return LogPosition(origin: String(decoding: p.checkpoint[..<nl], as: UTF8.self), leafIndex: p.leafIndex)
    }
}

/// The root that governed a targets envelope logged at `position`: the newest root of the chain whose
/// own envelope was logged before it. A root logged in another log (not comparable) counts as earlier,
/// so a targets envelope is never checked under a root older than one that may already have replaced it.
public func governingRoot(_ chain: [VerifiedRoot], for position: LogPosition?) -> VerifiedRoot {
    var g = chain[0]
    for step in chain.dropFirst() {
        guard let rp = step.logPosition, let tp = position, rp.origin == tp.origin else {
            g = step
            continue
        }
        if rp.leafIndex < tp.leafIndex { g = step }
    }
    return g
}

/// Current trust (FORMAT §8.1) and the digests that establish it.
public struct CurrentTrust: Sendable {
    public let trust: VerifiedTrust
    /// The verified root chain, oldest (the pinned root) first.
    public let chain: [VerifiedRoot]
    /// Signing digest (hex) of the newest targets envelope.
    public let targetsDigest: String

    public var rootDigests: [UInt64: String] {
        Dictionary(chain.map { ($0.root.version, $0.digest) }, uniquingKeysWith: { a, _ in a })
    }
}

extension Ledger {
    /// The verified root chain from the pinned root (signatures, thresholds, log proofs; expiry
    /// ignored), oldest first. Every step whose version the state records with another digest is refused.
    /// `pendingLimit`: pending roots (signed by this signer, not yet seen) up to this version must be
    /// reached by the chain (`E_STALE`) with their digests (`E_STATE_MISMATCH`).
    public func verifiedRootChain(pinnedRoot: [UInt8], state: ShipsideSignerState, upTo: UInt64 = .max,
                                  pendingLimit: UInt64 = .max) async throws -> [VerifiedRoot] {
        let chain = try await rootChainSteps(pinnedRoot: pinnedRoot, state: state, upTo: upTo)
        let reached = chain.last!.root.version
        for (v, d) in state.pendingRoots where v <= pendingLimit {
            if v > reached {
                throw SignerCoreError("E_STALE: this signer signed root v\(v) (\(d)), but the ledger's verified root chain ends at v\(reached); the ledger withholds it", code: "E_STALE")
            }
            if let step = chain.first(where: { $0.root.version == v }), step.digest != d {
                throw SignerCoreError("E_STATE_MISMATCH: the ledger's root v\(v) is \(step.digest), but this signer signed \(d)", code: "E_STATE_MISMATCH")
            }
        }
        return chain
    }

    func rootChainSteps(pinnedRoot: [UInt8], state: ShipsideSignerState, upTo: UInt64) async throws -> [VerifiedRoot] {
        try await walkRoots(pinnedRoot: pinnedRoot, state: state, upTo: upTo).chain
    }

    /// The holder history of the whole ledger up to root `upTo`: from version 1 through the pinned root
    /// (which the chain must reach byte for byte) and on through the verified chain (FORMAT §7.3 step 2.5).
    public func holderLedgerHistory(pinnedRoot: [UInt8], state: ShipsideSignerState, upTo: UInt64 = .max) async throws -> HolderHistory {
        try await walkRoots(pinnedRoot: pinnedRoot, state: state, upTo: upTo).history
    }

    func walkRoots(pinnedRoot: [UInt8], state: ShipsideSignerState, upTo: UInt64) async throws -> (chain: [VerifiedRoot], history: HolderHistory) {
        var root = try parseRoot(pinnedRoot, what: "pinned root")
        let pinnedDigest = rootPayloadDigest(pinnedRoot)
        if let recorded = state.rootConflict(version: root.version, digest: pinnedDigest) {
            throw SignerCoreError("E_STATE_MISMATCH: this signer recorded root v\(root.version) as \(recorded), but the pinned root is \(pinnedDigest)", code: "E_STATE_MISMATCH")
        }
        var out = [VerifiedRoot(root: root, digest: pinnedDigest)]
        var hist = try await preRootHistory(pinned: root, pinnedPayload: pinnedRoot)
        for e in try await rootEnvelopes(upTo: upTo) {
            guard case .success(let opened) = Envelope.open(e, expectedType: PayloadType.tuf),
                  case .success(let parsed) = RootMetadata.parse(opened.payloadJSON)
            else { throw SignerCoreError("a trust/root envelope does not open or parse", code: ShipsideError.schema.rawValue) }
            if let recorded = state.rootConflict(version: parsed.version, digest: opened.id) {
                throw SignerCoreError("E_STATE_MISMATCH: the ledger's root v\(parsed.version) is \(opened.id), but this signer recorded \(recorded)", code: "E_STATE_MISMATCH")
            }
            if parsed.version <= root.version { continue }
            // One step with the holder history of every root walked so far (FORMAT §7.3 step 2.5).
            switch verifyRootStep(from: root, envelope: e, history: hist) {
            case .failure(let err): throw SignerCoreError("root v\(parsed.version) from v\(root.version): \(err.rawValue)", code: err.rawValue)
            case .success(let (next, h)):
                hist = h
                out.append(VerifiedRoot(root: next, digest: opened.id, logPosition: LogPosition.of(opened.rekor)))
                root = next
            }
        }
        return (out, hist)
    }

    /// Verifies the ledger's root chain from version 1 up to the pinned root, which it must reach byte
    /// for byte (`E_TRUST` otherwise), and returns the holder history of those roots.
    func preRootHistory(pinned: RootMetadata, pinnedPayload: [UInt8]) async throws -> HolderHistory {
        var hist = HolderHistory()
        func fail(_ why: String) -> SignerCoreError {
            SignerCoreError("E_TRUST: the ledger's root chain from v1 to the pinned root v\(pinned.version): \(why)")
        }
        func open(_ v: UInt64) async throws -> (RootMetadata, [UInt8], JSONValue)? {
            guard let env = try? await json("trust/root/\(v).json") else { return nil }
            guard case .success(let o) = Envelope.open(env, expectedType: PayloadType.tuf),
                  case .success(let r) = RootMetadata.parse(o.payloadJSON) else { throw fail("trust/root/\(v).json does not open") }
            return (r, o.payload, env)
        }
        if pinned.version == 1 {
            if let (_, payload, _) = try await open(1), payload != pinnedPayload { throw fail("trust/root/1.json is not the pinned root") }
            recordHolderHistory(&hist, root: pinned)
            return hist
        }
        guard let genesis = genesisSHA256 else {
            throw fail("no genesis root is configured for this channel (shipside-signer config --channel C --genesis FILE)")
        }
        guard let (first, firstPayload, _) = try await open(1) else { throw fail("trust/root/1.json is missing") }
        guard first.version == 1 else { throw fail("trust/root/1.json is not version 1") }
        guard Hex.encode(ShipsideCrypto.sha256(firstPayload)) == genesis else {
            throw fail("trust/root/1.json is not the genesis root from the ceremony record")
        }
        var root = first
        var lastPayload: [UInt8] = []
        recordHolderHistory(&hist, root: root)
        for v in 2...pinned.version {
            guard let (_, payload, env) = try await open(v) else { throw fail("trust/root/\(v).json is missing") }
            switch verifyRootStep(from: root, envelope: env, history: hist) {
            case .failure(let e): throw fail("v\(v): \(e.rawValue)")
            case .success(let (next, h)):
                hist = h
                root = next
                lastPayload = payload
            }
        }
        guard lastPayload == pinnedPayload else { throw fail("it does not end at the pinned root's bytes") }
        return hist
    }

    /// Current trust (FORMAT §8.1): the ledger's root chain and newest targets verified from the
    /// pinned root at `now`, with the signer state's versions as floors and its digests enforced.
    public func currentTrust(pinnedRoot: [UInt8], state: ShipsideSignerState, now: UInt64) async throws -> CurrentTrust {
        let trusted = try parseRoot(pinnedRoot, what: "pinned root")
        guard let tv = try await versions(kind: "targets").last else {
            throw SignerCoreError("no targets envelope in the ledger", code: ShipsideError.schema.rawValue)
        }
        let targetsEnvelope = try await json("trust/targets/\(tv).json")
        let floors = ShipsideState(rootVersion: state.rootVersion, targetsVersion: state.targetsVersion, floor: 0)
        let trust: VerifiedTrust
        switch verifyTrust(trustedRoot: trusted, trustedRootPayload: pinnedRoot, rootEnvelopes: try await rootEnvelopes(),
                           targetsEnvelope: targetsEnvelope, state: floors, now: now) {
        case .success(let t): trust = t
        case .failure(let e):
            throw SignerCoreError("current trust (trust/root/*, trust/targets/\(tv).json from the pinned root): \(e.rawValue)"
                + (e == .rootRollback || e == .targetsRollback ? " (the ledger is older than what this signer verified before)" : ""),
                code: e.rawValue)
        }
        let chain = try await verifiedRootChain(pinnedRoot: pinnedRoot, state: state)
        // Every targets envelope in the ledger whose version the state records must have that digest.
        for v in try await versions(kind: "targets") {
            guard let recorded = state.targets[v] else { continue }
            guard let env = try? await json("trust/targets/\(v).json"),
                  case .success(let opened) = Envelope.open(env, expectedType: PayloadType.tuf)
            else { throw SignerCoreError("E_STATE_MISMATCH: the ledger's targets v\(v), recorded by this signer, no longer opens") }
            if opened.id != recorded {
                throw SignerCoreError("E_STATE_MISMATCH: the ledger's targets v\(v) is \(opened.id), but this signer recorded \(recorded)", code: "E_STATE_MISMATCH")
            }
        }
        try await checkPendingTargets(state: state, limit: .max, newest: trust.targets.version)
        return CurrentTrust(trust: trust, chain: chain, targetsDigest: trust.targetsEnvelope.id)
    }
}

extension Ledger {
    /// Targets versions this signer signed (pending) up to `limit` must be in the ledger with their
    /// digests: `E_STALE` if the ledger's targets stop short of one, `E_STATE_MISMATCH` if it differs.
    public func checkPendingTargets(state: ShipsideSignerState, limit: UInt64, newest: UInt64) async throws {
        for (v, d) in state.pendingTargets.sorted(by: { $0.key < $1.key }) where v <= limit {
            if v > newest {
                throw SignerCoreError("E_STALE: this signer signed targets v\(v) (\(d)), but the ledger's targets stop at v\(newest); the ledger withholds it", code: "E_STALE")
            }
            guard let env = try? await json("trust/targets/\(v).json"),
                  case .success(let opened) = Envelope.open(env, expectedType: PayloadType.tuf)
            else {
                throw SignerCoreError("E_STALE: this signer signed targets v\(v) (\(d)), but the ledger has no envelope for it", code: "E_STALE")
            }
            if opened.id != d {
                throw SignerCoreError("E_STATE_MISMATCH: the ledger's targets v\(v) is \(opened.id), but this signer signed \(d)", code: "E_STATE_MISMATCH")
            }
        }
    }
}

import Foundation
import ShipsideSigning
import ShipsideVerify

/// The newest release of a product a signer verified.
public struct SignerReleaseRecord: Equatable, Sendable {
    public var sequence: UInt64
    /// 64 lowercase hex.
    public var releaseId: String

    public init(sequence: UInt64, releaseId: String) {
        self.sequence = sequence
        self.releaseId = releaseId
    }
}

/// Signer state for one channel (FORMAT §8.1): for every root and targets version verified, its
/// signing digest; per product the newest verified release. Updated only after a successful review.
public struct ShipsideSignerState: Equatable, Sendable {
    /// Root version to signing digest (hex). The pinned root is recorded with the digest of its payload.
    public var roots: [UInt64: String] = [:]
    /// Targets version to signing digest (hex).
    public var targets: [UInt64: String] = [:]
    public var releases: [String: SignerReleaseRecord] = [:]
    /// Root versions this signer signed (sign-metadata root) but has not yet seen verified in a ledger:
    /// every later trust chain must reach them, with these digests (FORMAT §8.1).
    public var pendingRoots: [UInt64: String] = [:]
    /// Targets versions this signer signed but has not yet seen verified (FORMAT §8.1), like `pendingRoots`.
    public var pendingTargets: [UInt64: String] = [:]
    /// Key points (hex) of every root version this signer verified, for the cross-channel key check.
    public var rootKeys: Set<String> = []
    /// Logs (origin and key) listed by every root version this signer verified.
    public var rootLogs: [LogEndpointKey] = []
    /// Version floors carried over from a version-1 state file, which recorded no digests.
    public var legacyRootFloor: UInt64 = 0
    public var legacyTargetsFloor: UInt64 = 0

    public init(roots: [UInt64: String] = [:], targets: [UInt64: String] = [:], releases: [String: SignerReleaseRecord] = [:]) {
        self.roots = roots
        self.targets = targets
        self.releases = releases
    }

    /// The highest root version this signer verified (a floor for current trust).
    public var rootVersion: UInt64 { max(legacyRootFloor, roots.keys.max() ?? 0) }
    /// The highest targets version this signer verified (a floor for current trust).
    public var targetsVersion: UInt64 { max(legacyTargetsFloor, targets.keys.max() ?? 0) }

    public static let formatVersion: UInt64 = 2

    public var json: JSONValue {
        func versions(_ m: [UInt64: String]) -> JSONValue {
            .object(Dictionary(uniqueKeysWithValues: m.map { (String($0.key), JSONValue.string($0.value)) }))
        }
        var o: [String: JSONValue] = [
            "format": .integer(ShipsideSignerState.formatVersion),
            "roots": versions(roots),
            "targets": versions(targets),
            "releases": .object(releases.mapValues { r in
                .object(["sequence": .integer(r.sequence), "releaseId": .string(r.releaseId)])
            }),
        ]
        if !pendingRoots.isEmpty { o["pendingRoots"] = versions(pendingRoots) }
        if !pendingTargets.isEmpty { o["pendingTargets"] = versions(pendingTargets) }
        if !rootKeys.isEmpty { o["rootKeys"] = .array(rootKeys.sorted().map { .string($0) }) }
        if !rootLogs.isEmpty {
            o["rootLogs"] = .array(rootLogs.map { .object(["origin": .string($0.origin), "public": .string(Hex.encode($0.point))]) })
        }
        if legacyRootFloor > 0 || legacyTargetsFloor > 0 {
            o["legacyFloors"] = .object(["rootVersion": .integer(legacyRootFloor), "targetsVersion": .integer(legacyTargetsFloor)])
        }
        return .object(o)
    }

    /// Parses a state file. Version-1 files (`rootVersion`/`targetsVersion`, no digests) are migrated:
    /// their versions become floors, and digests are recorded from the next successful review on.
    public static func parse(_ v: JSONValue) -> ShipsideSignerState? {
        guard case .object(let rm)? = v["releases"] else { return nil }
        var s = ShipsideSignerState()
        for (product, r) in rm {
            guard ShipsideID.isValid(product), let seq = r["sequence"]?.integerValue,
                  case .string(let id)? = r["releaseId"], Hex.decode(id, count: 32) != nil
            else { return nil }
            s.releases[product] = SignerReleaseRecord(sequence: seq, releaseId: id)
        }
        if v["format"] == nil {
            guard let rv = v["rootVersion"]?.integerValue, let tv = v["targetsVersion"]?.integerValue else { return nil }
            s.legacyRootFloor = rv
            s.legacyTargetsFloor = tv
            return s
        }
        guard v["format"] == .integer(formatVersion) else { return nil }
        func versions(_ x: JSONValue?) -> [UInt64: String]? {
            guard case .object(let m)? = x else { return nil }
            var out: [UInt64: String] = [:]
            for (k, d) in m {
                guard let n = UInt64(k), String(n) == k, n >= 1, case .string(let h) = d, Hex.decode(h, count: 32) != nil else { return nil }
                out[n] = h
            }
            return out
        }
        guard let roots = versions(v["roots"]), let targets = versions(v["targets"]) else { return nil }
        s.roots = roots
        s.targets = targets
        if v["pendingRoots"] != nil {
            guard let pending = versions(v["pendingRoots"]) else { return nil }
            s.pendingRoots = pending
        }
        if v["pendingTargets"] != nil {
            guard let pending = versions(v["pendingTargets"]) else { return nil }
            s.pendingTargets = pending
        }
        if let rk = v["rootKeys"] {
            guard case .array(let a) = rk else { return nil }
            for x in a {
                guard case .string(let h) = x, Hex.decode(h, count: 65) != nil else { return nil }
                s.rootKeys.insert(h)
            }
        }
        if let rl = v["rootLogs"] {
            guard case .array(let a) = rl else { return nil }
            for x in a {
                guard case .string(let o)? = x["origin"], case .string(let p)? = x["public"], let point = Hex.decode(p, count: 65) else { return nil }
                s.rootLogs.append(LogEndpointKey(origin: o, point: point))
            }
        }
        if let lf = v["legacyFloors"] {
            guard let rv = lf["rootVersion"]?.integerValue, let tv = lf["targetsVersion"]?.integerValue else { return nil }
            s.legacyRootFloor = rv
            s.legacyTargetsFloor = tv
        }
        return s
    }

    /// Records a root version this signer has just signed (FORMAT §8.1): a floor every later chain must reach.
    public mutating func recordSignedRoot(version: UInt64, digest: String) {
        if roots[version] == nil { pendingRoots[version] = digest }
    }

    /// Records a targets version this signer has just signed: a floor every later chain must reach.
    public mutating func recordSignedTargets(version: UInt64, digest: String) {
        if targets[version] == nil { pendingTargets[version] = digest }
    }

    /// Records the keys and logs of verified roots.
    public mutating func recordRoots(_ verified: [RootMetadata]) {
        for r in verified {
            for k in r.keys.values { rootKeys.insert(Hex.encode(k.point)) }
            for l in r.logs where !rootLogs.contains(LogEndpointKey(origin: l.origin, point: l.point)) {
                rootLogs.append(LogEndpointKey(origin: l.origin, point: l.point))
            }
        }
    }

    /// True when nothing is recorded (a fresh channel).
    public var isEmpty: Bool {
        roots.isEmpty && targets.isEmpty && releases.isEmpty && pendingRoots.isEmpty && pendingTargets.isEmpty
            && legacyRootFloor == 0 && legacyTargetsFloor == 0
    }

    /// A recorded digest that differs from `digest` for this root version, if any.
    public func rootConflict(version: UInt64, digest: String) -> String? {
        roots[version].flatMap { $0 == digest ? nil : $0 }
    }

    public func targetsConflict(version: UInt64, digest: String) -> String? {
        targets[version].flatMap { $0 == digest ? nil : $0 }
    }

    /// Records verified versions and the newest release. Never replaces a recorded digest or release
    /// (a conflict is refused before this is called) and never lowers anything.
    public mutating func record(roots newRoots: [UInt64: String], targets newTargets: [UInt64: String],
                                product: String?, release: SignerReleaseRecord?) {
        for (v, d) in newRoots where roots[v] == nil { roots[v] = d }
        for (v, d) in newTargets where targets[v] == nil { targets[v] = d }
        // A pending version seen verified with its digest is no longer pending.
        for (v, d) in pendingRoots where roots[v] == d { pendingRoots[v] = nil }
        for (v, d) in pendingTargets where targets[v] == d { pendingTargets[v] = nil }
        if let product, let release, (releases[product]?.sequence ?? 0) <= release.sequence {
            if let old = releases[product], old.sequence == release.sequence, old.releaseId != release.releaseId { return }
            releases[product] = release
        }
    }
}

/// A trusted log's identity: origin and public key.
public struct LogEndpointKey: Equatable, Hashable, Sendable {
    public let origin: String
    public let point: [UInt8]
    public init(origin: String, point: [UInt8]) {
        self.origin = origin
        self.point = point
    }
}

/// A transparency log endpoint, keyed by the log's origin and public key from the pinned root.
public struct LogEndpoint: Equatable, Sendable {
    public let origin: String
    public let point: [UInt8]
    public let url: String

    public init(origin: String, point: [UInt8], url: String) {
        self.origin = origin
        self.point = point
        self.url = url
    }
}

/// Per-channel configuration: whether command-line overrides are allowed (dev and staging only),
/// and the log endpoints.
public struct ChannelConfig: Equatable, Sendable {
    public var devOrStaging = false
    public var logs: [LogEndpoint] = []
    /// SHA-256 (hex) of root version 1's payload from the ceremony record: anchors the ledger's chain
    /// from v1 up to the pinned root (FORMAT §7.3 step 2.5, History). Nil in configs made before it.
    public var genesisSHA256: String?

    public init(devOrStaging: Bool = false, logs: [LogEndpoint] = [], genesisSHA256: String? = nil) {
        self.devOrStaging = devOrStaging
        self.logs = logs
        self.genesisSHA256 = genesisSHA256
    }

    public var json: JSONValue {
        var o: [String: JSONValue] = [
            "devOrStaging": .bool(devOrStaging),
            "logs": .array(logs.map { .object(["origin": .string($0.origin), "public": .string(Hex.encode($0.point)), "url": .string($0.url)]) }),
        ]
        if let genesisSHA256 { o["genesis"] = .string(genesisSHA256) }
        return .object(o)
    }

    public static func parse(_ v: JSONValue) -> ChannelConfig? {
        guard case .bool(let dev)? = v["devOrStaging"], case .array(let lv)? = v["logs"] else { return nil }
        var logs: [LogEndpoint] = []
        for l in lv {
            guard case .string(let o)? = l["origin"], case .string(let p)? = l["public"], let point = Hex.decode(p, count: 65),
                  case .string(let u)? = l["url"]
            else { return nil }
            logs.append(LogEndpoint(origin: o, point: point, url: u))
        }
        var genesis: String?
        if let g = v["genesis"] {
            guard case .string(let h) = g, Hex.decode(h, count: 32) != nil else { return nil }
            genesis = h
        }
        return ChannelConfig(devOrStaging: dev, logs: logs, genesisSHA256: genesis)
    }

    /// The configured endpoint for a trusted log (same origin and key), if any.
    public func endpoint(for log: TransparencyLog) -> String? {
        logs.first { $0.origin == log.origin && $0.point == log.point }?.url
    }

    /// The default endpoint for a log origin `<host> - <tree id>`: `https://<host>`, if the host is a DNS name.
    public static func defaultURL(origin: String) -> String? {
        guard let host = origin.split(separator: " ").first, host.contains("."),
              host.utf8.allSatisfy({ ($0 >= 0x61 && $0 <= 0x7A) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2E || $0 == 0x2D })
        else { return nil }
        return "https://\(host)"
    }
}

/// The signer's own configuration directory (`~/.shipside-signer` on macOS):
/// `channels/<channel>/root.json` (the pinned root payload), `channels/<channel>/config.json`
/// and `channels/<channel>/state.json`. Files mode 0600, directories 0700.
public struct SignerHome {
    public let directory: URL

    public init(directory: URL) {
        self.directory = directory
    }

    #if os(macOS)
    public static var `default`: SignerHome {
        SignerHome(directory: userHomeDirectory().appendingPathComponent(".shipside-signer", isDirectory: true))
    }
    #endif

    func channelDir(_ channel: String) -> URL {
        directory.appendingPathComponent("channels", isDirectory: true).appendingPathComponent(channel, isDirectory: true)
    }

    public func pinnedRootPath(channel: String) -> String { channelDir(channel).appendingPathComponent("root.json").path }
    public func statePath(channel: String) -> String { channelDir(channel).appendingPathComponent("state.json").path }
    public func configPath(channel: String) -> String { channelDir(channel).appendingPathComponent("config.json").path }

    func checkChannel(_ channel: String) throws {
        guard ShipsideID.isValid(channel) else { throw SignerCoreError("invalid channel id") }
    }

    /// The pinned root payload for `channel`, if configured.
    public func pinnedRoot(channel: String) throws -> [UInt8]? {
        try checkChannel(channel)
        guard let d = FileManager.default.contents(atPath: pinnedRootPath(channel: channel)) else { return nil }
        return Array(d)
    }

    /// Pins `payload` (a root payload, checked here) as the channel's root and records default log
    /// endpoints for its logs. Refuses to replace a different pinned root unless `replace` is set.
    /// `genesis`: root version 1's payload from the ceremony record, required when `payload` is a later
    /// version (a pin at v1 is its own genesis).
    public func pinRoot(channel: String, payload: [UInt8], replace: Bool, devOrStaging: Bool,
                        genesis: [UInt8]? = nil) throws -> RootMetadata {
        try checkChannel(channel)
        if devOrStaging && channel == "production" { throw SignerCoreError("channel production cannot be marked dev or staging") }
        let wasDev = try config(channel: channel).devOrStaging
        let fresh = try state(channel: channel).isEmpty
        if devOrStaging && !wasDev && !fresh {
            throw SignerCoreError("channel \(channel) has signer state; a channel can be marked dev or staging only before it is used")
        }
        let root: RootMetadata
        switch parseTrustedRoot(payload) {
        case .success(let r): root = r
        case .failure(let e): throw SignerCoreError("not a root payload: \(e.rawValue)")
        }
        if let existing = try pinnedRoot(channel: channel), existing != payload, !replace {
            throw SignerCoreError("channel \(channel) already has a different pinned root; pass --replace to change it")
        }
        if let bound = root.json["x-shipside"]?["channel"], bound != .string(channel) {
            throw SignerCoreError("the root is bound to channel \(bound.stringValue.map(safe) ?? "(not a string)"), not \(channel)")
        }
        let shared = Set(root.keys.values.map(\.point)).intersection(try rootPoints(otherThan: channel))
        if !shared.isEmpty {
            throw SignerCoreError("the root shares \(shared.count) key(s) with a verified root of another channel; channels must have separate keys")
        }
        let genesisDigest: String
        if root.version == 1 {
            if let genesis, genesis != payload { throw SignerCoreError("a root pinned at version 1 is its own genesis; --genesis differs from it") }
            genesisDigest = Hex.encode(ShipsideCrypto.sha256(payload))
        } else {
            if let genesis {
                genesisDigest = try SignerHome.checkGenesis(genesis)
            } else if try pinnedRoot(channel: channel) == payload, let kept = try config(channel: channel).genesisSHA256 {
                genesisDigest = kept  // the same root again (for example to mark the channel dev)
            } else {
                throw SignerCoreError("pinning root v\(root.version) needs --genesis FILE: root version 1's payload from the ceremony record")
            }
        }
        try write(payload, to: pinnedRootPath(channel: channel))
        var cfg = try config(channel: channel)
        cfg.devOrStaging = devOrStaging
        cfg.genesisSHA256 = genesisDigest
        for log in root.logs where cfg.endpoint(for: log) == nil {
            if let u = ChannelConfig.defaultURL(origin: log.origin) {
                cfg.logs.append(LogEndpoint(origin: log.origin, point: log.point, url: u))
            }
        }
        try save(cfg, channel: channel)
        return root
    }

    /// Checks a genesis payload (root version 1) and returns its SHA-256.
    static func checkGenesis(_ genesis: [UInt8]) throws -> String {
        guard case .success(let g) = parseTrustedRoot(genesis), g.version == 1 else {
            throw SignerCoreError("--genesis must be root version 1's payload")
        }
        return Hex.encode(ShipsideCrypto.sha256(genesis))
    }

    /// Sets the genesis digest of an already pinned channel (configs made before it was recorded).
    public func setGenesis(channel: String, genesis: [UInt8]) throws {
        guard let pinned = try pinnedRoot(channel: channel), case .success(let root) = parseTrustedRoot(pinned) else {
            throw SignerCoreError("pin the channel's root first")
        }
        let digest = try SignerHome.checkGenesis(genesis)
        if root.version == 1 && genesis != pinned { throw SignerCoreError("the pinned root is version 1 and is its own genesis") }
        var cfg = try config(channel: channel)
        if let existing = cfg.genesisSHA256, existing != digest {
            throw SignerCoreError("channel \(channel) already records a different genesis root")
        }
        cfg.genesisSHA256 = digest
        try save(cfg, channel: channel)
    }

    /// The genesis digest for the channel's pinned root, or the fixed refusal for configs without one.
    public func genesis(channel: String) throws -> String {
        guard let pinned = try pinnedRoot(channel: channel), case .success(let root) = parseTrustedRoot(pinned) else {
            throw SignerCoreError("no pinned root for channel \(channel)")
        }
        if let g = try config(channel: channel).genesisSHA256 { return g }
        if root.version == 1 { return Hex.encode(ShipsideCrypto.sha256(pinned)) }
        throw SignerCoreError("channel \(channel) has no genesis root recorded; run: shipside-signer config --channel \(channel) --genesis <root version 1 payload from the ceremony record>")
    }

    /// Sets the endpoint of a log of the pinned root, identified by its origin (the key comes from the root).
    public func setLog(channel: String, origin: String, url: String) throws {
        try checkChannel(channel)
        guard url.hasPrefix("https://") || (url.hasPrefix("http://127.0.0.1") || url.hasPrefix("http://localhost")) else {
            throw SignerCoreError("a log URL must be https (or http on 127.0.0.1 / localhost)")
        }
        guard let payload = try pinnedRoot(channel: channel), case .success(let root) = parseTrustedRoot(payload) else {
            throw SignerCoreError("pin the channel's root first")
        }
        let known = root.logs.map { LogEndpointKey(origin: $0.origin, point: $0.point) } + (try state(channel: channel).rootLogs)
        guard let log = known.first(where: { $0.origin == origin }) else {
            throw SignerCoreError("no verified root of channel \(channel) lists a log with origin \"\(safe(origin))\"")
        }
        var cfg = try config(channel: channel)
        cfg.logs.removeAll { $0.origin == origin && $0.point == log.point }
        cfg.logs.append(LogEndpoint(origin: origin, point: log.point, url: url))
        try save(cfg, channel: channel)
    }

    /// Every key point in the pinned root and every verified root (from the state) of every channel
    /// other than `channel` (FORMAT §8.1 channel binding; DESIGN D9). With `nonDevOnly`, only channels
    /// not marked dev or staging.
    public func rootPoints(otherThan channel: String?, nonDevOnly: Bool = false) throws -> Set<[UInt8]> {
        let dir = directory.appendingPathComponent("channels", isDirectory: true)
        var out = Set<[UInt8]>()
        for ch in (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? [] where ShipsideID.isValid(ch) && ch != channel {
            if nonDevOnly, try config(channel: ch).devOrStaging { continue }
            if let payload = try pinnedRoot(channel: ch), case .success(let root) = parseTrustedRoot(payload) {
                for k in root.keys.values { out.insert(k.point) }
            }
            for h in try state(channel: ch).rootKeys { if let p = Hex.decode(h) { out.insert(p) } }
        }
        return out
    }

    /// Every key point in the pinned roots of channels that are not dev or staging.
    public func nonDevPinnedRootPoints() throws -> Set<[UInt8]> {
        try rootPoints(otherThan: nil, nonDevOnly: true)
    }

    public func config(channel: String) throws -> ChannelConfig {
        try checkChannel(channel)
        guard let d = FileManager.default.contents(atPath: configPath(channel: channel)) else { return ChannelConfig() }
        guard case .success(let v) = ShipsideJSON.parse(Array(d)), let c = ChannelConfig.parse(v) else {
            throw SignerCoreError("\(configPath(channel: channel)) is corrupt; refusing to continue")
        }
        return c
    }

    public func save(_ c: ChannelConfig, channel: String) throws {
        try write(ShipsideJSON.canonical(c.json), to: configPath(channel: channel))
    }

    public func state(channel: String) throws -> ShipsideSignerState {
        try checkChannel(channel)
        guard let d = FileManager.default.contents(atPath: statePath(channel: channel)) else { return ShipsideSignerState() }
        guard case .success(let v) = ShipsideJSON.parse(Array(d)), let s = ShipsideSignerState.parse(v) else {
            throw SignerCoreError("\(statePath(channel: channel)) is corrupt or from an unknown version; refusing to continue")
        }
        return s
    }

    public func save(_ state: ShipsideSignerState, channel: String) throws {
        try write(ShipsideJSON.canonical(state.json), to: statePath(channel: channel))
    }

    func write(_ bytes: [UInt8], to path: String) throws {
        let fm = FileManager.default
        let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        let tmp = path + ".tmp"
        guard fm.createFile(atPath: tmp, contents: Data(bytes), attributes: [.posixPermissions: 0o600]) else {
            throw SignerCoreError("cannot write \(path)")
        }
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tmp)
        if fm.fileExists(atPath: path) { try fm.removeItem(atPath: path) }
        try fm.moveItem(atPath: tmp, toPath: path)
    }
}

public struct SignerCoreError: Error, CustomStringConvertible {
    public let description: String
    /// A fixed code for some errors (`E_STATE_MISMATCH`, or a `ShipsideError` raw value); safe to display.
    public let code: String?
    public init(_ d: String, code: String? = nil) {
        description = d
        self.code = code
    }
}

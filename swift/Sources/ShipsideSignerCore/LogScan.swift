import Foundation
import ShipsideVerify

/// Searching a transparency log for hashedrekord entries by signer key (FORMAT §8.1). Injectable.
public protocol LogFetching: Sendable {
    /// Shown in messages.
    var name: String { get }
    /// The entry bodies (raw bytes) the log holds under a public key.
    func entryBodies(underKey point: [UInt8]) async throws -> [[UInt8]]
}

/// The Rekor v1 API: `POST /api/v1/index/retrieve` by public key, then `POST /api/v1/log/entries/retrieve`.
public struct RekorLog: LogFetching {
    public let baseURL: String
    public var name: String { baseURL }

    public init(baseURL: String) {
        self.baseURL = baseURL.hasSuffix("/") ? String(baseURL.dropLast()) : baseURL
    }

    public func entryBodies(underKey point: [UInt8]) async throws -> [[UInt8]] {
        let pem = Base64.encode(Array(ShipsideCrypto.pem(point: point).utf8))
        let query = ShipsideJSON.canonical(.object(["publicKey": .object(["format": .string("x509"), "content": .string(pem)])]))
        let uuidsData = try await post("\(baseURL)/api/v1/index/retrieve", body: query)
        guard let uuids = try JSONSerialization.jsonObject(with: uuidsData) as? [String] else {
            throw SignerCoreError("\(baseURL): unexpected index/retrieve response")
        }
        var bodies: [[UInt8]] = []
        var i = 0
        while i < uuids.count {
            let batch = Array(uuids[i..<min(i + 10, uuids.count)])
            i += 10
            let q = ShipsideJSON.canonical(.object(["entryUUIDs": .array(batch.map { .string($0) })]))
            let data = try await post("\(baseURL)/api/v1/log/entries/retrieve", body: q)
            guard let list = try JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
                throw SignerCoreError("\(baseURL): unexpected entries/retrieve response")
            }
            for m in list {
                for (_, e) in m {
                    guard let entry = e as? [String: Any], let b = entry["body"] as? String, let body = Base64.decode(b) else {
                        throw SignerCoreError("\(baseURL): entry without a body")
                    }
                    bodies.append(body)
                }
            }
        }
        return bodies
    }

    func post(_ url: String, body: [UInt8]) async throws -> Data {
        guard let u = URL(string: url) else { throw SignerCoreError("bad log URL \(url)") }
        var req = URLRequest(url: u)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.httpBody = Data(body)
        let (data, resp) = try await URLSession.shared.data(for: req)
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard code == 200 else { throw SignerCoreError("\(url) returned HTTP \(code)") }
        return data
    }
}

/// A local dev log directory: `entries.jsonl`, one Shipside JSON `{"body": base64, ...}` per line
/// (the format `shipside devlog` writes).
public struct DevlogDirectory: LogFetching {
    public let directory: String
    public var name: String { "devlog \(directory)" }

    public init(directory: String) {
        self.directory = directory
    }

    public func entryBodies(underKey point: [UInt8]) async throws -> [[UInt8]] {
        let path = URL(fileURLWithPath: directory).appendingPathComponent("entries.jsonl").path
        guard let data = FileManager.default.contents(atPath: path) else { throw SignerCoreError("cannot read \(path)") }
        var out: [[UInt8]] = []
        for line in Array(data).split(separator: 0x0A) where !line.isEmpty {
            guard case .success(let v) = ShipsideJSON.parse(line), case .string(let b)? = v["body"], let body = Base64.decode(b) else {
                throw SignerCoreError("\(path): malformed line")
            }
            if LogScan.signerPoint(ofBody: body) == point { out.append(body) }
        }
        return out
    }
}

/// Which logs the review searches.
public enum LogSource: Sendable {
    /// The endpoints configured for the channel, keyed by each trusted log's origin and key. A log of
    /// the current root without a configured endpoint is refused.
    case configured(ChannelConfig)
    /// Explicit fetchers (command-line overrides, allowed for dev and staging channels only; or an
    /// app that resolved the logs itself).
    case fetchers([LogFetching])
}

public enum LogScan {
    /// The fetchers for `source` and the current root's logs, or an error if a trusted log has no endpoint.
    /// The fetchers for `source` covering the logs of every root in `roots` (every verified root).
    public static func fetchers(_ source: LogSource, roots: [RootMetadata],
                                makeLog: (String) -> LogFetching = { RekorLog(baseURL: $0) }) throws -> [LogFetching] {
        switch source {
        case .fetchers(let f):
            guard !f.isEmpty else { throw SignerCoreError("no log to search") }
            return f
        case .configured(let cfg):
            var seen = Set<LogEndpointKey>()
            var out: [LogFetching] = []
            for log in roots.flatMap(\.logs) where seen.insert(LogEndpointKey(origin: log.origin, point: log.point)).inserted {
                guard let u = cfg.endpoint(for: log) else {
                    throw SignerCoreError("no endpoint configured for log \"\(log.origin)\"; run shipside-signer config --channel C --log '\(log.origin)=<url>'")
                }
                out.append(makeLog(u))
            }
            return out
        }
    }

    /// The point a hashedrekord body names in `spec.signature.publicKey`, if any.
    public static func signerPoint(ofBody body: [UInt8]) -> [UInt8]? {
        guard case .success(let v) = ShipsideJSON.parse(body),
              case .string(let pk)? = v["spec"]?["signature"]?["publicKey"]?["content"],
              let pem = Base64.decode(pk)
        else { return nil }
        return ShipsideCrypto.pointFromPEM(pem)
    }

    /// The digest a hashedrekord v0.0.1 body records, if it is signed by `point` over that digest.
    public static func signedDigest(ofBody body: [UInt8], point: [UInt8]) -> [UInt8]? {
        guard case .success(let v) = ShipsideJSON.parse(body),
              v["kind"] == .string("hashedrekord"), v["apiVersion"] == .string("0.0.1"),
              v["spec"]?["data"]?["hash"]?["algorithm"] == .string("sha256"),
              case .string(let hex)? = v["spec"]?["data"]?["hash"]?["value"], let digest = Hex.decode(hex, count: 32),
              signerPoint(ofBody: body) == point,
              case .string(let sigB64)? = v["spec"]?["signature"]?["content"], let der = Base64.decode(sigB64),
              let d = RawSHA256Digest(digest), ShipsideCrypto.verify(derSignature: der, point: point, digest: d)
        else { return nil }
        return digest
    }
}

/// A release bundle found at its own path that verifies (historically, from the pinned root).
public struct LedgerRelease: Sendable {
    public let product: String
    public let sequence: UInt64
    public let releaseId: String
    public let statement: ReleaseStatement
    public let releaseEnvelope: JSONValue
}

/// What a ledger explains (FORMAT §8.1, §8.2 step 2).
public struct LedgerExplanation: Sendable {
    /// Signing digests (hex) of verified root and targets envelopes.
    public var envelopeDigests: Set<String> = []
    /// Verifying release bundles at their own paths, by release id.
    public var releases: [String: LedgerRelease] = [:]
    /// Every verified targets version, in order.
    public var targets: [TargetsMetadata] = []
    /// Bundles at a path that does not match their statement (refused, FORMAT §8.2 step 2).
    public var misplaced: [String] = []

    public var digests: Set<String> { envelopeDigests.union(releases.keys) }
}

extension Ledger {
    /// Walks the verified root chain and every targets envelope (signatures, thresholds, log proofs;
    /// expiry ignored), and every release bundle of `channel` in every directory of the ledger.
    public func explanation(pinnedRoot: [UInt8], channel: String, state: ShipsideSignerState,
                            pendingLimit: UInt64 = .max) async throws -> LedgerExplanation {
        var ex = LedgerExplanation()
        let chain = try await verifiedRootChain(pinnedRoot: pinnedRoot, state: state, pendingLimit: pendingLimit)
        // Every root of the chain explains its own log entries, the pinned root included: the ceremony
        // logs root 1, and a signer that pinned it must not see that entry as unexplained.
        for step in chain { ex.envelopeDigests.insert(step.digest) }
        // Roots before the pinned one were verified up to its bytes from the genesis root (walkRoots).
        if let pinned = chain.first?.root.version, pinned > 1 {
            for v in 1..<pinned {
                guard let env = try? await json("trust/root/\(v).json"),
                      case .success(let opened) = Envelope.open(env, expectedType: PayloadType.tuf)
                else { continue }
                ex.envelopeDigests.insert(opened.id)
            }
        }
        // A targets envelope counts only under its governing root: the newest root logged before it.
        for v in try await versions(kind: "targets") {
            guard let env = try? await json("trust/targets/\(v).json"),
                  case .success(let opened) = Envelope.open(env, expectedType: PayloadType.tuf)
            else { continue }
            let governing = governingRoot(chain, for: LogPosition.of(opened.rekor))
            if case .success(let (t, _)) = verifyTargets(root: governing.root, targetsEnvelope: env, state: ShipsideState(), now: 0) {
                ex.envelopeDigests.insert(opened.id)
                ex.targets.append(t)
            }
        }
        for product in try await products() {
            let (dirs, _) = try await sequenceDirectories(product: product, channel: channel)
            for dir in dirs {
                let rel = "releases/\(product)/\(channel)/\(dir)/bundle.json"
                guard let bytes = try await optionalBytes(rel) else { continue }
                // Read the bundle's own statement to compare with its path.
                guard case .success(let env) = bundleReleaseEnvelope(bytes),
                      case .success(let opened) = Envelope.open(env, expectedType: PayloadType.release),
                      case .success(let s) = ReleaseStatement.parse(opened.payloadJSON)
                else { continue }  // not a release bundle: explains nothing
                guard ShipsideID.isValid(product), s.product == product, s.channel == channel, String(s.sequence) == dir else {
                    ex.misplaced.append("\(rel) holds \(s.product)/\(s.channel)/\(s.sequence)")
                    continue
                }
                let inputs = VerifyInputs(trustedRoot: Data(pinnedRoot), state: ShipsideState(), now: 0, product: product, channel: channel)
                if case .success(let v) = verifyBundle(Data(bytes), inputs) {
                    ex.releases[v.releaseIdHex] = LedgerRelease(product: product, sequence: s.sequence, releaseId: v.releaseIdHex,
                                                                statement: v.statement, releaseEnvelope: env)
                }
            }
        }
        return ex
    }
}

/// The result of the FORMAT §8.1 log search.
public struct LogScanResult: Sendable {
    public var failures: [String] = []
    public var checkedKeys = 0
    public var entries = 0
    /// Release ids of ledger releases that explain log entries.
    public var explainedReleases: Set<String> = []
}

/// FORMAT §8.1: every entry under a key of the product's role (in every verified targets version)
/// must be explained by the ledger; `extra` digests (the release under review) also count.
public func scanLog(product: String, explanation ex: LedgerExplanation, extra: Set<String>,
                    logs: [LogFetching]) async -> LogScanResult {
    var points = Set<[UInt8]>()
    for t in ex.targets {
        guard let d = t.delegation(for: product) else { continue }
        for id in d.role.keyids { if let k = t.delegationKeys[id] { points.insert(k.point) } }
    }
    return await scanLog(points: points, what: "\(product) role", explanation: ex, extra: extra, logs: logs)
}

/// Every entry under any of `points` must be explained by a verified envelope at its path (or `extra`).
public func scanLog(points: Set<[UInt8]>, what: String, explanation ex: LedgerExplanation, extra: Set<String>,
                    logs: [LogFetching]) async -> LogScanResult {
    var out = LogScanResult()
    out.checkedKeys = points.count
    let explained = ex.digests.union(extra)
    for log in logs {
        for p in points.sorted(by: { $0.lexicographicallyPrecedes($1) }) {
            do {
                for body in try await log.entryBodies(underKey: p) {
                    guard let digest = LogScan.signedDigest(ofBody: body, point: p) else { continue }
                    out.entries += 1
                    let hex = Hex.encode(digest)
                    if ex.releases[hex] != nil { out.explainedReleases.insert(hex) }
                    if !explained.contains(hex) {
                        out.failures.append("E_UNEXPLAINED: \(log.name) has an entry for \(hex) under \(what) key \(Hex.encode(p.prefix(9)))…, which no verified ledger envelope or release at its own path explains")
                    }
                }
            } catch {
                out.failures.append("cannot search \(log.name) for \(what) key \(Hex.encode(p.prefix(9)))…: \(error)")
            }
        }
    }
    return out
}

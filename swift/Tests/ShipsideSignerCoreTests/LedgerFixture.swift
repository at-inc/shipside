import CryptoKit
import Foundation
import ShipsideSignerCore
import ShipsideTestSupport
import ShipsideVerify

/// A ledger directory on disk built from a test World: root v1 pinned, targets envelopes,
/// predecessor bundles and a draft statement with provenance files and a build manifest.
final class LedgerFixture {
    var w = World()
    let dir: URL
    /// SHA-256 of the genesis root (root v1's payload), for pins above v1.
    var genesis: String?
    var ledger: Ledger { Ledger(source: DirectoryLedger(dir.path), label: dir.path, genesisSHA256: genesis) }
    let builderId = "github:example/shipside/.github/workflows/build.yml@" + String(repeating: "a", count: 40)
    let repo = "https://github.com/example/cave"
    var manifest: [String: JSONValue] = ["runner": .string("ubuntu-24.04-arm"), "docker": .bool(true),
                                         "hostedRunner": .bool(true), "inputsSha256": .string(String(repeating: "f", count: 64))]
    var builderKind = "github-actions"
    var products: JSONValue?

    init() throws {
        w.logClock = LogClock()
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("shipside-ledger-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    deinit { try? FileManager.default.removeItem(at: dir) }

    var pinnedRoot: [UInt8] { canon(w.rootValue()) }

    func write(_ rel: String, _ bytes: [UInt8]) throws {
        let url = dir.appendingPathComponent(rel)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(bytes).write(to: url)
    }

    func commit(_ c: Character) -> String { String(repeating: c, count: 40) }

    func builder() -> JSONValue {
        if builderKind == "dsse-key" {
            return .object(["id": .string(builderId), "kind": .string("dsse-key"), "products": .array([.string("cave")]),
                            "dsse": .object(["image": .string(String(repeating: "1", count: 64)), "keys": .array([]), "threshold": .integer(1)])])
        }
        return .object([
            "id": .string(builderId), "kind": .string("github-actions"), "products": .array([.string("cave")]),
            "github": .object(["workflow": .string("example/shipside/.github/workflows/build.yml"), "commit": .string(String(repeating: "a", count: 40)),
                               "issuer": .string("https://token.actions.githubusercontent.com"), "runnerEnvironment": .string("github-hosted"),
                               "modes": .array([.object(["runner": .string("ubuntu-24.04-arm"), "docker": .bool(true)])]),
                               "sigstore": .string("github")]),
        ])
    }

    func targetsValue(version: UInt64, releaseKeys: [TestKey]? = nil, roles: JSONValue? = nil) -> JSONValue {
        let keys = releaseKeys ?? w.releaseKeys
        var ext: [String: JSONValue] = ["builders": .array([builder()]), "channel": .string("production")]
        if let products { ext["products"] = products }
        return .object([
            "_type": .string("targets"), "spec_version": .string("1.0.31"), "version": .integer(version),
            "expires": .string("2029-01-01T00:00:00Z"), "targets": .object([:]),
            "delegations": .object([
                "keys": keyMap(keys),
                "roles": roles ?? .array([.object(["name": .string("cave"), "keyids": .array(keys.map { .string($0.id) }),
                                                   "threshold": .integer(2), "paths": .array([.string("cave")]),
                                                   "terminating": .bool(true)])]),
            ]),
            "x-shipside": .object(ext),
        ])
    }

    @discardableResult
    func writeTargets(version: UInt64, releaseKeys: [TestKey]? = nil, signers: [TestKey]? = nil) throws -> JSONValue {
        let env = w.envelope(type: PayloadType.tuf, payload: canon(targetsValue(version: version, releaseKeys: releaseKeys)),
                             signers: signers ?? Array(w.rootKeys[0..<2]))
        try write("trust/targets/\(version).json", canon(env))
        return env
    }

    func statement(sequence: UInt64, commit: String, previousCommit: String, predecessors: [String],
                   artifacts: [(String, [UInt8])], custom: JSONValue = .object([:])) -> JSONValue {
        .object([
            "_type": .string("shipside/release/v1"), "product": .string("cave"), "channel": .string("production"),
            "version": .string("1.\(sequence).0"), "sequence": .integer(sequence), "floor": .integer(0),
            "artifacts": .array(artifacts.map { name, bytes in
                .object(["name": .string(name), "sha256": .string(Hex.encode(ShipsideCrypto.sha256(bytes))),
                         "size": .integer(UInt64(bytes.count))])
            }),
            "source": .object(["repository": .string(repo), "commit": .string(commit),
                               "previousCommit": .string(previousCommit), "ref": .string("")]),
            "builder": .object(["id": .string(builderId), "provenance": .array(artifacts.map { name, _ in
                .object(["artifact": .string(name), "sha256": .string(Hex.encode(ShipsideCrypto.sha256(provenanceBytes(name))))])
            })]),
            "predecessors": .array(predecessors.map { .string($0) }),
            "custom": custom,
        ])
    }

    func provenanceBytes(_ name: String) -> [UInt8] { Array("provenance for \(name)".utf8) }

    /// Writes a published release bundle and returns its release id.
    @discardableResult
    func publish(sequence: UInt64, commit: String, previousCommit: String = "", predecessors: [String] = [],
                 targetsEnvelope: JSONValue, signers: [TestKey]? = nil) throws -> String {
        let s = canon(statement(sequence: sequence, commit: commit, previousCommit: previousCommit, predecessors: predecessors,
                                artifacts: [("cave.eif", Array("eif \(sequence)".utf8))]))
        let release = w.envelope(type: PayloadType.release, payload: s, signers: signers ?? Array(w.releaseKeys[0..<2]))
        let bundle = w.bundle(targets: targetsEnvelope, release: release)
        try write("releases/cave/production/\(sequence)/bundle.json", Array(bundle))
        return Hex.encode(ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.release, payload: s))
    }

    /// Writes the draft for `sequence` with provenance files and the build manifest; returns its payload.
    @discardableResult
    func draft(sequence: UInt64, commit: String, previousCommit: String, predecessors: [String],
               custom: JSONValue = .object([:]), withManifest: Bool = true) throws -> [UInt8] {
        let rel = "releases/cave/production/\(sequence)"
        let m = canon(.object(manifest))
        var artifacts: [(String, [UInt8])] = [("cave.eif", Array("eif \(sequence)".utf8))]
        if withManifest { artifacts.append(("build-manifest.json", m)) }
        let s = canon(statement(sequence: sequence, commit: commit, previousCommit: previousCommit,
                                predecessors: predecessors, artifacts: artifacts, custom: custom))
        try write("\(rel)/statement.json", s)
        for (name, _) in artifacts { try write("\(rel)/provenance/\(name).sigstore.json", provenanceBytes(name)) }
        if withManifest { try write("\(rel)/build-manifest.json", m) }
        return s
    }

    struct FakeCompare: CompareFetching {
        let status: String
        func compareStatus(owner: String, repo: String, base: String, head: String) async throws -> String { status }
    }

    /// Provenance that "verifies" and echoes the build manifest it was given.
    struct FakeProvenance: ProvenanceChecking {
        func verify(bundle: Data, artifactSHA256: [UInt8], builder: BuilderEntry, sourceRepository: String,
                    sourceCommit: String, logs: [TransparencyLog], buildManifest: Data?) throws -> ProvenanceSummary {
            var s = ProvenanceSummary(builderId: builder.id, signerURI: "https://github.com/example/shipside/.github/workflows/build.yml@refs/heads/main",
                                      signerDigest: String(repeating: "a", count: 40), runnerEnvironment: "github-hosted",
                                      sourceRepository: sourceRepository, sourceCommit: sourceCommit,
                                      signedAt: Date(timeIntervalSince1970: 1_790_000_000), transparency: "test")
            if let buildManifest, case .success(let v) = ShipsideJSON.parse(Array(buildManifest)) {
                s.manifestRunner = v["runner"]?.stringValue
                s.manifestDocker = v["docker"]?.boolValue
                s.manifestHostedRunner = v["hostedRunner"]?.boolValue
            }
            return s
        }
    }

    /// Fake services: GitHub says `compare`; provenance "verifies".
    func services(compare: String = "ahead") -> ReviewServices {
        let now = w.now
        return ReviewServices(now: { now }, compare: FakeCompare(status: compare), provenance: FakeProvenance())
    }

    /// The signing digest (hex) of an envelope.
    func digest(_ env: JSONValue) -> String {
        try! Envelope.open(env, expectedType: PayloadType.tuf).get().id
    }

    func path(_ rel: String) -> String { dir.appendingPathComponent(rel).path }

    var devlogDir: URL { dir.appendingPathComponent("devlog") }

    /// Appends a hashedrekord entry for `digest` signed by `key` to the fixture's dev log directory.
    func logEntry(digest: [UInt8], key: TestKey) throws {
        let d = ShipsideVerify.RawSHA256Digest(digest)!
        let der = ShipsideCrypto.encodeDERSignature(raw: Array(try key.priv.signature(for: d).rawRepresentation))
        let body = canon(RekorProof.hashedRekordBody(digest: digest, derSignature: der, point: key.point))
        let line = canon(.object(["body": .string(Base64.encode(body)), "integratedTime": .integer(1)])) + [0x0A]
        try FileManager.default.createDirectory(at: devlogDir, withIntermediateDirectories: true)
        let path = devlogDir.appendingPathComponent("entries.jsonl").path
        if let h = FileHandle(forWritingAtPath: path) {
            h.seekToEndOfFile()
            h.write(Data(line))
            try h.close()
        } else {
            try Data(line).write(to: URL(fileURLWithPath: path))
        }
    }

    /// The fixture's dev log (created empty if needed).
    var logSource: LogSource {
        if !FileManager.default.fileExists(atPath: devlogDir.appendingPathComponent("entries.jsonl").path) {
            try? FileManager.default.createDirectory(at: devlogDir, withIntermediateDirectories: true)
            FileManager.default.createFile(atPath: devlogDir.appendingPathComponent("entries.jsonl").path, contents: Data())
        }
        return .fetchers([DevlogDirectory(directory: devlogDir.path)])
    }

    func request(sequence: UInt64 = 17, state: ShipsideSignerState = ShipsideSignerState(), firstRelease: Bool = false) -> ReleaseReviewRequest {
        if !FileManager.default.fileExists(atPath: devlogDir.appendingPathComponent("entries.jsonl").path) {
            try? FileManager.default.createDirectory(at: devlogDir, withIntermediateDirectories: true)
            FileManager.default.createFile(atPath: devlogDir.appendingPathComponent("entries.jsonl").path, contents: Data())
        }
        return ReleaseReviewRequest(ledger: ledger, product: "cave", channel: "production", sequence: sequence,
                                    trustedRoot: pinnedRoot, state: state, firstRelease: firstRelease,
                                    logSource: .fetchers([DevlogDirectory(directory: devlogDir.path)]))
    }
}

extension ShipsideSignerState {
    /// A state with version floors only (as migrated from a version-1 state file).
    static func floors(root: UInt64, targets: UInt64, releases: [String: SignerReleaseRecord] = [:]) -> ShipsideSignerState {
        var s = ShipsideSignerState(releases: releases)
        s.legacyRootFloor = root
        s.legacyTargetsFloor = targets
        return s
    }
}

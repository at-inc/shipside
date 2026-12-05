import CryptoKit
import Foundation
import ShipsideVerify

/// A product's rebuild policy (FORMAT §5.4), read from `x-shipside.products.<product>.rebuild`
/// of the newest verified targets.
public struct RebuildPolicy: Equatable {
    public enum Compare: Equatable {
        /// JSON file at `path` with `PCR0`, `PCR1`, `PCR2`, compared to `custom.nitro`.
        case nitroPCRs(path: String)
        /// Artifact name to file path; each file must hash to the artifact's `sha256`.
        case sha256(artifacts: [String: String])
    }

    public let channels: [String]
    public let command: [String]
    /// Environment variable name to statement member (`channel`, `sequence`, `product`, `version`).
    public let env: [String: String]
    public let compare: Compare
    /// The policy object as parsed (its canonical SHA-256 binds a rebuild output to it).
    public var json: JSONValue = .object([:])

    /// `hex(SHA-256(canonical(policy)))`.
    public var digest: String { Hex.encode(ShipsideCrypto.sha256(ShipsideJSON.canonical(json))) }

    public static let allowedMembers: Set<String> = ["channel", "sequence", "product", "version"]

    /// Variables passed through from the signer's own (trusted) environment when set, so a
    /// build can find its tools and reach docker. Statement values never reach these.
    public static let passthrough: [String] = ["PATH", "HOME", "TMPDIR", "DOCKER_HOST", "DOCKER_CONFIG", "USER"]

    public func isMandatory(for channel: String) -> Bool { channels.contains(channel) }

    /// The policy for `product` in a verified targets document: nil if none, an error string if malformed.
    public static func from(targets: TargetsMetadata, product: String) -> Result<RebuildPolicy?, PolicyError> {
        guard let ext = targets.json["x-shipside"], let products = ext["products"] else { return .success(nil) }
        guard case .object(let pm) = products else { return .failure(PolicyError("x-shipside.products is not an object")) }
        guard let p = pm[product] else { return .success(nil) }
        guard case .object(let pobj) = p else { return .failure(PolicyError("policy for \(product) is not an object")) }
        guard let rebuild = pobj["rebuild"] else { return .success(nil) }
        return parse(rebuild).map { Optional($0) }
    }

    public static func parse(_ v: JSONValue) -> Result<RebuildPolicy, PolicyError> {
        guard case .object(let m) = v else { return .failure(PolicyError("rebuild is not an object")) }
        guard case .array(let chv)? = m["channels"] else { return .failure(PolicyError("rebuild.channels missing")) }
        var channels: [String] = []
        for c in chv {
            guard case .string(let s) = c, ShipsideID.isValid(s) else { return .failure(PolicyError("bad channel")) }
            channels.append(s)
        }
        guard case .array(let cmdv)? = m["command"], !cmdv.isEmpty else {
            return .failure(PolicyError("rebuild.command must be a non-empty argv array"))
        }
        var command: [String] = []
        for c in cmdv {
            guard case .string(let s) = c, !s.isEmpty else { return .failure(PolicyError("bad command element")) }
            command.append(s)
        }
        var env: [String: String] = [:]
        if let ev = m["env"] {
            guard case .object(let em) = ev else { return .failure(PolicyError("rebuild.env is not an object")) }
            for (name, member) in em {
                guard isEnvName(name) else { return .failure(PolicyError("bad environment variable name \(name)")) }
                guard !passthrough.contains(name), name != "SOURCE_DATE_EPOCH" else {
                    return .failure(PolicyError("env must not map \(name), which comes from the signer's environment"))
                }
                guard case .string(let mem) = member, allowedMembers.contains(mem) else {
                    return .failure(PolicyError("env \(name) must name channel, sequence, product or version"))
                }
                env[name] = mem
            }
        }
        guard case .object(let cm)? = m["compare"], case .string(let kind)? = cm["kind"] else {
            return .failure(PolicyError("rebuild.compare.kind missing"))
        }
        let compare: Compare
        switch kind {
        case "nitro-pcrs":
            guard case .string(let path)? = cm["path"], isRelativePath(path) else {
                return .failure(PolicyError("compare.path must be a relative path inside the checkout"))
            }
            compare = .nitroPCRs(path: path)
        case "sha256":
            guard case .object(let am)? = cm["artifacts"], !am.isEmpty else {
                return .failure(PolicyError("compare.artifacts must map artifact names to paths"))
            }
            var arts: [String: String] = [:]
            for (name, pv) in am {
                guard case .string(let path) = pv, isRelativePath(path) else {
                    return .failure(PolicyError("compare.artifacts.\(name) must be a relative path inside the checkout"))
                }
                arts[name] = path
            }
            compare = .sha256(artifacts: arts)
        default:
            return .failure(PolicyError("unknown compare kind \(kind)"))
        }
        return .success(RebuildPolicy(channels: channels, command: command, env: env, compare: compare, json: v))
    }

    static func isEnvName(_ s: String) -> Bool {
        let u = Array(s.utf8)
        guard let f = u.first, f == UInt8(ascii: "_") || (f >= UInt8(ascii: "A") && f <= UInt8(ascii: "Z")) else { return false }
        return u.allSatisfy { $0 == UInt8(ascii: "_") || ($0 >= UInt8(ascii: "A") && $0 <= UInt8(ascii: "Z"))
            || ($0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9")) }
    }

    /// Relative, no `..` components, no empty components.
    static func isRelativePath(_ p: String) -> Bool {
        guard !p.isEmpty, !p.hasPrefix("/") else { return false }
        return p.split(separator: "/", omittingEmptySubsequences: false).allSatisfy { $0 != ".." && !$0.isEmpty }
    }

    /// The rebuild environment: `PATH`, `HOME`, `TMPDIR`, `DOCKER_HOST`, `DOCKER_CONFIG`, `USER` and
    /// `SOURCE_DATE_EPOCH` from `inherited` (only those set), plus the mapped statement members.
    /// Nothing else is passed; statement values enter only through the mapping, whose names
    /// cannot collide with the inherited ones.
    public func environment(statement: ReleaseStatement, inherited: [String: String]) -> [String: String] {
        environment(product: statement.product, channel: statement.channel, sequence: statement.sequence,
                    version: statement.version, inherited: inherited)
    }

    /// As above, from the statement members given separately (`shipside-signer rebuild`).
    public func environment(product: String, channel: String, sequence: UInt64, version: String,
                            inherited: [String: String]) -> [String: String] {
        var out: [String: String] = [:]
        for name in RebuildPolicy.passthrough {
            if let v = inherited[name] { out[name] = v }
        }
        for (name, member) in env {
            switch member {
            case "channel": out[name] = channel
            case "sequence": out[name] = String(sequence)
            case "product": out[name] = product
            case "version": out[name] = version
            default: break
            }
        }
        if let sde = inherited["SOURCE_DATE_EPOCH"] { out["SOURCE_DATE_EPOCH"] = sde }
        return out
    }
}

public struct PolicyError: Error, CustomStringConvertible, Equatable {
    public let description: String
    public init(_ d: String) { description = d }
}

/// One compared value: what the statement says and what the rebuild produced.
public struct RebuildComparison: Equatable {
    public let label: String
    public let expected: String
    public let actual: String
    public var matches: Bool { expected == actual }
}

public enum Rebuild {
    #if os(macOS)
    /// Checks the checkout: clean working tree (`git status --porcelain` empty) and `HEAD == commit`.
    public static func checkCheckout(dir: URL, commit: String) throws {
        let status = try git(["-C", dir.path, "status", "--porcelain"])
        guard status.status == 0 else { throw PolicyError("git status failed in \(dir.path)") }
        guard status.output.isEmpty else { throw PolicyError("the working tree in \(dir.path) is not clean") }
        let head = try git(["-C", dir.path, "rev-parse", "HEAD"])
        let h = String(decoding: head.output, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard head.status == 0, h == commit else {
            throw PolicyError("HEAD of \(dir.path) is \(h), not source.commit \(commit)")
        }
    }

    /// Hooks and filesystem monitors are disabled on every git command (FORMAT §8.2).
    public static let gitSafety = ["-c", "core.fsmonitor=", "-c", "core.hooksPath=/dev/null"]

    /// Runs `/usr/bin/git` with `gitSafety` before `args`.
    public static func git(_ args: [String]) throws -> (status: Int32, output: Data) {
        try runCapture(["/usr/bin/git"] + gitSafety + args)
    }

    /// A fresh clone of `url` at `commit` in the new directory `dir` (never the user's checkout),
    /// then checks it is clean with HEAD at `commit`.
    public static func freshClone(url: String, commit: String, into dir: URL) throws {
        guard Hex.decode(commit, count: 20) != nil else { throw PolicyError("commit must be 40 hex") }
        guard !FileManager.default.fileExists(atPath: dir.path) else { throw PolicyError("\(dir.path) already exists") }
        func must(_ args: [String], _ what: String) throws {
            guard try git(args).status == 0 else { throw PolicyError("git \(what) failed") }
        }
        try must(["init", "-q", dir.path], "init")
        try must(["-C", dir.path, "remote", "add", "origin", url], "remote add")
        if try git(["-C", dir.path, "fetch", "-q", "--depth", "1", "origin", commit]).status != 0 {
            // Servers that refuse fetching a commit by id: fetch all branches and tags.
            try must(["-C", dir.path, "fetch", "-q", "origin", "+refs/heads/*:refs/remotes/origin/*", "+refs/tags/*:refs/tags/*"],
                     "fetch of \(url)")
        }
        try must(["-C", dir.path, "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", commit],
                 "checkout of \(commit) (is it in \(url)?)")
        try checkCheckout(dir: dir, commit: commit)
    }

    /// Runs the policy command from `dir` with exactly `environment`, streaming its output to stderr.
    public static func run(policy: RebuildPolicy, dir: URL, environment: [String: String],
                           searchPath: String?) throws {
        let p = Process()
        let exe = policy.command[0]
        if exe.contains("/") {
            p.executableURL = exe.hasPrefix("/") ? URL(fileURLWithPath: exe) : dir.appendingPathComponent(exe)
        } else {
            guard let found = findInPath(exe, searchPath: searchPath) else {
                throw PolicyError("rebuild command \(exe) not found")
            }
            p.executableURL = found
        }
        p.arguments = Array(policy.command.dropFirst())
        p.currentDirectoryURL = dir
        p.environment = environment
        p.standardInput = FileHandle.nullDevice
        p.standardOutput = FileHandle.standardError
        p.standardError = FileHandle.standardError
        do {
            try p.run()
        } catch {
            throw PolicyError("cannot run the rebuild command: \(error)")
        }
        p.waitUntilExit()
        guard p.terminationReason == .exit, p.terminationStatus == 0 else {
            throw PolicyError("the rebuild command failed with status \(p.terminationStatus)")
        }
    }
    #endif

    /// Compares the rebuild output in `dir` with the statement.
    public static func compare(policy: RebuildPolicy, statement: ReleaseStatement, dir: URL) throws -> [RebuildComparison] {
        try collect(policy: policy, dir: dir).compare(with: statement)
    }

    /// Reads what the policy compares from the rebuild output in `dir` (PCRs, or artifact digests).
    public static func collect(policy: RebuildPolicy, dir: URL) throws -> RebuildValues {
        switch policy.compare {
        case .nitroPCRs(let path):
            guard let data = FileManager.default.contents(atPath: dir.appendingPathComponent(path).path) else {
                throw PolicyError("rebuild output \(path) not found")
            }
            return try readPCRs(fileContents: data)
        case .sha256(let artifacts):
            var out: [String: String] = [:]
            for name in artifacts.keys.sorted() {
                out[name] = Hex.encode(try sha256(file: dir.appendingPathComponent(artifacts[name]!)))
            }
            return .sha256(artifacts: out)
        }
    }

    /// `PCR0`, `PCR1`, `PCR2` from `nitro-cli describe-eif`-style output (standard JSON), lowercased.
    public static func readPCRs(fileContents: Data) throws -> RebuildValues {
        guard let obj = try? JSONSerialization.jsonObject(with: fileContents) as? [String: Any] else {
            throw PolicyError("the PCR file is not a JSON object")
        }
        var v: [String] = []
        for key in ["PCR0", "PCR1", "PCR2"] {
            guard let x = obj[key] as? String else { throw PolicyError("the PCR file has no string \(key)") }
            v.append(x.lowercased())
        }
        return .nitroPCRs(pcr0: v[0], pcr1: v[1], pcr2: v[2])
    }

    /// Parses `nitro-cli describe-eif`-style output (standard JSON, not Shipside JSON); only the
    /// uppercase keys `PCR0`, `PCR1`, `PCR2` are read; hex is compared case-insensitively.
    public static func comparePCRs(fileContents: Data, expected: NitroMeasurements) throws -> [RebuildComparison] {
        guard case .nitroPCRs(let p0, let p1, let p2) = try readPCRs(fileContents: fileContents) else { return [] }
        return [RebuildComparison(label: "PCR0", expected: Hex.encode(expected.pcr0), actual: p0),
                RebuildComparison(label: "PCR1", expected: Hex.encode(expected.pcr1), actual: p1),
                RebuildComparison(label: "PCR2", expected: Hex.encode(expected.pcr2), actual: p2)]
    }

    public static func sha256(file: URL) throws -> [UInt8] {
        guard let h = FileHandle(forReadingAtPath: file.path) else { throw PolicyError("cannot read \(file.path)") }
        defer { try? h.close() }
        var hasher = SHA256()
        while true {
            let chunk = h.readData(ofLength: 1 << 20)
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        return Array(hasher.finalize())
    }

    #if os(macOS)
    static func findInPath(_ name: String, searchPath: String?) -> URL? {
        for dir in (searchPath ?? "/usr/bin:/bin").split(separator: ":") {
            let p = "\(dir)/\(name)"
            if FileManager.default.isExecutableFile(atPath: p) { return URL(fileURLWithPath: p) }
        }
        return nil
    }

    static func runCapture(_ argv: [String]) throws -> (status: Int32, output: Data) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: argv[0])
        p.arguments = Array(argv.dropFirst())
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        try p.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, data)
    }
    #endif
}

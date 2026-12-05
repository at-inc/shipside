// Release statement (FORMAT §6). The schema is closed outside `custom`.

public struct ReleaseArtifact: Equatable, Sendable {
    public let name: String
    public let sha256: [UInt8]
    public let size: UInt64
}

public struct ReleaseSource: Equatable, Sendable {
    public let repository: String
    /// 40 lowercase hex.
    public let commit: String
    /// 40 lowercase hex, or "" for a first release.
    public let previousCommit: String
    public let ref: String
}

public struct ProvenanceRef: Equatable, Sendable {
    public let artifact: String
    public let sha256: [UInt8]
}

public struct ReleaseBuilder: Equatable, Sendable {
    public let id: String
    public let provenance: [ProvenanceRef]
}

public struct ReleaseStatement: Equatable, Sendable {
    public let product: String
    public let channel: String
    public let version: String
    public let sequence: UInt64
    public let floor: UInt64
    public let artifacts: [ReleaseArtifact]
    public let source: ReleaseSource
    public let builder: ReleaseBuilder
    /// Release ids (64 lowercase hex).
    public let predecessors: [String]
    /// `custom`, parsed.
    public let custom: JSONValue
    /// The whole statement, parsed.
    public let json: JSONValue

    /// Canonical bytes of `custom`.
    public var customCanonical: [UInt8] { ShipsideJSON.canonical(custom) }

    public func artifact(named name: String) -> ReleaseArtifact? {
        artifacts.first { $0.name == name }
    }

    static let topMembers: Set<String> = ["_type", "product", "channel", "version", "sequence", "floor",
                                          "artifacts", "source", "builder", "predecessors", "custom"]

    /// Validates a parsed statement; `.schema` on any violation.
    public static func parse(_ v: JSONValue) -> Result<ReleaseStatement, ShipsideError> {
        guard let s = build(v) else { return .failure(.schema) }
        return .success(s)
    }

    private static func closed(_ m: [String: JSONValue], _ allowed: Set<String>) -> Bool {
        m.count == allowed.count && m.keys.allSatisfy(allowed.contains)
    }

    private static func string(_ v: JSONValue?, _ range: ClosedRange<Int>) -> String? {
        guard case .string(let s)? = v, range.contains(s.utf8.count) else { return nil }
        return s
    }

    private static func isArtifactName(_ s: String) -> Bool {
        let u = s.utf8
        guard (1...128).contains(u.count), s != ".", s != ".." else { return false }
        return u.allSatisfy { c in
            (c >= UInt8(ascii: "A") && c <= UInt8(ascii: "Z")) || (c >= UInt8(ascii: "a") && c <= UInt8(ascii: "z"))
                || (c >= UInt8(ascii: "0") && c <= UInt8(ascii: "9"))
                || c == UInt8(ascii: ".") || c == UInt8(ascii: "_") || c == UInt8(ascii: "-")
        }
    }

    private static func isHex(_ s: String, bytes: Int) -> Bool {
        Hex.decode(s, count: bytes) != nil
    }

    private static func build(_ v: JSONValue) -> ReleaseStatement? {
        guard case .object(let m) = v, closed(m, topMembers),
              m["_type"] == .string("shipside/release/v1"),
              case .string(let product)? = m["product"], ShipsideID.isValid(product),
              case .string(let channel)? = m["channel"], ShipsideID.isValid(channel),
              let version = string(m["version"], 1...64),
              let sequence = m["sequence"]?.integerValue, sequence >= 1,
              let floor = m["floor"]?.integerValue, floor <= sequence,
              case .array(let artifactValues)? = m["artifacts"], (1...64).contains(artifactValues.count),
              case .object(let src)? = m["source"],
              closed(src, ["repository", "commit", "previousCommit", "ref"]),
              case .object(let bld)? = m["builder"], closed(bld, ["id", "provenance"]),
              case .array(let predValues)? = m["predecessors"], predValues.count <= 16,
              case .object? = m["custom"], let custom = m["custom"]
        else { return nil }

        var artifacts: [ReleaseArtifact] = []
        var names = Set<String>()
        for av in artifactValues {
            guard case .object(let am) = av, closed(am, ["name", "sha256", "size"]),
                  case .string(let name)? = am["name"], isArtifactName(name), names.insert(name).inserted,
                  case .string(let digestHex)? = am["sha256"], let digest = Hex.decode(digestHex, count: 32),
                  let size = am["size"]?.integerValue
            else { return nil }
            artifacts.append(ReleaseArtifact(name: name, sha256: digest, size: size))
        }

        var predecessors: [String] = []
        var seenPred = Set<String>()
        for pv in predValues {
            guard case .string(let p) = pv, isHex(p, bytes: 32), seenPred.insert(p).inserted else { return nil }
            predecessors.append(p)
        }

        guard let repository = string(src["repository"], 9...256), repository.hasPrefix("https://"),
              case .string(let commit)? = src["commit"], isHex(commit, bytes: 20),
              case .string(let previousCommit)? = src["previousCommit"],
              isHex(previousCommit, bytes: 20) || (previousCommit.isEmpty && predecessors.isEmpty),
              let ref = string(src["ref"], 0...256)
        else { return nil }

        guard let builderId = string(bld["id"], 1...256),
              case .array(let provValues)? = bld["provenance"], provValues.count <= 64
        else { return nil }
        var provenance: [ProvenanceRef] = []
        for pv in provValues {
            guard case .object(let pm) = pv, closed(pm, ["artifact", "sha256"]),
                  case .string(let artifact)? = pm["artifact"], names.contains(artifact),
                  case .string(let h)? = pm["sha256"], let digest = Hex.decode(h, count: 32)
            else { return nil }
            provenance.append(ProvenanceRef(artifact: artifact, sha256: digest))
        }

        return ReleaseStatement(
            product: product, channel: channel, version: version, sequence: sequence, floor: floor,
            artifacts: artifacts,
            source: ReleaseSource(repository: repository, commit: commit, previousCommit: previousCommit, ref: ref),
            builder: ReleaseBuilder(id: builderId, provenance: provenance),
            predecessors: predecessors, custom: custom, json: v)
    }
}

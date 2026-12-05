import Foundation
import ShipsideVerify

/// What a rebuild produced, as the product policy compares it (FORMAT §5.4).
public enum RebuildValues: Equatable, Sendable {
    /// Lowercase hex PCRs.
    case nitroPCRs(pcr0: String, pcr1: String, pcr2: String)
    /// Artifact name to lowercase hex SHA-256.
    case sha256(artifacts: [String: String])

    /// Compares with the statement exactly as an in-process rebuild does.
    public func compare(with statement: ReleaseStatement) throws -> [RebuildComparison] {
        switch self {
        case .nitroPCRs(let p0, let p1, let p2):
            guard case .success(let n) = nitroMeasurements(statement) else {
                throw PolicyError("the statement's custom is not the nitro profile (FORMAT A.1)")
            }
            return [RebuildComparison(label: "PCR0", expected: Hex.encode(n.pcr0), actual: p0),
                    RebuildComparison(label: "PCR1", expected: Hex.encode(n.pcr1), actual: p1),
                    RebuildComparison(label: "PCR2", expected: Hex.encode(n.pcr2), actual: p2)]
        case .sha256(let artifacts):
            return try artifacts.keys.sorted().map { name in
                guard let a = statement.artifact(named: name) else {
                    throw PolicyError("the rebuild names \(name), which the statement does not list")
                }
                return RebuildComparison(label: "\(name) sha256", expected: Hex.encode(a.sha256), actual: artifacts[name]!)
            }
        }
    }

    var json: JSONValue {
        switch self {
        case .nitroPCRs(let p0, let p1, let p2):
            return .object(["kind": .string("nitro-pcrs"), "pcr0": .string(p0), "pcr1": .string(p1), "pcr2": .string(p2)])
        case .sha256(let a):
            return .object(["kind": .string("sha256"), "artifacts": .object(a.mapValues { .string($0) })])
        }
    }

    static func parse(_ v: JSONValue) -> RebuildValues? {
        func hex(_ x: JSONValue?, _ n: Int) -> String? {
            guard case .string(let s)? = x, Hex.decode(s, count: n) != nil else { return nil }
            return s
        }
        switch v["kind"] {
        case .string("nitro-pcrs")?:
            guard v.objectValue?.count == 4, let p0 = hex(v["pcr0"], 48), let p1 = hex(v["pcr1"], 48), let p2 = hex(v["pcr2"], 48) else { return nil }
            return .nitroPCRs(pcr0: p0, pcr1: p1, pcr2: p2)
        case .string("sha256")?:
            guard v.objectValue?.count == 2, case .object(let m)? = v["artifacts"], !m.isEmpty else { return nil }
            var out: [String: String] = [:]
            for (k, x) in m {
                guard let h = hex(x, 32) else { return nil }
                out[k] = h
            }
            return .sha256(artifacts: out)
        default:
            return nil
        }
    }
}

/// The outputs file `shipside-signer rebuild` writes on a separate machine (FORMAT §8.2): which
/// release and policy it rebuilt, and the values the policy compares. Canonical Shipside JSON.
public struct RebuildOutput: Equatable, Sendable {
    public static let type = "shipside/rebuild-output/v1"

    public let product: String
    public let channel: String
    public let sequence: UInt64
    public let version: String
    public let repository: String
    public let commit: String
    /// `RebuildPolicy.digest` of the policy the rebuild ran.
    public let policyDigest: String
    public let values: RebuildValues

    public init(product: String, channel: String, sequence: UInt64, version: String, repository: String, commit: String,
                policyDigest: String, values: RebuildValues) {
        self.product = product
        self.channel = channel
        self.sequence = sequence
        self.version = version
        self.repository = repository
        self.commit = commit
        self.policyDigest = policyDigest
        self.values = values
    }

    public var json: JSONValue {
        .object([
            "_type": .string(RebuildOutput.type), "product": .string(product), "channel": .string(channel),
            "sequence": .integer(sequence), "version": .string(version), "repository": .string(repository),
            "commit": .string(commit), "policy": .string(policyDigest), "compare": values.json,
        ])
    }

    public var bytes: [UInt8] { ShipsideJSON.canonical(json) }

    /// Parses an outputs file (canonical Shipside JSON, closed schema).
    public static func parse(_ bytes: [UInt8]) -> Result<RebuildOutput, PolicyError> {
        guard case .success(let v) = ShipsideJSON.parsePayload(bytes), case .object(let m) = v, m.count == 9,
              m["_type"] == .string(type),
              case .string(let product)? = m["product"], ShipsideID.isValid(product),
              case .string(let channel)? = m["channel"], ShipsideID.isValid(channel),
              let sequence = m["sequence"]?.integerValue,
              case .string(let version)? = m["version"],
              case .string(let repository)? = m["repository"],
              case .string(let commit)? = m["commit"], Hex.decode(commit, count: 20) != nil,
              case .string(let policy)? = m["policy"], Hex.decode(policy, count: 32) != nil,
              let cv = m["compare"], let values = RebuildValues.parse(cv)
        else { return .failure(PolicyError("not a canonical \(type) document")) }
        return .success(RebuildOutput(product: product, channel: channel, sequence: sequence, version: version,
                                      repository: repository, commit: commit, policyDigest: policy, values: values))
    }

    /// Checks that the output is for this statement and policy, then compares its values with the statement.
    public func check(statement: ReleaseStatement, policy: RebuildPolicy) throws -> [RebuildComparison] {
        guard product == statement.product, channel == statement.channel, sequence == statement.sequence,
              version == statement.version, repository == statement.source.repository, commit == statement.source.commit
        else {
            throw PolicyError("the rebuild output is for \(product)/\(channel)/\(sequence) \(version) at \(commit), not this release")
        }
        guard policyDigest == policy.digest else {
            throw PolicyError("the rebuild output was made with another rebuild policy than the current targets'")
        }
        return try values.compare(with: statement)
    }
}

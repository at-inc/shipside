// Keys (FORMAT §3) and TUF metadata in the Shipside profile (FORMAT §5).

/// A key object (FORMAT §3).
public struct KeyObject: Equatable, Sendable {
    /// The 65-byte uncompressed SEC1 point.
    public let point: [UInt8]
    /// `x-shipside-hardware`, if present.
    public let hardware: String?
    /// The parsed key object, unknown members included.
    public let json: JSONValue

    /// Canonical bytes of the key object.
    public var canonicalBytes: [UInt8] { ShipsideJSON.canonical(json) }
    /// `hex(SHA-256(canonical(key object)))`.
    public var keyId: String { Hex.encode(ShipsideCrypto.sha256(canonicalBytes)) }

    public static let hardwareValues: Set<String> = ["yubikey-piv", "secure-enclave", "dev"]

    /// Validates a key object; `.schema` on any rule violation.
    public static func parse(_ v: JSONValue) -> Result<KeyObject, ShipsideError> {
        guard case .object(let m) = v,
              m["keytype"] == .string("ecdsa"),
              m["scheme"] == .string("ecdsa-sha2-nistp256"),
              case .object(let keyval)? = m["keyval"],
              case .string(let pubHex)? = keyval["public"],
              let point = Hex.decode(pubHex, count: 65),
              ShipsideCrypto.publicKey(point: point) != nil
        else { return .failure(.schema) }
        if let rv = m["x-shipside-review"], rv != .string("full") { return .failure(.schema) }  // B.18
        var hardware: String?
        if let h = m["x-shipside-hardware"] {
            guard case .string(let hs) = h, hardwareValues.contains(hs) else { return .failure(.schema) }
            hardware = hs
        }
        return .success(KeyObject(point: point, hardware: hardware, json: v))
    }

    /// Builds the key object for a point (as the signer tools publish it).
    public static func make(point: [UInt8], hardware: String?) -> KeyObject {
        var m: [String: JSONValue] = [
            "keytype": .string("ecdsa"),
            "keyval": .object(["public": .string(Hex.encode(point))]),
            "scheme": .string("ecdsa-sha2-nistp256"),
        ]
        if let hardware { m["x-shipside-hardware"] = .string(hardware) }
        return KeyObject(point: point, hardware: hardware, json: .object(m))
    }
}

/// Computes the key id of a key object value: `hex(SHA-256(canonical(v)))`.
public func keyId(_ keyObject: JSONValue) -> String {
    Hex.encode(ShipsideCrypto.sha256(ShipsideJSON.canonical(keyObject)))
}

/// A role: key ids and threshold.
public struct Role: Equatable, Sendable {
    public let keyids: [String]
    public let threshold: UInt64

    public init(keyids: [String], threshold: UInt64) {
        self.keyids = keyids
        self.threshold = threshold
    }
}

/// A delegated role in targets metadata.
public struct Delegation: Equatable, Sendable {
    public let name: String
    public let role: Role
    public let paths: [String]
    public let terminating: Bool
    /// `x-shipside-full-review`: channels on which a counted signature must come from a `review: full` key (§3.1).
    public let fullReviewChannels: [String]

    public init(name: String, role: Role, paths: [String], terminating: Bool, fullReviewChannels: [String] = []) {
        self.name = name
        self.role = role
        self.paths = paths
        self.terminating = terminating
        self.fullReviewChannels = fullReviewChannels
    }
}

/// A holder (FORMAT §3.1): one person (or the break-glass device) with one or two keys.
public struct Holder: Equatable, Sendable {
    public let id: String
    public let keyids: [String]
    /// The distinct points of the holder's keys.
    public let points: Set<[UInt8]>
    public let rootOnly: Bool
    public let recovery: Bool
}

/// Resolves points to holders: with a registry, the holder id it is listed under; without one (a
/// root made before holders), every point is its own holder.
public struct HolderResolver: Sendable {
    public let registry: [String: Holder]?
    let byPoint: [[UInt8]: String]

    public init(registry: [String: Holder]?) {
        self.registry = registry
        var m: [[UInt8]: String] = [:]
        for (id, h) in registry ?? [:] { for p in h.points { m[p] = id } }
        byPoint = m
    }

    /// The holder of a point: its holder id, or (without a registry) the point's hex. Nil if a registry
    /// exists and the point is under no holder.
    public func holder(of point: [UInt8]) -> String? {
        registry == nil ? "point:" + Hex.encode(point) : byPoint[point]
    }

    /// Every point is its own holder.
    public static let distinctPoints = HolderResolver(registry: nil)
}

/// An element of `x-shipside.builders` in targets metadata.
public struct BuilderEntry: Equatable, Sendable {
    public let id: String
    public let products: [String]
    /// The whole builder object, as parsed.
    public let json: JSONValue
    /// Canonical Shipside JSON bytes of the builder object (what provenance checks consume).
    public var canonicalBytes: [UInt8] { ShipsideJSON.canonical(json) }
    /// `kind`, if it is a string (not read by verifiers).
    public var kind: String? { json["kind"]?.stringValue }
}

public struct TransparencyLog: Equatable, Sendable {
    /// Endpoint identity: the exact origin, or the service host for a Rekor v1 pin.
    public let origin: String
    public let isRekorV1: Bool
    public let point: [UInt8]

    public init(origin: String, point: [UInt8]) {
        self.origin = origin
        self.isRekorV1 = false
        self.point = point
    }

    fileprivate init?(_ value: JSONValue) {
        guard case .string(let pub)? = value["public"],
              let point = Hex.decode(pub, count: 65), ShipsideCrypto.publicKey(point: point) != nil
        else { return nil }
        switch (value["origin"], value["rekorV1"]) {
        case (.string(let origin)?, nil) where !origin.isEmpty:
            self.origin = origin
            self.isRekorV1 = false
        case (nil, .string(let host)?) where host == "rekor.sigstore.dev":
            self.origin = host
            self.isRekorV1 = true
        default: return nil
        }
        self.point = point
    }

    /// First 4 bytes of SHA-256(SPKI DER).
    public var keyHint: [UInt8] { Array(ShipsideCrypto.sha256(ShipsideCrypto.spki(point: point)).prefix(4)) }
}

/// Root metadata (FORMAT §5.1).
public struct RootMetadata: Equatable, Sendable {
    public let version: UInt64
    public let expires: UInt64
    public let keys: [String: KeyObject]
    public let rootRole: Role
    public let targetsRole: Role
    public let logs: [TransparencyLog]
    public let json: JSONValue
    /// `x-shipside.holders`, if the root carries a registry (FORMAT §3.1).
    public let holders: [String: Holder]?

    public static func == (a: RootMetadata, b: RootMetadata) -> Bool { a.json == b.json }

    public var holderResolver: HolderResolver { HolderResolver(registry: holders) }

    /// Validates root metadata: `.schema`, then `.keyId` for any key stored under a wrong id.
    public static func parse(_ v: JSONValue) -> Result<RootMetadata, ShipsideError> {
        guard case .object(let m) = v,
              m["_type"] == .string("root"),
              let version = m["version"]?.integerValue, version >= 1,
              let expiresStr = m["expires"]?.stringValue, let expires = Timestamp.parse(expiresStr),
              let keysValue = m["keys"], let keys = parseKeyMap(keysValue),
              case .object(let roles)? = m["roles"],
              let rootRoleValue = roles["root"], let rootRole = parseRole(rootRoleValue, keys: keys),
              let targetsRoleValue = roles["targets"], let targetsRole = parseRole(targetsRoleValue, keys: keys),
              case .object(let ext)? = m["x-shipside"],
              case .array(let logValues)? = ext["logs"], (1...8).contains(logValues.count)
        else { return .failure(.schema) }
        var logs: [TransparencyLog] = []
        for lv in logValues {
            guard let log = TransparencyLog(lv) else { return .failure(.schema) }
            logs.append(log)
        }
        // Registry shape checks are part of the first schema pass (B.18).
        var shape: [String: HolderShape]?
        if let hv = ext["holders"] {
            guard let sh = parseHolderShape(hv) else { return .failure(.schema) }
            shape = sh
        }
        if let e = checkKeyIds(keys) { return .failure(e) }
        // Point-resolution checks come last: they need the checked key ids (B.17, B.18).
        var holders: [String: Holder]?
        if let shape {
            guard let h = resolveHolders(shape, keys: keys, targetsRole: targetsRole) else { return .failure(.schema) }
            holders = h
        }
        return .success(RootMetadata(version: version, expires: expires, keys: keys, rootRole: rootRole,
                                     targetsRole: targetsRole, logs: logs, json: v, holders: holders))
    }
}

/// Targets metadata (FORMAT §5.2).
public struct TargetsMetadata: Equatable, Sendable {
    public let version: UInt64
    public let expires: UInt64
    public let delegationKeys: [String: KeyObject]
    public let delegations: [Delegation]
    public let builders: [BuilderEntry]
    public let json: JSONValue

    /// Validates targets metadata: `.schema`, then `.keyId`.
    public static func parse(_ v: JSONValue) -> Result<TargetsMetadata, ShipsideError> {
        guard case .object(let m) = v,
              m["_type"] == .string("targets"),
              let version = m["version"]?.integerValue, version >= 1,
              let expiresStr = m["expires"]?.stringValue, let expires = Timestamp.parse(expiresStr),
              case .object(let dm)? = m["delegations"],
              let keysValue = dm["keys"], let keys = parseKeyMap(keysValue),
              case .array(let roleValues)? = dm["roles"], roleValues.count <= 64,
              case .object(let ext)? = m["x-shipside"],
              case .array(let builderValues)? = ext["builders"], builderValues.count <= 64
        else { return .failure(.schema) }
        var delegations: [Delegation] = []
        var roleNames = Set<String>()
        var delegatedProducts = Set<String>()
        for rv in roleValues {
            guard case .object(let rm) = rv,
                  case .string(let name)? = rm["name"], ShipsideID.isValid(name),
                  let role = parseRole(rv, keys: keys),
                  case .array(let pathValues)? = rm["paths"], (1...64).contains(pathValues.count),
                  case .bool(let terminating)? = rm["terminating"]
            else { return .failure(.schema) }
            // Unique role names; a product in at most one role, once (FORMAT §5.2, B.15).
            guard roleNames.insert(name).inserted else { return .failure(.schema) }
            var paths: [String] = []
            for pv in pathValues {
                guard case .string(let p) = pv, delegatedProducts.insert(p).inserted else { return .failure(.schema) }
                paths.append(p)
            }
            var fullReview: [String] = []
            if let fr = rm["x-shipside-full-review"] {
                guard case .array(let fv) = fr, fv.count <= 16 else { return .failure(.schema) }
                for c in fv {
                    guard case .string(let ch) = c, ShipsideID.isValid(ch) else { return .failure(.schema) }
                    fullReview.append(ch)
                }
            }
            delegations.append(Delegation(name: name, role: role, paths: paths, terminating: terminating,
                                          fullReviewChannels: fullReview))
        }
        var builders: [BuilderEntry] = []
        var builderIds = Set<String>()
        for bv in builderValues {
            guard case .object(let bm) = bv,
                  case .string(let id)? = bm["id"], (1...256).contains(id.utf8.count),
                  builderIds.insert(id).inserted,
                  case .array(let productValues)? = bm["products"]
            else { return .failure(.schema) }
            var products: [String] = []
            for pv in productValues {
                guard case .string(let p) = pv, ShipsideID.isValid(p) else { return .failure(.schema) }
                products.append(p)
            }
            builders.append(BuilderEntry(id: id, products: products, json: bv))
        }
        if let e = checkKeyIds(keys) { return .failure(e) }
        return .success(TargetsMetadata(version: version, expires: expires, delegationKeys: keys,
                                        delegations: delegations, builders: builders, json: v))
    }

    /// The delegation for a product: the one role whose `paths` contains it exactly (paths are unique across roles).
    public func delegation(for product: String) -> Delegation? {
        delegations.first { $0.paths.contains(product) }
    }

    /// True when some builder has `id` and lists `product`.
    public func isBuilderApproved(_ id: String, for product: String) -> Bool {
        builders.contains { $0.id == id && $0.products.contains(product) }
    }

    /// The builder entry with `id`, if any.
    public func builder(id: String) -> BuilderEntry? {
        builders.first { $0.id == id }
    }
}

/// Parses a key map's key objects (schema only; ids are checked by `checkKeyIds`).
func parseKeyMap(_ v: JSONValue) -> [String: KeyObject]? {
    guard case .object(let m) = v else { return nil }
    var out: [String: KeyObject] = [:]
    for (id, kv) in m {
        guard case .success(let key) = KeyObject.parse(kv) else { return nil }
        out[id] = key
    }
    return out
}

/// `.keyId` if any key is stored under an id that is not its hash.
func checkKeyIds(_ keys: [String: KeyObject]) -> ShipsideError? {
    for (id, key) in keys where key.keyId != id { return .keyId }
    return nil
}

/// Parses `keyids` (1 to 16 strings, no duplicates, each in `keys`) and `threshold` (1...count).
func parseRole(_ v: JSONValue, keys: [String: KeyObject]) -> Role? {
    guard case .object(let m) = v,
          case .array(let idValues)? = m["keyids"], (1...16).contains(idValues.count),
          let threshold = m["threshold"]?.integerValue
    else { return nil }
    var ids: [String] = []
    var seen = Set<String>()
    for iv in idValues {
        guard case .string(let id) = iv, keys[id] != nil, seen.insert(id).inserted else { return nil }
        ids.append(id)
    }
    guard threshold >= 1, threshold <= UInt64(ids.count) else { return nil }
    return Role(keyids: ids, threshold: threshold)
}

/// The shape of one registry entry (FORMAT §3.1, B.18).
struct HolderShape {
    let keyids: [String]
    let rootOnly: Bool
    let recovery: Bool
}

/// First pass: holder id syntax, 1 or 2 distinct key id strings, booleans (absent means false).
func parseHolderShape(_ v: JSONValue) -> [String: HolderShape]? {
    guard case .object(let hm) = v else { return nil }
    var out: [String: HolderShape] = [:]
    for (id, hv) in hm {
        guard ShipsideID.isValid(id), case .object(let m) = hv,
              case .array(let kv)? = m["keys"], (1...2).contains(kv.count)
        else { return nil }
        var ids: [String] = []
        for k in kv {
            guard case .string(let kid) = k, !ids.contains(kid) else { return nil }
            ids.append(kid)
        }
        var rootOnly = false, recovery = false
        if let r = m["rootOnly"] {
            guard case .bool(let b) = r else { return nil }
            rootOnly = b
        }
        if let r = m["recovery"] {
            guard case .bool(let b) = r else { return nil }
            recovery = b
        }
        out[id] = HolderShape(keyids: ids, rootOnly: rootOnly, recovery: recovery)
    }
    return out
}

/// Last pass: every listed key id in `keys`; no point under two holders; every key under a holder by
/// point; no `rootOnly` point in `roles.targets`.
func resolveHolders(_ shape: [String: HolderShape], keys: [String: KeyObject], targetsRole: Role) -> [String: Holder]? {
    var out: [String: Holder] = [:]
    var owner: [[UInt8]: String] = [:]
    for (id, h) in shape {
        var points = Set<[UInt8]>()
        for kid in h.keyids {
            guard let key = keys[kid] else { return nil }
            points.insert(key.point)
        }
        for p in points {
            if let other = owner[p], other != id { return nil }
            owner[p] = id
        }
        out[id] = Holder(id: id, keyids: h.keyids, points: points, rootOnly: h.rootOnly, recovery: h.recovery)
    }
    for key in keys.values where owner[key.point] == nil { return nil }
    let targetsPoints = Set(targetsRole.keyids.compactMap { keys[$0]?.point })
    for h in out.values where h.rootOnly && !h.points.isDisjoint(with: targetsPoints) { return nil }
    return out
}

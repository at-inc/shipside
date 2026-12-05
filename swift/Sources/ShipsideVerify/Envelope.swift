import CryptoKit

/// One element of an envelope's `signatures`.
public struct EnvelopeSignature: Equatable, Sendable {
    public let keyid: String
    /// The `sig` string as written (base64 DER); decoded only when counted.
    public let sig: String

    public init(keyid: String, sig: String) {
        self.keyid = keyid
        self.sig = sig
    }
}

/// An envelope after opening (FORMAT §7.4).
public struct OpenedEnvelope: Sendable {
    public let payloadType: String
    public let payload: [UInt8]
    public let payloadJSON: JSONValue
    public let signatures: [EnvelopeSignature]
    /// The `rekor` object, unchecked (see `RekorProof.check`).
    public let rekor: JSONValue
    public let signingDigest: SHA256Digest

    public var signingDigestBytes: [UInt8] { Array(signingDigest) }
    /// `hex(signing digest)`: the release id for a release envelope.
    public var id: String { Hex.encode(signingDigestBytes) }
}

public enum Envelope {
    public static let maxPayloadBytes = 1 << 20

    /// Opens an envelope (FORMAT §7.4) expecting `payloadType`.
    public static func open(_ v: JSONValue, expectedType: String) -> Result<OpenedEnvelope, ShipsideError> {
        guard case .object(let m) = v,
              case .string(let type)? = m["payloadType"],
              case .string(let payloadB64)? = m["payload"],
              case .array(let sigValues)? = m["signatures"], (1...16).contains(sigValues.count),
              case .object? = m["rekor"], let rekor = m["rekor"]
        else { return .failure(.schema) }
        var sigs: [EnvelopeSignature] = []
        for sv in sigValues {
            guard case .object(let sm) = sv,
                  case .string(let keyid)? = sm["keyid"],
                  case .string(let sig)? = sm["sig"]
            else { return .failure(.schema) }
            sigs.append(EnvelopeSignature(keyid: keyid, sig: sig))
        }
        guard type == expectedType else { return .failure(.payloadType) }
        guard let payload = Base64.decode(payloadB64) else { return .failure(.schema) }
        guard payload.count <= maxPayloadBytes else { return .failure(.parse) }
        let json: JSONValue
        switch ShipsideJSON.parsePayload(payload) {
        case .failure(let e): return .failure(e)
        case .success(let j): json = j
        }
        let digest = ShipsideCrypto.signingDigest(payloadType: type, payload: payload)
        return .success(OpenedEnvelope(payloadType: type, payload: payload, payloadJSON: json,
                                       signatures: sigs, rekor: rekor, signingDigest: digest))
    }

    /// Serializes an envelope value (without a proof the caller adds `rekor`).
    public static func make(payloadType: String, payload: [UInt8], signatures: [EnvelopeSignature],
                            rekor: JSONValue?) -> JSONValue {
        var m: [String: JSONValue] = [
            "payloadType": .string(payloadType),
            "payload": .string(Base64.encode(payload)),
            "signatures": .array(signatures.map { .object(["keyid": .string($0.keyid), "sig": .string($0.sig)]) }),
        ]
        if let rekor { m["rekor"] = rekor }
        return .object(m)
    }
}

/// Distinct-point threshold counting (FORMAT §3).
public enum Threshold {
    /// The set of distinct points (65-byte) among `role`'s keys that have a valid signature over `digest`.
    /// Signatures naming keys outside the role, or that fail to decode or verify, are ignored.
    public static func countedPoints<D: Digest>(signatures: [EnvelopeSignature], role: Role,
                                                keys: [String: KeyObject], digest: D) -> Set<[UInt8]> {
        var counted = Set<[UInt8]>()
        let roleIds = Set(role.keyids)
        for s in signatures {
            guard roleIds.contains(s.keyid), let key = keys[s.keyid] else { continue }
            if counted.contains(key.point) { continue }
            guard let der = Base64.decode(s.sig) else { continue }
            if ShipsideCrypto.verify(derSignature: der, point: key.point, digest: digest) {
                counted.insert(key.point)
            }
        }
        return counted
    }

    /// True when the distinct-point count meets the role's threshold.
    public static func isMet(_ counted: Set<[UInt8]>, role: Role) -> Bool {
        UInt64(counted.count) >= role.threshold
    }
}

/// The result of holder-based threshold counting (FORMAT §3).
public struct ThresholdCount: Sendable {
    /// Points of all signed role keys (the counted keys for Rekor, §7.5).
    public var points: Set<[UInt8]> = []
    /// Distinct holders of the signed keys.
    public var holders: Set<String> = []
    /// Key ids of the role whose signatures verified.
    public var signedKeyIds: Set<String> = []
}

extension Threshold {
    /// Counts distinct holders of the role keys that signed (a holder resolved by point, FORMAT §3).
    public static func count<D: Digest>(signatures: [EnvelopeSignature], role: Role, keys: [String: KeyObject],
                                        holders: HolderResolver, digest: D) -> ThresholdCount {
        var c = ThresholdCount()
        let roleIds = Set(role.keyids)
        for s in signatures {
            guard roleIds.contains(s.keyid), !c.signedKeyIds.contains(s.keyid), let key = keys[s.keyid],
                  let der = Base64.decode(s.sig),
                  ShipsideCrypto.verify(derSignature: der, point: key.point, digest: digest)
            else { continue }
            c.signedKeyIds.insert(s.keyid)
            c.points.insert(key.point)
            if let h = holders.holder(of: key.point) { c.holders.insert(h) }
        }
        return c
    }

    public static func isMet(_ c: ThresholdCount, role: Role) -> Bool {
        UInt64(c.holders.count) >= role.threshold
    }

    /// The points with a valid signature on the envelope by any key id of `keyMaps` (FORMAT §7.3 step 2.5).
    public static func validPoints<D: Digest>(signatures: [EnvelopeSignature], keyMaps: [[String: KeyObject]], digest: D) -> Set<[UInt8]> {
        var out = Set<[UInt8]>()
        for s in signatures {
            guard let der = Base64.decode(s.sig) else { continue }
            for m in keyMaps {
                if let key = m[s.keyid], !out.contains(key.point),
                   ShipsideCrypto.verify(derSignature: der, point: key.point, digest: digest) {
                    out.insert(key.point)
                }
            }
        }
        return out
    }
}

/// A signature the holder rules still need (FORMAT §7.3 step 2.5).
public enum HolderRequirement: Equatable, Sendable {
    /// A new key must sign the root that adds it.
    case proofOfPossession(point: [UInt8])
    /// One of the holder's keys in the old root must sign.
    case consent(holder: String, points: Set<[UInt8]>)
    /// First registry: every existing key signs the holder it is named under.
    case legacySignature(point: [UInt8], holder: String)
}

/// The holder rules for a new root `new` replacing `old`: violations no signature can fix
/// (`structural`), and signatures still missing.
public struct HolderRuleReport: Sendable {
    public var structural: [String] = []
    public var missing: [HolderRequirement] = []
    /// Recovery markers that excuse nothing (not disjoint, or already set in the old root).
    public var ineffectiveRecovery: [String] = []
    public var holds: Bool { structural.isEmpty && missing.isEmpty }
}

/// The holder history of the roots walked so far (FORMAT §7.3 step 2.5, History): the holder id of
/// every point, and every holder id some root removed.
public struct HolderHistory: Equatable, Sendable {
    public var points: [[UInt8]: String] = [:]
    public var removed: Set<String> = []
    public init() {}
}

/// Records the first root walked (the trusted root).
public func recordHolderHistory(_ history: inout HolderHistory, root: RootMetadata) {
    for (id, h) in root.holders ?? [:] { for p in h.points where history.points[p] == nil { history.points[p] = id } }
}

/// Records an accepted root step: the new root's holders, and the holder ids it removed.
public func recordHolderStep(_ history: inout HolderHistory, from old: RootMetadata, to new: RootMetadata) {
    recordHolderHistory(&history, root: new)
    history.removed.formUnion(Set(old.holders?.keys ?? [:].keys).subtracting(new.holders?.keys ?? [:].keys))
}

/// FORMAT §7.3 step 2.5 over the points with a valid signature on the new root's envelope.
public func evaluateHolderRules(old: RootMetadata, new: RootMetadata, validPoints: Set<[UInt8]>,
                                history: HolderHistory = HolderHistory()) -> HolderRuleReport {
    var rep = HolderRuleReport()
    guard let newReg = new.holders else {
        if old.holders != nil { rep.structural.append("the new root drops the holder registry (B.19)") }
        return rep
    }
    let oldPoints = Set(old.keys.values.map(\.point))
    let newRes = new.holderResolver
    // Proof of possession.
    for p in Set(new.keys.values.map(\.point)) where !oldPoints.contains(p) && !validPoints.contains(p) {
        rep.missing.append(.proofOfPossession(point: p))
    }
    // History: a point stays under one holder id across every root walked.
    for (id, h) in newReg {
        for p in h.points {
            if let was = history.points[p], was != id { rep.structural.append("key \(Hex.encode(p.prefix(9)))… was under holder \(was) and reappears under \(id)") }
        }
    }
    // A removed holder id never reappears (a new person gets a new id).
    for id in Set(newReg.keys).intersection(history.removed).sorted() {
        rep.structural.append("holder id \(id) was removed in an earlier root and reappears")
    }
    guard let oldReg = old.holders else {
        // First registry: a naming of the existing signers that must not change who they are.
        let newPoints = Set(new.keys.values.map(\.point))
        for p in oldPoints where !newPoints.contains(p) {
            rep.structural.append("the first holder registry drops existing key \(Hex.encode(p.prefix(9)))…")
        }
        for (id, h) in newReg where h.points.intersection(oldPoints).count > 1 {
            rep.structural.append("the first holder registry puts two existing keys under holder \(id)")
        }
        for p in oldPoints where newPoints.contains(p) && !validPoints.contains(p) {
            rep.missing.append(.legacySignature(point: p, holder: newRes.holder(of: p) ?? "?"))
        }
        return rep
    }
    let oldRes = old.holderResolver
    // rootOnly stays (B.20).
    for (id, h) in oldReg where h.rootOnly {
        if let n = newReg[id], !n.rootOnly { rep.structural.append("holder \(id) loses rootOnly (B.20)") }
    }
    // No moves.
    for p in oldPoints {
        if let a = oldRes.holder(of: p), let b = newRes.holder(of: p), a != b {
            rep.structural.append("key \(Hex.encode(p.prefix(9)))… moves from holder \(a) to \(b)")
        }
    }
    // No renames.
    let removed = Set(oldReg.keys).subtracting(newReg.keys), added = Set(newReg.keys).subtracting(oldReg.keys)
    if !removed.isEmpty && !added.isEmpty {
        rep.structural.append("holders [\(removed.sorted().joined(separator: ", "))] removed and [\(added.sorted().joined(separator: ", "))] added in one root (a rename)")
    }
    // Holder consent, with a fresh recovery marker as the only excuse.
    for (id, h) in newReg.sorted(by: { $0.key < $1.key }) {
        guard let before = oldReg[id], !h.points.isSubset(of: before.points) else { continue }
        if !before.points.isDisjoint(with: validPoints) { continue }
        if h.recovery {
            if before.recovery {
                rep.ineffectiveRecovery.append("holder \(id) was already marked recovery in root v\(old.version)")
            } else if !h.points.isDisjoint(with: before.points) {
                rep.ineffectiveRecovery.append("holder \(id) is marked recovery but keeps an old key")
            } else {
                continue
            }
        }
        rep.missing.append(.consent(holder: id, points: before.points))
    }
    return rep
}

/// FORMAT §7.3 step 2.5: nil when the holder rules hold, else a description.
public func holderRuleViolation(old: RootMetadata, new: RootMetadata, validPoints: Set<[UInt8]>,
                                history: HolderHistory = HolderHistory()) -> String? {
    let rep = evaluateHolderRules(old: old, new: new, validPoints: validPoints, history: history)
    if let s = rep.structural.first { return s }
    guard let m = rep.missing.first else { return nil }
    switch m {
    case .proofOfPossession(let p): return "new key \(Hex.encode(p.prefix(9)))… has no proof of possession"
    case .consent(let h, _): return "holder \(h) gains a key without its consent (or a fresh recovery marker)"
    case .legacySignature(let p, let h): return "existing key \(Hex.encode(p.prefix(9)))… (holder \(h)) did not sign the first holder registry"
    }
}

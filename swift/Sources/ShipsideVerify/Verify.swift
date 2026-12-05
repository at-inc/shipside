import CryptoKit
import Foundation

/// Verifier state (FORMAT §7.2).
public struct ShipsideState: Equatable, Sendable {
    public var rootVersion: UInt64
    public var targetsVersion: UInt64
    public var floor: UInt64

    public init(rootVersion: UInt64 = 0, targetsVersion: UInt64 = 0, floor: UInt64 = 0) {
        self.rootVersion = rootVersion
        self.targetsVersion = targetsVersion
        self.floor = floor
    }
}

/// Verifier inputs (FORMAT §7.2).
public struct VerifyInputs: Sendable {
    /// Payload bytes of a trusted root.
    public var trustedRoot: Data
    public var state: ShipsideState
    /// Unix seconds from a trusted clock.
    public var now: UInt64
    public var product: String
    public var channel: String

    public init(trustedRoot: Data, state: ShipsideState, now: UInt64, product: String, channel: String) {
        self.trustedRoot = trustedRoot
        self.state = state
        self.now = now
        self.product = product
        self.channel = channel
    }
}

/// The result of a successful verification.
public struct Verified: Sendable {
    /// The 32-byte release id (signing digest of the release envelope).
    public let releaseId: [UInt8]
    public let statement: ReleaseStatement
    /// Canonical payload bytes of the release statement.
    public let statementPayload: [UInt8]
    /// Payload bytes of the newest root, to store as the next `trustedRoot`.
    public let rootPayload: [UInt8]
    public let newState: ShipsideState
    /// The newest root and the targets, parsed.
    public let root: RootMetadata
    public let targets: TargetsMetadata

    public var releaseIdHex: String { Hex.encode(releaseId) }
}

public enum Bundle {
    public static let mediaType = "application/vnd.shipside.bundle.v1+json"
    public static let maxBytes = 8 << 20
}

/// Verifies a bundle (FORMAT §7.3). Returns the first failing check's code.
public func verifyBundle(_ bundle: Data, _ inputs: VerifyInputs) -> Result<Verified, ShipsideError> {
    do {
        return .success(try runVerify(Array(bundle), inputs))
    } catch {
        return .failure(error)
    }
}

/// Parses trusted-root payload bytes (FORMAT §7.3 step 1): `.parse`, `.nonCanonical`, `.schema`, `.keyId`.
public func parseTrustedRoot<C: Collection>(_ bytes: C) -> Result<RootMetadata, ShipsideError> where C.Element == UInt8 {
    guard bytes.count <= Envelope.maxPayloadBytes else { return .failure(.parse) }
    switch ShipsideJSON.parsePayload(bytes) {
    case .failure(let e): return .failure(e)
    case .success(let v): return RootMetadata.parse(v)
    }
}

/// The verified trust state: newest root and the targets (FORMAT §7.3 steps 2 and 3).
public struct VerifiedTrust: Sendable {
    public let root: RootMetadata
    /// Payload bytes of the newest root.
    public let rootPayload: [UInt8]
    public let targets: TargetsMetadata
    /// The opened targets envelope.
    public let targetsEnvelope: OpenedEnvelope
}

/// FORMAT §7.3 steps 2 and 3 over already-parsed envelopes, starting from a parsed trusted root.
/// Signer tools use this to verify the newest root and targets in a ledger.
public func verifyTrust(trustedRoot: RootMetadata, trustedRootPayload: [UInt8], rootEnvelopes: [JSONValue],
                        targetsEnvelope: JSONValue, state: ShipsideState, now: UInt64) -> Result<VerifiedTrust, ShipsideError> {
    do {
        return .success(try runTrust(trustedRoot, trustedRootPayload, rootEnvelopes, targetsEnvelope, state, now))
    } catch {
        return .failure(error)
    }
}

private func runTrust(_ trusted: RootMetadata, _ trustedPayload: [UInt8], _ rootEnvelopes: [JSONValue],
                      _ targetsEnvelope: JSONValue, _ state: ShipsideState, _ now: UInt64) throws(ShipsideError) -> VerifiedTrust {
    let (root, rootPayload) = try runRootChain(trusted, trustedPayload, rootEnvelopes, state, now)
    let (targets, tEnv) = try runTargets(root, targetsEnvelope, state, now)
    return VerifiedTrust(root: root, rootPayload: rootPayload, targets: targets, targetsEnvelope: tEnv)
}

/// FORMAT §7.3 step 2 alone: the root chain from a trusted root, then expiry and rollback.
/// Returns the newest root and its payload bytes.
public func verifyRootChain(trustedRoot: RootMetadata, trustedRootPayload: [UInt8], rootEnvelopes: [JSONValue],
                            state: ShipsideState, now: UInt64) -> Result<(RootMetadata, [UInt8]), ShipsideError> {
    do {
        return .success(try runRootChain(trustedRoot, trustedRootPayload, rootEnvelopes, state, now))
    } catch {
        return .failure(error)
    }
}

/// One root chain step (FORMAT §7.3 step 2, without expiry or rollback) from `root`, with the holder
/// history of the roots walked so far; returns the new root and the updated history.
public func verifyRootStep(from root: RootMetadata, envelope: JSONValue,
                           history: HolderHistory) -> Result<(RootMetadata, HolderHistory), ShipsideError> {
    do {
        let opened = try Envelope.open(envelope, expectedType: PayloadType.tuf).get()
        let next = try RootMetadata.parse(opened.payloadJSON).get()
        guard next.version == root.version + 1 else { throw ShipsideError.rootVersion }
        let byOld = Threshold.count(signatures: opened.signatures, role: root.rootRole, keys: root.keys,
                                    holders: root.holderResolver, digest: opened.signingDigest)
        let byNew = Threshold.count(signatures: opened.signatures, role: next.rootRole, keys: next.keys,
                                    holders: next.holderResolver, digest: opened.signingDigest)
        guard Threshold.isMet(byOld, role: root.rootRole), Threshold.isMet(byNew, role: next.rootRole)
        else { throw ShipsideError.rootSignatures }
        let valid = Threshold.validPoints(signatures: opened.signatures, keyMaps: [root.keys, next.keys], digest: opened.signingDigest)
        guard holderRuleViolation(old: root, new: next, validPoints: valid, history: history) == nil else { throw ShipsideError.holders }
        _ = try RekorProof.check(opened.rekor, digest: opened.signingDigest, countedPoints: byOld.points, logs: root.logs).get()
        var h = history
        recordHolderStep(&h, from: root, to: next)
        return .success((next, h))
    } catch let e as ShipsideError {
        return .failure(e)
    } catch {
        return .failure(.schema)
    }
}

/// FORMAT §7.3 step 3 alone: a targets envelope under a verified root.
public func verifyTargets(root: RootMetadata, targetsEnvelope: JSONValue, state: ShipsideState,
                          now: UInt64) -> Result<(TargetsMetadata, OpenedEnvelope), ShipsideError> {
    do {
        return .success(try runTargets(root, targetsEnvelope, state, now))
    } catch {
        return .failure(error)
    }
}

/// FORMAT §7.3 steps 4.1 to 4.4 for a release envelope under given (current) trust: schema, product,
/// channel, the delegation's threshold and the Rekor proof. Builder approval, floor and expiry are not
/// checked: signer tools use this to accept a predecessor under current trust (FORMAT §8.2).
public func verifyReleaseSignatures(_ releaseEnvelope: JSONValue, root: RootMetadata, targets: TargetsMetadata,
                                    product: String, channel: String) -> Result<(ReleaseStatement, OpenedEnvelope), ShipsideError> {
    do {
        return .success(try runReleaseSignatures(releaseEnvelope, root, targets, product, channel))
    } catch {
        return .failure(error)
    }
}

/// The `release` envelope of a bundle (after the FORMAT §7.3 step 1 bundle checks).
public func bundleReleaseEnvelope<C: Collection>(_ bytes: C) -> Result<JSONValue, ShipsideError> where C.Element == UInt8 {
    guard bytes.count <= Bundle.maxBytes else { return .failure(.parse) }
    switch ShipsideJSON.parse(bytes) {
    case .failure(let e): return .failure(e)
    case .success(let b):
        guard b["mediaType"] == .string(Bundle.mediaType), case .object? = b["release"], let r = b["release"] else {
            return .failure(.schema)
        }
        return .success(r)
    }
}

private func runRootChain(_ trusted: RootMetadata, _ trustedPayload: [UInt8], _ rootEnvelopes: [JSONValue],
                          _ state: ShipsideState, _ now: UInt64) throws(ShipsideError) -> (RootMetadata, [UInt8]) {
    var root = trusted
    var rootPayload = trustedPayload
    var history = HolderHistory()
    recordHolderHistory(&history, root: root)
    for e in rootEnvelopes {
        let opened = try Envelope.open(e, expectedType: PayloadType.tuf).get()
        let next = try RootMetadata.parse(opened.payloadJSON).get()
        if next.version <= root.version { continue }
        guard next.version == root.version + 1 else { throw .rootVersion }
        let byOld = Threshold.count(signatures: opened.signatures, role: root.rootRole, keys: root.keys,
                                    holders: root.holderResolver, digest: opened.signingDigest)
        let byNew = Threshold.count(signatures: opened.signatures, role: next.rootRole, keys: next.keys,
                                    holders: next.holderResolver, digest: opened.signingDigest)
        guard Threshold.isMet(byOld, role: root.rootRole), Threshold.isMet(byNew, role: next.rootRole)
        else { throw .rootSignatures }
        // Holder rules (FORMAT §7.3 step 2.5).
        let valid = Threshold.validPoints(signatures: opened.signatures, keyMaps: [root.keys, next.keys], digest: opened.signingDigest)
        guard holderRuleViolation(old: root, new: next, validPoints: valid, history: history) == nil else { throw .holders }
        recordHolderStep(&history, from: root, to: next)
        // The entry must be under a key counted against the OLD root (FORMAT §7.3 step 2.6).
        _ = try RekorProof.check(opened.rekor, digest: opened.signingDigest,
                                 countedPoints: byOld.points, logs: root.logs).get()
        root = next
        rootPayload = opened.payload
    }
    guard now < root.expires else { throw .rootExpired }
    guard root.version >= state.rootVersion else { throw .rootRollback }
    return (root, rootPayload)
}

private func runTargets(_ root: RootMetadata, _ targetsEnvelope: JSONValue, _ state: ShipsideState,
                        _ now: UInt64) throws(ShipsideError) -> (TargetsMetadata, OpenedEnvelope) {
    let tEnv = try Envelope.open(targetsEnvelope, expectedType: PayloadType.tuf).get()
    let targets = try TargetsMetadata.parse(tEnv.payloadJSON).get()
    // With a registry, every delegated key is under a holder of the root that is not rootOnly (§3.1).
    if let reg = root.holders {
        let res = root.holderResolver
        for d in targets.delegations {
            for id in d.role.keyids {
                guard let p = targets.delegationKeys[id]?.point, let h = res.holder(of: p), reg[h]?.rootOnly == false
                else { throw .schema }
            }
        }
    }
    let tCounted = Threshold.count(signatures: tEnv.signatures, role: root.targetsRole, keys: root.keys,
                                   holders: root.holderResolver, digest: tEnv.signingDigest)
    guard Threshold.isMet(tCounted, role: root.targetsRole) else { throw .targetsSignatures }
    _ = try RekorProof.check(tEnv.rekor, digest: tEnv.signingDigest, countedPoints: tCounted.points, logs: root.logs).get()
    guard now < targets.expires else { throw .targetsExpired }
    guard targets.version >= state.targetsVersion else { throw .targetsRollback }
    return (targets, tEnv)
}

private func runReleaseSignatures(_ releaseEnvelope: JSONValue, _ root: RootMetadata, _ targets: TargetsMetadata,
                                  _ product: String, _ channel: String) throws(ShipsideError) -> (ReleaseStatement, OpenedEnvelope) {
    let rEnv = try Envelope.open(releaseEnvelope, expectedType: PayloadType.release).get()
    let statement = try ReleaseStatement.parse(rEnv.payloadJSON).get()
    guard statement.product == product else { throw .product }
    guard statement.channel == channel else { throw .channel }
    guard let delegation = targets.delegation(for: statement.product) else { throw .noDelegation }
    let rCounted = Threshold.count(signatures: rEnv.signatures, role: delegation.role, keys: targets.delegationKeys,
                                   holders: root.holderResolver, digest: rEnv.signingDigest)
    guard Threshold.isMet(rCounted, role: delegation.role) else { throw .releaseSignatures }
    // x-shipside-full-review: on a listed channel, a signed key must be a `review: full` key (§3.1).
    if delegation.fullReviewChannels.contains(statement.channel) {
        guard rCounted.signedKeyIds.contains(where: { targets.delegationKeys[$0]?.json["x-shipside-review"] == .string("full") })
        else { throw .releaseSignatures }
    }
    _ = try RekorProof.check(rEnv.rekor, digest: rEnv.signingDigest, countedPoints: rCounted.points, logs: root.logs).get()
    return (statement, rEnv)
}

private func runVerify(_ bytes: [UInt8], _ inputs: VerifyInputs) throws(ShipsideError) -> Verified {
    // 1. Parse.
    guard bytes.count <= Bundle.maxBytes else { throw .parse }
    let bundle = try ShipsideJSON.parse(bytes).get()
    guard bundle["mediaType"] == .string(Bundle.mediaType),
          case .array(let rootEnvelopes)? = bundle["root"], rootEnvelopes.count <= 64,
          case .object? = bundle["targets"], let targetsEnvelope = bundle["targets"],
          case .object? = bundle["release"], let releaseEnvelope = bundle["release"]
    else { throw .schema }
    let trusted = try parseTrustedRoot(inputs.trustedRoot).get()

    // 2, 3. Root chain and targets.
    let trust = try runTrust(trusted, Array(inputs.trustedRoot), rootEnvelopes, targetsEnvelope, inputs.state, inputs.now)
    let root = trust.root
    let targets = trust.targets
    let rootPayload = trust.rootPayload

    // 4. Release.
    let (statement, rEnv) = try runReleaseSignatures(releaseEnvelope, root, targets, inputs.product, inputs.channel)
    guard targets.isBuilderApproved(statement.builder.id, for: statement.product) else { throw .builder }
    guard statement.sequence >= inputs.state.floor else { throw .floor }

    // 5. Success.
    let newState = ShipsideState(rootVersion: root.version, targetsVersion: targets.version,
                                 floor: max(inputs.state.floor, statement.floor))
    return Verified(releaseId: rEnv.signingDigestBytes, statement: statement, statementPayload: rEnv.payload,
                    rootPayload: rootPayload, newState: newState, root: root, targets: targets)
}

/// Checks an artifact against the statement (FORMAT §7.7): listed, right size, right SHA-256.
public func verifyArtifact(_ s: ReleaseStatement, name: String, bytes: Data) -> Result<Void, ShipsideError> {
    guard let a = s.artifact(named: name), UInt64(bytes.count) == a.size else { return .failure(.artifact) }
    return Array(SHA256.hash(data: bytes)) == a.sha256 ? .success(()) : .failure(.artifact)
}

/// Digest form of the artifact check, for artifacts hashed while streaming.
public func verifyArtifact(_ s: ReleaseStatement, name: String, size: UInt64, sha256: [UInt8]) -> Result<Void, ShipsideError> {
    guard let a = s.artifact(named: name), size == a.size, sha256 == a.sha256 else { return .failure(.artifact) }
    return .success(())
}

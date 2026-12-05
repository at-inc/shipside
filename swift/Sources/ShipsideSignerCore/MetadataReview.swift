import Foundation
import ShipsideVerify

public struct MetadataReviewRequest: Sendable {
    public var ledger: Ledger
    /// "root" or "targets".
    public var kind: String
    public var version: UInt64
    /// The root payload trust starts from: the pinned root, or an explicit (dev/staging) override.
    public var trustedRoot: [UInt8]
    public var usingOverride: Bool
    public var state: ShipsideSignerState
    /// The channel (for the ledger walk) and the logs to search under every root and targets key (FORMAT §8.1).
    public var channel: String
    public var logSource: LogSource
    /// Dev and staging channels accept keys without hardware evidence (FORMAT §8.3 item 5).
    public var devChannel: Bool = false
    /// The pinned Yubico attestation roots and intermediates for YubiKey enrolment evidence; nil refuses
    /// YubiKey enrolment.
    public var yubicoTrust: YubicoAttestationTrust?

    public init(ledger: Ledger, kind: String, version: UInt64, trustedRoot: [UInt8], usingOverride: Bool = false,
                state: ShipsideSignerState, channel: String, logSource: LogSource, devChannel: Bool = false) {
        self.devChannel = devChannel
        self.channel = channel
        self.logSource = logSource
        self.ledger = ledger
        self.kind = kind
        self.version = version
        self.trustedRoot = trustedRoot
        self.usingOverride = usingOverride
        self.state = state
    }
}

/// The outcome of the FORMAT §8.3 checks for signing root or targets version N.
public struct MetadataReview: Sendable {
    public var lines: [String] = []
    public var failures: [String] = []
    public var warnings: [String] = []
    public var payload: [UInt8] = []
    public var digest: [UInt8] = []
    public var digestHex: String { Hex.encode(digest) }
    /// The role whose threshold this signature is meant to meet, and its key map.
    public var requiredRoleName = ""
    public var requiredRole: Role?
    public var requiredKeys: [String: KeyObject] = [:]
    /// Digests of the versions verified (for the signer state).
    public var verifiedRoots: [UInt64: String] = [:]
    public var verifiedTargets: [UInt64: String] = [:]
    /// For a root: keys the new root adds (key id in the new root to point); one may sign as its proof of possession.
    public var newKeys: [String: [UInt8]] = [:]
    /// For a root: Secure Enclave keys it adds (key id, holder), to confirm interactively (FORMAT §8.3 item 5).
    public var secureEnclaveKeys: [(keyId: String, holder: String)] = []
    /// For a root: signatures the holder rules still need (FORMAT §8.3 item 4).
    public var stillRequired: [String] = []
    /// For a root: the new root, to resolve holders.
    public var newRoot: RootMetadata?
    /// For a root: the old root (v(N-1)), to resolve holders.
    public var oldRoot: RootMetadata?
    /// For a root: the version and digest being signed, recorded as pending after signing.
    public var signingRoot: (version: UInt64, digest: String)?
    /// For targets: the version and digest being signed, recorded as pending after signing.
    public var signingTargets: (version: UInt64, digest: String)?
    /// The verified root chain (keys and logs are recorded in the state).
    public var verifiedRootChain: [RootMetadata] = []
    /// Codes of some failures (`E_STALE`, `E_STATE_MISMATCH`, `E_UNEXPLAINED`, `E_LOG`).
    public var codes: Set<String> = []

    public var passed: Bool { failures.isEmpty && requiredRole != nil && !payload.isEmpty }

    mutating func fail(_ s: String) {
        failures.append(s)
        lines.append("  FAIL  " + s)
        for c in ["E_STALE", "E_STATE_MISMATCH", "E_UNEXPLAINED", "E_LOG"] where s.hasPrefix(c) { codes.insert(c) }
    }
    mutating func warn(_ s: String) { warnings.append(s); lines.append("  WARN  " + s) }
    mutating func info(_ s: String) { lines.append(s) }

    /// The key id under which `point` is listed in the required role, if it is.
    public func roleKeyId(for point: [UInt8]) -> String? {
        requiredRole?.keyids.first { requiredKeys[$0]?.point == point }
    }

    /// The keys the new root adds to the holder of `point` (the signer's own holder), by key id: the
    /// signature is that holder's consent, so the signer confirms each (FORMAT §8.3 item 4).
    ///
    /// The signer's holder is resolved in the old root and in the new root, so a signer whose key the
    /// new root removes is still asked (FORMAT §8.3 item 4).
    public func ownHolderGains(point: [UInt8]) -> [String] {
        guard let new = newRoot, let newReg = new.holders else { return [] }
        var ids = Set<String>()
        if let h = oldRoot?.holders.flatMap({ _ in oldRoot!.holderResolver.holder(of: point) }) { ids.insert(h) }
        if let h = new.holderResolver.holder(of: point) { ids.insert(h) }
        var out = Set<String>()
        for id in ids {
            guard let holder = newReg[id] else { continue }
            let before = oldRoot?.holders?[id]?.points ?? []
            for k in holder.keyids {
                guard let p = new.keys[k]?.point, p != point, !before.contains(p) else { continue }
                if oldRoot?.holders != nil || newKeys[k] != nil { out.insert(k) }
            }
        }
        return out.sorted()
    }

    /// The key id to sign with: one in the required role, or (for a root) a key the root adds, whose
    /// signature is its proof of possession (FORMAT §7.3 step 2.5).
    public func signingKeyId(for point: [UInt8]) -> (keyId: String, proofOfPossession: Bool)? {
        if let id = roleKeyId(for: point) { return (id, false) }
        if let id = newKeys.first(where: { $0.value == point })?.key { return (id, true) }
        return nil
    }

    public func render() -> String {
        var out = lines
        out.append("")
        if !warnings.isEmpty {
            out.append("WARNINGS (\(warnings.count)):")
            out += warnings.map { "  ! " + $0 }
        }
        if passed {
            out.append("REVIEW PASSED: this signature counts toward \(requiredRoleName)")
        } else {
            out.append("REVIEW FAILED (\(failures.count)); do not sign:")
            out += failures.map { "  x " + $0 }
        }
        return out.joined(separator: "\n")
    }

    /// The state to store after signing: the verified versions, and for a root the signed version as pending.
    public func updatedState(_ state: ShipsideSignerState) -> ShipsideSignerState {
        var s = state
        s.record(roots: verifiedRoots, targets: verifiedTargets, product: nil, release: nil)
        if let (v, d) = signingRoot { s.recordSignedRoot(version: v, digest: d) }
        if let (v, d) = signingTargets { s.recordSignedTargets(version: v, digest: d) }
        s.recordRoots(verifiedRootChain)
        return s
    }
}

/// The payload to sign for `<kind>` vN: the draft `trust/<kind>/<N>.payload.json` (FORMAT §9),
/// or, if there is none, the payload of the envelope `trust/<kind>/<N>.json`. Byte for byte.
func metadataPayload(_ ledger: Ledger, kind: String, version: UInt64) async throws -> [UInt8] {
    if let d = try await ledger.draftPayload(kind: kind, version: version) { return d }
    let rel = "trust/\(kind)/\(version).json"
    guard try await ledger.optionalBytes(rel) != nil else {
        throw SignerCoreError("neither trust/\(kind)/\(version).payload.json nor \(rel) exists")
    }
    let v = try await ledger.json(rel)
    guard v["payloadType"] == .string(PayloadType.tuf), case .string(let p)? = v["payload"], let payload = Base64.decode(p) else {
        throw SignerCoreError("\(rel): not a TUF envelope")
    }
    return payload
}

/// FORMAT §8.3. `now` is the real time. Version N-1 is verified from the pinned root through the
/// ledger chain with the signer state's floors and digests. Its expiry is reported but does not
/// block, so that expired metadata can still be replaced. A targets N-1 that meets its threshold
/// only under an older root is accepted only if the state records its digest.
public func reviewMetadata(_ req: MetadataReviewRequest, now: UInt64) async -> MetadataReview {
    var r = MetadataReview()
    let kind = req.kind
    let n = req.version
    guard kind == "root" || kind == "targets" else {
        r.fail("kind must be root or targets")
        return r
    }
    if req.usingOverride {
        r.warn("--trusted-root override: trust starts from the given file, NOT from this signer's pinned root; the signer state is not updated")
    }
    let pinned: RootMetadata
    do {
        pinned = try parseRoot(req.trustedRoot, what: "pinned root")
    } catch {
        r.fail("\(error)")
        return r
    }
    let floors = ShipsideState(rootVersion: req.state.rootVersion, targetsVersion: req.state.targetsVersion, floor: 0)

    // The new document.
    let payload: [UInt8]
    let json: JSONValue
    do {
        payload = try await metadataPayload(req.ledger, kind: kind, version: n)
        json = try ShipsideJSON.parsePayload(payload).get()
    } catch let e as ShipsideError {
        r.fail("\(kind) v\(n) payload: \(e.rawValue)")
        return r
    } catch {
        r.fail("\(error)")
        return r
    }
    r.payload = payload
    r.digest = ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.tuf, payload: payload)
    // Channel binding (FORMAT §8.1): one payload never collects signatures under two channels.
    guard json["x-shipside"]?["channel"] == .string(req.channel) else {
        r.fail("\(kind) v\(n) is not bound to channel \(req.channel): its x-shipside.channel is \(json["x-shipside"]?["channel"].map { $0.stringValue.map(safe) ?? "(not a string)" } ?? "missing"); refusing")
        return r
    }
    let recordedNew = kind == "root" ? req.state.roots[n] : req.state.targets[n]
    if let recordedNew, recordedNew != r.digestHex {
        r.fail("E_STATE_MISMATCH: this signer recorded \(kind) v\(n) as \(recordedNew), not \(r.digestHex)")
        return r
    }

    if kind == "root" {
        let new: RootMetadata
        switch RootMetadata.parse(json) {
        case .failure(let e):
            r.fail("root v\(n) payload: \(e.rawValue)")
            return r
        case .success(let x): new = x
        }
        guard new.version == n else {
            r.fail("the payload is root v\(new.version), not v\(n)")
            return r
        }
        var old: RootMetadata?
        if n == 1 {
            guard payload == req.trustedRoot else {
                r.fail("root v1 can only be signed if it is byte for byte this signer's pinned root")
                return r
            }
            r.warn("signing root v1 (the trust anchor itself): compare it with the ceremony record")
            r.requiredRoleName = "root v1's own root role"
            r.requiredRole = new.rootRole
            r.requiredKeys = new.keys
        } else {
            guard pinned.version <= n - 1 else {
                r.fail("the pinned root is v\(pinned.version); there is nothing to sign at v\(n)")
                return r
            }
            guard req.state.rootVersion <= n - 1 else {
                r.fail("this signer verified root v\(req.state.rootVersion) before; refusing to sign v\(n)")
                return r
            }
            let chain: [VerifiedRoot]
            do {
                chain = try await req.ledger.verifiedRootChain(pinnedRoot: req.trustedRoot, state: req.state, upTo: n - 1,
                                                               pendingLimit: n - 1)
            } catch {
                r.fail("\((error as? SignerCoreError)?.code.map { "\($0): " } ?? "")verifying root v\(n - 1) from the pinned root: \(error)")
                return r
            }
            for (v, d) in req.state.pendingRoots where v >= n {
                if v == n && d == r.digestHex { continue }  // signing the same root again
                r.fail(v == n ? "E_STATE_MISMATCH: this signer signed a different root v\(n) (\(d))"
                              : "E_STALE: this signer signed root v\(v) already; refusing to sign v\(n)")
                return r
            }
            guard let last = chain.last, last.root.version == n - 1 else {
                r.fail("the ledger's verified root chain ends at v\(chain.last?.root.version ?? 0), not v\(n - 1)")
                return r
            }
            old = last.root
            r.verifiedRoots = Dictionary(chain.map { ($0.root.version, $0.digest) }, uniquingKeysWith: { a, _ in a })
            r.verifiedRootChain = chain.map(\.root)
            r.info("verified root v\(n - 1) from the pinned root v\(pinned.version) through trust/root/")
            if now >= last.root.expires { r.warn("root v\(n - 1) expired at \(Timestamp.format(last.root.expires))") }
            r.signingRoot = (n, r.digestHex)
            r.requiredRoleName = "the root role of root v\(n - 1)"
            r.requiredRole = last.root.rootRole
            r.requiredKeys = last.root.keys
        }
        if !(await searchLog(req, extra: [r.digestHex], into: &r)) { return r }
        r.info("")
        r.info("New document:")
        r.lines += MetadataDiff.show(root: new).map { "  " + $0 }
        r.info("")
        r.info("Changes against the verified v\(n - 1):")
        r.lines += MetadataDiff.root(old: old, new: new).map { "  " + $0 }
        r.newRoot = new
        r.oldRoot = old
        await checkHolders(req, old: old, new: new, into: &r)
        await checkEnrolment(req, old: old, new: new, into: &r)
        if now >= new.expires { r.fail("root v\(n) is already expired (\(Timestamp.format(new.expires)))") }
        return r
    }

    // Targets: current trust's root, then the verified N-1.
    let chain: [VerifiedRoot]
    do {
        chain = try await req.ledger.verifiedRootChain(pinnedRoot: req.trustedRoot, state: req.state)
    } catch {
        r.fail("\((error as? SignerCoreError)?.code.map { "\($0): " } ?? "")current root from the pinned root: \(error)")
        return r
    }
    let root = chain.last!.root
    guard now < root.expires else {
        r.fail("current root v\(root.version) expired at \(Timestamp.format(root.expires)): E_ROOT_EXPIRED")
        return r
    }
    guard root.version >= floors.rootVersion else {
        r.fail("the ledger's root chain ends at v\(root.version), below v\(floors.rootVersion) this signer verified: E_ROOT_ROLLBACK")
        return r
    }
    r.verifiedRoots = Dictionary(chain.map { ($0.root.version, $0.digest) }, uniquingKeysWith: { a, _ in a })
    r.verifiedRootChain = chain.map(\.root)
    r.info("current trust: root v\(root.version) verifies from the pinned root v\(pinned.version)")
    let new: TargetsMetadata
    switch TargetsMetadata.parse(json) {
    case .failure(let e):
        r.fail("targets v\(n) payload: \(e.rawValue)")
        return r
    case .success(let x): new = x
    }
    guard new.version == n else {
        r.fail("the payload is targets v\(new.version), not v\(n)")
        return r
    }
    guard req.state.targetsVersion <= n - 1 else {
        r.fail("this signer verified targets v\(req.state.targetsVersion) before; refusing to sign v\(n)")
        return r
    }
    for (v, d) in req.state.pendingTargets where v >= n {
        if v == n && d == r.digestHex { continue }  // signing the same targets again
        r.fail(v == n ? "E_STATE_MISMATCH: this signer signed a different targets v\(n) (\(d))"
                      : "E_STALE: this signer signed targets v\(v) already; refusing to sign v\(n)")
        return r
    }
    do {
        try await req.ledger.checkPendingTargets(state: req.state, limit: n - 1, newest: n - 1)
    } catch {
        r.fail("\(error)")
        return r
    }
    r.signingTargets = (n, r.digestHex)
    var old: TargetsMetadata?
    if n > 1 {
        let rel = "trust/targets/\(n - 1).json"
        guard let env = try? await req.ledger.json(rel), case .success(let opened) = Envelope.open(env, expectedType: PayloadType.tuf) else {
            r.fail("\(rel) not found or not an envelope: targets v\(n - 1) must be verified before v\(n) is signed")
            return r
        }
        let recorded = req.state.targets[n - 1]
        if let recorded, recorded != opened.id {
            r.fail("E_STATE_MISMATCH: the ledger's targets v\(n - 1) is \(opened.id), but this signer recorded \(recorded)")
            return r
        }
        if case .success(let (t, _)) = verifyTargets(root: root, targetsEnvelope: env, state: floors, now: 0) {
            old = t
            r.info("verified targets v\(n - 1) under the current root v\(root.version)")
        } else {
            // Under an older root of the verified chain: only if this signer recorded exactly this envelope.
            var olderVersion: UInt64?
            for step in chain.dropLast().reversed() {
                if case .success(let (t, _)) = verifyTargets(root: step.root, targetsEnvelope: env, state: floors, now: 0) {
                    old = t
                    olderVersion = step.root.version
                    break
                }
            }
            guard let olderVersion, let t = old else {
                r.fail("targets v\(n - 1) does not meet the targets threshold of any verified root")
                return r
            }
            guard recorded == opened.id else {
                r.fail("targets v\(n - 1) meets its threshold only under root v\(olderVersion), not the current root v\(root.version), and this signer has not recorded it (\(opened.id)); a revoked key plus one current key could have made it: refusing")
                return r
            }
            r.info("verified targets v\(n - 1) under root v\(olderVersion) (the root current when it was made); it is the envelope this signer recorded")
            old = t
        }
        r.verifiedTargets = [n - 1: opened.id]
        if let t = old, now >= t.expires { r.warn("targets v\(n - 1) expired at \(Timestamp.format(t.expires))") }
    }
    r.requiredRoleName = "the targets role of root v\(root.version)"
    r.requiredRole = root.targetsRole
    r.requiredKeys = root.keys
    if !(await searchLog(req, extra: [r.digestHex], into: &r)) { return r }
    r.info("")
    r.info("New document:")
    r.lines += MetadataDiff.show(targets: new).map { "  " + $0 }
    r.info("")
    r.info("Effective delegation per product (v\(old.map { String($0.version) } ?? "none") -> v\(n)):")
    r.lines += MetadataDiff.effectiveDelegations(old: old, new: new).map { "  " + $0 }
    r.info("")
    r.info("Changes against the verified v\(n - 1):")
    r.lines += MetadataDiff.targets(old: old, new: new).map { "  " + $0 }
    if now >= new.expires { r.fail("targets v\(n) is already expired (\(Timestamp.format(new.expires)))") }
    return r
}

/// FORMAT §8.1 for metadata: every log entry under any root or targets key of any verified root must
/// be explained by a verified envelope at its path. Returns false (after recording failures) otherwise.
func searchLog(_ req: MetadataReviewRequest, extra: Set<String>, into r: inout MetadataReview) async -> Bool {
    do {
        // Pending roots are checked by the caller against the right version limit.
        let ex = try await req.ledger.explanation(pinnedRoot: req.trustedRoot, channel: req.channel, state: req.state, pendingLimit: 0)
        let chain = try await req.ledger.verifiedRootChain(pinnedRoot: req.trustedRoot, state: req.state, pendingLimit: 0)
        var points = Set<[UInt8]>()
        for step in chain {
            for id in step.root.rootRole.keyids + step.root.targetsRole.keyids {
                if let k = step.root.keys[id] { points.insert(k.point) }
            }
        }
        let logs = try LogScan.fetchers(req.logSource, roots: chain.map(\.root))
        let scan = await scanLog(points: points, what: "root/targets", explanation: ex, extra: extra, logs: logs)
        if scan.failures.isEmpty {
            r.info("log: \(scan.entries) entries under \(scan.checkedKeys) root and targets keys in \(logs.map(\.name).joined(separator: ", ")); all explained by the ledger")
            return true
        }
        for f in scan.failures { r.fail(f.hasPrefix("E_UNEXPLAINED") ? f : "E_LOG: " + f) }
    } catch {
        r.fail("E_LOG: log search: \(error); refusing without it")
    }
    return false
}

/// FORMAT §8.3 item 4: every holder change, and the verifier's holder rules (§7.3 step 2.5, with the
/// history of every root walked) against the signatures collected so far in `trust/root/sigs/<N>/`.
/// Violations no signature can fix refuse; missing signatures are listed.
func checkHolders(_ req: MetadataReviewRequest, old: RootMetadata?, new: RootMetadata, into r: inout MetadataReview) async {
    r.info("")
    r.info("Holders (v\(old.map { String($0.version) } ?? "none") -> v\(new.version)):")
    r.lines += MetadataDiff.holders(old: old, new: new).map { "  " + $0 }
    let oldPoints = Set((old?.keys.values ?? [:].values).map(\.point))
    for (id, k) in new.keys where !oldPoints.contains(k.point) { r.newKeys[id] = k.point }
    guard let digest = RawSHA256Digest(r.digest), let old else { return }
    var sigs: [EnvelopeSignature] = []
    let dir = "trust/root/sigs/\(new.version)"
    for name in ((try? await req.ledger.source.list(dir)) ?? []).sorted() where name.hasSuffix(".json") {
        guard let b = try? await req.ledger.optionalBytes("\(dir)/\(name)"), case .success(let v) = ShipsideJSON.parse(b),
              case .string(let kid)? = v["keyid"], case .string(let sig)? = v["sig"] else { continue }
        sigs.append(EnvelopeSignature(keyid: kid, sig: sig))
    }
    let valid = Threshold.validPoints(signatures: sigs, keyMaps: [old.keys, new.keys], digest: digest)
    let byOld = Threshold.count(signatures: sigs, role: old.rootRole, keys: old.keys, holders: old.holderResolver, digest: digest)
    let byNew = Threshold.count(signatures: sigs, role: new.rootRole, keys: new.keys, holders: new.holderResolver, digest: digest)
    r.info("  signatures collected in \(dir): \(sigs.count), valid by \(valid.count) keys")
    r.info("  root role of v\(old.version): \(byOld.holders.count) of \(old.rootRole.threshold) holders; of v\(new.version): \(byNew.holders.count) of \(new.rootRole.threshold)")
    // The whole ledger history: from root v1 through the pinned root and on to v(N-1).
    let ledgerHistory: HolderHistory
    do {
        ledgerHistory = try await req.ledger.holderLedgerHistory(pinnedRoot: req.trustedRoot, state: req.state, upTo: old.version)
    } catch {
        r.fail("holder history: \(error)")
        return
    }
    let report = evaluateHolderRules(old: old, new: new, validPoints: valid, history: ledgerHistory)
    for v in report.structural { r.fail("holder rules: \(v); this root can never verify") }
    for w in report.ineffectiveRecovery { r.warn("recovery marker excuses nothing: \(w); the holder's consent is required") }
    func keyIds(_ points: Set<[UInt8]>, in root: RootMetadata) -> String {
        root.keys.filter { points.contains($0.value.point) }.keys.sorted().joined(separator: ", ")
    }
    for m in report.missing {
        switch m {
        case .proofOfPossession(let p):
            r.stillRequired.append("proof of possession of new key \(keyIds([p], in: new)) (holder \(new.holderResolver.holder(of: p) ?? "?")): it must sign this root")
        case .consent(let h, let points):
            r.stillRequired.append("consent of holder \(h): a signature by one of its current keys [\(keyIds(points, in: old))]")
        case .legacySignature(let p, let h):
            r.stillRequired.append("existing key \(keyIds([p], in: old)) must sign the first holder registry, which names it under holder \(h)")
        }
    }
    if r.stillRequired.isEmpty && report.structural.isEmpty {
        r.info("  holder rules: satisfied by the signatures collected so far")
    } else if !r.stillRequired.isEmpty {
        r.info("  holder rules: signatures still required:")
        r.lines += r.stillRequired.map { "    - " + $0 }
    }
}

/// FORMAT §8.3 item 5: enrolment evidence for every key a root adds. YubiKeys: the attestation in
/// the ledger. Secure Enclave keys: confirmed by the signer (own holder) or on a ceremony call, never a
/// ledger file; they are listed in `secureEnclaveKeys` for the signer tool to confirm interactively.
func checkEnrolment(_ req: MetadataReviewRequest, old: RootMetadata?, new: RootMetadata, into r: inout MetadataReview) async {
    var seen = Set<[UInt8]>()
    for (id, point) in r.newKeys.sorted(by: { $0.key < $1.key }) where seen.insert(point).inserted {
        let hw = new.keys[id]?.hardware
        switch hw {
        case "yubikey-piv":
            let dir = "trust/enrolment/\(id)"
            guard let attest = try? await req.ledger.optionalBytes("\(dir)/attest.pem"),
                  let inter = try? await req.ledger.optionalBytes("\(dir)/intermediate.pem") else {
                r.fail("new YubiKey \(id): no enrolment evidence (\(dir)/attest.pem and intermediate.pem)")
                continue
            }
            guard let trust = req.yubicoTrust else {
                r.fail("new YubiKey \(id): this build pins no Yubico attestation root, so its attestation cannot be checked")
                continue
            }
            do {
                let a = try PIVAttestation.verify(attestPEM: attest, intermediatePEM: inter, trust: trust, point: point)
                r.info("  enrolment \(id): YubiKey attestation verifies to a pinned Yubico attestation root; PIN policy \(a.pinPolicy == 3 ? "ALWAYS" : "ONCE"), touch ALWAYS")
            } catch {
                r.fail("new YubiKey \(id): \(error)")
            }
        case "secure-enclave":
            r.secureEnclaveKeys.append((id, new.holderResolver.holder(of: point) ?? "?"))
            r.info("  enrolment \(id): Secure Enclave key; to be confirmed by its holder, or on a ceremony call")
        default:
            if req.devChannel {
                r.warn("new key \(id) has hardware \(hw ?? "(none)"): accepted only because this is a dev or staging channel")
            } else {
                r.fail("new key \(id) has hardware \(hw ?? "(none)"); only yubikey-piv and secure-enclave keys are enrolled outside dev channels")
            }
        }
    }
}

/// "your holder: <id> (key i of n)" for a point in a root, or nil.
public func holderDescription(root: RootMetadata, point: [UInt8]) -> String? {
    guard let reg = root.holders else {
        return root.keys.values.contains { $0.point == point } ? "your key is its own holder (root v\(root.version) has no holder registry)" : nil
    }
    for (id, h) in reg where h.points.contains(point) {
        let ids = h.keyids
        let i = (ids.firstIndex { root.keys[$0]?.point == point } ?? 0) + 1
        return "your holder: \(id) (key \(i) of \(ids.count))"
    }
    return nil
}

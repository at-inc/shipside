import Foundation
import ShipsideSignerCore
import ShipsideSigning
import ShipsideVerify

/// A single immutable review. Neither the form nor a link supplies bytes to sign.
struct RootReview {
    let channel: String
    let root: RootMetadata
    let metadata: MetadataReview
    private let anchor: [UInt8]
    private let initial: ShipsideSignerState

    static func fetch(channel: String, version: UInt64, address: String, store: SignerStateStore) async throws -> Self {
        guard let anchor = PinnedRoots.all()[channel] else { throw AppError.noTrustedRoot }
        let base = try ReviewRequest.validateLedger(address)
        guard let source = GitHubLedger(base: base, fetcher: URLSessionFetcher(), token: GitHubToken.value) else {
            throw AppError.ledgerURL
        }
        guard case .success(let pin) = parseTrustedRoot(anchor) else { throw AppError.rootEnrollment }
        let state = try store.load(channel: channel)
        try await source.prepare()
        let review = try await run(channel: channel, version: version, anchor: anchor, state: state,
                                   source: source, logs: .configured(ReviewRunner.config(for: pin, state: state)))
        try review.check(store: store, pinned: PinnedRoots.all())
        return review
    }

    static func run(channel: String, version: UInt64, anchor: [UInt8], state: ShipsideSignerState,
                    source: LedgerFetching, logs: LogSource) async throws -> Self {
        guard ShipsideID.isValid(channel), (1...ShipsideJSON.maxInteger).contains(version) else { throw AppError.link }
        guard case .success(let pin) = parseTrustedRoot(anchor),
              pin.json["x-shipside"]?["channel"] == .string(channel) else { throw AppError.rootEnrollment }
        guard pin.version == 1 else { throw AppError("A_GENESIS_REQUIRED") }
        guard version >= state.rootVersion, !state.pendingRoots.keys.contains(where: { $0 > version }) else {
            throw AppError.stale
        }
        var request = MetadataReviewRequest(ledger: Ledger(source: source, label: "ledger"), kind: "root",
            version: version, trustedRoot: anchor, state: state, channel: channel, logSource: logs)
        request.yubicoTrust = try YubicoPIVRootCA.trust()
        let review = await reviewMetadata(request, now: UInt64(Date().timeIntervalSince1970))
        guard review.passed, let root = review.newRoot, root.version == version else {
            // Core diagnostics can include untrusted remote text. Only present known codes.
            throw review.codes.sorted().first.map(AppError.init) ?? AppError("A_ROOT_REVIEW")
        }
        if let pending = state.pendingRoots[version], pending != review.digestHex { throw AppError("E_STATE_MISMATCH") }
        return Self(channel: channel, root: root, metadata: review, anchor: anchor, initial: state)
    }

    private func check(store: SignerStateStore, pinned: [String: [UInt8]]) throws {
        guard pinned[channel] == anchor, try store.load(channel: channel) == initial else { throw AppError.stale }
        guard root.expires > UInt64(Date().timeIntervalSince1970) else { throw AppError("E_ROOT_EXPIRED") }
        let others = ReviewCommit.otherChannelsPoints(excluding: channel, store: store, pinned: pinned)
        guard !others.contains([]), ([root] + metadata.verifiedRootChain).allSatisfy({
            PinnedRoots.points($0).isDisjoint(with: others)
        }) else { throw AppError.sharedKeys }
    }

    func signingKey(_ key: KeyObject) -> (keyId: String, proofOfPossession: Bool)? {
        guard let entry = metadata.signingKeyId(for: key.point),
              (entry.proofOfPossession ? root.keys : metadata.requiredKeys)[entry.keyId]?.hardware == key.hardware
        else { return nil }
        return entry
    }

    struct Challenge: Identifiable {
        let id: String
        let prompt: String
    }

    func challenges(for key: KeyObject) -> [Challenge] {
        let own = metadata.ownHolderGains(point: key.point)
        var result = own.map { Challenge(id: $0, prompt: "This grants access to your holder. Check the ID on your new device.") }
        for item in metadata.secureEnclaveKeys where item.keyId != signingKey(key)?.keyId && !own.contains(item.keyId) {
            result.append(Challenge(id: item.keyId, prompt: "Confirm the full ID with \(item.holder) on the ceremony call."))
        }
        return result
    }

    struct Confirmation {
        var approved = false
        var digest = ""
        var keys: [String: String] = [:]

        func matches(_ review: RootReview, key: KeyObject) -> Bool {
            approved && review.signingKey(key) != nil && digest == String(review.metadata.digestHex.prefix(8))
                && review.challenges(for: key).allSatisfy { keys[$0.id] == String($0.id.prefix(8)) }
        }
    }

    func sign(with signer: ShipsideSigner, confirmation: Confirmation,
              store: SignerStateStore, pins: () -> [String: [UInt8]]) async throws -> SignatureOutput {
        guard let entry = signingKey(signer.keyObject), confirmation.matches(self, key: signer.keyObject),
              metadata.passed, ShipsideCrypto.signingDigestBytes(payloadType: PayloadType.tuf,
                payload: metadata.payload) == metadata.digest else { throw AppError.signer }
        try check(store: store, pinned: pins())
        let der = try await signer.signChecked(digest: metadata.digest)
        // A different review or pin change during Face ID invalidates this approval.
        try check(store: store, pinned: pins())
        do {
            try store.update(channel: channel) { current in
                guard current == initial else { throw AppError.stale }
                var next = metadata.updatedState(current)
                if root.version == 1 { next.recordSignedRoot(version: 1, digest: metadata.digestHex) }
                // Reserve these points for this channel even while publication is pending.
                next.rootKeys.formUnion(root.keys.values.map { Hex.encode($0.point) })
                return next
            }
        } catch let e as AppError where e == .stale { throw AppError.stale }
        catch { throw AppError.stateNotSaved }
        return SignatureOutput(releaseId: metadata.digestHex, keyId: entry.keyId, der: der, point: signer.publicPoint)
    }
}

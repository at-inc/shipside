import Foundation
import ShipsideSignerCore
import ShipsideVerify

/// Signer state per channel (FORMAT §8.1), ShipsideSignerCore's `ShipsideSignerState` (format 2:
/// signing digest per verified root and targets version, newest release per product), stored as
/// canonical Shipside JSON in the Keychain. Updated only after a review in which every check
/// passed. A stored state that does not parse is a hard error, never silently reset.
protocol SignerStateStore: AnyObject {
    func load(channel: String) throws -> ShipsideSignerState
    func save(_ state: ShipsideSignerState, channel: String) throws
    /// Channels that have a stored state.
    func channels() throws -> [String]
}

extension SignerStateStore {
    /// Reloads the stored state and saves `transform(fresh)`, under one process-wide lock, so two
    /// reviews that finish together both move the state forward (the transform is the core's
    /// forward-only `record`, via `ReleaseReview.updatedState`). A corrupt stored state throws.
    func update(channel: String, _ transform: (ShipsideSignerState) throws -> ShipsideSignerState) throws {
        StateLock.lock.lock()
        defer { StateLock.lock.unlock() }
        let fresh = try load(channel: channel)
        try save(transform(fresh), channel: channel)
    }
}

enum StateLock {
    static let lock = NSLock()
}

final class KeychainStateStore: SignerStateStore {
    static func account(_ channel: String) -> String { "signer-state.\(channel)" }

    func load(channel: String) throws -> ShipsideSignerState {
        guard let data = try Keychain.read(account: Self.account(channel)) else { return ShipsideSignerState() }
        guard case .success(let v) = ShipsideJSON.parse(Array(data)), let s = ShipsideSignerState.parse(v) else {
            throw AppError.stateCorrupt
        }
        return s
    }

    func save(_ state: ShipsideSignerState, channel: String) throws {
        // Publish the index first so a failed write cannot orphan a pending approval.
        var list = try channels()
        if !list.contains(channel) {
            list.append(channel)
            try Keychain.set(try JSONEncoder().encode(list.sorted()), account: Self.indexAccount)
        }
        try Keychain.set(Data(ShipsideJSON.canonical(state.json)), account: Self.account(channel))
    }

    static let indexAccount = "signer-state.index"

    func channels() throws -> [String] {
        guard let data = try Keychain.read(account: Self.indexAccount) else { return [] }
        guard let list = try? JSONDecoder().decode([String].self, from: data), list.allSatisfy(ShipsideID.isValid)
        else { throw AppError.stateCorrupt }
        return list
    }
}

/// In-memory store (tests). `corrupt` channels fail to load like a damaged Keychain item.
final class MemoryStateStore: SignerStateStore {
    var states: [String: ShipsideSignerState] = [:]
    var corrupt: Set<String> = []
    var failSave = false
    init(_ states: [String: ShipsideSignerState] = [:]) { self.states = states }
    func load(channel: String) throws -> ShipsideSignerState {
        if corrupt.contains(channel) { throw AppError.stateCorrupt }
        return states[channel] ?? ShipsideSignerState()
    }
    func save(_ state: ShipsideSignerState, channel: String) throws {
        if failSave { throw AppError.keychain }
        states[channel] = state
    }
    func channels() -> [String] { states.keys.sorted() + corrupt.sorted() }
}

/// Pinned roots (FORMAT §8.1): compiled into the app (`TrustedRoots/root-<channel>.json`) or
/// enrolled in-app after a confirmation screen, kept in the Keychain. Never taken from a link,
/// the ledger or a server. A compiled-in root cannot be replaced in-app.
enum PinnedRoots {
    static func compiled() -> [String: [UInt8]] {
        var roots: [String: [UInt8]] = [:]
        for url in Foundation.Bundle.main.urls(forResourcesWithExtension: "json", subdirectory: "TrustedRoots") ?? [] {
            let name = url.deletingPathExtension().lastPathComponent
            guard name.hasPrefix("root-"), let data = try? Data(contentsOf: url) else { continue }
            let channel = String(name.dropFirst(5))
            if ShipsideID.isValid(channel) { roots[channel] = Array(data) }
        }
        return roots
    }

    static let enrolledIndexAccount = "pinned-roots.index"

    static func enrolledChannels() -> [String] {
        guard let d = Keychain.get(account: enrolledIndexAccount),
              let list = try? JSONDecoder().decode([String].self, from: d) else { return [] }
        return list.filter(ShipsideID.isValid)
    }

    static func enrolled() -> [String: [UInt8]] {
        var roots: [String: [UInt8]] = [:]
        for c in enrolledChannels() {
            if let d = Keychain.get(account: "pinned-root.\(c)") { roots[c] = Array(d) }
        }
        return roots
    }

    /// Stores a root for a channel after the user confirmed its parsed contents. The payload
    /// must be a canonical, valid root (FORMAT §5.1).
    static func enroll(channel: String, payload: [UInt8]) throws {
        guard ShipsideID.isValid(channel), compiled()[channel] == nil else { throw AppError.link }
        guard case .success(let root) = parseTrustedRoot(payload) else { throw AppError.verify(.schema) }
        // DESIGN D9: channels have separate keys; a root sharing a key with another channel's
        // pinned root, or with any root recorded for another channel, is refused.
        let others = ReviewCommit.otherChannelsPoints(excluding: channel, store: KeychainStateStore(), pinned: all())
        guard !others.contains([]), points(root).isDisjoint(with: others) else { throw AppError.sharedKeys }
        try Keychain.set(Data(payload), account: "pinned-root.\(channel)")
        var list = enrolledChannels()
        if !list.contains(channel) { list.append(channel) }
        try Keychain.set(try JSONEncoder().encode(list.sorted()), account: enrolledIndexAccount)
    }

    static func remove(channel: String) {
        Keychain.delete(account: "pinned-root.\(channel)")
        let list = enrolledChannels().filter { $0 != channel }
        try? Keychain.set((try? JSONEncoder().encode(list)) ?? Data("[]".utf8), account: enrolledIndexAccount)
        Keychain.delete(account: "signer-state.\(channel)")
    }

    /// The key points of a root (all keys, every role).
    static func points(_ r: RootMetadata) -> Set<[UInt8]> { Set(r.keys.values.map(\.point)) }

    /// Compiled roots win over enrolled ones.
    static func all() -> [String: [UInt8]] {
        enrolled().merging(compiled()) { _, compiled in compiled }
    }
}

/// After a passing review: the D9 key check against other channels, then the signer state saved
/// (reloaded and merged under the lock). A failure leaves the result shown but not signable, with
/// a fixed error. Other channels' keys are their pinned roots' keys and every root key recorded in
/// their signer state (`rootKeys`, filled by the core's `recordRoots`).
enum ReviewCommit {
    static func otherChannelsPoints(excluding channel: String, store: SignerStateStore, pinned: [String: [UInt8]]) -> Set<[UInt8]> {
        var out = Set<[UInt8]>()
        for (c, payload) in pinned where c != channel {
            guard case .success(let r) = parseTrustedRoot(payload) else { return [[]] }
            out.formUnion(PinnedRoots.points(r))
        }
        guard let channels = try? store.channels() else { return [[]] }
        for c in channels where c != channel {
            // An unreadable state of another channel cannot vouch for separation: treat it as a conflict.
            guard let st = try? store.load(channel: c) else { return [[]] }
            out.formUnion(st.rootKeys.compactMap { Hex.decode($0, count: 65) })
        }
        return out
    }

    static func apply(_ r: inout ReviewResult, store: SignerStateStore, pinned: [String: [UInt8]]) {
        r.stateSaveFailed = false
        r.keyConflict = false
        guard r.allChecksPassed, !r.rebuildRequired, let core = r.core, let channel = r.statement?.channel,
              let root = r.trust?.root else { return }
        // Every root key this review verified (the whole chain, via the core's recordRoots).
        var mine = PinnedRoots.points(root)
        mine.formUnion(core.updatedState(ShipsideSignerState()).rootKeys.compactMap { Hex.decode($0, count: 65) })
        let others = otherChannelsPoints(excluding: channel, store: store, pinned: pinned)
        if others.contains([]) || !mine.isDisjoint(with: others) {
            r.keyConflict = true
            return
        }
        do {
            try store.update(channel: channel) { core.updatedState($0) }
        } catch {
            r.stateSaveFailed = true
        }
    }
}

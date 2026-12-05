import Foundation
import ShipsideVerify

/// The app's view of a root's holder registry (FORMAT §3.1, DESIGN D16): ShipsideVerify's parsed
/// `RootMetadata.holders` and `holderResolver`, shaped for display (registry order, "key N of M").
/// Every string it returns is a parsed Shipside id or a key id.
struct HolderRegistry {
    struct Holder: Equatable, Identifiable {
        let id: String
        /// Key ids in registry order (1 or 2).
        let keyIds: [String]
        let rootOnly: Bool
        let recovery: Bool
    }

    /// Where a key stands in a root.
    enum Membership: Equatable {
        /// Listed under `holder` as key `index` (1-based) of `count`.
        case holder(id: String, index: Int, count: Int)
        /// The root has no registry: the key counts on its own (one key, one holder).
        case ownHolder
        /// The key is not in the root at all.
        case notRegistered
    }

    /// Holders in id order; empty when the root has no registry.
    let holders: [Holder]
    let hasRegistry: Bool
    private let keys: [String: KeyObject]
    private let resolver: HolderResolver

    init(root: RootMetadata) {
        keys = root.keys
        resolver = root.holderResolver
        guard let registry = root.holders else {
            holders = []
            hasRegistry = false
            return
        }
        hasRegistry = true
        holders = registry.values.sorted { $0.id < $1.id }.map {
            Holder(id: $0.id, keyIds: $0.keyids, rootOnly: $0.rootOnly, recovery: $0.recovery)
        }
    }

    /// The membership of a 65-byte point: resolved by point, never by key id (FORMAT §3.1).
    func membership(of point: [UInt8]) -> Membership {
        guard keys.values.contains(where: { $0.point == point }) else { return .notRegistered }
        guard hasRegistry else { return .ownHolder }
        guard let id = resolver.holder(of: point), let h = holders.first(where: { $0.id == id }) else { return .notRegistered }
        var points: [[UInt8]] = []
        for kid in h.keyIds { if let p = keys[kid]?.point, !points.contains(p) { points.append(p) } }
        guard let i = points.firstIndex(of: point) else { return .notRegistered }
        return .holder(id: id, index: i + 1, count: points.count)
    }

    /// Fixed text for a membership.
    static func describe(_ m: Membership) -> String {
        switch m {
        case let .holder(id, index, count): return "holder \(id), key \(index) of \(count)"
        case .ownHolder: return "registered; this root has no holder registry, so the key counts as its own holder"
        case .notRegistered: return "not registered in this root"
        }
    }
}

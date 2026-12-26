import ShipsideVerify

/// The complete display of root and targets documents, and structured differences between two
/// verified versions, built from parsed values only (FORMAT §8.3 step 2).
public enum MetadataDiff {
    static func keyLine(_ id: String, _ k: KeyObject) -> String {
        "key \(id)  \(k.hardware ?? "(no hardware label)")  \(Hex.encode(k.point))"
    }

    static func roleLine(_ name: String, _ r: Role) -> String {
        "\(name): threshold \(r.threshold) of \(r.keyids.count) [\(r.keyids.joined(separator: ", "))]"
    }

    static func logLine(_ log: TransparencyLog) -> String {
        "\(log.isRekorV1 ? "rekorV1" : "origin") \(log.origin)  \(Hex.encode(log.point))"
    }

    // MARK: Complete documents

    public static func show(root: RootMetadata) -> [String] {
        var out = ["root v\(root.version), expires \(Timestamp.format(root.expires))"]
        for id in root.keys.keys.sorted() { out.append("  " + keyLine(id, root.keys[id]!)) }
        out.append("  role " + roleLine("root", root.rootRole))
        out.append("  role " + roleLine("targets", root.targetsRole))
        for l in root.logs { out.append("  log " + logLine(l)) }
        return out
    }

    public static func show(targets: TargetsMetadata) -> [String] {
        var out = ["targets v\(targets.version), expires \(Timestamp.format(targets.expires))"]
        for id in targets.delegationKeys.keys.sorted() { out.append("  delegation " + keyLine(id, targets.delegationKeys[id]!)) }
        for d in targets.delegations {
            out.append("  delegation " + roleLine(d.name, d.role) + ", paths [\(d.paths.joined(separator: ", "))], terminating \(d.terminating)")
        }
        for b in targets.builders { out.append("  builder \(ShipsideJSON.canonicalString(b.json))") }
        if let p = targets.json["x-shipside"]?["products"] { out.append("  product policies \(ShipsideJSON.canonicalString(p))") }
        return out
    }

    // MARK: Effective delegations

    /// For every product named in either version: the role that delegates it, before and after.
    public static func effectiveDelegations(old: TargetsMetadata?, new: TargetsMetadata) -> [String] {
        var products = Set<String>()
        for d in (old?.delegations ?? []) + new.delegations { products.formUnion(d.paths) }
        func describe(_ t: TargetsMetadata?, _ p: String) -> String {
            guard let t, let d = t.delegation(for: p) else { return "(none)" }
            return "role \(d.name), \(d.role.threshold) of [\(d.role.keyids.joined(separator: ", "))]"
        }
        return products.sorted().map { p in
            let before = describe(old, p)
            let after = describe(new, p)
            return "\(before == after ? "=" : "~") product \(p): \(before) -> \(after)"
        }
    }

    // MARK: Diffs

    static func keys(_ what: String, old: [String: KeyObject], new: [String: KeyObject]) -> [String] {
        var out: [String] = []
        for id in new.keys.sorted() where old[id] == nil { out.append("+ \(what) " + keyLine(id, new[id]!)) }
        for id in old.keys.sorted() where new[id] == nil { out.append("- \(what) " + keyLine(id, old[id]!)) }
        for id in new.keys.sorted() where old[id] != nil && old[id]!.json != new[id]!.json {
            out.append("~ \(what) key \(id) changed")
        }
        return out
    }

    static func role(_ name: String, old: Role?, new: Role?) -> [String] {
        switch (old, new) {
        case (nil, let n?):
            return ["+ role " + roleLine(name, n)]
        case (let o?, nil):
            return ["- role " + roleLine(name, o)]
        case (let o?, let n?):
            var out: [String] = []
            if o.threshold != n.threshold { out.append("~ role \(name): threshold \(o.threshold) -> \(n.threshold)") }
            for k in n.keyids where !o.keyids.contains(k) { out.append("+ role \(name): key \(k)") }
            for k in o.keyids where !n.keyids.contains(k) { out.append("- role \(name): key \(k)") }
            if out.isEmpty { out.append("= role \(name) unchanged") }
            return out
        default:
            return []
        }
    }

    static func header(_ oldVersion: UInt64?, _ newVersion: UInt64, _ oldExp: UInt64?, _ newExp: UInt64) -> [String] {
        var out = ["version \(oldVersion.map(String.init) ?? "(none)") -> \(newVersion)"]
        if let ov = oldVersion, newVersion != ov + 1 { out.append("WARNING: version does not follow \(ov)") }
        out.append("expires \(oldExp.map(Timestamp.format) ?? "(none)") -> \(Timestamp.format(newExp))")
        return out
    }

    public static func root(old: RootMetadata?, new: RootMetadata) -> [String] {
        var out = header(old?.version, new.version, old?.expires, new.expires)
        out += keys("root", old: old?.keys ?? [:], new: new.keys)
        out += role("root", old: old?.rootRole, new: new.rootRole)
        out += role("targets", old: old?.targetsRole, new: new.targetsRole)
        let oldLogs = Set((old?.logs ?? []).map(logLine))
        let newLogs = Set(new.logs.map(logLine))
        for l in newLogs.subtracting(oldLogs).sorted() { out.append("+ log \(l)") }
        for l in oldLogs.subtracting(newLogs).sorted() { out.append("- log \(l)") }
        return out
    }

    public static func targets(old: TargetsMetadata?, new: TargetsMetadata) -> [String] {
        var out = header(old?.version, new.version, old?.expires, new.expires)
        out += keys("delegation", old: old?.delegationKeys ?? [:], new: new.delegationKeys)
        // Role names are unique in parsed targets (FORMAT §5.2), so keying by name hides nothing.
        let oldD = Dictionary(uniqueKeysWithValues: (old?.delegations ?? []).map { ($0.name, $0) })
        let newD = Dictionary(uniqueKeysWithValues: new.delegations.map { ($0.name, $0) })
        for name in Set(oldD.keys).union(newD.keys).sorted() {
            out += role("delegation \(name)", old: oldD[name]?.role, new: newD[name]?.role)
            let op = oldD[name]?.paths, np = newD[name]?.paths
            if op != np {
                out.append("~ delegation \(name): paths [\((op ?? []).joined(separator: ", "))] -> [\((np ?? []).joined(separator: ", "))]")
            }
            if let o = oldD[name], let n = newD[name], o.terminating != n.terminating {
                out.append("~ delegation \(name): terminating \(o.terminating) -> \(n.terminating)")
            }
        }
        let oldB = Dictionary(uniqueKeysWithValues: (old?.builders ?? []).map { ($0.id, $0) })
        let newB = Dictionary(uniqueKeysWithValues: new.builders.map { ($0.id, $0) })
        for id in newB.keys.sorted() where oldB[id] == nil { out.append("+ builder \(ShipsideJSON.canonicalString(newB[id]!.json))") }
        for id in oldB.keys.sorted() where newB[id] == nil { out.append("- builder \(ShipsideJSON.canonicalString(oldB[id]!.json))") }
        for id in newB.keys.sorted() where oldB[id] != nil && oldB[id]!.json != newB[id]!.json {
            out.append("~ builder \(id): \(ShipsideJSON.canonicalString(oldB[id]!.json)) -> \(ShipsideJSON.canonicalString(newB[id]!.json))")
        }
        let oldP = old?.json["x-shipside"]?["products"]
        let newP = new.json["x-shipside"]?["products"]
        if oldP != newP {
            out.append("~ product policies: \(oldP.map(ShipsideJSON.canonicalString) ?? "(none)") -> \(newP.map(ShipsideJSON.canonicalString) ?? "(none)")")
        }
        return out
    }

    // MARK: Holders

    /// Every holder change (FORMAT §8.3 item 4): holders added or removed, keys added or removed per
    /// holder, `recovery` markers and `rootOnly` holders.
    public static func holders(old: RootMetadata?, new: RootMetadata) -> [String] {
        guard let newReg = new.holders else {
            return old?.holders == nil ? ["no holder registry: every key is its own holder"] : ["- the holder registry is DROPPED (never valid, FORMAT B.19)"]
        }
        var out: [String] = []
        let oldReg = old?.holders
        let oldPoints = Set((old?.keys.values ?? [:].values).map(\.point))
        func flags(_ h: Holder) -> String {
            (h.rootOnly ? " [rootOnly]" : "") + (h.recovery ? " [RECOVERY]" : "")
        }
        if let old, oldReg == nil {
            out.append("FIRST holder registry: it names the existing signers; each existing key must sign the holder it is named under")
            for (id, k) in old.keys.sorted(by: { $0.key < $1.key }) {
                out.append("  existing key \(id) is named under holder \(new.holderResolver.holder(of: k.point) ?? "(NONE: dropped, never valid)")")
            }
        }
        for id in Set(newReg.keys).union(oldReg?.keys ?? [:].keys).sorted() {
            switch (oldReg?[id], newReg[id]) {
            case (nil, let n?):
                let legacy = old != nil && oldReg == nil && !n.points.isDisjoint(with: oldPoints)
                out.append("+ holder \(id)\(flags(n)): keys [\(n.keyids.joined(separator: ", "))]"
                    + (legacy ? " (existing signer)" : (old == nil ? "" : "   NEW SIGNER: confirm on a ceremony call")))
            case (let o?, nil):
                out.append("- holder \(id) (existing): keys [\(o.keyids.joined(separator: ", "))]")
            case (let o?, let n?):
                let added = n.keyids.filter { k in !o.points.contains(new.keys[k]?.point ?? []) }
                let removed = o.keyids.filter { k in !n.points.contains(old?.keys[k]?.point ?? []) }
                if added.isEmpty && removed.isEmpty && o.rootOnly == n.rootOnly && o.recovery == n.recovery {
                    out.append("= holder \(id) (existing)\(flags(n)): keys [\(n.keyids.joined(separator: ", "))]")
                } else {
                    out.append("~ holder \(id) (existing)\(flags(n)): +[\(added.joined(separator: ", "))] -[\(removed.joined(separator: ", "))]"
                        + (o.rootOnly != n.rootOnly ? " rootOnly \(o.rootOnly) -> \(n.rootOnly)" : ""))
                }
            default: break
            }
        }
        return out
    }
}

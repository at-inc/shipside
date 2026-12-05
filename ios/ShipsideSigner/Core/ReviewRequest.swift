import Foundation
import ShipsideVerify

/// What a `shipside://review` link or the manual form asks for. Every value is an untrusted
/// hint: it selects which ledger files to fetch, and the fetched bytes must then match it. None
/// of these values is ever displayed (the review screen shows only what it parsed itself).
struct ReviewRequest: Equatable {
    let ledger: URL
    let product: String
    let channel: String
    let sequence: UInt64
    let releaseId: String
    let pullRequest: UInt64?

    static let allowedKeys: Set<String> = ["ledger", "product", "channel", "sequence", "release", "pr"]

    /// Parses `shipside://review?ledger=…&product=…&channel=…&sequence=…&release=…[&pr=…]`.
    static func parse(url: URL) throws -> ReviewRequest {
        guard let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
              comps.scheme == "shipside", comps.host == "review",
              comps.path.isEmpty || comps.path == "/",
              comps.user == nil, comps.password == nil, comps.fragment == nil,
              let items = comps.queryItems
        else { throw AppError.link }
        var values: [String: String] = [:]
        for item in items {
            guard allowedKeys.contains(item.name), values[item.name] == nil, let v = item.value else { throw AppError.link }
            values[item.name] = v
        }
        guard let ledger = values["ledger"], let product = values["product"], let channel = values["channel"],
              let sequence = values["sequence"], let release = values["release"]
        else { throw AppError.link }
        return try make(ledger: ledger, product: product, channel: channel, sequence: sequence,
                        release: release, pullRequest: values["pr"])
    }

    /// Validates form or link values.
    static func make(ledger: String, product: String, channel: String, sequence: String, release: String,
                     pullRequest: String?) throws -> ReviewRequest {
        let ledgerURL = try validateLedger(ledger)
        guard ShipsideID.isValid(product), ShipsideID.isValid(channel) else { throw AppError.link }
        guard let seq = decimal(sequence), seq >= 1, seq <= ShipsideJSON.maxInteger else { throw AppError.link }
        guard release.utf8.count == 64, Hex.decode(release) != nil else { throw AppError.link }
        var pr: UInt64?
        if let p = pullRequest, !p.isEmpty {
            guard let n = decimal(p), n >= 1, p.utf8.count <= 9 else { throw AppError.link }
            pr = n
        }
        return ReviewRequest(ledger: ledgerURL, product: product, channel: channel, sequence: seq,
                             releaseId: release, pullRequest: pr)
    }

    static func validateLedger(_ s: String) throws -> URL {
        guard s.utf8.count <= 512, ShipsideJSON.isShipsideString(s),
              let c = URLComponents(string: s), c.scheme == "https",
              let host = c.host, !host.isEmpty, c.user == nil, c.password == nil,
              c.query == nil, c.fragment == nil,
              let url = c.url
        else { throw AppError.ledgerURL }
        return url
    }

    private static func decimal(_ s: String) -> UInt64? {
        guard !s.isEmpty, s.utf8.count <= 16, s.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
              s == "0" || !s.hasPrefix("0") else { return nil }
        return UInt64(s)
    }
}

/// A github.com repository parsed from a statement's `source.repository`.
struct GitHubRepository: Equatable {
    let owner: String
    let name: String

    init?(_ repository: String) {
        let prefix = "https://github.com/"
        guard repository.hasPrefix(prefix) else { return nil }
        let parts = repository.dropFirst(prefix.count).split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2 else { return nil }
        let owner = String(parts[0]), name = String(parts[1])
        func ok(_ s: String, extra: String) -> Bool {
            !s.isEmpty && s.count <= 100 && s != "." && s != ".." &&
                s.unicodeScalars.allSatisfy { CharacterSet.alphanumerics.contains($0) && $0.isASCII || extra.unicodeScalars.contains($0) }
        }
        guard ok(owner, extra: "-"), ok(name, extra: "-._"), !name.hasSuffix(".git") else { return nil }
        self.owner = owner
        self.name = name
    }

    var webBase: String { "https://github.com/\(owner)/\(name)" }

    func commitURL(_ commit: String) -> URL? { URL(string: "\(webBase)/commit/\(commit)") }
    func compareURL(_ base: String, _ head: String) -> URL? { URL(string: "\(webBase)/compare/\(base)...\(head)") }
    func pullRequestURL(_ number: UInt64?) -> URL? {
        URL(string: number.map { "\(webBase)/pull/\($0)" } ?? "\(webBase)/pulls")
    }
    func apiCompareURL(_ base: String, _ head: String) -> URL? {
        URL(string: "https://api.github.com/repos/\(owner)/\(name)/compare/\(base)...\(head)?per_page=1")
    }
}

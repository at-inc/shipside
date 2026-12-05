import Foundation
import ShipsideSignerCore
import ShipsideVerify

/// One HTTP GET. Implementations return the status and body; bodies are never displayed.
protocol HTTPFetching: Sendable {
    func get(_ url: URL, headers: [String: String]) async throws -> (status: Int, body: Data)
    func post(_ url: URL, json: Data, headers: [String: String]) async throws -> (status: Int, body: Data)
}

/// URLSession without cookies, caches or cross-host redirects; bodies limited to 8 MiB.
final class URLSessionFetcher: NSObject, HTTPFetching, URLSessionTaskDelegate, @unchecked Sendable {
    static let maxBytes = 8 << 20
    private lazy var session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.httpShouldSetCookies = false
        config.timeoutIntervalForRequest = 30
        return URLSession(configuration: config, delegate: self, delegateQueue: nil)
    }()

    func get(_ url: URL, headers: [String: String]) async throws -> (status: Int, body: Data) {
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        return try await send(req)
    }

    func post(_ url: URL, json: Data, headers: [String: String]) async throws -> (status: Int, body: Data) {
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.httpBody = json
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        return try await send(req)
    }

    private func send(_ req: URLRequest) async throws -> (status: Int, body: Data) {
        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await session.data(for: req)
        } catch {
            throw AppError.network
        }
        guard let http = response as? HTTPURLResponse else { throw AppError.network }
        guard data.count <= Self.maxBytes else { throw AppError.tooLarge }
        return (http.statusCode, data)
    }

    // Redirects are refused (the 3xx response is returned and treated as an error), so a
    // token sent to GitHub never follows a redirect elsewhere.
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest) async -> URLRequest? {
        nil
    }
}

/// Hosts that may receive the optional read-only GitHub token. The ledger URL comes from an
/// untrusted link, so the token is sent only to GitHub's own API and raw-content hosts.
enum GitHubHosts {
    static let tokenHosts: Set<String> = ["api.github.com", "raw.githubusercontent.com"]

    static func headers(for url: URL, token: String?) -> [String: String] {
        var h = ["Accept": url.host == "api.github.com" ? "application/vnd.github+json" : "*/*"]
        if let token, !token.isEmpty, let host = url.host, tokenHosts.contains(host), url.scheme == "https" {
            h["Authorization"] = "Bearer \(token)"
        }
        return h
    }
}

/// A ledger in a GitHub repository, addressed as `https://raw.githubusercontent.com/<owner>/<repo>/<ref>[/<dir>]`
/// (FORMAT §9). The ref is resolved once to a commit (`GET /repos/{o}/{r}/commits/{ref}`), so every
/// read and listing in one review sees the same snapshot. Directories are listed from that
/// commit's recursive tree (`GET /repos/{o}/{r}/git/trees/{commit}?recursive=1`); a truncated tree
/// is refused (`A_LEDGER_TRUNCATED`) instead of listing partially. Files are read from the raw URL at
/// the commit. Listing is required (every release directory is examined, without scan limits), so
/// other hosts are refused. Nothing read here is trusted: ShipsideSignerCore verifies every
/// envelope and bundle, and a listing that hides a logged release is caught by the log search.
/// A ledger source that can fetch its listing up front, so a refusal (for example a truncated
/// listing) is reported with its own code before the review starts.
protocol PreparedLedger: LedgerFetching {
    func prepare() async throws
}

struct GitHubLedger: PreparedLedger {
    let owner: String
    let repo: String
    let ref: String
    let prefix: [String]
    let fetcher: HTTPFetching
    let token: String?
    private let snapshot = Snapshot()

    /// The resolved commit and its directory index, fetched once per ledger value.
    actor Snapshot {
        var commit: String?
        var directories: [String: [String]]?

        func commit(_ load: () async throws -> String) async throws -> String {
            if let c = commit { return c }
            let c = try await load()
            commit = c
            return c
        }

        func directories(_ load: () async throws -> [String: [String]]) async throws -> [String: [String]] {
            if let d = directories { return d }
            let d = try await load()
            directories = d
            return d
        }
    }

    init?(base: URL, fetcher: HTTPFetching, token: String?) {
        guard base.scheme == "https", base.host == "raw.githubusercontent.com" else { return nil }
        let parts = base.path.split(separator: "/").map(String.init)
        guard parts.count >= 3, parts.allSatisfy(Self.isComponent) else { return nil }
        owner = parts[0]
        repo = parts[1]
        ref = parts[2]
        prefix = Array(parts.dropFirst(3))
        self.fetcher = fetcher
        self.token = token
    }

    /// `[A-Za-z0-9._-]+`, not `.` or `..`.
    static func isComponent(_ s: String) -> Bool {
        !s.isEmpty && s.count <= 255 && s != "." && s != ".." && s.utf8.allSatisfy {
            ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A) || $0 == 0x2E || $0 == 0x5F || $0 == 0x2D
        }
    }

    private func components(_ path: String) throws -> [String] {
        let c = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard c.allSatisfy(Self.isComponent) else { throw AppError.ledgerURL }
        return c
    }

    private func api(_ path: String) throws -> URL {
        guard let url = URL(string: "https://api.github.com/repos/\(owner)/\(repo)/" + path) else { throw AppError.ledgerURL }
        return url
    }

    private func apiGet(_ url: URL, accept: String? = nil) async throws -> Data {
        var headers = GitHubHosts.headers(for: url, token: token)
        headers["X-GitHub-Api-Version"] = "2022-11-28"
        if let accept { headers["Accept"] = accept }
        let (status, body) = try await fetcher.get(url, headers: headers)
        guard status == 200 else { throw status == 404 ? AppError.notFound : AppError.http }
        return body
    }

    /// The commit the ref points at, as 40 hex.
    func commit() async throws -> String {
        try await snapshot.commit {
            let body = try await apiGet(try api("commits/\(ref)"), accept: "application/vnd.github.sha")
            let sha = String(decoding: body, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            guard sha.utf8.count == 40, Hex.decode(sha) != nil else { throw AppError.http }
            return sha
        }
    }

    /// Directory path (relative to the ledger) to entry names, from the recursive tree.
    func directories() async throws -> [String: [String]] {
        let c = try await commit()
        return try await snapshot.directories {
            let body = try await apiGet(try api("git/trees/\(c)?recursive=1"))
            guard let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
                  let tree = obj["tree"] as? [[String: Any]] else { throw AppError.http }
            // GitHub truncates large trees; a partial listing must not be used.
            if obj["truncated"] as? Bool != false { throw AppError.ledgerTruncated }
            let base = prefix.joined(separator: "/")
            var dirs: [String: [String]] = [:]
            for entry in tree {
                guard let full = entry["path"] as? String else { continue }
                var rel = full
                if !base.isEmpty {
                    guard full.hasPrefix(base + "/") else { continue }
                    rel = String(full.dropFirst(base.count + 1))
                }
                let parts = rel.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
                guard parts.allSatisfy(Self.isComponent), let name = parts.last else { continue }
                dirs[parts.dropLast().joined(separator: "/"), default: []].append(name)
            }
            return dirs
        }
    }

    func prepare() async throws {
        _ = try await directories()
    }

    func read(_ path: String) async throws -> Data? {
        let c = try components(path)
        let commit = try await commit()
        guard let url = URL(string: "https://raw.githubusercontent.com/\(owner)/\(repo)/\(commit)/" + (prefix + c).joined(separator: "/")) else {
            throw AppError.ledgerURL
        }
        let (status, body) = try await fetcher.get(url, headers: GitHubHosts.headers(for: url, token: token))
        switch status {
        case 200: return body
        case 404: return nil
        default: throw AppError.http
        }
    }

    func list(_ path: String) async throws -> [String] {
        let c = try components(path)
        return try await directories()[c.joined(separator: "/")] ?? []
    }
}

import CryptoKit
import Foundation

/// A certificate authority (Fulcio or TSA) from a Sigstore trusted root: its chain, leaf
/// first and the root last, and the window in which it may have issued.
struct PinnedAuthority {
    let name: String
    let chain: [Certificate]
    let validFrom: Date
    let validUntil: Date?

    var root: Certificate { chain[chain.count - 1] }
    var intermediates: [Certificate] { Array(chain.dropLast()) }

    func covers(_ t: Date) -> Bool {
        t >= validFrom && (validUntil.map { t <= $0 } ?? true)
    }
}

/// A Rekor v1 transparency log key from a Sigstore trusted root.
struct PinnedLog {
    let baseURL: String
    let host: String
    let key: PublicKey
    /// SHA-256 of the SPKI DER; Rekor's log id and (first 4 bytes) the checkpoint key hint.
    let logID: [UInt8]
    let validFrom: Date
    let validUntil: Date?

    func covers(_ t: Date) -> Bool {
        t >= validFrom && (validUntil.map { t <= $0 } ?? true)
    }
}

/// Pinned Sigstore trust material (Fulcio CAs, Rekor log keys, TSA certificates), loaded from
/// the `trusted_root.json` documents bundled as resources (see this module's README).
public struct SigstoreTrust {
    /// The name used in a builder's `github.sigstore`: `"public-good"` or `"github"`.
    public let instance: String
    let fulcio: [PinnedAuthority]
    let logs: [PinnedLog]
    let timestampAuthorities: [PinnedAuthority]
    /// Problems found while loading the resource. Verification with a trust that failed to load
    /// fails with `P_TRUST`.
    let loadError: String?

    /// Sigstore's public-good instance (public repositories): Fulcio plus Rekor.
    public static let publicGood = SigstoreTrust.bundled(instance: "public-good", resource: "trusted_root_public_good")
    /// GitHub's Sigstore instance (private repositories): Fulcio plus RFC 3161 timestamps.
    public static let github = SigstoreTrust.bundled(instance: "github", resource: "trusted_root_github")

    /// Loads trust from a `trusted_root.json` document (media type
    /// `application/vnd.dev.sigstore.trustedroot+json;version=0.1`), for example a newer one
    /// fetched with `gh attestation trusted-root` and checked by the caller.
    public init(instance: String, trustedRootJSON: Data) throws {
        do {
            let parsed = try SigstoreTrust.parse(trustedRootJSON)
            self.instance = instance
            self.fulcio = parsed.0
            self.logs = parsed.1
            self.timestampAuthorities = parsed.2
            self.loadError = nil
        } catch {
            throw ProvenanceError(code: ProvenanceCode.trust, detail: "trusted root: \(error)")
        }
    }

    private init(instance: String, loadError: String) {
        self.instance = instance
        fulcio = []
        logs = []
        timestampAuthorities = []
        self.loadError = loadError
    }

    private static func bundled(instance: String, resource: String) -> SigstoreTrust {
        guard let url = Bundle.module.url(forResource: resource, withExtension: "json"),
              let data = try? Data(contentsOf: url) else {
            return SigstoreTrust(instance: instance, loadError: "missing resource \(resource).json")
        }
        do {
            return try SigstoreTrust(instance: instance, trustedRootJSON: data)
        } catch {
            return SigstoreTrust(instance: instance, loadError: "\(error)")
        }
    }

    private static func parse(_ data: Data) throws -> ([PinnedAuthority], [PinnedLog], [PinnedAuthority]) {
        let root = try LooseJSON.object(data)
        guard try root.str("mediaType") == "application/vnd.dev.sigstore.trustedroot+json;version=0.1" else {
            throw LooseJSONError("unsupported trusted root media type")
        }
        func authority(_ o: [String: Any]) throws -> PinnedAuthority {
            let certs = try o.obj("certChain").objs("certificates").map { try Certificate(der: $0.bytes("rawBytes")) }
            guard !certs.isEmpty else { throw LooseJSONError("empty chain") }
            let valid = try o.obj("validFor")
            let subject = (o["subject"] as? [String: Any])?["commonName"] as? String
            let uri = o["uri"] as? String
            return PinnedAuthority(
                name: uri ?? subject ?? "authority",
                chain: certs,
                validFrom: try rfc3339(valid.str("start")),
                validUntil: try (valid["end"] as? String).map(rfc3339)
            )
        }
        let cas = try ((root["certificateAuthorities"] as? [[String: Any]]) ?? []).map(authority)
        let tsas = try ((root["timestampAuthorities"] as? [[String: Any]]) ?? []).map(authority)
        var logs: [PinnedLog] = []
        for t in (root["tlogs"] as? [[String: Any]]) ?? [] {
            let pk = try t.obj("publicKey")
            let spki = try pk.bytes("rawBytes")
            // Only ECDSA keys of Rekor v1 logs are used; other logs (Rekor v2, Ed25519) are skipped.
            guard let key = try? PublicKey.fromSPKI(spki) else { continue }
            let base = try t.str("baseUrl")
            let valid = try pk.obj("validFor")
            let logID = Array(SHA256.hash(data: Data(spki)))
            guard try t.obj("logId").bytes("keyId") == logID else { throw LooseJSONError("log id is not the key hash") }
            logs.append(PinnedLog(
                baseURL: base,
                host: URL(string: base)?.host ?? base,
                key: key,
                logID: logID,
                validFrom: try rfc3339(valid.str("start")),
                validUntil: try (valid["end"] as? String).map(rfc3339)
            ))
        }
        return (cas, logs, tsas)
    }
}

func rfc3339(_ s: String) throws -> Date {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime]
    if let d = f.date(from: s) { return d }
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let d = f.date(from: s) { return d }
    throw LooseJSONError("bad timestamp")
}

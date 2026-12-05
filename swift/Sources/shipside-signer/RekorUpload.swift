import Foundation
import ShipsideSignerCore
import ShipsideVerify

/// Uploads a hashedrekord v0.0.1 entry for an envelope's signing digest and writes the FORMAT §4 `rekor` object.
func rekorUpload(_ argv: [String]) async throws -> Int32 {
    let a = try Args(argv, flags: [])
    try a.checkOnly(["payload", "payload-type", "sig", "key-object", "rekor", "trusted-root", "out"])
    let payload = try readFile(try a.require("payload"))
    let payloadType = try a.require("payload-type")
    guard payloadType == PayloadType.tuf || payloadType == PayloadType.release else {
        throw CLIError("--payload-type must be \(PayloadType.tuf) or \(PayloadType.release)")
    }
    _ = try ShipsideJSON.parsePayload(payload).get()
    let sigFile = try ShipsideJSON.parse(try readFile(try a.require("sig"))).get()
    guard case .string(let sigB64)? = sigFile["sig"], let der = Base64.decode(sigB64),
          ShipsideCrypto.parseDERSignature(der) != nil
    else { throw CLIError("--sig: not a {\"keyid\",\"sig\"} file with a DER signature") }
    let key = try KeyObject.parse(try ShipsideJSON.parse(try readFile(try a.require("key-object"))).get()).get()
    let digest = ShipsideCrypto.signingDigest(payloadType: payloadType, payload: payload)
    guard ShipsideCrypto.verify(derSignature: der, point: key.point, digest: digest) else {
        throw CLIError("the signature does not verify by the key over the signing digest; not uploading")
    }
    let base = (a.options["rekor"] ?? "https://rekor.sigstore.dev").trimmingCharacters(in: CharacterSet(charactersIn: "/"))
    guard base.hasPrefix("https://") else { throw CLIError("--rekor must be an https URL") }

    let body = ShipsideJSON.canonical(RekorProof.hashedRekordBody(digest: Array(digest), derSignature: der, point: key.point))
    var req = URLRequest(url: URL(string: "\(base)/api/v1/log/entries")!)
    req.httpMethod = "POST"
    req.setValue("application/json", forHTTPHeaderField: "Content-Type")
    req.setValue("application/json", forHTTPHeaderField: "Accept")
    req.httpBody = Data(body)
    let (data, resp) = try await URLSession.shared.data(for: req)
    let http = resp as? HTTPURLResponse
    var entryData = data
    switch http?.statusCode ?? 0 {
    case 201:
        break
    case 409:
        // Already logged: fetch the existing entry.
        guard let loc = http?.value(forHTTPHeaderField: "Location"), loc.hasPrefix("/api/v1/log/entries/") else {
            throw CLIError("Rekor says the entry exists but gives no location")
        }
        stderr("entry already in the log; fetching it")
        entryData = try await fetchEntry(URL(string: base + loc)!)
    default:
        throw CLIError("Rekor returned HTTP \(http?.statusCode ?? 0): \(safe(String(decoding: data.prefix(500), as: UTF8.self)))")
    }
    var proof = try proofObject(entryData)
    if proof == nil {
        // The upload response may lack the proof until the entry is integrated; fetch it by UUID.
        if let obj = try JSONSerialization.jsonObject(with: entryData) as? [String: Any], let uuid = obj.keys.first {
            entryData = try await fetchEntry(URL(string: "\(base)/api/v1/log/entries/\(uuid)")!)
            proof = try proofObject(entryData)
        }
    }
    guard let proof else { throw CLIError("Rekor's response carries no inclusion proof") }

    if let rootPath = a.options["trusted-root"] {
        let root = try parseTrustedRoot(try readFile(rootPath)).get()
        switch RekorProof.check(proof, digest: digest, countedPoints: [key.point], logs: root.logs) {
        case .success: stderr("proof verifies against the trusted root's logs")
        case .failure(let e): throw CLIError("the proof Rekor returned does not verify: \(e.rawValue)")
        }
    } else {
        stderr("note: give --trusted-root to check the proof against the root's logs")
    }
    let out = ShipsideJSON.canonical(proof) + [0x0A]
    if let path = a.options["out"] {
        try SafeWrite.write(out, to: path, ledgerRoot: nil, forbidden: [SignerHome.default.directory])
        stderr("wrote \(path)")
    } else {
        FileHandle.standardOutput.write(Data(out))
    }
    return 0
}

func fetchEntry(_ url: URL) async throws -> Data {
    var req = URLRequest(url: url)
    req.setValue("application/json", forHTTPHeaderField: "Accept")
    let (data, resp) = try await URLSession.shared.data(for: req)
    guard (resp as? HTTPURLResponse)?.statusCode == 200 else { throw CLIError("cannot fetch \(url)") }
    return data
}

/// Builds the FORMAT §4 `rekor` object from a Rekor v1 entry response (`{uuid: {body, logIndex, verification}}`).
func proofObject(_ data: Data) throws -> JSONValue? {
    guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any], obj.count == 1,
          let entry = obj.values.first as? [String: Any],
          let body = entry["body"] as? String,
          let logIndex = (entry["logIndex"] as? NSNumber)?.uint64Value
    else { throw CLIError("unexpected Rekor response") }
    guard let verification = entry["verification"] as? [String: Any],
          let ip = verification["inclusionProof"] as? [String: Any],
          let leafIndex = (ip["logIndex"] as? NSNumber)?.uint64Value,
          let treeSize = (ip["treeSize"] as? NSNumber)?.uint64Value,
          let rootHash = ip["rootHash"] as? String,
          let hashes = ip["hashes"] as? [String],
          let checkpoint = ip["checkpoint"] as? String
    else { return nil }
    guard Base64.decode(body) != nil, Hex.decode(rootHash, count: 32) != nil,
          hashes.allSatisfy({ Hex.decode($0, count: 32) != nil })
    else { throw CLIError("Rekor's proof is malformed") }
    return .object([
        "logIndex": .integer(logIndex),
        "leafIndex": .integer(leafIndex),
        "treeSize": .integer(treeSize),
        "rootHash": .string(rootHash),
        "hashes": .array(hashes.map { .string($0) }),
        "body": .string(body),
        "checkpoint": .string(Base64.encode(Array(checkpoint.utf8))),
    ])
}

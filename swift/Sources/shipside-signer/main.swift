import Foundation
import ShipsideSignerCore
import ShipsideSigning
import ShipsideVerify

let usage = """
shipside-signer: review and sign Shipside releases and metadata with hardware keys.

  config --channel C [--root FILE [--replace] [--dev-or-staging]] [--genesis FILE] [--log ORIGIN=URL]
                                                  pin the channel's root (from the ceremony record), set log endpoints
  keygen --label NAME [--dev]
  pubkey (--label NAME | --yubikey)
  review --ledger DIR --product P --channel C --sequence N
         [--release ID] [--first-release] [--rebuild] [--github-token-env VAR] [--offline]
         [--log-url URL | --devlog DIR]            (dev/staging channels only)
         [--rebuild-output FILE]                   (outputs of shipside-signer rebuild, run elsewhere)
         [--trusted-root FILE]                     (dev/staging channels only)
  sign   (same as review) (--label NAME | --yubikey) [--out FILE]
  sign-metadata --ledger DIR --channel C --kind root|targets --version N (--label NAME | --yubikey)
         [--out FILE] [--trusted-root FILE] [--log-url URL | --devlog DIR]   (overrides: dev/staging only)
  rebuild --source-url URL --commit SHA --product P --channel C --sequence N --version V
         --policy-from TARGETS_PAYLOAD --out FILE   (on a separate machine with no signer material)
  attest --yubikey --out DIR                        write slot 9c attest.pem and intermediate.pem
  rekor-upload --payload FILE --payload-type T --sig FILE --key-object FILE
         [--rekor URL] [--trusted-root FILE] [--out FILE]
  selftest (--label NAME | --yubikey)               sign a fixed test statement and verify it
  verify --bundle FILE --trusted-root FILE --product P --channel C [--now N]
         [--root-version N --targets-version N --floor N]
"""

func run() async -> Int32 {
    // The signer's keys, pinned roots and state live in the user's own home; nothing in the
    // environment may relocate them (a pasted command could otherwise plant them).
    for v in relocatingEnvironmentVariables where ProcessInfo.processInfo.environment[v] != nil {
        stderr("refusing to run: \(v) is set; it would relocate the signer's home directory")
        return 2
    }
    let argv = Array(CommandLine.arguments.dropFirst())
    guard let cmd = argv.first else {
        stderr(usage)
        return 2
    }
    let rest = Array(argv.dropFirst())
    do {
        switch cmd {
        case "config": return try config(rest)
        case "keygen": return try keygen(rest)
        case "pubkey": return try await pubkey(rest)
        case "review": return try await reviewCommand(rest, sign: false)
        case "sign": return try await reviewCommand(rest, sign: true)
        case "sign-metadata": return try await signMetadata(rest)
        case "rekor-upload": return try await rekorUpload(rest)
        case "verify": return try verifyCommand(rest)
        case "rebuild": return try rebuildCommand(rest)
        case "attest": return try await attestCommand(rest)
        case "selftest": return try await selftest(rest)
        case "help", "--help", "-h":
            print(usage)
            return 0
        default:
            stderr("unknown command \(cmd)\n\n\(usage)")
            return 2
        }
    } catch {
        stderr("error: \(error)")
        return 1
    }
}

// MARK: config

func config(_ argv: [String]) throws -> Int32 {
    let a = try Args(argv, flags: ["replace", "dev-or-staging"])
    try a.checkOnly(["channel", "root", "replace", "dev-or-staging", "log", "genesis"])
    let channel = try a.require("channel")
    let home = SignerHome.default
    // Root version 1's payload from the ceremony record, confirmed interactively (FORMAT §7.3 step 2.5, History).
    var genesis: [UInt8]?
    if let g = a.options["genesis"] {
        let bytes = try readFile(g)
        guard case .success(let r) = parseTrustedRoot(bytes), r.version == 1 else { throw CLIError("--genesis must be root version 1's payload") }
        try requireInteractive("recording the genesis root")
        let digest = Hex.encode(ShipsideCrypto.sha256(bytes))
        stderr("Genesis root (version 1) for channel \(channel): sha256 \(digest). Compare it with the ceremony record.")
        guard try readTTY(prompt: "Type the first 8 hex characters of the genesis root's sha256: ", echo: true) == String(digest.prefix(8)) else {
            throw CLIError("confirmation does not match; nothing recorded")
        }
        genesis = bytes
    }
    if let rootPath = a.options["root"] {
        let payload = try readFile(rootPath)
        let digest = Hex.encode(ShipsideCrypto.sha256(payload))
        if try home.pinnedRoot(channel: channel) == nil {
            // The first pin of a channel is the enrollment: interactive, against the ceremony record.
            try requireInteractive("pinning the first root of channel \(channel)")
            if case .success(let r) = parseTrustedRoot(payload) { for l in MetadataDiff.show(root: r) { stderr("  " + l) } }
            stderr("Pinning root for channel \(channel); sha256 \(digest). Compare it with the ceremony record.")
            guard try readTTY(prompt: "Type the channel name: ", echo: true) == channel,
                  try readTTY(prompt: "Type the first 8 hex characters of the root's sha256: ", echo: true) == String(digest.prefix(8))
            else { throw CLIError("confirmation does not match; nothing pinned") }
        }
        if a.flags.contains("replace"), let existing = try home.pinnedRoot(channel: channel), existing != payload {
            try requireInteractive("replacing the pinned root")
            stderr("WARNING: this REPLACES the pinned root of channel \(channel). Every later review trusts only the new root.")
            stderr("  current pinned root sha256 \(Hex.encode(ShipsideCrypto.sha256(existing)))")
            stderr("  new root sha256             \(digest)  (compare with the ceremony record)")
            guard try readTTY(prompt: "Type the first 8 hex characters of the new root's sha256 to replace it: ", echo: true) == String(digest.prefix(8)) else {
                throw CLIError("confirmation does not match; the pinned root is unchanged")
            }
        }
        if a.flags.contains("dev-or-staging"), !(try home.config(channel: channel).devOrStaging) {
            try requireInteractive("marking a channel dev or staging")
            stderr("Marking channel \(channel) as DEV or STAGING allows --trusted-root, --log-url and --devlog for it.")
            stderr("Its keys must never be production keys (DESIGN D9); the signer refuses keys of any non-dev pinned root there.")
            guard try readTTY(prompt: "Type the channel name to confirm: ", echo: true) == channel else {
                throw CLIError("confirmation does not match; the channel is unchanged")
            }
        }
        let root = try home.pinRoot(channel: channel, payload: payload, replace: a.flags.contains("replace"),
                                    devOrStaging: a.flags.contains("dev-or-staging"), genesis: genesis)
        print("pinned root for channel \(channel)\(a.flags.contains("dev-or-staging") ? " (dev/staging: command-line overrides allowed)" : ""): \(home.pinnedRootPath(channel: channel))")
        print("  sha256 of the payload \(Hex.encode(ShipsideCrypto.sha256(payload))) (compare with the ceremony record)")
        for l in MetadataDiff.show(root: root) { print("  " + l) }
    } else if a.flags.contains("replace") || a.flags.contains("dev-or-staging") {
        throw CLIError("--replace and --dev-or-staging go with --root")
    } else if let genesis {
        try home.setGenesis(channel: channel, genesis: genesis)
        print("recorded the genesis root for channel \(channel)")
    }
    if let log = a.options["log"] {
        guard let eq = log.firstIndex(of: "=") else { throw CLIError("--log takes ORIGIN=URL") }
        let origin = String(log[..<eq])
        let url = String(log[log.index(after: eq)...])
        if !(try home.config(channel: channel).devOrStaging) {
            // A production log endpoint is set only interactively, never from a pasted command.
            try requireInteractive("setting a log endpoint for channel \(channel)")
            guard let pinned = try home.pinnedRoot(channel: channel), case .success(let root) = parseTrustedRoot(pinned) else {
                throw CLIError("pin the channel's root first")
            }
            let known = root.logs.map { LogEndpointKey(origin: $0.origin, point: $0.point) } + (try home.state(channel: channel).rootLogs)
            guard let l = known.first(where: { $0.origin == origin }) else {
                throw CLIError("no verified root of channel \(channel) lists a log with origin \"\(safe(origin))\"")
            }
            guard let host = URL(string: url)?.host, !host.isEmpty else { throw CLIError("the URL has no host") }
            stderr("Log endpoint for channel \(channel):")
            stderr("  origin \(l.origin)")
            stderr("  key    \(Hex.encode(l.point))")
            stderr("  URL    \(safe(url))")
            guard try readTTY(prompt: "Retype the URL's host to confirm: ", echo: true) == host else {
                throw CLIError("confirmation does not match; the endpoint is unchanged")
            }
        }
        try home.setLog(channel: channel, origin: origin, url: url)
    }
    let cfg = try home.config(channel: channel)
    for l in cfg.logs { print("  log endpoint \(l.origin) (key \(Hex.encode(l.point.prefix(9)))…) -> \(l.url)") }
    if let pinned = try home.pinnedRoot(channel: channel), case .success(let root) = parseTrustedRoot(pinned) {
        for log in root.logs where cfg.endpoint(for: log) == nil {
            print("  WARNING: no endpoint for log \(log.origin); add one with --log '\(log.origin)=<url>'")
        }
    }
    return 0
}

/// Refuses unless stdin and the controlling terminal are interactive.
func requireInteractive(_ what: String) throws {
    guard isatty(STDIN_FILENO) == 1, FileManager.default.isReadableFile(atPath: "/dev/tty") else {
        throw CLIError("\(what) needs an interactive terminal; refusing (stdin is not a TTY)")
    }
}

/// Channels have separate keys (FORMAT §8.1 channel binding, DESIGN D9): a key that appears in the
/// pinned root or any verified root of another channel is refused.
func refuseSharedKey(_ signer: ShipsideSigner, channel: String) throws {
    if try SignerHome.default.rootPoints(otherThan: channel).contains(signer.publicPoint) {
        throw CLIError("refusing: this key (\(signer.keyId)) appears in a root of another channel; keys must not be shared across channels (signing for \(channel))")
    }
}

/// Command-line overrides (`--trusted-root`, `--log-url`, `--devlog`) are allowed only for channels
/// configured as dev or staging (FORMAT §8.1).
func checkOverrides(_ a: Args, channel: String) throws -> Bool {
    let used = ["trusted-root", "log-url", "devlog"].filter { a.options[$0] != nil }
    guard !used.isEmpty else { return false }
    guard try SignerHome.default.config(channel: channel).devOrStaging else {
        throw CLIError("\(used.map { "--" + $0 }.joined(separator: ", ")) only for dev or staging channels; channel \(channel) is not configured as one (shipside-signer config --channel \(channel) --root FILE --dev-or-staging)")
    }
    stderr("WARNING: overrides for dev/staging channel \(channel): \(used.map { "--" + $0 }.joined(separator: ", "))")
    return true
}

/// The root trust starts from: the pinned root of the channel, or `--trusted-root` (dev/staging only).
func trustedRoot(_ a: Args, channel: String) throws -> [UInt8] {
    if let path = a.options["trusted-root"] { return try readFile(path) }
    guard let pinned = try SignerHome.default.pinnedRoot(channel: channel) else {
        throw CLIError("no pinned root for channel \(channel); run: shipside-signer config --channel \(channel) --root <root payload from the ceremony record>")
    }
    return pinned
}

/// The genesis digest anchoring the ledger's chain from v1 to the pinned root. Configs without one
/// (made before it was recorded) refuse with a fixed message for pins above v1.
func genesisDigest(_ a: Args, channel: String, root: [UInt8]) throws -> String? {
    if a.options["trusted-root"] != nil {  // dev/staging override
        if case .success(let r) = parseTrustedRoot(root), r.version == 1 { return Hex.encode(ShipsideCrypto.sha256(root)) }
        return try? SignerHome.default.config(channel: channel).genesisSHA256
    }
    return try SignerHome.default.genesis(channel: channel)
}

func logSource(_ a: Args, channel: String) throws -> LogSource {
    switch (a.options["log-url"], a.options["devlog"]) {
    case (nil, nil): return .configured(try SignerHome.default.config(channel: channel))
    case (let u?, nil):
        guard u.hasPrefix("https://") || u.hasPrefix("http://127.0.0.1") || u.hasPrefix("http://localhost") else {
            throw CLIError("--log-url must be https, or http on 127.0.0.1 / localhost")
        }
        return .fetchers([RekorLog(baseURL: u)])
    case (nil, let d?):
        return .fetchers([DevlogDirectory(directory: d)])
    default: throw CLIError("give at most one of --log-url and --devlog")
    }
}

// MARK: keygen, pubkey

func keygen(_ argv: [String]) throws -> Int32 {
    let a = try Args(argv, flags: ["dev"])
    try a.checkOnly(["label", "dev"])
    let label = try a.require("label")
    let dev = a.flags.contains("dev")
    let signer = try SecureEnclaveSigner.create(label: label, dev: dev, store: .defaultStore)
    stderr("created Secure Enclave key \(label)\(dev ? " (dev: no user presence required)" : " (user presence required for every signature)")")
    stderr("handle: \(SecureEnclaveKeyStore.defaultStore.handlePath(label: label)) (an encrypted handle usable only by this Mac's Secure Enclave)")
    print(keyObjectLine(signer))
    print(signer.keyId)
    printHolders(signer)
    return 0
}

func pubkey(_ argv: [String]) async throws -> Int32 {
    let a = try Args(argv, flags: ["yubikey"])
    try a.checkOnly(["label", "yubikey"])
    let signer = try await openSigner(a)
    print(keyObjectLine(signer))
    print(signer.keyId)
    printHolders(signer)
    return 0
}

// MARK: review, sign

func reviewCommand(_ argv: [String], sign: Bool) async throws -> Int32 {
    let a = try Args(argv, flags: ["offline", "rebuild", "yubikey", "first-release"])
    try a.checkOnly(Set(["ledger", "product", "channel", "sequence", "trusted-root", "release", "github-token-env",
                         "offline", "rebuild", "first-release", "log-url", "devlog", "rebuild-output"]).union(sign ? ["label", "yubikey", "out"] : []))
    let product = try a.require("product")
    let channel = try a.require("channel")
    guard ShipsideID.isValid(product), ShipsideID.isValid(channel) else {
        throw CLIError("--product and --channel must be Shipside ids")
    }
    var ledger = Ledger(try a.require("ledger"))
    let sequence = try a.requireUInt("sequence")
    let override = try checkOverrides(a, channel: channel)
    let root = try trustedRoot(a, channel: channel)
    ledger.genesisSHA256 = try genesisDigest(a, channel: channel, root: root)
    let home = SignerHome.default
    let state = try home.state(channel: channel)
    var token: String?
    if let envName = a.options["github-token-env"] {
        guard let t = ProcessInfo.processInfo.environment[envName], !t.isEmpty else {
            throw CLIError("--github-token-env \(envName): the variable is not set")
        }
        token = t
    }
    let req = ReleaseReviewRequest(ledger: ledger, product: product, channel: channel, sequence: sequence,
                                   trustedRoot: root, usingOverride: override, state: state,
                                   expectedReleaseId: a.options["release"], firstRelease: a.flags.contains("first-release"),
                                   rebuildRequested: a.flags.contains("rebuild"), offline: a.flags.contains("offline"),
                                   logSource: try logSource(a, channel: channel),
                                   rebuildOutput: try a.options["rebuild-output"].map { (try readFile($0), $0) },
                                   inProcessRebuildAllowed: try SignerHome.default.config(channel: channel).devOrStaging)
    var review = await reviewRelease(req, services: .live(githubToken: token))
    print(review.render())
    guard review.passed else {
        for c in ["E_STALE", "E_UNEXPLAINED", "E_MISPLACED", "E_STATE_MISMATCH"] where review.codes.contains(c) { print(c) }
        stderr(sign ? "refusing to sign" : "review failed")
        return 1
    }

    // The human confirms the summary; only then does a rebuild run, and then the signature.
    let prefix = String(review.releaseId.prefix(8))
    let what = review.rebuild != nil ? (sign ? "rebuild and then sign" : "run the rebuild for") : "sign"
    if sign || review.rebuild != nil {
        let typed = try readTTY(prompt: "\nTo \(what) release \(review.releaseId), type its first 8 hex characters: ", echo: true)
        guard typed == prefix else {
            stderr("confirmation does not match; stopped")
            return 1
        }
    }
    if review.rebuild != nil {
        stderr("--- rebuild output ---")
        let ok = runPlannedRebuild(&review)
        stderr("--- end of rebuild output ---")
        print(review.render())
        guard ok, review.passed else {
            stderr(sign ? "refusing to sign" : "rebuild failed")
            return 1
        }
    }
    if !override {
        try home.save(review.updatedState(state), channel: channel)
    }
    guard sign else { return 0 }

    let signer = try await openSigner(a)
    try refuseSharedKey(signer, channel: channel)
    guard let trust = review.trust, let statement = review.statement,
          let d = trust.targets.delegation(for: statement.product),
          let keyId = d.role.keyids.first(where: { trust.targets.delegationKeys[$0]?.point == signer.publicPoint })
    else {
        stderr("refusing to sign: this key (\(signer.keyId)) is not in the delegated role for \(product) in the current targets")
        return 1
    }
    if let line = holderDescription(root: trust.root, point: signer.publicPoint) { stderr(line) }
    if signer.hardware == "yubikey-piv" { stderr("touch the YubiKey when it blinks") }
    let der = try await signer.signChecked(digest: review.digest)
    let out = a.options["out"] ?? ledgerPath(ledger, 
        "\(ledger.releaseDir(product: product, channel: channel, sequence: sequence))/sigs/\(keyId).json")
    try writeSignature(out, signatureFile(keyId: keyId, der: der), ledger: ledger)
    stderr("wrote \(out)")
    print("shipside-sig/v1 \(review.releaseId) \(keyId) \(Base64.encode(der))")
    return 0
}

// MARK: sign-metadata

func signMetadata(_ argv: [String]) async throws -> Int32 {
    let a = try Args(argv, flags: ["yubikey"])
    try a.checkOnly(["ledger", "kind", "version", "label", "yubikey", "out", "trusted-root", "channel", "log-url", "devlog"])
    var ledger = Ledger(try a.require("ledger"))
    let kind = try a.require("kind")
    guard kind == "root" || kind == "targets" else { throw CLIError("--kind must be root or targets") }
    let version = try a.requireUInt("version")
    let channel = try a.require("channel")
    guard ShipsideID.isValid(channel) else { throw CLIError("--channel must be a Shipside id") }
    let override = try checkOverrides(a, channel: channel)
    let root = try trustedRoot(a, channel: channel)
    ledger.genesisSHA256 = try genesisDigest(a, channel: channel, root: root)
    let home = SignerHome.default
    let state = try home.state(channel: channel)
    var mreq = MetadataReviewRequest(ledger: ledger, kind: kind, version: version, trustedRoot: root,
                                     usingOverride: override, state: state, channel: channel,
                                     logSource: try logSource(a, channel: channel))
    mreq.devChannel = try home.config(channel: channel).devOrStaging
    mreq.yubicoTrust = try YubicoPIVRootCA.trust()
    let review = await reviewMetadata(mreq, now: nowSeconds())
    print("\(kind) v\(version), signing digest \(review.digestHex) (channel \(channel))")
    print(review.render())
    guard review.passed else {
        stderr("refusing to sign")
        return 1
    }
    let signer = try await openSigner(a)
    try refuseSharedKey(signer, channel: channel)
    guard let (keyId, pop) = review.signingKeyId(for: signer.publicPoint) else {
        stderr("refusing to sign: this key (\(signer.keyId)) is not in \(review.requiredRoleName), whose threshold this signature is meant to meet, nor a key this root adds")
        return 1
    }
    if pop { stderr("this signature is the proof of possession of your new key \(keyId) (FORMAT §7.3 step 2.5)") }
    if kind == "root" {
        // Your signature is your holder's consent to the keys this root adds to it (FORMAT §8.3 item 4).
        let gains = review.ownHolderGains(point: signer.publicPoint)
        if !gains.isEmpty {
            try requireInteractive("consenting to new keys for your holder")
            stderr("")
            stderr("WARNING: this root adds key(s) to YOUR holder. Your signature is your consent to them.")
            stderr("Sign only if you hold each new key yourself. Compare with `shipside-signer pubkey` on the new device.")
            for k in gains {
                guard try readTTY(prompt: "Type the first 8 characters of new key \(k.prefix(4))… as shown on the new device: ", echo: true) == String(k.prefix(8)) else {
                    stderr("confirmation does not match; not signed")
                    return 1
                }
            }
        }
        // Secure Enclave keys of other holders: confirmed on a ceremony call (no third-party attestation exists).
        for se in review.secureEnclaveKeys where !gains.contains(se.keyId) && se.keyId != keyId {
            try requireInteractive("confirming a Secure Enclave key")
            stderr("Secure Enclave key \(se.keyId) for holder \(se.holder): it has no attestation. Confirm it on a ceremony call with its holder,")
            stderr("who reads the key id from `shipside-signer pubkey` on their Mac.")
            guard try readTTY(prompt: "Type the first 8 characters of the key id as read out on the call: ", echo: true) == String(se.keyId.prefix(8)) else {
                stderr("confirmation does not match; not signed")
                return 1
            }
        }
    }
    if let line = (review.newRoot.flatMap { holderDescription(root: $0, point: signer.publicPoint) })
        ?? (try? parseTrustedRoot(root).get()).flatMap({ holderDescription(root: $0, point: signer.publicPoint) }) {
        stderr(line)
    }
    let typed = try readTTY(prompt: "\nTo sign \(kind) v\(version) (\(review.digestHex)), type the first 8 hex characters: ", echo: true)
    guard typed == String(review.digestHex.prefix(8)) else {
        stderr("confirmation does not match; not signed")
        return 1
    }
    if signer.hardware == "yubikey-piv" { stderr("touch the YubiKey when it blinks") }
    let der = try await signer.signChecked(digest: review.digest)
    // Record the verified versions and, for a root, the signed version as a floor every later chain must reach.
    if !override { try home.save(review.updatedState(state), channel: channel) }
    let out = a.options["out"] ?? ledgerPath(ledger, "trust/\(kind)/sigs/\(version)/\(keyId).json")
    try writeSignature(out, signatureFile(keyId: keyId, der: der), ledger: ledger)
    stderr("wrote \(out)")
    print("shipside-sig/v1 \(review.digestHex) \(keyId) \(Base64.encode(der))")
    return 0
}

// MARK: holders, attestation

/// Prints the holder of the key in every pinned root that registers it.
func printHolders(_ signer: ShipsideSigner) {
    let dir = SignerHome.default.directory.appendingPathComponent("channels")
    for ch in ((try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []).sorted() where ShipsideID.isValid(ch) {
        guard let p = try? SignerHome.default.pinnedRoot(channel: ch), case .success(let root) = parseTrustedRoot(p),
              let line = holderDescription(root: root, point: signer.publicPoint) else { continue }
        print("channel \(ch) pinned root v\(root.version): \(line)")
    }
}

/// Reads the slot 9c attestation and the f9 intermediate certificate from the YubiKey (FORMAT §8.3 item 5).
func attestCommand(_ argv: [String]) async throws -> Int32 {
    #if os(macOS)
    let a = try Args(argv, flags: ["yubikey"])
    try a.checkOnly(["yubikey", "out"])
    guard a.flags.contains("yubikey") else { throw CLIError("attest needs --yubikey") }
    let out = URL(fileURLWithPath: try a.require("out"), isDirectory: true)
    let yk = try await YubiKeyPIVSigner.connect(pinProvider: { throw CLIError("no PIN needed to attest") })
    let (attest, inter) = try await yk.attestation()
    let forbidden = [SignerHome.default.directory]
    try SafeWrite.write(Array(PEM.encode(attest, label: "CERTIFICATE").utf8), to: out.appendingPathComponent("attest.pem").path,
                        ledgerRoot: nil, forbidden: forbidden)
    try SafeWrite.write(Array(PEM.encode(inter, label: "CERTIFICATE").utf8), to: out.appendingPathComponent("intermediate.pem").path,
                        ledgerRoot: nil, forbidden: forbidden)
    print(keyObjectLine(yk))
    print(yk.keyId)
    stderr("wrote \(out.path)/attest.pem and intermediate.pem; commit them to the ledger as trust/enrolment/\(yk.keyId)/")
    return 0
    #else
    throw CLIError("attest runs on macOS only")
    #endif
}

// MARK: rebuild (on a separate machine)

/// Rebuilds a release from a fresh clone with the product policy of a targets payload and writes the
/// outputs file that `sign --rebuild-output` compares (FORMAT §8.2). Meant for a separate machine or
/// disposable VM holding no signer material; it never reads or writes the signer's home.
func rebuildCommand(_ argv: [String]) throws -> Int32 {
    #if os(macOS)
    let a = try Args(argv, flags: [])
    try a.checkOnly(["source-url", "commit", "product", "channel", "sequence", "version", "policy-from", "out"])
    let url = try a.require("source-url")
    let commit = try a.require("commit")
    let product = try a.require("product")
    let channel = try a.require("channel")
    let sequence = try a.requireUInt("sequence")
    let version = try a.require("version")
    guard ShipsideID.isValid(product), ShipsideID.isValid(channel), Hex.decode(commit, count: 20) != nil,
          (1...64).contains(version.utf8.count), ShipsideJSON.isShipsideString(version), ShipsideJSON.isShipsideString(url)
    else { throw CLIError("invalid --product, --channel, --commit or --version") }
    let targets = try TargetsMetadata.parse(try ShipsideJSON.parsePayload(try readFile(try a.require("policy-from"))).get()).get()
    guard case .success(let found) = RebuildPolicy.from(targets: targets, product: product), let policy = found else {
        throw CLIError("the targets payload defines no (valid) rebuild policy for \(product)")
    }
    let work = FileManager.default.temporaryDirectory.appendingPathComponent("shipside-rebuild-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: work) }
    let dir = work.appendingPathComponent("src")
    try Rebuild.freshClone(url: url, commit: commit, into: dir)
    let env = policy.environment(product: product, channel: channel, sequence: sequence, version: version,
                                 inherited: ProcessInfo.processInfo.environment)
    stderr("--- rebuild output ---")
    try Rebuild.run(policy: policy, dir: dir, environment: env, searchPath: ProcessInfo.processInfo.environment["PATH"])
    stderr("--- end of rebuild output ---")
    let out = RebuildOutput(product: product, channel: channel, sequence: sequence, version: version, repository: url,
                            commit: commit, policyDigest: policy.digest, values: try Rebuild.collect(policy: policy, dir: dir))
    let path = try a.require("out")
    try SafeWrite.write(out.bytes, to: path, ledgerRoot: nil, forbidden: [SignerHome.default.directory])
    stderr("wrote \(path)")
    print(ShipsideJSON.canonicalString(out.json))
    return 0
    #else
    throw CLIError("rebuild runs on macOS only")
    #endif
}

/// Writes a signature file without following links, refusing links in the ledger and the signer's home.
func writeSignature(_ path: String, _ bytes: [UInt8], ledger: Ledger) throws {
    try SafeWrite.write(bytes, to: path, ledgerRoot: ledger.label,
                        forbidden: [SignerHome.default.directory, SecureEnclaveKeyStore.defaultStore.directory])
}

// MARK: selftest

/// Signs the signing digest of a fixed test statement (product `selftest`, never delegated) with
/// the key and verifies the signature with ShipsideVerify's primitives.
func selftest(_ argv: [String]) async throws -> Int32 {
    let a = try Args(argv, flags: ["yubikey"])
    try a.checkOnly(["label", "yubikey"])
    let signer = try await openSigner(a)
    let statement: JSONValue = .object([
        "_type": .string("shipside/release/v1"), "product": .string("selftest"), "channel": .string("selftest"),
        "version": .string("0.0.0"), "sequence": .integer(1), "floor": .integer(0),
        "artifacts": .array([.object(["name": .string("selftest.bin"), "sha256": .string(Hex.encode(ShipsideCrypto.sha256([UInt8]()))), "size": .integer(0)])]),
        "source": .object(["repository": .string("https://example.invalid/selftest"), "commit": .string(String(repeating: "0", count: 40)),
                           "previousCommit": .string(""), "ref": .string("")]),
        "builder": .object(["id": .string("selftest"), "provenance": .array([])]),
        "predecessors": .array([]), "custom": .object([:]),
    ])
    let payload = ShipsideJSON.canonical(statement)
    let stmt = try ReleaseStatement.parse(try ShipsideJSON.parsePayload(payload).get()).get()
    let digest = ShipsideCrypto.signingDigest(payloadType: PayloadType.release, payload: payload)
    print("key id          \(signer.keyId)")
    print("key object      \(keyObjectLine(signer))")
    print("statement       \(stmt.product)/\(stmt.channel) sequence \(stmt.sequence)")
    print("signing digest  \(Hex.encode(Array(digest)))")
    let der = try await signer.sign(digest: Array(digest))
    print("signature (DER) \(Base64.encode(der))")
    let strict = ShipsideCrypto.parseDERSignature(der) != nil
    let verifies = ShipsideCrypto.verify(derSignature: der, point: signer.publicPoint, digest: digest)
    let keys = [signer.keyId: signer.keyObject]
    let counted = Threshold.countedPoints(signatures: [EnvelopeSignature(keyid: signer.keyId, sig: Base64.encode(der))],
                                          role: Role(keyids: [signer.keyId], threshold: 1), keys: keys, digest: digest)
    var tampered = Array(digest)
    tampered[0] ^= 1
    let rejectsOther = !ShipsideCrypto.verify(derSignature: der, point: signer.publicPoint,
                                              digest: RawSHA256Digest(tampered)!)
    print("strict DER      \(strict)")
    print("verifies        \(verifies)")
    print("threshold 1/1   \(Threshold.isMet(counted, role: Role(keyids: [signer.keyId], threshold: 1)))")
    print("rejects other   \(rejectsOther)")
    let ok = strict && verifies && Threshold.isMet(counted, role: Role(keyids: [signer.keyId], threshold: 1)) && rejectsOther
    print(ok ? "SELFTEST OK" : "SELFTEST FAILED")
    return ok ? 0 : 1
}

// MARK: verify

func verifyCommand(_ argv: [String]) throws -> Int32 {
    let a = try Args(argv, flags: [])
    try a.checkOnly(["bundle", "trusted-root", "product", "channel", "now", "root-version", "targets-version", "floor"])
    let bundle = try readFile(try a.require("bundle"))
    let root = try readFile(try a.require("trusted-root"))
    let state = ShipsideState(rootVersion: try a.uint("root-version") ?? 0,
                              targetsVersion: try a.uint("targets-version") ?? 0,
                              floor: try a.uint("floor") ?? 0)
    let inputs = VerifyInputs(trustedRoot: Data(root), state: state, now: try a.uint("now") ?? nowSeconds(),
                              product: try a.require("product"), channel: try a.require("channel"))
    switch verifyBundle(Data(bundle), inputs) {
    case .success(let v):
        let out: JSONValue = .object([
            "ok": .bool(true),
            "releaseId": .string(v.releaseIdHex),
            "sequence": .integer(v.statement.sequence),
            "newState": .object([
                "rootVersion": .integer(v.newState.rootVersion),
                "targetsVersion": .integer(v.newState.targetsVersion),
                "floor": .integer(v.newState.floor),
            ]),
        ])
        print(verifyLine(out))
        return 0
    case .failure(let e):
        print(verifyLine(.object(["ok": .bool(false), "error": .string(e.rawValue)])))
        return 1
    }
}

/// The CLI output keeps the member order of the other verifiers' CLIs: ok first.
func verifyLine(_ v: JSONValue) -> String {
    guard case .object(let m) = v else { return ShipsideJSON.canonicalString(v) }
    let order = ["ok", "error", "releaseId", "sequence", "newState"]
    var parts: [String] = []
    for k in order {
        guard let x = m[k] else { continue }
        if k == "newState", case .object(let s) = x {
            let inner = ["rootVersion", "targetsVersion", "floor"].compactMap { n in
                s[n].map { "\"\(n)\":\(ShipsideJSON.canonicalString(.object(["x": $0])).dropFirst(5).dropLast())" }
            }
            parts.append("\"newState\":{\(inner.joined(separator: ","))}")
        } else {
            parts.append("\"\(k)\":\(String(ShipsideJSON.canonicalString(.object(["x": x])).dropFirst(5).dropLast()))")
        }
    }
    return "{\(parts.joined(separator: ","))}"
}

let code = await run()
exit(code)

import Foundation
import ShipsideSigning
import ShipsideSignerCore
import ShipsideVerify

struct CLIError: Error, CustomStringConvertible {
    let description: String
    init(_ d: String) { description = d }
}

/// `--name value` options and `--flag` switches.
struct Args {
    var options: [String: String] = [:]
    var flags: Set<String> = []

    init(_ argv: [String], flags known: Set<String>) throws {
        var i = 0
        while i < argv.count {
            let a = argv[i]
            guard a.hasPrefix("--") else { throw CLIError("unexpected argument \(a)") }
            let name = String(a.dropFirst(2))
            if known.contains(name) {
                flags.insert(name)
                i += 1
            } else {
                guard i + 1 < argv.count else { throw CLIError("--\(name) needs a value") }
                guard options[name] == nil else { throw CLIError("--\(name) given twice") }
                options[name] = argv[i + 1]
                i += 2
            }
        }
    }

    func require(_ name: String) throws -> String {
        guard let v = options[name] else { throw CLIError("missing --\(name)") }
        return v
    }

    func uint(_ name: String) throws -> UInt64? {
        guard let v = options[name] else { return nil }
        guard let n = UInt64(v), String(n) == v else { throw CLIError("--\(name) must be a non-negative integer") }
        return n
    }

    func requireUInt(_ name: String) throws -> UInt64 {
        guard let n = try uint(name) else { throw CLIError("missing --\(name)") }
        return n
    }

    func checkOnly(_ allowed: Set<String>) throws {
        for k in options.keys where !allowed.contains(k) { throw CLIError("unknown option --\(k)") }
        for k in flags where !allowed.contains(k) { throw CLIError("unknown option --\(k)") }
    }
}

func readFile(_ path: String) throws -> [UInt8] {
    guard let d = FileManager.default.contents(atPath: path) else { throw CLIError("cannot read \(path)") }
    return Array(d)
}


func stderr(_ s: String) {
    FileHandle.standardError.write(Data((s + "\n").utf8))
}

func nowSeconds() -> UInt64 { UInt64(Date().timeIntervalSince1970) }

// MARK: Terminal

/// Reads a line from the controlling terminal, optionally without echo. Never logs the input.
func readTTY(prompt: String, echo: Bool) throws -> String {
    if !echo {
        var buf = [CChar](repeating: 0, count: 64)
        guard let r = readpassphrase(prompt, &buf, buf.count, RPP_REQUIRE_TTY) else {
            throw CLIError("cannot read from the terminal")
        }
        let s = String(cString: r)
        for i in buf.indices { buf[i] = 0 }
        return s
    }
    guard let tty = FileHandle(forUpdatingAtPath: "/dev/tty") else { throw CLIError("no terminal to confirm on") }
    defer { try? tty.close() }
    tty.write(Data(prompt.utf8))
    var line: [UInt8] = []
    while true {
        let d = tty.readData(ofLength: 1)
        if d.isEmpty || d[0] == 0x0A { break }
        line.append(d[0])
        if line.count > 256 { break }
    }
    return String(decoding: line, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
}

func readPIN() throws -> String {
    try readTTY(prompt: "YubiKey PIV PIN: ", echo: false)
}

// MARK: Signers

func openSigner(_ args: Args) async throws -> ShipsideSigner {
    let label = args.options["label"]
    let yubikey = args.flags.contains("yubikey")
    guard (label != nil) != yubikey else { throw CLIError("give exactly one of --label NAME or --yubikey") }
    if let label {
        return try SecureEnclaveSigner.load(label: label, store: .defaultStore)
    }
    let yk = try await YubiKeyPIVSigner.connect(pinProvider: readPIN)
    stderr("YubiKey: \(safe(yk.readerName)), slot 9c, PIN policy \(yk.metadata.pinPolicyName), touch policy \(yk.metadata.touchPolicyName)")
    if yk.metadata.touchPolicy != 2 { stderr("WARNING: slot 9c touch policy is not ALWAYS; the ceremony requires ALWAYS") }
    if yk.metadata.origin != 1 { stderr("WARNING: slot 9c key was not generated on the YubiKey") }
    return yk
}

func keyObjectLine(_ signer: ShipsideSigner) -> String {
    ShipsideJSON.canonicalString(signer.keyObject.json)
}

/// A path inside a local ledger directory (the CLI's ledgers are local directories).
func ledgerPath(_ ledger: Ledger, _ rel: String) -> String {
    URL(fileURLWithPath: ledger.label, isDirectory: true).appendingPathComponent(rel).path
}

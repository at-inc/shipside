import XCTest
@testable import ShipsideSigning
import ShipsideVerify

final class RebuildTests: XCTestCase {
    let pcr0 = String(repeating: "ab", count: 48)
    let pcr1 = String(repeating: "cd", count: 48)
    let pcr2 = String(repeating: "ef", count: 48)

    func statement(custom: JSONValue? = nil, artifactBytes: [UInt8] = Array("eif bytes".utf8)) -> ReleaseStatement {
        let v: JSONValue = .object([
            "_type": .string("shipside/release/v1"), "product": .string("cave"), "channel": .string("production"),
            "version": .string("1.4.0"), "sequence": .integer(17), "floor": .integer(12),
            "artifacts": .array([.object(["name": .string("cave.eif"), "sha256": .string(Hex.encode(ShipsideCrypto.sha256(artifactBytes))),
                                          "size": .integer(UInt64(artifactBytes.count))])]),
            "source": .object(["repository": .string("https://github.com/example/cave"), "commit": .string(String(repeating: "b", count: 40)),
                               "previousCommit": .string(""), "ref": .string("")]),
            "builder": .object(["id": .string("b"), "provenance": .array([])]),
            "predecessors": .array([]),
            "custom": custom ?? .object(["nitro": .object(["pcr0": .string(pcr0), "pcr1": .string(pcr1), "pcr2": .string(pcr2)])]),
        ])
        return try! ReleaseStatement.parse(v).get()
    }

    func policyJSON(_ compare: JSONValue, env: JSONValue? = nil, command: JSONValue = .array([.string("./build.sh")])) -> JSONValue {
        .object(["channels": .array([.string("production")]), "command": command,
                 "env": env ?? .object(["PROFILE": .string("channel"), "VAULT_RELEASE_VERSION": .string("sequence"),
                                        "P": .string("product"), "V": .string("version")]),
                 "compare": compare])
    }

    func testParsePolicy() throws {
        let p = try RebuildPolicy.parse(policyJSON(.object(["kind": .string("nitro-pcrs"), "path": .string("enclave/out/pcrs.json")]))).get()
        XCTAssertTrue(p.isMandatory(for: "production"))
        XCTAssertFalse(p.isMandatory(for: "staging"))
        XCTAssertEqual(p.compare, .nitroPCRs(path: "enclave/out/pcrs.json"))
        let bad: [JSONValue] = [
            policyJSON(.object(["kind": .string("nitro-pcrs"), "path": .string("/abs")])),
            policyJSON(.object(["kind": .string("nitro-pcrs"), "path": .string("a/../../x")])),
            policyJSON(.object(["kind": .string("other")])),
            policyJSON(.object(["kind": .string("sha256"), "artifacts": .object([:])])),
            policyJSON(.object(["kind": .string("nitro-pcrs"), "path": .string("x")]), env: .object(["A": .string("custom")])),
            policyJSON(.object(["kind": .string("nitro-pcrs"), "path": .string("x")]), env: .object(["a-b": .string("channel")])),
            policyJSON(.object(["kind": .string("nitro-pcrs"), "path": .string("x")]), command: .array([])),
        ]
        for b in bad { XCTAssertNotNil(RebuildPolicy.parse(b).error) }
        // From targets.
        let targets: JSONValue = .object([
            "_type": .string("targets"), "version": .integer(1), "expires": .string("2030-01-01T00:00:00Z"),
            "delegations": .object(["keys": .object([:]), "roles": .array([])]),
            "x-shipside": .object(["builders": .array([]), "products": .object(["cave": .object(["rebuild": policyJSON(
                .object(["kind": .string("sha256"), "artifacts": .object(["cave.eif": .string("out/cave.eif")])]))])])]),
        ])
        let t = try TargetsMetadata.parse(targets).get()
        XCTAssertEqual(try RebuildPolicy.from(targets: t, product: "cave").get()?.compare, .sha256(artifacts: ["cave.eif": "out/cave.eif"]))
        XCTAssertNil(try RebuildPolicy.from(targets: t, product: "other").get())
    }

    func testEnvironmentMapping() throws {
        let p = try RebuildPolicy.parse(policyJSON(.object(["kind": .string("nitro-pcrs"), "path": .string("p.json")]))).get()
        let inherited = ["SOURCE_DATE_EPOCH": "1700000000", "HOME": "/home/signer", "PATH": "/usr/bin:/bin",
                         "TMPDIR": "/tmp/x", "DOCKER_HOST": "unix:///var/run/docker.sock", "DOCKER_CONFIG": "/home/signer/.docker",
                         "USER": "signer", "SECRET": "s", "GITHUB_TOKEN": "t", "LD_PRELOAD": "x"]
        let env = p.environment(statement: statement(), inherited: inherited)
        XCTAssertEqual(env, ["PROFILE": "production", "VAULT_RELEASE_VERSION": "17", "P": "cave", "V": "1.4.0",
                             "SOURCE_DATE_EPOCH": "1700000000", "HOME": "/home/signer", "PATH": "/usr/bin:/bin",
                             "TMPDIR": "/tmp/x", "DOCKER_HOST": "unix:///var/run/docker.sock",
                             "DOCKER_CONFIG": "/home/signer/.docker", "USER": "signer"])
        // Only the variables that are set are passed.
        XCTAssertEqual(p.environment(statement: statement(), inherited: ["HOME": "/h"]),
                       ["PROFILE": "production", "VAULT_RELEASE_VERSION": "17", "P": "cave", "V": "1.4.0", "HOME": "/h"])
        // The mapping cannot take over an inherited name, so statement values never reach them.
        for name in RebuildPolicy.passthrough + ["SOURCE_DATE_EPOCH"] {
            XCTAssertNotNil(RebuildPolicy.parse(policyJSON(.object(["kind": .string("nitro-pcrs"), "path": .string("x")]),
                                                           env: .object([name: .string("version")]))).error, name)
        }
    }

    func testComparePCRsNitroCliShape() throws {
        let n = try nitroMeasurements(statement()).get()
        // The shape `nitro-cli describe-eif` writes; uppercase hex must still match.
        let file = """
        {"HashAlgorithm":"Sha384 { ... }","PCR0":"\(pcr0.uppercased())","PCR1":"\(pcr1)","PCR2":"\(pcr2)"}
        """
        let c = try Rebuild.comparePCRs(fileContents: Data(file.utf8), expected: n)
        XCTAssertEqual(c.map(\.label), ["PCR0", "PCR1", "PCR2"])
        XCTAssertTrue(c.allSatisfy(\.matches))
        let wrong = """
        {"HashAlgorithm":"Sha384 { ... }","PCR0":"\(pcr0)","PCR1":"\(pcr1)","PCR2":"\(pcr0)","pcr2":"\(pcr2)"}
        """
        let w = try Rebuild.comparePCRs(fileContents: Data(wrong.utf8), expected: n)
        XCTAssertEqual(w.filter { !$0.matches }.map(\.label), ["PCR2"])
        XCTAssertThrowsError(try Rebuild.comparePCRs(fileContents: Data("{\"PCR0\":\"\(pcr0)\"}".utf8), expected: n))
        XCTAssertThrowsError(try Rebuild.comparePCRs(fileContents: Data("not json".utf8), expected: n))
    }

    func tempDir() throws -> URL {
        let d = FileManager.default.temporaryDirectory.appendingPathComponent("shipside-rebuild-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }

    /// Runs a fake build script through the policy: checks the environment it receives and both compare kinds.
    func testFakeScriptEndToEnd() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let real = """
        #!/bin/sh
        set -eu
        mkdir -p out
        env | sort > out/env.txt
        printf '%s' 'eif bytes' > out/cave.eif
        printf '{"HashAlgorithm":"Sha384 { ... }","PCR0":"\(pcr0)","PCR1":"\(pcr1.uppercased())","PCR2":"\(pcr2)"}' > out/pcrs.json
        echo "built $P $V for $PROFILE ($VAULT_RELEASE_VERSION)"
        """
        let scriptURL = dir.appendingPathComponent("build.sh")
        try Data(real.utf8).write(to: scriptURL)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptURL.path)

        let s = statement()
        let p = try RebuildPolicy.parse(policyJSON(.object(["kind": .string("nitro-pcrs"), "path": .string("out/pcrs.json")]))).get()
        let env = p.environment(statement: s, inherited: ["SOURCE_DATE_EPOCH": "1", "SECRET_TOKEN": "x",
                                                          "HOME": dir.path, "PATH": "/usr/bin:/bin"])
        try Rebuild.run(policy: p, dir: dir, environment: env, searchPath: nil)
        let seen = String(decoding: FileManager.default.contents(atPath: dir.appendingPathComponent("out/env.txt").path)!, as: UTF8.self)
        XCTAssertTrue(seen.contains("PROFILE=production\n"))
        XCTAssertTrue(seen.contains("VAULT_RELEASE_VERSION=17\n"))
        XCTAssertTrue(seen.contains("SOURCE_DATE_EPOCH=1\n"))
        XCTAssertFalse(seen.contains("SECRET_TOKEN"))
        XCTAssertTrue(seen.contains("HOME=\(dir.path)\n"))
        XCTAssertTrue(seen.contains("PATH=/usr/bin:/bin\n"))
        XCTAssertFalse(seen.contains("DOCKER_HOST="))  // not set, not passed
        let c = try Rebuild.compare(policy: p, statement: s, dir: dir)
        XCTAssertTrue(c.allSatisfy(\.matches), "\(c)")

        let sha = try RebuildPolicy.parse(policyJSON(.object(["kind": .string("sha256"),
                                                               "artifacts": .object(["cave.eif": .string("out/cave.eif")])]))).get()
        XCTAssertTrue(try Rebuild.compare(policy: sha, statement: s, dir: dir).allSatisfy(\.matches))
        let other = statement(artifactBytes: Array("different".utf8))
        let mismatch = try Rebuild.compare(policy: sha, statement: other, dir: dir)
        XCTAssertFalse(mismatch[0].matches)
        XCTAssertEqual(mismatch[0].actual, Hex.encode(ShipsideCrypto.sha256(Array("eif bytes".utf8))))

        // A failing command refuses.
        let fail = try RebuildPolicy.parse(policyJSON(.object(["kind": .string("nitro-pcrs"), "path": .string("x")]),
                                                      command: .array([.string("false")]))).get()
        XCTAssertThrowsError(try Rebuild.run(policy: fail, dir: dir, environment: [:], searchPath: "/usr/bin:/bin"))
    }

    func testCheckoutMustBeCleanAtCommit() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        func git(_ args: String...) throws {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/git")
            p.arguments = ["-C", dir.path, "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                           "-c", "commit.gpgsign=false"] + args
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            try p.run()
            p.waitUntilExit()
            XCTAssertEqual(p.terminationStatus, 0)
        }
        try git("init", "-q")
        try Data("a".utf8).write(to: dir.appendingPathComponent("f"))
        try git("add", "f")
        try git("commit", "-q", "-m", "x")
        let head = try Rebuild.runCapture(["/usr/bin/git", "-C", dir.path, "rev-parse", "HEAD"])
        let commit = String(decoding: head.output, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        XCTAssertNoThrow(try Rebuild.checkCheckout(dir: dir, commit: commit))
        XCTAssertThrowsError(try Rebuild.checkCheckout(dir: dir, commit: String(repeating: "0", count: 40)))
        try Data("b".utf8).write(to: dir.appendingPathComponent("untracked"))
        XCTAssertThrowsError(try Rebuild.checkCheckout(dir: dir, commit: commit))
    }
}

extension Result {
    var error: Failure? {
        if case .failure(let e) = self { return e }
        return nil
    }
}

import Foundation
import XCTest
import ShipsideSignerCore
import ShipsideSigning
import ShipsideTestSupport
import ShipsideVerify

/// FORMAT §8.2 after step 6: production rebuilds run elsewhere; signature files never follow links.
final class RebuildOutputAndWriteTests: XCTestCase {
    let pcr = String(repeating: "ab", count: 48)

    /// A source repository whose build.sh writes PCRs; returns its path and HEAD.
    func sourceRepo() throws -> (URL, String) {
        let src = FileManager.default.temporaryDirectory.appendingPathComponent("shipside-src-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: src, withIntermediateDirectories: true)
        let script = """
        #!/bin/sh
        set -eu
        mkdir -p out
        printf '{"HashAlgorithm":"Sha384 { ... }","PCR0":"%s","PCR1":"%s","PCR2":"%s"}' "\(pcr.uppercased())" "\(pcr)" "\(pcr)" > out/pcrs.json
        """
        try Data(script.utf8).write(to: src.appendingPathComponent("build.sh"))
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: src.appendingPathComponent("build.sh").path)
        func git(_ args: String...) throws -> String {
            let r = try Rebuild.git(["-C", src.path, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"] + args)
            XCTAssertEqual(r.status, 0)
            return String(decoding: r.output, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        _ = try git("init", "-q")
        _ = try git("add", "build.sh")
        _ = try git("commit", "-q", "-m", "build")
        return (src, try git("rev-parse", "HEAD"))
    }

    func ledger(commit: String, pcr2: String? = nil) throws -> LedgerFixture {
        let f = try LedgerFixture()
        f.products = .object(["cave": .object(["rebuild": .object([
            "channels": .array([.string("production")]), "command": .array([.string("./build.sh")]),
            "env": .object(["PROFILE": .string("channel")]),
            "compare": .object(["kind": .string("nitro-pcrs"), "path": .string("out/pcrs.json")]),
        ])])])
        let t = try f.writeTargets(version: 1)
        let id16 = try f.publish(sequence: 16, commit: f.commit("1"), targetsEnvelope: t)
        let nitro: JSONValue = .object(["nitro": .object(["pcr0": .string(pcr), "pcr1": .string(pcr), "pcr2": .string(pcr2 ?? pcr)])])
        try f.draft(sequence: 17, commit: commit, previousCommit: f.commit("1"), predecessors: [id16], custom: nitro)
        return f
    }

    /// What `shipside-signer rebuild` does on the other machine, then `sign --rebuild-output` here.
    func testRebuildOutputFlow() async throws {
        let (src, head) = try sourceRepo()
        defer { try? FileManager.default.removeItem(at: src) }
        let f = try ledger(commit: head)
        let targetsPayload = try Envelope.open(try await f.ledger.json("trust/targets/1.json"), expectedType: PayloadType.tuf).get().payloadJSON
        let policy = try XCTUnwrap(try RebuildPolicy.from(targets: TargetsMetadata.parse(targetsPayload).get(), product: "cave").get())
        let work = FileManager.default.temporaryDirectory.appendingPathComponent("shipside-rb-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: work) }
        try Rebuild.freshClone(url: src.path, commit: head, into: work)
        try Rebuild.run(policy: policy, dir: work, environment: policy.environment(product: "cave", channel: "production", sequence: 17,
                                                                                   version: "1.17.0", inherited: ["PATH": "/usr/bin:/bin"]),
                        searchPath: "/usr/bin:/bin")
        let out = RebuildOutput(product: "cave", channel: "production", sequence: 17, version: "1.17.0", repository: f.repo,
                                commit: head, policyDigest: policy.digest, values: try Rebuild.collect(policy: policy, dir: work))
        XCTAssertEqual(RebuildOutput.parse(out.bytes), .success(out))

        var req = f.request()
        req.rebuildOutput = (out.bytes, "out.json")
        let r = await reviewRelease(req, services: f.services())
        XCTAssertTrue(r.passed, r.failures.joined(separator: "\n"))
        XCTAssertNil(r.rebuild)
        XCTAssertEqual(r.rebuildSource, "outputs file out.json, from shipside-signer rebuild on another machine")
        XCTAssertTrue(r.lines.contains { $0.contains("PCR2") && $0.contains("==") })

        // Another release, another policy, malformed: refused.
        for (bad, why) in [
            (RebuildOutput(product: "cave", channel: "production", sequence: 16, version: "1.17.0", repository: f.repo, commit: head,
                           policyDigest: policy.digest, values: out.values).bytes, "not this release"),
            (RebuildOutput(product: "cave", channel: "production", sequence: 17, version: "1.17.0", repository: f.repo, commit: head,
                           policyDigest: String(repeating: "0", count: 64), values: out.values).bytes, "another rebuild policy"),
            (Array("{}".utf8), "not a canonical"),
        ] {
            req.rebuildOutput = (bad, "bad.json")
            let rb = await reviewRelease(req, services: f.services())
            XCTAssertFalse(rb.passed)
            XCTAssertTrue(rb.failures.joined().contains(why), "\(why): \(rb.failures.joined())")
        }
        // A rebuild that does not match the statement.
        let g = try ledger(commit: head, pcr2: String(repeating: "cd", count: 48))
        var greq = g.request()
        greq.rebuildOutput = (RebuildOutput(product: "cave", channel: "production", sequence: 17, version: "1.17.0", repository: g.repo,
                                            commit: head, policyDigest: policy.digest, values: out.values).bytes, "out.json")
        let rg = await reviewRelease(greq, services: g.services())
        XCTAssertTrue(rg.failures.joined().contains("PCR2 MISMATCH"), rg.failures.joined())
    }

    func testSignatureWritesRefuseLinks() throws {
        let base = FileManager.default.temporaryDirectory.appendingPathComponent("shipside-w-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: base) }
        let ledger = base.appendingPathComponent("ledger")
        let home = base.appendingPathComponent("home/.shipside-signer")
        let fm = FileManager.default
        try fm.createDirectory(at: ledger.appendingPathComponent("releases/cave/production/17"), withIntermediateDirectories: true)
        try fm.createDirectory(at: home, withIntermediateDirectories: true)
        try Data("{}".utf8).write(to: home.appendingPathComponent("state.json"))

        // A normal write creates the sigs directory and the file.
        let ok = ledger.appendingPathComponent("releases/cave/production/17/sigs/a.json").path
        try SafeWrite.write([1, 2, 3], to: ok, ledgerRoot: ledger.path, forbidden: [home])
        XCTAssertEqual(fm.contents(atPath: ok), Data([1, 2, 3]))
        // An existing file is not overwritten.
        XCTAssertThrowsError(try SafeWrite.write([9], to: ok, ledgerRoot: ledger.path, forbidden: [home]))

        // A planted symlink as the file itself.
        let linkFile = ledger.appendingPathComponent("releases/cave/production/17/sigs/b.json")
        try fm.createSymbolicLink(at: linkFile, withDestinationURL: home.appendingPathComponent("state.json"))
        XCTAssertThrowsError(try SafeWrite.write([9], to: linkFile.path, ledgerRoot: ledger.path, forbidden: [home]))
        XCTAssertEqual(fm.contents(atPath: home.appendingPathComponent("state.json").path), Data("{}".utf8))

        // A planted symlink as a directory component.
        let p18 = ledger.appendingPathComponent("releases/cave/production/18")
        try fm.createDirectory(at: p18, withIntermediateDirectories: true)
        try fm.createSymbolicLink(at: p18.appendingPathComponent("sigs"), withDestinationURL: home)
        XCTAssertThrowsError(try SafeWrite.write([9], to: p18.appendingPathComponent("sigs/state.json").path,
                                                 ledgerRoot: ledger.path, forbidden: [home]))
        XCTAssertThrowsError(try SafeWrite.write([9], to: p18.appendingPathComponent("sigs/new.json").path,
                                                 ledgerRoot: ledger.path, forbidden: []))
        // The ledger root itself a link.
        let linkedLedger = base.appendingPathComponent("linked")
        try fm.createSymbolicLink(at: linkedLedger, withDestinationURL: ledger)
        XCTAssertThrowsError(try SafeWrite.write([9], to: linkedLedger.appendingPathComponent("x.json").path,
                                                 ledgerRoot: linkedLedger.path, forbidden: []))
        // Never inside the signer's home, even by a direct path.
        XCTAssertThrowsError(try SafeWrite.write([9], to: home.appendingPathComponent("planted.json").path, ledgerRoot: nil, forbidden: [home]))
    }
}

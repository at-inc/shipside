import Foundation
import XCTest
@testable import ShipsideVerify
import ShipsideTestSupport

/// Runs the shared vectors in `vectors/v1` (see `vectors/README.md`) through ShipsideVerify.
final class VectorTests: XCTestCase {
    static let dir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("vectors/v1")

    func load(_ rel: String) throws -> JSONValue {
        let url = Self.dir.appendingPathComponent(rel)
        guard let data = FileManager.default.contents(atPath: url.path) else {
            throw XCTSkip("vector file \(rel) not present")
        }
        return try ShipsideJSON.parse(Array(data)).get()
    }

    func b64(_ v: JSONValue?) -> [UInt8] {
        guard let s = v?.stringValue, let d = Base64.decode(s) else {
            XCTFail("bad base64 in vector")
            return []
        }
        return d
    }

    func testBundles() throws {
        let bundles = Self.dir.appendingPathComponent("bundles")
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: bundles.path) else {
            throw XCTSkip("no bundle vectors")
        }
        var passed = 0
        var failures: [String] = []
        for name in names.sorted() where name.hasSuffix(".json") {
            let v = try load("bundles/\(name)")
            let input = v["input"]!
            let state = input["state"]!
            let inputs = VerifyInputs(
                trustedRoot: Data(b64(input["trustedRoot"])),
                state: ShipsideState(rootVersion: state["rootVersion"]!.integerValue!,
                                     targetsVersion: state["targetsVersion"]!.integerValue!,
                                     floor: state["floor"]!.integerValue!),
                now: input["now"]!.integerValue!, product: input["product"]!.stringValue!,
                channel: input["channel"]!.stringValue!)
            let result = verifyBundle(Data(b64(input["bundle"])), inputs)
            let expect = v["expect"]!
            var ok = false
            var got = ""
            switch result {
            case .success(let r):
                got = "ok releaseId=\(r.releaseIdHex) seq=\(r.statement.sequence) state=\(r.newState)"
                if expect["ok"] == .bool(true) {
                    let ns = expect["newState"]!
                    ok = expect["releaseId"] == .string(r.releaseIdHex)
                        && expect["sequence"] == .integer(r.statement.sequence)
                        && ns["rootVersion"] == .integer(r.newState.rootVersion)
                        && ns["targetsVersion"] == .integer(r.newState.targetsVersion)
                        && ns["floor"] == .integer(r.newState.floor)
                }
            case .failure(let e):
                got = e.rawValue
                ok = expect["ok"] == .bool(false) && expect["error"] == .string(e.rawValue)
            }
            if ok {
                passed += 1
            } else {
                failures.append("\(name): expected \(ShipsideJSON.canonicalString(expect)), got \(got)")
            }
        }
        print("bundle vectors: \(passed) passed, \(failures.count) failed")
        for f in failures { XCTFail(f) }
    }

    func testJSON() throws {
        let v = try load("json.json")
        var n = 0
        for t in v["vectors"]!.arrayValue! {
            let name = t["name"]!.stringValue!
            let input = b64(t["input"])
            switch ShipsideJSON.parse(input) {
            case .success(let parsed):
                XCTAssertEqual(t["valid"], .bool(true), name)
                XCTAssertEqual(t["canonical"], .bool(ShipsideJSON.canonical(parsed) == input), name)
                XCTAssertEqual(ShipsideJSON.canonical(parsed), b64(t["canonicalForm"]), name)
                XCTAssertEqual(ShipsideJSON.parsePayload(input).error == nil, t["canonical"] == .bool(true), name)
            case .failure:
                XCTAssertEqual(t["valid"], .bool(false), name)
            }
            n += 1
        }
        print("json vectors: \(n)")
    }

    func testEncodings() throws {
        let v = try load("encodings.json")
        var n = 0
        for t in v["base64"]!.arrayValue! {
            let input = String(decoding: b64(t["input"]), as: UTF8.self)
            let d = Base64.decode(bytes: b64(t["input"]))
            XCTAssertEqual(d != nil, t["valid"] == .bool(true), "base64 \(t["name"]!.stringValue!)")
            if let d { XCTAssertEqual(Hex.encode(d), t["decoded"]?.stringValue, input) }
            n += 1
        }
        for t in v["hex"]!.arrayValue! {
            let raw = b64(t["input"])
            let d = raw.allSatisfy({ $0 < 0x80 }) ? Hex.decode(String(decoding: raw, as: UTF8.self)) : nil
            XCTAssertEqual(d != nil, t["valid"] == .bool(true), "hex \(t["name"]!.stringValue!)")
            if let d { XCTAssertEqual(Hex.encode(d), t["decoded"]?.stringValue) }
            n += 1
        }
        for t in v["timestamp"]!.arrayValue! {
            let raw = b64(t["input"])
            let ts = raw.allSatisfy({ $0 >= 0x20 && $0 < 0x7F }) ? Timestamp.parse(String(decoding: raw, as: UTF8.self)) : nil
            XCTAssertEqual(ts != nil, t["valid"] == .bool(true), "timestamp \(t["name"]!.stringValue!)")
            if let ts { XCTAssertEqual(.integer(ts), t["unix"], t["name"]!.stringValue!) }
            n += 1
        }
        for t in v["der"]!.arrayValue! {
            let raw = ShipsideCrypto.parseDERSignature(b64(t["input"]))
            XCTAssertEqual(raw != nil, t["valid"] == .bool(true), "der \(t["name"]!.stringValue!)")
            if let raw {
                XCTAssertEqual(Hex.encode(raw.prefix(32)), t["r"]?.stringValue)
                XCTAssertEqual(Hex.encode(raw.suffix(32)), t["s"]?.stringValue)
            }
            n += 1
        }
        print("encoding vectors: \(n)")
    }

    func testMerkle() throws {
        let v = try load("merkle.json")
        var n = 0
        for t in v["vectors"]!.arrayValue! {
            let ok = Merkle.verifyInclusion(
                leafHash: Merkle.leafHash(b64(t["leaf"])), leafIndex: t["leafIndex"]!.integerValue!,
                treeSize: t["treeSize"]!.integerValue!,
                hashes: t["hashes"]!.arrayValue!.map { Hex.decode($0.stringValue!)! },
                rootHash: Hex.decode(t["rootHash"]!.stringValue!)!)
            XCTAssertEqual(.bool(ok), t["valid"], t["name"]!.stringValue!)
            n += 1
        }
        print("merkle vectors: \(n)")
    }

    func testArtifacts() throws {
        let v = try load("artifacts.json")
        let s = try ReleaseStatement.parse(try ShipsideJSON.parsePayload(b64(v["statement"])).get()).get()
        var n = 0
        for t in v["vectors"]!.arrayValue! {
            let r = verifyArtifact(s, name: t["artifact"]!.stringValue!, bytes: Data(b64(t["bytes"])))
            switch r {
            case .success: XCTAssertEqual(t["expect"]!["ok"], .bool(true), t["name"]!.stringValue!)
            case .failure(let e):
                XCTAssertEqual(t["expect"]!["error"], .string(e.rawValue), t["name"]!.stringValue!)
            }
            n += 1
        }
        print("artifact vectors: \(n)")
    }

    func testNitro() throws {
        let v = try load("nitro.json")
        var n = 0
        for t in v["vectors"]!.arrayValue! {
            let custom = try ShipsideJSON.parse(b64(t["custom"])).get()
            let name = t["name"]!.stringValue!
            switch nitroMeasurements(custom: custom) {
            case .success(let m):
                XCTAssertEqual(t["expect"]!["ok"], .bool(true), name)
                XCTAssertEqual(t["expect"]!["pcr0"], .string(Hex.encode(m.pcr0)), name)
                XCTAssertEqual(t["expect"]!["pcr1"], .string(Hex.encode(m.pcr1)), name)
                XCTAssertEqual(t["expect"]!["pcr2"], .string(Hex.encode(m.pcr2)), name)
            case .failure(let e):
                XCTAssertEqual(t["expect"]!["error"], .string(e.rawValue), name)
            }
            n += 1
        }
        print("nitro vectors: \(n)")
    }
}

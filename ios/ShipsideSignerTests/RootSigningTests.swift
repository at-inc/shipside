import Foundation
import ShipsideSignerCore
import ShipsideSigning
import ShipsideVerify
import XCTest
@testable import ShipsideSigner

final class RootSigningTests: XCTestCase {
    // Local fixture only. Exercise the hardware enrolment confirmation flow without Face ID.
    private struct TestKey: ShipsideSigner {
        let key = SoftwareDevSigner()
        var publicPoint: [UInt8] { key.publicPoint }
        var hardware: String { "secure-enclave" }
        func sign(digest: [UInt8]) async throws -> [UInt8] { try key.signSync(digest: digest) }
    }

    private struct EmptyLog: LogFetching {
        var name: String { "test" }
        func entryBodies(underKey point: [UInt8]) async throws -> [[UInt8]] { [] }
    }

    private struct Draft: LedgerFetching {
        var draft: Data
        func list(_ path: String) async throws -> [String] { [] }
        func read(_ path: String) async throws -> Data? { path == "trust/root/2.payload.json" ? draft : nil }
    }

    private let original = TestKey()
    private let added = TestKey()
    private let other = TestKey()
    private let channel = "test-cloud"

    private func payload(adding key: TestKey? = nil) throws -> [UInt8] {
        guard case .object(var root) = try ShipsideJSON.parse(Sample.root).get(),
              case .object(var xs)? = root["x-shipside"] else { throw AppError.link }
        let own = [original] + (key.map { [$0] } ?? [])
        let all = own + [other]
        let ids = all.map { JSONValue.string($0.keyId) }
        let role = JSONValue.object(["threshold": .integer(2), "keyids": .array(ids)])
        root["keys"] = .object(Dictionary(uniqueKeysWithValues: all.map { ($0.keyId, $0.keyObject.json) }))
        root["roles"] = .object(["root": role, "targets": role])
        root["version"] = .integer(key == nil ? 1 : 2)
        xs["channel"] = .string(channel)
        xs["holders"] = .object([
            "alice": .object(["keys": .array(own.map { .string($0.keyId) })]),
            "bob": .object(["keys": .array([.string(other.keyId)])])
        ])
        root["x-shipside"] = .object(xs)
        return ShipsideJSON.canonical(.object(root))
    }

    private func review(_ state: ShipsideSignerState = .init(), key: TestKey? = nil) async throws -> RootReview {
        try await RootReview.run(channel: channel, version: 2, anchor: payload(), state: state,
                                 source: Draft(draft: Data(payload(adding: key ?? added))), logs: .fetchers([EmptyLog()]))
    }

    func testExistingHolderConsentAndNewKeyProof() async throws {
        let r = try await review()
        let pins = [channel: try payload()]
        let store = MemoryStateStore()
        var confirmation = RootReview.Confirmation(approved: true, digest: String(r.metadata.digestHex.prefix(8)))
        XCTAssertFalse(confirmation.matches(r, key: original.keyObject))
        XCTAssertFalse(confirmation.matches(r, key: other.keyObject))
        XCTAssertTrue(confirmation.matches(r, key: added.keyObject))
        XCTAssertNil(r.signingKey(TestKey().keyObject))
        XCTAssertEqual(r.signingKey(added.keyObject)?.proofOfPossession, true)
        await XCTAssertThrowsErrorAsync(try await r.sign(with: original, confirmation: confirmation, store: store, pins: { pins }))
        XCTAssertTrue(store.states.isEmpty)
        confirmation.keys[added.keyId] = String(added.keyId.prefix(8))
        XCTAssertTrue(confirmation.matches(r, key: other.keyObject))
        let out = try await r.sign(with: original, confirmation: confirmation, store: store, pins: { pins })
        let proof = try await r.sign(with: added, confirmation: confirmation, store: MemoryStateStore(), pins: { pins })
        let digest = ShipsideCrypto.signingDigest(payloadType: PayloadType.tuf, payload: try payload(adding: added))
        for file in [out, proof] {
            let json = try ShipsideJSON.parsePayload(Array(file.fileContent.utf8)).get()
            let id = try XCTUnwrap(json["keyid"]?.stringValue)
            let der = try XCTUnwrap(Base64.decode(try XCTUnwrap(json["sig"]?.stringValue)))
            XCTAssertTrue(ShipsideCrypto.verify(derSignature: der, point: try XCTUnwrap(r.root.keys[id]?.point), digest: digest))
        }
        XCTAssertEqual(out.keyId, original.keyId)
        XCTAssertEqual(proof.keyId, added.keyId)
        let state = try store.load(channel: channel)
        XCTAssertEqual(state.pendingRoots[2], r.metadata.digestHex)
        XCTAssertTrue(state.rootKeys.contains(Hex.encode(added.publicPoint)))
        await XCTAssertThrowsErrorAsync(try await review(state, key: TestKey()))
    }

    func testPhoneCanConsentToReplacingOnlyTheMac() async throws {
        let oldMac = TestKey()
        let pin = try payload(adding: oldMac)
        guard case .object(var document) = try ShipsideJSON.parsePayload(pin).get() else { return XCTFail() }
        document["version"] = .integer(1)
        let anchor = ShipsideJSON.canonical(.object(document))
        let source = Draft(draft: Data(try payload(adding: added)))
        let r = try await RootReview.run(channel: channel, version: 2, anchor: anchor, state: .init(),
                                        source: source, logs: .fetchers([EmptyLog()]))
        XCTAssertEqual(r.challenges(for: original.keyObject).map(\.id), [added.keyId])
        XCTAssertFalse(r.root.keys.keys.contains(oldMac.keyId))
        XCTAssertEqual(r.root.holders?["alice"]?.recovery, false)
        let approve = RootReview.Confirmation(approved: true, digest: String(r.metadata.digestHex.prefix(8)),
                                              keys: [added.keyId: String(added.keyId.prefix(8))])
        let output = try await r.sign(with: original, confirmation: approve, store: MemoryStateStore(), pins: { [channel: anchor] })
        XCTAssertEqual(output.keyId, original.keyId)
    }

    func testRefusesWrongChannelMissingLogAndInvalidVersion() async throws {
        let source = Draft(draft: Data(try payload(adding: added)))
        for (c, v, log) in [("elsewhere", UInt64(2), EmptyLog() as LogFetching),
                            (channel, 0, EmptyLog()), (channel, 2, UnreachableLog())] {
            await XCTAssertThrowsErrorAsync(try await RootReview.run(channel: c, version: v, anchor: payload(),
                state: .init(), source: source, logs: .fetchers([log])))
        }
    }

    func testRefusesBadConfirmationSharedKeysStaleStateAndFailedSave() async throws {
        let r = try await review()
        let pins = [channel: try payload()]
        let store = MemoryStateStore()
        var confirm = RootReview.Confirmation(approved: true, digest: "wrong")
        await XCTAssertThrowsErrorAsync(try await r.sign(with: added, confirmation: confirm, store: store, pins: { pins }))
        confirm.digest = String(r.metadata.digestHex.prefix(8))
        await XCTAssertThrowsErrorAsync(try await r.sign(with: added, confirmation: confirm, store: store, pins: { [:] }))
        var state = ShipsideSignerState()
        state.rootKeys.insert(Hex.encode(added.publicPoint))
        store.states["another"] = state
        await XCTAssertThrowsErrorAsync(try await r.sign(with: added, confirmation: confirm, store: store, pins: { pins }))
        store.states = [channel: state]
        await XCTAssertThrowsErrorAsync(try await r.sign(with: added, confirmation: confirm, store: store, pins: { pins }))
        store.states = [:]
        store.failSave = true
        await XCTAssertThrowsErrorAsync(try await r.sign(with: added, confirmation: confirm, store: store, pins: { pins }))
        XCTAssertTrue(store.states.isEmpty)
    }

    func testPendingRootInvalidatesOpenReleaseReview() async throws {
        var release = await Sample.runner().run(try Sample.request())
        let store = MemoryStateStore()
        ReviewCommit.apply(&release, store: store, pinned: ["dev": Sample.root])
        XCTAssertNoThrow(try release.checkCurrentRoot(in: store))
        try store.update(channel: "dev") {
            var state = $0
            state.recordSignedRoot(version: 2, digest: String(repeating: "a", count: 64))
            return state
        }
        XCTAssertThrowsError(try release.checkCurrentRoot(in: store)) {
            XCTAssertEqual($0 as? AppError, .stale)
        }
    }

    func testKeySlotsKeepOriginalAccountAndRefuseReplacement() throws {
        XCTAssertEqual(EnclaveSlot.legacy.id, "secure-enclave-key")
        XCTAssertNil(EnclaveSlot("bad/channel"))
        XCTAssertNil(EnclaveSlot(""))
        let a = try XCTUnwrap(EnclaveSlot("test-" + UUID().uuidString.lowercased()))
        let b = try XCTUnwrap(EnclaveSlot("test-" + UUID().uuidString.lowercased()))
        XCTAssertNotEqual(a.id, b.id)
        XCTAssertNotEqual(a.id, EnclaveSlot.legacy.id)
        try Keychain.insert(Data([1]), account: a.id)
        defer { Keychain.delete(account: a.id) }
        try Keychain.insert(Data([2]), account: b.id)
        defer { Keychain.delete(account: b.id) }
        let slots = try EnclaveSlot.stored()
        XCTAssertTrue(slots.contains(a) && slots.contains(b))
        XCTAssertThrowsError(try Keychain.insert(Data([3]), account: a.id))
        XCTAssertEqual(try Keychain.read(account: a.id), Data([1]))
        XCTAssertEqual(try Keychain.read(account: b.id), Data([2]))
    }
}

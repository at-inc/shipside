import CryptoKit
import Foundation
import Security
import XCTest
import ShipsideSignerCore
import ShipsideSigning
import ShipsideTestSupport
import ShipsideVerify

/// A tiny DER writer for synthetic certificates.
enum D {
    static func len(_ n: Int) -> [UInt8] {
        if n < 0x80 { return [UInt8(n)] }
        if n < 0x100 { return [0x81, UInt8(n)] }
        return [0x82, UInt8(n >> 8), UInt8(n & 0xFF)]
    }
    static func tlv(_ tag: UInt8, _ v: [UInt8]) -> [UInt8] { [tag] + len(v.count) + v }
    static func seq(_ parts: [UInt8]...) -> [UInt8] { tlv(0x30, parts.flatMap { $0 }) }
    static func oid(_ s: String) -> [UInt8] {
        let p = s.split(separator: ".").map { Int($0)! }
        var out: [UInt8] = [UInt8(p[0] * 40 + p[1])]
        for v in p.dropFirst(2) {
            var b: [UInt8] = [UInt8(v & 0x7F)]
            var x = v >> 7
            while x > 0 { b.insert(UInt8(x & 0x7F) | 0x80, at: 0); x >>= 7 }
            out += b
        }
        return tlv(0x06, out)
    }
    static func name(_ cn: String) -> [UInt8] {
        seq(tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0C, Array(cn.utf8)))))
    }
    static func bits(_ b: [UInt8]) -> [UInt8] { tlv(0x03, [0] + b) }
}

/// An issuing key: P-256 (CryptoKit) or RSA (Security).
enum Issuer {
    case ec(P256.Signing.PrivateKey)
    case rsa(SecKey)

    var spki: [UInt8] {
        switch self {
        case .ec(let k):
            return D.seq(D.seq(D.oid("1.2.840.10045.2.1"), D.oid("1.2.840.10045.3.1.7")), D.bits(Array(k.publicKey.x963Representation)))
        case .rsa(let k):
            let pub = SecKeyCopyExternalRepresentation(SecKeyCopyPublicKey(k)!, nil)! as Data
            return D.seq(D.seq(D.oid("1.2.840.113549.1.1.1"), [0x05, 0x00]), D.bits(Array(pub)))
        }
    }
    var algorithm: [UInt8] {
        switch self {
        case .ec: return D.seq(D.oid("1.2.840.10045.4.3.2"))
        case .rsa: return D.seq(D.oid("1.2.840.113549.1.1.11"), [0x05, 0x00])
        }
    }
    func sign(_ tbs: [UInt8]) -> [UInt8] {
        switch self {
        case .ec(let k): return Array(try! k.signature(for: Data(tbs)).derRepresentation)
        case .rsa(let k):
            return Array(SecKeyCreateSignature(k, .rsaSignatureMessagePKCS1v15SHA256, Data(tbs) as CFData, nil)! as Data)
        }
    }
}

func certificate(subject: String, issuer: String, subjectSPKI: [UInt8], signer: Issuer, extensions: [[UInt8]] = []) -> [UInt8] {
    var tbs = D.tlv(0xA0, D.tlv(0x02, [2])) + D.tlv(0x02, [1]) + signer.algorithm + D.name(issuer)
    tbs += D.seq(D.tlv(0x17, Array("250101000000Z".utf8)), D.tlv(0x17, Array("491231235959Z".utf8)))
    tbs += D.name(subject) + subjectSPKI
    if !extensions.isEmpty { tbs += D.tlv(0xA3, D.seq(extensions.flatMap { $0 })) }
    let tbsDER = D.tlv(0x30, tbs)
    return D.seq(tbsDER, signer.algorithm, D.bits(signer.sign(tbsDER)))
}

func policyExtension(pin: UInt8, touch: UInt8) -> [UInt8] {
    D.seq(D.oid(PIVAttestation.policyOID), D.tlv(0x04, [pin, touch]))
}

/// A synthetic Yubico-like chain: RSA root -> EC intermediate -> attestation of `key`.
struct Chain {
    let rootDER: [UInt8]
    let intermediatePEM: [UInt8]
    let attestPEM: [UInt8]

    init(key: TestKey, pin: UInt8 = 3, touch: UInt8 = 2, otherRoot: Bool = false) {
        let rsa = SecKeyCreateRandomKey([kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048] as CFDictionary, nil)!
        let root = Issuer.rsa(rsa)
        rootDER = certificate(subject: "Test PIV Root", issuer: "Test PIV Root", subjectSPKI: root.spki, signer: root)
        let interKey = Issuer.ec(P256.Signing.PrivateKey())
        let signingRoot = otherRoot ? Issuer.rsa(SecKeyCreateRandomKey([kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048] as CFDictionary, nil)!) : root
        let inter = certificate(subject: "Test Attestation", issuer: "Test PIV Root", subjectSPKI: interKey.spki, signer: signingRoot)
        let leafSPKI = D.seq(D.seq(D.oid("1.2.840.10045.2.1"), D.oid("1.2.840.10045.3.1.7")), D.bits(key.point))
        let leaf = certificate(subject: "YubiKey PIV Attestation 9c", issuer: "Test Attestation", subjectSPKI: leafSPKI,
                               signer: interKey, extensions: [policyExtension(pin: pin, touch: touch)])
        intermediatePEM = Array(PEM.encode(inter, label: "CERTIFICATE").utf8)
        attestPEM = Array(PEM.encode(leaf, label: "CERTIFICATE").utf8)
    }
}

final class AttestationTests: XCTestCase {
    func testChainAndPolicies() throws {
        let k = TestKey(hardware: "yubikey-piv")
        let c = Chain(key: k)
        let r = try PIVAttestation.verify(attestPEM: c.attestPEM, intermediatePEM: c.intermediatePEM, rootDER: c.rootDER, point: k.point)
        XCTAssertEqual(r.touchPolicy, 2)
        XCTAssertEqual(r.pinPolicy, 3)
        let once = Chain(key: k, pin: 2)
        XCTAssertEqual(try PIVAttestation.verify(attestPEM: once.attestPEM, intermediatePEM: once.intermediatePEM,
                                                 rootDER: once.rootDER, point: k.point).pinPolicy, 2)
        // Another key, another root, weak policies.
        XCTAssertThrowsError(try PIVAttestation.verify(attestPEM: c.attestPEM, intermediatePEM: c.intermediatePEM, rootDER: c.rootDER, point: TestKey().point))
        XCTAssertThrowsError(try PIVAttestation.verify(attestPEM: c.attestPEM, intermediatePEM: c.intermediatePEM, rootDER: Chain(key: k).rootDER, point: k.point))
        let forged = Chain(key: k, otherRoot: true)
        XCTAssertThrowsError(try PIVAttestation.verify(attestPEM: forged.attestPEM, intermediatePEM: forged.intermediatePEM, rootDER: forged.rootDER, point: k.point))
        for (pin, touch) in [(UInt8(1), UInt8(2)), (3, 1), (3, 3)] {
            let w = Chain(key: k, pin: pin, touch: touch)
            XCTAssertThrowsError(try PIVAttestation.verify(attestPEM: w.attestPEM, intermediatePEM: w.intermediatePEM, rootDER: w.rootDER, point: k.point))
        }
    }

    /// Firmware 5.7.4+: f9 -> PIV attestation intermediate -> attestation intermediate -> root, where only
    /// f9 comes from the ledger and the two links are pinned.
    func testChainThroughPinnedIntermediates() throws {
        let k = TestKey(hardware: "yubikey-piv")
        func rsa() -> Issuer { .rsa(SecKeyCreateRandomKey([kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048] as CFDictionary, nil)!) }
        let root = rsa(), mid = rsa(), piv = rsa()
        let f9Key = Issuer.ec(P256.Signing.PrivateKey())
        let rootDER = certificate(subject: "Test Attestation Root 1", issuer: "Test Attestation Root 1", subjectSPKI: root.spki, signer: root)
        let midDER = certificate(subject: "Test Attestation Intermediate B 1", issuer: "Test Attestation Root 1", subjectSPKI: mid.spki, signer: root)
        let pivDER = certificate(subject: "Test PIV Attestation B2 1", issuer: "Test Attestation Intermediate B 1", subjectSPKI: piv.spki, signer: mid)
        let f9 = certificate(subject: "Test PIV Attestation", issuer: "Test PIV Attestation B2 1", subjectSPKI: f9Key.spki, signer: piv)
        let leafSPKI = D.seq(D.seq(D.oid("1.2.840.10045.2.1"), D.oid("1.2.840.10045.3.1.7")), D.bits(k.point))
        let leaf = certificate(subject: "YubiKey PIV Attestation 9c", issuer: "Test PIV Attestation", subjectSPKI: leafSPKI,
                               signer: f9Key, extensions: [policyExtension(pin: 3, touch: 2)])
        let attestPEM = Array(PEM.encode(leaf, label: "CERTIFICATE").utf8)
        let f9PEM = Array(PEM.encode(f9, label: "CERTIFICATE").utf8)
        func verify(_ trust: YubicoAttestationTrust) throws -> PIVAttestation.Result {
            try PIVAttestation.verify(attestPEM: attestPEM, intermediatePEM: f9PEM, trust: trust, point: k.point)
        }
        XCTAssertEqual(try verify(YubicoAttestationTrust(roots: [rootDER], intermediates: [pivDER, midDER])).touchPolicy, 2)
        // Every link must be pinned: the root alone, or a missing link, is not enough.
        XCTAssertThrowsError(try verify(YubicoAttestationTrust(roots: [rootDER])))
        XCTAssertThrowsError(try verify(YubicoAttestationTrust(roots: [rootDER], intermediates: [pivDER])))
        XCTAssertThrowsError(try verify(YubicoAttestationTrust(roots: [rootDER], intermediates: [midDER])))
        // A pinned intermediate is a link, never an anchor.
        XCTAssertThrowsError(try verify(YubicoAttestationTrust(roots: [midDER], intermediates: [pivDER]).withoutRoots()))
        // Another root with the same name does not anchor the chain.
        let other = rsa()
        let otherRoot = certificate(subject: "Test Attestation Root 1", issuer: "Test Attestation Root 1", subjectSPKI: other.spki, signer: other)
        XCTAssertThrowsError(try verify(YubicoAttestationTrust(roots: [otherRoot], intermediates: [pivDER, midDER])))
    }

    func testBundledPins() throws {
        let t = try YubicoPIVRootCA.trust()
        XCTAssertEqual(t.roots.count, 2)
        XCTAssertEqual(t.intermediates.count, 5)
        XCTAssertEqual(Set(YubicoPIVRootCA.pinned.map(\.sha256)), [
            "63ece914e54dd87915f34033c85af4c0696ba1512f8add66ced738331207b546",  // PIV Root CA Serial 263751
            "62760c6a6ef91679f454c8902b80fd009825b3f25da90f1fbace2ec6586cd5a8",  // Attestation Root 1
            "4698a1d3389c3ec60016c216250f1d0439922832d65142327436376dc2942b55",  // Attestation Intermediate A 1
            "d4cc3f456fdaf4e7812a21aab1dfe9d8e27d24e2fd2d6f21c9940109f0daa754",  // Attestation Intermediate B 1
            "6de693f05376f5d8ca29069261e1c8626c75d503bd2edbfd75354cad1f722870",  // PIV Attestation A 1
            "2d55b7998f4e42569d6d8fa382b6dc77d1dacf07358b19701163892922b17052",  // PIV Attestation B 1
            "0c90b7d184a36edf50a35f9be935f0c5689bfdcfe5bdd073366cafb49061a440",  // PIV Attestation B2 1
        ])
    }

    /// A real YubiKey's evidence against the bundled pins: SHIPSIDE_YUBIKEY_ATTEST_DIR holds attest.pem and
    /// intermediate.pem from `shipside-signer attest --yubikey`; SHIPSIDE_YUBIKEY_POINT the key's point (hex).
    func testRealDeviceEvidence() throws {
        let env = ProcessInfo.processInfo.environment
        guard let dir = env["SHIPSIDE_YUBIKEY_ATTEST_DIR"], let pointHex = env["SHIPSIDE_YUBIKEY_POINT"] else {
            throw XCTSkip("set SHIPSIDE_YUBIKEY_ATTEST_DIR and SHIPSIDE_YUBIKEY_POINT to check a real YubiKey")
        }
        let attest = Array(try Data(contentsOf: URL(fileURLWithPath: dir + "/attest.pem")))
        let inter = Array(try Data(contentsOf: URL(fileURLWithPath: dir + "/intermediate.pem")))
        let r = try PIVAttestation.verify(attestPEM: attest, intermediatePEM: inter, trust: try YubicoPIVRootCA.trust(),
                                          point: try XCTUnwrap(Hex.decode(pointHex)))
        print("real YubiKey: PIN policy \(r.pinPolicy), touch policy \(r.touchPolicy)")
    }
}

private extension YubicoAttestationTrust {
    /// The same certificates with the would-be anchors moved to the links, so nothing anchors.
    func withoutRoots() -> YubicoAttestationTrust { YubicoAttestationTrust(roots: [], intermediates: intermediates + roots) }
}

final class AttestAPDUTests: XCTestCase {
    func testAttestCommandsWithCannedResponses() async throws {
        XCTAssertEqual(PIV.attestCommand(), [0x00, 0xF9, 0x9C, 0x00, 0x00])
        XCTAssertEqual(PIV.getDataCommand(object: PIV.attestationCertificateObject),
                       [0x00, 0xCB, 0x3F, 0xFF, 0x05, 0x5C, 0x03, 0x5F, 0xFF, 0x01, 0x00])
        let k = TestKey(hardware: "yubikey-piv")
        let chain = Chain(key: k)
        let attestDER = try PEM.decode(chain.attestPEM, label: "CERTIFICATE")
        let interDER = try PEM.decode(chain.intermediatePEM, label: "CERTIFICATE")
        let object = D.tlv(0x53, D.tlv(0x70, interDER) + [0x71, 0x01, 0x00, 0xFE, 0x00])
        var pending: [UInt8] = []
        func respond(_ data: [UInt8]) -> [UInt8] {
            if data.count > 200 { pending = Array(data[200...]); return Array(data[..<200]) + [0x61, UInt8(min(pending.count, 255))] }
            return data + [0x90, 0x00]
        }
        let client = PIVClient { apdu in
            switch (apdu[1], apdu[2]) {
            case (0xA4, _): return [0x90, 0x00]
            case (0xF9, 0x9C): return respond(attestDER)
            case (0xCB, 0x3F): return respond(object)
            case (0xC0, _): let p = pending; pending = []; return respond(p)
            default: return [0x6D, 0x00]
            }
        }
        try await client.select()
        let gotAttest = try await client.attestation()
        let gotInter = try await client.attestationIntermediate()
        XCTAssertEqual(gotAttest, attestDER)
        XCTAssertEqual(gotInter, interDER)
        // What `attest` writes verifies.
        let written = (Array(PEM.encode(attestDER, label: "CERTIFICATE").utf8), Array(PEM.encode(interDER, label: "CERTIFICATE").utf8))
        XCTAssertNoThrow(try PIVAttestation.verify(attestPEM: written.0, intermediatePEM: written.1, rootDER: chain.rootDER, point: k.point))
        XCTAssertThrowsError(try PIV.parseCertificateObject([0x53, 0x05, 0x70, 0x01, 0x00, 0x71, 0x01]))
    }
}

final class HolderReviewTests: XCTestCase {
    /// A root payload with holders, from a fixture's world.
    func root(_ f: LedgerFixture, version: UInt64, keys: [TestKey], rootRole: [TestKey], threshold: UInt64 = 2,
              holders: [String: [TestKey]]) -> [UInt8] {
        var v = f.w.rootValue(version: version, keys: rootRole, threshold: threshold).objectValue!
        v["keys"] = keyMap(keys)
        var ext = v["x-shipside"]!.objectValue!
        ext["holders"] = .object(holders.mapValues { .object(["keys": .array($0.map { .string($0.id) })]) })
        v["x-shipside"] = .object(ext)
        return canon(.object(v))
    }

    func writeSig(_ f: LedgerFixture, version: UInt64, key: TestKey, payload: [UInt8]) throws {
        let d = ShipsideCrypto.signingDigest(payloadType: PayloadType.tuf, payload: payload)
        try f.write("trust/root/sigs/\(version)/\(key.id).json", signatureFile(keyId: key.id, der: key.sign(d)))
    }

    func testAddingAKeyToAHolder() async throws {
        let f = try LedgerFixture()
        let (a, b, c) = (f.w.rootKeys[0], f.w.rootKeys[1], f.w.rootKeys[2])
        let phone = TestKey(hardware: "yubikey-piv")
        let pinned = root(f, version: 1, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a], "bob": [b], "carol": [c]])
        let v2 = root(f, version: 2, keys: [a, phone, b, c], rootRole: [a, b, c], holders: ["alice": [a, phone], "bob": [b], "carol": [c]])
        try f.write("trust/root/2.payload.json", v2)
        let chain = Chain(key: phone)
        try f.write("trust/enrolment/\(phone.id)/attest.pem", chain.attestPEM)
        try f.write("trust/enrolment/\(phone.id)/intermediate.pem", chain.intermediatePEM)
        func review() async -> MetadataReview {
            var req = MetadataReviewRequest(ledger: f.ledger, kind: "root", version: 2, trustedRoot: pinned, state: ShipsideSignerState(),
                                            channel: "production", logSource: f.logSource)
            req.yubicoTrust = YubicoAttestationTrust(roots: [chain.rootDER])
            return await reviewMetadata(req, now: f.w.now)
        }
        var r = await review()
        XCTAssertTrue(r.passed, r.render())
        let text = r.render()
        XCTAssertTrue(text.contains("~ holder alice (existing): +[\(phone.id)] -[]"), text)
        XCTAssertEqual(r.ownHolderGains(point: a.point), [phone.id])  // alice's signature is her consent
        XCTAssertEqual(r.ownHolderGains(point: b.point), [])
        XCTAssertTrue(text.contains("YubiKey attestation verifies"), text)
        XCTAssertEqual(r.stillRequired.count, 2, "\(r.stillRequired)")  // phone's proof of possession, alice's consent
        // The new key may sign: its proof of possession.
        XCTAssertEqual(r.signingKeyId(for: phone.point)?.proofOfPossession, true)
        XCTAssertEqual(r.signingKeyId(for: a.point)?.proofOfPossession, false)
        XCTAssertNil(r.signingKeyId(for: TestKey().point))
        try writeSig(f, version: 2, key: phone, payload: v2)
        r = await review()
        XCTAssertEqual(r.stillRequired.count, 1, "\(r.stillRequired)")
        XCTAssertTrue(r.stillRequired[0].contains("consent of holder alice"))
        try writeSig(f, version: 2, key: a, payload: v2)
        r = await review()
        XCTAssertTrue(r.stillRequired.isEmpty, "\(r.stillRequired)")
        XCTAssertEqual(holderDescription(root: try RootMetadata.parse(try ShipsideJSON.parse(v2).get()).get(), point: phone.point),
                       "your holder: alice (key 2 of 2)")

        // Missing or wrong evidence, and non-hardware keys outside dev channels, refuse.
        try FileManager.default.removeItem(at: f.dir.appendingPathComponent("trust/enrolment/\(phone.id)/attest.pem"))
        let r2 = await review()
        XCTAssertTrue(r2.failures.joined().contains("no enrolment evidence"), r2.failures.joined())
        let devKey = TestKey(hardware: "dev")
        try f.write("trust/root/2.payload.json", root(f, version: 2, keys: [a, devKey, b, c], rootRole: [a, b, c],
                                                       holders: ["alice": [a, devKey], "bob": [b], "carol": [c]]))
        let r3 = await review()
        XCTAssertTrue(r3.failures.joined().contains("only yubikey-piv and secure-enclave"), r3.failures.joined())
        // Secure Enclave: no ledger evidence; listed for interactive confirmation (own holder or ceremony call).
        let se = TestKey(hardware: "secure-enclave")
        try f.write("trust/root/2.payload.json", root(f, version: 2, keys: [a, se, b, c], rootRole: [a, b, c],
                                                       holders: ["alice": [a, se], "bob": [b], "carol": [c]]))
        try f.write("ceremonies/2026-11-26.md", Array("Enrolled \(se.id) (secure-enclave)\n".utf8))
        let r4 = await review()
        XCTAssertTrue(r4.passed, r4.render())
        XCTAssertEqual(r4.secureEnclaveKeys.map(\.keyId), [se.id])
        XCTAssertEqual(r4.secureEnclaveKeys.map(\.holder), ["alice"])
        // A new signer is labelled for the ceremony call.
        let nina = TestKey(hardware: "secure-enclave")
        try f.write("trust/root/2.payload.json", root(f, version: 2, keys: [a, b, c, nina], rootRole: [a, b, c],
                                                       holders: ["alice": [a], "bob": [b], "carol": [c], "nina": [nina]]))
        let r5 = await review()
        XCTAssertTrue(r5.render().contains("+ holder nina: keys [\(nina.id)]   NEW SIGNER: confirm on a ceremony call"), r5.render())
    }

    /// The first holder registry grouping an existing key with a new one needs that key's consent.
    func testFirstRegistryConsent() async throws {
        let f = try LedgerFixture()
        let (a, b, c) = (f.w.rootKeys[0], f.w.rootKeys[1], f.w.rootKeys[2])
        let se = TestKey(hardware: "secure-enclave")
        let v2 = root(f, version: 2, keys: [a, se, b, c], rootRole: [a, b, c], holders: ["alice": [a, se], "bob": [b], "carol": [c]])
        try f.write("trust/root/2.payload.json", v2)
        func review() async -> MetadataReview {
            await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "root", version: 2, trustedRoot: f.pinnedRoot,
                                                       state: ShipsideSignerState(), channel: "production", logSource: f.logSource), now: f.w.now)
        }
        var r = await review()
        XCTAssertTrue(r.passed, r.render())
        XCTAssertTrue(r.render().contains("FIRST holder registry"))
        XCTAssertTrue(r.render().contains("existing key \(a.id) is named under holder alice"), r.render())
        XCTAssertEqual(r.stillRequired.count, 4, "\(r.stillRequired)")  // a, b, c sign their names; se proves possession
        XCTAssertTrue(r.stillRequired.contains { $0.contains(a.id) && $0.contains("alice") })
        try writeSig(f, version: 2, key: a, payload: v2)
        try writeSig(f, version: 2, key: se, payload: v2)
        r = await review()
        XCTAssertEqual(r.stillRequired.count, 2, "\(r.stillRequired)")
        try writeSig(f, version: 2, key: b, payload: v2)
        try writeSig(f, version: 2, key: c, payload: v2)
        r = await review()
        XCTAssertTrue(r.stillRequired.isEmpty, "\(r.stillRequired)")
    }

    /// Pre-checks cover every verifier rule that no signature can fix (renames, history, rootOnly, first registry).
    func testStructuralRulesRefuseBeforeSigning() async throws {
        let f = try LedgerFixture()
        let (a, b, c) = (f.w.rootKeys[0], f.w.rootKeys[1], f.w.rootKeys[2])
        let pinned = root(f, version: 1, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a], "bob": [b], "carol": [c]])
        func review(_ v: UInt64 = 2) async -> MetadataReview {
            await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "root", version: v, trustedRoot: pinned, state: ShipsideSignerState(),
                                                       channel: "production", logSource: f.logSource, devChannel: true), now: f.w.now)
        }
        try f.write("trust/root/2.payload.json", root(f, version: 2, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a], "bob": [b], "dave": [c]]))
        let rename = await review()
        XCTAssertTrue(rename.failures.joined().contains("a rename"), rename.failures.joined())
        // History: c leaves carol in v2 (published), then reappears under bob in v3.
        let v2 = root(f, version: 2, keys: [a, b], rootRole: [a, b], holders: ["alice": [a], "bob": [b]])
        let env2 = f.w.envelope(type: PayloadType.tuf, payload: v2, signers: [a, b], rekorSigner: a)
        try FileManager.default.removeItem(at: f.dir.appendingPathComponent("trust/root/2.payload.json"))
        try f.write("trust/root/2.json", canon(env2))
        try f.write("trust/root/3.payload.json", root(f, version: 3, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a], "bob": [b, c]]))
        let hist = await review(3)
        XCTAssertTrue(hist.failures.joined().contains("reappears under bob"), hist.failures.joined())
        // The first registry may not drop or merge existing keys.
        let g = try LedgerFixture()
        try g.write("trust/root/2.payload.json", root(g, version: 2, keys: [g.w.rootKeys[0], g.w.rootKeys[1], g.w.rootKeys[2]],
                                                       rootRole: Array(g.w.rootKeys), holders: ["alice": [g.w.rootKeys[0], g.w.rootKeys[1]], "carol": [g.w.rootKeys[2]]]))
        let merged = await reviewMetadata(MetadataReviewRequest(ledger: g.ledger, kind: "root", version: 2, trustedRoot: g.pinnedRoot, state: ShipsideSignerState(),
                                                                channel: "production", logSource: g.logSource), now: g.w.now)
        XCTAssertTrue(merged.failures.joined().contains("two existing keys"), merged.failures.joined())
    }

    /// alice = {laptop, phone}; v2 sets alice = {phone, mallory}; alice signs with the laptop the root
    /// removes. That signature is still alice's consent, so she is asked to confirm mallory's key.
    func testRetiringKeyStillConsents() async throws {
        let f = try LedgerFixture()
        let (b, c) = (f.w.rootKeys[1], f.w.rootKeys[2])
        let laptop = f.w.rootKeys[0], phone = TestKey(hardware: "secure-enclave"), mallory = TestKey(hardware: "secure-enclave")
        let pinned = root(f, version: 1, keys: [laptop, phone, b, c], rootRole: [laptop, b, c],
                          holders: ["alice": [laptop, phone], "bob": [b], "carol": [c]])
        try f.write("trust/root/2.payload.json", root(f, version: 2, keys: [phone, mallory, b, c], rootRole: [phone, b, c],
                                                       holders: ["alice": [phone, mallory], "bob": [b], "carol": [c]]))
        let r = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "root", version: 2, trustedRoot: pinned, state: ShipsideSignerState(),
                                                           channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertTrue(r.passed, r.render())
        XCTAssertEqual(r.ownHolderGains(point: laptop.point), [mallory.id])
        XCTAssertEqual(r.ownHolderGains(point: phone.point), [mallory.id])
        XCTAssertEqual(r.ownHolderGains(point: b.point), [])
    }

    /// Ledger roots v1 (carol = {c}) and v2 (carol removed, pinned). History from v1 is used.
    func pinnedV2Ledger() throws -> (LedgerFixture, [UInt8]) {
        let f = try LedgerFixture()
        let (a, b, c) = (f.w.rootKeys[0], f.w.rootKeys[1], f.w.rootKeys[2])
        let v1 = root(f, version: 1, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a], "bob": [b], "carol": [c]])
        let v2 = root(f, version: 2, keys: [a, b], rootRole: [a, b], holders: ["alice": [a], "bob": [b]])
        try f.write("trust/root/1.json", canon(f.w.envelope(type: PayloadType.tuf, payload: v1, signers: [a, b, c])))
        try f.write("trust/root/2.json", canon(f.w.envelope(type: PayloadType.tuf, payload: v2, signers: [a, b], rekorSigner: a)))
        f.genesis = Hex.encode(ShipsideCrypto.sha256(v1))
        return (f, v2)
    }

    func reviewV3(_ f: LedgerFixture, pinned: [UInt8]) async -> MetadataReview {
        await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "root", version: 3, trustedRoot: pinned, state: ShipsideSignerState(),
                                                   channel: "production", logSource: f.logSource, devChannel: true), now: f.w.now)
    }

    /// A move hidden before the pinned root: c was carol's in v1; the draft v3 puts it under bob.
    func testMoveBeforeThePinnedRootIsRefused() async throws {
        let (f, v2) = try pinnedV2Ledger()
        let (a, b, c) = (f.w.rootKeys[0], f.w.rootKeys[1], f.w.rootKeys[2])
        try f.write("trust/root/3.payload.json", root(f, version: 3, keys: [a, b, c], rootRole: [a, b], holders: ["alice": [a], "bob": [b, c]]))
        let r = await reviewV3(f, pinned: v2)
        XCTAssertFalse(r.passed)
        XCTAssertTrue(r.failures.joined().contains("was under holder carol and reappears under bob"), r.failures.joined())
        // The ledger's chain must reach the pinned root's bytes exactly.
        let other = root(f, version: 2, keys: [a, b], rootRole: [a, b], threshold: 1, holders: ["alice": [a], "bob": [b]])
        try f.write("trust/root/2.json", canon(f.w.envelope(type: PayloadType.tuf, payload: other, signers: [a, b], rekorSigner: a)))
        let r2 = await reviewV3(f, pinned: v2)
        XCTAssertTrue(r2.failures.joined().contains("E_TRUST"), r2.failures.joined())
        // A missing v1 refuses too.
        try FileManager.default.removeItem(at: f.dir.appendingPathComponent("trust/root/1.json"))
        let r3 = await reviewV3(f, pinned: v2)
        XCTAssertTrue(r3.failures.joined().contains("trust/root/1.json is missing"), r3.failures.joined())
    }

    /// A forged pre-pin chain v1' -> v2 (ending at the pinned bytes) that erases carol's removal is
    /// refused: v1' is not the genesis root from the ceremony record.
    func testForgedPrePinChainIsRefused() async throws {
        let (f, v2) = try pinnedV2Ledger()
        let (a, b) = (f.w.rootKeys[0], f.w.rootKeys[1])
        let n = TestKey()
        let forgedV1 = root(f, version: 1, keys: [a, b], rootRole: [a, b], holders: ["alice": [a], "bob": [b]])
        try f.write("trust/root/1.json", canon(f.w.envelope(type: PayloadType.tuf, payload: forgedV1, signers: [a, b])))
        try f.write("trust/root/3.payload.json", root(f, version: 3, keys: [a, b, n], rootRole: [a, b, n], holders: ["alice": [a], "bob": [b], "carol": [n]]))
        let r = await reviewV3(f, pinned: v2)
        XCTAssertFalse(r.passed)
        XCTAssertTrue(r.failures.joined().contains("not the genesis root"), r.failures.joined())
        // Without a recorded genesis, a pin above v1 refuses.
        f.genesis = nil
        let r2 = await reviewV3(f, pinned: v2)
        XCTAssertTrue(r2.failures.joined().contains("no genesis root is configured"), r2.failures.joined())
    }

    /// `config --genesis`: recorded at pin time, required above v1, and the migration message.
    func testGenesisConfig() throws {
        let (f, v2) = try pinnedV2Ledger()
        let home = SignerHome(directory: f.dir.appendingPathComponent("home"))
        let v1 = try XCTUnwrap(try Envelope.open(try ShipsideJSON.parse(Array(FileManager.default.contents(atPath: f.path("trust/root/1.json"))!)).get(),
                                                 expectedType: PayloadType.tuf).get().payload)
        XCTAssertThrowsError(try home.pinRoot(channel: "production", payload: v2, replace: false, devOrStaging: false))
        XCTAssertThrowsError(try home.pinRoot(channel: "production", payload: v2, replace: false, devOrStaging: false, genesis: v2))
        _ = try home.pinRoot(channel: "production", payload: v2, replace: false, devOrStaging: false, genesis: v1)
        XCTAssertEqual(try home.genesis(channel: "production"), Hex.encode(ShipsideCrypto.sha256(v1)))
        // A config written before genesis digests: the fixed migration message.
        var cfg = try home.config(channel: "production")
        cfg.genesisSHA256 = nil
        try home.save(cfg, channel: "production")
        XCTAssertThrowsError(try home.genesis(channel: "production")) { e in
            XCTAssertTrue("\(e)".contains("run: shipside-signer config --channel production --genesis"), "\(e)")
        }
        try home.setGenesis(channel: "production", genesis: v1)
        XCTAssertNoThrow(try home.genesis(channel: "production"))
        XCTAssertThrowsError(try home.setGenesis(channel: "production", genesis: canon(f.w.rootValue())))
        // A pin at v1 is its own genesis.
        let h2 = SignerHome(directory: f.dir.appendingPathComponent("home2"))
        _ = try h2.pinRoot(channel: "production", payload: v1, replace: false, devOrStaging: false)
        XCTAssertEqual(try h2.genesis(channel: "production"), Hex.encode(ShipsideCrypto.sha256(v1)))
    }

    /// Holder ids are never reused: carol was removed in v2, and a new "carol" in v3 is refused.
    func testHolderIdReuseIsRefused() async throws {
        let (f, v2) = try pinnedV2Ledger()
        let (a, b) = (f.w.rootKeys[0], f.w.rootKeys[1])
        let n = TestKey()
        try f.write("trust/root/3.payload.json", root(f, version: 3, keys: [a, b, n], rootRole: [a, b, n], holders: ["alice": [a], "bob": [b], "carol": [n]]))
        let r = await reviewV3(f, pinned: v2)
        XCTAssertTrue(r.failures.joined().contains("holder id carol was removed in an earlier root and reappears"), r.failures.joined())
        try f.write("trust/root/3.payload.json", root(f, version: 3, keys: [a, b, n], rootRole: [a, b, n], holders: ["alice": [a], "bob": [b], "nina": [n]]))
        let ok = await reviewV3(f, pinned: v2)
        XCTAssertTrue(ok.passed, ok.render())
    }

    func testMovesAndDroppedRegistryRefuse() async throws {
        let f = try LedgerFixture()
        let (a, b, c) = (f.w.rootKeys[0], f.w.rootKeys[1], f.w.rootKeys[2])
        let pinned = root(f, version: 1, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a], "bob": [b], "carol": [c]])
        try f.write("trust/root/2.payload.json", root(f, version: 2, keys: [a, b, c], rootRole: [a, b, c], holders: ["alice": [a, b], "carol": [c]]))
        let r = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "root", version: 2, trustedRoot: pinned, state: ShipsideSignerState(),
                                                           channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertTrue(r.failures.joined().contains("moves from holder bob to alice"), r.failures.joined())
        try f.write("trust/root/2.payload.json", canon(f.w.rootValue(version: 2)))
        let r2 = await reviewMetadata(MetadataReviewRequest(ledger: f.ledger, kind: "root", version: 2, trustedRoot: pinned, state: ShipsideSignerState(),
                                                            channel: "production", logSource: f.logSource), now: f.w.now)
        XCTAssertTrue(r2.failures.joined().contains("drops the holder registry"), r2.failures.joined())
    }
}

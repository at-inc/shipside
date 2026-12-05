import Foundation

/// RFC 3161 timestamp tokens (CMS SignedData over TSTInfo), as GitHub's Sigstore instance and
/// the public-good TSA issue them.
enum RFC3161 {
    struct Proven {
        let genTime: Date
        let authority: PinnedAuthority
    }

    struct Token {
        let tstInfo: ArraySlice<UInt8>  // eContent octets
        let genTime: Date
        let imprintAlgorithm: String
        let imprint: [UInt8]
        let digestAlgorithm: HashAlgorithm
        let signedAttrsDER: [UInt8]     // re-tagged as SET OF for signature verification
        let messageDigest: [UInt8]
        let signatureHash: HashAlgorithm
        let signature: [UInt8]
        let sidIssuer: ArraySlice<UInt8>?
        let sidSerial: [UInt8]?
        let sidKeyIdentifier: [UInt8]?
        let embeddedCertificates: [Certificate]
    }

    /// Verifies `der` (a TimeStampResp or a bare TimeStampToken) as a timestamp over
    /// `signature` (the DSSE signature bytes) from one of `authorities`.
    static func verify(_ der: [UInt8], over signature: [UInt8], authorities: [PinnedAuthority]) throws -> Proven {
        let code = ProvenanceCode.timestamp
        let token = try mapping(code, "timestamp token") { try parse(der) }

        guard token.imprintAlgorithm == OID.sha256, token.imprint == sha256(signature) else {
            throw fail(code, "timestamp is over other data")
        }
        guard token.messageDigest == token.digestAlgorithm.digest(token.tstInfo) else {
            throw fail(code, "signed attributes do not cover the TSTInfo")
        }

        for authority in authorities where authority.covers(token.genTime) {
            // The signing certificate is the authority's own leaf, or an embedded certificate
            // that must chain to the authority's root.
            let candidates = [authority.chain[0]] + token.embeddedCertificates
            for cert in candidates where matchesSID(cert, token) {
                guard cert.publicKey.verify(signature: token.signature, message: token.signedAttrsDER, hash: token.signatureHash) else {
                    continue
                }
                // RFC 3161 §2.3: the TSA certificate has exactly one, critical, EKU: timeStamping.
                guard let eku = cert.extensions[OID.extKeyUsage], eku.critical,
                      (try? cert.extendedKeyUsages()) == [OID.ekuTimeStamping] else { continue }
                guard cert.isValid(at: token.genTime) else { continue }
                if ChainValidator.validate(leaf: cert, authority: authority, at: token.genTime) {
                    return Proven(genTime: token.genTime, authority: authority)
                }
            }
        }
        throw fail(code, "timestamp is not signed by a pinned timestamp authority")
    }

    static func matchesSID(_ cert: Certificate, _ t: Token) -> Bool {
        if let issuer = t.sidIssuer, let serial = t.sidSerial {
            return Array(issuer) == Array(cert.issuerRaw) && serial == cert.serial
        }
        if let ski = t.sidKeyIdentifier, let ext = cert.extensions["2.5.29.14"],
           let node = try? DERNode.parse(ext.value), let v = try? node.octetString() {
            return Array(v) == ski
        }
        return false
    }

    static func parse(_ der: [UInt8]) throws -> Token {
        var node = try DERNode.parse(der)
        var parts = try node.elements()
        // TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken ContentInfo OPTIONAL }
        if parts.first?.tag == 0x30 {
            let status = try parts[0].elements()
            guard let s = status.first, try s.smallInteger() <= 1 else { throw fail(ProvenanceCode.timestamp, "timestamp not granted") }
            guard parts.count == 2 else { throw fail(ProvenanceCode.timestamp, "response carries no token") }
            node = parts[1]
            parts = try node.elements()
        }
        // ContentInfo ::= SEQUENCE { contentType, [0] EXPLICIT content }
        guard parts.count == 2, try parts[0].oid() == OID.signedData, parts[1].tag == 0xA0 else {
            throw DERError.malformed("content info")
        }
        let sd = try parts[1].explicitChild().elements()
        guard sd.count >= 4 else { throw DERError.malformed("signed data") }
        let encap = try sd[2].elements()
        guard encap.count == 2, try encap[0].oid() == OID.tstInfo, encap[1].tag == 0xA0 else {
            throw DERError.malformed("encapsulated content is not TSTInfo")
        }
        let tstInfo = try encap[1].explicitChild().octetString()

        var certs: [Certificate] = []
        var idx = 3
        while idx < sd.count, sd[idx].tag == 0xA0 || sd[idx].tag == 0xA1 {
            if sd[idx].tag == 0xA0 {
                for c in try sd[idx].children() where c.tag == 0x30 { certs.append(try Certificate(der: c.raw)) }
            }
            idx += 1
        }
        guard idx == sd.count - 1 else { throw DERError.malformed("signer infos") }
        let signers = try sd[idx].elements(0x31)
        guard signers.count == 1 else { throw DERError.malformed("expected one signer") }
        let si = try signers[0].elements()
        guard si.count >= 6 else { throw DERError.malformed("signer info") }

        var sidIssuer: ArraySlice<UInt8>?, sidSerial: [UInt8]?, sidKey: [UInt8]?
        if si[1].tag == 0x30 {
            let ias = try si[1].elements()
            guard ias.count == 2 else { throw DERError.malformed("issuer and serial") }
            sidIssuer = try ias[0].expect(0x30).raw
            sidSerial = try ias[1].unsignedInteger()
        } else if si[1].tag == 0x80 {
            sidKey = Array(si[1].value)
        } else {
            throw DERError.malformed("signer identifier")
        }
        let digestAlg = try HashAlgorithm(digestOID: si[2].elements()[0].oid())
        guard si[3].tag == 0xA0 else { throw DERError.malformed("signed attributes required") }
        var signedAttrs = Array(si[3].raw)
        signedAttrs[0] = 0x31

        var messageDigest: [UInt8]?
        var contentTypeOK = false
        var seenContentType = false
        for attr in try si[3].children() {
            let a = try attr.elements()
            guard a.count == 2 else { throw DERError.malformed("attribute") }
            let values = try a[1].elements(0x31)
            switch try a[0].oid() {
            case OID.contentType:
                guard !seenContentType, values.count == 1 else { throw DERError.malformed("content type attribute") }
                seenContentType = true
                contentTypeOK = try values[0].oid() == OID.tstInfo
            case OID.messageDigest:
                guard messageDigest == nil, values.count == 1 else { throw DERError.malformed("message digest attribute") }
                messageDigest = Array(try values[0].octetString())
            default:
                break
            }
        }
        guard contentTypeOK, let md = messageDigest else { throw DERError.malformed("missing signed attributes") }

        let sigAlgOID = try si[4].elements()[0].oid()
        let sigHash: HashAlgorithm = sigAlgOID == OID.ecPublicKey ? digestAlg : try HashAlgorithm(signatureOID: sigAlgOID)
        let signature = Array(try si[5].octetString())

        // TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber, genTime, ... }
        let tst = try DERNode.parse(tstInfo).elements()
        guard tst.count >= 5, try tst[0].smallInteger() == 1 else { throw DERError.malformed("tst info") }
        _ = try tst[1].oid()
        let mi = try tst[2].elements()
        guard mi.count == 2 else { throw DERError.malformed("message imprint") }
        let imprintAlg = try mi[0].elements()[0].oid()
        let imprint = Array(try mi[1].octetString())
        guard tst[4].tag == 0x18 else { throw DERError.malformed("genTime") }
        let genTime = try tst[4].time()

        return Token(
            tstInfo: tstInfo, genTime: genTime, imprintAlgorithm: imprintAlg, imprint: imprint,
            digestAlgorithm: digestAlg, signedAttrsDER: signedAttrs, messageDigest: md,
            signatureHash: sigHash, signature: signature, sidIssuer: sidIssuer, sidSerial: sidSerial,
            sidKeyIdentifier: sidKey, embeddedCertificates: certs
        )
    }
}

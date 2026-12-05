import Foundation
import Security

enum ChainValidator {
    /// Validates `leaf` against one pinned authority: SecTrust with the authority's root as the
    /// only anchor, its other certificates as intermediates, the basic X.509 policy, no network
    /// and the verify date set to the proven signing time.
    static func validate(leaf: Certificate, authority: PinnedAuthority, at time: Date) -> Bool {
        // The authority's chain may start with the leaf itself (TSA chains list the TSA
        // certificate first); SecTrust is given it only once.
        let intermediates = authority.intermediates.filter { $0.der != leaf.der }
        guard let leafRef = SecCertificateCreateWithData(nil, Data(leaf.der) as CFData),
              let anchor = SecCertificateCreateWithData(nil, Data(authority.root.der) as CFData) else {
            return false
        }
        var certs: [SecCertificate] = [leafRef]
        for c in intermediates {
            guard let ref = SecCertificateCreateWithData(nil, Data(c.der) as CFData) else { return false }
            certs.append(ref)
        }
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(certs as CFArray, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
              let trust else { return false }
        guard SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
              SecTrustSetVerifyDate(trust, time as CFDate) == errSecSuccess else { return false }
        var error: CFError?
        guard SecTrustEvaluateWithError(trust, &error) else { return false }
        // The evaluated chain must end at the pinned root.
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let last = chain.last else {
            return false
        }
        return (SecCertificateCopyData(last) as Data) == Data(authority.root.der)
    }

    /// Validates against every pinned authority whose window covers `time`.
    static func validate(leaf: Certificate, authorities: [PinnedAuthority], at time: Date) -> PinnedAuthority? {
        authorities.first { $0.covers(time) && validate(leaf: leaf, authority: $0, at: time) }
    }
}

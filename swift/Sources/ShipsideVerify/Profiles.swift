// Product profiles (FORMAT Appendix A): strict typed accessors for `custom`.

/// The `nitro` profile (FORMAT A.1): SHA-384 PCR measurements of an enclave image.
public struct NitroMeasurements: Equatable, Sendable {
    /// 48 bytes each.
    public let pcr0: [UInt8]
    public let pcr1: [UInt8]
    public let pcr2: [UInt8]
}

/// Parses `custom` as the `nitro` profile: exactly `{"nitro":{"pcr0":…,"pcr1":…,"pcr2":…}}`,
/// each 96 lowercase hex characters. Anything else is `.schema`.
public func nitroMeasurements(_ s: ReleaseStatement) -> Result<NitroMeasurements, ShipsideError> {
    nitroMeasurements(custom: s.custom)
}

/// As `nitroMeasurements(_:)`, over a `custom` value.
public func nitroMeasurements(custom: JSONValue) -> Result<NitroMeasurements, ShipsideError> {
    guard case .object(let c) = custom, c.count == 1,
          case .object(let n)? = c["nitro"], n.count == 3,
          case .string(let h0)? = n["pcr0"], let p0 = Hex.decode(h0, count: 48),
          case .string(let h1)? = n["pcr1"], let p1 = Hex.decode(h1, count: 48),
          case .string(let h2)? = n["pcr2"], let p2 = Hex.decode(h2, count: 48)
    else { return .failure(.schema) }
    return .success(NitroMeasurements(pcr0: p0, pcr1: p1, pcr2: p2))
}

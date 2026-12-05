import Foundation

/// A minimal, strict DER reader: definite lengths only, minimal length encoding, single-byte
/// tags (all tags used by X.509, CMS and RFC 3161 fit in one byte).
struct DERNode {
    let tag: UInt8
    /// Full encoding (tag, length and contents).
    let raw: ArraySlice<UInt8>
    /// Contents octets.
    let value: ArraySlice<UInt8>

    var isConstructed: Bool { tag & 0x20 != 0 }

    static let maxDepth = 24

    /// Parses exactly one element that spans all of `bytes`.
    static func parse<C: Collection>(_ bytes: C) throws -> DERNode where C.Element == UInt8 {
        let array = Array(bytes)
        var reader = DERReader(array[...])
        let node = try reader.next()
        guard reader.isAtEnd else { throw DERError.trailingData }
        return node
    }

    /// The child elements of a constructed node.
    func children() throws -> [DERNode] {
        guard isConstructed else { throw DERError.notConstructed }
        var reader = DERReader(value)
        var out: [DERNode] = []
        while !reader.isAtEnd {
            out.append(try reader.next())
            if out.count > 4096 { throw DERError.tooLarge }
        }
        return out
    }

    func expect(_ tag: UInt8) throws -> DERNode {
        guard self.tag == tag else { throw DERError.unexpectedTag(expected: tag, got: self.tag) }
        return self
    }

    /// Children of a SEQUENCE (0x30) or SET (0x31) with the given tag.
    func elements(_ tag: UInt8 = 0x30) throws -> [DERNode] {
        try expect(tag).children()
    }

    /// The single child of an explicitly tagged context element.
    func explicitChild() throws -> DERNode {
        let c = try children()
        guard c.count == 1 else { throw DERError.malformed("explicit tag must wrap one element") }
        return c[0]
    }

    func oid() throws -> String {
        guard tag == 0x06 else { throw DERError.unexpectedTag(expected: 0x06, got: tag) }
        return try DERNode.decodeOID(value)
    }

    /// Non-negative INTEGER contents as minimal big-endian magnitude (leading zero removed).
    func unsignedInteger() throws -> [UInt8] {
        guard tag == 0x02, !value.isEmpty else { throw DERError.malformed("integer") }
        let b = Array(value)
        if b.count > 1 && ((b[0] == 0 && b[1] & 0x80 == 0) || (b[0] == 0xFF && b[1] & 0x80 != 0)) {
            throw DERError.malformed("non-minimal integer")
        }
        if b[0] & 0x80 != 0 { throw DERError.malformed("negative integer") }
        return b[0] == 0 && b.count > 1 ? Array(b.dropFirst()) : b
    }

    func smallInteger() throws -> Int {
        let mag = try unsignedInteger()
        guard mag.count <= 4 else { throw DERError.malformed("integer too large") }
        return mag.reduce(0) { $0 << 8 | Int($1) }
    }

    func octetString() throws -> ArraySlice<UInt8> {
        guard tag == 0x04 else { throw DERError.unexpectedTag(expected: 0x04, got: tag) }
        return value
    }

    /// BIT STRING contents with zero unused bits.
    func bitStringBytes() throws -> ArraySlice<UInt8> {
        guard tag == 0x03, let unused = value.first, unused == 0 else { throw DERError.malformed("bit string") }
        return value.dropFirst()
    }

    func utf8String() throws -> String {
        guard tag == 0x0C else { throw DERError.unexpectedTag(expected: 0x0C, got: tag) }
        guard let s = String(bytes: value, encoding: .utf8) else { throw DERError.malformed("utf8") }
        return s
    }

    /// UTCTime (0x17) or GeneralizedTime (0x18), as used in X.509 and RFC 3161.
    func time() throws -> Date {
        guard let s = String(bytes: value, encoding: .ascii) else { throw DERError.malformed("time") }
        switch tag {
        case 0x17: return try DERNode.parseTime(s, utc: true)
        case 0x18: return try DERNode.parseTime(s, utc: false)
        default: throw DERError.unexpectedTag(expected: 0x18, got: tag)
        }
    }

    static func parseTime(_ s: String, utc: Bool) throws -> Date {
        let chars = Array(s.utf8)
        guard chars.last == UInt8(ascii: "Z") else { throw DERError.malformed("time must be UTC") }
        let body = chars.dropLast()
        let yearDigits = utc ? 2 : 4
        guard body.count >= yearDigits + 10 else { throw DERError.malformed("time length") }
        func num(_ from: Int, _ len: Int) throws -> Int {
            var v = 0
            for i in from..<(from + len) {
                let c = body[body.startIndex + i]
                guard c >= 0x30 && c <= 0x39 else { throw DERError.malformed("time digit") }
                v = v * 10 + Int(c - 0x30)
            }
            return v
        }
        var year = try num(0, yearDigits)
        if utc { year += year < 50 ? 2000 : 1900 }
        let p = yearDigits
        let month = try num(p, 2), day = try num(p + 2, 2)
        let hour = try num(p + 4, 2), minute = try num(p + 6, 2), second = try num(p + 8, 2)
        var fraction = 0.0
        let rest = Array(body.dropFirst(p + 10))
        if !rest.isEmpty {
            // GeneralizedTime may carry fractional seconds (RFC 3161 genTime).
            guard !utc, rest[0] == UInt8(ascii: "."), rest.count >= 2 else { throw DERError.malformed("time suffix") }
            var scale = 0.1
            for c in rest.dropFirst() {
                guard c >= 0x30 && c <= 0x39 else { throw DERError.malformed("fraction") }
                fraction += Double(c - 0x30) * scale
                scale /= 10
            }
        }
        guard (1...12).contains(month), (1...31).contains(day), hour < 24, minute < 60, second < 60 else {
            throw DERError.malformed("time range")
        }
        var comps = DateComponents()
        comps.calendar = Calendar(identifier: .gregorian)
        comps.timeZone = TimeZone(identifier: "UTC")
        comps.year = year; comps.month = month; comps.day = day
        comps.hour = hour; comps.minute = minute; comps.second = second
        guard let date = comps.date, comps.isValidDate else { throw DERError.malformed("invalid date") }
        return date.addingTimeInterval(fraction)
    }

    static func decodeOID(_ bytes: ArraySlice<UInt8>) throws -> String {
        guard !bytes.isEmpty, bytes.last! & 0x80 == 0 else { throw DERError.malformed("oid") }
        var arcs: [UInt64] = []
        var cur: UInt64 = 0
        var first = true
        for b in bytes {
            if first && b == 0x80 { throw DERError.malformed("oid padding") }
            first = false
            guard cur < (1 << 56) else { throw DERError.malformed("oid arc too large") }
            cur = cur << 7 | UInt64(b & 0x7F)
            if b & 0x80 == 0 {
                arcs.append(cur)
                cur = 0
                first = true
            }
        }
        let a0 = arcs[0]
        var parts: [UInt64] = a0 < 40 ? [0, a0] : a0 < 80 ? [1, a0 - 40] : [2, a0 - 80]
        parts.append(contentsOf: arcs.dropFirst())
        return parts.map(String.init).joined(separator: ".")
    }
}

struct DERReader {
    private let bytes: ArraySlice<UInt8>
    private var pos: Int

    init(_ bytes: ArraySlice<UInt8>) {
        self.bytes = bytes
        self.pos = bytes.startIndex
    }

    var isAtEnd: Bool { pos >= bytes.endIndex }

    mutating func next() throws -> DERNode {
        let start = pos
        guard pos < bytes.endIndex else { throw DERError.truncated }
        let tag = bytes[pos]
        guard tag & 0x1F != 0x1F else { throw DERError.malformed("multi-byte tag") }
        pos += 1
        guard pos < bytes.endIndex else { throw DERError.truncated }
        let first = bytes[pos]
        pos += 1
        var length = 0
        if first < 0x80 {
            length = Int(first)
        } else {
            let n = Int(first & 0x7F)
            guard n >= 1 && n <= 4 else { throw DERError.malformed("length") }
            guard bytes.endIndex - pos >= n else { throw DERError.truncated }
            for i in 0..<n { length = length << 8 | Int(bytes[pos + i]) }
            guard bytes[pos] != 0, length >= 0x80 else { throw DERError.malformed("non-minimal length") }
            pos += n
        }
        guard bytes.endIndex - pos >= length else { throw DERError.truncated }
        let value = bytes[pos..<(pos + length)]
        pos += length
        return DERNode(tag: tag, raw: bytes[start..<pos], value: value)
    }
}

enum DERError: Error, CustomStringConvertible {
    case truncated
    case trailingData
    case notConstructed
    case tooLarge
    case unexpectedTag(expected: UInt8, got: UInt8)
    case malformed(String)

    var description: String {
        switch self {
        case .truncated: return "truncated DER"
        case .trailingData: return "trailing data after DER element"
        case .notConstructed: return "expected a constructed DER element"
        case .tooLarge: return "DER element has too many children"
        case let .unexpectedTag(e, g): return String(format: "expected DER tag 0x%02x, got 0x%02x", e, g)
        case let .malformed(m): return "malformed DER: \(m)"
        }
    }
}

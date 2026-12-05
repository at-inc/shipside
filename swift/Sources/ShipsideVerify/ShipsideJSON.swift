// Shipside JSON (FORMAT §2): a strict, printable-ASCII, integer-only subset of RFC 8259,
// with a canonical form equal to RFC 8785 output for this subset.

/// A parsed Shipside JSON value.
public indirect enum JSONValue: Equatable, Sendable {
    case object([String: JSONValue])
    case array([JSONValue])
    case string(String)
    case integer(UInt64)
    case bool(Bool)

    public subscript(key: String) -> JSONValue? {
        if case .object(let members) = self { return members[key] }
        return nil
    }

    public var objectValue: [String: JSONValue]? {
        if case .object(let v) = self { return v }
        return nil
    }

    public var arrayValue: [JSONValue]? {
        if case .array(let v) = self { return v }
        return nil
    }

    public var stringValue: String? {
        if case .string(let v) = self { return v }
        return nil
    }

    public var integerValue: UInt64? {
        if case .integer(let v) = self { return v }
        return nil
    }

    public var boolValue: Bool? {
        if case .bool(let v) = self { return v }
        return nil
    }
}

public enum ShipsideJSON {
    /// Largest integer a Shipside number may hold: 2^53 - 1.
    public static let maxInteger: UInt64 = 9_007_199_254_740_991
    /// Maximum nesting depth of objects and arrays; the top-level object is depth 1.
    public static let maxDepth = 32

    /// Parses a Shipside JSON document. The top-level value must be an object.
    /// Fails with `.parse` on any deviation from FORMAT §2.
    public static func parse<C: Collection>(_ bytes: C) -> Result<JSONValue, ShipsideError> where C.Element == UInt8 {
        var parser = Parser(bytes: Array(bytes))
        guard let value = parser.parseDocument() else { return .failure(.parse) }
        return .success(value)
    }

    /// Parses `bytes` as a payload: Shipside JSON (`.parse`) whose canonical form is
    /// byte-for-byte equal to `bytes` (`.nonCanonical`).
    public static func parsePayload<C: Collection>(_ bytes: C) -> Result<JSONValue, ShipsideError> where C.Element == UInt8 {
        let array = Array(bytes)
        switch parse(array) {
        case .failure(let e):
            return .failure(e)
        case .success(let value):
            return canonical(value) == array ? .success(value) : .failure(.nonCanonical)
        }
    }

    /// Canonical form: no whitespace, members sorted by key in byte order, only `\"` and `\\` escapes.
    public static func canonical(_ value: JSONValue) -> [UInt8] {
        var out: [UInt8] = []
        write(value, into: &out)
        return out
    }

    /// Canonical form as a String (always ASCII).
    public static func canonicalString(_ value: JSONValue) -> String {
        String(decoding: canonical(value), as: UTF8.self)
    }

    /// Byte-order comparison of two strings, as used for canonical member order.
    public static func byteOrderLess(_ a: String, _ b: String) -> Bool {
        a.utf8.lexicographicallyPrecedes(b.utf8)
    }

    /// True if every byte of `s` is printable ASCII (0x20-0x7E), i.e. `s` can be a Shipside string.
    public static func isShipsideString(_ s: String) -> Bool {
        s.utf8.allSatisfy { $0 >= 0x20 && $0 <= 0x7E }
    }

    private static func write(_ value: JSONValue, into out: inout [UInt8]) {
        switch value {
        case .object(let members):
            out.append(UInt8(ascii: "{"))
            var first = true
            for key in members.keys.sorted(by: byteOrderLess) {
                if !first { out.append(UInt8(ascii: ",")) }
                first = false
                writeString(key, into: &out)
                out.append(UInt8(ascii: ":"))
                write(members[key]!, into: &out)
            }
            out.append(UInt8(ascii: "}"))
        case .array(let items):
            out.append(UInt8(ascii: "["))
            for (i, item) in items.enumerated() {
                if i > 0 { out.append(UInt8(ascii: ",")) }
                write(item, into: &out)
            }
            out.append(UInt8(ascii: "]"))
        case .string(let s):
            writeString(s, into: &out)
        case .integer(let n):
            out.append(contentsOf: Array(String(n).utf8))
        case .bool(let b):
            out.append(contentsOf: Array((b ? "true" : "false").utf8))
        }
    }

    private static func writeString(_ s: String, into out: inout [UInt8]) {
        out.append(UInt8(ascii: "\""))
        for b in s.utf8 {
            if b == UInt8(ascii: "\"") || b == UInt8(ascii: "\\") { out.append(UInt8(ascii: "\\")) }
            out.append(b)
        }
        out.append(UInt8(ascii: "\""))
    }

    private struct Parser {
        let bytes: [UInt8]
        var pos = 0

        init(bytes: [UInt8]) { self.bytes = bytes }

        mutating func parseDocument() -> JSONValue? {
            skipWhitespace()
            guard pos < bytes.count, bytes[pos] == UInt8(ascii: "{") else { return nil }
            guard let value = parseValue(depth: 1) else { return nil }
            skipWhitespace()
            return pos == bytes.count ? value : nil
        }

        mutating func skipWhitespace() {
            while pos < bytes.count {
                switch bytes[pos] {
                case 0x20, 0x09, 0x0A, 0x0D: pos += 1
                default: return
                }
            }
        }

        mutating func parseValue(depth: Int) -> JSONValue? {
            guard pos < bytes.count else { return nil }
            switch bytes[pos] {
            case UInt8(ascii: "{"):
                guard depth <= ShipsideJSON.maxDepth else { return nil }
                return parseObject(depth: depth)
            case UInt8(ascii: "["):
                guard depth <= ShipsideJSON.maxDepth else { return nil }
                return parseArray(depth: depth)
            case UInt8(ascii: "\""):
                return parseString().map { .string($0) }
            case UInt8(ascii: "0")...UInt8(ascii: "9"):
                return parseNumber()
            case UInt8(ascii: "t"):
                return literal("true") ? .bool(true) : nil
            case UInt8(ascii: "f"):
                return literal("false") ? .bool(false) : nil
            default:
                return nil
            }
        }

        mutating func literal(_ word: String) -> Bool {
            let w = Array(word.utf8)
            guard bytes.count - pos >= w.count, Array(bytes[pos..<pos + w.count]) == w else { return false }
            pos += w.count
            return true
        }

        mutating func parseObject(depth: Int) -> JSONValue? {
            pos += 1  // {
            var members: [String: JSONValue] = [:]
            skipWhitespace()
            if pos < bytes.count, bytes[pos] == UInt8(ascii: "}") {
                pos += 1
                return .object(members)
            }
            while true {
                skipWhitespace()
                guard pos < bytes.count, bytes[pos] == UInt8(ascii: "\"") else { return nil }
                guard let key = parseString() else { return nil }
                guard members[key] == nil else { return nil }  // duplicate key
                skipWhitespace()
                guard pos < bytes.count, bytes[pos] == UInt8(ascii: ":") else { return nil }
                pos += 1
                skipWhitespace()
                guard let value = parseValue(depth: depth + 1) else { return nil }
                members[key] = value
                skipWhitespace()
                guard pos < bytes.count else { return nil }
                if bytes[pos] == UInt8(ascii: ",") { pos += 1; continue }
                if bytes[pos] == UInt8(ascii: "}") { pos += 1; return .object(members) }
                return nil
            }
        }

        mutating func parseArray(depth: Int) -> JSONValue? {
            pos += 1  // [
            var items: [JSONValue] = []
            skipWhitespace()
            if pos < bytes.count, bytes[pos] == UInt8(ascii: "]") {
                pos += 1
                return .array(items)
            }
            while true {
                skipWhitespace()
                guard let value = parseValue(depth: depth + 1) else { return nil }
                items.append(value)
                skipWhitespace()
                guard pos < bytes.count else { return nil }
                if bytes[pos] == UInt8(ascii: ",") { pos += 1; continue }
                if bytes[pos] == UInt8(ascii: "]") { pos += 1; return .array(items) }
                return nil
            }
        }

        mutating func parseString() -> String? {
            pos += 1  // opening quote
            var out: [UInt8] = []
            while pos < bytes.count {
                let b = bytes[pos]
                if b == UInt8(ascii: "\"") {
                    pos += 1
                    return String(decoding: out, as: UTF8.self)
                }
                guard b >= 0x20 && b <= 0x7E else { return nil }
                if b == UInt8(ascii: "\\") {
                    guard pos + 1 < bytes.count else { return nil }
                    let e = bytes[pos + 1]
                    guard e == UInt8(ascii: "\"") || e == UInt8(ascii: "\\") else { return nil }
                    out.append(e)
                    pos += 2
                } else {
                    out.append(b)
                    pos += 1
                }
            }
            return nil
        }

        mutating func parseNumber() -> JSONValue? {
            let start = pos
            if bytes[pos] == UInt8(ascii: "0") {
                pos += 1
            } else {
                while pos < bytes.count, bytes[pos] >= UInt8(ascii: "0"), bytes[pos] <= UInt8(ascii: "9") {
                    pos += 1
                    if pos - start > 16 { return nil }  // more digits than 2^53 - 1 has
                }
            }
            // A fraction, exponent or a digit after a leading zero is an error.
            if pos < bytes.count {
                switch bytes[pos] {
                case UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "."), UInt8(ascii: "e"), UInt8(ascii: "E"),
                     UInt8(ascii: "+"), UInt8(ascii: "-"):
                    return nil
                default: break
                }
            }
            var value: UInt64 = 0
            for b in bytes[start..<pos] { value = value * 10 + UInt64(b - UInt8(ascii: "0")) }
            return value <= ShipsideJSON.maxInteger ? .integer(value) : nil
        }
    }
}

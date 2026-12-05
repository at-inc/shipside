import Foundation

/// Sigstore bundles and trusted roots are ordinary JSON (protobuf JSON mapping), not Shipside
/// JSON. They are parsed with JSONSerialization, after a scan that rejects what JSONSerialization
/// would silently resolve: duplicate object keys (after unescaping), excessive nesting and
/// invalid UTF-8.
enum LooseJSON {
    static let maxBytes = 8 << 20
    static let maxDepth = 64

    static func object(_ data: Data) throws -> [String: Any] {
        guard data.count <= maxBytes else { throw LooseJSONError("document too large") }
        var scanner = DuplicateKeyScanner(Array(data))
        try scanner.scan()
        guard let obj = try JSONSerialization.jsonObject(with: data, options: []) as? [String: Any] else {
            throw LooseJSONError("top level is not an object")
        }
        return obj
    }
}

struct LooseJSONError: Error, CustomStringConvertible {
    let description: String
    init(_ d: String) { description = d }
}

/// A small RFC 8259 tokenizer that only tracks object keys per nesting level.
private struct DuplicateKeyScanner {
    let b: [UInt8]
    var i = 0

    init(_ bytes: [UInt8]) { b = bytes }

    mutating func scan() throws {
        skipWS()
        try value(depth: 1)
        skipWS()
        guard i == b.count else { throw LooseJSONError("trailing bytes") }
    }

    mutating func skipWS() {
        while i < b.count, b[i] == 0x20 || b[i] == 0x09 || b[i] == 0x0A || b[i] == 0x0D { i += 1 }
    }

    mutating func value(depth: Int) throws {
        guard depth <= LooseJSON.maxDepth else { throw LooseJSONError("nesting too deep") }
        guard i < b.count else { throw LooseJSONError("unexpected end") }
        switch b[i] {
        case UInt8(ascii: "{"):
            i += 1
            var keys = Set<String>()
            skipWS()
            if i < b.count, b[i] == UInt8(ascii: "}") { i += 1; return }
            while true {
                skipWS()
                let k = try string()
                guard keys.insert(k).inserted else { throw LooseJSONError("duplicate key") }
                skipWS()
                guard i < b.count, b[i] == UInt8(ascii: ":") else { throw LooseJSONError("expected colon") }
                i += 1
                skipWS()
                try value(depth: depth + 1)
                skipWS()
                guard i < b.count else { throw LooseJSONError("unexpected end") }
                if b[i] == UInt8(ascii: ",") { i += 1; continue }
                if b[i] == UInt8(ascii: "}") { i += 1; return }
                throw LooseJSONError("expected comma or brace")
            }
        case UInt8(ascii: "["):
            i += 1
            skipWS()
            if i < b.count, b[i] == UInt8(ascii: "]") { i += 1; return }
            while true {
                skipWS()
                try value(depth: depth + 1)
                skipWS()
                guard i < b.count else { throw LooseJSONError("unexpected end") }
                if b[i] == UInt8(ascii: ",") { i += 1; continue }
                if b[i] == UInt8(ascii: "]") { i += 1; return }
                throw LooseJSONError("expected comma or bracket")
            }
        case UInt8(ascii: "\""):
            _ = try string()
        default:
            // Literals and numbers: consumed up to a delimiter; JSONSerialization validates them.
            let start = i
            while i < b.count, !",]} \t\r\n".utf8.contains(b[i]) { i += 1 }
            guard i > start else { throw LooseJSONError("unexpected byte") }
        }
    }

    /// Parses a string literal and returns its unescaped value.
    mutating func string() throws -> String {
        guard i < b.count, b[i] == UInt8(ascii: "\"") else { throw LooseJSONError("expected string") }
        i += 1
        var out: [UInt8] = []
        var utf16: [UInt16] = []
        func flush() { if !utf16.isEmpty { out += Array(String(decoding: utf16, as: UTF16.self).utf8); utf16 = [] } }
        while true {
            guard i < b.count else { throw LooseJSONError("unterminated string") }
            let c = b[i]
            i += 1
            if c == UInt8(ascii: "\"") { break }
            if c < 0x20 { throw LooseJSONError("control character in string") }
            if c != UInt8(ascii: "\\") { flush(); out.append(c); continue }
            guard i < b.count else { throw LooseJSONError("bad escape") }
            let e = b[i]
            i += 1
            switch e {
            case UInt8(ascii: "u"):
                guard i + 4 <= b.count, let v = UInt16(String(decoding: b[i..<(i + 4)], as: UTF8.self), radix: 16) else {
                    throw LooseJSONError("bad unicode escape")
                }
                i += 4
                utf16.append(v)
                continue
            case UInt8(ascii: "\""), UInt8(ascii: "\\"), UInt8(ascii: "/"): flush(); out.append(e)
            case UInt8(ascii: "b"): flush(); out.append(0x08)
            case UInt8(ascii: "f"): flush(); out.append(0x0C)
            case UInt8(ascii: "n"): flush(); out.append(0x0A)
            case UInt8(ascii: "r"): flush(); out.append(0x0D)
            case UInt8(ascii: "t"): flush(); out.append(0x09)
            default: throw LooseJSONError("bad escape")
            }
        }
        flush()
        guard let s = String(bytes: out, encoding: .utf8) else { throw LooseJSONError("invalid UTF-8") }
        return s
    }
}

// Typed accessors over JSONSerialization output.
extension Dictionary where Key == String, Value == Any {
    func str(_ k: String) throws -> String {
        guard let v = self[k] as? String else { throw LooseJSONError("missing string \(k)") }
        return v
    }

    func obj(_ k: String) throws -> [String: Any] {
        guard let v = self[k] as? [String: Any] else { throw LooseJSONError("missing object \(k)") }
        return v
    }

    func arr(_ k: String) throws -> [Any] {
        guard let v = self[k] as? [Any] else { throw LooseJSONError("missing array \(k)") }
        return v
    }

    func objs(_ k: String) throws -> [[String: Any]] {
        try arr(k).map {
            guard let o = $0 as? [String: Any] else { throw LooseJSONError("\(k) element is not an object") }
            return o
        }
    }

    /// Standard base64 (protobuf JSON bytes).
    func bytes(_ k: String) throws -> [UInt8] {
        guard let d = Data(base64Encoded: try str(k)) else { throw LooseJSONError("bad base64 in \(k)") }
        return Array(d)
    }

    /// protobuf JSON int64: a decimal string (or a JSON integer).
    func int64(_ k: String) throws -> Int64 {
        if let s = self[k] as? String {
            guard !s.isEmpty, s.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }), let v = Int64(s) else {
                throw LooseJSONError("bad integer \(k)")
            }
            return v
        }
        if let n = self[k] as? NSNumber, CFGetTypeID(n) == CFNumberGetTypeID(), let v = Int64(exactly: n.doubleValue) {
            return v
        }
        throw LooseJSONError("missing integer \(k)")
    }
}

import Foundation

/// The message ended early, or holds something its format doesn't allow.
struct MalformedMessage: Error {}

/// Decodes the SSH wire format (RFC 4251, section 5). What it returns are slices that share the
/// input's memory, so reading a private key makes no further copies of it.
struct SSHReader {
    private(set) var rest: Data

    init(_ data: Data) { rest = data }

    private mutating func take(_ count: Int) throws -> Data {
        guard count <= rest.count else { throw MalformedMessage() }
        defer { rest = rest.dropFirst(count) }
        return rest.prefix(count)
    }

    mutating func u8() throws -> UInt8 { try take(1).first! }
    mutating func bool() throws -> Bool { try u8() != 0 }
    mutating func u32() throws -> UInt32 { try take(4).reduce(0) { $0 << 8 | UInt32($1) } }
    mutating func string() throws -> Data { try take(Int(try u32())) }

    mutating func text() throws -> String {
        guard let text = String(data: try string(), encoding: .utf8) else { throw MalformedMessage() }
        return text
    }

    /// A number that isn't negative, big-endian without leading zeros.
    mutating func mpint() throws -> Data {
        let bytes = try string()
        guard (bytes.first ?? 0) & 0x80 == 0 else { throw MalformedMessage() }
        return bytes.drop { $0 == 0 }
    }
}

struct SSHWriter {
    private(set) var data = Data()

    mutating func u8(_ v: UInt8) { data.append(v) }
    mutating func u32(_ v: UInt32) { withUnsafeBytes(of: v.bigEndian) { data.append(contentsOf: $0) } }

    mutating func string(_ d: Data) {
        u32(UInt32(d.count))
        data.append(d)
    }

    mutating func string(_ s: String) { string(Data(s.utf8)) }

    mutating func mpint(_ d: Data) {
        let digits = d.drop { $0 == 0 }
        string((digits.first ?? 0) & 0x80 == 0 ? Data(digits) : [0] + digits)
    }
}

extension Data {
    /// The same number in exactly `size` bytes. Nil if it needs more.
    func leftPadded(to size: Int) -> Data? {
        guard count <= size else { return nil }
        var out = Data(count: size)
        out.replaceSubrange((size - count)..<size, with: self)
        return out
    }

    /// Overwrites the bytes where they are and empties this value. Goes through the shared
    /// storage on purpose: a mutable access would first copy bytes that slices still share, and
    /// overwrite the copy.
    mutating func wipe() {
        withUnsafeBytes { raw in
            guard let base = raw.baseAddress, raw.count > 0 else { return }
            memset_s(UnsafeMutableRawPointer(mutating: base), raw.count, 0, raw.count)
        }
        self = Data()
    }
}

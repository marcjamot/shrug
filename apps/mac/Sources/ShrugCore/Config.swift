import Darwin
import Foundation

public enum JSONFile {
    static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        e.dateEncodingStrategy = .custom { date, encoder in
            var c = encoder.singleValueContainer()
            try c.encode(ISO8601.format(date))
        }
        return e
    }()

    /// The same, on one line: for what only Shrug reads, and writes often.
    static let compactEncoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.withoutEscapingSlashes]
        e.dateEncodingStrategy = encoder.dateEncodingStrategy
        return e
    }()

    static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { decoder in
            let c = try decoder.singleValueContainer()
            let s = try c.decode(String.self)
            guard let date = ISO8601.parse(s) else {
                throw DecodingError.dataCorruptedError(in: c, debugDescription: "Bad date \(s)")
            }
            return date
        }
        return d
    }()

    public static func load<T: Decodable>(_ type: T.Type, from url: URL) throws -> T {
        try decoder.decode(T.self, from: Data(contentsOf: url))
    }

    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        try decoder.decode(T.self, from: data)
    }

    public static func encode<T: Encodable>(_ value: T) throws -> Data {
        try encoder.encode(value)
    }

    public static func encodeCompact<T: Encodable>(_ value: T) throws -> Data {
        try compactEncoder.encode(value)
    }

    public static func save<T: Encodable>(_ value: T, to url: URL) throws {
        var data = try encoder.encode(value)
        data.append(0x0A)
        try writeAtomically(data, to: url)
    }

    /// Replaces `url` with `data` in one step, owner-only unless `mode` says otherwise. The data
    /// reaches the disk before the rename, so after a crash the file is either the old version or
    /// the new one, never a mix.
    public static func writeAtomically(_ data: Data, to url: URL, mode: mode_t = 0o600) throws {
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        let fd = open(tmp.path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        guard fd >= 0 else { throw ShrugError("Could not write \(url.lastPathComponent): \(String(cString: strerror(errno)))") }
        var written = fchmod(fd, mode) == 0 && Descriptor.writeAll(fd, data) && fcntl(fd, F_FULLFSYNC) == 0
        close(fd)
        if written { written = rename(tmp.path, url.path) == 0 }
        guard written else {
            unlink(tmp.path)
            throw ShrugError("Could not replace \(url.lastPathComponent): \(String(cString: strerror(errno)))")
        }
    }
}

/// A record kept as two copies with the same content, so one that the disk (or a mistake in
/// Shrug) damaged or lost is put right from the other. Each copy is written whole, the first
/// before the second, so they are never both half-written, and after a crash between the two
/// the first is the newer.
public struct TwoCopies: Sendable {
    public let first: URL
    public let second: URL

    public init(_ first: URL, _ second: URL) {
        self.first = first
        self.second = second
    }

    public var exist: Bool {
        FileManager.default.fileExists(atPath: first.path) || FileManager.default.fileExists(atPath: second.path)
    }

    public func write(_ data: Data) throws {
        try JSONFile.writeAtomically(data, to: first)
        try JSONFile.writeAtomically(data, to: second)
    }

    /// What `read` found.
    public struct Found<T> {
        public let value: T
        /// The first copy was missing or didn't open, so the second was used.
        public let fromSecond: Bool
        /// Both copies hold it now.
        public let settled: Bool
    }

    /// The content of the first copy that `open` takes. The other is rewritten from it when it
    /// is missing, doesn't open, or holds something else, so the pair heals; one that can't be
    /// rewritten now is tried again next time. Nil when neither copy exists. When neither
    /// opens, throws what `failed` makes of the errors, the first copy's first.
    ///
    /// `proves` says a copy that opens is known to be right. When it doesn't (the copy only
    /// reads), and both open to different content, neither is rewritten: either may be the
    /// damaged one.
    public func read<T: Equatable>(proves: Bool = true, _ open: (Data) throws -> T,
                                   failed: ([Error]) -> Error) throws -> Found<T>? {
        let urls = [first, second]
        var data: [Data?] = [nil, nil]
        var values: [T?] = [nil, nil]
        var errors: [Error] = []
        for (i, url) in urls.enumerated() {
            do {
                let d = try Data(contentsOf: url)
                data[i] = d
                if i == 1, d == data[0] {
                    values[1] = values[0]
                    continue
                }
                values[i] = try open(d)
            } catch {
                if data[i] != nil || FileManager.default.fileExists(atPath: url.path) { errors.append(error) }
            }
        }
        if data[0] == nil && data[1] == nil && errors.isEmpty { return nil }
        let used = values[0] == nil ? 1 : 0
        guard let value = values[used], let bytes = data[used] else { throw failed(errors) }
        let other = 1 - used
        var settled = data[other] == bytes
        if !settled, values[other] == nil || values[other] == value || proves {
            settled = (try? JSONFile.writeAtomically(bytes, to: urls[other])) != nil
        }
        return Found(value: value, fromSecond: used == 1, settled: settled)
    }
}

public enum ISO8601 {
    private static let plain: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()

    private static let fractional: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()

    public static func format(_ date: Date) -> String { fractional.string(from: date) }
    public static func parse(_ s: String) -> Date? { fractional.date(from: s) ?? plain.date(from: s) }
}

/// Where Shrug gets the time, so tests can control it.
public struct Clock: Sendable {
    public let now: @Sendable () -> Date

    public init(_ now: @escaping @Sendable () -> Date) { self.now = now }

    public static let system = Clock { Date() }

    /// Rounded to what JSON keeps (milliseconds), so a time survives a round trip unchanged.
    public var nowMs: Date { now().ms }
}

extension Date {
    public var ms: Date { Date(timeIntervalSince1970: (timeIntervalSince1970 * 1000).rounded(.down) / 1000) }
}

/// One link: a path on this Mac that shows a file from ~/Shrug.
public struct Link: Codable, Equatable, Sendable {
    /// Where the link goes, with ~ for the home folder: "~/.ssh/id_ed25519".
    public var path: String
    /// The file it shows, relative to ~/Shrug: "synced/ssh/id_ed25519".
    public var target: String

    public init(path: String, target: String) {
        self.path = path
        self.target = target
    }
}

/// A named set of links, kept in the bucket. Several Macs can follow one; the last change wins.
public struct Profile: Codable, Sendable {
    public var name: String
    public var links: [Link]
    public var editedAt: Date

    public init(name: String, links: [Link], editedAt: Date) {
        self.name = name
        self.links = links
        self.editedAt = editedAt
    }
}

/// One Mac, as listed in the bucket.
public struct DeviceRecord: Codable, Sendable {
    public var name: String
    public var addedAt: Date

    public init(name: String, addedAt: Date) {
        self.name = name
        self.addedAt = addedAt
    }
}

/// The bucket's `m/keyring`: the vault key, wrapped with the Shrug password.
public struct VaultRecord: Codable, Sendable {
    /// The vault's format (see Migrations).
    public var version: Int
    public var keyring: Keyring

    public init(version: Int, keyring: Keyring) {
        self.version = version
        self.keyring = keyring
    }
}

/// This Mac's copy of the vault keyring (so the password works offline) and its own local
/// key, both wrapped with the Shrug password.
public struct LocalKeys: Codable, Equatable, Sendable {
    public var vault: Keyring
    public var local: Keyring

    public init(vault: Keyring, local: Keyring) {
        self.vault = vault
        self.local = local
    }
}

/// `~/.shrug/keyring.json`: the LocalKeys, sealed by this Mac's security chip as well
/// (`{"chip": …}`) when it has one, or as they are (Macs without one, and installs from
/// before the chip was used, until their next unlock).
public enum KeyringFile: Codable, Sendable {
    case plain(LocalKeys)
    case chip(ChipSealed)

    private enum CodingKeys: String, CodingKey { case chip }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        if let sealed = try c.decodeIfPresent(ChipSealed.self, forKey: .chip) {
            self = .chip(sealed)
        } else {
            self = .plain(try LocalKeys(from: decoder))
        }
    }

    public func encode(to encoder: Encoder) throws {
        switch self {
        case .plain(let keys):
            try keys.encode(to: encoder)
        case .chip(let sealed):
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(sealed, forKey: .chip)
        }
    }
}

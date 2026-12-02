import CryptoKit
import Darwin
import Foundation
import ShrugCore

/// The index as index.enc holds it.
struct IndexFile: Codable {
    /// The id of the journal that continues this index.
    var journal: String
    var entries: [String: Entry]
}

/// One journal record: entries as they are now, and paths that have none any more.
struct IndexChanges: Codable {
    var changed: [String: Entry] = [:]
    var removed: [String] = []

    var isEmpty: Bool { changed.isEmpty && removed.isEmpty }
}

/// How reading the index went.
enum IndexRead: Equatable {
    /// The index and every record of its journal.
    case whole
    /// The journal ended in bytes that didn't open (a crash while saving), or a damaged record
    /// in the middle of it was skipped.
    case journalCut
    /// The journal belonged to an earlier index, which already had its changes.
    case earlierJournal
    /// The journal was missing, or couldn't be read or added to: the index is written whole again.
    case journalUnusable
    /// There was no index.enc: the journal was read on its own.
    case indexMissing
    /// index.enc couldn't be read, opened or decoded: it was set aside as index.enc.damaged,
    /// and the journal was read on its own.
    case indexDamaged
}

/// What reading the index found.
struct LoadedIndex {
    var entries: [String: Entry] = [:]
    var read = IndexRead.whole
    /// Paths the journal's records named, and the content names of local/ entries they named
    /// or replaced: with the entries, everything the index knew at some point.
    var journalPaths: Set<String> = []
    var journalBlobs: Set<String> = []
    /// Records applied, damaged ones skipped, and bytes left over at the end of the journal.
    var records = 0
    var skipped = 0
    var ignored = 0

    /// For the log: what went wrong, if anything. Never a file name.
    var problem: String? {
        switch read {
        case .whole:
            return nil
        case .journalCut:
            return [skipped > 0 ? "\(skipped) damaged records in the index journal were skipped" : nil,
                    ignored > 0 ? "the index journal ended in \(ignored) bytes that didn't open (a crash while saving)" : nil]
                .compactMap { $0 }.joined(separator: "; ")
        case .earlierJournal:
            return "the index journal belonged to an earlier index (\(ignored) bytes); it was left out"
        case .journalUnusable:
            return "the index journal was missing or couldn't be used; the index was written whole again"
        case .indexMissing:
            // No index and no journal: a new Mac, nothing to say.
            return records == 0 && skipped == 0 ? nil : "index.enc was missing; the list of files was rebuilt"
        case .indexDamaged:
            return "index.enc didn't open and was set aside as index.enc.damaged; the list of files was rebuilt"
        }
    }

    mutating func apply(_ changes: IndexChanges) {
        for (path, entry) in changes.changed { replace(path, with: entry) }
        for path in changes.removed { replace(path, with: nil) }
        records += 1
    }

    private mutating func replace(_ path: String, with entry: Entry?) {
        journalPaths.insert(path)
        if let blob = entries[path]?.blob { journalBlobs.insert(blob) }
        if let blob = entry?.blob { journalBlobs.insert(blob) }
        entries[path] = entry
    }
}

/// This Mac's index of ~/Shrug on disk, sealed with the local key:
///
///     index.enc       every entry, as of the last time the whole index was written
///     index.journal   the changes since: "SHRUGIJ1" | id (16 random bytes) | records
///     record          length (u32 BE) | sealed JSON, padded so its length says little
///
/// A change adds one small record, so saving costs the same however much is in ~/Shrug. Once
/// the journal has grown as long as the index, the index is written whole again and a new
/// journal starts.
///
/// index.enc names the journal that continues it, so a journal left over from an earlier
/// index (a crash between writing the two) is never applied again. Every record is sealed to
/// its journal and its place in it. A record that a crash cut short doesn't open, and the
/// journal ends before it.
///
/// What it reads never stops an unlock. An index.enc that doesn't open is set aside as
/// index.enc.damaged and the journal is read on its own: its header holds its id, and its
/// records hold whole entries. A damaged record in the middle is skipped when its length leads
/// to the next record and that one opens. What the index then lacks, the store's check at
/// unlock finds again (see StoreCheck).
///
/// One caller at a time: the store saves its changes in order.
final class SavedIndex {
    static let magic = Data("SHRUGIJ1".utf8)
    static let headerSize = 24
    /// Records are padded to a multiple of this, so their lengths don't give path lengths away.
    static let padding = 256
    private let paths: ShrugPaths
    private let key: SymmetricKey
    private let recordKey: SymmetricKey
    private var fd: Int32 = -1
    private var id = Data()
    /// Records in the journal, and its length in bytes.
    private var count: UInt64 = 0
    private var size = 0
    private var snapshotBytes = 0

    init(paths: ShrugPaths, key: SymmetricKey) {
        self.paths = paths
        self.key = key
        recordKey = ShrugCrypto.subkey(key, "shrug-index-journal-v1")
    }

    deinit { close() }

    /// False after a failure that left the journal unusable: only `rewrite` helps then.
    var isOpen: Bool { fd >= 0 }

    /// Whether it's time to write the index whole again: the journal has outgrown it, and
    /// isn't `short`.
    func journalIsLong(over short: Int) -> Bool { size - SavedIndex.headerSize > max(short, snapshotBytes) }

    func close() {
        if fd >= 0 { Darwin.close(fd) }
        fd = -1
    }

    // MARK: - Reading

    /// Reads the index: the last whole copy, then every change since, and says how that went.
    /// Leaves the journal open for the next change when it can. When it can't (`isOpen` is
    /// false: no index, or no journal to add to), the caller writes the index whole. Throws
    /// only if a damaged index.enc can't be set aside, which means ~/.shrug can't be written.
    func load() throws -> LoadedIndex {
        var loaded = LoadedIndex()
        let journal = try? Data(contentsOf: paths.journalFile)
        guard FileManager.default.fileExists(atPath: paths.indexFile.path) else {
            loaded.read = .indexMissing
            readAlone(journal, into: &loaded)
            return loaded
        }
        guard let plain = try? SealedFile.index.read(paths, key: key),
              let file = try? JSONFile.decode(IndexFile.self, from: plain),
              let id = Data(hex: file.journal), id.count == 16
        else {
            // Kept for whoever wants to look at it, replacing an older one: never deleted.
            guard Darwin.rename(paths.indexFile.path, paths.damagedIndexFile.path) == 0 else {
                throw ShrugError("Cannot set aside this Mac's damaged index: \(String(cString: strerror(errno)))")
            }
            loaded.read = .indexDamaged
            readAlone(journal, into: &loaded)
            return loaded
        }
        loaded.entries = file.entries
        snapshotBytes = plain.count
        guard let journal else {
            loaded.read = .journalUnusable
            return loaded
        }
        guard journal.prefix(SavedIndex.headerSize) == SavedIndex.magic + id else {
            // Left from before the index was last written whole: nothing changed since.
            loaded.read = .earlierJournal
            loaded.ignored = max(0, journal.count - SavedIndex.headerSize)
            try? start(id)
            return loaded
        }
        self.id = id
        let end = apply(journal, to: &loaded)
        loaded.read = loaded.skipped > 0 || loaded.ignored > 0 ? .journalCut : .whole
        do {
            try open(at: end)
        } catch {
            loaded.read = .journalUnusable
        }
        return loaded
    }

    /// A journal without its index: its header holds its id. Nothing is added to it: the caller
    /// writes the index whole, with a new journal.
    private func readAlone(_ journal: Data?, into loaded: inout LoadedIndex) {
        guard let journal, journal.count >= SavedIndex.headerSize, journal.prefix(8) == SavedIndex.magic else { return }
        id = journal.subdata(in: 8..<SavedIndex.headerSize)
        _ = apply(journal, to: &loaded)
    }

    /// Applies the journal's records in order. A record that doesn't open is skipped when its
    /// length leads to one that opens at the next position (damage in the middle); otherwise
    /// the journal ends there (what a crash while saving leaves). Returns where it ends.
    private func apply(_ journal: Data, to loaded: inout LoadedIndex) -> Int {
        count = 0
        var end = SavedIndex.headerSize
        while true {
            if let (changes, next) = record(in: journal, at: end, position: count) {
                loaded.apply(changes)
                end = next
            } else if let next = recordEnd(in: journal, at: end), record(in: journal, at: next, position: count + 1) != nil {
                loaded.skipped += 1
                end = next
            } else {
                break
            }
            count += 1
        }
        loaded.ignored = journal.count - end
        return end
    }

    /// Where the record at `offset` ends, going by its length, if that is inside the journal.
    private func recordEnd(in journal: Data, at offset: Int) -> Int? {
        guard offset + 4 <= journal.count else { return nil }
        let length = Int(journal.subdata(in: offset..<(offset + 4)).withUnsafeBytes {
            UInt32(bigEndian: $0.loadUnaligned(as: UInt32.self))
        })
        let end = offset + 4 + length
        return length > 0 && end <= journal.count ? end : nil
    }

    /// The record at `offset`, as the record at `position`, and where the next one starts; nil
    /// if it doesn't open.
    private func record(in journal: Data, at offset: Int, position: UInt64) -> (IndexChanges, Int)? {
        guard let end = recordEnd(in: journal, at: offset),
              let plain = try? ShrugCrypto.open(journal.subdata(in: (offset + 4)..<end), key: recordKey, aad: aad(position)),
              let changes = try? JSONFile.decode(IndexChanges.self, from: plain)
        else { return nil }
        return (changes, end)
    }

    private func aad(_ position: UInt64) -> Data {
        var d = Data("shrug-index-journal-v1".utf8) + id
        withUnsafeBytes(of: position.bigEndian) { d.append(contentsOf: $0) }
        return d
    }

    // MARK: - Writing

    /// Opens the journal for adding records after its first `end` bytes.
    private func open(at end: Int) throws {
        let fd = Darwin.open(paths.journalFile.path, O_WRONLY | O_APPEND)
        guard fd >= 0, ftruncate(fd, off_t(end)) == 0 else {
            let why = String(cString: strerror(errno))
            if fd >= 0 { Darwin.close(fd) }
            throw ShrugError("Cannot open this Mac's index journal: \(why)")
        }
        self.fd = fd
        size = end
    }

    /// Starts an empty journal for the index that names `id`.
    private func start(_ id: Data) throws {
        close()
        try JSONFile.writeAtomically(SavedIndex.magic + id, to: paths.journalFile)
        self.id = id
        count = 0
        try open(at: SavedIndex.headerSize)
    }

    /// Writes the whole index, and starts a new journal for it. Both are on the disk for good
    /// when this returns.
    func rewrite(_ entries: [String: Entry]) throws {
        let id = ShrugCrypto.random(16)
        let plain = try JSONFile.encodeCompact(IndexFile(journal: id.hex, entries: entries))
        try SealedFile.index.write(plain, paths, key: key)
        // The old journal belongs to no index now: nothing more may be added to it.
        close()
        snapshotBytes = plain.count
        try start(id)
    }

    /// Adds one record. It's in the system's hands when this returns, so it survives Shrug
    /// crashing; `sync` puts it on the disk.
    func append(_ changes: IndexChanges) throws {
        guard isOpen else { throw ShrugError("This Mac's index journal isn't open") }
        var plain = try JSONFile.encodeCompact(changes)
        let unit = SavedIndex.padding
        plain.append(Data(repeating: 0x20, count: (unit - plain.count % unit) % unit))
        let sealed = try ShrugCrypto.seal(plain, key: recordKey, aad: aad(count))
        let record = withUnsafeBytes(of: UInt32(sealed.count).bigEndian) { Data($0) } + sealed
        guard Descriptor.writeAll(fd, record) else {
            let why = String(cString: strerror(errno))
            // Half a record would hide every record after it: cut it off, or give the journal up.
            if ftruncate(fd, off_t(size)) != 0 { close() }
            throw ShrugError("Could not save a change to this Mac's index: \(why)")
        }
        size += record.count
        count += 1
    }

    /// Puts every record on the disk, as fsync does. With `flush`, through the disk's own
    /// cache too, so not even a power cut loses them.
    func sync(flush: Bool) throws {
        guard isOpen else { throw ShrugError("This Mac's index journal isn't open") }
        guard (flush ? fcntl(fd, F_FULLFSYNC) : fsync(fd)) == 0 else {
            throw ShrugError("Could not save this Mac's index: \(String(cString: strerror(errno)))")
        }
    }
}

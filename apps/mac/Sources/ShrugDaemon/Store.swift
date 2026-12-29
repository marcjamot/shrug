import CryptoKit
import Darwin
import Foundation
import ShrugCore

public enum FileClass: String, CaseIterable, Codable, Sendable {
    /// This Mac only, never uploaded.
    case local
    /// Kept on this Mac and in the bucket.
    case synced
    /// Kept in the bucket; on this Mac only while being edited or waiting to upload.
    case remote
}

/// One file or folder in ~/Shrug.
struct Entry: Codable {
    var kind: ObjectKind
    var size: Int64 = 0
    var mtime: Date
    var editedAt: Date
    var mode: UInt16 = 0o600
    /// local/ and unsaved files: the backing file's random name.
    var blob: String?
    /// Needs uploading (synced/ and remote/ only).
    var dirty = false
    /// Bumped on every local change, so an upload can tell whether it's still current.
    var gen = 0
    /// The last local change, for the short wait before uploading.
    var changedAt: Date?
    /// The bucket version this entry matches, or was uploaded as. Nil: not known to be in the bucket.
    var version: String?
    /// remote/ only: the content is on this Mac.
    var cached = false
    /// Only in memory, with its content in the scratch folder: gone when Shrug locks, never in
    /// the saved index, the bucket or a folder's listing (see `Store.isAppleDouble`).
    var unsaved = false

    private enum CodingKeys: String, CodingKey {
        case kind, size, mtime, editedAt, mode, blob, dirty, gen, changedAt, version, cached
    }

    init(kind: ObjectKind, at now: Date) {
        self.kind = kind
        mtime = now
        editedAt = now
        if kind == .dir { mode = 0o700 }
    }

    /// What a bucket object's header says about it.
    init(_ h: ObjectHeader, version: String) {
        kind = h.kind
        size = h.size
        mtime = h.mtime
        editedAt = h.editedAt
        mode = h.mode
        self.version = version
    }
}

/// A file's content can't be opened, or sealed again, because its group is locked.
struct GroupLocked: Error, CustomStringConvertible {
    let group: String
    var description: String { "The group '\(group)' is locked" }
}

/// What's in ~/Shrug on this Mac. Lives in memory only while unlocked; on disk it's
/// sealed with the local key, so a locked Mac doesn't even reveal file names.
/// Paths look like "synced/ssh/id_ed25519" in the default group and "prod/synced/kube/config"
/// in any other (see GroupPath).
///
/// The index holds every group's names, sizes and times, so a locked group can be listed and
/// kept in step with the bucket. Its files' content is sealed with the group's own keys, which
/// are only here while the group is unlocked (see `openGroup`).
///
/// Saving a change adds it to a journal (see SavedIndex), so it costs the same however much
/// is in ~/Shrug:
/// - Changes to what exists (create, delete, rename) are on the disk before they return, as
///   after an fsync. Sizes and times follow within a second, or when a program asks (`sync`).
/// - A change that makes this Mac's copy of a file differ from the one in the bucket is
///   flushed through the disk's own cache first, so not even a power cut can leave new
///   content that never uploads.
/// - Once a second, and on lock, everything is flushed that far.
final class Store {
    let paths: ShrugPaths
    let keys: VaultKeys
    let localKey: SymmetricKey
    let clock: Clock
    private let macName: String
    private let lock = NSRecursiveLock()
    private var entries: [String: Entry] = [:]
    private var byObjectKey: [String: String] = [:]
    /// The names in each folder that has any: its files and folders, and folders that only
    /// exist because of what's in them. Looking a name up or listing a folder never has to
    /// go through every entry.
    private var names: [String: Set<String>] = [:]
    /// The unsaved files in each folder that has any. They aren't listed, and don't make a
    /// folder exist.
    private var hidden: [String: Set<String>] = [:]
    /// When the names in a folder last changed since unlock, whoever changed them. A folder's
    /// time has to move then: it's how the system knows that a listing it kept, or a "no such
    /// file" it remembers, is out of date.
    private var namesChangedAt: [String: Date] = [:]
    /// Paths with a change waiting for the bucket.
    private var dirtyPaths: Set<String> = []
    /// Paths whose entry changed since the journal last heard of them.
    private var unrecorded: Set<String> = []
    /// A recorded change made this Mac's copy differ from the bucket's: the next save flushes.
    private var mustFlush = false
    private var fileLocks: [String: NSLock] = [:]
    /// Set on lock; read under `lock`.
    private var closed = false
    /// The groups this Mac knows besides the default one, and the keys of those that are unlocked.
    private var groups: Set<String>
    private var groupKeys: [String: GroupKeys] = [:]
    /// Content the check at unlock couldn't open with the default group's keys, while there
    /// are other groups: it may be one of theirs, so it waits for them to unlock (see `adopt`).
    private var unopened: [URL]
    private var unopenedLocal: [URL]

    /// One save at a time. Guards the saved index and the two flags below.
    private let saveLock = NSLock()
    private let index: SavedIndex
    /// Everything in the journal is on the disk…
    private var onDisk = true
    /// …and through the disk's own cache, along with every file `sync` put on the disk.
    private(set) var flushed = true
    /// Bytes at the end of the journal that didn't open when the index was read: what a crash
    /// while saving leaves.
    let ignoredJournalBytes: Int
    /// What the check at unlock found and changed (see StoreCheck).
    let repair: StoreCheck.Report
    /// A journal shorter than this is never worth folding into the index.
    var shortJournal = 1 << 20

    /// `macName` names the folder that content whose name is lost comes back in. `groups` are
    /// the groups this Mac knows, all locked to begin with.
    init(paths: ShrugPaths, keys: VaultKeys, localKey: SymmetricKey, clock: Clock, macName: String,
         groups: Set<String> = []) throws {
        self.paths = paths
        self.keys = keys
        self.localKey = localKey
        self.clock = clock
        self.macName = macName
        self.groups = groups
        // What the scratch folder held belonged to the last unlock.
        try? FileManager.default.removeItem(at: paths.scratchStore)
        for dir in [paths.objectStore, paths.localStore, paths.scratchStore] {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        }
        index = SavedIndex(paths: paths, key: localKey)
        let loaded = try index.load()
        ignoredJournalBytes = loaded.ignored
        var saved = loaded.entries
        var report = StoreCheck(paths: paths, keys: keys, localKey: localKey, now: clock.nowMs, macName: macName)
            .run(&saved, loaded, keepUnopened: !groups.isEmpty)
        unopened = report.unopened
        unopenedLocal = report.unopenedLocal
        report.unopened = []
        report.unopenedLocal = []
        repair = report
        for (p, e) in saved { put(p, e) }
        unrecorded = []
        mustFlush = false
        namesChangedAt = [:]
    }

    /// Finishes opening the store, before anything uses it. After a repair, or when the journal
    /// couldn't be opened for adding to, the index is written whole; then what the check found
    /// left over is removed.
    func settle() throws {
        saveLock.lock()
        defer { saveLock.unlock() }
        if repair.changed || !index.isOpen {
            lock.lock()
            let all = entries
            lock.unlock()
            try index.rewrite(all)
        }
        repair.removeLeftovers()
    }

    // MARK: - Saving

    /// Every change to an entry goes through here, with `lock` held, so the name lists, the
    /// upload list and the journal never miss one.
    private func put(_ path: String, _ new: Entry?) {
        let old = entries[path]
        entries[path] = new
        let wasListed = old.map { $0.kind != .deleted && !$0.unsaved } ?? false
        let isListed = new.map { $0.kind != .deleted && !$0.unsaved } ?? false
        if isListed && !wasListed { list(path) }
        if wasListed && !isListed { unlist(path) }
        if old?.unsaved != new?.unsaved, let slash = path.lastIndex(of: "/") {
            let dir = String(path[..<slash])
            let name = String(path[path.index(after: slash)...])
            if new?.unsaved == true {
                hidden[dir, default: []].insert(name)
            } else {
                hidden[dir]?.remove(name)
                if hidden[dir]?.isEmpty == true { hidden[dir] = nil }
            }
        }
        if (old == nil) != (new == nil), Store.fileClass(path) != .local {
            byObjectKey[objectKey(path)] = new == nil ? nil : path
        }
        // A folder's time was set outright, as tar does after filling one: that's its time now.
        if let old, let new, old.kind == .dir, new.kind == .dir, old.mtime != new.mtime { namesChangedAt[path] = nil }
        if new?.dirty == true { dirtyPaths.insert(path) } else { dirtyPaths.remove(path) }
        if old?.unsaved == false || new?.unsaved == false { unrecorded.insert(path) }
        // A file that matched the bucket's is about to stop matching it.
        if let old, old.kind == .file, !old.dirty, old.version != nil, new?.dirty != false { mustFlush = true }
    }

    /// Adds a path's name to its folder, and that folder's to the one above, as far as needed.
    private func list(_ path: String) {
        var p = Substring(path)
        while let slash = p.lastIndex(of: "/") {
            let dir = String(p[..<slash])
            guard names[dir, default: []].insert(String(p[p.index(after: slash)...])).inserted else { return }
            namesChanged(in: dir)
            p = p[..<slash]
        }
    }

    /// Takes a path's name out of its folder, and any folder left with nothing in it (that
    /// isn't an entry itself) out of the one above.
    private func unlist(_ path: String) {
        var p = Substring(path)
        while let slash = p.lastIndex(of: "/") {
            let here = String(p)
            if names[here] != nil { return }
            if let e = entries[here], e.kind != .deleted, !e.unsaved { return }
            let dir = String(p[..<slash])
            names[dir]?.remove(String(p[p.index(after: slash)...]))
            if names[dir]?.isEmpty == true { names[dir] = nil }
            namesChanged(in: dir)
            p = p[..<slash]
        }
    }

    /// Gives a folder a later time than it has had, even if the clock hasn't moved.
    private func namesChanged(in dir: String) {
        let now = clock.now()
        if let last = namesChangedAt[dir], last >= now {
            namesChangedAt[dir] = last.addingTimeInterval(0.000_001)
        } else {
            namesChangedAt[dir] = now
        }
    }

    /// What the journal should hear about `paths`. Called with `lock` held.
    private func changes(for paths: Set<String>) -> IndexChanges {
        var changes = IndexChanges()
        for p in paths {
            if let e = entries[p], !e.unsaved { changes.changed[p] = e } else { changes.removed.append(p) }
        }
        return changes
    }

    /// Saves every change so far: on the disk when this returns. False if it couldn't.
    @discardableResult
    func save() -> Bool { record(flush: false) }

    /// Adds the changes since the last save to the journal and puts it on the disk; with
    /// `flush` (or after a change that needs it, see `put`), through the disk's own cache.
    /// False if it couldn't: the changes then wait for the next save.
    @discardableResult
    private func record(flush: Bool) -> Bool {
        saveLock.lock()
        defer { saveLock.unlock() }
        return recordHeld(flush: flush)
    }

    /// Changes entries and saves that, as one step: Shrug locks before it or after it, never in
    /// between. If this throws, the entries are as they were.
    private func commit(flush: Bool, _ changes: () throws -> [(String, Entry?)]) throws {
        saveLock.lock()
        defer { saveLock.unlock() }
        let before = try lock.withLock {
            guard !closed else { throw ShrugError("Shrug locked before the file was saved") }
            let new = try changes()
            let before = new.map { ($0.0, entries[$0.0]) }
            for (path, e) in new { put(path, e) }
            return before
        }
        guard recordHeld(flush: flush) else {
            lock.withLock { for (path, e) in before { put(path, e) } }
            throw ShrugError("Couldn't save this Mac's index")
        }
    }

    /// `record`, called with `saveLock` held.
    private func recordHeld(flush: Bool) -> Bool {
        // After a failure that left no journal to add to, the whole index is written instead.
        guard index.isOpen else { return rewrite() }
        lock.lock()
        guard !closed else {
            lock.unlock()
            return false
        }
        let paths = unrecorded
        let changes = changes(for: paths)
        let flush = flush || mustFlush
        unrecorded = []
        mustFlush = false
        lock.unlock()
        do {
            if !changes.isEmpty {
                try index.append(changes)
                onDisk = false
                flushed = false
            }
            if flush && !flushed {
                try index.sync(flush: true)
                onDisk = true
                flushed = true
            } else if !onDisk {
                try index.sync(flush: false)
                onDisk = true
            }
            return true
        } catch {
            lock.lock()
            unrecorded.formUnion(paths)
            mustFlush = mustFlush || flush
            lock.unlock()
            return false
        }
    }

    /// Writes the whole index and starts a new journal. Called with `saveLock` held.
    @discardableResult
    private func rewrite() -> Bool {
        lock.lock()
        guard !closed else {
            lock.unlock()
            return false
        }
        let all = entries
        let paths = unrecorded
        unrecorded = []
        mustFlush = false
        lock.unlock()
        do {
            try index.rewrite(all.filter { !$0.value.unsaved })
            onDisk = true
            flushed = true
            return true
        } catch {
            lock.lock()
            unrecorded.formUnion(paths)
            mustFlush = true
            lock.unlock()
            return false
        }
    }

    /// Called every second: flushes what was saved since, and folds a journal that has grown
    /// long into the index.
    func saveIfNeeded() {
        record(flush: true)
        saveLock.lock()
        if index.journalIsLong(over: shortJournal) { rewrite() }
        saveLock.unlock()
    }

    /// What a program's fsync asks for: the file's content, and every change so far, on the disk.
    /// (An unsaved file is gone after a crash either way.)
    func sync(_ path: String) throws {
        if let e = entry(path), e.kind == .file, !e.unsaved, hasLocalCopy(path, e) {
            let fd = Darwin.open(backingURL(path, e).path, O_RDONLY)
            // Not there: an upload just took a remote/ file's copy away, and the bucket has it.
            if fd >= 0 {
                defer { Darwin.close(fd) }
                guard fsync(fd) == 0 else { throw ShrugError("Could not sync a file: \(String(cString: strerror(errno)))") }
                saveLock.lock()
                flushed = false
                saveLock.unlock()
            }
        }
        guard record(flush: false) else { throw ShrugError("Couldn't save this Mac's index") }
    }

    /// Saves and forgets everything: called on lock. What's saved and the moment the store
    /// closes are one step, so every change recorded before it is on disk, and nothing can be
    /// recorded after it (see `willChange`).
    func close() {
        saveLock.lock()
        defer { saveLock.unlock() }
        lock.lock()
        guard !closed else { return lock.unlock() }
        let all = entries
        let last = changes(for: unrecorded)
        closed = true
        groupKeys = [:]
        entries = [:]
        byObjectKey = [:]
        names = [:]
        hidden = [:]
        namesChangedAt = [:]
        dirtyPaths = []
        unrecorded = []
        lock.unlock()
        do {
            if !last.isEmpty { try index.append(last) }
            try index.sync(flush: true)
        } catch {
            // No journal to add to: the whole index, then.
            try? index.rewrite(all.filter { !$0.value.unsaved })
        }
        index.close()
        try? FileManager.default.removeItem(at: paths.scratchStore)
    }

    // MARK: - Paths

    /// Which of its group's three folders a path is in.
    static func fileClass(_ path: String) -> FileClass? {
        let parts = path.split(separator: "/", maxSplits: 2, omittingEmptySubsequences: false)
        guard let first = parts.first else { return nil }
        if let cls = FileClass(rawValue: String(first)) { return cls }
        return parts.count > 1 ? FileClass(rawValue: String(parts[1])) : nil
    }

    /// What decides the key a path's content is sealed with: its group (nil is the default
    /// one), and whether it stays on this Mac. Content moving between two of these is sealed
    /// again (see `rename`).
    struct Sealing: Equatable {
        let group: String?
        let local: Bool
    }

    static func sealing(_ path: String) -> Sealing {
        Sealing(group: GroupPath.group(of: path), local: fileClass(path) == .local)
    }

    static func parent(_ path: String) -> String {
        guard let slash = path.lastIndex(of: "/") else { return "" }
        return String(path[..<slash])
    }

    static func name(_ path: String) -> String {
        guard let slash = path.lastIndex(of: "/") else { return path }
        return String(path[path.index(after: slash)...])
    }

    /// Files apps make while saving, or Finder's own: kept on this Mac, never uploaded.
    static func isScratch(_ name: String) -> Bool {
        name == ".DS_Store" || name.hasPrefix("._") || name.hasPrefix(".sb-") || name.hasPrefix("~$")
            || name.hasPrefix(".~lock.") || name.hasSuffix(".swp") || name.hasSuffix(".swx") || name.hasPrefix(".#")
    }

    /// The ._ files macOS writes next to every file that has extended attributes, which is
    /// most files a program makes. A new one is `unsaved`: it costs the index nothing and
    /// lasts until Shrug locks. macOS finds it by name; a folder's listing leaves it out, so
    /// programs that go through a folder (git, tar, a copy) see the files you put there, as
    /// on the Mac's own disk.
    static func isAppleDouble(_ name: String) -> Bool { name.hasPrefix("._") }

    func objectKey(_ path: String) -> String { keys.objectKey(path) }

    func path(forObjectKey key: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return byObjectKey[key]
    }

    /// The local file holding an entry's content.
    func backingURL(_ path: String, _ entry: Entry) -> URL {
        if entry.unsaved { return paths.scratchStore.appendingPathComponent(entry.blob ?? "missing") }
        if Store.fileClass(path) == .local { return paths.localStore.appendingPathComponent(entry.blob ?? "missing") }
        return paths.objectStore.appendingPathComponent(String(objectKey(path).dropFirst(2)))
    }

    /// Whether the file's content is on this Mac (always, except remote/ files not being edited).
    func hasLocalCopy(_ path: String, _ entry: Entry) -> Bool {
        entry.unsaved || Store.fileClass(path) != .remote || entry.cached
    }

    /// Whether an entry's content is sealed with this Mac's key, on its own, rather than as
    /// the copy of a bucket object.
    private func isLocalOnly(_ path: String, _ entry: Entry) -> Bool {
        entry.unsaved || Store.fileClass(path) == .local
    }

    /// The key that seals a path's content: this Mac's (`local`: content kept only here) or the
    /// vault's in the default group, the group's own in any other. Throws GroupLocked while
    /// that group is locked.
    func contentKey(_ path: String, local: Bool) throws -> SymmetricKey {
        guard let group = GroupPath.group(of: path) else { return local ? localKey : keys.master }
        lock.lock()
        defer { lock.unlock() }
        guard let keys = groupKeys[group] else { throw GroupLocked(group: group) }
        return local ? keys.local : keys.shared
    }

    /// The key a file in the bucket is sealed with, or nil while its group is locked.
    func sharedKey(_ path: String) -> SymmetricKey? { try? contentKey(path, local: false) }

    // MARK: - Groups

    /// The groups this Mac knows now. One that is gone locks.
    func setGroups(_ names: Set<String>) {
        lock.lock()
        defer { lock.unlock() }
        groups = names
        groupKeys = groupKeys.filter { names.contains($0.key) }
    }

    var groupNames: Set<String> {
        lock.lock()
        defer { lock.unlock() }
        return groups
    }

    func hasGroup(_ name: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return groups.contains(name)
    }

    /// Whether a path is in the default group or one this Mac knows.
    func isInKnownGroup(_ path: String) -> Bool {
        GroupPath.group(of: path).map(hasGroup) ?? true
    }

    /// Whether a group's content can be read and changed: always for the default group (nil).
    func isOpen(_ group: String?) -> Bool {
        guard let group else { return true }
        lock.lock()
        defer { lock.unlock() }
        return groupKeys[group] != nil
    }

    var openGroups: Set<String> {
        lock.lock()
        defer { lock.unlock() }
        return Set(groupKeys.keys)
    }

    /// Unlocks a group with its key, and looks again at content the check at unlock couldn't
    /// open (see `adopt`). Returns what that found, or nil if the group isn't known (or Shrug
    /// locked meanwhile), in which case nothing is unlocked.
    func openGroup(_ name: String, key: SymmetricKey) -> StoreCheck.Report? {
        lock.lock()
        guard !closed, groups.contains(name) else {
            lock.unlock()
            return nil
        }
        let keys = GroupKeys(key: key, localKey: localKey)
        groupKeys[name] = keys
        lock.unlock()
        return adopt(name, keys)
    }

    func closeGroup(_ name: String) {
        lock.lock()
        groupKeys[name] = nil
        lock.unlock()
    }

    /// Content the index doesn't know, which the default group's keys didn't open: what this
    /// group's keys open comes back in it, as the check at unlock brings back the default
    /// group's (see StoreCheck). The rest waits for the other groups.
    private func adopt(_ group: String, _ groupKeys: GroupKeys) -> StoreCheck.Report {
        var report = StoreCheck.Report()
        lock.lock()
        var (objects, locals, before) = (unopened, unopenedLocal, entries)
        lock.unlock()
        guard !objects.isEmpty || !locals.isEmpty else { return report }
        let check = StoreCheck(paths: paths, keys: keys, localKey: localKey, now: clock.nowMs, macName: macName)
        // What an entry came to use since the check (a download, most likely) is that entry's now.
        var used: Set<String> = []
        for (path, e) in before where e.kind == .file {
            if let blob = e.blob { used.insert(blob) }
            if Store.fileClass(path) != .local { used.insert(check.objectName(path)) }
        }
        objects.removeAll { used.contains($0.lastPathComponent) }
        locals.removeAll { used.contains($0.lastPathComponent) }
        var placing = StoreCheck.Placing(entries: before)
        check.place(objects, locals, &placing, &report, shared: groupKeys.shared, local: groupKeys.local, group: group,
                    keepUnopened: true)
        lock.lock()
        if !closed {
            // A path a program took meanwhile keeps what it has: that content waits for the next unlock.
            for (path, e) in placing.entries where before[path] == nil && entries[path] == nil { put(path, e) }
            unopened = report.unopened
            unopenedLocal = report.unopenedLocal
        }
        lock.unlock()
        if report.changed { save() }
        report.unopened = []
        report.unopenedLocal = []
        return report
    }

    // MARK: - Queries

    /// The entry, unless it's a delete marker.
    func entry(_ path: String) -> Entry? {
        lock.lock()
        defer { lock.unlock() }
        guard let e = entries[path], e.kind != .deleted else { return nil }
        return e
    }

    func rawEntry(_ path: String) -> Entry? {
        lock.lock()
        defer { lock.unlock() }
        return entries[path]
    }

    func isDirectory(_ path: String) -> Bool {
        if FileClass(rawValue: path) != nil { return true }
        lock.lock()
        defer { lock.unlock() }
        // A group's own folder, and its three.
        if groups.contains(path) { return true }
        if GroupPath.isFolder(path), let group = GroupPath.group(of: path) { return groups.contains(group) }
        if let e = entries[path], e.kind != .deleted { return e.kind == .dir }
        return names[path] != nil
    }

    func exists(_ path: String) -> Bool { entry(path) != nil || isDirectory(path) }

    /// What keeps a file from being at `path`, whatever it is called: a folder there, or a file
    /// where one of the folders it is in would be. Nil if nothing does.
    func obstacle(_ path: String) -> String? {
        if isDirectory(path) { return "\(GroupPath.shown(path)) is a folder" }
        var above = Store.parent(path)
        while !above.isEmpty {
            if entry(above)?.kind == .file { return "\(GroupPath.shown(above)) is a file" }
            above = Store.parent(above)
        }
        return nil
    }

    /// When a folder's names last changed, or else the time it was made with or given since;
    /// nil if neither is known.
    func folderTime(_ path: String) -> Date? {
        lock.lock()
        defer { lock.unlock() }
        return namesChangedAt[path] ?? entries[path].flatMap { $0.kind == .dir ? $0.mtime : nil }
    }

    /// Names directly inside a folder, including folders that only exist because of what's in
    /// them, without unsaved files.
    func children(_ dir: String) -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return names[dir]?.sorted() ?? []
    }

    /// The entry at a path and every entry below it, unsaved files included (no delete markers).
    func tree(_ path: String) -> [(String, Entry)] {
        lock.lock()
        defer { lock.unlock() }
        var found: [(String, Entry)] = []
        var left = [path]
        while let p = left.popLast() {
            if let e = entries[p], e.kind != .deleted { found.append((p, e)) }
            for name in names[p] ?? [] { left.append(p + "/" + name) }
            for name in hidden[p] ?? [] { left.append(p + "/" + name) }
        }
        return found
    }

    func all() -> [(String, Entry)] {
        lock.lock()
        defer { lock.unlock() }
        return entries.map { ($0.key, $0.value) }
    }

    /// Changes waiting for the bucket.
    func pending() -> [(String, Entry)] {
        lock.lock()
        defer { lock.unlock() }
        return dirtyPaths.sorted().compactMap { p in entries[p].map { (p, $0) } }
    }

    var waitingCount: Int {
        pending().filter { !Store.isScratch(Store.name($0.0)) }.count
    }

    // MARK: - Changing entries

    func update(_ path: String, _ body: (inout Entry) -> Void) {
        lock.lock()
        defer { lock.unlock() }
        guard var e = entries[path] else { return }
        body(&e)
        put(path, e)
    }

    func set(_ path: String, _ entry: Entry) {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return } // a pass that outlived the lock
        put(path, entry)
    }

    func drop(_ path: String) {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }
        put(path, nil)
    }

    /// Records that a file's content is about to change: a new edit, due for upload outside
    /// local/. The first change after an upload is saved, and flushed, before the content
    /// changes, so a crash can't leave new content that never uploads.
    ///
    /// False once Shrug has locked (or the file is gone): the caller must not change the
    /// content then, because nothing would ever upload it.
    @discardableResult
    func willChange(_ path: String) -> Bool {
        let now = clock.nowMs
        lock.lock()
        guard !closed, var e = entries[path] else {
            lock.unlock()
            return false
        }
        let wasDirty = e.dirty
        e.mtime = now
        e.editedAt = now
        e.gen += 1
        e.changedAt = now
        if Store.fileClass(path) != .local && !e.unsaved { e.dirty = true }
        put(path, e)
        lock.unlock()
        if e.dirty && !wasDirty { save() }
        return true
    }

    /// What `setDetails` did.
    enum DetailChange {
        /// Nothing: the details were already these, or there is no entry to keep them in (a
        /// folder that only exists because of what's in it, a file deleted meanwhile).
        case same
        /// Kept on this Mac only: in local/, an unsaved file, a folder.
        case kept
        /// A new edit, due for upload.
        case edited
        /// A remote/ file that isn't on this Mac: its content has to come first, then ask again.
        case needsContent
        /// Shrug has locked.
        case refused
    }

    /// Gives an entry the mode or modification time a program sets (chmod, touch). Only the
    /// owner's execute bit is kept (0o700 or 0o600, a folder is always 0o700), which means the
    /// same on every system. Outside local/, a file whose details really change has a new edit
    /// made now, saved and uploaded like a change of content (see `willChange`); its time stays
    /// the one given, and the other Macs take both from the object's header.
    func setDetails(_ path: String, mode: UInt16?, mtime: Date?) -> DetailChange {
        let now = clock.nowMs
        let l = fileLock(path)
        l.lock()
        defer { l.unlock() }
        lock.lock()
        guard !closed, let old = entries[path], old.kind != .deleted else {
            let isClosed = closed
            lock.unlock()
            return isClosed ? .refused : .same
        }
        var e = old
        if let mode { e.mode = mode & 0o100 != 0 || e.kind == .dir ? 0o700 : 0o600 }
        if let mtime { e.mtime = mtime }
        let isEdit = e.kind == .file && !e.unsaved && Store.fileClass(path) != .local
        let change: DetailChange
        if e.mode == old.mode && e.mtime == old.mtime {
            change = .same
        } else if isEdit && !hasLocalCopy(path, e) {
            change = .needsContent
        } else {
            if isEdit {
                e.editedAt = now
                e.gen += 1
                e.changedAt = now
                e.dirty = true
            }
            put(path, e)
            change = isEdit ? .edited : .kept
        }
        lock.unlock()
        if change == .edited && !old.dirty { save() }
        return change
    }

    func didWrite(_ path: String, size: Int64) {
        update(path) { $0.size = size }
    }

    /// After uploading generation `gen` of a path as `version`. If nothing changed meanwhile the
    /// entry is clean, and the sealed copy that went up becomes the local copy (synced/), or the
    /// local copy goes away (remote/). Called with the file lock held.
    ///
    /// False if the sealed copy couldn't take the local copy's place. Nothing is lost then: the
    /// local copy has the same content, sealed under its earlier file id.
    @discardableResult
    func uploaded(_ path: String, gen: Int, version: String, sealedCopy: URL?) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !closed, var e = entries[path] else { return true }
        var placed = true
        e.version = version
        if e.gen == gen {
            e.dirty = false
            e.changedAt = nil
            if e.kind == .file, let sealedCopy {
                if Store.fileClass(path) == .remote {
                    unlink(backingURL(path, e).path)
                    e.cached = false
                } else {
                    placed = Darwin.rename(sealedCopy.path, backingURL(path, e).path) == 0
                }
            }
        }
        put(path, e)
        return placed
    }

    // MARK: - Content

    func fileLock(_ path: String) -> NSLock {
        lock.lock()
        defer { lock.unlock() }
        if let l = fileLocks[path] { return l }
        let l = NSLock()
        fileLocks[path] = l
        return l
    }

    /// A file's entry, and where its local content is: the file that holds it, how many bytes in
    /// it starts, and whether this Mac's key seals it (see `isLocalOnly`).
    func content(_ path: String) throws -> (entry: Entry, place: (url: URL, base: Int64, isLocalOnly: Bool)) {
        guard let e = entry(path), e.kind == .file else { throw ShrugError("Not a file") }
        let local = isLocalOnly(path, e)
        return (e, (backingURL(path, e), local ? 0 : ObjectFormat.contentOffset, local))
    }

    /// Opens a file's local content. For remote/ files that aren't on this Mac, the caller
    /// fetches them first.
    func open(_ path: String, writable: Bool) throws -> EncryptedFile {
        let (_, place) = try content(path)
        return try EncryptedFile(url: place.url, master: contentKey(path, local: place.isLocalOnly), writable: writable,
                                 base: place.base)
    }

    /// The same with the file's own key, to read only: its group may be locked.
    func open(_ path: String, key: FileKey) throws -> EncryptedFile {
        let (_, place) = try content(path)
        return try EncryptedFile(url: place.url, key: key, base: place.base)
    }

    /// A new, empty file (replacing a delete marker if there is one).
    func createFile(_ path: String, mode: UInt16 = 0o600) throws {
        guard Store.fileClass(path) != nil, isInKnownGroup(path) else { throw ShrugError("Not in a Shrug folder") }
        if let why = obstacle(path) { throw ShrugError(why) }
        lock.lock()
        let isClosed = closed
        lock.unlock()
        guard !isClosed else { throw ShrugError("Shrug is locked") }
        let e = newFile(path, mode: mode)
        guard FileManager.default.createFile(atPath: backingURL(path, e).path,
                                             contents: isLocalOnly(path, e) ? Data() : ObjectFormat.blankPrefix(),
                                             attributes: [.posixPermissions: 0o600]) else {
            throw ShrugError("Cannot create a file in ~/.shrug")
        }
        set(path, e)
        save()
    }

    /// The entry of a new edit made now at `path`, where the index may know an earlier one.
    private func newFile(_ path: String, mode: UInt16) -> Entry {
        let previous = rawEntry(path)
        var e = Entry(kind: .file, at: clock.nowMs)
        e.mode = mode & 0o100 != 0 ? 0o700 : 0o600
        e.version = previous?.version
        e.gen = (previous?.gen ?? 0) + 1
        e.changedAt = e.editedAt
        e.cached = Store.fileClass(path) != .local
        // Where the index already knows the path, the new file takes its place there.
        e.unsaved = previous == nil && Store.isAppleDouble(Store.name(path))
        if isLocalOnly(path, e) { e.blob = previous?.blob ?? ShrugCrypto.randomHex() } else { e.dirty = true }
        return e
    }

    func mkdir(_ path: String) {
        let previous = rawEntry(path)
        var e = Entry(kind: .dir, at: clock.nowMs)
        e.version = previous?.version
        e.gen = (previous?.gen ?? 0) + 1
        e.dirty = Store.fileClass(path) != .local
        e.changedAt = e.editedAt
        set(path, e)
        save()
    }

    /// Removes a file or folder entry. Outside local/ it becomes a delete marker for the bucket.
    /// The file's lock keeps a download of the same file from landing halfway through.
    func remove(_ path: String) {
        let l = fileLock(path)
        l.lock()
        defer { l.unlock() }
        guard let e = entry(path) else { return }
        var contents = [removeEntry(path, e)]
        // A folder's unsaved files go with it: nothing else would ever remove them.
        if e.kind == .dir {
            for (p, inside) in tree(path) where inside.unsaved && Store.parent(p) == path {
                contents.append(removeEntry(p, inside))
            }
        }
        save()
        for case let content? in contents { unlink(content.path) }
    }

    /// Takes an entry out of the index. Returns the file that held its content, for the caller
    /// to delete once that's saved: the saved index never names a file that's gone.
    private func removeEntry(_ path: String, _ e: Entry) -> URL? {
        let content = e.kind == .file && hasLocalCopy(path, e) ? backingURL(path, e) : nil
        if isLocalOnly(path, e) {
            drop(path)
        } else {
            var marker = Entry(kind: .deleted, at: clock.nowMs)
            marker.version = e.version
            marker.gen = e.gen + 1
            marker.dirty = true
            marker.changedAt = marker.editedAt
            set(path, marker)
        }
        return content
    }

    /// Whether a file can move to another name. An unsaved file can only become another unsaved
    /// one: its content isn't kept the way a saved file's is. (Moving it anyway is refused as
    /// a move to another disk would be: programs copy it instead.)
    func canRename(_ from: String, _ to: String) -> Bool {
        guard let e = entry(from), e.unsaved else { return true }
        return Store.isAppleDouble(Store.name(to)) && rawEntry(to)?.unsaved != false
    }

    /// The steps of a move, and of taking in a real file (`importFile`), for tests that look at
    /// what a crash at each one would leave.
    enum MoveStep { case copied, placed, saved }
    /// Tests only: called as a move, or a file being taken in, reaches each step.
    var moveStep: ((MoveStep) -> Void)?

    /// Moves a file or folder (and everything in it), within one of the three folders, from
    /// one to another, or to another group.
    ///
    /// Each file's content goes where its new path keeps it. Within local/, and for an unsaved
    /// file, it stays where it is, under its random name. Between or within synced/ and remote/,
    /// which both keep a copy in store/objects under the vault key, the copy gets its new name
    /// as a second link to the same file. Into or out of local/, the content is sealed again
    /// under the other key (this Mac's for local/, the vault's for the other two) into a new
    /// file, with the file's lock held until the move is done, so an upload, a download or a
    /// write can't change it meanwhile. Either way the old copy loses its name only after the
    /// move is saved, so a crash at any point leaves the content where the index finds it.
    ///
    /// A move to another group is sealed again the same way, under that group's keys, unsaved
    /// files included. Both groups must be unlocked: it throws GroupLocked otherwise.
    ///
    /// 1. Each copy gets a second name, or is sealed again (and put on the disk, through its
    ///    cache), under a temporary name next to its new place. A crash leaves temporary files,
    ///    which the check at unlock removes (see StoreCheck).
    /// 2. A file being replaced whose copy is where the moved one goes is saved as changed first,
    ///    as for any edit, and its content gets a second name, to put it back if a step fails.
    /// 3. The temporary names become the new ones. A crash from here until the move is saved
    ///    leaves the file at its old name, and its content also at the new one: as an edit of the
    ///    file it replaces, or else at a name the index doesn't know. The check then removes it
    ///    unopened if the index knew its path before, or else keeps it under a made-up name in
    ///    recovered (a duplicate, never a loss).
    /// 4. The move is saved, through the disk's cache when content was sealed again.
    /// 5. The old names go, and the content of a replaced file.
    ///
    /// Out of local/, the moved files wait to upload. Into local/, they wait for nothing, and
    /// the old paths become delete markers for the other Macs, as for any path left outside it.
    ///
    /// If a step fails (a new name can't be made, a copy can't be read or written, the move can't
    /// be saved, Shrug locks, the group moved to is deleted), nothing moves, the new names go,
    /// and this throws. A file that was to be replaced keeps its content, as a new edit.
    func rename(_ from: String, _ to: String) throws {
        let resealing = Store.sealing(from) != Store.sealing(to)
        let regrouping = Store.sealing(from).group != Store.sealing(to).group
        let (moving, held) = entriesToMove(from, to, locking: resealing, unsaved: regrouping)
        defer { for l in held { l.unlock() } }
        guard !moving.isEmpty else { throw ShrugError("Nothing to move") }
        let groupKey = try contentKey(to, local: false)
        var made: [(temporary: URL, place: URL)] = []
        var old: [URL] = []
        // The random names of files moving into local/, and of unsaved ones moving to another group.
        var blobs: [String: String] = [:]
        do {
            for (path, e) in moving where e.kind == .file {
                let new = to + path.dropFirst(from.count)
                var placed = e
                if e.unsaved {
                    // Stays where it is, unless another group's key has to seal it.
                    guard regrouping else { continue }
                    placed.blob = ShrugCrypto.randomHex()
                    blobs[path] = placed.blob
                    let place = backingURL(new, placed)
                    let temporary = place.deletingLastPathComponent().appendingPathComponent(".tmp-\(UUID().uuidString)")
                    made.append((temporary, place))
                    try reseal(path, to: temporary, as: new, local: true)
                    old.append(backingURL(path, e))
                    continue
                }
                guard resealing || Store.fileClass(path) != .local else { continue }
                guard hasLocalCopy(path, e) else { throw ShrugError("A remote/ file to move isn't on this Mac") }
                if Store.fileClass(new) == .local {
                    placed.blob = ShrugCrypto.randomHex()
                    blobs[path] = placed.blob
                }
                let place = backingURL(new, placed)
                let temporary = place.deletingLastPathComponent().appendingPathComponent(".tmp-\(UUID().uuidString)")
                made.append((temporary, place))
                if resealing {
                    try reseal(path, to: temporary, as: new, local: Store.fileClass(new) == .local)
                } else if link(backingURL(path, e).path, temporary.path) != 0 {
                    throw ShrugError("Can't rename a local copy: \(String(cString: strerror(errno)))")
                }
                old.append(backingURL(path, e))
            }
            // Everything sealed again is on the disk before the index can name it.
            if resealing, let last = made.last { try putOnDisk(last.temporary, throughCache: true) }
        } catch {
            for m in made { unlink(m.temporary.path) }
            throw error
        }
        moveStep?(.copied)

        // The content of the file being replaced: where it stays until the move is saved, or
        // where the moved copy goes, and the second name it gets then.
        var replaced: URL?
        var overwritten: URL?
        let kept = paths.objectStore.appendingPathComponent(".tmp-\(UUID().uuidString)")
        defer { unlink(kept.path) }
        var placed: [URL] = []
        do {
            try lock.withLock {
                // Once Shrug has locked no entry is known, and a file that is here would look like none.
                guard !closed else { throw ShrugError("Shrug locked before the file was saved") }
                guard let target = entries[to], target.kind == .file, hasLocalCopy(to, target) else { return }
                let place = backingURL(to, target)
                guard made.contains(where: { $0.place == place }) else { return replaced = place }
                overwritten = place
                var edit = newFile(to, mode: target.mode)
                edit.size = target.size
                put(to, edit)
            }
            if let overwritten {
                guard save() else { throw ShrugError("Couldn't save this Mac's index") }
                guard link(overwritten.path, kept.path) == 0 else {
                    throw ShrugError("Can't save a copy of the file being replaced: \(String(cString: strerror(errno)))")
                }
            }
            for m in made {
                guard Darwin.rename(m.temporary.path, m.place.path) == 0 else {
                    throw ShrugError("Can't rename a local copy: \(String(cString: strerror(errno)))")
                }
                placed.append(m.place)
            }
            moveStep?(.placed)

            let now = clock.nowMs
            // Content sealed again loses its old copy next, so the move must be past the disk's cache.
            try commit(flush: resealing) {
                // Its group is still unlocked, and not another one made under the same name.
                guard try contentKey(to, local: false) == groupKey else { throw ShrugError("The destination group was deleted") }
                var changes: [(String, Entry?)] = []
                for (path, e) in moving {
                    let new = to + path.dropFirst(from.count)
                    let previous = entries[new]
                    var moved = e
                    moved.gen = max(previous?.gen ?? 0, e.gen) + 1
                    // Outside local/ a moved file's content is on this Mac, and a saved one waits to upload.
                    let outside = Store.fileClass(new) != .local
                    moved.cached = outside && e.kind == .file
                    if e.unsaved {
                        if let blob = blobs[path] { moved.blob = blob }
                        changes += [(path, nil), (new, moved)]
                        continue
                    }
                    moved.version = previous?.version
                    moved.editedAt = now
                    moved.changedAt = now
                    moved.dirty = outside
                    if resealing { moved.blob = blobs[path] }
                    var marker: Entry?
                    if Store.fileClass(path) != .local {
                        marker = Entry(kind: .deleted, at: now)
                        marker?.version = e.version
                        marker?.gen = e.gen + 1
                        marker?.dirty = true
                        marker?.changedAt = now
                    }
                    changes += [(path, marker), (new, moved)]
                }
                return changes
            }
        } catch {
            for m in made { unlink(m.temporary.path) }
            for place in placed where place != overwritten { unlink(place.path) }
            // Without a second name yet, its content never left its place.
            if let overwritten { Darwin.rename(kept.path, overwritten.path) }
            throw error
        }
        moveStep?(.saved)
        for url in old { unlink(url.path) }
        if let replaced { unlink(replaced.path) }
    }

    /// The entries a move takes: the path's and everything below it, shortest path first. The path
    /// they move to is always locked, so no upload or write changes what is there meanwhile. With
    /// `locking`, the saved files among them (with `unsaved`, the unsaved ones too) are locked,
    /// in order, so two moves never wait on each other, and the entries read again until no
    /// file came or went meanwhile.
    private func entriesToMove(_ from: String, _ to: String, locking: Bool, unsaved: Bool) -> ([(String, Entry)], [NSLock]) {
        var held: [String] = []
        while true {
            let moving = tree(from).sorted { $0.0.count < $1.0.count }
            let files = ((locking ? moving.filter { $0.1.kind == .file && (unsaved || !$0.1.unsaved) }.map(\.0) : []) + [to]).sorted()
            if files == held { return (moving, held.map(fileLock)) }
            for p in held { fileLock(p).unlock() }
            for p in files { fileLock(p).lock() }
            held = files
        }
    }

    /// Seals a file's content again into a new file at `url`, for its place at `new`: kept on
    /// this Mac only (`local`: that key, from the start of the file) or not (the key its copy
    /// in the bucket has, after a blank prefix, as a copy not yet uploaded), and puts it on the
    /// disk. The keys are those of each path's group. Called with the file's lock held.
    private func reseal(_ path: String, to url: URL, as new: String, local: Bool) throws {
        _ = try open(path, writable: false).reencrypt(to: url, prefix: local ? Data() : ObjectFormat.blankPrefix(),
                                                      master: contentKey(new, local: local))
        try putOnDisk(url, throughCache: false)
    }

    /// Puts a file on the disk, as fsync does; with `throughCache`, through the disk's own cache
    /// too, and with it everything put on the disk before.
    private func putOnDisk(_ url: URL, throughCache: Bool) throws {
        let fd = Darwin.open(url.path, O_RDONLY)
        guard fd >= 0 else { throw ShrugError("Can't open a local copy: \(String(cString: strerror(errno)))") }
        defer { Darwin.close(fd) }
        guard (throughCache ? fcntl(fd, F_FULLFSYNC) : fsync(fd)) == 0 else {
            throw ShrugError("Couldn't finish writing a local copy to disk: \(String(cString: strerror(errno)))")
        }
    }

    /// Copies a real file's content in, as a new edit (creating the entry if needed). Once this
    /// returns, the copy and the index that names it are on the disk, through its cache, and not
    /// before: only then may the caller delete the file.
    ///
    /// As in a move, the content is sealed under a temporary name first, so a crash leaves what
    /// the check at unlock removes, or at worst a duplicate in recovered (see `rename`). If a
    /// step fails, Shrug or the file's group locks, or a program saves the file meanwhile, this
    /// throws, and what `path` had here is still there.
    ///
    /// Returns what the file was when it was copied, for the caller to compare before deleting it.
    func importFile(from url: URL, to path: String) throws -> FileStamp {
        guard let cls = Store.fileClass(path), isInKnownGroup(path) else { throw ShrugError("Not in a Shrug folder") }
        if let why = obstacle(path) { throw ShrugError(why) }
        let before = rawEntry(path)
        let folder = cls == .local ? paths.localStore : paths.objectStore
        let temporary = folder.appendingPathComponent(".tmp-\(UUID().uuidString)")
        let replaced = folder.appendingPathComponent(".tmp-\(UUID().uuidString)")
        defer { for url in [temporary, replaced] { unlink(url.path) } }
        let key = try contentKey(path, local: cls == .local)
        let (size, exec, stamp) = try sealCopy(of: url, to: temporary, key: key, local: cls == .local)
        moveStep?(.copied)

        let l = fileLock(path)
        l.lock()
        defer { l.unlock() }
        // Once Shrug has locked no entry is known, and a copy that is here would look like none.
        let previous = try lock.withLock {
            guard !closed else { throw ShrugError("Shrug locked before the file was saved") }
            return entries[path]
        }
        let changedHere = ShrugError("\(GroupPath.shown(path)) changed in ~/Shrug while \(paths.contract(url)) was being copied, so nothing was replaced")
        guard previous?.gen == before?.gen else { throw changedHere }
        guard FileStamp(url) == stamp else { throw changedWhileCopying(url) }
        let replacing = previous.map { $0.kind == .file && hasLocalCopy(path, $0) } ?? false
        if replacing {
            guard willChange(path) else { throw ShrugError("Shrug locked before the file was saved") }
        }
        var e = newFile(path, mode: exec ? 0o700 : previous?.mode ?? 0o600)
        e.size = size
        let place = backingURL(path, e)
        guard !replacing || link(place.path, replaced.path) == 0, Darwin.rename(temporary.path, place.path) == 0 else {
            throw ShrugError("Can't rename a local copy: \(String(cString: strerror(errno)))")
        }
        moveStep?(.placed)
        do {
            try putOnDisk(folder, throughCache: false)
            try commit(flush: true) {
                // Its group is still unlocked, and not another one made under the same name.
                guard try contentKey(path, local: cls == .local) == key else { throw changedHere }
                if let why = obstacle(path) { throw ShrugError(why) }
                return [(path, e)]
            }
        } catch {
            if replacing { Darwin.rename(replaced.path, place.path) } else { unlink(place.path) }
            throw error
        }
        moveStep?(.saved)
        return stamp
    }

    /// Which file is at a path (through a link, the one it leads to), and when it last changed:
    /// another after every save, whether a program writes into the file or replaces it.
    struct FileStamp: Equatable {
        private let fields: [Int]

        init(_ st: stat) {
            fields = [Int(st.st_dev), Int(truncatingIfNeeded: st.st_ino), Int(st.st_size), st.st_mtimespec.tv_sec,
                      st.st_mtimespec.tv_nsec, st.st_ctimespec.tv_sec, st.st_ctimespec.tv_nsec]
        }

        init?(_ url: URL) {
            var st = stat()
            guard stat(url.path, &st) == 0 else { return nil }
            self.init(st)
        }
    }

    private func changedWhileCopying(_ url: URL) -> ShrugError {
        ShrugError("\(paths.contract(url)) changed while Shrug was copying it, so it was left as it was")
    }

    /// Seals a copy of a real file's content into a new file at `temporary` (`local`: as local/
    /// keeps it), and puts it on the disk, through its cache. The copy is checked against the
    /// file, read once more. Returns the content's size, whether the file is executable, and what
    /// the file was before it was read.
    private func sealCopy(of url: URL, to temporary: URL, key: SymmetricKey, local: Bool) throws
        -> (size: Int64, exec: Bool, stamp: FileStamp) {
        let unreadable = ShrugError("Can't read \(paths.contract(url))")
        var st = stat()
        guard stat(url.path, &st) == 0, st.st_mode & S_IFMT == S_IFREG,
              let input = FileHandle(forReadingAtPath: url.path), fstat(input.fileDescriptor, &st) == 0 else { throw unreadable }
        defer { try? input.close() }
        func next() throws -> Data {
            // What each read leaves behind goes at once: a large file would fill the memory.
            do { return try autoreleasepool { try input.read(upToCount: 1 << 20) ?? Data() } } catch { throw unreadable }
        }
        let prefix = local ? Data() : ObjectFormat.blankPrefix()
        guard FileManager.default.createFile(atPath: temporary.path, contents: prefix,
                                             attributes: [.posixPermissions: 0o600]) else {
            throw ShrugError("Cannot create a file in ~/.shrug")
        }
        let copy = try EncryptedFile(url: temporary, master: key, writable: true, base: Int64(prefix.count))
        while case let chunk = try next(), !chunk.isEmpty { try copy.write(offset: copy.size, data: chunk) }

        guard (try? input.seek(toOffset: 0)) != nil else { throw unreadable }
        var same: Int64 = 0
        while case let chunk = try next(), !chunk.isEmpty {
            guard try copy.read(offset: same, count: chunk.count) == chunk else { throw changedWhileCopying(url) }
            same += Int64(chunk.count)
        }
        guard same == copy.size else { throw changedWhileCopying(url) }
        try putOnDisk(temporary, throughCache: true)
        return (copy.size, st.st_mode & 0o100 != 0, FileStamp(st))
    }
}

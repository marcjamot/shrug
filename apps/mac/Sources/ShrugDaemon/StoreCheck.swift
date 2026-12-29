import CryptoKit
import Darwin
import Foundation
import ShrugCore

/// The check at every unlock: what the index says is on this Mac, against what the store
/// holds. It runs once, on the entries just read, before the store puts them in place.
///
/// It looks at each entry whose content should be here (its size comes from there, as the
/// index may be a write behind after a crash), and lists store/objects and store/local. Only
/// names are compared, so an unlock where everything matches opens no file and writes nothing.
///
/// - Shrug's own files are known by their names alone: 32 lowercase hex characters (content),
///   or ".tmp-" and a UUID (a file being written). Anything else there is left alone. In
///   ~/.shrug, only what writing the index leaves halfway is Shrug's to remove.
/// - An entry whose content is missing is corrected: a local/ or synced/ one goes (the bucket
///   brings synced/ back), a remote/ one no longer counts as on this Mac, or goes if the bucket
///   never had it or it had an edit waiting (the bucket brings its version back). So is one whose
///   content is too short to hold anything, as its size alone shows (see `isCut`); that cut file
///   is removed with the leftovers.
/// - Temporary files are removed. So is a second name for the file an entry's content is in:
///   what a move leaves when it stops halfway (see `Store.rename`). Both without being opened.
/// - Content at a name the index knows but that has no copy here (deleted, moved, a remote/
///   file not on this Mac) is removed without being opened too, as long as no entry was missing
///   its content. When one was, the index may have lost a change that put content at such a
///   name, so that content is opened instead, like content the index never knew.
/// - Content the index never knew is opened, which means its first chunk decrypts with its key
///   (the vault key in store/objects, this Mac's in store/local). If it opens and isn't empty
///   it is kept, otherwise removed: a crash that lost a record can't cost the content.
/// - Kept content in store/objects whose sealed header opens under its own name, for a path
///   the index doesn't know, comes back at that path as an ordinary edit waiting to upload,
///   with the header's times. The next pass uploads it if the bucket has that path at an older
///   or the same edit, or not at all; if another Mac edited it since, that edit replaces this
///   one. Any other kept content comes back under a made-up name: content from store/objects
///   in synced/recovered/<this Mac> <date>/, moved to that name's key, to upload as a new file;
///   content from store/local in local/recovered/<date>/, where it stays as it is.
///
/// Renames happen during the check; the store then writes the index whole, and only then
/// removes what the check found left over (`Store.settle`). A crash before the index is
/// written leaves renamed content unknown again, and the next check places it again, once.
///
/// Groups: names are compared for every group's entries alike, but content can only be opened
/// with keys that are here, and at unlock those are the default group's. So while this Mac
/// knows other groups, content the index never knew that those keys don't open is left where
/// it is (`unopened`): it may be a locked group's. When a group unlocks, what its keys open
/// comes back in that group the same way (`place`, from `Store.openGroup`), under
/// <group>/synced/recovered and <group>/local/recovered when its name is lost.
struct StoreCheck {
    let paths: ShrugPaths
    let keys: VaultKeys
    let localKey: SymmetricKey
    /// For folder names: when, and on which Mac.
    let now: Date
    let macName: String

    /// What the check found, and what it changed.
    struct Report {
        var read = IndexRead.whole
        /// What went wrong reading the index, for the log, and damaged journal records skipped.
        var problem: String?
        var skipped = 0
        /// Entries whose content was missing: dropped, or no longer counted as on this Mac.
        var corrected = 0
        /// Files back at the path their sealed header names.
        var restored = 0
        /// Files back under a made-up name, and the folders they are in.
        var recoveredSynced = 0
        var recoveredLocal = 0
        var syncedFolder: String?
        var localFolder: String?
        /// Files to remove once the index is saved.
        var leftovers: [URL] = []
        /// Content the index doesn't know that didn't open, kept for a group to look at.
        var unopened: [URL] = []
        var unopenedLocal: [URL] = []

        /// Whether any entry changed, so the index must be written whole.
        var changed: Bool { corrected + restored + recoveredSynced + recoveredLocal > 0 }

        /// Whether the index may hold less than it did: the check changed it, or reading it lost
        /// more than the last change before a crash. Links then wait for a pass before anything
        /// is done with them.
        var mayHaveLost: Bool {
            switch read {
            case .whole, .earlierJournal: return changed
            case .journalCut: return changed || skipped > 0
            case .indexMissing: return changed || problem != nil
            case .journalUnusable, .indexDamaged: return true
            }
        }

        func removeLeftovers() {
            for url in leftovers { unlink(url.path) }
        }

        /// For the log: counts only, never a name. Nil when there was nothing to say.
        var logLine: String? {
            var found = problem.map { [$0] } ?? []
            if found.isEmpty && read == .indexMissing && changed { found.append("index.enc was missing; the list of files was rebuilt") }
            if corrected > 0 { found.append("\(Report.count(corrected, "entry")) whose content was missing corrected") }
            if restored > 0 { found.append("\(Report.count(restored, "file")) back at the path their header names") }
            if recoveredSynced + recoveredLocal > 0 {
                found.append("\(Report.count(recoveredSynced, "file")) recovered in synced/ and \(recoveredLocal) in local/")
            }
            if !leftovers.isEmpty { found.append("\(Report.count(leftovers.count, "leftover")) removed from the store") }
            return found.isEmpty ? nil : "checked this Mac's files: " + found.joined(separator: "; ")
        }

        /// What to tell you, once: nil when nothing was found. `mount` is ~/Shrug as you know it.
        func notice(in mount: String, lostLocalLinks: Int) -> String? {
            guard changed || read == .indexDamaged || read == .indexMissing && problem != nil else { return nil }
            var says = [read == .indexDamaged || read == .indexMissing
                ? "This Mac's list of files in \(mount) was damaged or missing, so Shrug rebuilt it from what is on this Mac."
                : "This Mac's list of files in \(mount) didn't match the files kept here, so Shrug repaired it."]
            var folders: [String] = []
            if recoveredLocal > 0, let localFolder {
                folders.append("\(Report.count(recoveredLocal, "file")) in \(mount)/\(GroupPath.shown(localFolder))")
            }
            if recoveredSynced > 0, let syncedFolder {
                folders.append("\(Report.count(recoveredSynced, "file")) in \(mount)/\(GroupPath.shown(syncedFolder))")
            }
            if !folders.isEmpty {
                says.append("Files whose names couldn't be found again are kept under made-up names: "
                            + folders.joined(separator: ", and ") + ".")
            }
            if lostLocalLinks == 1 {
                says.append("A link to a file in local/ whose name was lost will show an empty file; its content is likely in local/recovered.")
            } else if lostLocalLinks > 1 {
                says.append("\(lostLocalLinks) links to files in local/ whose names were lost will show empty files; their content is likely in local/recovered.")
            }
            says.append("Files in synced/ and remote/ come back from the storage.")
            return says.joined(separator: " ")
        }

        /// "1 file", "2 files".
        static func count(_ n: Int, _ thing: String) -> String {
            n == 1 ? "1 \(thing)" : "\(n) " + (thing.hasSuffix("y") ? thing.dropLast() + "ies" : thing + "s")
        }
    }

    /// Checks `entries`, as `loaded` read them, and corrects them. With `keepUnopened` (this
    /// Mac knows other groups), content that doesn't open is kept for them instead of removed.
    func run(_ entries: inout [String: Entry], _ loaded: LoadedIndex, keepUnopened: Bool = false) -> Report {
        var report = Report(read: loaded.read, problem: loaded.problem, skipped: loaded.skipped)
        var expected: Set<String> = []
        var expectedLocal: Set<String> = []
        var missing: [String] = []
        // The files behind those names, to know another name for one of them.
        var expectedFiles: Set<ino_t> = []
        for (path, e) in entries where e.kind == .file && (Store.fileClass(path) != .remote || e.cached) {
            let local = Store.fileClass(path) == .local
            let name = local ? e.blob ?? "missing" : objectName(path)
            let url = (local ? paths.localStore : paths.objectStore).appendingPathComponent(name)
            let base = local ? 0 : ObjectFormat.contentOffset
            var st = stat()
            guard stat(url.path, &st) == 0 else {
                missing.append(path)
                continue
            }
            if local { expectedLocal.insert(name) } else { expected.insert(name) }
            // A cut copy is a leftover now, so the listing below passes it by.
            if StoreCheck.isCut(length: Int64(st.st_size), base: base) {
                missing.append(path)
                report.leftovers.append(url)
                continue
            }
            // Two files in one, as a crash in a move onto another file leaves them: each gets its own again.
            if !expectedFiles.insert(st.st_ino).inserted {
                let copy = url.deletingLastPathComponent().appendingPathComponent(".tmp-\(UUID().uuidString)")
                if (try? FileManager.default.copyItem(at: url, to: copy)) != nil, rename(copy.path, url.path) == 0,
                   stat(url.path, &st) == 0 { expectedFiles.insert(st.st_ino) }
            }
            entries[path]?.size = EncFormat.plainSize(encryptedSize: Int64(st.st_size) - base)
        }
        for path in missing {
            // One with an edit waiting goes too: its size and times were the edit's, lost with it.
            if Store.fileClass(path) == .remote, let e = entries[path], e.version != nil, !e.dirty {
                entries[path]?.cached = false
                entries[path]?.changedAt = nil
            } else {
                entries[path] = nil
            }
            report.corrected += 1
        }

        // Content at a name the index knows is only removed unopened when nothing was missing.
        let openKnown = !missing.isEmpty
        var opening: [URL] = []
        var known: Set<String>?
        for name in names(in: paths.objectStore) where !expected.contains(name) {
            let url = paths.objectStore.appendingPathComponent(name)
            if StoreCheck.isTemporary(name) {
                report.leftovers.append(url)
                continue
            }
            guard StoreCheck.isContent(name), let file = regularFile(url) else { continue }
            if expectedFiles.contains(file) {
                report.leftovers.append(url)
                continue
            }
            if !openKnown {
                known = known ?? knownObjectNames(entries, loaded)
                if known?.contains(name) == true {
                    report.leftovers.append(url)
                    continue
                }
            }
            opening.append(url)
        }
        var openingLocal: [URL] = []
        for name in names(in: paths.localStore) where !expectedLocal.contains(name) {
            let url = paths.localStore.appendingPathComponent(name)
            if StoreCheck.isTemporary(name) {
                report.leftovers.append(url)
                continue
            }
            guard StoreCheck.isContent(name), let file = regularFile(url) else { continue }
            if expectedFiles.contains(file) || !openKnown && loaded.journalBlobs.contains(name) {
                report.leftovers.append(url)
                continue
            }
            openingLocal.append(url)
        }
        for name in names(in: paths.state) where StoreCheck.isIndexTemporary(name) {
            report.leftovers.append(paths.state.appendingPathComponent(name))
        }

        guard !opening.isEmpty || !openingLocal.isEmpty else { return report }
        var placing = Placing(entries: entries)
        place(opening, openingLocal, &placing, &report, shared: keys.master, local: localKey, group: nil,
              keepUnopened: keepUnopened)
        entries = placing.entries
        return report
    }

    /// Gives content the index doesn't know a path among `place`'s entries, if `shared` opens
    /// it (content in store/objects) or `local` does (content in store/local): the keys of
    /// `group`, nil being the default group. Content that doesn't open is a leftover to
    /// remove, or with `keepUnopened` is listed in the report and left where it is.
    func place(_ opening: [URL], _ openingLocal: [URL], _ place: inout Placing, _ report: inout Report,
               shared: SymmetricKey, local: SymmetricKey, group: String?, keepUnopened: Bool) {
        let inGroup = group.map { $0 + "/" } ?? ""
        for url in opening.sorted(by: { $0.path < $1.path }) {
            guard let size = StoreCheck.contentSize(url, key: shared, base: ObjectFormat.contentOffset) else {
                if keepUnopened { report.unopened.append(url) } else { report.leftovers.append(url) }
                continue
            }
            let name = url.lastPathComponent
            if let h = try? ObjectFormat.readHeader(of: url, keys: keys, objectKey: "f/" + name), h.kind == .file,
               let cls = Store.fileClass(h.path), cls != .local, GroupPath.group(of: h.path) == group,
               keys.objectKey(h.path) == "f/" + name, place.isFree(h.path) {
                var e = Entry(kind: .file, at: h.editedAt)
                e.mtime = h.mtime
                e.mode = h.mode
                e.size = size
                e.dirty = true
                e.cached = cls == .remote
                e.gen = 1
                place.add(h.path, e)
                report.restored += 1
                continue
            }
            let folder = report.syncedFolder ?? place.folder("\(inGroup)synced/recovered/\(StoreCheck.safe(macName)) \(day)")
            report.syncedFolder = folder
            var path: String
            repeat {
                path = folder + "/" + ShrugCrypto.randomHex(4)
            } while !place.isFree(path) || FileManager.default.fileExists(atPath: objectURL(path).path)
            // Left where it is if it can't move: the next check looks at it again.
            guard Darwin.rename(url.path, objectURL(path).path) == 0 else { continue }
            var e = Entry(kind: .file, at: now)
            e.size = size
            e.dirty = true
            e.cached = true
            e.gen = 1
            place.add(path, e)
            report.recoveredSynced += 1
        }
        for url in openingLocal.sorted(by: { $0.path < $1.path }) {
            guard let size = StoreCheck.contentSize(url, key: local, base: 0) else {
                if keepUnopened { report.unopenedLocal.append(url) } else { report.leftovers.append(url) }
                continue
            }
            let folder = report.localFolder ?? place.folder("\(inGroup)local/recovered/\(day)")
            report.localFolder = folder
            // From its own name, so a check that runs again names it the same.
            let base = folder + "/" + url.lastPathComponent.prefix(8)
            var path = base
            var n = 2
            while !place.isFree(path) {
                path = "\(base) \(n)"
                n += 1
            }
            var e = Entry(kind: .file, at: now)
            e.size = size
            e.blob = url.lastPathComponent
            e.gen = 1
            place.add(path, e)
            report.recoveredLocal += 1
        }
    }

    /// The entries, while content is given paths among them.
    struct Placing {
        var entries: [String: Entry]
        /// Every folder that exists because of what's in it.
        var folders: Set<String> = []

        init(entries: [String: Entry]) {
            self.entries = entries
            for (path, e) in entries where e.kind != .deleted { addFolders(above: path) }
        }

        /// Whether a new file can go at `path`: a plain path no entry has, that is no folder,
        /// with no file above it.
        func isFree(_ path: String) -> Bool {
            let parts = path.split(separator: "/", omittingEmptySubsequences: false)
            guard Store.fileClass(path) != nil, !GroupPath.isFolder(path),
                  parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }),
                  entries[path] == nil, !folders.contains(path) else { return false }
            return !hasFile(above: path)
        }

        /// `base`, or the first of "base 2", "base 3"… with no file at it or above it.
        func folder(_ base: String) -> String {
            var folder = base
            var n = 2
            while entries[folder]?.kind == .file || hasFile(above: folder) {
                folder = "\(base) \(n)"
                n += 1
            }
            return folder
        }

        mutating func add(_ path: String, _ e: Entry) {
            entries[path] = e
            addFolders(above: path)
        }

        private func hasFile(above path: String) -> Bool {
            var p = Substring(path)
            while let slash = p.lastIndex(of: "/") {
                p = p[..<slash]
                if entries[String(p)]?.kind == .file { return true }
            }
            return false
        }

        private mutating func addFolders(above path: String) {
            var p = Substring(path)
            while let slash = p.lastIndex(of: "/") {
                p = p[..<slash]
                guard folders.insert(String(p)).inserted else { return }
            }
        }
    }

    /// Today, as folder names give it.
    private var day: String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyy-MM-dd"
        return f.string(from: now)
    }

    /// A Mac's name as one part of a path.
    static func safe(_ name: String) -> String {
        let clean = name.replacingOccurrences(of: "/", with: "-").trimmingCharacters(in: .whitespacesAndNewlines)
        return clean.isEmpty || clean.hasPrefix(".") ? "Mac" : clean
    }

    // MARK: - Names

    /// A synced/ or remote/ file's content in store/objects: its bucket key without "f/".
    func objectName(_ path: String) -> String { String(keys.objectKey(path).dropFirst(2)) }

    private func objectURL(_ path: String) -> URL { paths.objectStore.appendingPathComponent(objectName(path)) }

    /// The names in store/objects of every synced/ or remote/ path the index knew at some point.
    private func knownObjectNames(_ entries: [String: Entry], _ loaded: LoadedIndex) -> Set<String> {
        var names: Set<String> = []
        for path in loaded.journalPaths.union(entries.keys) where Store.fileClass(path) != .local {
            names.insert(objectName(path))
        }
        return names
    }

    /// Content: exactly 32 lowercase hex characters.
    static func isContent(_ name: String) -> Bool {
        name.utf8.count == 32 && name.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    /// A file being written in the store: ".tmp-" and a UUID.
    static func isTemporary(_ name: String) -> Bool {
        name.hasPrefix(".tmp-") && UUID(uuidString: String(name.dropFirst(5))) != nil
    }

    /// What writing index.enc or index.journal leaves if it stops halfway (see JSONFile.writeAtomically).
    static func isIndexTemporary(_ name: String) -> Bool {
        ["index.enc", "index.journal"].contains { file in
            let head = "." + file + "."
            return name.hasPrefix(head) && name.hasSuffix(".tmp") && name.count > head.count + 4
                && UUID(uuidString: String(name.dropFirst(head.count).dropLast(4))) != nil
        }
    }

    private func names(in dir: URL) -> [String] {
        (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
    }

    /// The file at `url`, if it's a plain file.
    private func regularFile(_ url: URL) -> ino_t? {
        var st = stat()
        return lstat(url.path, &st) == 0 && st.st_mode & S_IFMT == S_IFREG ? st.st_ino : nil
    }

    /// Whether a copy of `length` bytes, its content starting at `base`, is too short to hold
    /// anything: shorter than what comes before its content, or with content shorter than a
    /// content header. Shrug never leaves a copy like that; a cut write does. Exactly `base`
    /// bytes is an empty file.
    static func isCut(length: Int64, base: Int64) -> Bool {
        let content = length - base
        return content < 0 || content > 0 && content < Int64(EncFormat.headerSize)
    }

    /// The plain size of content that opens with `key` and isn't empty: its first chunk
    /// decrypts. Nil otherwise.
    static func contentSize(_ url: URL, key: SymmetricKey, base: Int64) -> Int64? {
        guard let file = try? EncryptedFile(url: url, master: key, writable: false, base: base), file.size > 0,
              (try? file.read(offset: 0, count: 1)) != nil
        else { return nil }
        return file.size
    }
}

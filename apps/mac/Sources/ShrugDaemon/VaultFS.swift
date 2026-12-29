import CryptoKit
import Darwin
import Foundation
import ShrugCore
import ShrugNFS

/// The virtual folder mounted at ~/Shrug. The top level holds the groups: default/, and one
/// folder for every other group, which only `shrug group` makes or deletes. Each group holds
/// exactly local/, synced/ and remote/; nothing else can be created there. While Shrug is
/// locked only default/ is listed, the three folders look empty, and opening anything inside
/// asks Touch ID to unlock. Nothing decrypted is ever written to disk.
///
/// While Shrug is unlocked and a group is locked, the group's folders list their files, with
/// sizes and times, and that is all. Reading a file asks how much to open: that file, to read, or
/// the group (see Asking). Changing anything in the group asks to unlock the group.
///
/// Paths here are as the store keeps them (see GroupPath): the default group's start with one
/// of the three folders, and "default" itself stands for that group's own folder.
final class VaultFS: NFSFileSystem {
    unowned let engine: Engine
    private let lock = NSLock()
    private var byPath: [String: UInt64] = [:]
    private var byID: [UInt64: String] = [:]
    private var nextID: UInt64 = 100
    private let uid = getuid()
    private let gid = getgid()
    private let started = Date()
    /// ~/Shrug as you'd type it, for Touch ID prompts.
    private let shownMount: String
    let caseInsensitive = false
    /// The most a bucket takes in one object (5 TiB), less room for what encryption adds.
    static let maxFileSize: UInt64 = 1 << 42
    var maxFileSize: UInt64 { VaultFS.maxFileSize }
    /// Kept free on this Mac's disk: a write that would leave less is refused, so nothing a
    /// program does in ~/Shrug can fill the disk.
    var reserve: UInt64 = 1 << 29

    static let neverIndex = ".metadata_never_index"
    static let fixed: [String: UInt64] = ["": 1, "local": 2, "synced": 3, "remote": 4, neverIndex: 5,
                                          GroupPath.defaultName: 6]

    init(engine: Engine) {
        self.engine = engine
        shownMount = engine.paths.contract(engine.paths.mount)
        reset()
    }

    var rootID: UInt64 { 1 }

    /// Forgets every name below the three folders (on lock), so none stays in memory.
    func reset() {
        lock.lock()
        defer { lock.unlock() }
        byPath = [:]
        byID = [:]
        for (p, id) in VaultFS.fixed {
            byPath[p] = id
            byID[id] = p
        }
    }

    // MARK: - Paths and ids

    private func path(_ id: UInt64) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return byID[id]
    }

    private func id(for path: String) -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        if let id = byPath[path] { return id }
        let id = nextID
        nextID += 1
        byPath[path] = id
        byID[id] = path
        return id
    }

    /// Forgets a path's id; with `folder`, those of everything that was in it too.
    private func forget(_ path: String, folder: Bool) {
        lock.lock()
        defer { lock.unlock() }
        if let id = byPath.removeValue(forKey: path) { byID[id] = nil }
        guard folder else { return }
        for (p, id) in byPath where p.hasPrefix(path + "/") {
            byPath[p] = nil
            byID[id] = nil
        }
    }

    /// Ids follow a path to its new name; with `folder`, so does everything in it.
    private func moved(_ from: String, _ to: String, folder: Bool) {
        lock.lock()
        defer { lock.unlock() }
        if let old = byPath[to] { byID[old] = nil; byPath[to] = nil }
        guard folder else {
            if let id = byPath.removeValue(forKey: from) {
                byPath[to] = id
                byID[id] = to
            }
            return
        }
        for (p, id) in byPath where p == from || p.hasPrefix(from + "/") {
            let np = to + p.dropFirst(from.count)
            byPath[p] = nil
            byPath[np] = id
            byID[id] = np
        }
    }

    /// A name in a folder. The default group's three folders have no group in front of them.
    private static func join(_ dir: String, _ name: String) -> String {
        dir.isEmpty || dir == GroupPath.defaultName ? name : dir + "/" + name
    }

    /// The folder a path is in.
    private static func parent(_ path: String) -> String {
        FileClass(rawValue: path) != nil ? GroupPath.defaultName : Store.parent(path)
    }

    /// A group's own folder: "default", or any other single name at the top.
    static func isGroupFolder(_ path: String) -> Bool {
        !path.isEmpty && path != neverIndex && !path.contains("/") && FileClass(rawValue: path) == nil
    }

    /// A folder that is always there and can't be changed: the top, a group's, and its three.
    private static func isFixedFolder(_ path: String) -> Bool {
        path.isEmpty || isGroupFolder(path) || GroupPath.isFolder(path)
    }

    /// What is always there and isn't a file of yours: those folders, and the marker at the top.
    private static func isFixed(_ path: String) -> Bool { path == neverIndex || isFixedFolder(path) }

    /// Whether the group a fixed folder belongs to is there: always while locked, when only
    /// unlocking could tell.
    private func groupExists(_ path: String) -> Bool {
        guard let group = GroupPath.group(of: path), let store = engine.store else { return true }
        return store.hasGroup(group)
    }

    /// Names the system looks up on its own (Finder, Spotlight, AppleDouble files): never worth a prompt.
    static func quiet(_ name: String) -> Bool {
        name.hasPrefix("._") || [".DS_Store", ".localized", "Icon\r", ".hidden", ".Spotlight-V100", ".Trashes",
                                 ".fseventsd", neverIndex, ".metadata_never_index_unless_rootfs", ".TemporaryItems",
                                 ".VolumeIcon.icns", ".git", ".svn", ".hg"].contains(name)
    }

    // MARK: - Attributes

    private func nfsTime(_ date: Date, epoch: UInt64 = 0) -> NFSTime {
        let t = date.timeIntervalSince1970
        let total = UInt64(max(0, (t - floor(t)) * 1_000_000_000)) + epoch
        return NFSTime(sec: UInt32(truncatingIfNeeded: Int(t) + Int(total / 1_000_000_000)),
                       nsec: UInt32(total % 1_000_000_000))
    }

    private func dirAttr(_ id: UInt64, mode: UInt32, mtime: Date? = nil) -> NFSAttr {
        let t = nfsTime(mtime ?? started, epoch: engine.epoch)
        return NFSAttr(type: .directory, mode: mode, nlink: 2, uid: uid, gid: gid, size: 4096, used: 4096,
                       fileid: id, atime: t, mtime: t, ctime: t)
    }

    func getattr(_ id: UInt64) -> Result<NFSAttr, NFSStat> {
        guard let path = path(id) else { return .failure(.stale) }
        if path.isEmpty { return .success(dirAttr(id, mode: 0o500)) }
        if path == VaultFS.neverIndex {
            let t = nfsTime(started)
            return .success(NFSAttr(type: .regular, mode: 0o400, nlink: 1, uid: uid, gid: gid, size: 0, used: 0,
                                    fileid: id, atime: t, mtime: t, ctime: t))
        }
        if VaultFS.isGroupFolder(path) {
            return groupExists(path) ? .success(dirAttr(id, mode: 0o500)) : .failure(.stale)
        }
        if GroupPath.isFolder(path) {
            guard groupExists(path) else { return .failure(.stale) }
            return .success(dirAttr(id, mode: 0o700, mtime: engine.store?.folderTime(path)))
        }
        guard let store = engine.store else { return .failure(.stale) }
        if let e = store.entry(path), e.kind == .file {
            let t = nfsTime(e.mtime, epoch: engine.epoch(of: path))
            return .success(NFSAttr(type: .regular, mode: UInt32(e.mode & 0o700), nlink: 1, uid: uid, gid: gid,
                                    size: UInt64(e.size), used: UInt64(e.size), fileid: id, atime: t, mtime: t, ctime: t))
        }
        if store.isDirectory(path) { return .success(dirAttr(id, mode: 0o700, mtime: store.folderTime(path))) }
        return .failure(.stale)
    }

    func parent(_ id: UInt64) -> UInt64 {
        guard let p = path(id), !p.isEmpty else { return rootID }
        return self.id(for: VaultFS.parent(p))
    }

    /// `path` as it shows in ~/Shrug, for prompts.
    private func shown(_ path: String) -> String { shownMount + "/" + GroupPath.shown(path) }

    /// The store, unlocking first (with a Touch ID prompt) if needed. `action` finishes
    /// "a program wants to …", like "open". Opens the default group only: whether the path is a file
    /// of a locked group, and which, shows once Shrug is unlocked.
    private func openStore(_ action: String, _ path: String) -> Store? {
        if let s = engine.store { return s }
        guard engine.asking.unlockShrug(action, shown(path)) else { return nil }
        return engine.store
    }

    /// Whether anything about `path` may change: at once in the default group and in a group
    /// that is unlocked; in a locked group, after asking to unlock it.
    private func unlocked(_ store: Store, _ action: String, _ path: String) -> Bool {
        guard let group = GroupPath.group(of: path), !store.isOpen(group) else { return true }
        return engine.asking.change(action, shown(path), group: group)
    }

    func lookup(_ dir: UInt64, _ name: String) -> Result<UInt64, NFSStat> {
        guard let dirPath = path(dir) else { return .failure(.stale) }
        if dirPath.isEmpty { return lookupGroup(name) }
        if dirPath == VaultFS.neverIndex { return .failure(.notdir) }
        let child = VaultFS.join(dirPath, name)
        if VaultFS.isGroupFolder(dirPath) {
            guard FileClass(rawValue: name) != nil, groupExists(dirPath) else { return .failure(.noent) }
            return .success(id(for: child))
        }
        if engine.store == nil && VaultFS.quiet(name) { return .failure(.noent) }
        guard let store = openStore("open", child) else { return .failure(.acces) }
        return store.exists(child) ? .success(id(for: child)) : .failure(.noent)
    }

    /// A name at the top of ~/Shrug: default, or another group.
    private func lookupGroup(_ name: String) -> Result<UInt64, NFSStat> {
        if name == VaultFS.neverIndex || name == GroupPath.defaultName, let id = VaultFS.fixed[name] { return .success(id) }
        guard GroupPath.isValidName(name) else { return .failure(.noent) }
        if let store = engine.store { return store.hasGroup(name) ? .success(id(for: name)) : .failure(.noent) }
        // Locked. A group with a Touch ID copy on this Mac is known by that, without a prompt:
        // the prompt comes for what is inside it.
        if engine.groupTouch(name)?.isEnrolled == true { return .success(id(for: name)) }
        // Any other name: only unlocking can tell whether it is a group.
        guard let store = openStore("open", name) else { return .failure(.acces) }
        return store.hasGroup(name) ? .success(id(for: name)) : .failure(.noent)
    }

    func readdir(_ dir: UInt64) -> Result<[NFSDirEntry], NFSStat> {
        guard let dirPath = path(dir) else { return .failure(.stale) }
        if dirPath.isEmpty {
            // The other groups' names are only known while Shrug is unlocked.
            let groups = (engine.store?.groupNames ?? []).sorted()
            return .success([NFSDirEntry(name: VaultFS.neverIndex, id: 5), NFSDirEntry(name: GroupPath.defaultName, id: 6)]
                + groups.map { NFSDirEntry(name: $0, id: id(for: $0)) })
        }
        if VaultFS.isGroupFolder(dirPath) {
            guard groupExists(dirPath) else { return .failure(.stale) }
            return .success(GroupPath.folders.map { NFSDirEntry(name: $0, id: id(for: VaultFS.join(dirPath, $0))) })
        }
        guard let store = engine.store else {
            return GroupPath.isFolder(dirPath) ? .success([]) : .failure(.stale)
        }
        guard store.isDirectory(dirPath) else { return .failure(.notdir) }
        return .success(store.children(dirPath).map { NFSDirEntry(name: $0, id: id(for: VaultFS.join(dirPath, $0))) })
    }

    // MARK: - Contents

    private func file(_ id: UInt64, _ action: String) -> Result<(Store, String, Entry), NFSStat> {
        guard let path = path(id) else { return .failure(.stale) }
        if VaultFS.isFixed(path) { return .failure(.isdir) }
        guard let store = openStore(action, path) else { return .failure(.acces) }
        guard let e = store.entry(path) else { return .failure(.stale) }
        guard e.kind == .file else { return .failure(.isdir) }
        return .success((store, path, e))
    }

    func read(_ id: UInt64, offset: UInt64, count: UInt32, _ ctx: NFSContext) -> Result<(Data, Bool), NFSStat> {
        if path(id) == VaultFS.neverIndex { return .success((Data(), true)) }
        let target: (Store, String, Entry)
        switch file(id, "read") {
        case .failure(let e): return .failure(e)
        case .success(let t): target = t
        }
        let (store, path, e) = target
        guard let permit = self.permit(store, path) ?? engine.asking.read(path) else { return .failure(.acces) }
        // Previews and indexing would quietly download everything you browse past.
        if Store.fileClass(path) == .remote, !e.cached,
           engine.isPreviewer(reading: path, ifUnsure: !store.isOpen(GroupPath.group(of: path))) {
            return .failure(.acces)
        }
        let result = content(store, path, e, offset: offset, count: count, permit)
        // It locked meanwhile, and the lock wins. What this read kept of a remote/ file may have
        // come after the lock dropped the rest.
        guard engine.store === store, self.permit(store, path) != nil else {
            engine.replicator.forget()
            return .failure(.acces)
        }
        return result
    }

    /// How a file may be read now, without asking. Nil: its group is locked, and so is the file.
    private func permit(_ store: Store, _ path: String) -> Permit? {
        store.isOpen(GroupPath.group(of: path)) ? .group : engine.access.key(path, for: nil, use: .read)
    }

    /// Part of a file's content, read the way `permit` says.
    func content(_ store: Store, _ path: String, _ e: Entry, offset: UInt64, count: UInt32,
                 _ permit: Permit) -> Result<(Data, Bool), NFSStat> {
        do {
            var only: FileKey?
            if case .file(let key) = permit {
                guard key != nil || e.size == 0 else { throw StaleFileKey() } // no longer empty
                guard let key else { return .success((Data(), true)) }
                only = key
            }
            if Store.fileClass(path) == .remote && !e.cached {
                return try engine.replicator.readRemote(path, offset: Int64(offset), count: Int(count), only: only)
            }
            let l = store.fileLock(path)
            l.lock()
            defer { l.unlock() }
            let f = try only.map { try store.open(path, key: $0) } ?? store.open(path, writable: false)
            let data = try f.read(offset: Int64(offset), count: Int(count))
            return .success((data, Int64(offset) + Int64(data.count) >= f.size))
        } catch is StaleFileKey {
            engine.access.changed(path)
            return .failure(.acces)
        } catch is GroupLocked {
            return .failure(.acces) // its group locked meanwhile
        } catch {
            engine.log("read failed: \(error)")
            return .failure(.io)
        }
    }

    /// Whether this Mac's disk can take `bytes` more and keep its reserve.
    private func hasRoom(for bytes: UInt64) -> Bool {
        var s = statfs()
        guard statfs(engine.paths.state.path, &s) == 0 else { return true }
        return UInt64(s.f_bavail) * UInt64(s.f_bsize) >= bytes + reserve
    }

    private func needsFetch(_ store: Store, _ path: String) -> Bool {
        guard Store.fileClass(path) == .remote, let e = store.entry(path) else { return false }
        return e.kind == .file && !e.cached
    }

    /// A remote/ file must be on this Mac before it can change. Its content can go away again
    /// until the caller holds the file's lock (see `lockLocal`).
    private func ensureLocal(_ store: Store, _ path: String) -> NFSStat? {
        guard needsFetch(store, path) else { return nil }
        do {
            try engine.replicator.fetchWhole(path)
            return nil
        } catch {
            engine.log("fetch failed: \(error)")
            return .io
        }
    }

    /// Takes the file's lock with its content on this Mac, for the caller to change and unlock.
    /// Until the lock is held, an upload that finishes or another Mac's newer version takes a
    /// remote/ file's content away: then it's fetched again, a few times at most.
    private func lockLocal(_ store: Store, _ path: String) -> Result<NSLock, NFSStat> {
        let l = store.fileLock(path)
        for _ in 0..<5 {
            if let failure = ensureLocal(store, path) { return .failure(failure) }
            l.lock()
            if !needsFetch(store, path) { return .success(l) }
            l.unlock()
        }
        engine.log("fetch failed: the file kept changing")
        return .failure(.io)
    }

    func write(_ id: UInt64, offset: UInt64, data: Data, _ ctx: NFSContext) -> Result<Void, NFSStat> {
        let target: (Store, String, Entry)
        switch file(id, "change") {
        case .failure(let e): return .failure(e)
        case .success(let t): target = t
        }
        let (store, path, _) = target
        guard unlocked(store, "change", path) else { return .failure(.acces) }
        let l: NSLock
        switch lockLocal(store, path) {
        case .failure(let e): return .failure(e)
        case .success(let held): l = held
        }
        defer { l.unlock() }
        do {
            let f = try store.open(path, writable: true)
            let end = offset + UInt64(data.count)
            if end > UInt64(f.size), !hasRoom(for: end - UInt64(f.size)) { return .failure(.nospc) }
            // Shrug locked after the file opened: writing now would leave an edit that never uploads.
            guard store.willChange(path) else { return .failure(.acces) }
            try f.write(offset: Int64(offset), data: data)
            store.didWrite(path, size: f.size)
            engine.localChange()
            return .success(())
        } catch is GroupLocked {
            return .failure(.acces)
        } catch {
            engine.log("write failed: \(error)")
            return .failure(.io)
        }
    }

    /// A program asked for what it wrote to be on the disk (fsync, or closing the file).
    func commit(_ id: UInt64, _ ctx: NFSContext) -> Result<Void, NFSStat> {
        guard let path = path(id) else { return .failure(.stale) }
        if VaultFS.isFixed(path) { return .success(()) }
        // Locking saved everything, and never asks to unlock for this.
        guard let store = engine.store else { return .failure(.stale) }
        do {
            try store.sync(path)
            return .success(())
        } catch {
            engine.log("sync failed: \(error)")
            return .failure(.io)
        }
    }

    // MARK: - Structure

    /// A folder inside one of a group's three, ready for changes: in a locked group, only
    /// once it's unlocked.
    private func folder(_ dir: UInt64) -> Result<(Store, String), NFSStat> {
        guard let dirPath = path(dir) else { return .failure(.stale) }
        if dirPath.isEmpty || dirPath == VaultFS.neverIndex || VaultFS.isGroupFolder(dirPath) { return .failure(.acces) }
        guard let store = openStore("save in", dirPath) else { return .failure(.acces) }
        guard store.isDirectory(dirPath) else { return .failure(.notdir) }
        guard unlocked(store, "save in", dirPath) else { return .failure(.acces) }
        return .success((store, dirPath))
    }

    func create(_ dir: UInt64, _ name: String, mode: UInt32?, exclusive: Bool, _ ctx: NFSContext) -> Result<UInt64, NFSStat> {
        switch folder(dir) {
        case .failure(let e): return .failure(e)
        case .success(let (store, dirPath)):
            let child = VaultFS.join(dirPath, name)
            if store.isDirectory(child) { return .failure(.isdir) }
            if store.entry(child) != nil {
                return exclusive ? .failure(.exist) : .success(id(for: child))
            }
            do {
                try store.createFile(child, mode: UInt16((mode ?? 0o600) & 0o777))
            } catch {
                engine.log("create failed: \(error)")
                return .failure(.io)
            }
            engine.localChange()
            return .success(id(for: child))
        }
    }

    func mkdir(_ dir: UInt64, _ name: String, mode: UInt32?, _ ctx: NFSContext) -> Result<UInt64, NFSStat> {
        switch folder(dir) {
        case .failure(let e): return .failure(e)
        case .success(let (store, dirPath)):
            let child = VaultFS.join(dirPath, name)
            if store.exists(child) { return .failure(.exist) }
            store.mkdir(child)
            engine.localChange()
            return .success(id(for: child))
        }
    }

    func remove(_ dir: UInt64, _ name: String, _ ctx: NFSContext) -> Result<Void, NFSStat> {
        switch folder(dir) {
        case .failure(let e): return .failure(e)
        case .success(let (store, dirPath)):
            let child = VaultFS.join(dirPath, name)
            guard let e = store.entry(child) else { return store.isDirectory(child) ? .failure(.isdir) : .failure(.noent) }
            guard e.kind == .file else { return .failure(.isdir) }
            store.remove(child)
            forget(child, folder: false)
            engine.localChange()
            return .success(())
        }
    }

    func rmdir(_ dir: UInt64, _ name: String, _ ctx: NFSContext) -> Result<Void, NFSStat> {
        switch folder(dir) {
        case .failure(let e): return .failure(e)
        case .success(let (store, dirPath)):
            let child = VaultFS.join(dirPath, name)
            guard store.isDirectory(child) else { return .failure(store.exists(child) ? .notdir : .noent) }
            // A folder holding only Finder's own files counts as empty.
            let names = store.children(child)
            guard names.allSatisfy(Store.isScratch) else { return .failure(.notempty) }
            for n in names { store.remove(VaultFS.join(child, n)) }
            store.remove(child)
            forget(child, folder: true)
            engine.localChange()
            return .success(())
        }
    }

    func rename(_ fromDir: UInt64, _ fromName: String, _ toDir: UInt64, _ toName: String, _ ctx: NFSContext) -> Result<Void, NFSStat> {
        guard case .success(let (store, fromPath)) = folder(fromDir) else { return .failure(.acces) }
        guard case .success(let (_, toPath)) = folder(toDir) else { return .failure(.acces) }
        let from = VaultFS.join(fromPath, fromName)
        let to = VaultFS.join(toPath, toName)
        guard store.exists(from) else { return .failure(.noent) }
        if to == from || to.hasPrefix(from + "/") { return .failure(.inval) }
        let folder = store.isDirectory(from)
        if store.isDirectory(to) && !store.children(to).isEmpty { return .failure(.notempty) }
        if folder != store.isDirectory(to) && store.exists(to) {
            return .failure(store.isDirectory(to) ? .isdir : .notdir)
        }
        guard store.canRename(from, to) else { return .failure(.xdev) }
        // Into or out of local/, or to another group, each file is sealed again beside its old
        // copy until the move is done.
        if Store.sealing(from) != Store.sealing(to) {
            let bytes = store.tree(from).filter { $0.1.kind == .file && !$0.1.unsaved }.reduce(Int64(0)) {
                $0 + ObjectFormat.contentOffset + EncFormat.encryptedSize(plainSize: $1.1.size)
            }
            guard hasRoom(for: UInt64(bytes)) else { return .failure(.nospc) }
        }
        // Moving a remote/ file means uploading it again, or sealing it for local/, so its
        // content has to be here.
        if Store.fileClass(from) == .remote {
            for (p, e) in store.tree(from) where e.kind == .file && !e.cached {
                if let failure = ensureLocal(store, p) { return .failure(failure) }
            }
        }
        do {
            try store.rename(from, to)
        } catch is GroupLocked {
            return .failure(.acces)
        } catch {
            engine.log("rename failed: \(error)")
            return .failure(.io)
        }
        moved(from, to, folder: folder)
        engine.renamed(from, to)
        engine.localChange()
        return .success(())
    }

    func setattr(_ id: UInt64, _ attrs: NFSSetAttrs, _ ctx: NFSContext) -> Result<Void, NFSStat> {
        guard let path = path(id) else { return .failure(.stale) }
        if VaultFS.isFixed(path) {
            return attrs.size == nil && attrs.mode == nil ? .success(()) : .failure(.acces)
        }
        guard let store = openStore("change", path) else { return .failure(.acces) }
        guard store.exists(path) else { return .failure(.stale) }
        guard unlocked(store, "change", path) else { return .failure(.acces) }
        if let size = attrs.size {
            guard store.entry(path)?.kind == .file else { return .failure(.isdir) }
            let l: NSLock
            switch lockLocal(store, path) {
            case .failure(let e): return .failure(e)
            case .success(let held): l = held
            }
            defer { l.unlock() }
            do {
                let f = try store.open(path, writable: true)
                if f.size != Int64(size) {
                    if size > UInt64(f.size), !hasRoom(for: size - UInt64(f.size)) { return .failure(.nospc) }
                    guard store.willChange(path) else { return .failure(.acces) }
                    try f.truncate(to: Int64(size))
                    store.didWrite(path, size: f.size)
                    engine.localChange()
                }
            } catch is GroupLocked {
                return .failure(.acces)
            } catch {
                engine.log("truncate failed: \(error)")
                return .failure(.io)
            }
        }
        let mode = attrs.mode.map { UInt16($0 & 0o777) }
        let mtime: Date?
        switch attrs.mtime {
        case .unchanged: mtime = nil
        case .serverTime: mtime = engine.clock.nowMs
        case .client(let t): mtime = Date(timeIntervalSince1970: Double(t.sec) + Double(t.nsec) / 1e9).ms
        }
        guard mode != nil || mtime != nil else { return .success(()) }
        var change = store.setDetails(path, mode: mode, mtime: mtime)
        if change == .needsContent {
            // New details go up with the file, so its content has to be here.
            if let failure = ensureLocal(store, path) { return .failure(failure) }
            change = store.setDetails(path, mode: mode, mtime: mtime)
        }
        switch change {
        case .same, .kept: return .success(())
        case .edited:
            engine.localChange()
            return .success(())
        case .needsContent: return .failure(.io) // its copy went away again
        case .refused: return .failure(.acces)
        }
    }

    func fsstat() -> NFSFSStat {
        var s = statfs()
        guard statfs(engine.paths.state.path, &s) == 0 else {
            return NFSFSStat(totalBytes: 0, freeBytes: 0, totalFiles: 0, freeFiles: 0)
        }
        let bs = UInt64(s.f_bsize)
        let free = UInt64(s.f_bavail) * bs
        return NFSFSStat(totalBytes: UInt64(s.f_blocks) * bs, freeBytes: free > reserve ? free - reserve : 0,
                         totalFiles: UInt64(s.f_files), freeFiles: UInt64(s.f_ffree))
    }
}

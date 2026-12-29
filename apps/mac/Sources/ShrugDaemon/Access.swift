import CryptoKit
import Foundation
import ShrugCore

/// One file of a locked group that the owner opened by itself, to read.
struct Grant {
    enum Who: Equatable { case everyone, terminal(Caller.Terminal) }

    let id: Int
    let who: Who
    /// The terminal as the owner knows it: "Terminal (ttys003)".
    let place: String?
    /// As the store keeps it: "prod/synced/kube/config".
    let path: String
    /// Approved for signing with an SSH key: doesn't let the file be read.
    let signOnly: Bool
    /// Nil: until it's locked.
    let until: Date?

    func covers(_ caller: Caller?, _ use: AccessUse) -> Bool {
        if signOnly, !use.isSigning { return false }
        switch who {
        case .everyone: return true
        case .terminal(let terminal):
            // A forwarded request comes from another computer, whoever hands it over here.
            if case .sign(_, _, forwarded: true) = use { return false }
            return caller?.terminal == terminal
        }
    }
}

enum AccessUse {
    case read
    /// To read it into a command's environment, where other programs can see it too.
    case run
    case sign(user: String?, server: String?, forwarded: Bool)
}

/// How a file may be read: the usual way (its group is unlocked), or with its own key while the
/// group stays locked. `.file(nil)`: it was empty when it was opened, so it has no key.
enum Permit { case group, file(FileKey?) }

/// A permit, and whether what gave it still stands: since then nothing that covers the file was locked
/// or taken back, and no approval ran out (but see `Asking.approval`). Asked last, right before a program gets anything.
struct Approval {
    let permit: Permit
    let stands: () -> Bool
}

/// The files of locked groups that are open by themselves, with the one key each needs, and
/// which programs got one. All of it is in memory only. A group's own key is never kept here.
final class Access {
    /// How long "Open briefly" lasts.
    static let brief = TimeInterval(ReceiptInfo.briefSeconds)
    /// The most receipts kept; older ones are only counted.
    static let maxReceipts = 50

    unowned let engine: Engine
    /// Tests stand in for it.
    var isRunning = Caller.isRunning

    /// Guards the state below. Nothing is called while it's held, so it can be taken under any other lock.
    private let lock = NSLock()
    private var grants: [Grant] = []
    private var keys: [String: FileKey] = [:]
    /// The latest last.
    private var receipts: [ReceiptInfo] = []
    private var forgottenReceipts = 0
    private var lastID = 0
    private var _locks = 0

    init(engine: Engine) { self.engine = engine }

    /// How often the owner has locked something. Read when an approval is received, and given back
    /// when it takes effect, so that a lock in between wins.
    var locks: Int {
        lock.lock()
        defer { lock.unlock() }
        return _locks
    }

    // MARK: - Opening

    /// Nil: nothing the owner approved covers it.
    func key(_ path: String, for caller: Caller?, use: AccessUse) -> Permit? {
        expire()
        lock.lock()
        defer { lock.unlock() }
        return grants.contains { $0.path == path && $0.covers(caller, use) } ? .file(keys[path]) : nil
    }

    /// When what covers it runs out by itself. Nil: it doesn't, or nothing does.
    func end(_ path: String, for caller: Caller?, use: AccessUse) -> Date? {
        lock.lock()
        defer { lock.unlock() }
        let ends = grants.filter { $0.path == path && $0.covers(caller, use) }.map(\.until)
        return ends.contains(nil) ? nil : ends.compactMap { $0 }.max()
    }

    /// Whether every program can read the file until it's locked.
    func isUnlocked(_ path: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return grants.contains { $0.path == path && $0.who == .everyone && $0.until == nil }
    }

    /// The key of the file's content as it is now, from its group's key. Nil if the file is empty.
    /// For a remote/ file that isn't on this Mac this asks the storage.
    func derive(_ path: String, group key: SymmetricKey) throws -> FileKey? {
        guard let s = engine.session() else { throw ShrugError("Shrug is locked") }
        let groupKeys = GroupKeys(key: key, localKey: s.store.localKey)
        let l = s.store.fileLock(path)
        l.lock()
        defer { l.unlock() }
        let (e, place) = try s.store.content(path)
        let master = place.isLocalOnly ? groupKeys.local : groupKeys.shared
        let fileID: Data?
        if s.store.hasLocalCopy(path, e) {
            fileID = try EncryptedFile(url: place.url, master: master, writable: false, base: place.base).contentFileID
        } else {
            fileID = e.size == 0 ? nil : try engine.replicator.remoteFileID(s, path, e)
        }
        return fileID.map { FileKey(master: master, fileID: $0) }
    }

    /// `place` is how to name the terminal, for a grant to one. `stamp` is `locks` from when the approval was received: LockedMeanwhile if the owner has
    /// locked anything since.
    func add(_ who: Grant.Who, _ path: String, key: FileKey?, signOnly: Bool, until: Date?, place: String? = nil,
             stamp: Int) throws {
        lock.lock()
        guard _locks == stamp else {
            lock.unlock()
            throw LockedMeanwhile(what: Engine.shown(GroupPath.shown(path)))
        }
        grants.removeAll { $0.path == path && $0.who == who && $0.signOnly == signOnly }
        lastID += 1
        grants.append(Grant(id: lastID, who: who, place: place, path: path, signOnly: signOnly, until: until))
        keys[path] = key
        lock.unlock()
        guard let until else { return }
        DispatchQueue.global().asyncAfter(deadline: .now() + until.timeIntervalSince(engine.clock.now())) { [weak engine] in
            engine?.access.expire()
        }
    }

    // MARK: - Locking

    /// Shrug locks. Called with `engine.lock` held, so no unlock can come between Shrug locking
    /// and this; `Engine.lockNow` drops what macOS and the replicator keep.
    func lockAll() {
        defer { engine.agent.locked { _ in true } }
        lock.lock()
        defer { lock.unlock() }
        _locks += 1
        grants = []
        keys = [:]
        receipts = []
        forgottenReceipts = 0
    }

    /// Whether any file of the group was open by itself.
    @discardableResult
    func lock(group: String) -> Bool {
        defer { engine.agent.locked { GroupPath.group(of: $0) == group } }
        return !remove(ownerLocked: true) { GroupPath.group(of: $0.path) == group }.isEmpty
    }

    /// Whether the file was open.
    @discardableResult
    func lock(path: String) -> Bool {
        defer { engine.agent.locked { $0 == path } }
        return !remove(ownerLocked: true) { $0.path == path }.isEmpty
    }

    /// Ends one entry of the list, and returns the path it was for.
    func revoke(_ id: Int) -> String? {
        let path = remove(ownerLocked: true) { $0.id == id }.first?.path
        if let path { engine.agent.locked { $0 == path } }
        return path
    }

    /// Ends what was open for a few seconds or for a terminal, once that is over.
    func expire() {
        lock.lock()
        let limited = grants.filter { $0.until != nil || $0.who != .everyone }
        lock.unlock()
        guard !limited.isEmpty else { return }
        let now = engine.clock.now()
        let over = limited.filter {
            if let until = $0.until, until <= now { return true }
            guard case .terminal(let terminal) = $0.who else { return false }
            return !isRunning(terminal.leader, terminal.leaderStarted)
        }.map(\.id)
        if !over.isEmpty { remove { over.contains($0.id) } }
    }

    /// The file's content was replaced, so the key kept for it no longer opens it: only its
    /// group's key could make a new one. `what` happened to the file, in words.
    func changed(_ path: String, _ what: String = "changed on another Mac") {
        guard !remove(where: { $0.path == path }).isEmpty,
              engine.store?.isOpen(GroupPath.group(of: path)) == false else { return }
        engine.event("\(Engine.shown(GroupPath.shown(path))) \(what) and locked again",
                     log: "a file that was open by itself \(what) and locked again")
    }

    /// Takes grants out and, with a file's last one, its key. Then drops what others keep of the
    /// file, in this order: a read that got past the grant before it went is looked at again
    /// afterwards (see `VaultFS.read`).
    @discardableResult
    private func remove(ownerLocked: Bool = false, where isOver: (Grant) -> Bool) -> [Grant] {
        lock.lock()
        if ownerLocked { _locks += 1 }
        let removed = grants.filter(isOver)
        grants.removeAll(where: isOver)
        let closed = Set(removed.map(\.path)).subtracting(grants.map(\.path))
        for path in closed { keys[path] = nil }
        // Only what every program could read is in the kernel's cache.
        let wereOpenToAll = Set(removed.filter { $0.who == .everyone }.map(\.path))
        let noLongerOpenToAll = wereOpenToAll.subtracting(grants.filter { $0.who == .everyone }.map(\.path))
        lock.unlock()
        if !closed.isEmpty { engine.replicator.forget() }
        for path in noLongerOpenToAll { engine.dropCachedContents(of: path) }
        if !removed.isEmpty { engine.changed() }
        return removed
    }

    // MARK: - Status

    /// What is open, oldest first. Files of an unlocked group aren't listed: all of it is open.
    func open(hiding openGroups: Set<String>) -> [OpenInfo] {
        lock.lock()
        defer { lock.unlock() }
        return grants.filter { !openGroups.contains(GroupPath.group(of: $0.path) ?? "") }.map {
            var who: String?
            if case .terminal(let terminal) = $0.who { who = $0.place ?? terminal.name }
            return OpenInfo(id: $0.id, path: Engine.shown(GroupPath.shown($0.path)), who: who, signing: $0.signOnly,
                            until: $0.until)
        }
    }

    /// Notes that a program got a file. Nil `caller`: through ~/Shrug, which doesn't say who.
    /// `asker` is the program as the owner was told about it. The same again counts on one line.
    func record(_ path: String, for caller: Caller?, shownAs asker: String? = nil, how: ReceiptInfo.How) {
        let program = caller.map { caller in
            (asker ?? caller.chain[0].name) + (caller.place.map { ", in \($0)" } ?? "")
        } ?? "a program, through ~/Shrug"
        var receipt = ReceiptInfo(at: engine.clock.now(), program: program, path: Engine.shown(GroupPath.shown(path)), how: how)
        // Held, so that nothing is noted after Shrug locked and forgot them all.
        engine.lock.lock()
        defer { engine.lock.unlock() }
        guard engine.isUnlocked else { return }
        lock.lock()
        if let same = receipts.firstIndex(where: { $0.program == program && $0.path == receipt.path && $0.how == how }) {
            receipt.count += receipts.remove(at: same).count
        }
        receipts.append(receipt)
        if receipts.count > Access.maxReceipts {
            receipts.removeFirst()
            forgottenReceipts += 1
        }
        lock.unlock()
        engine.changed()
    }

    /// What programs got since Shrug unlocked, the latest last, and how many more there were before those.
    func received() -> (list: [ReceiptInfo], more: Int) {
        lock.lock()
        defer { lock.unlock() }
        return (receipts, forgottenReceipts)
    }
}

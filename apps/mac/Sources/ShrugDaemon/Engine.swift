import AppKit
import CryptoKit
import Foundation
import LocalAuthentication
import ShrugCore
import ShrugNFS

/// Everything this Mac keeps about itself, sealed with the local key in ~/.shrug/state.enc.
struct LocalState: Codable {
    var deviceID: String
    var deviceName: String
    var storage: StorageConfig
    var credentials: Credentials?
    /// The profile this Mac follows, and its links as last seen.
    var profile: String?
    var links: [Link] = []
    var profileEditedAt: Date?
    /// The bucket version of the profile those links came from, or were uploaded as.
    var profileVersion: String?
    var profileDirty = false
    var profileGen = 0
    /// Links Shrug placed on this Mac (path -> target), so it only ever removes its own.
    var recorded: [String: String] = [:]
    /// Link paths you agreed to on this Mac (`shrug add`, or answering `shrug use`). A link
    /// another Mac added is only placed once you have. Nil in state saved before this existed:
    /// the links Shrug had placed (`recorded`) count as agreed to.
    var approved: Set<String>?
    /// Link paths you removed on this Mac (`shrug remove`, or deleting the link). They stay in
    /// the profile for your other Macs, and wait here, without a notice, until you agree to them
    /// again. Nil in state saved before this existed.
    var removed: Set<String>?
    /// Things worth telling you about, like a link waiting for you to choose.
    var notices: [String] = []
    var profileNames: [String] = []
    var macs: [String] = []
    /// Set after the first complete pass. Until then this Mac doesn't know what the bucket
    /// holds, so it must not touch links: a file here could look new and overwrite the real one.
    var everSynced = false
    /// Networks where this Mac stays unlocked when the screen locks (`shrug trust`). Never
    /// uploaded: each Mac decides for itself. Nil in state saved before this existed.
    var trusted: [TrustedNetwork]?
    /// The groups in the vault besides the default one, as the bucket last had them. Nil in
    /// state saved before there were groups.
    var groups: [KnownGroup]?
    /// The files in the `ssh` folders and their public keys (see Agent). Nil in state saved
    /// before there was an SSH agent.
    var sshKeys: [SSHKeyRecord]?
}

/// A group this Mac knows: its record, and the bucket version that came from.
struct KnownGroup: Codable, Equatable {
    var record: GroupRecord
    var version: String
    /// Set when the group was deleted on another Mac while this one still had files in it:
    /// the bucket version of the record that says so. The group stays here until they're moved out.
    var deletedVersion: String?
}

/// A network you trust on this Mac, known by its router.
struct TrustedNetwork: Codable, Equatable {
    var name: String
    /// The router's hardware address (see NetworkWatch).
    var router: String
    var addedAt: Date
}

/// What a pass over the bucket needs, valid until the next lock.
struct Session {
    let store: Store
    let storage: ObjectStorage
    let keys: VaultKeys
    let generation: Int
}

/// Unlocking needs the Shrug password: Touch ID can't unlock now (no copy of the keys it may
/// use, or you chose the password). `group`: it's that group the password has to unlock.
public struct PasswordNeeded: Error, CustomStringConvertible {
    public var group: String?
    public init(group: String? = nil) { self.group = group }
    public var description: String { "Password needed" }
}

/// A lock came after this unlock was received and before it took effect, so Shrug stays locked
/// (see `Engine.opened`). The same for a group, or for one file of it.
struct LockedMeanwhile: Error, CustomStringConvertible {
    var what = "Shrug"
    var description: String { "\(what) was locked again before it finished unlocking" }
}

/// Owns the lock state and the rules around it.
///
/// Locked: no keys (only the public halves of SSH keys, see Agent), no bucket credentials and
/// no file names in memory, and no contact with the storage. Shrug locks when the screen locks,
/// the Mac sleeps or you switch to another user. While locked, a program that needs a file
/// makes Shrug ask to unlock (a fingerprint, or the Shrug password where Touch ID can't
/// unlock), unless you're away from the screen: behind the lock screen, or with another user at
/// it, nobody could answer, so the program is refused without asking. The Mac's password never
/// unlocks.
///
/// The one exception: on a network you trust (`shrug trust`), a screen lock doesn't lock
/// Shrug. It stays unlocked until the Mac leaves that network, sleeps, or you switch users.
///
/// ~/ShrugDisk follows the lock: attached on unlock, ejected on lock (see WorkDisk). Since it
/// can't ask to unlock when a program needs it, Shrug asks once when you're back at the screen
/// if you left with files on it (see `lockNow`).
///
/// Unlocking opens the default group only. Every other group stays locked, its names visible
/// and its contents not, until you unlock it. When a program needs a file in a locked group you
/// choose how much opens: that file, for a moment or until it's locked again (see Access), or the
/// whole group (see Asking). A group locks whenever Shrug does, and stays unlocked wherever
/// Shrug does (see Groups.swift).
public final class Engine {
    public let paths: ShrugPaths
    let clock: Clock
    let touchID: TouchIDKeyStore
    let chip: ChipSeal
    let screen: ScreenWatch
    let network: NetworkWatch

    /// Guards the state below. Never held while waiting for Touch ID or the network.
    let lock = NSRecursiveLock()
    /// One Touch ID prompt at a time.
    let promptLock = NSLock()
    /// One unlock at a time between finding Shrug locked and unlocking it (see `opened`), so two
    /// never open the files at once. Taken after `promptLock`, before `lock`; locking never waits for it.
    let openLock = NSLock()
    let reconcileLock = NSLock()
    /// Guards `tagKey`, and making it.
    let tagLock = NSLock()

    private var _unlocked = false
    private var _keys: VaultKeys?
    private var _localKey: SymmetricKey?
    private var _store: Store?
    private var _state: LocalState?
    private var _storage: ObjectStorage?
    /// Moves on at every lock, and when an unlock takes effect. The last lock or unlock received
    /// is the state Shrug ends in: an unlock gives up if this moved on since it was received and
    /// Shrug is still locked, which only a lock since then leaves it (see `opened`).
    private var generation = 0
    /// Added to the times programs see, which makes the kernel drop what it kept: every file's and
    /// folder's (`globalEpoch`), or one file's, by its stored path. Both are taken from one
    /// counter, so a file never gets back a time it had before.
    private var lastEpoch: UInt64 = 0
    private var globalEpoch: UInt64 = 0
    private var fileEpochs: [String: UInt64] = [:]
    var lastEventText: String?
    private var previewers: [String: (Bool, Date)] = [:]
    private var passDue: Date?
    private var reconcileDue = false
    /// What the screen showed at the last look while unlocked (see `checkScreen`).
    private var lastScreen: ScreenState?
    /// The trusted network keeping Shrug unlocked while the screen is locked (see `screenLocked`).
    private var heldBy: String?
    /// Whether to ask to unlock when you're back at the screen (see `lockNow`).
    private var reopen = Reopen.no
    /// Notices from while Shrug was locked, told once it unlocks (see `notifyWhenUnlocked`).
    private var untold: [String] = []
    /// Names each group's Touch ID copy (see `groupTag`). Not a key to anything.
    var tagKey: SymmetricKey?
    var mounted = false

    var fs: VaultFS!
    var replicator: Replicator!
    var disk: WorkDisk!
    var asking: Asking!
    var access: Access!
    var agent: Agent!
    var nfs: NFSServer?
    var ipc: IPCServer?
    var timer: DispatchSourceTimer?
    var ticks = 0
    var observers: [(NotificationCenter, NSObjectProtocol)] = []
    let logHandle: FileHandle?

    /// Called on any state change; the menu bar redraws from `status()`.
    public var onChange: (() -> Void)?

    /// Asks for the Shrug password when a program needs ~/Shrug and Touch ID can't unlock
    /// (you chose the password, no fingerprint in reach, no copy of the keys Touch ID may
    /// use). Gets what the program wants, and the group it needs if that isn't the default one;
    /// calls `answer` once, off the main thread, with the password or nil. That unlocks, or throws
    /// why it didn't. Once `isOver`, nothing does: the question closes. The menu bar app shows a
    /// dialog; without it, access is refused quietly. Not asked while you're away from the screen
    /// (see `Asking`).
    public var askPassword: ((_ why: String, _ group: String?, _ isOver: @escaping () -> Bool,
                              _ answer: @escaping (_ password: String?) throws -> Void) -> Void)?

    /// Stops the app, as a signal does, when `shrug quit` asks: called on the socket's thread once
    /// the answer is sent.
    public var onQuit: (() -> Void)?

    /// Shows the question when a program wants a file of a locked group. The menu bar app has a
    /// window for it; without one, the narrowest answer is asked for with Touch ID (see `Asking`).
    public var prompter: AccessPrompter?

    /// Which programs have a file open; tests stand in for it.
    var holders: (String) -> [String] = ProcessFinder.holders(of:)
    /// How long a read waits for that.
    var holdersTimeout: TimeInterval = 1
    private let holdersQueue = DispatchQueue(label: "shrug.holders")

    /// Opening at login, through macOS; tests stand in for it.
    var loginItem = LoginItem.system

    /// Opens the storage at every unlock; tests stand in for it.
    var makeStorage = Storage.make

    /// Seconds between passes over the bucket while unlocked (SHRUG_SYNC_SECONDS).
    let syncInterval: Int
    /// Quiet time after a change before it uploads, so one save is one upload (SHRUG_DEBOUNCE_SECONDS).
    let debounce: TimeInterval
    /// A Mac that wakes without a lock screen counts as yours again after this long.
    let wakeGrace: TimeInterval = 3

    public init(paths: ShrugPaths, clock: Clock = .system, touchID: TouchIDKeyStore? = nil, chip: ChipSeal? = nil,
                screen: ScreenWatch = .system, network: NetworkWatch = .system, disk: DiskImage? = nil) {
        self.paths = paths
        self.clock = clock
        self.touchID = touchID ?? TouchIDStore(url: paths.touchIDFile)
        self.chip = chip ?? SecureEnclaveSeal()
        self.screen = screen
        self.network = network
        let env = ProcessInfo.processInfo.environment
        syncInterval = max(1, Int(env["SHRUG_SYNC_SECONDS"].flatMap(Double.init) ?? 60))
        debounce = env["SHRUG_DEBOUNCE_SECONDS"].flatMap(Double.init) ?? 3
        try? FileManager.default.createDirectory(at: paths.state, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        chmod(paths.state.path, 0o700)
        if !FileManager.default.fileExists(atPath: paths.logFile.path) {
            FileManager.default.createFile(atPath: paths.logFile.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        logHandle = try? FileHandle(forWritingTo: paths.logFile)
        _ = try? logHandle?.seekToEnd()
        fs = VaultFS(engine: self)
        replicator = Replicator(engine: self)
        asking = Asking(engine: self)
        access = Access(engine: self)
        agent = Agent(engine: self)
        self.disk = WorkDisk(engine: self, image: disk ?? SparseDisk(paths: paths, log: { [weak self] in self?.log($0) }))
    }

    // MARK: - Lifecycle

    public func start() throws {
        let ipc = IPCServer(socket: paths.socket, engine: self)
        // The socket comes first: taking it means no other Shrug runs here, so what the last
        // run left of the disk can go. That's done before any request is handled (those that
        // come meanwhile wait), so an unlock arriving now attaches the disk after the reset,
        // never before it to be ejected.
        try ipc.start(beforeAccepting: { disk.reset() })
        self.ipc = ipc

        let server = NFSServer(fs: fs)
        server.log = { [weak self] in self?.log($0) }
        try server.start()
        nfs = server
        agent.start()
        do {
            try server.whileMounting { try Mounter.mount(port: server.port, at: paths.mount) }
            mounted = true
            log("mounted (port \(server.port))")
        } catch {
            log("\(error)")
            lastEventText = "\(error)"
        }

        let distributed = DistributedNotificationCenter.default()
        observers.append((distributed, distributed.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil,
                                                               queue: nil) { [weak self] _ in
            self?.screenLocked()
        }))
        observers.append((distributed, distributed.addObserver(forName: .init("com.apple.screenIsUnlocked"), object: nil,
                                                               queue: nil) { [weak self] _ in
            self?.screenUnlocked()
        }))
        let workspace = NSWorkspace.shared.notificationCenter
        observers.append((workspace, workspace.addObserver(forName: NSWorkspace.willSleepNotification, object: nil,
                                                           queue: nil) { [weak self] _ in
            self?.lockNow("Mac went to sleep", away: .asleep)
        }))
        observers.append((workspace, workspace.addObserver(forName: NSWorkspace.didWakeNotification, object: nil,
                                                           queue: nil) { [weak self] _ in
            self?.woke()
        }))
        observers.append((workspace, workspace.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification,
                                                           object: nil, queue: nil) { [weak self] _ in
            self?.lockNow("switched to another user", away: .atScreen)
        }))

        // The slack lets macOS wake for this together with other timers, which saves battery.
        let t = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "shrug.timer"))
        t.schedule(deadline: .now() + 1, repeating: 1, leeway: .milliseconds(250))
        t.setEventHandler { [weak self] in self?.tick() }
        t.resume()
        timer = t
        log("started")
    }

    /// Undoes what `start` got to, and no more: also on an engine whose start failed halfway,
    /// and a second time. Without the socket nothing was started, and the folder and the disk
    /// may be another running Shrug's ("Shrug is already running"): they're left alone. Called
    /// on the main thread, never while `start` runs (see ShrugApp/main.swift).
    public func stop() {
        guard let ipc else { return }
        lockNow("Shrug quit")
        agent.stop()
        timer?.cancel()
        timer = nil
        if mounted { Mounter.unmount(paths.mount) }
        mounted = false
        Mounter.seal(paths.mount)
        nfs?.stop()
        nfs = nil
        ipc.stop()
        self.ipc = nil
        for (center, o) in observers { center.removeObserver(o) }
        observers = []
        log("stopped")
    }

    /// The log never names files: it's on disk in the clear.
    func log(_ message: String) {
        let line = "\(ISO8601.format(Date())) \(message)\n"
        logHandle?.write(Data(line.utf8))
        if ProcessInfo.processInfo.environment["SHRUG_LOG_STDERR"] != nil { FileHandle.standardError.write(Data(line.utf8)) }
    }

    func changed() {
        if let cb = onChange { DispatchQueue.main.async(execute: cb) }
    }

    /// Shown in status and the menu (memory only, so it may name files).
    func event(_ message: String, log line: String? = nil) {
        lock.lock()
        lastEventText = message
        lock.unlock()
        log(line ?? message)
        changed()
    }

    /// Something to tell you once. It stays in status and the menu until you've read it (see
    /// `readNotice`), or 20 newer ones push it out.
    func notify(_ note: String) {
        updateState { st in
            if !st.notices.contains(note) { st.notices = Array((st.notices + [note]).suffix(20)) }
        }
    }

    /// You've read this notice (chosen it in the menu): it goes for good. Found by its text under
    /// the state's lock, so a notice added meanwhile stays.
    public func readNotice(_ note: String) {
        updateState { $0.notices.removeAll { $0 == note } }
    }

    /// Removes every notice, and returns them, oldest first.
    func clearNotices() -> [String] {
        var cleared: [String] = []
        updateState {
            cleared = $0.notices
            $0.notices = []
        }
        return cleared
    }

    /// The same, for what is found while Shrug is still locked: notices are kept in the
    /// settings, which only an unlock opens. Told now if Shrug is unlocked, else at the next
    /// unlock, even if this one fails.
    func notifyWhenUnlocked(_ note: String) {
        lock.lock()
        if !untold.contains(note) { untold.append(note) }
        lock.unlock()
        tellUntold()
    }

    private func tellUntold() {
        lock.lock()
        let notes = _unlocked ? untold : []
        if _unlocked { untold = [] }
        lock.unlock()
        for note in notes { notify(note) }
    }

    // MARK: - State access

    var isUnlocked: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _unlocked
    }

    var store: Store? {
        lock.lock()
        defer { lock.unlock() }
        return _unlocked ? _store : nil
    }

    var epoch: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return globalEpoch
    }

    func epoch(of path: String) -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return max(globalEpoch, fileEpochs[path] ?? 0)
    }

    /// Makes the kernel drop the contents it kept, on the next open or read: a group locked.
    func dropCachedContents() {
        lock.lock()
        lastEpoch += 1
        globalEpoch = lastEpoch
        fileEpochs = [:]
        lock.unlock()
    }

    /// The same for one file. Locked, the lock has already done it for all of them, and no file's
    /// name may stay in memory.
    func dropCachedContents(of path: String) {
        lock.lock()
        if _unlocked {
            lastEpoch += 1
            fileEpochs[path] = lastEpoch
        }
        lock.unlock()
    }

    /// Shrug's own keys while unlocked: a group's Touch ID copy carries them too (see `enroll`).
    func ownKeys() -> (master: SymmetricKey, local: SymmetricKey)? {
        lock.lock()
        defer { lock.unlock() }
        guard _unlocked, let keys = _keys, let local = _localKey else { return nil }
        return (keys.master, local)
    }

    func session() -> Session? {
        lock.lock()
        defer { lock.unlock() }
        guard _unlocked, let store = _store, let storage = _storage, let keys = _keys else { return nil }
        return Session(store: store, storage: storage, keys: keys, generation: generation)
    }

    func isCurrent(_ s: Session) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return _unlocked && generation == s.generation
    }

    func stateCopy() -> LocalState? {
        lock.lock()
        defer { lock.unlock() }
        return _unlocked ? _state : nil
    }

    /// Changes the state and saves it before returning. The save happens under the lock, so
    /// what's on disk is always the newest state.
    func updateState(_ body: (inout LocalState) -> Void) {
        lock.lock()
        guard _unlocked, var s = _state, let key = _localKey else { return lock.unlock() }
        body(&s)
        _state = s
        do { try Engine.writeState(s, paths, key: key) } catch { log("saving state failed: \(error)") }
        lock.unlock()
        changed()
    }

    static func writeState(_ s: LocalState, _ paths: ShrugPaths, key: SymmetricKey) throws {
        try SealedFile.state.write(JSONFile.encode(s), paths, key: key)
    }

    static func readState(_ paths: ShrugPaths, key: SymmetricKey) throws -> LocalState {
        guard let plain = try SealedFile.state.read(paths, key: key) else { throw ShrugError(SealedFile.bothMissing) }
        return try JSONFile.decode(LocalState.self, from: plain)
    }

    // MARK: - Unlocking

    /// `requester` is the program that asked for it; nil: you did, in the menu.
    public func unlock(password: String?, for requester: Requester? = nil) throws {
        guard paths.isSetUp else { throw ShrugError("Not set up yet: run ./setup") }
        if isUnlocked { return }
        guard let password else {
            guard touchID.isEnrolled else { throw PasswordNeeded() }
            promptLock.lock()
            defer { promptLock.unlock() }
            if isUnlocked { return }
            return try asking.unlock(.shrug, "Shrug", for: requester) { asRequested, isOver in
                try unlockWithTouchID(reason: asRequested.isEmpty ? "unlock your vault" : "unlock Shrug" + asRequested, isOver: isOver)
            }
        }
        try unlock(password: password, received: currentGeneration)
    }

    /// `received` is `currentGeneration` from when the password was given (see `opened`).
    func unlock(password: String, received: Int) throws {
        if isUnlocked { return }
        let cache = KEKCache()
        let (master, local) = try openKeys(password: password, cache: cache)
        if !touchID.isEnrolled {
            do { try touchID.enroll(secret: master.rawData + local.rawData) } catch { log("Touch ID enroll: \(error)") }
        }
        try opened(master, local, received: received)
        // The password is here now: every group gets the copy a fingerprint opens. None unlocks.
        enrollGroups(password: password, cache: cache)
    }

    /// Taken when an unlock is received (see `opened`).
    var currentGeneration: Int {
        lock.lock()
        defer { lock.unlock() }
        return generation
    }

    /// Throws PasswordNeeded when only the Shrug password can unlock now. A copy that can never
    /// open again is removed, so the next password unlock makes a new one.
    /// `context` holds a fingerprint already given: then nothing is shown. `isOver` closes the
    /// prompt, and a fingerprint that comes after it opens nothing.
    func unlockWithTouchID(reason: String, timeout: TimeInterval = 60, context: LAContext? = nil,
                           isOver: () -> Bool = { false }) throws {
        let keys: Data
        do {
            keys = try context.map(touchID.unlock(authenticated:))
                ?? touchID.unlock(reason: reason, timeout: timeout, isOver: isOver)
        } catch TouchIDError.invalidated {
            touchID.remove()
            log("the Touch ID copy of the keys no longer opens (fingerprints changed?): the password makes a new one")
            throw PasswordNeeded()
        } catch TouchIDError.usePassword {
            throw PasswordNeeded()
        }
        // Received once the finger is accepted, not when the prompt went up.
        let received = currentGeneration
        // Asked after that is read: a lock from here on is seen by it.
        if isOver() { throw TouchIDError.cancelled }
        guard keys.count == 64 else {
            touchID.remove()
            throw PasswordNeeded()
        }
        try opened(SymmetricKey(data: keys.prefix(32)), SymmetricKey(data: keys.suffix(32)), received: received)
    }

    /// Everything an unlock does once the keys are known. This Mac's files are brought to the
    /// current format first; the vault follows in the first pass.
    ///
    /// The last lock or unlock received is the state Shrug ends in. `received` is the generation
    /// when this unlock was received: the password given, the finger accepted. If a lock came
    /// since, the unlock gives up, at the latest where it would take effect, with LockedMeanwhile:
    /// nothing of it stays in memory, and what it already put right on disk stays put right.
    func opened(_ master: SymmetricKey, _ local: SymmetricKey, received: Int) throws {
        openLock.lock()
        defer { openLock.unlock() }
        lock.lock()
        let (already, lockedSince) = (_unlocked, generation != received)
        lock.unlock()
        if already { return }
        if lockedSince { throw gaveUp() }
        let vault = VaultKeys(master: master)
        // Before the upgrade, which may be what reads them, so that you're told if their copy stood in.
        if try SealedFile.settings(paths, key: local)?.fromSecond == true {
            log("the settings didn't open; their copy did and replaced them")
            notifyWhenUnlocked(SealedFile.copyUsed)
        }
        try Migrations.upgradeLocal(paths, keys: vault, localKey: local, log: log)
        var state = try Engine.readState(paths, key: local)
        let store = try Store(paths: paths, keys: vault, localKey: local, clock: clock, macName: state.deviceName,
                              groups: Set((state.groups ?? []).map(\.record.name)))
        let lostLinks = store.repair.mayHaveLost ? Engine.afterRepair(&state, store) : 0
        // Saved before the repaired index: a crash between the two repeats the repair, which
        // finds the same, and never leaves a repaired index with links that could still go.
        if store.repair.mayHaveLost { try Engine.writeState(state, paths, key: local) }
        try store.settle()
        if let line = store.repair.logLine { log(line) }
        if let note = store.repair.notice(in: paths.contract(paths.mount), lostLocalLinks: lostLinks) { notifyWhenUnlocked(note) }
        let storage = try makeStorage(state.storage, state.credentials)
        let screenNow = screen.current()
        lock.lock()
        guard generation == received else {
            lock.unlock()
            store.close()
            throw gaveUp()
        }
        lastScreen = screenNow
        _keys = vault
        _localKey = local
        _state = state
        _store = store
        _storage = storage
        _unlocked = true
        generation += 1
        dropCachedContents() // a listing made while locked is out of date now
        asking.unlocked()
        reconcileDue = true
        passDue = clock.now()
        reopen = .no
        // Under the lock, so a lock that follows always finds the disk to eject.
        disk.open(key: WorkDisk.key(local))
        lock.unlock()
        event("Unlocked")
        tellUntold()
        protectKeys()
    }

    private func gaveUp() -> LockedMeanwhile {
        log("an unlock gave up: Shrug was locked meanwhile")
        return LockedMeanwhile()
    }

    /// After the check at unlock changed what the index holds, or reading it lost records (see
    /// StoreCheck): until a pass has seen the bucket again, links are left alone, and a link
    /// whose file is missing now waits for it. Such a link only counts as agreed to, no longer
    /// as placed by Shrug, so `reconcile` can't take it for one you deleted and remove it from
    /// the profile. Returns how many links to local/ files lost their file.
    static func afterRepair(_ state: inout LocalState, _ store: Store) -> Int {
        state.everSynced = false
        var lostLocal = 0
        for (path, target) in state.recorded.sorted(by: { $0.key < $1.key }) where store.entry(target)?.kind != .file {
            state.recorded[path] = nil
            state.approved = (state.approved ?? []).union([path])
            if Store.fileClass(target) == .local { lostLocal += 1 }
        }
        return lostLocal
    }

    // MARK: - keyring.json

    /// keyring.json and its copy (see TwoCopies).
    var keysFile: TwoCopies { TwoCopies(paths.keyringFile, paths.keyringCopy) }

    static let keysUnusable = "This Mac's keys file is damaged, and there is no good copy of it. Move ~/.shrug away "
        + "and run ./setup to join your vault again: what reached the storage comes back, files in local/ and "
        + "~/ShrugDisk don't."
    static let keysElsewhere = "This Mac's security chip can't open ~/.shrug/keyring.json (was ~/.shrug copied from another Mac?). Move ~/.shrug away and run ./setup to join your vault again; files in local/ and ~/ShrugDisk don't come back."
    /// Told once the first copy of keyring.json couldn't be used.
    static let keysCopyUsed = "This Mac's keys file was damaged or missing, so Shrug used its copy and repaired it. "
        + "Nothing was lost and nothing is needed from you."

    /// Why a copy of keyring.json didn't open.
    private enum KeysProblem: Error {
        case damaged, chip
        case password(Error)
    }

    /// This Mac's vault and local keys, opened with the Shrug password.
    func openKeys(password: String, cache: KEKCache = KEKCache()) throws -> (master: SymmetricKey, local: SymmetricKey) {
        let keys = try readKeys(password: password, cache: cache)
        return (try keys.vault.open(password: password, cache: cache), try keys.local.open(password: password, cache: cache))
    }

    /// This Mac's keys, still wrapped with the password, if the password opens them.
    func readKeys(password: String, cache: KEKCache = KEKCache()) throws -> LocalKeys {
        try readKeyCopies(password: password, cache: cache).value
    }

    /// The first copy of keyring.json that opens; the other is put right from it. With the
    /// password, a copy only opens if the password opens it. Without, a plain copy (no chip)
    /// can be damaged and still read, so when both read but differ, neither is rewritten until
    /// an unlock by password.
    private func readKeyCopies(password: String?, cache: KEKCache) throws -> TwoCopies.Found<LocalKeys> {
        let found = try keysFile.read(proves: password != nil, { data in
            let keys = try self.decodeKeys(data)
            if let password {
                do {
                    _ = try keys.vault.open(password: password, cache: cache)
                    _ = try keys.local.open(password: password, cache: cache)
                } catch {
                    throw KeysProblem.password(error)
                }
            }
            return keys
        }, failed: { errors in
            // A copy that only the password refused opens with the right one.
            for case KeysProblem.password(let error) in errors { return error }
            for case KeysProblem.chip in errors { return ShrugError(Engine.keysElsewhere) }
            return ShrugError(Engine.keysUnusable)
        })
        guard let found else { throw ShrugError("Not set up yet: run ./setup") }
        if found.fromSecond {
            log("the keys file didn't open; its copy did and replaced it")
            notifyWhenUnlocked(Engine.keysCopyUsed)
        }
        return found
    }

    private func decodeKeys(_ data: Data) throws -> LocalKeys {
        guard let file = try? JSONFile.decode(KeyringFile.self, from: data) else { throw KeysProblem.damaged }
        switch file {
        case .plain(let keys):
            return keys
        case .chip(let sealed):
            guard chip.isAvailable, let plain = try? chip.open(sealed) else { throw KeysProblem.chip }
            guard let keys = try? JSONFile.decode(LocalKeys.self, from: plain) else { throw KeysProblem.damaged }
            return keys
        }
    }

    /// Writes keyring.json and its copy, sealed by the security chip when this Mac has one.
    func saveKeys(_ keys: LocalKeys) throws {
        try writeKeys(sealedIfPossible(keys))
    }

    private func writeKeys(_ file: KeyringFile) throws {
        var data = try JSONFile.encode(file)
        data.append(0x0A)
        try keysFile.write(data)
    }

    /// If the chip fails, the password alone protects the keys, as on a Mac without one,
    /// until an unlock seals them (see `protectKeys`).
    private func sealedIfPossible(_ keys: LocalKeys) -> KeyringFile {
        guard chip.isAvailable else { return .plain(keys) }
        do {
            return .chip(try chip.seal(JSONFile.encode(keys)))
        } catch {
            log("the security chip couldn't seal keyring.json, so only the Shrug password protects it for now: \(error)")
            return .plain(keys)
        }
    }

    /// After every unlock: puts keyring.json and its copy right (see `readKeys`), and seals them
    /// if they aren't yet: from before Shrug used the chip, or written while the chip failed.
    /// Copies made before then (backups) stay as they were.
    func protectKeys() {
        let found: TwoCopies.Found<LocalKeys>
        do {
            found = try readKeyCopies(password: nil, cache: KEKCache())
        } catch {
            return log("reading keyring.json after unlocking failed: \(error)")
        }
        guard found.settled, chip.isAvailable, case .plain? = try? JSONFile.load(KeyringFile.self, from: paths.keyringFile)
        else { return }
        let file = sealedIfPossible(found.value)
        guard case .chip = file else { return }
        do {
            try writeKeys(file)
            log("sealed keyring.json with this Mac's security chip")
        } catch {
            log("saving keyring.json failed: \(error)")
        }
    }

    /// How you left, when that is why Shrug locks.
    enum Away { case atScreen, asleep }

    /// Whether to ask to unlock once you're back at the screen.
    private enum Reopen: Equatable {
        case no
        /// The Mac is asleep: nothing to look at until it wakes.
        case afterWake
        /// Waiting for the screen to be yours again. `sawLocked`: the lock screen (or another
        /// user) has been seen since. `wokeAt`: the Mac woke then, perhaps with no lock screen.
        case atScreen(sawLocked: Bool, wokeAt: Date?)
    }

    public func lockNow(_ reason: String) { lockNow(reason, away: nil) }

    /// Locks, and ejects ~/ShrugDisk before returning. `away` says you left the Mac (the
    /// screen locked, it went to sleep, another user took over) rather than asked for the
    /// lock. The disk can't ask to unlock when a program needs it, so if you left with files
    /// on it, Shrug asks once when you're back at the screen.
    func lockNow(_ reason: String, away: Away?) {
        lock.lock()
        let wasOpen = _unlocked
        let store = _store
        _unlocked = false
        _keys = nil
        _localKey = nil
        _state = nil
        _store = nil
        _storage = nil
        generation += 1
        dropCachedContents()
        access.lockAll()
        asking.locked()
        passDue = nil
        previewers = [:]
        lastScreen = nil
        heldBy = nil
        // Asking for the lock also takes back a question that was still waiting.
        if away == nil { reopen = .no }
        lock.unlock()
        store?.close()
        fs.reset()
        replicator.forget()
        let hadFiles = disk.close()
        lock.lock()
        if _unlocked, let local = _localKey {
            // Unlocked again while the disk was being ejected: it comes back.
            disk.open(key: WorkDisk.key(local))
        } else if hadFiles, let away {
            reopen = away == .asleep ? .afterWake : .atScreen(sawLocked: false, wokeAt: nil)
        }
        lock.unlock()
        if wasOpen { event("Locked: \(reason)") }
    }

    // MARK: - Back at the screen

    /// The Mac woke up. Its lock screen, if it has one, comes next.
    func woke() {
        lock.lock()
        if reopen == .afterWake { reopen = .atScreen(sawLocked: false, wokeAt: clock.now()) }
        lock.unlock()
    }

    /// macOS says the screen was unlocked.
    func screenUnlocked() {
        lock.lock()
        let waiting = reopen != .no
        asking.backAtScreen()
        lock.unlock()
        if waiting { askToReopen() }
    }

    /// Every second while a question is waiting: asks it once the screen is yours again. That
    /// is after the lock screen was seen up and is gone, or, on a Mac that wakes without one,
    /// a moment after waking. (`screenUnlocked` normally gets there first.)
    func checkReopen() {
        lock.lock()
        guard !_unlocked, case .atScreen = reopen else { return lock.unlock() }
        lock.unlock()
        guard let now = screen.current() else { return }
        lock.lock()
        guard !_unlocked, case .atScreen(let sawLocked, let wokeAt) = reopen else { return lock.unlock() }
        if now.locked || !now.ours {
            reopen = .atScreen(sawLocked: true, wokeAt: wokeAt)
            return lock.unlock()
        }
        let back = sawLocked || wokeAt.map { clock.now().timeIntervalSince($0) >= wakeGrace } ?? false
        lock.unlock()
        if back { askToReopen() }
    }

    /// One prompt, off this thread: a fingerprint, or the Shrug password where Touch ID can't
    /// be used. Cancelled, Shrug stays locked and doesn't ask again.
    private func askToReopen() {
        lock.lock()
        let ask = !_unlocked && reopen != .no
        reopen = .no
        let isOver = asking.lockedSinceNow()
        lock.unlock()
        guard ask, paths.isSetUp, touchID.isEnrolled || askPassword != nil else { return }
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            promptLock.lock()
            defer { promptLock.unlock() }
            if isUnlocked || isOver() { return }
            do {
                guard touchID.isEnrolled else { throw PasswordNeeded() }
                try unlockWithTouchID(reason: "unlock and open \(disk.shown) again", isOver: isOver)
            } catch is PasswordNeeded {
                _ = asking.passwordUnlock("\(disk.shown) was open when you left", until: Date().addingTimeInterval(60),
                                          isOver: isOver)
            } catch {
                if isOver() { return }
                event("Stayed locked: \(disk.shown) opens again when Shrug unlocks", log: "stayed locked at the screen")
            }
        }
    }

    /// A path as it may appear in a system prompt. Names come from whatever program asked, so
    /// control and formatting characters (line breaks, right-to-left overrides) become "?",
    /// and long ones are shortened in the middle.
    static func shown(_ path: String, limit: Int = 80) -> String {
        var scalars = String.UnicodeScalarView()
        for s in path.unicodeScalars {
            switch s.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .surrogate, .unassigned:
                scalars.append("?")
            default:
                scalars.append(s)
            }
        }
        let clean = String(scalars)
        guard clean.count > limit else { return clean }
        return String(clean.prefix(limit / 2 - 1)) + "…" + String(clean.suffix(limit / 2))
    }

    /// For commands: immediate when unlocked, otherwise one Touch ID prompt. PasswordNeeded
    /// when only the Shrug password can unlock (the command line then asks for it). `requester` as for `unlock`.
    func requireUnlocked(_ reason: String, for requester: Requester?) throws {
        if isUnlocked { return }
        guard touchID.isEnrolled else { throw PasswordNeeded() }
        promptLock.lock()
        defer { promptLock.unlock() }
        if isUnlocked { return }
        do {
            try asking.unlock(.shrug, "Shrug", for: requester) { asRequested, isOver in
                try unlockWithTouchID(reason: reason + asRequested, isOver: isOver)
            }
        } catch let e as PasswordNeeded {
            throw e
        } catch let e as Refused {
            throw e
        } catch {
            throw ShrugError("Shrug stayed locked: \(error)")
        }
    }

    // MARK: - Previews

    /// Whether Finder, Quick Look or Spotlight may be what reads a file: any of them has it open.
    /// They would otherwise download every remote/ file you browse past, and raise a question for
    /// every file of a locked group. `ifUnsure` is the answer when it can't be found out in time.
    /// The search runs on a queue of its own, because it could end up waiting for the very read
    /// that asked for it.
    func isPreviewer(reading path: String, ifUnsure: Bool) -> Bool {
        if let known = knownPreviewer(reading: path) { return known }
        var answer = ifUnsure
        let found = DispatchSemaphore(value: 0)
        let search = DispatchWorkItem { [self] in
            // Reads of one file come several at a time: the first search does for all of them.
            answer = knownPreviewer(reading: path) ?? findPreviewer(reading: path)
            found.signal()
        }
        holdersQueue.async(execute: search)
        guard found.wait(timeout: .now() + holdersTimeout) == .success else {
            search.cancel()
            log("couldn't tell in time which program reads a file")
            return ifUnsure
        }
        return answer
    }

    private func knownPreviewer(reading path: String) -> Bool? {
        let now = clock.now()
        lock.lock()
        defer { lock.unlock() }
        return previewers[path].flatMap { now.timeIntervalSince($0.1) < 10 ? $0.0 : nil }
    }

    private func findPreviewer(reading path: String) -> Bool {
        let programs = holders((ShrugPaths.realpath(paths.mount.path) ?? paths.mount.path) + "/" + GroupPath.shown(path))
        let previewer = programs.contains { name in
            ["Finder", "QuickLook", "com.apple.quicklook", "quicklookd", "mds", "mdworker", "Thumbnail",
             "iconservices"].contains { name.hasPrefix($0) }
        }
        let now = clock.now()
        lock.lock()
        if _unlocked { previewers[path] = (previewer, now) }
        lock.unlock()
        return previewer
    }

    // MARK: - Timers

    /// Something in ~/Shrug changed: upload it shortly.
    func localChange() {
        lock.lock()
        let soon = clock.now().addingTimeInterval(debounce + 0.5)
        if passDue.map({ $0 > soon }) ?? true { passDue = soon }
        lock.unlock()
    }

    func passSoon() {
        lock.lock()
        passDue = clock.now()
        lock.unlock()
    }

    func reconcileSoon() {
        lock.lock()
        reconcileDue = true
        lock.unlock()
    }

    /// Locks if the screen locked, or you switched to another user, since the last look. The
    /// notifications in `start` normally get there first; this catches one that never came.
    /// Only a change counts, so unlocking on purpose while the screen is locked (over SSH, say)
    /// still works, as before.
    func checkScreen() {
        lock.lock()
        let unlocked = _unlocked
        let gen = generation
        lock.unlock()
        guard unlocked, let now = screen.current() else { return }
        lock.lock()
        // Locked, or locked and unlocked again, while asking: that unlock has its own baseline.
        guard _unlocked, generation == gen else { return lock.unlock() }
        let before = lastScreen
        lastScreen = now
        lock.unlock()
        guard let before else { return }
        if before.ours && !now.ours {
            lockNow("switched to another user", away: .atScreen)
        } else if now.locked && !before.locked {
            // With someone else at the screen, a trusted network keeps nothing open.
            if now.ours { screenLocked() } else { lockNow("screen locked", away: .atScreen) }
        } else if before.locked && !now.locked {
            screenOpened()
        }
    }

    // MARK: - Trusted networks

    /// The trusted network this Mac is on, if any. Not knowing the network is not trusting it.
    func trustedNetwork(among trusted: [TrustedNetwork]) -> TrustedNetwork? {
        guard !trusted.isEmpty, let router = network.current() else { return nil }
        return trusted.first { $0.router == router }
    }

    /// The screen locked: Shrug locks too, unless this Mac is on a network you trust. Then it
    /// stays unlocked, and `checkNetwork` locks it the moment the Mac is anywhere else.
    func screenLocked() {
        lock.lock()
        let gen = generation
        let trusted = (_unlocked ? _state?.trusted : nil) ?? []
        lock.unlock()
        guard let here = trustedNetwork(among: trusted) else { return lockNow("screen locked", away: .atScreen) }
        lock.lock()
        // Locked, or locked and unlocked again, while asking: nothing to hold open.
        guard _unlocked, generation == gen else { return lock.unlock() }
        let already = heldBy != nil
        heldBy = here.name
        lock.unlock()
        // The notification and `checkScreen` can both get here for one screen lock.
        if !already { event("Screen locked: staying unlocked on \(here.name)", log: "screen locked: staying unlocked on a trusted network") }
    }

    /// You're back at the screen: the next screen lock decides again.
    private func screenOpened() {
        lock.lock()
        let was = heldBy
        heldBy = nil
        lock.unlock()
        if was != nil { changed() }
    }

    /// While a trusted network keeps Shrug unlocked behind a locked screen: lock as soon as the
    /// Mac isn't on one (it moved, the network dropped, or you stopped trusting it).
    func checkNetwork() {
        lock.lock()
        let gen = generation
        let held = _unlocked && heldBy != nil
        let trusted = _state?.trusted ?? []
        lock.unlock()
        guard held else { return }
        if let here = trustedNetwork(among: trusted) {
            lock.lock()
            if _unlocked, generation == gen, heldBy != nil { heldBy = here.name }
            lock.unlock()
            return
        }
        lock.lock()
        let still = _unlocked && generation == gen && heldBy != nil
        lock.unlock()
        if still { lockNow("left the trusted network while the screen was locked", away: .atScreen) }
    }

    /// The network holding Shrug unlocked behind a locked screen, for status.
    var heldOpenBy: String? {
        lock.lock()
        defer { lock.unlock() }
        return _unlocked ? heldBy : nil
    }

    func tick() {
        ticks += 1
        checkScreen()
        checkNetwork()
        checkReopen()
        disk.retry()
        access.expire()
        lock.lock()
        let store = _unlocked ? _store : nil
        var runPass = false
        if _unlocked {
            if let due = passDue, due <= clock.now() { runPass = true; passDue = nil }
            if ticks % syncInterval == 0 { runPass = true }
        }
        let runReconcile = _unlocked && (reconcileDue || ticks % 60 == 0)
        if runReconcile { reconcileDue = false }
        lock.unlock()
        store?.saveIfNeeded()
        // Each keeps the engine for as long as it runs: what it uses doesn't.
        if store != nil { DispatchQueue.global().async { [self] in agent.tick() } }
        if runPass { DispatchQueue.global().async { [self] in replicator.pass() } }
        if runReconcile { DispatchQueue.global().async { [self] in reconcile() } }
    }
}

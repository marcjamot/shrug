import CryptoKit
import XCTest
@testable import ShrugCore
@testable import ShrugDaemon
import ShrugNFS

/// A clock that moves on a millisecond every time it's read, and jumps when told to. Every edit
/// gets its own time, in the order the test makes them, on every Mac that shares it.
final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var t: Date
    private var next: (() -> Void)?

    init(_ start: Date = Date().ms) { t = start }

    func advance(_ seconds: TimeInterval) {
        lock.lock()
        t += seconds
        lock.unlock()
    }

    /// Runs `body` once, the next time any Mac reads the clock.
    func whenRead(_ body: @escaping () -> Void) {
        lock.lock()
        next = body
        lock.unlock()
    }

    var clock: Clock {
        Clock { [self] in
            lock.lock()
            let body = next
            next = nil
            t += 0.001
            let now = t
            lock.unlock()
            body?()
            return now
        }
    }
}

/// Stands in for the disk at ~/ShrugDisk: nothing is made or attached, and the test says what
/// is on it. Shrug works on the disk from a queue of its own, so everything here is locked.
final class FakeDisk: DiskImage, @unchecked Sendable {
    private struct State {
        var made = false
        var attached = false
        /// A hash of the key the disk was made with: the key itself would stay in memory.
        var key: SHA256Digest?
        var asked: [String] = []
        var files: [String] = []
        var usedBytes: Int64 = 0
        var imageBytes: Int64 = 0
        var attachFails: Error?
        var ejectFails: Error?
        var holdAttach: DispatchSemaphore?
    }

    private let lock = NSLock()
    private var state = State()

    private func locked<T>(_ body: (inout State) throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body(&state)
    }

    /// Everything asked of the disk so far, in order: "create", "attach", "eject", "reclaim".
    var asked: [String] { locked { $0.asked } }
    /// What's on the disk, and the space it and its image take.
    var files: [String] {
        get { locked { $0.files } }
        set { locked { $0.files = newValue } }
    }
    var usedBytes: Int64 {
        get { locked { $0.usedBytes } }
        set { locked { $0.usedBytes = newValue } }
    }
    var imageBytes: Int64 {
        get { locked { $0.imageBytes } }
        set { locked { $0.imageBytes = newValue } }
    }
    /// What every attach or eject from now on fails with.
    var attachFails: Error? {
        get { locked { $0.attachFails } }
        set { locked { $0.attachFails = newValue } }
    }
    var ejectFails: Error? {
        get { locked { $0.ejectFails } }
        set { locked { $0.ejectFails = newValue } }
    }
    /// Keeps an attach under way until signalled.
    var holdAttach: DispatchSemaphore? {
        get { locked { $0.holdAttach } }
        set { locked { $0.holdAttach = newValue } }
    }

    var exists: Bool { locked { $0.made } }
    var isAttached: Bool { locked { $0.attached } }
    var used: Int64? { locked { $0.attached ? $0.usedBytes : nil } }
    var holdsFiles: Bool { locked { $0.attached && !$0.files.isEmpty } }
    var onDisk: Int64 { locked { $0.imageBytes } }

    func create(key: String) throws {
        locked {
            $0.asked.append("create")
            $0.made = true
            $0.key = FakeDisk.hash(key)
        }
    }

    func attach(key: String) throws {
        _ = holdAttach?.wait(timeout: .now() + 5)
        try locked {
            $0.asked.append("attach")
            if let failure = $0.attachFails { throw failure }
            guard FakeDisk.hash(key) == $0.key else { throw ShrugError("Authentication error") }
            $0.attached = true
        }
    }

    func eject() throws {
        try locked {
            $0.asked.append("eject")
            if let failure = $0.ejectFails { throw failure }
            $0.attached = false
        }
    }

    static func hash(_ key: String) -> SHA256Digest {
        var h = SHA256()
        _ = key.utf8.withContiguousStorageIfAvailable { h.update(bufferPointer: UnsafeRawBufferPointer($0)) }
        return h.finalize()
    }

    func reclaim(key: String) throws {
        locked {
            $0.asked.append("reclaim")
            $0.imageBytes = $0.usedBytes
        }
    }
}

/// One Mac: an engine with its own home folder, laid out like a real one (~/.shrug, ~/Shrug),
/// driven through the virtual folder directly (no mount).
///
/// Paths are given as the store keeps them (see GroupPath): "synced/x" is the default group's,
/// which the folder shows as default/synced/x, and "prod/synced/x" is the group prod's.
/// `lookup` walks the folder the way it shows.
final class Mac {
    let engine: Engine
    let paths: ShrugPaths
    /// The same chip after a restart: it's this Mac's hardware, not the app's.
    let chip: ChipSeal
    let disk: FakeDisk
    let ctx = NFSContext(uid: getuid(), gid: getgid())

    static func paths(_ root: URL, _ name: String) -> ShrugPaths {
        let home = root.appendingPathComponent(name)
        return ShrugPaths(state: home.appendingPathComponent(".shrug"), mount: home.appendingPathComponent("Shrug"),
                          home: home, socket: home.appendingPathComponent(".shrug/shrug.sock").path)
    }

    /// Unless a test passes its own `screen` or `network`, macOS is never asked about the real one. Every
    /// Mac has its own security chip, which tests stand in for.
    init(_ root: URL, _ name: String, clock: TestClock, touchID: TouchIDKeyStore? = nil, chip: ChipSeal = FakeChip(),
         screen: ScreenWatch = ScreenWatch { nil }, network: NetworkWatch = NetworkWatch { nil },
         disk: FakeDisk = FakeDisk()) {
        paths = Mac.paths(root, name)
        self.chip = chip
        self.disk = disk
        try? FileManager.default.createDirectory(at: paths.home, withIntermediateDirectories: true)
        engine = Engine(paths: paths, clock: clock.clock, touchID: touchID, chip: chip, screen: screen,
                        network: network, disk: disk)
    }

    var fs: VaultFS { engine.fs }
    var store: Store { engine.store! }

    func lookup(_ path: String) throws -> UInt64 {
        var id = fs.rootID
        for part in GroupPath.shown(path).split(separator: "/") { id = try fs.lookup(id, String(part)).get() }
        return id
    }

    func write(_ path: String, _ data: Data) throws {
        let dir = try lookup(Store.parent(path))
        let id: UInt64
        if case .success(let existing) = fs.lookup(dir, Store.name(path)) {
            id = existing
            var a = NFSSetAttrs()
            a.size = 0
            try fs.setattr(id, a, ctx).get()
        } else {
            id = try fs.create(dir, Store.name(path), mode: 0o600, exclusive: true, ctx).get()
        }
        try fs.write(id, offset: 0, data: data, ctx).get()
    }

    func mkdirs(_ path: String) throws {
        var dir = ""
        for part in path.split(separator: "/").map(String.init) {
            let parent = dir
            dir = dir.isEmpty ? part : dir + "/" + part
            if (try? lookup(dir)) == nil { _ = try fs.mkdir(try lookup(parent), part, mode: 0o700, ctx).get() }
        }
    }

    func read(_ path: String) throws -> Data {
        let id = try lookup(path)
        let size = try fs.getattr(id).get().size
        var out = Data()
        while out.count < Int(size) {
            let (chunk, eof) = try fs.read(id, offset: UInt64(out.count), count: 65536, ctx).get()
            out.append(chunk)
            if eof || chunk.isEmpty { break }
        }
        return out
    }

    func text(_ path: String) throws -> String { String(decoding: try read(path), as: UTF8.self) }

    func remove(_ path: String) throws {
        try fs.remove(try lookup(Store.parent(path)), Store.name(path), ctx).get()
    }

    func rename(_ from: String, _ to: String) throws {
        try fs.rename(try lookup(Store.parent(from)), Store.name(from), try lookup(Store.parent(to)), Store.name(to), ctx).get()
    }

    func names(_ dir: String) throws -> [String] { try fs.readdir(try lookup(dir)).get().map(\.name) }

    func home(_ rel: String) -> URL { paths.home.appendingPathComponent(rel) }

    /// A real file in this Mac's home folder.
    func putHome(_ rel: String, _ text: String) throws {
        let url = home(rel)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: url)
    }

    func sync() { engine.replicator.pass() }

    /// Makes the debounce wait of every pending change run out.
    func settle() {
        for (p, e) in store.pending() where e.changedAt != nil { store.update(p) { $0.changedAt = .distantPast } }
    }
}

/// Two or more Macs sharing a plain folder as the bucket.
class ShrugTestCase: XCTestCase {
    var root: URL!
    var bucket: URL!
    let time = TestClock()
    let password = "correct horse battery staple"

    override func setUpWithError() throws {
        setenv("SHRUG_TEST_KDF_ITERATIONS", "1000", 1)
        setenv("SHRUG_NO_TOUCHID", "1", 1)
        setenv("SHRUG_DEBOUNCE_SECONDS", "0", 1)
        root = FileManager.default.temporaryDirectory.appendingPathComponent("shrug-test-\(UUID().uuidString)")
        bucket = root.appendingPathComponent("bucket")
        try FileManager.default.createDirectory(at: bucket, withIntermediateDirectories: true)
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: root)
    }

    var storage: StorageConfig { StorageConfig(kind: "folder", path: bucket.path) }

    func mac(_ name: String, touchID: TouchIDKeyStore? = nil, chip: ChipSeal = FakeChip(),
             screen: ScreenWatch = ScreenWatch { nil }, network: NetworkWatch = NetworkWatch { nil },
             disk: FakeDisk = FakeDisk()) -> Mac {
        Mac(root, name, clock: time, touchID: touchID, chip: chip, screen: screen, network: network, disk: disk)
    }

    /// Follows `profile` on `mac`, agreeing to every link it asks about (as answering "y" does).
    @discardableResult
    func follow(_ m: Mac, _ profile: String = "work") throws -> Outcome {
        let first = try m.engine.use(profile)
        guard case .confirm(let links) = first else { return first }
        return try m.engine.use(profile, approve: Set(links.map(\.path)))
    }

    /// The first Mac creates the vault; the second joins it with the password.
    func twoMacs() throws -> (Mac, Mac) {
        let a = mac("a")
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        let b = mac("b")
        _ = try b.engine.setup(storage, nil, password: password, deviceName: "b", create: false)
        return (a, b)
    }

    /// Both Macs follow `profile`, both up to date.
    func twoMacsFollowing(_ profile: String = "work") throws -> (Mac, Mac) {
        let (a, b) = try twoMacs()
        _ = try a.engine.use(profile)
        a.sync()
        _ = try b.engine.use(profile)
        b.sync()
        return (a, b)
    }

    func offline(_ body: () throws -> Void) rethrows {
        let away = root.appendingPathComponent("bucket-away")
        try? FileManager.default.moveItem(at: bucket, to: away)
        defer { try? FileManager.default.moveItem(at: away, to: bucket) }
        try body()
    }

    /// The bucket object holding a path.
    func object(_ mac: Mac, _ path: String) -> URL {
        bucket.appendingPathComponent(mac.store.objectKey(path))
    }

    /// Replaces an object's bytes the way a misbehaving storage would (a new version).
    func tamper(_ url: URL, _ data: Data) throws {
        try FileManager.default.removeItem(at: url)
        try data.write(to: url)
    }
}

/// Copies a folder as a crash at this moment would leave it on the disk: a file with two names
/// keeps both, as one file.
func snapshot(_ dir: URL, to copy: URL) throws {
    let fm = FileManager.default
    try fm.createDirectory(at: copy, withIntermediateDirectories: true)
    var seen: [ino_t: URL] = [:]
    for rel in try fm.subpathsOfDirectory(atPath: dir.path).sorted() {
        let from = dir.appendingPathComponent(rel)
        let into = copy.appendingPathComponent(rel)
        var st = stat()
        guard lstat(from.path, &st) == 0 else { continue }
        switch st.st_mode & S_IFMT {
        case S_IFDIR:
            try fm.createDirectory(at: into, withIntermediateDirectories: true)
        case S_IFREG:
            if let first = seen[st.st_ino] {
                guard link(first.path, into.path) == 0 else { throw ShrugError("Cannot link \(rel)") }
            } else {
                try fm.copyItem(at: from, to: into)
                seen[st.st_ino] = into
            }
        default:
            continue
        }
    }
}

func bytes(_ n: Int, seed: UInt8 = 7) -> Data {
    Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ Int(seed)) })
}

import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// Crashes, and many things happening at once.
final class RobustnessTests: ShrugTestCase {
    func testChangesSurviveACrash() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/f", Data("one".utf8))
        a.sync()
        b.sync()
        try a.write("synced/f", Data("two, then the Mac crashed".utf8))
        try a.write("synced/new", Data("made just before".utf8))

        // No lock and no save: a new engine starts from whatever reached the disk.
        let restarted = Mac(root, "a", clock: time, chip: a.chip)
        try restarted.engine.unlock(password: password)
        XCTAssertEqual(try restarted.text("synced/f"), "two, then the Mac crashed")
        XCTAssertEqual(try restarted.text("synced/new"), "made just before")
        XCTAssertEqual(restarted.engine.status().waiting, 2, "both changes are still due for upload")
        restarted.sync()
        b.sync()
        XCTAssertEqual(try b.text("synced/f"), "two, then the Mac crashed")
        XCTAssertEqual(try b.text("synced/new"), "made just before")
    }

    func testLockingWhileProgramsWriteAndSync() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/f", Data("start".utf8))
        let done = NSLock()
        var finished = false
        func running() -> Bool {
            done.lock()
            defer { done.unlock() }
            return !finished
        }
        let group = DispatchGroup()
        DispatchQueue.global().async(group: group) {
            var n = 0
            while running() {
                try? a.write("synced/f", Data("version \(n)".utf8))
                n += 1
            }
        }
        DispatchQueue.global().async(group: group) {
            while running() { a.sync() }
        }
        for _ in 0..<20 {
            a.engine.lockNow("test")
            try a.engine.unlock(password: password)
        }
        done.lock()
        finished = true
        done.unlock()
        group.wait()

        // Whatever the last write that landed was, it reaches B: none was kept and forgotten.
        a.sync()
        b.sync()
        XCTAssertEqual(a.engine.status().waiting, 0)
        XCTAssertEqual(try b.text("synced/f"), try a.text("synced/f"))
        try a.write("synced/f", Data("final".utf8))
        a.sync()
        b.sync()
        XCTAssertEqual(try b.text("synced/f"), "final")
        XCTAssertNil(a.engine.status().problem)
    }

    /// The steps of a program's write (open the file, record the edit, change the content) with
    /// the lock landing between the first two: the edit must be refused, not written and forgotten.
    func testAWriteThatMeetsTheLockIsRefused() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/token", Data("v1".utf8))
        a.sync()
        b.sync()
        let store = a.store
        _ = try store.open("synced/token", writable: true)
        a.engine.lockNow("screen locked")
        XCTAssertFalse(store.willChange("synced/token"), "too late to record it, so the write doesn't happen")
        XCTAssertThrowsError(try store.createFile("synced/new"))

        try a.engine.unlock(password: password)
        XCTAssertEqual(try a.text("synced/token"), "v1")
        XCTAssertEqual(a.engine.status().waiting, 0)
    }

    /// …and with the lock landing just after the edit was recorded: the content still changes,
    /// and that change uploads after the next unlock.
    func testAWriteRecordedJustBeforeTheLockStillUploads() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/token", Data("v1".utf8))
        a.sync()
        b.sync()
        let store = a.store
        let f = try store.open("synced/token", writable: true)
        XCTAssertTrue(store.willChange("synced/token"))
        a.engine.lockNow("screen locked")
        try f.truncate(to: 0)
        try f.write(offset: 0, data: Data("v2, saved as the screen locked".utf8))

        try a.engine.unlock(password: password)
        XCTAssertEqual(try a.text("synced/token"), "v2, saved as the screen locked")
        XCTAssertEqual(a.engine.status().waiting, 1, "still due for upload")
        a.sync()
        b.sync()
        XCTAssertEqual(try b.text("synced/token"), "v2, saved as the screen locked")
    }

    func testTwoMacsSyncingAtOnceKeepTheNewestEdit() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/f", Data("start".utf8))
        a.sync()
        b.sync()
        DispatchQueue.concurrentPerform(iterations: 4) { i in
            let m = i % 2 == 0 ? a : b
            for n in 0..<15 {
                if i < 2 { try? m.write("synced/f", Data("\(i)-\(n)".utf8)) }
                m.sync()
            }
        }
        try a.write("synced/f", Data("A, older".utf8))
        try b.write("synced/f", Data("B, newest".utf8))
        DispatchQueue.concurrentPerform(iterations: 6) { i in (i % 2 == 0 ? a : b).sync() }
        for _ in 0..<3 {
            a.sync()
            b.sync()
        }
        XCTAssertEqual(try a.text("synced/f"), "B, newest")
        XCTAssertEqual(try b.text("synced/f"), "B, newest")
        XCTAssertEqual(a.engine.status().waiting + b.engine.status().waiting, 0)
        XCTAssertNil(a.engine.status().problem)
        XCTAssertNil(b.engine.status().problem)
    }

    // MARK: - Changing a remote/ file that isn't on this Mac

    /// Two Macs that know `remote/f` as `content`, neither with it on its disk, and B's storage.
    func remoteOnBoth(_ content: Data) throws -> (Mac, Mac, BusyStorage) {
        let (a, b) = try twoMacs()
        let busy = BusyStorage(FolderStorage(root: bucket))
        b.engine.makeStorage = { _, _ in busy }
        b.engine.lockNow("test")
        try b.engine.unlock(password: password)
        try a.write("remote/f", content)
        a.sync()
        b.sync()
        XCTAssertEqual(b.store.entry("remote/f")?.cached, false)
        return (a, b, busy)
    }

    func testAWriteThatLandsWhileAnotherFetchesTheFileStays() throws {
        let (a, b, busy) = try remoteOnBoth(bytes(200_000))
        let id = try b.lookup("remote/f")
        busy.after(.download) { XCTAssertNotNil(try? b.fs.write(id, offset: 0, data: Data("first".utf8), b.ctx).get()) }
        try b.fs.write(id, offset: 100_000, data: Data("second".utf8), b.ctx).get()

        var both = bytes(200_000)
        both.replaceSubrange(0..<5, with: Data("first".utf8))
        both.replaceSubrange(100_000..<100_006, with: Data("second".utf8))
        XCTAssertEqual(try b.read("remote/f"), both)
        b.sync()
        a.sync()
        XCTAssertEqual(try a.read("remote/f"), both)
    }

    func testAnotherMacsVersionThatArrivesDuringAFetchIsNeverReplacedByTheOldOne() throws {
        let (a, b, busy) = try remoteOnBoth(bytes(200_000, seed: 1))
        func arrives(_ content: Data) {
            busy.after(.download) {
                XCTAssertNotNil(try? a.write("remote/f", content))
                a.sync()
                b.sync()
            }
        }
        arrives(bytes(150_000, seed: 2))
        try b.fs.write(try b.lookup("remote/f"), offset: 150_000, data: Data("end".utf8), b.ctx).get()
        b.sync()
        a.sync()
        XCTAssertEqual(try a.read("remote/f"), bytes(150_000, seed: 2) + Data("end".utf8), "the edit is on top of A's version")

        arrives(bytes(100_000, seed: 3))
        XCTAssertThrowsError(try b.rename("remote/f", "synced/f"), "the content to move isn't here any more")
        XCTAssertEqual(try b.read("remote/f"), bytes(100_000, seed: 3))
        try b.rename("remote/f", "synced/f")
        b.sync()
        a.sync()
        XCTAssertEqual(try a.read("synced/f"), bytes(100_000, seed: 3))
    }

    /// A write that finds the content here, then waits for the file while an upload ends and
    /// takes that content away.
    func testAWriteWaitingForAnUploadToEndFetchesTheFileAgain() throws {
        let (a, b, _) = try remoteOnBoth(bytes(200_000))
        try b.engine.replicator.fetchWhole("remote/f")
        let id = try b.lookup("remote/f")
        let uploaded = try XCTUnwrap(b.store.entry("remote/f"))
        let l = b.store.fileLock("remote/f")
        l.lock()
        let group = DispatchGroup()
        DispatchQueue.global().async(group: group) {
            XCTAssertNotNil(try? b.fs.write(id, offset: 0, data: Data("edit".utf8), b.ctx).get())
        }
        usleep(50_000) // for the write to reach the lock; if it hasn't, it fetches the file anyway
        b.store.uploaded("remote/f", gen: uploaded.gen, version: try XCTUnwrap(uploaded.version), sealedCopy: bucket)
        l.unlock()
        group.wait()

        b.sync()
        a.sync()
        XCTAssertEqual(try a.read("remote/f"), Data("edit".utf8) + bytes(200_000).dropFirst(4))
    }

    // MARK: - One file that can't sync

    /// Two files waiting to upload and a profile change, with the first file's copy on this Mac
    /// spoiled by `spoil`. Checks that the rest still goes up, and returns the Macs.
    func firstOfTwoUploads(spoil: (URL) throws -> Void) throws -> (Mac, Mac) {
        let (a, b) = try twoMacsFollowing()
        try a.write("synced/a-first", Data("first in line".utf8))
        try a.write("synced/b-second", Data("second in line".utf8))
        a.engine.updateState {
            $0.links.append(Link(path: "~/.second", target: "synced/b-second"))
            $0.profileDirty = true
            $0.profileGen += 1
            $0.profileEditedAt = a.engine.clock.nowMs
        }
        try spoil(a.store.backingURL("synced/a-first", XCTUnwrap(a.store.entry("synced/a-first"))))
        let synced = a.engine.status().lastSync
        a.sync()
        b.sync()
        XCTAssertEqual(try b.text("synced/b-second"), "second in line", "the second file still went up")
        XCTAssertEqual(b.engine.stateCopy()?.links.map(\.path), ["~/.second"], "and the profile")
        XCTAssertThrowsError(try b.lookup("synced/a-first"))
        XCTAssertEqual(a.engine.status().waiting, 1)
        XCTAssertEqual(a.engine.status().online, true)
        XCTAssertEqual(a.engine.status().lastSync, synced, "a pass that left a file behind isn't a sync")
        let problem = try XCTUnwrap(a.engine.status().problem)
        XCTAssertTrue(problem.hasPrefix("1 file couldn't sync. default/synced/a-first: couldn't upload"), problem)
        let log = try String(contentsOf: a.paths.logFile, encoding: .utf8)
        XCTAssertTrue(log.contains("1 file couldn't sync: couldn't upload"), log)
        XCTAssertFalse(log.contains("a-first"), "the log never names files")
        return (a, b)
    }

    func testADamagedLocalCopyDoesntHoldUpTheRest() throws {
        let (a, _) = try firstOfTwoUploads {
            var sealed = try Data(contentsOf: $0)
            sealed[sealed.count - 1] ^= 0xFF
            try sealed.write(to: $0)
        }
        XCTAssertTrue(a.engine.status().problem?.contains("this Mac's copy can't be read") == true)
        a.sync()
        XCTAssertNotNil(a.engine.status().problem, "still there on the next pass")
        try a.remove("synced/a-first")
        a.sync()
        XCTAssertNil(a.engine.status().problem, "gone once nothing fails")
        XCTAssertEqual(a.engine.status().waiting, 0)
    }

    func testAMissingLocalCopyDoesntHoldUpTheRest() throws {
        let (a, b) = try firstOfTwoUploads { XCTAssertEqual(unlink($0.path), 0) }
        try a.remove("synced/a-first")
        try a.write("synced/a-first", Data("written again".utf8))
        a.sync()
        b.sync()
        XCTAssertNil(a.engine.status().problem)
        XCTAssertEqual(try b.text("synced/a-first"), "written again")
    }

    /// A synced file both Macs have, edited on A, with A's copy then cut to `length` bytes, shorter
    /// than its prefix (as a power cut just after the copy was placed could leave it), before the
    /// edit uploads. The copy is damaged, not an empty file: reading it fails, and a pass leaves
    /// it behind rather than replace the file with nothing on every Mac.
    func assertACutCopyIsLeftBehind(cutTo length: Int) throws {
        let (a, b) = try twoMacs()
        try a.write("synced/token", Data("v1, on both Macs".utf8))
        a.sync()
        b.sync()
        let uploaded = try Data(contentsOf: object(a, "synced/token"))
        try a.write("synced/token", Data("v2, not uploaded yet".utf8))
        try a.write("synced/zz-after", Data("goes up in the same pass".utf8))
        let copy = a.store.backingURL("synced/token", try XCTUnwrap(a.store.entry("synced/token")))
        XCTAssertEqual(truncate(copy.path, off_t(length)), 0)

        XCTAssertThrowsError(try a.read("synced/token"), "an error, not an empty file")
        a.sync()
        b.sync()
        XCTAssertEqual(try Data(contentsOf: object(a, "synced/token")), uploaded, "nothing went up for it")
        XCTAssertEqual(try b.text("synced/token"), "v1, on both Macs")
        XCTAssertEqual(try b.text("synced/zz-after"), "goes up in the same pass")
        XCTAssertEqual(a.engine.status().waiting, 1)
        let problem = try XCTUnwrap(a.engine.status().problem)
        XCTAssertTrue(problem.hasPrefix("1 file couldn't sync. default/synced/token: couldn't upload (this Mac's copy can't be read"),
                      problem)
    }

    func testACopyCutToNothingIsLeftBehind() throws {
        try assertACutCopyIsLeftBehind(cutTo: 0)
    }

    func testACopyCutInsideItsPrefixIsLeftBehind() throws {
        try assertACutCopyIsLeftBehind(cutTo: 100)
    }

    /// The storage going away in the middle of a pass ends it there: offline, not one failed
    /// file after another.
    func testTheStorageGoingAwayMidPassEndsIt() throws {
        let (a, b) = try twoMacs()
        a.sync()
        try a.write("synced/one", Data("1".utf8))
        try a.write("synced/two", Data("2".utf8))
        let away = root.appendingPathComponent("bucket-away")
        // The first look at the clock in a pass is when the uploads start, after the listing.
        time.whenRead { [bucket] in try? FileManager.default.moveItem(at: bucket!, to: away) }
        a.sync()
        XCTAssertTrue(FileManager.default.fileExists(atPath: away.path), "it went away during the pass")
        XCTAssertEqual(a.engine.status().online, false)
        XCTAssertNil(a.engine.status().problem)
        XCTAssertEqual(a.engine.status().waiting, 2)
        try FileManager.default.moveItem(at: away, to: bucket)
        a.sync()
        b.sync()
        XCTAssertEqual(try b.text("synced/two"), "2")
    }
}

/// The bucket, where something happens just after a request, before the answer is used.
final class BusyStorage: ObjectStorage, @unchecked Sendable {
    private let storage: ObjectStorage
    private let lock = NSLock()
    private var next: [Request: () -> Void] = [:]

    enum Request { case get, download, upload }

    init(_ storage: ObjectStorage) { self.storage = storage }

    /// Runs `body` once, after the next request of that kind.
    func after(_ request: Request, _ body: @escaping () -> Void) {
        lock.lock()
        next[request] = body
        lock.unlock()
    }

    private func answered(_ request: Request) {
        lock.lock()
        let body = next.removeValue(forKey: request)
        lock.unlock()
        body?()
    }

    func download(_ key: String, to file: URL, version: String?) throws -> String {
        let version = try storage.download(key, to: file, version: version)
        answered(.download)
        return version
    }

    func list(prefix: String) throws -> [StoredObject] { try storage.list(prefix: prefix) }

    func get(_ key: String, range: ClosedRange<Int64>?, version: String?) throws -> Data {
        let data = try storage.get(key, range: range, version: version)
        answered(.get)
        return data
    }

    func put(_ key: String, data: Data, replacing version: String?) throws -> String {
        try storage.put(key, data: data, replacing: version)
    }

    func upload(_ key: String, from file: URL, replacing version: String?) throws -> String {
        let version = try storage.upload(key, from: file, replacing: version)
        answered(.upload)
        return version
    }
}

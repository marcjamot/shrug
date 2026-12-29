import CryptoKit
import XCTest
@testable import ShrugCore
@testable import ShrugDaemon
import ShrugNFS

/// One file of a locked group, opened by itself: every program can read it, and nothing else in
/// its group opens with it.
final class AccessTests: ShrugTestCase {
    /// That a program can't read a file, and that Shrug asked about it (told no).
    func assertAsks(_ m: Mac, _ touch: FakeTouchID, _ path: String, file: StaticString = #filePath, line: UInt = #line) throws {
        time.advance(4) // past an earlier refusal
        let before = touch.prompts.count
        touch.answering { throw TouchIDError.cancelled }
        defer { touch.answering {} }
        XCTAssertTrue(isRefused(m.fs.read(try m.lookup(path), offset: 0, count: 100, m.ctx)), path, file: file, line: line)
        XCTAssertEqual(touch.prompts.count, before + 1, "asked about \(path)", file: file, line: line)
    }

    func assertSays(_ message: String, _ body: @autoclosure () throws -> String, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try body(), file: file, line: line) { XCTAssertEqual("\($0)", message, file: file, line: line) }
    }

    /// The storage of a Mac from now on, where a test can step in. Leaves the Mac unlocked, and its groups locked.
    func busyStorage(_ m: Mac) throws -> BusyStorage {
        let busy = BusyStorage(FolderStorage(root: bucket))
        m.engine.makeStorage = { _, _ in busy }
        m.engine.lockNow("test")
        try m.engine.unlock(password: password)
        return busy
    }

    func open(_ m: Mac) -> [String]? { m.engine.status().open?.map(\.path) }

    // MARK: - Opening and locking

    func testUnlockingOneFileOpensItAndNothingElse() throws {
        let (a, touch) = try macWithProd()
        try a.write("prod/synced/token", Data("another secret".utf8))
        a.sync()
        _ = try a.engine.lockGroup("prod")

        XCTAssertEqual(try a.engine.unlockFile(config, password: nil),
                       "Unlocked \(config) for every program. 'shrug lock \(config)' locks it again, and so does locking Shrug.")
        XCTAssertEqual(touch.prompts, ["unlock \(home(a))/\(config) for every program"])
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(touch.prompts.count, 1, "reading it doesn't ask")
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: false)])
        XCTAssertEqual(open(a), [config])
        XCTAssertThrowsError(try a.store.contentKey(config, local: false), "the group's key wasn't kept") {
            XCTAssertTrue($0 is GroupLocked)
        }
        try assertAsks(a, touch, "prod/synced/token")

        // The key that is kept only reads this content.
        guard case .file(let key?)? = a.engine.access.key(config, for: nil, use: .read) else { return XCTFail("no key") }
        XCTAssertThrowsError(try a.store.open("prod/synced/token", key: key)) { XCTAssertTrue($0 is StaleFileKey) }
        let file = try a.store.open(config, key: key)
        XCTAssertThrowsError(try file.write(offset: 0, data: Data("x".utf8)))
        XCTAssertThrowsError(try file.reencrypt(to: root.appendingPathComponent("copy"), prefix: Data()))

        // Any change is still one to the group.
        touch.answering { throw TouchIDError.cancelled }
        time.advance(4)
        XCTAssertTrue(isRefused(a.fs.write(try a.lookup(config), offset: 0, data: Data("x".utf8), a.ctx)))
        XCTAssertEqual(touch.prompts.last, "unlock prod because a program wants to change \(home(a))/\(config)")
        XCTAssertEqual(try a.text(config), "prod cluster")
    }

    func testLockingAFileTakesItBackAlsoFromWhatMacOSKept() throws {
        let (a, touch) = try macWithProd()
        try a.write("prod/synced/token", Data("another secret".utf8))
        _ = try a.engine.lockGroup("prod")
        _ = try a.engine.unlockFile(config, password: nil)
        _ = try a.engine.unlockFile("prod/synced/token", password: nil)
        func times() throws -> [NFSTime] { try [config, "prod/synced/token"].map { try a.fs.getattr(a.lookup($0)).get().mtime } }
        let before = try times()

        XCTAssertEqual(try a.engine.lockFile(config), "Locked \(config)")
        let after = try times()
        XCTAssertNotEqual(after[0], before[0], "a new time makes macOS read the file again")
        XCTAssertEqual(after[1], before[1], "and only that file")
        try assertAsks(a, touch, config)
        XCTAssertEqual(try a.text("prod/synced/token"), "another secret")

        // However the locks come, no time is one the file had before.
        var seen = [before[0], after[0]]
        for lock in [{ _ = try a.engine.lockGroup("prod") }, { _ = try a.engine.lockFile(self.config) },
                     { a.engine.lockNow("test"); try a.engine.unlock(password: nil) }, { _ = try a.engine.lockFile(self.config) }] {
            _ = try a.engine.unlockFile(config, password: nil)
            try lock()
            let time = try times()[0]
            XCTAssertFalse(seen.contains(time))
            seen.append(time)
        }
    }

    func testLockingTheGroupOrShrugLocksItsOpenFiles() throws {
        let (a, touch) = try macWithProd()
        _ = try a.engine.lockGroup("prod")
        _ = try a.engine.unlockFile(config, password: nil)
        XCTAssertEqual(try a.engine.lockGroup("prod"), "Locked prod", "there was something to lock")
        XCTAssertEqual(try a.engine.lockGroup("prod"), "prod is already locked")
        try assertAsks(a, touch, config)

        _ = try a.engine.unlockFile(config, password: nil)
        try a.engine.unlockGroup("prod", password: nil)
        XCTAssertEqual(open(a), [], "all of it is open")
        _ = try a.engine.lockGroup("prod")
        try assertAsks(a, touch, config)

        _ = try a.engine.unlockFile(config, password: nil)
        a.engine.lockNow("test")
        XCTAssertNil(a.engine.status().open)
        try a.engine.unlock(password: nil)
        XCTAssertEqual(open(a), [])
        try assertAsks(a, touch, config)
    }

    func testOneFingerprintUnlocksShrugAndTheFile() throws {
        let (a, touch) = try macWithProd()
        a.engine.lockNow("test")
        XCTAssertEqual(try a.engine.lockFile(config), "Shrug is locked, and every file with it")
        _ = try a.engine.unlockFile(config, password: nil)
        XCTAssertEqual(touch.prompts, ["unlock Shrug and unlock \(home(a))/\(config) for every program"])
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: false)])
        XCTAssertEqual(touch.prompts.count, 1)
    }

    func testWithoutAFingerprintAFileTakesTheShrugPassword() throws {
        let (a, _) = try macWithProd(touch: nil)
        _ = try a.engine.lockGroup("prod")
        let asked = try a.engine.answer(IPCRequest("unlock", ["file": config]))
        XCTAssertEqual(asked.code, "password-needed")
        assertSays("Wrong password", try a.engine.unlockFile(config, password: "not the password"))
        XCTAssertEqual(open(a), [])
        XCTAssertTrue(a.engine.handle(IPCRequest("unlock", ["file": config, "password": password])).ok)
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: false)])
    }

    func testWhatShrugSaysWhenThereIsNothingToOpenOrLock() throws {
        let (a, touch) = try macWithProd()
        try a.write("synced/plain", Data("in default".utf8))
        XCTAssertEqual(try a.engine.unlockFile(config, password: nil), "prod is unlocked, and \(config) with it")
        XCTAssertEqual(try a.engine.lockFile(config),
                       "Locked prod: a single file can't be locked while its whole group is unlocked")
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: false)])
        XCTAssertEqual(try a.engine.lockFile(config), "\(config) is already locked")
        XCTAssertEqual(try a.engine.unlockFile("default/synced/plain", password: nil),
                       "default/synced/plain is in the default group, which opens with Shrug")
        assertSays("default/synced/plain is in the default group, which locks with Shrug: 'shrug lock' locks everything",
                   try a.engine.lockFile("default/synced/plain"))
        for act in [{ try a.engine.unlockFile($0, password: nil) }, a.engine.lockFile] {
            assertSays("There is no file at \(home(a))/prod/synced/nope", try act("prod/synced/nope"))
            assertSays("There is no file at \(home(a))/nope/synced/x", try act("nope/synced/x"))
            assertSays("prod/synced/kube is a folder. Give the path of a file, or unlock the whole group: shrug unlock prod",
                       try act("prod/synced/kube"))
        }
        XCTAssertEqual(touch.prompts, [], "none of that asks")

        touch.answering { throw TouchIDError.cancelled }
        assertSays("\(config) stayed locked: Touch ID was cancelled", try a.engine.unlockFile(config, password: nil))
        XCTAssertEqual(open(a), [])
    }

    func testStatusAndTheMenuShowWhatIsOpenAndEndIt() throws {
        let (a, touch) = try macWithProd()
        _ = try a.engine.lockGroup("prod")
        _ = try a.engine.unlockFile(config, password: nil)
        let info = try XCTUnwrap(a.engine.status().open?.first)
        XCTAssertEqual(info, OpenInfo(id: info.id, path: config))
        XCTAssertTrue(StatusMenu(a.engine.status()).lines.contains(
            .action("  \(config): every program (click to lock)", .revoke(info.id))))
        a.engine.endAccess(info.id)
        XCTAssertEqual(open(a), [])
        XCTAssertEqual(a.engine.status().lastEvent, "Locked \(config)")
        try assertAsks(a, touch, config)
    }

    /// Approvals that end on their own, for a terminal or a few seconds.
    func testAnApprovalCoversWhatItWasGivenForAndEndsOnItsOwn() throws {
        let (a, _) = try macWithProd()
        _ = try a.engine.lockGroup("prod")
        let access = a.engine.access!
        let tab = Caller.Terminal(device: 1, leader: 10, leaderStarted: 100, name: "ttys001")
        func from(_ terminal: Caller.Terminal) -> Caller {
            Caller(pid: 1, version: 1, chain: [], terminal: terminal, signer: .none)
        }
        let other = Caller.Terminal(device: 2, leader: 10, leaderStarted: 100, name: "ttys002")
        let sign = AccessUse.sign(user: nil, server: nil, forwarded: false)
        access.isRunning = { _, _ in true }

        try access.add(.terminal(tab), config, key: nil, signOnly: true, until: nil, stamp: access.locks)
        XCTAssertNotNil(access.key(config, for: from(tab), use: sign))
        XCTAssertNil(access.key(config, for: from(tab), use: .read), "signing isn't reading")
        XCTAssertNil(access.key(config, for: from(other), use: sign))
        XCTAssertNil(access.key(config, for: nil, use: sign))
        XCTAssertNil(access.key(config, for: from(tab), use: .sign(user: nil, server: nil, forwarded: true)),
                     "a request from another computer isn't the terminal's")
        access.isRunning = { _, _ in false }
        XCTAssertNil(access.key(config, for: from(tab), use: sign), "the terminal closed")
        XCTAssertEqual(open(a), [])

        try access.add(.everyone, config, key: nil, signOnly: false, until: a.engine.clock.now().addingTimeInterval(5),
                       stamp: access.locks)
        XCTAssertNotNil(access.key(config, for: nil, use: .read))
        XCTAssertFalse(access.isUnlocked(config), "it can still be unlocked for longer")
        let before = try a.fs.getattr(a.lookup(config)).get().mtime
        time.advance(5)
        access.expire()
        XCTAssertNil(access.key(config, for: nil, use: .read))
        XCTAssertNotEqual(try a.fs.getattr(a.lookup(config)).get().mtime, before)
    }

    // MARK: - Every kind of file

    func testFilesInLocalAndRemoteAndEmptyOnesOpenToo() throws {
        let (a, touch) = try macWithProd()
        try a.write("prod/local/only-here", Data("this Mac".utf8))
        try a.write("prod/remote/dump", bytes(200_000))
        try a.write("prod/remote/other", bytes(70_000))
        try a.write("prod/synced/empty", Data())
        try a.write("prod/remote/empty", Data())
        a.sync()
        _ = try a.engine.lockGroup("prod")
        XCTAssertEqual(a.store.entry("prod/remote/dump")?.cached, false)
        for path in ["prod/local/only-here", "prod/remote/dump", "prod/synced/empty", "prod/remote/empty"] {
            _ = try a.engine.unlockFile(path, password: nil)
        }
        let prompts = touch.prompts.count
        XCTAssertEqual(try a.text("prod/local/only-here"), "this Mac")
        XCTAssertEqual(try a.read("prod/remote/dump"), bytes(200_000))
        for path in ["prod/synced/empty", "prod/remote/empty"] {
            XCTAssertEqual(try a.fs.read(a.lookup(path), offset: 0, count: 100, a.ctx).get().0, Data())
        }
        XCTAssertEqual(touch.prompts.count, prompts)

        _ = try a.engine.lockFile("prod/remote/dump")
        try assertAsks(a, touch, "prod/remote/dump")
        try offline {
            assertSays("Can't reach the storage, and prod/remote/other isn't on this Mac",
                       try a.engine.unlockFile("prod/remote/other", password: nil))
            XCTAssertFalse(open(a)?.contains("prod/remote/other") ?? true)
            _ = try a.engine.unlockFile(config, password: nil)
            XCTAssertEqual(try a.text(config), "prod cluster", "what is on this Mac opens without the storage")
        }
    }

    // MARK: - Other Macs

    func testANewVersionFromAnotherMacLocksTheFileAgain() throws {
        let (a, _) = try macWithProd()
        let paths = [config, "prod/synced/empty", "prod/remote/dump"]
        try a.write(paths[1], Data())
        try a.write(paths[2], Data("remote v1".utf8))
        a.sync()
        let (b, touch) = try joining()
        b.sync()
        for path in paths { _ = try b.engine.unlockFile(path, password: password) }
        XCTAssertEqual(try b.text(paths[2]), "remote v1")

        for path in paths {
            try a.write(path, Data("version 2".utf8))
            a.sync()
            b.sync()
            XCTAssertEqual(b.engine.status().lastEvent, "\(path) changed on another Mac and locked again")
            try assertAsks(b, touch, path)
        }
        XCTAssertEqual(open(b), [])
        for path in paths {
            _ = try b.engine.unlockFile(path, password: nil)
            XCTAssertEqual(try b.text(path), "version 2")
        }
        let log = try String(contentsOf: b.paths.logFile, encoding: .utf8)
        XCTAssertFalse(log.contains("kube") || log.contains("dump"), "the log never names files")
    }

    /// The pass brings the new version after the key was worked out, and before it is used.
    func testAVersionThatArrivesDuringTheApprovalIsNotOpened() throws {
        let (a, _) = try macWithProd()
        try a.write("prod/remote/dump", Data("remote v1".utf8))
        a.sync()
        let groupKey = try XCTUnwrap(a.engine.knownGroup("prod")).record.keyring.open(password: password)
        let (b, touch) = try joining()
        b.sync()
        try b.engine.unlockGroup("prod", password: password)
        _ = try b.engine.lockGroup("prod")
        for path in [config, "prod/remote/dump"] {
            let access = b.engine.access!
            let stamp = access.locks
            let old = try access.derive(path, group: groupKey)
            try a.write(path, Data("version 2".utf8))
            a.sync()
            b.sync()
            try access.add(.everyone, path, key: old, signOnly: false, until: nil, stamp: stamp)
            XCTAssertTrue(isRefused(b.fs.read(try b.lookup(path), offset: 0, count: 100, b.ctx)))
            XCTAssertEqual(open(b), [])
            try assertAsks(b, touch, path)
        }
    }

    /// The upload began while the group was unlocked, and its copy has a new file id.
    func testAnUploadThatEndsAfterTheFileWasOpenedLocksItAgain() throws {
        let (a, touch) = try macWithProd()
        let busy = try busyStorage(a)
        try a.engine.unlockGroup("prod", password: nil)
        try a.write(config, Data("edited here".utf8))
        busy.after(.upload) { [config] in
            _ = try? a.engine.lockGroup("prod")
            _ = try? a.engine.unlockFile(config, password: nil)
            XCTAssertEqual(try? a.text(config), "edited here")
        }
        a.sync()
        XCTAssertEqual(a.engine.status().lastEvent, "\(config) finished uploading and locked again")
        try assertAsks(a, touch, config)
        _ = try a.engine.unlockFile(config, password: nil)
        XCTAssertEqual(try a.text(config), "edited here")
    }

    // MARK: - An approval and a lock at once

    func testTheLaterOfAnApprovalAndALockWins() throws {
        let (a, touch) = try macWithProd()
        _ = try a.engine.lockGroup("prod")

        // Locked while the prompt is up, and then the finger.
        for lock in [{ _ = try a.engine.lockFile(self.config) }, { _ = try a.engine.lockGroup("prod") }, { a.engine.lockNow("test") }] {
            touch.answering { try lock() }
            _ = try a.engine.unlockFile(config, password: nil)
            touch.answering {}
            XCTAssertTrue(a.engine.isUnlocked)
            XCTAssertEqual(try a.text(config), "prod cluster")
        }

        // The finger or the password, and then a lock before the approval took effect: here while
        // Shrug, which was locked too, opens its storage.
        for password in [nil, password] {
            for lock in [{ _ = try a.engine.lockFile(self.config) }, { _ = try a.engine.lockGroup("prod") }] {
                for unlock in [{ _ = try a.engine.unlockFile(self.config, password: password) },
                               { try a.engine.unlockGroup("prod", password: password) }] {
                    a.engine.lockNow("test")
                    a.engine.makeStorage = {
                        try lock()
                        return try Storage.make($0, $1)
                    }
                    XCTAssertThrowsError(try unlock()) {
                        XCTAssertTrue("\($0)".contains("was locked again before it finished unlocking"), "\($0)")
                    }
                    a.engine.makeStorage = Storage.make
                    XCTAssertEqual(open(a), [])
                    XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: false)])
                    XCTAssertNil(a.engine.access.key(config, for: nil, use: .read))
                }
            }
        }
    }

    /// A read that was let through, with the lock landing before its answer: it is refused, and
    /// leaves nothing of the file in memory for a later one.
    func testAReadThatMeetsTheLockIsRefused() throws {
        let (a, touch) = try macWithProd()
        try a.write("prod/remote/dump", bytes(200_000))
        a.sync()
        let busy = try busyStorage(a)
        for lock in [{ _ = try a.engine.lockFile("prod/remote/dump") }, { _ = try a.engine.lockGroup("prod") },
                     { a.engine.lockNow("test"); try a.engine.unlock(password: nil) }] {
            _ = try a.engine.unlockFile("prod/remote/dump", password: nil)
            let id = try a.lookup("prod/remote/dump")
            busy.after(.get) { XCTAssertNotNil(try? lock()) }
            XCTAssertTrue(isRefused(a.fs.read(id, offset: 0, count: 100, a.ctx)))

            _ = try a.engine.unlockFile("prod/remote/dump", password: nil)
            try offline {
                guard case .failure(.io) = a.fs.read(try a.lookup("prod/remote/dump"), offset: 0, count: 100, a.ctx) else {
                    return XCTFail("the content came from memory")
                }
            }
            _ = try a.engine.lockFile("prod/remote/dump")
        }
        try assertAsks(a, touch, "prod/remote/dump")
    }
}

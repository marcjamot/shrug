import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// Stands in for macOS: the test says what the screen shows.
final class FakeScreen: @unchecked Sendable {
    private let lock = NSLock()
    private var state: ScreenState? = ScreenState(locked: false, ours: true)

    func show(_ s: ScreenState?) {
        lock.lock()
        state = s
        lock.unlock()
    }

    var watch: ScreenWatch {
        ScreenWatch { [self] in
            lock.lock()
            defer { lock.unlock() }
            return state
        }
    }
}

/// Shrug locks when the screen does, even if the notification for it never arrives.
/// (`checkScreen` runs every second; the tests call it directly.)
final class ScreenLockTests: ShrugTestCase {
    static let open = ScreenState(locked: false, ours: true)
    static let locked = ScreenState(locked: true, ours: true)
    static let otherUser = ScreenState(locked: false, ours: false)

    /// A set-up, unlocked Mac with a file, and the screen it looks at.
    func unlockedMac() throws -> (Mac, FakeScreen) {
        let screen = FakeScreen()
        let a = mac("a", screen: screen.watch)
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        try a.write("synced/key", Data("secret".utf8))
        XCTAssertTrue(a.engine.isUnlocked)
        return (a, screen)
    }

    func testAMissedScreenLockIsCaught() throws {
        let (a, screen) = try unlockedMac()
        a.engine.checkScreen()
        XCTAssertTrue(a.engine.isUnlocked, "nothing changed: stays unlocked")

        screen.show(nil)
        a.engine.checkScreen()
        XCTAssertTrue(a.engine.isUnlocked, "macOS not saying anything is not a reason to lock")

        screen.show(ScreenLockTests.locked)
        a.engine.checkScreen()
        XCTAssertFalse(a.engine.isUnlocked, "the screen locked without a notification: the next look locks")
        XCTAssertEqual(try a.names("synced"), [], "and names are hidden again")
    }

    func testSwitchingToAnotherUserLocks() throws {
        let (a, screen) = try unlockedMac()
        a.engine.checkScreen()
        screen.show(ScreenLockTests.otherUser)
        a.engine.checkScreen()
        XCTAssertFalse(a.engine.isUnlocked)
    }

    func testUnlockingWhileTheScreenIsLockedHolds() throws {
        let (a, screen) = try unlockedMac()
        screen.show(ScreenLockTests.locked)
        a.engine.lockNow("screen locked") // the notification, on time

        // Unlocking on purpose while the screen stays locked (over SSH, say) holds.
        try a.engine.unlock(password: password)
        a.engine.checkScreen()
        XCTAssertTrue(a.engine.isUnlocked, "the screen was already locked when you unlocked")

        screen.show(ScreenLockTests.open)
        a.engine.checkScreen()
        XCTAssertTrue(a.engine.isUnlocked, "the screen opening doesn't lock")

        screen.show(ScreenLockTests.locked)
        a.engine.checkScreen()
        XCTAssertFalse(a.engine.isUnlocked, "but the next time it locks, Shrug does too")
    }

    func testALockedShrugDoesntAskAboutTheScreen() throws {
        let (a, screen) = try unlockedMac()
        a.engine.lockNow("test")
        screen.show(ScreenLockTests.locked)
        a.engine.checkScreen()
        screen.show(ScreenLockTests.open)
        try a.engine.unlock(password: password)
        a.engine.checkScreen()
        XCTAssertTrue(a.engine.isUnlocked, "what the screen did while locked doesn't count after unlocking")
    }

    // MARK: - Away from the screen

    /// The questions a locked Mac asks: fingerprint prompts, and password dialogs (each closed
    /// unanswered at once).
    final class Questions: @unchecked Sendable {
        let touch = FakeTouchID()
        private let lock = NSLock()
        private var asked: [String] = []

        var passwords: [String] {
            lock.lock()
            defer { lock.unlock() }
            return asked
        }

        func askPassword(_ why: String, _ group: String?, _ isOver: () -> Bool, _ answer: (String?) throws -> Void) {
            lock.lock()
            asked.append(why)
            lock.unlock()
            try? answer(nil)
        }
    }

    /// A set-up Mac with a Touch ID copy and a file, locked; its screen; what it asks.
    func lockedMac() throws -> (Mac, FakeScreen, Questions) {
        let screen = FakeScreen()
        let q = Questions()
        let a = mac("a", touchID: q.touch, screen: screen.watch)
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        try a.write("synced/key", Data("secret".utf8))
        a.engine.lockNow("test")
        a.engine.askPassword = q.askPassword
        return (a, screen, q)
    }

    /// Where Touch ID would hand over to the password, neither is asked.
    func assertRefusedWithoutAsking(_ away: ScreenState, file: StaticString = #filePath, line: UInt = #line) throws {
        let (a, screen, q) = try lockedMac()
        q.touch.answering { throw TouchIDError.usePassword("no fingerprint in reach") }
        screen.show(away)
        guard case .failure(.acces) = a.fs.lookup(3, "key") else {
            return XCTFail("refused, as after a refusal", file: file, line: line)
        }
        XCTAssertFalse(a.engine.isUnlocked, file: file, line: line)
        XCTAssertEqual(q.touch.prompts, [], "no fingerprint prompt nobody can answer", file: file, line: line)
        XCTAssertEqual(q.passwords, [], "and no password dialog waiting when you're back", file: file, line: line)
    }

    func testBehindTheLockScreenAProgramIsRefusedWithoutAsking() throws {
        try assertRefusedWithoutAsking(ScreenLockTests.locked)
    }

    func testWithAnotherUserAtTheScreenAProgramIsRefusedWithoutAsking() throws {
        try assertRefusedWithoutAsking(ScreenLockTests.otherUser)
    }

    /// A locked group on a network that keeps Shrug unlocked behind the lock screen: nobody is
    /// asked there either, and a question that was showing goes when the screen locks.
    func testBehindTheLockScreenNobodyIsAskedAboutALockedGroup() throws {
        let screen = FakeScreen()
        let (a, touch) = try macWithProd(screen: screen.watch)
        _ = try a.engine.lockGroup("prod")
        let window = FakePrompter { _ in nil }
        a.engine.prompter = window
        let program = Caller(pid: 90, version: 1, chain: [.init(pid: 90, started: 1, path: "/bin/cat")], terminal: nil, signer: .none)
        func ask() -> String {
            do {
                _ = try a.engine.asking.secret(config, for: program, shownAs: "cat", use: .read)
                return "allowed"
            } catch { return "\(error)" }
        }
        let away = "The screen is locked or someone else is using this Mac, so Shrug can't ask you. Try again when you're back."

        let answered = expectation(description: "refused")
        Thread {
            XCTAssertEqual(ask(), away)
            answered.fulfill()
        }.start()
        XCTAssertTrue(eventually { window.isShowing })
        screen.show(ScreenLockTests.locked)
        wait(for: [answered], timeout: 10)
        XCTAssertFalse(window.isShowing)

        XCTAssertEqual(ask(), away)
        XCTAssertTrue(isRefused(a.fs.read(try a.lookup(config), offset: 0, count: 100, a.ctx)))
        XCTAssertEqual(window.questions.count, 1)
        XCTAssertEqual(a.engine.status().lastEvent, "Stayed locked while you were away: cat asked for \(home(a))/\(config)",
                       "recorded, once")
        XCTAssertTrue(a.engine.isUnlocked)

        screen.show(ScreenLockTests.open)
        window.answering { _ in .allow(.once, .fingerprint) }
        XCTAssertEqual(ask(), "allowed", "it doesn't count as a no")
        XCTAssertEqual(touch.prompts.count, 1)
    }

    func testBackAtTheScreenTheNextAccessAsks() throws {
        let (a, screen, q) = try lockedMac()
        q.touch.answering { throw TouchIDError.cancelled }
        screen.show(ScreenLockTests.locked)
        for _ in 0..<5 {
            guard case .failure(.acces) = a.fs.lookup(3, "key") else { return XCTFail("refused") }
            time.advance(1)
        }

        screen.show(ScreenLockTests.open)
        q.touch.answering {}
        guard case .success = a.fs.lookup(3, "key") else { return XCTFail("asks at once: no refusal carried over") }
        XCTAssertEqual(q.touch.prompts.count, 1)
        XCTAssertTrue(a.engine.isUnlocked)
    }

    func testNotKnowingTheScreenAsksAsBefore() throws {
        let (a, screen, q) = try lockedMac()
        screen.show(nil)
        guard case .success = a.fs.lookup(3, "key") else { return XCTFail("a fingerprint unlocks") }
        XCTAssertEqual(q.touch.prompts.count, 1, "macOS not saying anything is not a reason to refuse")
    }

    func testRefusalsAwayFromTheScreenAreRecordedOnce() throws {
        let (a, screen, q) = try lockedMac()
        q.touch.answering { throw TouchIDError.cancelled }
        func recorded() throws -> Int {
            try String(contentsOf: a.paths.logFile, encoding: .utf8)
                .split(separator: "\n").filter { $0.contains("stayed locked") }.count
        }
        var redrawn = 0
        RunLoop.main.run(until: Date().addingTimeInterval(0.1))
        a.engine.onChange = { redrawn += 1 }

        // A background program reading every second, while you're away.
        screen.show(ScreenLockTests.locked)
        for _ in 0..<30 {
            _ = a.fs.lookup(3, "key")
            time.advance(1)
        }
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        XCTAssertEqual(try recorded(), 1, "one line in the log, not one per read")
        XCTAssertEqual(redrawn, 1, "one redraw of the menu")
        let shown = try XCTUnwrap(a.engine.lastEventText)
        XCTAssertTrue(shown.hasPrefix("Stayed locked"), shown)
        XCTAssertFalse(try String(contentsOf: a.paths.logFile, encoding: .utf8).contains("synced/key"), "the log names no file")

        // Back at the screen, then away again: that's a new time away.
        screen.show(ScreenLockTests.open)
        a.engine.screenUnlocked()
        screen.show(ScreenLockTests.locked)
        for _ in 0..<30 {
            _ = a.fs.lookup(3, "key")
            time.advance(1)
        }
        XCTAssertEqual(try recorded(), 2)
    }
}

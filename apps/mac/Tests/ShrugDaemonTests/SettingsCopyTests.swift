import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// This Mac's settings are kept as two copies, so one the disk damaged or lost is put right
/// from the other at the next unlock.
final class SettingsCopyTests: ShrugTestCase {
    /// A set-up Mac with something in every part of its settings, locked.
    func lockedMac() throws -> Mac {
        let a = mac("a", network: FakeNetwork(TrustedNetworkTests.home).watch)
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "work-laptop", create: true)
        _ = try a.engine.use("work")
        try a.putHome(".ssh/id_test", "TEST KEY\n")
        _ = try a.engine.add(path: a.home(".ssh/id_test").path, target: nil, cls: nil)
        _ = try a.engine.trust(name: "home", password: password)
        a.engine.lockNow("test")
        return a
    }

    func assertEverythingThere(_ a: Mac, file: StaticString = #filePath, line: UInt = #line) {
        let s = a.engine.status()
        XCTAssertTrue(s.unlocked, file: file, line: line)
        XCTAssertEqual(s.device, "work-laptop", file: file, line: line)
        XCTAssertEqual(s.storage, storage.summary, file: file, line: line)
        XCTAssertEqual(s.profile, "work", file: file, line: line)
        XCTAssertEqual(s.links.map(\.path), ["~/.ssh/id_test"], file: file, line: line)
        XCTAssertEqual(s.links.map(\.state), ["ok"], file: file, line: line)
        XCTAssertEqual(s.trusted, ["home"], file: file, line: line)
    }

    /// The notices about the settings' copy standing in.
    func copyNotices(_ a: Mac) -> [String] {
        a.engine.status().notices.filter { $0.contains("settings") }
    }

    /// Overwrites some bytes in the middle, as a failing disk would.
    func damage(_ url: URL) throws {
        var data = try Data(contentsOf: url)
        for i in 20..<36 { data[i] ^= 0xFF }
        try data.write(to: url)
    }

    func testADamagedFirstCopyIsReplacedFromTheSecond() throws {
        let a = try lockedMac()
        try damage(a.paths.stateFile)
        try a.engine.unlock(password: password)
        assertEverythingThere(a)
        XCTAssertEqual(copyNotices(a).count, 1, "you're told")

        // Told once: the next unlock finds both copies good.
        a.engine.lockNow("test")
        try a.engine.unlock(password: password)
        assertEverythingThere(a)
        XCTAssertEqual(copyNotices(a).count, 1)
    }

    func testAMissingFirstCopyIsReplacedFromTheSecond() throws {
        let a = try lockedMac()
        try FileManager.default.removeItem(at: a.paths.stateFile)
        try a.engine.unlock(password: password)
        assertEverythingThere(a)
        XCTAssertTrue(FileManager.default.fileExists(atPath: a.paths.stateFile.path), "made again")
        XCTAssertEqual(copyNotices(a).count, 1)
        try assertSameCopies(a)
    }

    func assertSameCopies(_ a: Mac, file: StaticString = #filePath, line: UInt = #line) throws {
        XCTAssertEqual(try Data(contentsOf: a.paths.stateFile), try Data(contentsOf: a.paths.stateCopy),
                       "the copies are the same again", file: file, line: line)
    }

    func testBothCopiesAreWrittenTheSame() throws {
        let a = try lockedMac()
        try assertSameCopies(a)
        try a.engine.unlock(password: password)
        _ = try a.engine.untrust(name: "home")
        try assertSameCopies(a)
    }

    func testTheDamagedCopyIsHealed() throws {
        let a = try lockedMac()
        try damage(a.paths.stateFile)
        try a.engine.unlock(password: password)
        try assertSameCopies(a)
        XCTAssertEqual(copyNotices(a), [SealedFile.copyUsed], "in so many words")
    }

    func testADamagedSecondCopyIsReplacedQuietly() throws {
        let a = try lockedMac()
        try damage(a.paths.stateCopy)
        try a.engine.unlock(password: password)
        assertEverythingThere(a)
        try assertSameCopies(a)
        XCTAssertEqual(copyNotices(a), [], "nothing was lost, so nothing to tell")
    }

    /// Every install from before the copy: it gets one at its next unlock.
    func testAMissingSecondCopyIsMadeQuietly() throws {
        let a = try lockedMac()
        try FileManager.default.removeItem(at: a.paths.stateCopy)
        try a.engine.unlock(password: password)
        assertEverythingThere(a)
        try assertSameCopies(a)
        XCTAssertEqual(copyNotices(a), [])
    }

    func testWithBothCopiesDamagedTheUnlockSaysWhatToDo() throws {
        let a = try lockedMac()
        try damage(a.paths.stateFile)
        try damage(a.paths.stateCopy)
        XCTAssertThrowsError(try a.engine.unlock(password: password)) {
            XCTAssertEqual("\($0)", SealedFile.bothUnusable)
        }
        XCTAssertFalse(a.engine.isUnlocked)
        XCTAssertTrue(SealedFile.bothUnusable.contains("damaged"))
        XCTAssertTrue(SealedFile.bothUnusable.contains("run ./setup"))

        // One damaged and the other gone is no better.
        try FileManager.default.removeItem(at: a.paths.stateCopy)
        XCTAssertThrowsError(try a.engine.unlock(password: password)) {
            XCTAssertEqual("\($0)", SealedFile.bothUnusable)
        }
        try FileManager.default.removeItem(at: a.paths.stateFile)
        XCTAssertThrowsError(try a.engine.unlock(password: password)) {
            XCTAssertTrue("\($0)".contains("missing"), "\($0)")
            XCTAssertTrue("\($0)".contains("run ./setup"), "\($0)")
        }
    }

    /// Shrug stopped after writing the first copy, before the second: the first is the newer.
    func testACrashBetweenTheTwoWritesKeepsTheNewer() throws {
        let a = try lockedMac()
        let older = try Data(contentsOf: a.paths.stateCopy)
        try a.engine.unlock(password: password)
        _ = try a.engine.untrust(name: "home")
        a.engine.lockNow("test")
        try older.write(to: a.paths.stateCopy)

        try a.engine.unlock(password: password)
        XCTAssertEqual(a.engine.status().trusted, [], "the newer copy is used")
        try assertSameCopies(a)
        XCTAssertEqual(copyNotices(a), [])
    }

    /// The upgrade steps read and write the settings through the same two copies.
    func testTheUpgradeStepsUseBothCopies() throws {
        let a = try lockedMac()
        let keys = try a.engine.openKeys(password: password)
        let files = LocalUpgrade(paths: a.paths, keys: VaultKeys(master: keys.master), localKey: keys.local)
        try damage(a.paths.stateFile)
        var settings = try files.state()
        XCTAssertEqual(settings["deviceName"] as? String, "work-laptop")
        try assertSameCopies(a)

        settings["deviceName"] = "renamed"
        try files.writeState(settings)
        try assertSameCopies(a)
        try a.engine.unlock(password: password)
        XCTAssertEqual(a.engine.status().device, "renamed")
    }
}

import CryptoKit
import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// Stands in for one Mac's security chip: only it opens what it sealed.
final class FakeChip: ChipSeal, @unchecked Sendable {
    private let key = SymmetricKey(size: .bits256)
    var isAvailable: Bool

    init(available: Bool = true) { isAvailable = available }

    func seal(_ data: Data) throws -> ChipSealed {
        ChipSealed(key: "", ephemeral: "", sealed: try ShrugCrypto.seal(data, key: key, aad: Data()).base64EncodedString())
    }

    func open(_ s: ChipSealed) throws -> Data {
        guard let sealed = Data(base64Encoded: s.sealed), let plain = try? ShrugCrypto.open(sealed, key: key, aad: Data())
        else { throw ShrugError("This Mac's security chip can't open it") }
        return plain
    }
}

/// ~/.shrug/keyring.json is sealed by the Mac's security chip on top of the Shrug password,
/// so a copy of it is no use for guessing the password anywhere else.
final class KeyringTests: ShrugTestCase {
    func testTheKeyringOpensOnlyOnTheMacThatMadeIt() throws {
        let a = mac("a")
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        let file = try Data(contentsOf: a.paths.keyringFile)
        guard case .chip = try JSONFile.decode(KeyringFile.self, from: file) else { return XCTFail("not sealed") }
        XCTAssertFalse(String(decoding: file, as: UTF8.self).contains("wrappedKey"), "nothing to guess the password against")

        // This Mac's ~/.shrug on another Mac: a backup restored there, or a copied disk.
        let other = Mac.paths(root, "other")
        try FileManager.default.createDirectory(at: other.home, withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: a.paths.state, to: other.state)
        let b = mac("other")
        XCTAssertThrowsError(try b.engine.unlock(password: password)) {
            XCTAssertTrue("\($0)".contains("run ./setup"), "says what to do: \($0)")
        }
        XCTAssertFalse(b.engine.isUnlocked)

        // Here, it still takes the password.
        a.engine.lockNow("test")
        XCTAssertThrowsError(try a.engine.unlock(password: "not the password"))
        try a.engine.unlock(password: password)
        XCTAssertTrue(a.engine.isUnlocked)
    }

    func testAKeyringFromBeforeTheChipIsSealedAtTheNextUnlock() throws {
        let chip = FakeChip(available: false) // as an older Shrug left it
        let touch = FakeTouchID()
        let a = mac("a", touchID: touch, chip: chip)
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        guard case .plain = try JSONFile.load(KeyringFile.self, from: a.paths.keyringFile) else { return XCTFail() }
        a.engine.lockNow("test")

        // A fingerprint unlock is enough: sealing doesn't need the password.
        chip.isAvailable = true
        try a.engine.unlock(password: nil)
        XCTAssertTrue(a.engine.isUnlocked)
        guard case .chip = try JSONFile.load(KeyringFile.self, from: a.paths.keyringFile) else { return XCTFail("not sealed") }

        a.engine.lockNow("test")
        try a.engine.unlock(password: password)
        XCTAssertTrue(a.engine.isUnlocked, "the sealed keyring opens with the password")
    }

    func testWithoutAChipThePasswordAloneProtectsTheKeyring() throws {
        let a = mac("a", chip: FakeChip(available: false))
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        a.engine.lockNow("test")
        try a.engine.unlock(password: password)
        XCTAssertTrue(a.engine.isUnlocked)
        guard case .plain = try JSONFile.load(KeyringFile.self, from: a.paths.keyringFile) else { return XCTFail() }
    }

    /// A set-up Mac with a file in local/, locked.
    func lockedMac(touchID: TouchIDKeyStore? = nil, chip: ChipSeal = FakeChip()) throws -> Mac {
        let a = mac("a", touchID: touchID, chip: chip)
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        try a.write("local/only-here.txt", Data("this Mac only".utf8))
        a.engine.lockNow("test")
        return a
    }

    func assertUnlocked(_ a: Mac, file: StaticString = #filePath, line: UInt = #line) throws {
        XCTAssertTrue(a.engine.isUnlocked, file: file, line: line)
        XCTAssertEqual(try a.text("local/only-here.txt"), "this Mac only", "this Mac's own key is the same", file: file, line: line)
    }

    /// The notices about the keys file's copy standing in.
    func copyNotices(_ a: Mac) -> [String] {
        a.engine.status().notices.filter { $0.contains("keys") }
    }

    /// Overwrites some bytes in the middle, as a failing disk would.
    func damage(_ url: URL) throws {
        var data = try Data(contentsOf: url)
        for i in 40..<56 { data[i] ^= 0x55 }
        try data.write(to: url)
    }

    func testADamagedKeysFileIsReplacedFromItsCopy() throws {
        let a = try lockedMac()
        try damage(a.paths.keyringFile)
        try a.engine.unlock(password: password)
        try assertUnlocked(a)
        XCTAssertEqual(copyNotices(a).count, 1, "you're told")
    }

    func testWithTheKeysFileMissingTheMacIsStillSetUp() throws {
        let a = try lockedMac()
        try FileManager.default.removeItem(at: a.paths.keyringFile)
        XCTAssertTrue(a.paths.isSetUp)
        XCTAssertTrue(a.engine.status().setUp)
        XCTAssertThrowsError(try a.engine.setup(storage, nil, password: password, deviceName: "a", create: false)) {
            XCTAssertTrue("\($0)".contains("already set up"), "\($0)")
        }
        XCTAssertThrowsError(try a.engine.probe(storage, nil))
        try a.engine.unlock(password: password)
        try assertUnlocked(a)
        XCTAssertTrue(FileManager.default.fileExists(atPath: a.paths.keyringFile.path), "made again")
        XCTAssertEqual(copyNotices(a).count, 1)
    }

    func assertSameCopies(_ a: Mac, file: StaticString = #filePath, line: UInt = #line) throws {
        XCTAssertEqual(try Data(contentsOf: a.paths.keyringFile), try Data(contentsOf: a.paths.keyringCopy),
                       "the copies are the same again", file: file, line: line)
    }

    func testTheDamagedKeysFileIsHealed() throws {
        let a = try lockedMac()
        try assertSameCopies(a)
        try damage(a.paths.keyringFile)
        try a.engine.unlock(password: password)
        try assertSameCopies(a)
        XCTAssertEqual(copyNotices(a), [Engine.keysCopyUsed], "in so many words")
        guard case .chip = try JSONFile.load(KeyringFile.self, from: a.paths.keyringFile) else { return XCTFail("not sealed") }

        a.engine.lockNow("test")
        try a.engine.unlock(password: password)
        XCTAssertEqual(copyNotices(a).count, 1, "told once")
    }

    func testADamagedKeysCopyIsReplacedQuietly() throws {
        let a = try lockedMac()
        try damage(a.paths.keyringCopy)
        try a.engine.unlock(password: password)
        try assertUnlocked(a)
        try assertSameCopies(a)
        XCTAssertEqual(copyNotices(a), [])
    }

    /// Every install from before the copy: it gets one at its next unlock, by password or fingerprint.
    func testAMissingKeysCopyIsMadeQuietly() throws {
        let a = try lockedMac()
        try FileManager.default.removeItem(at: a.paths.keyringCopy)
        XCTAssertTrue(a.paths.isSetUp)
        try a.engine.unlock(password: password)
        try assertUnlocked(a)
        try assertSameCopies(a)
        XCTAssertEqual(copyNotices(a), [])

        let touch = FakeTouchID()
        let b = try {
            let b = mac("b", touchID: touch)
            _ = try b.engine.setup(storage, nil, password: password, deviceName: "b", create: false)
            b.engine.lockNow("test")
            return b
        }()
        try FileManager.default.removeItem(at: b.paths.keyringCopy)
        try b.engine.unlock(password: nil)
        XCTAssertTrue(b.engine.isUnlocked)
        try assertSameCopies(b)
        XCTAssertEqual(touch.prompts.count, 1, "one fingerprint, nothing more")
    }

    func testAFingerprintUnlockHealsTheKeysFileToo() throws {
        let touch = FakeTouchID()
        let a = try lockedMac(touchID: touch)
        try damage(a.paths.keyringFile)
        try a.engine.unlock(password: nil)
        try assertUnlocked(a)
        try assertSameCopies(a)
        XCTAssertEqual(copyNotices(a), [Engine.keysCopyUsed])
    }

    func testWithBothKeysFilesDamagedTheUnlockSaysWhatToDo() throws {
        let a = try lockedMac()
        try damage(a.paths.keyringFile)
        try damage(a.paths.keyringCopy)
        XCTAssertThrowsError(try a.engine.unlock(password: password)) {
            XCTAssertEqual("\($0)", Engine.keysUnusable)
        }
        XCTAssertFalse(a.engine.isUnlocked)
        XCTAssertTrue(Engine.keysUnusable.contains("damaged"))
        XCTAssertTrue(Engine.keysUnusable.contains("run ./setup"))
        try FileManager.default.removeItem(at: a.paths.keyringCopy)
        XCTAssertThrowsError(try a.engine.unlock(password: password)) {
            XCTAssertEqual("\($0)", Engine.keysUnusable, "one damaged and the other gone")
        }
        XCTAssertTrue(a.paths.isSetUp, "setting up again over it takes moving ~/.shrug away")
    }

    func testAWrongPasswordChangesNothing() throws {
        let a = try lockedMac()
        try FileManager.default.removeItem(at: a.paths.keyringCopy)
        let before = try Data(contentsOf: a.paths.keyringFile)
        XCTAssertThrowsError(try a.engine.unlock(password: "not the password")) {
            XCTAssertEqual("\($0)", "Wrong password")
        }
        XCTAssertEqual(try Data(contentsOf: a.paths.keyringFile), before)
        XCTAssertFalse(FileManager.default.fileExists(atPath: a.paths.keyringCopy.path), "only a right password writes")
        XCTAssertThrowsError(try a.engine.trust(name: "x", password: "not the password"))
    }

    /// A keys file taken to another Mac opens nowhere, whichever copy is tried.
    func testNeitherCopyOpensOnAnotherMac() throws {
        let a = try lockedMac()
        for gone in [nil, a.paths.keyringFile.lastPathComponent, a.paths.keyringCopy.lastPathComponent] {
            let other = Mac.paths(root, "other")
            try? FileManager.default.removeItem(at: other.home)
            try FileManager.default.createDirectory(at: other.home, withIntermediateDirectories: true)
            try FileManager.default.copyItem(at: a.paths.state, to: other.state)
            if let gone { try FileManager.default.removeItem(at: other.state.appendingPathComponent(gone)) }
            let b = mac("other")
            XCTAssertThrowsError(try b.engine.unlock(password: password)) {
                XCTAssertTrue("\($0)".contains("copied from another Mac"), "\($0)")
            }
            XCTAssertFalse(b.engine.isUnlocked)
        }
    }

    /// Shrug stopped between sealing the first copy and the second: the first is the newer.
    func testACrashWhileSealingKeepsTheSealedCopy() throws {
        let chip = FakeChip(available: false)
        let a = try lockedMac(chip: chip)
        let plain = try Data(contentsOf: a.paths.keyringCopy)
        chip.isAvailable = true
        try a.engine.unlock(password: password)
        a.engine.lockNow("test")
        guard case .chip = try JSONFile.load(KeyringFile.self, from: a.paths.keyringCopy) else { return XCTFail("not sealed") }
        try plain.write(to: a.paths.keyringCopy)

        try a.engine.unlock(password: password)
        try assertSameCopies(a)
        guard case .chip = try JSONFile.load(KeyringFile.self, from: a.paths.keyringCopy) else { return XCTFail("not sealed") }
        XCTAssertEqual(copyNotices(a), [])
    }

    /// Without a chip a copy is plain JSON, which can be damaged and still read: then only the
    /// password tells which copy is right, and nothing is rewritten without it.
    func testAPlainCopyThatStillReadsIsOnlyJudgedByThePassword() throws {
        let touch = FakeTouchID()
        let a = try lockedMac(touchID: touch, chip: FakeChip(available: false))
        var keys = try LocalUpgrade.object(Data(contentsOf: a.paths.keyringFile))
        var vault = try XCTUnwrap(keys["vault"] as? [String: Any])
        var wrapped = Array(try XCTUnwrap(vault["wrappedKey"] as? String))
        wrapped[10] = wrapped[10] == "A" ? "B" : "A"
        vault["wrappedKey"] = String(wrapped)
        keys["vault"] = vault
        try LocalUpgrade.data(keys).write(to: a.paths.keyringFile)
        let damaged = try Data(contentsOf: a.paths.keyringFile)
        let good = try Data(contentsOf: a.paths.keyringCopy)

        try a.engine.unlock(password: nil)
        XCTAssertTrue(a.engine.isUnlocked)
        XCTAssertEqual(try Data(contentsOf: a.paths.keyringFile), damaged)
        XCTAssertEqual(try Data(contentsOf: a.paths.keyringCopy), good, "the good copy is kept")

        a.engine.lockNow("test")
        try a.engine.unlock(password: password)
        try assertUnlocked(a)
        XCTAssertEqual(try Data(contentsOf: a.paths.keyringFile), good)
        try assertSameCopies(a)
        XCTAssertEqual(copyNotices(a), [Engine.keysCopyUsed])
    }
}

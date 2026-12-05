import CryptoKit
import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// Upgrading what older Shrugs left behind. Each fixture in Fixtures/ is a vault (a storage
/// folder) and one Mac's ~/.shrug exactly as that format's Shrug wrote them, with the password
/// "fixture password" (KDF at 1000 iterations), all holding the same things:
///   synced/ssh/id_fixture   "FIXTURE PRIVATE KEY\n", linked from ~/.ssh/id_fixture (profile "work")
///   synced/docs/note.txt    "a note\n"
///   synced/big.bin          bytes(140_000, seed: 1)
///   synced/rotated.txt      "token-version-2", after "token-version-1" went up
///   synced/gone.txt         deleted (a delete marker)
///   remote/archive.bin      bytes(70_000, seed: 2), only in the bucket
///   local/only-here.txt     "this Mac only\n"
///   synced/pending.txt      "not uploaded yet", still waiting to upload
///
/// format2 was made by Shrug e17cd90, the last format-2 version, and format3 by 49826da, the
/// last format-3 one. format3 also holds two of the ._ files macOS adds, which Shrug saved like
/// any other file until format 4: synced/docs/._note.txt and local/._only-here.txt. format4 was
/// made by a9e551b, the last format-4 one. Up to format 4 there were no groups: the three folders
/// were at the top of ~/Shrug, which is where a fixture's Mac has its link pointing (see `install`).
///
/// Before changing a format, write a fixture of the current one with the current code:
///   FIXTURE_OUT=$PWD/Tests/ShrugDaemonTests/Fixtures/format<N> swift test --filter testWriteCurrentFormatFixture
final class MigrationTests: ShrugTestCase {
    let fixturePassword = "fixture password"

    /// Makes a fixture of the current format at `dest`.
    func writeFixture(to dest: URL) throws {
        let work = root.appendingPathComponent("fixture-work")
        let workBucket = work.appendingPathComponent("bucket")
        try FileManager.default.createDirectory(at: workBucket, withIntermediateDirectories: true)
        // No security chip: a fixture opens on any Mac, in this test and in later ones.
        let m = Mac(work, "mac", clock: time, chip: FakeChip(available: false))
        _ = try m.engine.setup(StorageConfig(kind: "folder", path: workBucket.path), nil, password: fixturePassword,
                               deviceName: "fixture-mac", create: true)
        _ = try m.engine.use("work")
        try m.putHome(".ssh/id_fixture", "FIXTURE PRIVATE KEY\n")
        _ = try m.engine.add(path: m.home(".ssh/id_fixture").path, target: nil, cls: nil)
        try m.mkdirs("synced/docs")
        try m.write("synced/docs/note.txt", Data("a note\n".utf8))
        try m.write("synced/big.bin", bytes(140_000, seed: 1))
        try m.write("synced/rotated.txt", Data("token-version-1".utf8))
        try m.write("synced/gone.txt", Data("deleted later".utf8))
        try m.write("remote/archive.bin", bytes(70_000, seed: 2))
        try m.write("local/only-here.txt", Data("this Mac only\n".utf8))
        // What macOS adds next to a file that has extended attributes (gone again by the lock below).
        try m.write("synced/docs/._note.txt", bytes(4096, seed: 3))
        try m.write("local/._only-here.txt", bytes(4096, seed: 4))
        m.sync()
        try m.write("synced/rotated.txt", Data("token-version-2".utf8))
        try m.remove("synced/gone.txt")
        m.sync()
        try m.write("synced/pending.txt", Data("not uploaded yet".utf8))
        XCTAssertEqual(m.engine.status().waiting, 1)
        m.engine.lockNow("fixture")

        try? FileManager.default.removeItem(at: dest)
        try FileManager.default.createDirectory(at: dest.appendingPathComponent("mac"), withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: workBucket, to: dest.appendingPathComponent("bucket"))
        try FileManager.default.copyItem(at: m.paths.state, to: dest.appendingPathComponent("mac/state"))
        for leftover in ["bucket/.lock", "mac/state/shrug.log"] {
            try? FileManager.default.removeItem(at: dest.appendingPathComponent(leftover))
        }
    }

    func testWriteCurrentFormatFixture() throws {
        guard let out = ProcessInfo.processInfo.environment["FIXTURE_OUT"] else { throw XCTSkip("Set FIXTURE_OUT to write a fixture") }
        try writeFixture(to: URL(fileURLWithPath: out))
    }

    func fixture(_ name: String) throws -> URL {
        try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: nil, subdirectory: "Fixtures"))
    }

    /// Puts a fixture's Mac in this test's folder, pointed at a copy of its bucket (copied once,
    /// so several Macs can share it), with its links in place as they were on that Mac.
    func install(_ source: URL, as name: String = "mac") throws -> Mac {
        if try FileManager.default.contentsOfDirectory(atPath: bucket.path).isEmpty {
            for item in try FileManager.default.contentsOfDirectory(atPath: source.appendingPathComponent("bucket").path) {
                try FileManager.default.copyItem(at: source.appendingPathComponent("bucket/\(item)"),
                                                 to: bucket.appendingPathComponent(item))
            }
        }
        let state = Mac.paths(root, name).state
        try FileManager.default.createDirectory(at: state.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: source.appendingPathComponent("mac/state"), to: state)
        let m = mac(name)

        // The fixture's Mac used its own bucket folder; this one uses the copy.
        let keys = try JSONFile.load(LocalKeys.self, from: m.paths.keyringFile)
        let local = try keys.local.open(password: fixturePassword)
        var settings = try LocalUpgrade.object(XCTUnwrap(SealedFile.state.read(m.paths, key: local)))
        var storage = try XCTUnwrap(settings["storage"] as? [String: Any])
        storage["path"] = bucket.path
        settings["storage"] = storage
        try SealedFile.state.write(LocalUpgrade.data(settings), m.paths, key: local)
        try FileManager.default.removeItem(at: m.paths.stateCopy) // one copy, as the fixture had

        let link = m.home(".ssh/id_fixture")
        try FileManager.default.createDirectory(at: link.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: m.paths.mount.appendingPathComponent("synced/ssh/id_fixture"))
        return m
    }

    var vaultFormat: Int? {
        let record = try? LocalUpgrade.object(Data(contentsOf: bucket.appendingPathComponent(VaultKeys.keyringKey)))
        return record?["version"] as? Int
    }

    /// The content file ids of every file object in the bucket.
    func contentFileIDs() throws -> Set<String> {
        var ids: Set<String> = []
        for name in try FileManager.default.contentsOfDirectory(atPath: bucket.appendingPathComponent("f").path) {
            let data = try Data(contentsOf: bucket.appendingPathComponent("f/\(name)"))
            let start = Int(ObjectFormat.contentOffset)
            if data.count > start, let id = EncFormat.fileID(fromHeader: data.subdata(in: start..<data.count)) {
                ids.insert(id.hex)
            }
        }
        return ids
    }

    /// What this Mac has its own copy of.
    func assertLocalCopies(_ m: Mac, file: StaticString = #filePath, line: UInt = #line) throws {
        XCTAssertEqual(try m.text("synced/ssh/id_fixture"), "FIXTURE PRIVATE KEY\n", file: file, line: line)
        XCTAssertEqual(try m.read("synced/big.bin"), bytes(140_000, seed: 1), file: file, line: line)
        XCTAssertEqual(try m.text("synced/pending.txt"), "not uploaded yet", file: file, line: line)
        XCTAssertEqual(try m.text("local/only-here.txt"), "this Mac only\n", file: file, line: line)
    }

    /// The fixtures hold one copy of each record: the second is made at the first unlock.
    func assertBothCopies(_ m: Mac, file: StaticString = #filePath, line: UInt = #line) throws {
        XCTAssertEqual(try Data(contentsOf: m.paths.stateCopy), try Data(contentsOf: m.paths.stateFile),
                       "the settings have their copy", file: file, line: line)
        XCTAssertEqual(try Data(contentsOf: m.paths.keyringCopy), try Data(contentsOf: m.paths.keyringFile),
                       "and so does the keys file", file: file, line: line)
    }

    func assertFixtureContents(_ m: Mac, file: StaticString = #filePath, line: UInt = #line) throws {
        XCTAssertEqual(try m.text("synced/ssh/id_fixture"), "FIXTURE PRIVATE KEY\n", file: file, line: line)
        XCTAssertEqual(try m.text("synced/docs/note.txt"), "a note\n", file: file, line: line)
        XCTAssertEqual(try m.read("synced/big.bin"), bytes(140_000, seed: 1), file: file, line: line)
        XCTAssertEqual(try m.text("synced/rotated.txt"), "token-version-2", file: file, line: line)
        XCTAssertEqual(try m.text("synced/pending.txt"), "not uploaded yet", file: file, line: line)
        XCTAssertEqual(try m.read("remote/archive.bin"), bytes(70_000, seed: 2), file: file, line: line)
        XCTAssertEqual(try m.names("synced"), ["big.bin", "docs", "pending.txt", "rotated.txt", "ssh"], file: file, line: line)
    }

    func testTheCurrentFormatNeedsNoUpgrade() throws {
        let made = root.appendingPathComponent("fixture")
        try writeFixture(to: made)
        let m = try install(made)
        let before = try FolderStorage(root: bucket).list(prefix: "f/").map(\.version)
        try m.engine.unlock(password: fixturePassword)
        m.sync()
        XCTAssertNil(m.engine.status().problem)
        XCTAssertEqual(try Migrations.localFormat(m.paths), Migrations.current)
        XCTAssertEqual(vaultFormat, Migrations.current)
        try assertFixtureContents(m)
        let objects = try FolderStorage(root: bucket).list(prefix: "f/")
        XCTAssertEqual(objects.count, before.count + 1, "only the waiting file went up")
    }

    func testFormat2Upgrades() throws {
        let m = try install(fixture("format2"))
        XCTAssertEqual(try Migrations.localFormat(m.paths), 2)
        XCTAssertEqual(vaultFormat, 2)
        let oldIDs = try contentFileIDs()

        try m.engine.unlock(password: fixturePassword)
        XCTAssertEqual(try Migrations.localFormat(m.paths), Migrations.current, "this Mac's files upgrade on unlock")
        guard case .chip = try JSONFile.load(KeyringFile.self, from: m.paths.keyringFile) else {
            return XCTFail("the keyring is sealed by the security chip on unlock")
        }
        try assertBothCopies(m)
        XCTAssertEqual(try m.text("local/only-here.txt"), "this Mac only\n")
        m.sync()
        XCTAssertNil(m.engine.status().problem)
        XCTAssertEqual(vaultFormat, Migrations.current, "the vault upgrades in the first pass")
        try assertFixtureContents(m)
        XCTAssertEqual(m.engine.status().waiting, 0, "what was waiting went up")
        m.engine.reconcile()
        let status = m.engine.status()
        XCTAssertEqual(status.profile, "work")
        XCTAssertEqual(status.links.map(\.path), ["~/.ssh/id_fixture"])
        XCTAssertEqual(status.links.map(\.state), ["ok"])

        // Every file object is sealed again: a fresh file id that its header names.
        let newIDs = try contentFileIDs()
        XCTAssertTrue(newIDs.isDisjoint(with: oldIDs), "no file id from format 2 is left")
        for name in try FileManager.default.contentsOfDirectory(atPath: bucket.appendingPathComponent("f").path) {
            XCTAssertNoThrow(try ObjectFormat.verifiedHeader(of: bucket.appendingPathComponent("f/\(name)"),
                                                             keys: m.store.keys, objectKey: "f/\(name)"))
        }

        // A Mac that joins now sees all of it.
        let b = mac("b")
        _ = try b.engine.setup(storage, nil, password: fixturePassword, deviceName: "b", create: false)
        b.sync()
        try assertFixtureContents(b)
        XCTAssertEqual(try b.names("local"), [])
    }

    func testFormat3Upgrades() throws {
        let m = try install(fixture("format3"))
        XCTAssertEqual(try Migrations.localFormat(m.paths), 3)
        XCTAssertEqual(vaultFormat, 3)
        func copies(_ dir: URL) throws -> Int { try FileManager.default.contentsOfDirectory(atPath: dir.path).count }
        XCTAssertEqual(try copies(m.paths.objectStore), 6)
        XCTAssertEqual(try copies(m.paths.localStore), 2)

        try m.engine.unlock(password: fixturePassword)
        XCTAssertEqual(try Migrations.localFormat(m.paths), Migrations.current, "this Mac's files upgrade on unlock")
        XCTAssertTrue(FileManager.default.fileExists(atPath: m.paths.journalFile.path), "the index has its journal")
        try assertBothCopies(m)
        try assertLocalCopies(m)
        XCTAssertEqual(try m.names("synced/docs"), ["note.txt"], "the ._ files macOS added are gone")
        XCTAssertEqual(try m.names("local"), ["only-here.txt"])
        XCTAssertEqual(try copies(m.paths.objectStore), 5, "and so is their content")
        XCTAssertEqual(try copies(m.paths.localStore), 1)
        XCTAssertEqual(m.engine.status().waiting, 1, "what was waiting to upload still is")

        m.sync()
        XCTAssertNil(m.engine.status().problem)
        XCTAssertEqual(vaultFormat, Migrations.current, "the vault upgrades in the first pass")
        try assertFixtureContents(m)
        XCTAssertEqual(m.engine.status().waiting, 0)
        m.engine.reconcile()
        XCTAssertEqual(m.engine.status().links.map(\.state), ["ok"])

        // Changes from here go to the journal, and are there after a lock.
        try m.write("synced/docs/new.txt", Data("after the upgrade".utf8))
        try m.remove("local/only-here.txt")
        m.engine.lockNow("test")
        try m.engine.unlock(password: fixturePassword)
        XCTAssertEqual(try m.text("synced/docs/new.txt"), "after the upgrade")
        XCTAssertEqual(try m.names("local"), [])
        try assertFixtureContents(m)

        // A Mac that joins now sees all of it.
        m.sync()
        let b = mac("b")
        _ = try b.engine.setup(storage, nil, password: fixturePassword, deviceName: "b", create: false)
        b.sync()
        try assertFixtureContents(b)
        XCTAssertEqual(try b.names("synced/docs"), ["new.txt", "note.txt"])
    }

    /// Format 5 brought groups. What a format-4 Shrug wrote is the default group's, as it is:
    /// nothing is sealed or uploaded again, and only the links move to where the files show now.
    func testFormat4UpgradesIntoTheDefaultGroup() throws {
        let m = try install(fixture("format4"))
        XCTAssertEqual(try Migrations.localFormat(m.paths), 4)
        XCTAssertEqual(vaultFormat, 4)
        let before = try FolderStorage(root: bucket).list(prefix: "f/")
        let ids = try contentFileIDs()
        let link = m.home(".ssh/id_fixture")
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: link.path),
                       m.paths.mount.appendingPathComponent("synced/ssh/id_fixture").path)

        try m.engine.unlock(password: fixturePassword)
        XCTAssertEqual(try Migrations.localFormat(m.paths), Migrations.current, "this Mac's files upgrade on unlock")
        try assertBothCopies(m)
        try assertLocalCopies(m)
        XCTAssertEqual(try m.names(""), [VaultFS.neverIndex, "default"])
        XCTAssertEqual(try m.names("default"), ["local", "synced", "remote"])
        XCTAssertEqual(try m.names("local"), ["only-here.txt"])
        XCTAssertNil(m.engine.status().groups?.first, "there are no other groups yet")
        XCTAssertEqual(m.engine.status().waiting, 1, "what was waiting to upload still is")

        m.sync()
        XCTAssertNil(m.engine.status().problem)
        XCTAssertEqual(vaultFormat, Migrations.current, "the vault upgrades in the first pass")
        try assertFixtureContents(m)
        XCTAssertEqual(m.engine.status().waiting, 0)
        let after = try FolderStorage(root: bucket).list(prefix: "f/")
        XCTAssertEqual(after.count, before.count + 1, "only the waiting file went up")
        for o in before { XCTAssertEqual(after.first { $0.key == o.key }?.version, o.version, "nothing was uploaded again") }
        XCTAssertTrue(ids.isSubset(of: try contentFileIDs()), "or sealed again")

        // The link from before there were groups points at where its file shows now.
        m.engine.reconcile()
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: link.path),
                       m.paths.mount.appendingPathComponent("default/synced/ssh/id_fixture").path)
        let status = m.engine.status()
        XCTAssertEqual(status.links.map(\.path), ["~/.ssh/id_fixture"])
        XCTAssertEqual(status.links.map(\.target), ["default/synced/ssh/id_fixture"])
        XCTAssertEqual(status.links.map(\.state), ["ok"])

        // Groups work from here, for this Mac and one that joins.
        _ = try m.engine.createGroup("prod", password: fixturePassword)
        try m.rename("synced/docs/note.txt", "prod/synced/note.txt")
        m.sync()
        let b = mac("b")
        _ = try b.engine.setup(storage, nil, password: fixturePassword, deviceName: "b", create: false)
        b.sync()
        XCTAssertEqual(try b.text("synced/ssh/id_fixture"), "FIXTURE PRIVATE KEY\n")
        XCTAssertEqual(try b.read("remote/archive.bin"), bytes(70_000, seed: 2))
        XCTAssertEqual(try b.names("synced/docs"), [])
        try b.engine.unlockGroup("prod", password: fixturePassword)
        XCTAssertEqual(try b.text("prod/synced/note.txt"), "a note\n")
    }

    /// Another Mac still on format 4 when the vault is already upgraded: only its own files upgrade.
    func testASecondFormat4MacUpgradesAfterTheVaultDid() throws {
        let first = try install(fixture("format4"), as: "first")
        try first.engine.unlock(password: fixturePassword)
        first.sync()
        _ = try first.engine.createGroup("prod", password: fixturePassword)
        try first.write("prod/synced/new", Data("made after the upgrade".utf8))
        first.sync()

        let second = try install(fixture("format4"), as: "second")
        try second.engine.unlock(password: fixturePassword)
        second.sync()
        XCTAssertNil(second.engine.status().problem)
        XCTAssertEqual(try Migrations.localFormat(second.paths), Migrations.current)
        try assertFixtureContents(second)
        XCTAssertEqual(second.engine.status().groups, [GroupInfo(name: "prod", unlocked: false)])
        try second.engine.unlockGroup("prod", password: fixturePassword)
        XCTAssertEqual(try second.text("prod/synced/new"), "made after the upgrade")
    }

    /// An index that doesn't open is no reason to stop: the upgrade steps take it as missing,
    /// and the store rebuilds the list of files (see StoreCheck).
    func testFormat3WithADamagedIndexStillUnlocks() throws {
        let m = try install(fixture("format3"))
        var index = try Data(contentsOf: m.paths.indexFile)
        for i in (index.count / 2)..<(index.count / 2 + 16) { index[i] ^= 0xA5 }
        try index.write(to: m.paths.indexFile)

        try m.engine.unlock(password: fixturePassword)
        XCTAssertEqual(try Migrations.localFormat(m.paths), Migrations.current)
        XCTAssertTrue(FileManager.default.fileExists(atPath: m.paths.damagedIndexFile.path))
        m.sync()
        XCTAssertNil(m.engine.status().problem)
        XCTAssertEqual(vaultFormat, Migrations.current)
        XCTAssertEqual(try m.text("synced/ssh/id_fixture"), "FIXTURE PRIVATE KEY\n")
        XCTAssertEqual(try m.text("synced/docs/note.txt"), "a note\n")
        XCTAssertEqual(try m.read("synced/big.bin"), bytes(140_000, seed: 1))
        XCTAssertEqual(try m.text("synced/rotated.txt"), "token-version-2")
        XCTAssertEqual(try m.read("remote/archive.bin"), bytes(70_000, seed: 2))
        func recovered(_ dir: String) throws -> [String] {
            try m.store.tree(dir).filter { $0.1.kind == .file }.map { try m.text($0.0) }
        }
        XCTAssertTrue(try recovered("local/recovered").contains("this Mac only\n"))
        // What never went up is kept, the ._ file format 3 still saved among it.
        XCTAssertEqual(try recovered("synced/recovered").count, 2)
        XCTAssertTrue(try recovered("synced/recovered").contains("not uploaded yet"))
        XCTAssertEqual(m.engine.status().waiting, 0)
    }

    /// The upgrade stopped after the index was converted, before the format number went up:
    /// the step runs again on what it already converted.
    func testTheFormat4StepIsSafeToRepeat() throws {
        let m = try install(fixture("format3"))
        try m.engine.unlock(password: fixturePassword)
        m.engine.lockNow("test")
        try Migrations.setLocalFormat(3, m.paths)
        try FileManager.default.removeItem(at: m.paths.journalFile)

        try m.engine.unlock(password: fixturePassword)
        XCTAssertEqual(try Migrations.localFormat(m.paths), Migrations.current)
        try assertLocalCopies(m)
        XCTAssertEqual(try m.names("synced/docs"), ["note.txt"])
        m.sync()
        XCTAssertNil(m.engine.status().problem)
        try assertFixtureContents(m)
    }

    func testAnInterruptedUpgradeCarriesOn() throws {
        let m = try install(fixture("format2"))
        try offline {
            try m.engine.unlock(password: fixturePassword)
            m.sync()
        }
        XCTAssertEqual(try Migrations.localFormat(m.paths), Migrations.current)
        XCTAssertEqual(vaultFormat, 2, "offline, the vault waits")
        try assertLocalCopies(m)

        let objects = bucket.appendingPathComponent("f")
        chmod(objects.path, 0o500)
        m.sync()
        chmod(objects.path, 0o700)
        XCTAssertNotNil(m.engine.status().problem)
        XCTAssertEqual(vaultFormat, 2, "a failed upgrade leaves the vault as it was")
        try assertLocalCopies(m) // nothing syncs with a vault that isn't upgraded yet

        m.sync()
        XCTAssertNil(m.engine.status().problem)
        XCTAssertEqual(vaultFormat, Migrations.current)
        try assertFixtureContents(m)
    }

    func testAnotherOldMacUpgradesOnlyItsOwnFiles() throws {
        let first = try install(fixture("format2"), as: "first")
        try first.engine.unlock(password: fixturePassword)
        first.sync()
        XCTAssertEqual(vaultFormat, Migrations.current)
        let keyring = try FolderStorage(root: bucket).list(prefix: "m/keyring").first?.version
        let ids = try contentFileIDs()

        let second = try install(fixture("format2"), as: "second")
        try second.engine.unlock(password: fixturePassword)
        second.sync()
        XCTAssertNil(second.engine.status().problem)
        XCTAssertEqual(try Migrations.localFormat(second.paths), Migrations.current)
        try assertFixtureContents(second)
        XCTAssertEqual(try FolderStorage(root: bucket).list(prefix: "m/keyring").first?.version, keyring,
                       "the vault is upgraded once")
        XCTAssertLessThanOrEqual(ids.subtracting(try contentFileIDs()).count, 1,
                                 "nothing is sealed again but the file this Mac had waiting")
    }

    func testNewerFormatsAreRefused() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/x", Data("x".utf8))
        a.sync()

        // This Mac's own files from a newer Shrug.
        a.engine.lockNow("test")
        try Migrations.setLocalFormat(Migrations.current + 1, a.paths)
        XCTAssertThrowsError(try a.engine.unlock(password: password)) { error in
            XCTAssertTrue("\(error)".contains("newer Shrug"), "\(error)")
        }

        // A vault from a newer Shrug: nothing is read or written.
        let keyring = bucket.appendingPathComponent(VaultKeys.keyringKey)
        var record = try LocalUpgrade.object(Data(contentsOf: keyring))
        record["version"] = Migrations.current + 1
        try tamper(keyring, LocalUpgrade.data(record))
        try b.write("synced/y", Data("y".utf8))
        b.sync()
        XCTAssertTrue(b.engine.status().problem?.contains("newer Shrug") == true)
        XCTAssertEqual(b.engine.status().waiting, 1)
        XCTAssertEqual(try b.names("synced"), ["y"], "nothing was taken from it either")

        let c = mac("c")
        XCTAssertThrowsError(try c.engine.setup(storage, nil, password: password, deviceName: "c", create: false))
    }

    func testStepsCountUpOneFormatAtATime() {
        XCTAssertEqual(Migrations.steps.map(\.format), Array((Migrations.oldest + 1)...Migrations.current))
    }
}

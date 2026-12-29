import XCTest
@testable import ShrugCore
@testable import ShrugDaemon
import ShrugNFS

/// Moving files and folders in ~/Shrug, and what a crash in the middle of a move leaves.
final class MoveTests: ShrugTestCase {
    /// Starts again with an empty bucket and no Macs, for a test that tries several cases.
    func startOver() throws {
        try FileManager.default.removeItem(at: root)
        try FileManager.default.createDirectory(at: bucket, withIntermediateDirectories: true)
    }

    func objectFile(_ m: Mac, _ path: String) -> URL {
        m.paths.objectStore.appendingPathComponent(String(m.store.objectKey(path).dropFirst(2)))
    }

    func contentNames(_ dir: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { StoreCheck.isContent($0) }.sorted()
    }

    func notices(_ m: Mac) -> [String] { m.engine.status().notices }

    /// Every file at or below `dir`, with its content.
    func files(_ m: Mac, under dir: String) throws -> [String: Data] {
        var out: [String: Data] = [:]
        for (p, e) in m.store.tree(dir) where e.kind == .file && !e.unsaved { out[p] = try m.read(p) }
        return out
    }

    /// Takes a copy of `m`'s ~/.shrug when a move reaches `step`.
    func crash(_ m: Mac, at step: Store.MoveStep) -> URL {
        let copy = root.appendingPathComponent("crash-\(UUID().uuidString)")
        let state = m.paths.state
        m.store.moveStep = {
            guard $0 == step else { return }
            do { try snapshot(state, to: copy) } catch { XCTFail("no copy: \(error)") }
        }
        return copy
    }

    /// The same Mac after a crash at the moment `copy` was taken: only what was on the disk then.
    func restarted(_ m: Mac, from copy: URL) throws -> Mac {
        m.store.moveStep = nil
        try FileManager.default.removeItem(at: m.paths.state)
        try FileManager.default.moveItem(at: copy, to: m.paths.state)
        let again = Mac(root, Store.name(m.paths.home.path), clock: time, chip: m.chip)
        try again.engine.unlock(password: password)
        return again
    }

    // MARK: - A crash in the middle of a move within a folder

    /// A synced file with an edit that hasn't uploaded, moved within synced/ (on its own, or in
    /// its folder). A crash at each step leaves it under its old name or its new one, with its
    /// content; nothing comes back under a made-up name, and the other name is gone.
    func testACrashAtEachStepOfAMoveLeavesTheFileUnderOneOfItsNames() throws {
        for step in [Store.MoveStep.copied, .placed, .saved] {
            for folder in [false, true] {
                let (a, b) = try twoMacs()
                try a.mkdirs("synced/drafts")
                try a.write("synced/drafts/plan.txt", Data("first draft".utf8))
                a.sync()
                b.sync()
                try offline { try a.write("synced/drafts/plan.txt", Data("edited offline".utf8)) }
                let (from, to) = folder ? ("synced/drafts", "synced/final") : ("synced/drafts/plan.txt", "synced/drafts/final.txt")
                let file = folder ? "/plan.txt" : ""
                let copy = crash(a, at: step)
                try a.rename(from, to)

                let again = try restarted(a, from: copy)
                let (here, gone) = step == .saved ? (to, from) : (from, to)
                let what = "\(step), \(folder ? "folder" : "file")"
                XCTAssertEqual(try again.text(here + file), "edited offline", what)
                XCTAssertNil(again.store.entry(gone + file), what)
                XCTAssertEqual(try files(again, under: "synced").count, 1, what)
                XCTAssertFalse(try again.names("synced").contains("recovered"), what)
                XCTAssertEqual(notices(again), [], what)
                XCTAssertEqual(try contentNames(again.paths.objectStore), [objectFile(again, here + file).lastPathComponent],
                               "the other name is gone from the store: \(what)")
                again.sync()
                b.sync()
                XCTAssertNil(again.engine.status().problem, what)
                XCTAssertEqual(try b.text(here + file), "edited offline", what)
                XCTAssertNil(b.store.entry(gone + file), what)
                try startOver()
            }
        }
    }

    /// Moving onto a file that's there: a crash at any step leaves the moved file under one of
    /// its names, or both, and never the replaced one deleted.
    func testACrashWhileReplacingAFileLeavesTheMovedFileUnderOneOfItsNames() throws {
        for step in [Store.MoveStep.copied, .placed, .saved] {
            let (a, b) = try twoMacs()
            try a.write("synced/config", Data("the old one".utf8))
            try a.write("synced/config.new", Data("the new one".utf8))
            a.sync()
            b.sync()
            let copy = crash(a, at: step)
            try a.rename("synced/config.new", "synced/config")
            XCTAssertEqual(try a.text("synced/config"), "the new one")

            let again = try restarted(a, from: copy)
            switch step {
            case .copied:
                XCTAssertEqual(try again.text("synced/config"), "the old one")
                XCTAssertEqual(try again.text("synced/config.new"), "the new one")
            case .placed:
                XCTAssertEqual(try again.text("synced/config"), "the new one", "an edit of it, as the move would make")
                XCTAssertEqual(try again.text("synced/config.new"), "the new one")
            case .saved:
                XCTAssertEqual(try again.text("synced/config"), "the new one")
                XCTAssertNil(again.store.entry("synced/config.new"))
            }
            XCTAssertFalse(try again.names("synced").contains("recovered"), "\(step)")
            XCTAssertEqual(notices(again), [], "\(step)")
            again.sync()
            b.sync()
            XCTAssertNil(again.engine.status().problem)
            XCTAssertEqual(try files(b, under: "synced"), try files(again, under: "synced"), "\(step)")
            try startOver()
        }
    }

    /// When the new name can't be made, the move fails and nothing changes.
    func testAMoveThatCantMakeTheNewNameChangesNothing() throws {
        let (a, _) = try twoMacs()
        try a.mkdirs("synced/dir")
        try a.write("synced/dir/one", Data("1".utf8))
        try a.write("synced/dir/two", Data("2".utf8))
        a.sync()
        let names = try contentNames(a.paths.objectStore)
        chmod(a.paths.objectStore.path, 0o500)
        defer { chmod(a.paths.objectStore.path, 0o700) }
        for (from, to) in [("synced/dir/one", "synced/dir/three"), ("synced/dir", "synced/moved")] {
            guard case .failure(.io) = a.fs.rename(try a.lookup(Store.parent(from)), Store.name(from),
                                                   try a.lookup(Store.parent(to)), Store.name(to), a.ctx) else {
                return XCTFail("\(from) should fail with an I/O error")
            }
        }
        chmod(a.paths.objectStore.path, 0o700)
        XCTAssertEqual(try contentNames(a.paths.objectStore), names)
        XCTAssertEqual(try a.names("synced/dir"), ["one", "two"])
        XCTAssertEqual(try a.text("synced/dir/one"), "1")
        XCTAssertEqual(a.engine.status().waiting, 0)
    }

    // MARK: - Moves between the three folders

    /// Every move from one of the three folders to another.
    let pairs: [(FileClass, FileClass)] = [(.local, .synced), (.local, .remote), (.synced, .local),
                                           (.remote, .local), (.synced, .remote), (.remote, .synced)]
    /// An older time than any the test clock gives: 2001-09-09.
    let older = NFSTime(sec: 1_000_000_000, nsec: 250_000_000)
    var olderDate: Date { Date(timeIntervalSince1970: 1_000_000_000.25) }

    func move(_ m: Mac, _ from: String, _ to: String) throws -> Result<Void, NFSStat> {
        m.fs.rename(try m.lookup(Store.parent(from)), Store.name(from), try m.lookup(Store.parent(to)), Store.name(to),
                    m.ctx)
    }

    /// What chmod +x and touch with a time ask.
    func makeExecutableAndOlder(_ m: Mac, _ path: String) throws {
        var attrs = NFSSetAttrs()
        attrs.mode = 0o755
        attrs.mtime = .client(older)
        try m.fs.setattr(try m.lookup(path), attrs, m.ctx).get()
    }

    func localNames(_ m: Mac) throws -> [String] { try contentNames(m.paths.localStore) }
    func objectNames(_ m: Mac) throws -> [String] { try contentNames(m.paths.objectStore) }
    func objectName(_ m: Mac, _ path: String) -> String { objectFile(m, path).lastPathComponent }

    /// Files whose names start with ".tmp-" in the two stores.
    func temporaries(_ m: Mac) throws -> [String] {
        try [m.paths.localStore, m.paths.objectStore].flatMap {
            try FileManager.default.contentsOfDirectory(atPath: $0.path).filter { $0.hasPrefix(".tmp-") }
        }
    }

    /// A program saves by renaming a new file over the old one, and Shrug locks or can't save its
    /// index in the middle: both files are still there, also an edit that hasn't gone up, and the
    /// link and the other Mac keep theirs.
    func testAReplacingMoveThatIsInterruptedKeepsBothFiles() throws {
        let (a, b) = try twoMacsFollowing()
        try a.putHome(".config", "first")
        _ = try a.engine.add(path: a.home(".config").path, target: "synced/config", cls: nil)
        for (how, step) in [("lock", Store.MoveStep.copied), ("lock", .placed), ("disk", .copied), ("disk", .placed)] {
            for from in ["synced/config.new", "local/config.new"] {
                let what = "\(how), \(step), \(from)"
                try a.write("synced/config", Data("uploaded".utf8))
                a.sync()
                b.sync()
                try offline { try a.write("synced/config", Data("the old one".utf8)) }
                try a.write(from, Data("the new one".utf8))
                a.store.moveStep = {
                    guard $0 == step else { return }
                    if how == "lock" { a.engine.lockNow("test") } else { try? a.stopSaving() }
                }
                XCTAssertThrowsError(try a.rename(from, "synced/config"), what)
                if how == "lock" {
                    try a.engine.unlock(password: password)
                } else {
                    a.store.moveStep = nil
                    a.saveAgain()
                }
                XCTAssertEqual(try? a.text("synced/config"), "the old one", what)
                XCTAssertEqual(try a.text(from), "the new one", what)
                XCTAssertFalse(a.store.repair.changed, what)
                a.engine.reconcile()
                a.sync()
                b.sync()
                XCTAssertEqual(a.engine.stateCopy()?.links.count, 1, what)
                XCTAssertEqual(try? b.text("synced/config"), "the old one", what)

                try a.rename(from, "synced/config")
                XCTAssertEqual(try a.text("synced/config"), "the new one", what)
                a.sync()
                b.sync()
                XCTAssertEqual(try b.text("synced/config"), "the new one", what)
            }
        }
    }

    /// An upload of the file being replaced puts its sealed copy in the file's place when it's done:
    /// in the middle of the move that would be the old content over the new.
    func testNoUploadTouchesAFileWhileAnotherReplacesIt() throws {
        let (a, _) = try twoMacs()
        for from in ["synced/config.new", "local/config.new"] {
            try a.write("synced/config", Data("the old one".utf8))
            try a.write(from, Data("the new one".utf8))
            var steps = 0
            a.store.moveStep = { [store = a.store] step in
                steps += 1
                XCTAssertFalse(store.fileLock("synced/config").try(), "\(from), \(step)")
            }
            try a.rename(from, "synced/config")
            a.store.moveStep = nil
            XCTAssertEqual(steps, 3, from)
            XCTAssertEqual(try a.text("synced/config"), "the new one", from)
        }
    }

    /// A group is deleted while a file moves into it: the file stays where it was.
    func testAMoveIntoAGroupBeingDeletedKeepsTheFile() throws {
        let (a, _) = try twoMacs()
        _ = try a.engine.createGroup("prod", password: password)
        try a.write("synced/token", Data("secret".utf8))
        a.sync()
        a.store.moveStep = { if $0 == .placed { XCTAssertNotNil(try? a.engine.deleteGroup("prod")) } }
        XCTAssertThrowsError(try a.rename("synced/token", "prod/synced/token"))
        a.store.moveStep = nil
        XCTAssertEqual(try a.text("synced/token"), "secret")
        XCTAssertNil(a.store.entry("prod/synced/token"))
    }

    /// When the move can't be saved it fails, and the file keeps its old name, its copy and its
    /// place in the index: an old copy never goes before the index names the new one.
    func testAMoveThatCantBeSavedChangesNothing() throws {
        let (a, b) = try twoMacs()
        for (from, to) in [("synced/dir", "synced/moved"), ("synced/dir", "local/dir"), ("local/dir", "synced/dir")] {
            let what = "\(from) to \(to)"
            try a.mkdirs(from)
            try a.write(from + "/one", Data("1".utf8))
            try a.write(from + "/two", Data("2".utf8))
            a.sync()
            let before = try (contentNames(a.paths.objectStore), contentNames(a.paths.localStore))
            a.store.moveStep = { if $0 == .placed { try? a.stopSaving() } }
            XCTAssertThrowsError(try a.rename(from, to), what)
            a.store.moveStep = nil
            a.saveAgain()
            XCTAssertEqual(try files(a, under: from), [from + "/one": Data("1".utf8), from + "/two": Data("2".utf8)], what)
            XCTAssertFalse(a.store.exists(to), what)
            XCTAssertEqual(try contentNames(a.paths.objectStore), before.0, what)
            XCTAssertEqual(try contentNames(a.paths.localStore), before.1, what)

            try a.rename(from, to)
            XCTAssertEqual(try files(a, under: to), [to + "/one": Data("1".utf8), to + "/two": Data("2".utf8)], what)
            a.sync()
            b.sync()
            XCTAssertEqual(try files(b, under: "synced"), try files(a, under: "synced"), what)
            try a.remove(to + "/one")
            try a.remove(to + "/two")
        }
    }

    /// A file of several chunks. (Empty and small ones are in the folder that moves below.)
    func testAFileMovesBetweenAnyTwoFoldersWithItsContentModeAndTime() throws {
        let content = bytes(3 * EncFormat.chunkSize + 17)
        for (fromClass, toClass) in pairs {
            let (a, b) = try twoMacs()
            let from = "\(fromClass)/id_ed25519", to = "\(toClass)/id_work"
            let what = "\(from) to \(to)"
            try a.write(from, content)
            try makeExecutableAndOlder(a, from)
            a.sync()
            b.sync()
            if fromClass == .remote {
                XCTAssertEqual(a.store.entry(from)?.cached, false, "not on this Mac before the move: \(what)")
            }

            try a.rename(from, to)
            XCTAssertEqual(try a.read(to), content, what)
            XCTAssertNil(a.store.entry(from), what)
            let moved = try XCTUnwrap(a.store.entry(to), what)
            XCTAssertEqual(moved.mode, 0o700, what)
            XCTAssertEqual(moved.mtime, olderDate, what)
            XCTAssertEqual(moved.size, Int64(content.count), what)
            if toClass == .local {
                XCTAssertFalse(moved.dirty, "not waiting for anything: \(what)")
                XCTAssertNil(moved.version, what)
                XCTAssertEqual(try localNames(a), [try XCTUnwrap(moved.blob)], "under this Mac's key: \(what)")
                XCTAssertEqual(try objectNames(a), [], "nothing left in store/objects: \(what)")
            } else {
                XCTAssertTrue(moved.dirty, "waiting to upload: \(what)")
                XCTAssertNil(moved.blob, what)
                XCTAssertEqual(try objectNames(a), [objectName(a, to)], what)
                XCTAssertEqual(try localNames(a), [], "nothing left in store/local: \(what)")
            }
            if fromClass == .local {
                XCTAssertNil(a.store.rawEntry(from), what)
            } else {
                XCTAssertEqual(a.store.rawEntry(from)?.kind, .deleted, what)
                XCTAssertEqual(a.store.rawEntry(from)?.dirty, true, "deleted on the other Macs: \(what)")
            }
            let waiting = (toClass == .local ? 0 : 1) + (fromClass == .local ? 0 : 1)
            XCTAssertEqual(a.engine.status().waiting, waiting, "the new path, and a delete marker: \(what)")
            XCTAssertEqual(try temporaries(a), [], what)

            a.sync()
            b.sync()
            XCTAssertNil(a.engine.status().problem, what)
            XCTAssertEqual(a.engine.status().waiting, 0, what)
            XCTAssertNil(b.store.entry(from), what)
            XCTAssertEqual(try a.read(to), content, what)
            switch toClass {
            case .local:
                XCTAssertNil(b.store.rawEntry(to), "local/ never leaves this Mac: \(what)")
                XCTAssertEqual(try objectNames(a), [], what)
            case .synced:
                XCTAssertEqual(try objectNames(a), [objectName(a, to)], "kept on this Mac: \(what)")
            case .remote:
                XCTAssertEqual(a.store.entry(to)?.cached, false, "uploaded, it leaves this Mac: \(what)")
                XCTAssertEqual(try objectNames(a), [], what)
            }
            if toClass != .local {
                XCTAssertEqual(try b.read(to), content, what)
                XCTAssertEqual(b.store.entry(to)?.mode, 0o700, what)
                XCTAssertEqual(b.store.entry(to)?.mtime, olderDate, what)
            }
            try startOver()
        }
    }

    /// A folder with folders, files and an unsaved file in it moves in one go.
    func testAFolderMovesBetweenAnyTwoFoldersWithEverythingInIt() throws {
        for (fromClass, toClass) in pairs {
            let (a, b) = try twoMacs()
            let from = "\(fromClass)/project", to = "\(toClass)/project"
            let what = "\(from) to \(to)"
            try a.mkdirs(from + "/keys/old")
            try a.write(from + "/notes.txt", Data("read me".utf8))
            try a.write(from + "/keys/big.bin", bytes(2 * EncFormat.chunkSize + 5))
            try a.write(from + "/keys/empty", Data())
            try a.write(from + "/._notes.txt", bytes(4096))
            a.sync()
            b.sync()

            try a.rename(from, to)
            let expected = [to + "/notes.txt": Data("read me".utf8), to + "/keys/big.bin": bytes(2 * EncFormat.chunkSize + 5),
                            to + "/keys/empty": Data()]
            XCTAssertEqual(try files(a, under: to), expected, what)
            XCTAssertEqual(try a.read(to + "/._notes.txt"), bytes(4096), "the unsaved file came along: \(what)")
            XCTAssertEqual(try a.names(to), ["keys", "notes.txt"], what)
            XCTAssertEqual(try a.names(to + "/keys"), ["big.bin", "empty", "old"], what)
            XCTAssertEqual(a.store.tree(from).count, 0, what)
            XCTAssertFalse(try a.names("\(fromClass)").contains("project"), what)
            if toClass == .local {
                XCTAssertEqual(try localNames(a).count, 3, what)
                XCTAssertEqual(try objectNames(a), [], what)
                XCTAssertFalse(a.store.tree(to).contains { $0.1.dirty }, what)
            } else {
                XCTAssertEqual(try objectNames(a), expected.keys.map { objectName(a, $0) }.sorted(), what)
                XCTAssertEqual(try localNames(a), [], what)
            }
            XCTAssertEqual(try temporaries(a), [], what)

            a.sync()
            b.sync()
            XCTAssertNil(a.engine.status().problem, what)
            XCTAssertEqual(a.engine.status().waiting, 0, what)
            XCTAssertEqual(try files(a, under: to), expected, what)
            XCTAssertNil(b.store.entry(from), what)
            XCTAssertEqual(b.store.tree(from).count, 0, "deleted on the other Mac: \(what)")
            XCTAssertEqual(try files(b, under: to), toClass == .local ? [:] : expected, what)
            try startOver()
        }
    }

    /// Moving onto a file replaces it, whichever folders the two are in.
    func testMovingOntoAFileReplacesItInAnyPair() throws {
        for (fromClass, toClass) in pairs {
            let (a, b) = try twoMacs()
            let from = "\(fromClass)/config.new", to = "\(toClass)/config"
            let what = "\(from) onto \(to)"
            try a.write(to, Data("the old one".utf8))
            try a.write(from, Data("the new one".utf8))
            a.sync()
            b.sync()

            try a.rename(from, to)
            XCTAssertEqual(try a.text(to), "the new one", what)
            XCTAssertNil(a.store.entry(from), what)
            if toClass == .local {
                let blob = try XCTUnwrap(a.store.entry(to)?.blob)
                XCTAssertEqual(try localNames(a), [blob], "the old one's copy is gone: \(what)")
                XCTAssertEqual(try objectNames(a), [], what)
            } else {
                XCTAssertEqual(try objectNames(a), [objectName(a, to)], what)
                XCTAssertEqual(try localNames(a), [], what)
            }
            a.sync()
            b.sync()
            XCTAssertNil(a.engine.status().problem, what)
            XCTAssertEqual(try a.text(to), "the new one", what)
            XCTAssertNil(b.store.entry(from), what)
            if toClass != .local { XCTAssertEqual(try b.text(to), "the new one", what) }
            try startOver()
        }
    }

    /// A remote/ file that isn't on this Mac is fetched before it moves; offline the move is a
    /// plain error and nothing changes.
    func testMovingARemoteFileThatIsntHereNeedsTheStorage() throws {
        for toClass in [FileClass.local, .synced] {
            let (a, _) = try twoMacs()
            try a.write("remote/token", bytes(70_000))
            a.sync()
            XCTAssertEqual(a.store.entry("remote/token")?.cached, false)
            let before = try XCTUnwrap(a.store.rawEntry("remote/token"))
            let to = "\(toClass)/token"
            try offline {
                guard case .failure(.io) = try move(a, "remote/token", to) else {
                    return XCTFail("offline: an I/O error")
                }
            }
            XCTAssertEqual(a.store.rawEntry("remote/token")?.gen, before.gen, "nothing changed")
            XCTAssertEqual(a.store.entry("remote/token")?.cached, false)
            XCTAssertNil(a.store.rawEntry(to))
            XCTAssertEqual(a.engine.status().waiting, 0)
            XCTAssertEqual(try objectNames(a) + localNames(a) + temporaries(a), [])

            try a.rename("remote/token", to)
            XCTAssertEqual(try a.read(to), bytes(70_000))
            a.sync()
            XCTAssertEqual(try a.read(to), bytes(70_000), "kept on this Mac: \(toClass)")
            XCTAssertEqual(try (toClass == .local ? localNames(a) : objectNames(a)).count, 1)
            try startOver()
        }
    }

    /// A folder whose second file can't be read stops the move halfway through sealing: nothing
    /// changes, and the copies made so far are gone.
    func testAFolderMoveThatFailsHalfwayChangesNothing() throws {
        for (fromClass, toClass) in [(FileClass.local, FileClass.synced), (.synced, .local)] {
            let (a, _) = try twoMacs()
            let from = "\(fromClass)/dir", to = "\(toClass)/dir"
            try a.mkdirs(from)
            try a.write(from + "/a", Data("readable".utf8))
            try a.write(from + "/bb", Data("damaged".utf8))
            a.sync()
            let damaged = try XCTUnwrap(a.store.entry(from + "/bb"))
            let copy = a.store.backingURL(from + "/bb", damaged)
            var raw = try Data(contentsOf: copy)
            raw[raw.count - 1] ^= 0xFF
            try raw.write(to: copy)
            let local = try localNames(a), objects = try objectNames(a)
            let waiting = a.engine.status().waiting

            guard case .failure(.io) = try move(a, from, to) else { return XCTFail("\(from): an I/O error") }
            XCTAssertEqual(try a.text(from + "/a"), "readable")
            XCTAssertEqual(try a.names(from), ["a", "bb"])
            XCTAssertNil(a.store.rawEntry(to))
            XCTAssertEqual(try localNames(a), local)
            XCTAssertEqual(try objectNames(a), objects)
            XCTAssertEqual(try temporaries(a), [], "its own temporary files are gone")
            XCTAssertEqual(a.engine.status().waiting, waiting)
            try startOver()
        }
    }

    /// Without room on this Mac for the copy under the other key, the move is refused.
    func testAMoveWithoutRoomForTheNewCopyChangesNothing() throws {
        let (a, _) = try twoMacs()
        try a.write("local/big", bytes(100_000))
        a.fs.reserve = UInt64.max / 2
        guard case .failure(.nospc) = try move(a, "local/big", "synced/big") else { return XCTFail("no room") }
        XCTAssertEqual(try a.read("local/big"), bytes(100_000))
        XCTAssertNil(a.store.rawEntry("synced/big"))
        XCTAssertEqual(try objectNames(a) + temporaries(a), [])
        XCTAssertEqual(a.engine.status().waiting, 0)
    }

    /// The file's lock is held while its content is sealed under the other key, and a program
    /// that has the file open goes on writing to it at its new place.
    func testAFileBeingSealedAgainIsLockedAndItsHandleFollowsIt() throws {
        let (a, _) = try twoMacs()
        try a.write("local/draft", Data("first".utf8))
        let handle = try a.lookup("local/draft")
        var lockedWhileSealing: Bool?
        a.store.moveStep = { step in
            guard step == .copied else { return }
            let l = a.store.fileLock("local/draft")
            lockedWhileSealing = !l.try()
            if lockedWhileSealing == false { l.unlock() }
        }
        try a.rename("local/draft", "synced/draft")
        a.store.moveStep = nil
        XCTAssertEqual(lockedWhileSealing, true)
        try a.fs.write(handle, offset: 5, data: Data(" and more".utf8), a.ctx).get()
        XCTAssertEqual(try a.text("synced/draft"), "first and more")
        XCTAssertNil(a.store.entry("local/draft"))
    }

    /// A link follows its file into local/ and out again, on this Mac.
    func testALinkFollowsItsFileIntoLocalAndBack() throws {
        let (a, _) = try twoMacsFollowing()
        let cfg = a.home(".kube/config")
        _ = try a.engine.add(path: cfg.path, target: nil, cls: nil)
        try a.write("synced/kube/config", Data("context".utf8))
        a.sync()
        try a.mkdirs("local/kube")

        try a.rename("synced/kube/config", "local/kube/config")
        a.engine.reconcile()
        XCTAssertEqual(a.engine.found(cfg, "local/kube/config"), .ourLink)
        XCTAssertEqual(try a.text("local/kube/config"), "context")

        try a.rename("local/kube", "remote/kube")
        a.engine.reconcile()
        XCTAssertEqual(a.engine.found(cfg, "remote/kube/config"), .ourLink)
        XCTAssertEqual(try a.text("remote/kube/config"), "context")
    }

    // MARK: - A crash in the middle of a move between folders

    /// A crash at each step of a move into or out of local/, on its own or onto a file that is
    /// there, then an unlock. The content is never lost: it is under its old name until the move
    /// is saved, and under its new one after. A crash between placing the new copy and saving
    /// leaves a duplicate under a made-up name, never a loss.
    func testACrashAtEachStepOfAMoveIntoOrOutOfLocalNeverLosesTheFile() throws {
        for (fromClass, toClass) in [(FileClass.local, FileClass.synced), (.synced, .local)] {
            for replacing in [false, true] {
                for step in [Store.MoveStep.copied, .placed, .saved] {
                    let (a, b) = try twoMacs()
                    let from = "\(fromClass)/draft", to = "\(toClass)/draft"
                    let what = "\(from) to \(to), \(step)\(replacing ? ", replacing" : "")"
                    let content = bytes(EncFormat.chunkSize + 9)
                    if replacing { try a.write(to, Data("the old one".utf8)) }
                    try a.write(from, content)
                    a.sync()
                    b.sync()
                    let copy = crash(a, at: step)
                    try a.rename(from, to)
                    XCTAssertEqual(try a.read(to), content, what)

                    let again = try restarted(a, from: copy)
                    XCTAssertEqual(try temporaries(again), [], "temporary files are removed: \(what)")
                    let recovered = "\(toClass)/recovered"
                    let all = try files(again, under: "local").merging(try files(again, under: "synced")) { $1 }
                    switch step {
                    case .copied:
                        XCTAssertEqual(try again.read(from), content, what)
                        if replacing { XCTAssertEqual(try again.text(to), "the old one", what) }
                        XCTAssertEqual(all.count, replacing ? 2 : 1, what)
                        XCTAssertEqual(notices(again), [], what)
                    case .placed:
                        XCTAssertEqual(try again.read(from), content, "still under its old name: \(what)")
                        if toClass == .synced && replacing {
                            XCTAssertEqual(try again.read(to), content, "an edit of it, as the move would make: \(what)")
                            XCTAssertEqual(all.count, 2, what)
                            XCTAssertEqual(notices(again), [], what)
                        } else {
                            if replacing { XCTAssertEqual(try again.text(to), "the old one", what) }
                            let copies = all.filter { $0.key.hasPrefix(recovered + "/") }
                            XCTAssertEqual(Array(copies.values), [content], "a duplicate under a made-up name: \(what)")
                            XCTAssertEqual(all.count, replacing ? 3 : 2, what)
                            XCTAssertTrue(notices(again).contains { $0.contains("made-up names") }, what)
                        }
                    case .saved:
                        XCTAssertEqual(try again.read(to), content, what)
                        XCTAssertNil(again.store.entry(from), what)
                        XCTAssertEqual(all.count, 1, what)
                        XCTAssertEqual(notices(again), [], what)
                    }
                    let entries = again.store.all().filter { $0.1.kind == .file }
                    XCTAssertEqual(try localNames(again).sorted(),
                                   entries.filter { Store.fileClass($0.0) == .local }.compactMap(\.1.blob).sorted(),
                                   "store/local holds only what the index knows: \(what)")
                    let synced = entries.filter { Store.fileClass($0.0) == .synced }
                    XCTAssertEqual(try objectNames(again), synced.map { objectName(again, $0.0) }.sorted(),
                                   "store/objects holds only what the index knows: \(what)")
                    again.sync()
                    b.sync()
                    XCTAssertNil(again.engine.status().problem, what)
                    XCTAssertEqual(try files(b, under: "synced"), try files(again, under: "synced"), what)
                    try startOver()
                }
            }
        }
    }
}

import CryptoKit
import XCTest
@testable import ShrugCore
@testable import ShrugDaemon
import ShrugNFS

final class EngineTests: ShrugTestCase {
    func testTopLevelIsFixed() throws {
        let (a, _) = try twoMacs()
        XCTAssertEqual(try a.names(""), [VaultFS.neverIndex, "default"], "the groups, of which there is one")
        XCTAssertEqual(try a.names("default"), ["local", "synced", "remote"])
        guard case .failure(.acces) = a.fs.create(a.fs.rootID, "stray.txt", mode: nil, exclusive: true, a.ctx) else {
            return XCTFail("nothing can be created next to the groups")
        }
        let group = try a.lookup("default")
        guard case .failure(.acces) = a.fs.create(group, "stray.txt", mode: nil, exclusive: true, a.ctx),
              case .failure(.acces) = a.fs.mkdir(group, "stray", mode: nil, a.ctx),
              case .failure(.acces) = a.fs.rename(group, "synced", group, "other", a.ctx) else {
            return XCTFail("nothing can be created next to the three folders, and they stay as they are")
        }
        // What was at the top before there were groups isn't there any more.
        guard case .failure(.noent) = a.fs.lookup(a.fs.rootID, "synced") else { return XCTFail() }
    }

    func testLockedHidesNamesAndContents() throws {
        let (a, _) = try twoMacs()
        try a.write("synced/client-x-contract.txt", Data("secret terms".utf8))
        try a.write("local/notes.txt", Data("local only".utf8))
        a.sync()
        a.engine.lockNow("test")

        XCTAssertEqual(try a.names("synced"), [], "a locked folder looks empty")
        guard case .failure(.acces) = a.fs.lookup(3, "client-x-contract.txt") else {
            return XCTFail("opening by name asks to unlock, and is refused without Touch ID")
        }
        guard case .failure(.noent) = a.fs.lookup(3, ".DS_Store") else { return XCTFail("Finder's own names never prompt") }
        // Nothing on disk gives a name or content away.
        for rel in FileManager.default.enumerator(atPath: a.paths.state.path)!.allObjects as! [String] {
            XCTAssertFalse(rel.contains("client") || rel.contains("notes"), rel)
            if let data = try? Data(contentsOf: a.paths.state.appendingPathComponent(rel)) {
                XCTAssertNil(data.range(of: Data("client-x".utf8)), rel)
                XCTAssertNil(data.range(of: Data("secret terms".utf8)), rel)
            }
        }
        for rel in FileManager.default.enumerator(atPath: bucket.path)!.allObjects as! [String] {
            XCTAssertFalse(rel.contains("client"), rel)
            if let data = try? Data(contentsOf: bucket.appendingPathComponent(rel)) {
                XCTAssertNil(data.range(of: Data("secret terms".utf8)), rel)
            }
        }

        try a.engine.unlock(password: password)
        XCTAssertEqual(try a.text("synced/client-x-contract.txt"), "secret terms")
        XCTAssertEqual(try a.text("local/notes.txt"), "local only")
    }

    func testSyncedFilesReachTheOtherMac() throws {
        let (a, b) = try twoMacs()
        try a.mkdirs("synced/work")
        try a.write("synced/work/kubeconfig", Data("apiVersion: v1".utf8))
        try a.write("local/only-here.txt", Data("x".utf8))
        a.sync()
        b.sync()
        XCTAssertEqual(try b.text("synced/work/kubeconfig"), "apiVersion: v1")
        XCTAssertEqual(try b.names("local"), [], "local/ never leaves its Mac")
        XCTAssertEqual(b.engine.status().waiting, 0)
        a.sync()
        XCTAssertEqual(a.engine.status().macs, ["a", "b"])
    }

    func testTheNewestEditWinsWhicheverMacSyncsFirst() throws {
        for newerFirst in [true, false] {
            let (a, b) = try twoMacs()
            try a.write("synced/f.txt", Data("one".utf8))
            a.sync()
            b.sync()
            try offline {
                try a.write("synced/f.txt", Data("A, older".utf8))
                try b.write("synced/f.txt", Data("B, newer".utf8))
            }
            if newerFirst {
                b.sync()
                a.sync()
            } else {
                a.sync()
                b.sync()
                a.sync()
            }
            XCTAssertEqual(try a.text("synced/f.txt"), "B, newer")
            XCTAssertEqual(try b.text("synced/f.txt"), "B, newer")
            XCTAssertEqual(a.engine.status().waiting + b.engine.status().waiting, 0)
            try FileManager.default.removeItem(at: root)
            try FileManager.default.createDirectory(at: bucket, withIntermediateDirectories: true)
        }
    }

    func testDeletesAndRenamesReachTheOtherMac() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/old.txt", Data("x".utf8))
        try a.write("synced/gone.txt", Data("y".utf8))
        a.sync()
        b.sync()
        try a.rename("synced/old.txt", "synced/new.txt")
        try a.remove("synced/gone.txt")
        a.sync()
        b.sync()
        XCTAssertEqual(try b.names("synced"), ["new.txt"])
        XCTAssertEqual(try b.text("synced/new.txt"), "x")
    }

    func testDeleteMarkersStayForGood() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/gone.txt", Data("y".utf8))
        a.sync()
        try a.remove("synced/gone.txt")
        a.sync()
        time.advance(400 * 86400)
        a.sync()
        b.sync()
        XCTAssertTrue(FileManager.default.fileExists(atPath: object(a, "synced/gone.txt").path),
                      "Shrug never removes an object, not even an old marker")
        XCTAssertEqual(try b.names("synced"), [])
    }

    func testEveryUploadHasItsOwnFileID() throws {
        let (a, _) = try twoMacs()
        var ids: Set<String> = []
        for version in ["one", "two", "two"] {
            try a.write("synced/token", Data(version.utf8))
            a.sync()
            let h = try ObjectFormat.verifiedHeader(of: object(a, "synced/token"), keys: a.store.keys,
                                                    objectKey: a.store.objectKey("synced/token"))
            ids.insert(try XCTUnwrap(h.fileID))
        }
        XCTAssertEqual(ids.count, 3, "no two versions of a file share a key")
    }

    func testRemoteFilesStreamAndAreNotKept() throws {
        let (a, b) = try twoMacs()
        let big = bytes(300_000)
        try a.write("remote/video.bin", big)
        a.sync()
        let key = String(a.store.objectKey("remote/video.bin").dropFirst(2))
        XCTAssertFalse(FileManager.default.fileExists(atPath: a.paths.objectStore.appendingPathComponent(key).path),
                       "after uploading, the local copy is gone")
        XCTAssertEqual(try a.read("remote/video.bin"), big, "but it still reads, from the bucket")
        b.sync()
        XCTAssertEqual(try b.names("remote"), ["video.bin"])
        XCTAssertEqual(try b.read("remote/video.bin"), big)
        // Editing brings it here, saving uploads it, and then it's gone again.
        try b.write("remote/video.bin", Data("short".utf8))
        b.sync()
        a.sync()
        XCTAssertEqual(try a.text("remote/video.bin"), "short")
    }

    func testOfflineSavesWaitAndThenUpload() throws {
        let (a, b) = try twoMacs()
        try offline {
            try a.write("remote/draft.txt", Data("written on a plane".utf8))
            try a.write("synced/todo.txt", Data("plane".utf8))
            a.sync()
            XCTAssertEqual(a.engine.status().online, false)
            XCTAssertEqual(a.engine.status().waiting, 2)
        }
        a.sync()
        XCTAssertEqual(a.engine.status().waiting, 0)
        b.sync()
        XCTAssertEqual(try b.text("remote/draft.txt"), "written on a plane")
        XCTAssertEqual(try b.text("synced/todo.txt"), "plane")
    }

    func testWrongPasswordDoesNotJoin() throws {
        let a = mac("a")
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        let b = mac("b")
        XCTAssertThrowsError(try b.engine.setup(storage, nil, password: "not the password", deviceName: "b", create: false))
        XCTAssertFalse(b.paths.isSetUp)
        XCTAssertThrowsError(try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true),
                             "setting up twice is refused")
        let c = mac("c")
        XCTAssertThrowsError(try c.engine.setup(storage, nil, password: password, deviceName: "c", create: true),
                             "a second vault can't replace the first")
    }

    func testAnyPasswordIsYoursToChoose() throws {
        let a = mac("a")
        _ = try a.engine.setup(storage, nil, password: "x", deviceName: "a", create: true)
        a.engine.lockNow("test")
        try a.engine.unlock(password: "x")
        XCTAssertTrue(a.engine.isUnlocked)
    }

    func testProfilesPlaceLinksOnEveryMac() throws {
        let (a, b) = try twoMacs()
        guard case .done = try a.engine.use("work") else { return XCTFail() }
        try a.putHome(".ssh/id_test", "PRIVATE KEY")
        guard case .done = try a.engine.add(path: a.home(".ssh/id_test").path, target: nil, cls: nil) else {
            return XCTFail()
        }
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: a.home(".ssh/id_test").path),
                       a.paths.mount.appendingPathComponent("default/synced/ssh/id_test").path)
        XCTAssertEqual(try a.text("synced/ssh/id_test"), "PRIVATE KEY")
        // A link to a file that doesn't exist yet creates it empty.
        let env = a.home("project/.env")
        _ = try a.engine.add(path: env.path, target: "synced/project/env", cls: nil)
        XCTAssertEqual(try a.read("synced/project/env"), Data())
        a.sync()

        // Following "work" on B first asks to place A's links there at all.
        try b.putHome(".ssh/id_test", "B's old key")
        b.sync()
        guard case .confirm(let asked) = try b.engine.use("work") else { return XCTFail("should ask") }
        XCTAssertEqual(asked.map(\.path), ["~/.ssh/id_test", "~/project/.env"])
        XCTAssertEqual(b.engine.found(b.home(".ssh/id_test"), "synced/ssh/id_test"), .file, "asking changes nothing")
        // B already has its own ~/.ssh/id_test: agreeing moves it to ~/.ssh/id_test.old.
        guard case .done = try follow(b) else { return XCTFail() }
        XCTAssertEqual(b.engine.found(b.home(".ssh/id_test"), "synced/ssh/id_test"), .ourLink)
        XCTAssertEqual(try b.text("synced/ssh/id_test"), "PRIVATE KEY", "Shrug's key is the one linked")
        XCTAssertEqual(try String(contentsOf: b.home(".ssh/id_test.old"), encoding: .utf8), "B's old key")
        XCTAssertEqual(b.engine.found(b.home("project/.env"), "synced/project/env"), .ourLink)

        // Removing a link on B is for B only: A keeps it.
        _ = try b.engine.remove(path: b.home("project/.env").path)
        b.sync()
        a.sync()
        a.engine.reconcile()
        XCTAssertEqual(b.engine.found(b.home("project/.env"), "synced/project/env"), .nothing)
        XCTAssertEqual(a.engine.found(env, "synced/project/env"), .ourLink, "A keeps it")
        XCTAssertEqual(try b.read("synced/project/env"), Data(), "and the file stays in ~/Shrug")
    }

    func testAdjustingPullsBackReplacedLinksAndWaitsOnOthers() throws {
        let (a, b) = try twoMacsFollowing()
        let cfg = a.home(".kube/config")
        _ = try a.engine.add(path: cfg.path, target: nil, cls: nil)
        // A tool saves by replacing the link with a real file.
        unlink(cfg.path)
        try Data("new context".utf8).write(to: cfg)
        a.engine.reconcile()
        XCTAssertEqual(a.engine.found(cfg, "synced/kube/config"), .ourLink)
        XCTAssertEqual(try a.text("synced/kube/config"), "new context")
        XCTAssertFalse(FileManager.default.fileExists(atPath: a.home(".kube/config.old").path), "an edit isn't moved aside")
        a.sync()

        // B has its own fresh ~/.kube/config. Until B agrees to the link, B's file is left alone
        // (never pulled in over Shrug's, never moved), and its state says it waits for B.
        try b.putHome(".kube/config", "fresh default")
        b.sync()
        b.engine.reconcile()
        b.engine.reconcile()
        XCTAssertEqual(b.engine.found(b.home(".kube/config"), "synced/kube/config"), .file)
        XCTAssertEqual(try String(contentsOf: b.home(".kube/config"), encoding: .utf8), "fresh default")
        XCTAssertEqual(try b.text("synced/kube/config"), "new context")
        XCTAssertEqual(b.engine.status().links.map(\.kind), [.needsYou])

        // Agreeing to it moves B's file to .old and places the link.
        guard case .done = try follow(b) else { return XCTFail() }
        XCTAssertEqual(b.engine.found(b.home(".kube/config"), "synced/kube/config"), .ourLink)
        XCTAssertEqual(try b.text("synced/kube/config"), "new context")
        XCTAssertEqual(try String(contentsOf: b.home(".kube/config.old"), encoding: .utf8), "fresh default")
    }

    /// Removing a link on A, one way or another, takes it off A only: B and the profile keep it,
    /// nothing comes back on A by itself, and `shrug use` offers it again.
    func checkRemovedOnThisMacOnly(_ removeOnA: (Mac, URL) throws -> Void) throws {
        let (a, b) = try twoMacsFollowing()
        let cfg = a.home(".kube/config")
        _ = try a.engine.add(path: cfg.path, target: nil, cls: nil)
        try a.write("synced/kube/config", Data("context".utf8))
        a.sync()
        b.sync()
        try follow(b)
        let bCfg = b.home(".kube/config")
        XCTAssertEqual(b.engine.found(bCfg, "synced/kube/config"), .ourLink)
        let profile = a.engine.stateCopy()?.profileVersion

        try removeOnA(a, cfg)
        a.engine.reconcile()
        a.engine.reconcile()
        XCTAssertEqual(a.engine.found(cfg, "synced/kube/config"), .nothing, "nothing is put back at the path")
        XCTAssertEqual(try a.text("synced/kube/config"), "context", "the file stays in ~/Shrug")
        XCTAssertEqual(a.engine.status().links.map(\.state), ["removed on this Mac: 'shrug use work' to place it again"])
        let notices = a.engine.status().notices
        XCTAssertFalse(notices.contains { $0.contains("waiting") }, "\(notices)")
        a.sync()
        b.sync()
        b.engine.reconcile()
        XCTAssertEqual(b.engine.found(bCfg, "synced/kube/config"), .ourLink, "B keeps it")
        XCTAssertEqual(b.engine.stateCopy()?.links.map(\.path), ["~/.kube/config"])
        XCTAssertEqual(a.engine.stateCopy()?.profileVersion, profile, "the profile in the bucket is unchanged")
        XCTAssertEqual(b.engine.stateCopy()?.profileVersion, profile)

        // A change to the profile from B doesn't bring it back on A either.
        try b.putHome(".npmrc", "registry")
        _ = try b.engine.add(path: b.home(".npmrc").path, target: nil, cls: nil)
        b.sync()
        a.sync()
        a.engine.reconcile()
        XCTAssertEqual(a.engine.stateCopy()?.links.map(\.path), ["~/.kube/config", "~/.npmrc"])
        XCTAssertEqual(a.engine.found(cfg, "synced/kube/config"), .nothing)
        XCTAssertEqual(a.engine.status().notices, notices, "a link waiting is its state, not a notice")

        // `shrug use` offers it again, and agreeing places it.
        guard case .confirm(let asked) = try a.engine.use("work") else { return XCTFail("should ask") }
        XCTAssertEqual(asked.map(\.path), ["~/.kube/config", "~/.npmrc"])
        guard case .done = try a.engine.use("work", approve: ["~/.kube/config"]) else { return XCTFail() }
        XCTAssertEqual(a.engine.found(cfg, "synced/kube/config"), .ourLink)
        XCTAssertEqual(a.engine.status().links.map(\.state), ["ok", "added on another Mac: 'shrug use work' to place it"])
    }

    func testRemovingALinkIsThisMacOnly() throws {
        try checkRemovedOnThisMacOnly { a, cfg in
            let said = try a.engine.remove(path: cfg.path)
            XCTAssertEqual(said, "Removed the link at ~/.kube/config on this Mac only; your other Macs keep it. "
                           + "The file stays in ~/Shrug/default/synced/kube/config: delete it there to remove the link on every Mac.")
        }
    }

    func testDeletingALinkIsThisMacOnly() throws {
        try checkRemovedOnThisMacOnly { a, cfg in
            unlink(cfg.path)
            a.engine.reconcile()
            XCTAssertTrue(a.engine.status().notices.contains { $0.contains("~/.kube/config") && $0.contains("this Mac only") },
                          "\(a.engine.status().notices)")
        }
    }

    /// State saved before Shrug kept a list of agreed links: removing still sticks.
    func testRemovingWithOldStateIsThisMacOnly() throws {
        try checkRemovedOnThisMacOnly { a, cfg in
            a.engine.updateState { $0.approved = nil }
            _ = try a.engine.remove(path: cfg.path)
        }
    }

    func testAddingARemovedLinkAgain() throws {
        let (a, _) = try twoMacsFollowing()
        let cfg = a.home(".kube/config")
        _ = try a.engine.add(path: cfg.path, target: nil, cls: nil)
        try a.write("synced/kube/config", Data("context".utf8))
        _ = try a.engine.remove(path: cfg.path)
        _ = try a.engine.add(path: cfg.path, target: nil, cls: nil)
        XCTAssertEqual(a.engine.found(cfg, "synced/kube/config"), .ourLink)
        XCTAssertEqual(a.engine.status().links.map(\.state), ["ok"])
        // Even when the delete wasn't noticed yet.
        unlink(cfg.path)
        _ = try a.engine.add(path: cfg.path, target: nil, cls: nil)
        XCTAssertEqual(a.engine.found(cfg, "synced/kube/config"), .ourLink)
        XCTAssertEqual(try a.text("synced/kube/config"), "context")
    }

    func testRenamingInShrugMovesTheLinkAndDeletingRemovesIt() throws {
        let (a, b) = try twoMacsFollowing()
        let cfg = a.home(".kube/config")
        _ = try a.engine.add(path: cfg.path, target: nil, cls: nil)
        try a.write("synced/kube/config", Data("context".utf8))
        a.sync()
        b.sync()
        try follow(b)
        let bCfg = b.home(".kube/config")

        // Renaming the file, or its folder, in ~/Shrug: the link follows, on both Macs.
        try a.rename("synced/kube/config", "synced/kube/work")
        try a.rename("synced/kube", "synced/k8s")
        a.engine.reconcile()
        XCTAssertEqual(a.engine.found(cfg, "synced/k8s/work"), .ourLink)
        XCTAssertEqual(try a.text("synced/k8s/work"), "context")
        a.sync()
        b.sync()
        b.engine.reconcile()
        XCTAssertEqual(b.engine.found(bCfg, "synced/k8s/work"), .ourLink)
        XCTAssertFalse(b.engine.status().notices.contains { $0.contains("replaced") }, "a move isn't a surprise")

        // Deleting the file in ~/Shrug: it's gone, and so is the link. Nothing comes back empty.
        try a.remove("synced/k8s/work")
        a.engine.reconcile()
        XCTAssertEqual(a.engine.found(cfg, "synced/k8s/work"), .nothing)
        XCTAssertFalse(a.engine.status().links.contains { $0.path == "~/.kube/config" })
        XCTAssertNil(a.store.entry("synced/k8s/work"))
        a.sync()
        b.sync()
        b.engine.reconcile()
        XCTAssertEqual(b.engine.found(bCfg, "synced/k8s/work"), .nothing)
        XCTAssertNil(b.store.entry("synced/k8s/work"))
    }

    /// Passes and reconciles on both Macs, in both orders, more often than it takes for nothing
    /// more to change.
    private func settle(_ a: Mac, _ b: Mac) {
        for _ in 0..<3 {
            for m in [a, b, b, a] {
                m.sync()
                m.engine.reconcile()
            }
        }
    }

    private func target(_ m: Mac, _ path: String) -> String? {
        m.engine.stateCopy()?.links.first { $0.path == path }?.target
    }

    /// A linked file moved into local/ on one Mac: its link follows there, and on the other Mac
    /// it shows an empty local/ file of its own, as any link to a local/ file does. No Mac takes
    /// the missing file for a deleted one, so the link stays in the profile. Moved back out, the
    /// link follows it again everywhere.
    func testALinkThatFollowsItsFileIntoLocalStaysOnEveryMac() throws {
        let (a, b) = try twoMacsFollowing()
        let cfg = a.home(".kube/config")
        _ = try a.engine.add(path: cfg.path, target: nil, cls: nil)
        try a.write("synced/kube/config", Data("context".utf8))
        a.sync()
        b.sync()
        try follow(b)
        let bCfg = b.home(".kube/config")
        XCTAssertEqual(b.engine.found(bCfg, "synced/kube/config"), .ourLink)

        try a.mkdirs("local/kube")
        try a.rename("synced/kube/config", "local/kube/config")
        settle(a, b)
        for m in [a, b] {
            let name = m.paths.home.lastPathComponent
            XCTAssertEqual(target(m, "~/.kube/config"), "local/kube/config", "still in the profile, on \(name)")
        }
        XCTAssertEqual(a.engine.found(cfg, "local/kube/config"), .ourLink)
        XCTAssertEqual(try a.text("local/kube/config"), "context")
        XCTAssertEqual(b.engine.found(bCfg, "local/kube/config"), .ourLink)
        XCTAssertEqual(b.store.entry("local/kube/config")?.size, 0, "an empty file of B's own")
        XCTAssertNil(b.store.entry("synced/kube/config"), "its synced copy is gone")

        // Back out of local/: the link follows it to the synced file on both Macs. B's empty
        // local/ file stays as it is, with no link to it.
        try a.mkdirs("synced/kube")
        try a.rename("local/kube/config", "synced/kube/config")
        settle(a, b)
        for m in [a, b] {
            XCTAssertEqual(target(m, "~/.kube/config"), "synced/kube/config")
            XCTAssertEqual(m.engine.found(m.home(".kube/config"), "synced/kube/config"), .ourLink)
            XCTAssertEqual(try m.text("synced/kube/config"), "context")
        }
        XCTAssertEqual(b.store.entry("local/kube/config")?.size, 0)
        XCTAssertNil(a.store.entry("local/kube/config"))

        // Deleting the file where it is still takes the link away everywhere.
        try a.remove("synced/kube/config")
        settle(a, b)
        for m in [a, b] {
            XCTAssertNil(target(m, "~/.kube/config"))
            XCTAssertEqual(m.engine.found(m.home(".kube/config"), "synced/kube/config"), .nothing)
        }
    }

    /// The other Mac already has a file of its own at that local/ path: the link shows it, and
    /// its content stays.
    func testALinkThatFollowsItsFileIntoLocalShowsAFileTheOtherMacHasThere() throws {
        let (a, b) = try twoMacsFollowing()
        let cfg = a.home(".kube/config")
        _ = try a.engine.add(path: cfg.path, target: nil, cls: nil)
        try a.write("synced/kube/config", Data("context".utf8))
        a.sync()
        b.sync()
        try follow(b)
        try b.mkdirs("local/kube")
        try b.write("local/kube/config", Data("B's own".utf8))

        try a.mkdirs("local/kube")
        try a.rename("synced/kube/config", "local/kube/config")
        settle(a, b)
        XCTAssertEqual(target(b, "~/.kube/config"), "local/kube/config")
        XCTAssertEqual(b.engine.found(b.home(".kube/config"), "local/kube/config"), .ourLink)
        XCTAssertEqual(try b.text("local/kube/config"), "B's own")
        XCTAssertEqual(try a.text("local/kube/config"), "context")
    }

    /// A link the profile points at a synced/ file that hasn't reached this Mac waits for it,
    /// and stays in the profile: a file this Mac never had isn't one the owner deleted.
    func testALinkWaitsForAMovedFileThatHasntArrived() throws {
        let (a, b) = try twoMacsFollowing()
        let cfg = a.home(".kube/config")
        _ = try a.engine.add(path: cfg.path, target: nil, cls: nil)
        try a.write("synced/kube/config", Data("context".utf8))
        a.sync()
        b.sync()
        try follow(b)
        let bCfg = b.home(".kube/config")

        try a.mkdirs("synced/k8s")
        try a.rename("synced/kube/config", "synced/k8s/config")
        a.sync()
        // The moved file's object hasn't reached the storage that B sees.
        let moved = object(a, "synced/k8s/config")
        let away = root.appendingPathComponent("held-back")
        try FileManager.default.moveItem(at: moved, to: away)
        for _ in 0..<3 {
            b.sync()
            b.engine.reconcile()
        }
        XCTAssertNil(b.store.entry("synced/k8s/config"))
        XCTAssertEqual(target(b, "~/.kube/config"), "synced/k8s/config", "still in the profile")
        XCTAssertEqual(b.engine.found(bCfg, "synced/kube/config"), .ourLink, "waiting, where it was")

        try FileManager.default.moveItem(at: away, to: moved)
        b.sync()
        b.engine.reconcile()
        XCTAssertEqual(b.engine.found(bCfg, "synced/k8s/config"), .ourLink)
        XCTAssertEqual(try b.text("synced/k8s/config"), "context")
        a.sync()
        a.engine.reconcile()
        XCTAssertEqual(target(a, "~/.kube/config"), "synced/k8s/config")
    }

    func testUnlockAgainWithPassword() throws {
        let (a, _) = try twoMacs()
        try a.write("synced/x", Data("x".utf8))
        a.engine.lockNow("test")
        XCTAssertNil(a.engine.store)
        XCTAssertThrowsError(try a.engine.unlock(password: "wrong one"))
        try a.engine.unlock(password: password)
        XCTAssertEqual(try a.text("synced/x"), "x")
    }

    /// A locked Mac where the test can hold an unlock: at its look at the screen, once it has built
    /// its store, or where it opens keyring.json with the security chip, before checking the password.
    private func heldMac() throws -> (Mac, screen: Hold, chip: Hold) {
        let screen = Hold()
        let chip = HeldChip()
        let a = mac("a", chip: chip, screen: screen.screen)
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        try a.write("synced/x", Data("x".utf8))
        a.engine.lockNow("test")
        return (a, screen, chip.hold)
    }

    /// Two unlocks at once (the password from a terminal while a program's file access unlocks
    /// with a fingerprint, say): the second waits for the first, then finds Shrug unlocked
    /// without building a store of its own over the same files.
    func testASecondUnlockWaitsForTheFirstInsteadOfOpeningTheFilesToo() throws {
        let (a, screen, _) = try heldMac()
        screen.hold()
        let group = DispatchGroup()
        let results = NSLock()
        var failures: [String] = []
        let unlock = { [password] in
            do { try a.engine.unlock(password: password) } catch {
                results.lock()
                failures.append("\(error)")
                results.unlock()
            }
        }
        DispatchQueue.global().async(group: group, execute: unlock)
        XCTAssertEqual(screen.reached.wait(timeout: .now() + 10), .success, "the first unlock built its store")
        // What the first store keeps in its scratch folder, like a file being written.
        let kept = a.paths.scratchStore.appendingPathComponent("being-written")
        try Data("draft".utf8).write(to: kept)
        DispatchQueue.global().async(group: group, execute: unlock)
        _ = screen.reached.wait(timeout: .now() + 1) // the second is waiting by now, or has built a store
        screen.release()
        XCTAssertEqual(group.wait(timeout: .now() + 10), .success)

        XCTAssertEqual(failures, [], "both unlocks succeed")
        XCTAssertEqual(screen.count, 1, "only one unlock built a store")
        XCTAssertTrue(FileManager.default.fileExists(atPath: kept.path), "the second unlock left the files alone")
        XCTAssertEqual(try a.text("synced/x"), "x")
    }

    /// Locking (the screen locks, the Mac goes to sleep) doesn't wait for an unlock under way.
    func testLockingDoesNotWaitForAnUnlockUnderWay() throws {
        let (a, screen, _) = try heldMac()
        screen.hold()
        let group = DispatchGroup()
        DispatchQueue.global().async(group: group) { [password] in try? a.engine.unlock(password: password) }
        XCTAssertEqual(screen.reached.wait(timeout: .now() + 10), .success, "the unlock built its store")
        let locked = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            a.engine.lockNow("screen locked", away: .atScreen)
            locked.signal()
        }
        XCTAssertEqual(locked.wait(timeout: .now() + 10), .success, "locked while the unlock was still under way")
        screen.release()
        XCTAssertEqual(group.wait(timeout: .now() + 10), .success)
    }

    static let lockedMeanwhile = "Shrug was locked again before it finished unlocking"

    /// The last lock or unlock received is the state Shrug ends in: the screen locking while an
    /// unlock is finishing leaves Shrug locked.
    func testALockWhileAnUnlockFinishesWins() throws {
        let (a, screen, _) = try heldMac()
        screen.hold()
        let unlock = Unlocking { [password] in try a.engine.unlock(password: password) }
        XCTAssertEqual(screen.reached.wait(timeout: .now() + 10), .success, "the unlock built its store")
        a.engine.lockNow("screen locked", away: .atScreen)
        screen.release()
        XCTAssertEqual(unlock.outcome(), EngineTests.lockedMeanwhile)
        try assertStayedLocked(a)
    }

    /// The same while the password is being checked, the slow part of a password unlock: enter
    /// it and close the lid at once, and Shrug stays locked.
    func testALockWhileThePasswordIsCheckedWins() throws {
        let (a, screen, chip) = try heldMac()
        screen.hold(waiting: false)
        chip.hold()
        let unlock = Unlocking { [password] in try a.engine.unlock(password: password) }
        XCTAssertEqual(chip.reached.wait(timeout: .now() + 10), .success, "the unlock is reading its keys")
        a.engine.lockNow("Mac went to sleep", away: .asleep)
        chip.release()
        XCTAssertEqual(unlock.outcome(), EngineTests.lockedMeanwhile)
        XCTAssertEqual(screen.count, 0, "it gave up before opening this Mac's files")
        try assertStayedLocked(a)
    }

    /// An unlock received after that lock is one of its own: it waits for the one giving up, then
    /// unlocks.
    func testAnUnlockAfterTheLockStillUnlocks() throws {
        let (a, screen, chip) = try heldMac()
        screen.hold()
        let first = Unlocking { [password] in try a.engine.unlock(password: password) }
        XCTAssertEqual(screen.reached.wait(timeout: .now() + 10), .success, "the first unlock built its store")
        a.engine.lockNow("screen locked", away: .atScreen)
        chip.hold(waiting: false)
        let second = Unlocking { [password] in try a.engine.unlock(password: password) }
        XCTAssertEqual(chip.reached.wait(timeout: .now() + 10), .success, "the second unlock was received")
        usleep(100_000) // it is waiting behind the first by now
        screen.release()
        XCTAssertEqual(first.outcome(), EngineTests.lockedMeanwhile)
        XCTAssertEqual(second.outcome(), "unlocked")
        a.engine.disk.settle()
        XCTAssertTrue(a.engine.isUnlocked)
        XCTAssertTrue(a.disk.isAttached)
        XCTAssertEqual(try a.text("synced/x"), "x")
    }

    /// Locked while setting up finishes: this Mac is set up all the same, and says so.
    func testALockWhileSettingUpLeavesTheMacSetUpAndLocked() throws {
        let screen = Hold()
        let a = mac("a", screen: screen.screen)
        screen.hold()
        let setup = Unlocking { [self] in
            _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        }
        XCTAssertEqual(screen.reached.wait(timeout: .now() + 10), .success, "setting up is unlocking")
        a.engine.lockNow("screen locked", away: .atScreen)
        screen.release()
        XCTAssertEqual(setup.outcome(), "This Mac is set up, but Shrug was locked again before it finished unlocking. "
            + "Unlock it, then choose a profile with shrug use.")
        XCTAssertTrue(a.paths.isSetUp)
        a.engine.disk.settle()
        XCTAssertFalse(a.engine.isUnlocked)
        XCTAssertFalse(a.disk.isAttached)
        try a.engine.unlock(password: password)
        try a.write("synced/x", Data("x".utf8))
        XCTAssertEqual(try a.text("synced/x"), "x")
    }

    /// Nothing of an unlock that gave up stays: Shrug is locked, the disk ejected, no "Unlocked".
    /// The next unlock works.
    private func assertStayedLocked(_ a: Mac, line: UInt = #line) throws {
        a.engine.disk.settle()
        XCTAssertFalse(a.engine.isUnlocked, line: line)
        XCTAssertNil(a.engine.session(), line: line)
        XCTAssertFalse(a.disk.isAttached, "the disk isn't attached", line: line)
        XCTAssertNotEqual(a.engine.lastEventText, "Unlocked", line: line)
        try a.engine.unlock(password: password)
        XCTAssertEqual(try a.text("synced/x"), "x", "the next unlock works", line: line)
    }

    func testGrowingAFileFillsTheGapChunkByChunk() throws {
        let (a, _) = try twoMacs()
        try a.write("synced/f", Data("x".utf8))
        let id = try a.lookup("synced/f")
        var attrs = NFSSetAttrs()
        attrs.size = 3 << 20
        try a.fs.setattr(id, attrs, a.ctx).get()
        XCTAssertEqual(try a.read("synced/f").count, 3 << 20, "a gap of several chunks fills with zeros")
        XCTAssertEqual(try a.read("synced/f").prefix(1), Data("x".utf8))
    }
}

/// A place a test can hold the engine at, from a stand-in it calls. Once told to `hold`, it counts
/// and signals every call, and keeps the first one waiting until `release` (unless not `waiting`).
final class Hold: @unchecked Sendable {
    private let lock = NSLock()
    private var counting = false
    private var holding = false
    private var calls = 0
    private let gate = DispatchSemaphore(value: 0)
    /// Signalled at every call while counting.
    let reached = DispatchSemaphore(value: 0)

    func hold(waiting: Bool = true) {
        lock.lock()
        counting = true
        holding = waiting
        lock.unlock()
    }

    func release() { gate.signal() }

    /// Calls since `hold`.
    var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return calls
    }

    func call() {
        lock.lock()
        let counted = counting
        let wait = holding
        if counted { calls += 1 }
        holding = false
        lock.unlock()
        if counted { reached.signal() }
        if wait { _ = gate.wait(timeout: .now() + 10) }
    }

    /// Stands in for macOS's screen, which always shows an open screen. An unlock looks once it
    /// has built its store, just before it takes effect.
    var screen: ScreenWatch {
        ScreenWatch { [self] in
            call()
            return ScreenState(locked: false, ours: true)
        }
    }
}

/// Stands in for the security chip, held where it opens something: an unlock with the password
/// opens keyring.json with it, before checking the password.
final class HeldChip: ChipSeal, @unchecked Sendable {
    private let chip = FakeChip()
    let hold = Hold()

    var isAvailable: Bool { chip.isAvailable }

    func seal(_ data: Data) throws -> ChipSealed { try chip.seal(data) }

    func open(_ s: ChipSealed) throws -> Data {
        hold.call()
        return try chip.open(s)
    }
}

/// An unlock on a thread of its own, as each request to Shrug has.
final class Unlocking: @unchecked Sendable {
    private let done = DispatchSemaphore(value: 0)
    private var result = "unlocked"

    init(_ body: @escaping () throws -> Void) {
        DispatchQueue.global().async { [self] in
            do { try body() } catch { result = "\(error)" }
            done.signal()
        }
    }

    /// "unlocked", or what it threw, once it has returned.
    func outcome() -> String {
        done.wait(timeout: .now() + 10) == .success ? result : "still under way"
    }
}

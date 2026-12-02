import XCTest
@testable import ShrugCore
@testable import ShrugDaemon
import ShrugNFS

/// A file's details (its executable bit and its modification time) set by a program, as chmod,
/// touch and cp -p do. Outside local/ a change of either is an edit, and reaches the other Macs.
final class FileDetailTests: ShrugTestCase {
    /// An older time than any the test clock gives: 2001-09-09.
    let older = NFSTime(sec: 1_000_000_000, nsec: 250_000_000)
    var olderDate: Date { Date(timeIntervalSince1970: 1_000_000_000.25) }

    func testAFileMadeExecutableOrGivenAnOlderTimeReachesTheOtherMac() throws {
        let (a, b) = try twoMacs()
        try a.mkdirs("synced/bin")
        try a.write("synced/bin/deploy.sh", Data("echo deploying".utf8))
        try a.write("synced/notes.txt", Data("meeting at ten".utf8))
        a.sync()
        b.sync()
        let script = try contents(of: object(a, "synced/bin/deploy.sh"))
        let notes = try contents(of: object(a, "synced/notes.txt"))
        let before = try XCTUnwrap(a.store.entry("synced/bin/deploy.sh"))

        try a.setattr("synced/bin/deploy.sh", mode: 0o755).get()
        try a.setattr("synced/notes.txt", mtime: .client(older)).get()
        let after = try XCTUnwrap(a.store.entry("synced/bin/deploy.sh"))
        XCTAssertEqual(after.gen, before.gen + 1)
        XCTAssertTrue(after.dirty)
        XCTAssertGreaterThan(after.editedAt, before.editedAt, "edited now")
        XCTAssertEqual(after.changedAt, after.editedAt)
        XCTAssertEqual(after.mtime, before.mtime, "only the mode changed")
        XCTAssertEqual(a.store.entry("synced/notes.txt")?.mtime, olderDate, "the time the program set, not now")
        XCTAssertEqual(a.engine.status().waiting, 2)

        a.sync()
        XCTAssertEqual(a.engine.status().waiting, 0)
        XCTAssertNotEqual(try contents(of: object(a, "synced/bin/deploy.sh")), script)
        XCTAssertNotEqual(try contents(of: object(a, "synced/notes.txt")), notes)
        let header = try ObjectFormat.verifiedHeader(of: object(a, "synced/bin/deploy.sh"), keys: a.store.keys,
                                                     objectKey: a.store.objectKey("synced/bin/deploy.sh"))
        XCTAssertEqual(header.mode, 0o700)
        func objects() throws -> [Data] {
            try ["synced/bin/deploy.sh", "synced/notes.txt"].map { try contents(of: object(a, $0)) }
        }
        let uploaded = try objects()

        b.sync()
        XCTAssertEqual(try b.attr("synced/bin/deploy.sh").mode, 0o700, "executable on B")
        XCTAssertEqual(try b.attr("synced/notes.txt").mode, 0o600)
        XCTAssertEqual(try b.attr("synced/notes.txt").mtime.sec, older.sec)
        XCTAssertEqual(b.store.entry("synced/notes.txt")?.mtime, olderDate)
        XCTAssertEqual(try b.text("synced/bin/deploy.sh"), "echo deploying")
        XCTAssertEqual(try b.text("synced/notes.txt"), "meeting at ten")
        a.sync()
        b.sync()
        XCTAssertEqual(try objects(), uploaded, "each object changed once")
        XCTAssertEqual(a.engine.status().waiting + b.engine.status().waiting, 0)

        // Taking the executable bit away is a change too.
        try b.setattr("synced/bin/deploy.sh", mode: 0o644).get()
        b.sync()
        a.sync()
        XCTAssertEqual(try a.attr("synced/bin/deploy.sh").mode, 0o600)
        XCTAssertEqual(try a.text("synced/bin/deploy.sh"), "echo deploying")
    }

    func testADetailThatDoesntChangeUploadsNothing() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/notes.txt", Data("plain".utf8))
        try a.write("synced/run.sh", Data("echo run".utf8))
        try a.setattr("synced/run.sh", mode: 0o755).get()
        try a.write("remote/archive.bin", Data("far away".utf8))
        a.sync()
        b.sync()
        let paths = ["synced/notes.txt", "synced/run.sh", "remote/archive.bin"]
        let objects = try paths.map { try contents(of: object(a, $0)) }
        let entries = paths.map { a.store.entry($0) }
        a.store.save()
        let journal = try contents(of: a.paths.journalFile)

        try a.setattr("synced/notes.txt", mode: 0o644).get() // chmod 644 on a 0o600 file
        try a.setattr("synced/notes.txt", mode: 0o600).get()
        try a.setattr("synced/run.sh", mode: 0o711).get()
        try a.setattr("remote/archive.bin", mode: 0o640).get()
        for p in paths {
            // What stat shows, set back as it is (as touch -r or cp -p onto itself does).
            try a.setattr(p, mtime: .client(a.attr(p).mtime)).get()
        }
        a.store.save()

        XCTAssertEqual(a.engine.status().waiting, 0)
        for (p, e) in zip(paths, entries) {
            let now = a.store.entry(p)
            XCTAssertEqual(now?.gen, e?.gen, p)
            XCTAssertEqual(now?.editedAt, e?.editedAt, p)
            XCTAssertEqual(now?.mtime, e?.mtime, p)
            XCTAssertEqual(now?.mode, e?.mode, p)
        }
        XCTAssertEqual(a.store.entry("remote/archive.bin")?.cached, false, "nothing to fetch for it")
        XCTAssertEqual(try contents(of: a.paths.journalFile), journal, "nothing to save")
        a.sync()
        XCTAssertEqual(try paths.map { try contents(of: object(a, $0)) }, objects, "nothing uploaded")
    }

    func testDetailsOfLocalAndUnsavedFilesAndOfFoldersStayOnThisMac() throws {
        let (a, b) = try twoMacs()
        try a.write("local/tool.sh", Data("echo local".utf8))
        try a.mkdirs("synced/docs")
        try a.write("synced/docs/._tool.sh", Data("finder's".utf8))
        try a.store.createFile("synced/inbox/new.txt") // "inbox" only exists because of what's in it
        a.sync()
        b.sync()
        let listing = try FileManager.default.subpathsOfDirectory(atPath: bucket.path).sorted()
        let folder = try contents(of: object(a, "synced/docs"))

        try a.setattr("local/tool.sh", mode: 0o755).get()
        try a.setattr("local/tool.sh", mtime: .client(older)).get()
        try a.setattr("synced/docs/._tool.sh", mode: 0o755).get()
        try a.setattr("synced/docs/._tool.sh", mtime: .client(older)).get()
        try a.setattr("synced/docs", mtime: .client(older)).get()
        try a.setattr("synced/inbox", mode: 0o755, mtime: .client(older)).get()

        XCTAssertEqual(try a.attr("local/tool.sh").mode, 0o700, "kept on this Mac")
        XCTAssertEqual(try a.attr("local/tool.sh").mtime.sec, older.sec)
        XCTAssertEqual(try a.attr("synced/docs/._tool.sh").mode, 0o700)
        XCTAssertEqual(try a.attr("synced/docs").mtime.sec, older.sec)
        XCTAssertEqual(a.store.entry("local/tool.sh")?.dirty, false)
        XCTAssertEqual(a.engine.status().waiting, 0)
        a.sync()
        XCTAssertEqual(try FileManager.default.subpathsOfDirectory(atPath: bucket.path).sorted(), listing)
        XCTAssertEqual(try contents(of: object(a, "synced/docs")), folder, "a folder's time isn't uploaded")
    }

    /// The first change after an upload is on the disk before the program hears back.
    func testADetailChangeSurvivesACrash() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/run.sh", Data("echo run".utf8))
        a.sync()
        b.sync()
        try a.setattr("synced/run.sh", mode: 0o755).get()

        let restarted = Mac(root, "a", clock: time, chip: a.chip)
        try restarted.engine.unlock(password: password)
        XCTAssertEqual(try restarted.attr("synced/run.sh").mode, 0o700)
        XCTAssertEqual(restarted.engine.status().waiting, 1, "still due for upload")
        restarted.sync()
        b.sync()
        XCTAssertEqual(try b.attr("synced/run.sh").mode, 0o700)
    }

    func testARemoteFileNotOnThisMacIsFetchedToChangeItsDetailsAndLeavesAgain() throws {
        let (a, b) = try twoMacs()
        try a.write("remote/backup.sh", Data("tar czf".utf8))
        a.sync()
        b.sync()
        XCTAssertEqual(a.store.entry("remote/backup.sh")?.cached, false)

        try a.setattr("remote/backup.sh", mode: 0o755).get()
        XCTAssertEqual(a.store.entry("remote/backup.sh")?.cached, true, "fetched, to upload it")
        XCTAssertEqual(a.engine.status().waiting, 1)
        a.sync()
        let e = try XCTUnwrap(a.store.entry("remote/backup.sh"))
        XCTAssertFalse(e.cached, "uploaded, and the copy left this Mac again")
        XCTAssertFalse(FileManager.default.fileExists(atPath: a.store.backingURL("remote/backup.sh", e).path))
        b.sync()
        XCTAssertEqual(try b.attr("remote/backup.sh").mode, 0o700)
        XCTAssertEqual(try b.text("remote/backup.sh"), "tar czf")
    }

    func testARemoteFileOnThisMacTakesNewDetailsOffline() throws {
        let (a, b) = try twoMacs()
        try a.write("remote/draft.sh", Data("echo draft".utf8))
        a.sync()
        b.sync()
        // Cutting it to the size it has brings it here without changing it.
        var same = NFSSetAttrs()
        same.size = 10
        try a.fs.setattr(a.lookup("remote/draft.sh"), same, a.ctx).get()
        XCTAssertEqual(a.store.entry("remote/draft.sh")?.cached, true)
        XCTAssertEqual(a.engine.status().waiting, 0)

        try offline {
            try a.setattr("remote/draft.sh", mode: 0o755).get()
            try a.setattr("remote/draft.sh", mtime: .client(older)).get()
        }
        XCTAssertEqual(a.engine.status().waiting, 1)
        a.sync()
        XCTAssertEqual(a.store.entry("remote/draft.sh")?.cached, false, "uploaded, and the copy left this Mac")
        b.sync()
        XCTAssertEqual(try b.text("remote/draft.sh"), "echo draft")
        XCTAssertEqual(try b.attr("remote/draft.sh").mode, 0o700)
        XCTAssertEqual(b.store.entry("remote/draft.sh")?.mtime, olderDate)
    }

    func testARemoteFileNotOnThisMacCantChangeItsDetailsOffline() throws {
        let (a, b) = try twoMacs()
        try a.write("remote/backup.sh", Data("tar czf".utf8))
        a.sync()
        b.sync()
        let before = try XCTUnwrap(a.store.entry("remote/backup.sh"))
        try offline {
            guard case .failure(.io) = try a.setattr("remote/backup.sh", mode: 0o755) else {
                return XCTFail("a plain error, as for reading it")
            }
            guard case .failure(.io) = try a.setattr("remote/backup.sh", mtime: .client(older)) else {
                return XCTFail("a plain error, as for reading it")
            }
        }
        let after = try XCTUnwrap(a.store.entry("remote/backup.sh"))
        XCTAssertEqual(after.mode, before.mode)
        XCTAssertEqual(after.mtime, before.mtime)
        XCTAssertEqual(after.gen, before.gen)
        XCTAssertFalse(after.dirty)
        XCTAssertFalse(after.cached)
        XCTAssertEqual(a.engine.status().waiting, 0)
    }

    /// An upload already on its way carries the details it started with; the file stays waiting
    /// and goes up again with the new ones.
    func testADetailChangedWhileItsFileUploadsGoesUpAgain() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/run.sh", Data("echo one".utf8))
        a.sync()
        b.sync()
        try a.write("synced/run.sh", Data("echo two".utf8))

        // The folder storage holds this lock while it puts an object in place: the upload waits
        // on it with its copy written next to the object.
        let fd = open(bucket.appendingPathComponent(".lock").path, O_CREAT | O_RDWR, 0o600)
        XCTAssertEqual(flock(fd, LOCK_EX), 0)
        let passDone = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            a.sync()
            passDone.signal()
        }
        let folder = object(a, "synced/run.sh").deletingLastPathComponent().path
        let deadline = Date().addingTimeInterval(30)
        while try !FileManager.default.contentsOfDirectory(atPath: folder).contains(where: { $0.hasPrefix(".tmp-") }) {
            guard Date() < deadline else {
                close(fd)
                passDone.wait()
                return XCTFail("the upload never started")
            }
            usleep(1000)
        }
        try a.setattr("synced/run.sh", mode: 0o755).get()
        close(fd)
        passDone.wait()

        let header = try ObjectFormat.verifiedHeader(of: object(a, "synced/run.sh"), keys: a.store.keys,
                                                     objectKey: a.store.objectKey("synced/run.sh"))
        XCTAssertEqual(header.mode, 0o600, "the upload under way went up as it started")
        XCTAssertEqual(a.engine.status().waiting, 1, "the new details still wait")
        a.sync()
        b.sync()
        XCTAssertEqual(try b.text("synced/run.sh"), "echo two")
        XCTAssertEqual(try b.attr("synced/run.sh").mode, 0o700)
        XCTAssertEqual(a.engine.status().waiting, 0)
    }

    /// A detail changed on a Mac that hasn't yet taken a newer edit from another one is the
    /// later edit, and stands: the file goes back to this Mac's content, with the new details.
    func testADetailChangedOnAMacThatIsBehindStandsLikeAnyLaterEdit() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/run.sh", Data("echo one".utf8))
        a.sync()
        b.sync()
        try b.write("synced/run.sh", Data("echo two, from B".utf8))
        b.sync()

        try a.setattr("synced/run.sh", mode: 0o755).get()
        a.sync()
        b.sync()
        XCTAssertEqual(try a.text("synced/run.sh"), "echo one")
        XCTAssertEqual(try b.text("synced/run.sh"), "echo one", "B's earlier edit is replaced")
        XCTAssertEqual(try b.attr("synced/run.sh").mode, 0o700)
    }

    private func contents(of url: URL) throws -> Data { try Data(contentsOf: url) }
}

private extension Mac {
    /// What a program's chmod, touch or utimes asks of the folder.
    func setattr(_ path: String, mode: UInt32? = nil, mtime: NFSTimeSet = .unchanged) throws -> Result<Void, NFSStat> {
        var attrs = NFSSetAttrs()
        attrs.mode = mode
        attrs.mtime = mtime
        return fs.setattr(try lookup(path), attrs, ctx)
    }

    /// What stat shows.
    func attr(_ path: String) throws -> NFSAttr { try fs.getattr(try lookup(path)).get() }
}

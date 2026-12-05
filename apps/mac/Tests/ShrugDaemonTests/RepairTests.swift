import XCTest
@testable import ShrugCore
@testable import ShrugDaemon
import ShrugNFS

/// Shrug repairs its own index of ~/Shrug: a damaged or missing index, a damaged journal, an
/// entry whose content is gone, and what a crash leaves in the store. Synced and remote files
/// come back from the bucket; content whose name is lost comes back in a "recovered" folder.
final class RepairTests: ShrugTestCase {
    func oneMac() throws -> Mac {
        let a = mac("a")
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        return a
    }

    /// The same Mac after a crash: no lock and no save, so only what reached the disk is there.
    func restarted(_ m: Mac) throws -> Mac {
        let again = Mac(root, Store.name(m.paths.home.path), clock: time, chip: m.chip)
        try again.engine.unlock(password: password)
        return again
    }

    func size(_ url: URL) -> Int {
        (try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int) ?? -1
    }

    /// Writes the index whole now, so the journal starts again empty.
    func foldJournal(_ m: Mac, file: StaticString = #filePath, line: UInt = #line) {
        m.store.shortJournal = 0
        m.store.saveIfNeeded()
        m.store.shortJournal = 1 << 20
        XCTAssertEqual(size(m.paths.journalFile), SavedIndex.headerSize, "the journal starts again", file: file, line: line)
    }

    /// Damages a file in its middle.
    func flip(_ url: URL) throws {
        var data = try Data(contentsOf: url)
        for i in (data.count / 2)..<min(data.count, data.count / 2 + 16) { data[i] ^= 0xA5 }
        try data.write(to: url)
    }

    /// Every file at or below `dir`, with its content.
    func files(_ m: Mac, under dir: String) throws -> [String: String] {
        var out: [String: String] = [:]
        for (p, e) in m.store.tree(dir) where e.kind == .file && !e.unsaved { out[p] = try m.text(p) }
        return out
    }

    func recovered(_ m: Mac, _ cls: FileClass) throws -> [String] {
        try files(m, under: "\(cls.rawValue)/recovered").values.sorted()
    }

    func notices(_ m: Mac) -> [String] { m.engine.status().notices }

    func log(_ m: Mac) throws -> String { try String(contentsOf: m.paths.logFile, encoding: .utf8) }

    func contentNames(_ dir: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.count == 32 }.sorted()
    }

    func objectFile(_ m: Mac, _ path: String) -> URL {
        m.paths.objectStore.appendingPathComponent(String(m.store.objectKey(path).dropFirst(2)))
    }

    // MARK: - The bucket

    struct Seen {
        let version: String
        let kind: ObjectKind?
        let editedAt: Date?
    }

    func bucketNow(_ keys: VaultKeys) throws -> [String: Seen] {
        var out: [String: Seen] = [:]
        for o in try FolderStorage(root: bucket).list(prefix: "") {
            let h = o.key.hasPrefix("f/")
                ? try? ObjectFormat.readHeader(of: bucket.appendingPathComponent(o.key), keys: keys, objectKey: o.key)
                : nil
            out[o.key] = Seen(version: o.version, kind: h?.kind, editedAt: h?.editedAt)
        }
        return out
    }

    /// Every object there before is there still, none became a delete marker, and one that was
    /// replaced was replaced by an edit at least as new.
    func assertBucketKept(_ before: [String: Seen], _ keys: VaultKeys, file: StaticString = #filePath, line: UInt = #line) throws {
        let after = try bucketNow(keys)
        for (key, was) in before {
            guard let now = after[key] else {
                XCTFail("\(key) is gone from the bucket", file: file, line: line)
                continue
            }
            guard key.hasPrefix("f/"), now.version != was.version else { continue }
            XCTAssertFalse(now.kind == .deleted && was.kind != .deleted, "\(key) became a delete marker", file: file, line: line)
            if let old = was.editedAt, let new = now.editedAt {
                XCTAssertGreaterThanOrEqual(new, old, "\(key) was replaced by an older edit", file: file, line: line)
            }
        }
    }

    // MARK: - A damaged index or journal

    func testADamagedIndexDoesNotStopTheUnlock() throws {
        let a = try oneMac()
        try a.write("local/older", Data("from before".utf8))
        foldJournal(a)
        try a.write("local/draft", Data("written since".utf8))
        try a.rename("local/draft", "local/final")
        a.engine.lockNow("test")
        try flip(a.paths.indexFile)
        let damaged = try Data(contentsOf: a.paths.indexFile)

        try a.engine.unlock(password: password)
        XCTAssertEqual(try Data(contentsOf: a.paths.damagedIndexFile), damaged, "set aside, never deleted")
        XCTAssertEqual(try a.names("local"), ["final", "recovered"])
        XCTAssertEqual(try a.text("local/final"), "written since", "the journal had its name")
        XCTAssertEqual(try recovered(a, .local), ["from before"])
        a.engine.lockNow("test")
        try a.engine.unlock(password: password)
        XCTAssertEqual(try a.names("local"), ["final", "recovered"], "the index was written whole again")
    }

    /// What two Macs share before one of them loses its index: everything uploaded, the index
    /// written whole, so the journal names nothing.
    func filledMacs() throws -> (Mac, Mac) {
        let (a, b) = try twoMacs()
        try a.mkdirs("synced/docs-alpha")
        try a.write("synced/docs-alpha/note-bravo.txt", Data("a note".utf8))
        try a.write("synced/big-charlie.bin", bytes(140_000))
        try a.write("remote/archive-delta.bin", bytes(70_000, seed: 2))
        try a.write("local/key-echo", Data("local secret".utf8))
        try a.mkdirs("local/deep-foxtrot")
        try a.write("local/deep-foxtrot/two-golf", Data("second local".utf8))
        a.sync()
        b.sync()
        foldJournal(a)
        a.engine.lockNow("test")
        return (a, b)
    }

    func assertRebuilt(_ a: Mac, _ b: Mac, before: [String: Seen], keys: VaultKeys,
                       file: StaticString = #filePath, line: UInt = #line) throws {
        a.sync()
        XCTAssertNil(a.engine.status().problem, file: file, line: line)
        XCTAssertEqual(try a.text("synced/docs-alpha/note-bravo.txt"), "a note", file: file, line: line)
        XCTAssertEqual(try a.read("synced/big-charlie.bin"), bytes(140_000), file: file, line: line)
        XCTAssertEqual(try a.read("remote/archive-delta.bin"), bytes(70_000, seed: 2), file: file, line: line)
        XCTAssertEqual(try recovered(a, .local), ["local secret", "second local"], "local/ files keep their content", file: file, line: line)
        XCTAssertEqual(try recovered(a, .synced), [], "every synced file is back under its name", file: file, line: line)
        XCTAssertEqual(try a.names("local"), ["recovered"], file: file, line: line)
        XCTAssertEqual(a.engine.status().waiting, 0, file: file, line: line)
        let told = notices(a).filter { $0.contains("rebuilt") }
        XCTAssertEqual(told.count, 1, "told once: \(notices(a))", file: file, line: line)
        XCTAssertTrue(told.first?.contains("2 files") == true, told.first ?? "", file: file, line: line)
        XCTAssertTrue(told.first?.contains("local/recovered/") == true, told.first ?? "", file: file, line: line)
        let logged = try log(a)
        for name in ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf"] {
            XCTAssertFalse(logged.contains(name), "the log names no file: \(name)", file: file, line: line)
        }
        try assertBucketKept(before, keys, file: file, line: line)
        b.sync()
        XCTAssertEqual(try b.text("synced/docs-alpha/note-bravo.txt"), "a note", file: file, line: line)
        XCTAssertEqual(try b.read("remote/archive-delta.bin"), bytes(70_000, seed: 2), file: file, line: line)
        XCTAssertEqual(try b.names("synced"), ["big-charlie.bin", "docs-alpha"], file: file, line: line)
    }

    func testADamagedIndexIsRebuilt() throws {
        let (a, b) = try filledMacs()
        let keys = b.store.keys
        let before = try bucketNow(keys)
        try flip(a.paths.indexFile)
        let damaged = try Data(contentsOf: a.paths.indexFile)

        try a.engine.unlock(password: password)
        XCTAssertEqual(try Data(contentsOf: a.paths.state.appendingPathComponent("index.enc.damaged")), damaged,
                       "the damaged index is set aside, never deleted")
        try assertRebuilt(a, b, before: before, keys: keys)
    }

    func testAMissingIndexIsRebuiltFromAFullStore() throws {
        let (a, b) = try filledMacs()
        let keys = b.store.keys
        let before = try bucketNow(keys)
        try FileManager.default.removeItem(at: a.paths.indexFile)

        try a.engine.unlock(password: password)
        XCTAssertFalse(FileManager.default.fileExists(atPath: a.paths.state.appendingPathComponent("index.enc.damaged").path))
        try assertRebuilt(a, b, before: before, keys: keys)
    }

    func testAMissingIndexWithAnEmptyStoreIsANewStart() throws {
        let a = try oneMac()
        a.sync()
        a.engine.lockNow("test")
        try FileManager.default.removeItem(at: a.paths.indexFile)
        try a.engine.unlock(password: password)
        a.sync()
        XCTAssertEqual(notices(a), [])
        XCTAssertEqual(try a.names("local"), [])
        XCTAssertEqual(try a.names("synced"), [])
        XCTAssertEqual(a.engine.stateCopy()?.everSynced, true)
    }

    func testATornTailAfterACreateKeepsTheContent() throws {
        let a = try oneMac()
        try a.write("local/before", Data("b".utf8))
        a.store.save()
        let start = size(a.paths.journalFile)
        try a.write("local/kept", Data("content written".utf8))
        XCTAssertGreaterThan(size(a.paths.journalFile), start)
        // A crash halfway through saving the create.
        let journal = try Data(contentsOf: a.paths.journalFile)
        try journal.prefix(start + 10).write(to: a.paths.journalFile)

        let b = try restarted(a)
        XCTAssertEqual(try b.names("local"), ["before", "recovered"])
        XCTAssertEqual(try recovered(b, .local), ["content written"])
    }

    func testADamagedRecordInTheMiddleIsSkipped() throws {
        let a = try oneMac()
        try a.write("local/one", Data("1".utf8))
        a.store.save()
        let start = size(a.paths.journalFile)
        // One record, the only one that names this file.
        try a.store.createFile("local/two")
        do {
            let f = try a.store.open("local/two", writable: true)
            try f.write(offset: 0, data: Data("the lost record's content".utf8))
        }
        XCTAssertGreaterThan(size(a.paths.journalFile), start)
        try a.write("local/three", Data("3".utf8))
        a.store.save()
        a.engine.lockNow("test")

        var journal = try Data(contentsOf: a.paths.journalFile)
        journal[start + 4 + 40] ^= 0x01
        try journal.write(to: a.paths.journalFile)

        try a.engine.unlock(password: password)
        XCTAssertEqual(try a.names("local"), ["one", "recovered", "three"], "the records after it still apply")
        XCTAssertEqual(try a.text("local/three"), "3")
        XCTAssertEqual(try recovered(a, .local), ["the lost record's content"], "the lost record's file is kept")
    }

    func testAnUnreadableJournalDoesNotStopTheUnlock() throws {
        let a = try oneMac()
        try a.write("local/x", Data("x".utf8))
        foldJournal(a)
        try a.write("local/y", Data("y".utf8))
        a.engine.lockNow("test")
        chmod(a.paths.journalFile.path, 0)

        try a.engine.unlock(password: password)
        XCTAssertEqual(try a.names("local"), ["recovered", "x"])
        XCTAssertEqual(try recovered(a, .local), ["y"])
        try a.write("local/z", Data("z".utf8))
        a.engine.lockNow("test")
        try a.engine.unlock(password: password)
        XCTAssertEqual(try a.names("local"), ["recovered", "x", "z"], "a new journal took over")
    }

    // MARK: - Leftovers

    func testACleanUnlockRemovesOnlyShrugsOwnLeftovers() throws {
        let a = try oneMac()
        try a.write("synced/gone-alpha.txt", Data("going".utf8))
        a.sync()
        let goneURL = objectFile(a, "synced/gone-alpha.txt")
        let goneBytes = try Data(contentsOf: goneURL)
        try a.remove("synced/gone-alpha.txt")
        a.sync()
        try a.write("local/old-bravo", Data("old".utf8))
        let oldURL = a.paths.localStore.appendingPathComponent(try XCTUnwrap(a.store.entry("local/old-bravo")?.blob))
        let oldBytes = try Data(contentsOf: oldURL)
        try a.remove("local/old-bravo")
        try a.write("local/fine", Data("fine".utf8))
        a.engine.lockNow("test")

        // What a crash leaves: content whose deletion was saved, temporary files.
        try goneBytes.write(to: goneURL)
        try oldBytes.write(to: oldURL)
        let state = a.paths.state
        let leftovers = [
            a.paths.objectStore.appendingPathComponent(".tmp-\(UUID().uuidString)"),
            a.paths.localStore.appendingPathComponent(".tmp-\(UUID().uuidString)"),
            state.appendingPathComponent(".index.enc.\(UUID().uuidString).tmp"),
            state.appendingPathComponent(".index.journal.\(UUID().uuidString).tmp"),
            goneURL, oldURL,
        ]
        for url in leftovers where !FileManager.default.fileExists(atPath: url.path) { try Data("left".utf8).write(to: url) }
        // Not Shrug's: left alone.
        let others = [
            a.paths.objectStore.appendingPathComponent("notes.txt"),
            a.paths.objectStore.appendingPathComponent(".DS_Store"),
            a.paths.objectStore.appendingPathComponent(".tmp-not-a-uuid"),
            a.paths.objectStore.appendingPathComponent("sub/\(ShrugCrypto.randomHex())"),
            a.paths.localStore.appendingPathComponent(String(repeating: "A", count: 32)),
            state.appendingPathComponent("other.tmp"),
            state.appendingPathComponent(".state.enc.\(UUID().uuidString).tmp"),
        ]
        for url in others {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data("mine".utf8).write(to: url)
        }
        let index = try Data(contentsOf: a.paths.indexFile)

        try a.engine.unlock(password: password)
        for url in leftovers { XCTAssertFalse(FileManager.default.fileExists(atPath: url.path), url.lastPathComponent) }
        for url in others { XCTAssertTrue(FileManager.default.fileExists(atPath: url.path), url.lastPathComponent) }
        XCTAssertEqual(try Data(contentsOf: a.paths.indexFile), index, "nothing to repair: the index isn't written")
        XCTAssertEqual(try a.names("local"), ["fine"])
        XCTAssertEqual(try a.names("synced"), [])
        XCTAssertEqual(notices(a), [])
        XCTAssertEqual(a.engine.stateCopy()?.everSynced, true)

        // Content the index never knew: kept if it opens, removed if it doesn't.
        let fine = a.paths.localStore.appendingPathComponent(try XCTUnwrap(a.store.entry("local/fine")?.blob))
        a.engine.lockNow("test")
        let opens = a.paths.localStore.appendingPathComponent(ShrugCrypto.randomHex())
        let doesNot = a.paths.localStore.appendingPathComponent(ShrugCrypto.randomHex())
        let empty = a.paths.objectStore.appendingPathComponent(ShrugCrypto.randomHex())
        try FileManager.default.copyItem(at: fine, to: opens)
        try flip(fine)
        try FileManager.default.moveItem(at: fine, to: doesNot)
        try FileManager.default.copyItem(at: opens, to: fine)
        try ObjectFormat.blankPrefix().write(to: empty)
        try a.engine.unlock(password: password)
        XCTAssertTrue(FileManager.default.fileExists(atPath: opens.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: doesNot.path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: empty.path))
        XCTAssertEqual(try a.text("local/fine"), "fine")
        XCTAssertEqual(try recovered(a, .local), ["fine"], "kept as recovered")
        XCTAssertEqual(notices(a).count, 1)
        XCTAssertTrue(notices(a)[0].contains("repaired"), notices(a)[0])
    }

    func testAPlainDeleteLeftoverIsRemovedUnopened() throws {
        let a = try oneMac()
        try a.write("synced/x", Data("deleted".utf8))
        a.sync()
        let url = objectFile(a, "synced/x")
        let content = try Data(contentsOf: url)
        try a.remove("synced/x")
        a.engine.lockNow("test")
        try content.write(to: url) // opens fine: only not opening it removes it

        try a.engine.unlock(password: password)
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path))
        XCTAssertEqual(try a.names("synced"), [])
        XCTAssertEqual(notices(a), [])
    }

    func testAMissingContentFileIsCorrected() throws {
        let a = try oneMac()
        try a.write("synced/kept.txt", Data("in the bucket".utf8))
        try a.write("remote/r.txt", Data("remote".utf8))
        a.sync()
        try a.engine.replicator.fetchWhole("remote/r.txt") // on this Mac, being edited
        try a.write("synced/fresh.txt", Data("never uploaded".utf8))
        try a.write("local/gone", Data("local".utf8))
        let contents = ["synced/kept.txt", "remote/r.txt", "synced/fresh.txt"].map { objectFile(a, $0) }
            + [a.paths.localStore.appendingPathComponent(try XCTUnwrap(a.store.entry("local/gone")?.blob))]
        a.engine.lockNow("test")
        for url in contents { try FileManager.default.removeItem(at: url) }

        try a.engine.unlock(password: password)
        XCTAssertNil(a.store.entry("local/gone"))
        XCTAssertNil(a.store.entry("synced/fresh.txt"))
        XCTAssertEqual(a.store.entry("remote/r.txt")?.cached, false)
        a.sync()
        XCTAssertNil(a.engine.status().problem)
        XCTAssertEqual(a.engine.status().waiting, 0)
        XCTAssertEqual(try a.text("synced/kept.txt"), "in the bucket")
        XCTAssertEqual(try a.text("remote/r.txt"), "remote")
    }

    /// A copy cut too short to hold anything (a power cut soon after it was placed, say) is
    /// corrected like a missing one, from its length alone, and the cut file goes. Nothing empty
    /// goes up in its place: synced/ comes back from the bucket, remote/ is read from there.
    func testACopyCutTooShortIsCorrectedLikeAMissingOne() throws {
        let a = try oneMac()
        try a.write("synced/kept.txt", Data("in the bucket".utf8))
        try a.write("synced/clean.txt", Data("in the bucket too".utf8))
        try a.write("remote/r.txt", Data("remote".utf8))
        a.sync()
        let inBucket = ["synced/kept.txt", "synced/clean.txt", "remote/r.txt"].map { object(a, $0) }
        let uploaded = try inBucket.map { try Data(contentsOf: $0) }
        try a.write("synced/kept.txt", Data("an edit, then the power went".utf8))
        try a.engine.replicator.fetchWhole("remote/r.txt")
        try a.write("synced/fresh.txt", Data("never uploaded".utf8))
        try a.write("remote/fresh.txt", Data("never uploaded".utf8))
        try a.write("local/cut", Data("local".utf8))
        try a.store.createFile("synced/empty")
        try a.store.createFile("local/empty")
        let prefix = ObjectFormat.contentOffset
        // Shorter than the prefix, or a content part shorter than a content header.
        let cuts: [(String, Int64)] = [("synced/kept.txt", 0), ("synced/clean.txt", 100), ("synced/fresh.txt", prefix - 1),
                                       ("remote/r.txt", 100), ("remote/fresh.txt", prefix + 10), ("local/cut", 10)]
        var cutFiles: [URL] = []
        for (path, _) in cuts { cutFiles.append(a.store.backingURL(path, try XCTUnwrap(a.store.entry(path)))) }
        let empties = try ["synced/empty", "local/empty"].map { a.store.backingURL($0, try XCTUnwrap(a.store.entry($0))) }
        a.engine.lockNow("test")
        for (url, (_, length)) in zip(cutFiles, cuts) { XCTAssertEqual(truncate(url.path, off_t(length)), 0) }

        try a.engine.unlock(password: password)
        for path in ["synced/kept.txt", "synced/clean.txt", "synced/fresh.txt", "remote/fresh.txt", "local/cut"] {
            XCTAssertNil(a.store.entry(path), path)
        }
        XCTAssertEqual(a.store.entry("remote/r.txt")?.cached, false)
        XCTAssertEqual(a.store.entry("remote/r.txt")?.dirty, false)
        for url in cutFiles { XCTAssertFalse(FileManager.default.fileExists(atPath: url.path), url.lastPathComponent) }
        for url in empties { XCTAssertTrue(FileManager.default.fileExists(atPath: url.path), "an empty file is not cut") }
        XCTAssertEqual(try a.text("synced/empty"), "")
        XCTAssertEqual(try a.text("local/empty"), "")
        XCTAssertEqual(notices(a).count, 1, "\(notices(a))")
        XCTAssertTrue(notices(a).first?.contains("repaired") == true, "\(notices(a))")
        let logged = try log(a)
        XCTAssertTrue(logged.contains("6 entries whose content was missing corrected"), logged)

        a.sync()
        XCTAssertNil(a.engine.status().problem)
        XCTAssertEqual(a.engine.status().waiting, 0)
        XCTAssertEqual(try a.text("synced/kept.txt"), "in the bucket")
        XCTAssertEqual(try a.text("synced/clean.txt"), "in the bucket too")
        XCTAssertEqual(try a.text("remote/r.txt"), "remote")
        XCTAssertThrowsError(try a.lookup("remote/fresh.txt"))
        XCTAssertEqual(try inBucket.map { try Data(contentsOf: $0) }, uploaded, "nothing went up in their place")

        let told = notices(a)
        a.engine.lockNow("test")
        let index = try Data(contentsOf: a.paths.indexFile)
        try a.engine.unlock(password: password)
        XCTAssertEqual(notices(a), told, "told once")
        XCTAssertEqual(try Data(contentsOf: a.paths.indexFile), index, "nothing to do the second time")
    }

    /// A remote/ file edited here, its copy lost before the edit went up: the edit is gone, so
    /// the bucket's version stands, readable here again with its own size and times, and nothing
    /// goes up for it. A remote/ file with no edit waiting stays listed and reads from the bucket.
    func testARemoteEditLostWithItsCopyGivesWayToTheBucket() throws {
        let (a, b) = try twoMacsFollowing()
        try a.putHome(".config/tool/remote", "remote token")
        _ = try a.engine.add(path: a.home(".config/tool/remote").path, target: nil, cls: .remote)
        try a.write("remote/cut.txt", Data("remote, to be cut".utf8))
        try a.write("remote/clean.txt", Data("remote, never edited".utf8))
        a.sync()
        b.sync()
        let edited = ["remote/config/tool/remote", "remote/cut.txt"]
        let paths = edited + ["remote/clean.txt"]
        let uploaded = try paths.map { try Data(contentsOf: object(a, $0)) }
        for path in paths { try a.engine.replicator.fetchWhole(path) }
        for path in edited { try a.write(path, Data("an edit of \(path) that never went up".utf8)) }
        let copies = try paths.map { a.store.backingURL($0, try XCTUnwrap(a.store.entry($0))) }
        a.engine.lockNow("test")
        XCTAssertEqual(unlink(copies[0].path), 0)
        XCTAssertEqual(truncate(copies[1].path, 100), 0)
        XCTAssertEqual(unlink(copies[2].path), 0)

        try a.engine.unlock(password: password)
        XCTAssertEqual(a.store.entry("remote/clean.txt")?.cached, false)
        XCTAssertEqual(try a.text("remote/clean.txt"), "remote, never edited", "read from the bucket before any pass")
        for path in edited { XCTAssertThrowsError(try a.lookup(path), "listed again by the next pass") }
        XCTAssertEqual(notices(a).count, 1, "\(notices(a))")
        let logged = try log(a)
        XCTAssertTrue(logged.contains("3 entries whose content was missing corrected"), logged)
        a.engine.reconcile()
        a.sync()
        a.engine.reconcile()
        a.sync()
        b.sync()
        XCTAssertNil(a.engine.status().problem)
        XCTAssertEqual(a.engine.status().waiting, 0)
        XCTAssertEqual(try a.text("remote/config/tool/remote"), "remote token")
        XCTAssertEqual(try a.text("remote/cut.txt"), "remote, to be cut")
        XCTAssertEqual(try a.text("remote/clean.txt"), "remote, never edited")
        for path in paths {
            let here = try XCTUnwrap(a.store.entry(path), path)
            let there = try XCTUnwrap(b.store.entry(path), path)
            XCTAssertEqual([here.size, here.mtime, here.editedAt] as [AnyHashable], [there.size, there.mtime, there.editedAt],
                           "\(path) has the bucket's size and times")
            XCTAssertFalse(here.cached, path)
        }
        XCTAssertEqual(try paths.map { try Data(contentsOf: object(a, $0)) }, uploaded, "nothing went up for them")
        XCTAssertEqual(try b.text("remote/config/tool/remote"), "remote token")
        XCTAssertEqual(try b.text("remote/cut.txt"), "remote, to be cut")
        XCTAssertEqual(b.engine.stateCopy()?.links.map(\.path), ["~/.config/tool/remote"])
        XCTAssertEqual(a.engine.status().links.first?.state, "ok")
    }

    // MARK: - Twice, and a crash in the middle

    func testARepairHappensOnceEvenAfterACrash() throws {
        let a = try oneMac()
        try a.write("synced/unsent.txt", Data("unsent".utf8)) // never uploaded: no name in its header
        try a.write("local/l", Data("local".utf8))
        foldJournal(a)
        a.engine.lockNow("test")
        try FileManager.default.removeItem(at: a.paths.indexFile)

        // A crash after the renames, before the index is written: here, ~/.shrug can't be written.
        chmod(a.paths.state.path, 0o500)
        XCTAssertThrowsError(try a.engine.unlock(password: password))
        chmod(a.paths.state.path, 0o700)
        XCTAssertEqual(try contentNames(a.paths.objectStore).count, 1)

        try a.engine.unlock(password: password)
        XCTAssertEqual(try recovered(a, .synced), ["unsent"])
        XCTAssertEqual(try recovered(a, .local), ["local"])
        XCTAssertEqual(try contentNames(a.paths.objectStore).count, 1, "one copy of each")
        XCTAssertEqual(try contentNames(a.paths.localStore).count, 1)
        let told = notices(a)
        XCTAssertEqual(told.count, 1)
        let index = try Data(contentsOf: a.paths.indexFile)

        a.engine.lockNow("test")
        try a.engine.unlock(password: password)
        XCTAssertEqual(try recovered(a, .synced), ["unsent"])
        XCTAssertEqual(try recovered(a, .local), ["local"])
        XCTAssertEqual(notices(a), told, "nothing new to tell")
        XCTAssertEqual(try Data(contentsOf: a.paths.indexFile), index, "nothing to do the second time")
        a.sync()
        XCTAssertEqual(a.engine.status().waiting, 0)
    }

    // MARK: - Renames whose record was lost

    func testARenameOntoADeletedNameWhoseRecordWasLostKeepsTheEdit() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/old.txt", Data("old".utf8))
        a.sync()
        try a.remove("synced/old.txt")
        try a.write("synced/draft.txt", Data("first draft".utf8))
        a.sync()
        b.sync()
        let keys = a.store.keys
        let before = try bucketNow(keys)
        try offline { try a.write("synced/draft.txt", Data("edited offline".utf8)) }
        a.store.save()
        let journal = try Data(contentsOf: a.paths.journalFile)
        try a.rename("synced/draft.txt", "synced/old.txt")
        try journal.write(to: a.paths.journalFile) // the rename's record never reached the disk

        let again = try restarted(a)
        XCTAssertEqual(try recovered(again, .synced), ["edited offline"])
        again.sync()
        XCTAssertNil(again.engine.status().problem)
        XCTAssertEqual(again.engine.status().waiting, 0)
        try assertBucketKept(before, keys)
        b.sync()
        XCTAssertEqual(try recovered(b, .synced), ["edited offline"], "it reached the bucket")
        XCTAssertEqual(try b.text("synced/draft.txt"), "first draft")
        XCTAssertEqual(try b.names("synced"), ["draft.txt", "recovered"])
    }

    func testAFolderRenamedOntoDeletedNamesKeepsEveryEdit() throws {
        let (a, b) = try twoMacs()
        try a.mkdirs("synced/old")
        for n in ["x", "y", "z"] { try a.write("synced/old/\(n)", Data("old \(n)".utf8)) }
        a.sync()
        for n in ["x", "y", "z"] { try a.remove("synced/old/\(n)") }
        try a.fs.rmdir(a.lookup("synced"), "old", a.ctx).get()
        try a.mkdirs("synced/new")
        for n in ["x", "y", "z"] { try a.write("synced/new/\(n)", Data("draft \(n)".utf8)) }
        a.sync()
        let keys = a.store.keys
        let before = try bucketNow(keys)
        try offline { for n in ["x", "y", "z"] { try a.write("synced/new/\(n)", Data("edited \(n)".utf8)) } }
        a.store.save()
        let journal = try Data(contentsOf: a.paths.journalFile)
        try a.rename("synced/new", "synced/old")
        try journal.write(to: a.paths.journalFile)

        let again = try restarted(a)
        XCTAssertEqual(try recovered(again, .synced), ["edited x", "edited y", "edited z"])
        again.sync()
        XCTAssertNil(again.engine.status().problem)
        try assertBucketKept(before, keys)
        b.sync()
        XCTAssertEqual(try recovered(b, .synced), ["edited x", "edited y", "edited z"])
    }

    /// The other order: the rename was saved, but the content is still at the old name.
    func testARenameSavedBeforeItsContentMovedKeepsTheEdit() throws {
        let a = try oneMac()
        try a.write("synced/old.txt", Data("old".utf8))
        a.sync()
        try a.remove("synced/old.txt")
        try a.write("synced/draft.txt", Data("first draft".utf8))
        a.sync()
        try offline { try a.write("synced/draft.txt", Data("edited offline".utf8)) }
        try a.rename("synced/draft.txt", "synced/old.txt")
        a.store.save()
        try FileManager.default.moveItem(at: objectFile(a, "synced/old.txt"), to: objectFile(a, "synced/draft.txt"))

        let again = try restarted(a)
        XCTAssertEqual(try recovered(again, .synced), ["edited offline"])
        again.sync()
        XCTAssertNil(again.engine.status().problem)
        XCTAssertEqual(try recovered(again, .synced), ["edited offline"])
    }

    // MARK: - Between Macs

    func testAnEditFromAnotherMacStandsAfterARebuild() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/shared.txt", Data("v1".utf8))
        a.sync()
        b.sync()
        try b.write("synced/shared.txt", Data("v2 from b".utf8))
        b.sync()
        let keys = b.store.keys
        let before = try bucketNow(keys)
        foldJournal(a)
        a.engine.lockNow("test")
        try flip(a.paths.indexFile)

        try a.engine.unlock(password: password)
        a.sync()
        XCTAssertEqual(try a.text("synced/shared.txt"), "v2 from b")
        XCTAssertEqual(try bucketNow(keys)[b.store.objectKey("synced/shared.txt")]?.version,
                       before[b.store.objectKey("synced/shared.txt")]?.version, "b's object is unchanged")
        try assertBucketKept(before, keys)
        XCTAssertEqual(try recovered(a, .synced), [])
    }

    func testAnEditThatHadNotUploadedGoesUpAfterARebuild() throws {
        let (a, b) = try twoMacs()
        try a.write("synced/shared.txt", Data("v1".utf8))
        a.sync()
        b.sync()
        let keys = b.store.keys
        let before = try bucketNow(keys)
        try offline { try a.write("synced/shared.txt", Data("v2 from a".utf8)) }
        foldJournal(a)
        a.engine.lockNow("test")
        try flip(a.paths.indexFile)

        try a.engine.unlock(password: password)
        a.sync()
        b.sync()
        XCTAssertEqual(try b.text("synced/shared.txt"), "v2 from a")
        try assertBucketKept(before, keys)
        XCTAssertEqual(try recovered(a, .synced), [])
    }

    /// A remote/ file being edited when the index was lost: back at its path, still on this
    /// Mac, and its edit goes up.
    func testARemoteFileBeingEditedComesBackAfterARebuild() throws {
        let (a, b) = try twoMacs()
        try a.write("remote/notes.txt", Data("v1".utf8))
        a.sync()
        b.sync()
        try a.engine.replicator.fetchWhole("remote/notes.txt")
        try offline { try a.write("remote/notes.txt", Data("v2, being edited".utf8)) }
        let keys = a.store.keys
        let before = try bucketNow(keys)
        foldJournal(a)
        a.engine.lockNow("test")
        try flip(a.paths.indexFile)

        try a.engine.unlock(password: password)
        XCTAssertEqual(a.store.entry("remote/notes.txt")?.cached, true)
        XCTAssertEqual(a.store.entry("remote/notes.txt")?.dirty, true)
        XCTAssertEqual(try a.text("remote/notes.txt"), "v2, being edited")
        a.sync()
        XCTAssertEqual(a.store.entry("remote/notes.txt")?.cached, false, "uploaded, so no longer kept here")
        try assertBucketKept(before, keys)
        b.sync()
        XCTAssertEqual(try b.text("remote/notes.txt"), "v2, being edited")
    }

    func testAnOfflineUnlockAfterARebuildWorks() throws {
        let a = try oneMac()
        try a.write("synced/s", Data("synced".utf8))
        try a.write("local/l", Data("local".utf8))
        a.sync()
        foldJournal(a)
        a.engine.lockNow("test")
        try flip(a.paths.indexFile)
        try offline {
            try a.engine.unlock(password: password)
            XCTAssertEqual(try a.text("synced/s"), "synced")
            XCTAssertEqual(try recovered(a, .local), ["local"])
            a.sync()
        }
        a.sync()
        XCTAssertNil(a.engine.status().problem)
        XCTAssertEqual(a.engine.status().waiting, 0)
    }

    // MARK: - Links

    func testLinksSurviveARebuild() throws {
        let (a, b) = try twoMacsFollowing()
        try a.putHome(".config/tool/token", "synced token")
        _ = try a.engine.add(path: a.home(".config/tool/token").path, target: nil, cls: .synced)
        try a.putHome(".config/tool/key", "local key")
        _ = try a.engine.add(path: a.home(".config/tool/key").path, target: nil, cls: .local)
        a.sync()
        b.sync()
        let both = ["~/.config/tool/key", "~/.config/tool/token"]
        XCTAssertEqual(b.engine.stateCopy()?.links.map(\.path), both)
        foldJournal(a)
        a.engine.lockNow("test")
        try flip(a.paths.indexFile)

        try a.engine.unlock(password: password)
        XCTAssertEqual(a.engine.stateCopy()?.everSynced, false)
        XCTAssertTrue(notices(a).contains { $0.contains("rebuilt") && $0.contains("link") }, "\(notices(a))")
        a.engine.reconcile()
        a.sync()
        a.engine.reconcile()
        a.sync()
        b.sync()
        XCTAssertEqual(b.engine.stateCopy()?.links.map(\.path), both, "both links stay in the profile")
        XCTAssertEqual(a.engine.stateCopy()?.links.map(\.path), both)
        XCTAssertEqual(try a.text("synced/config/tool/token"), "synced token")
        XCTAssertEqual(a.engine.status().links.first { $0.target == "default/synced/config/tool/token" }?.state, "ok")
        XCTAssertEqual(a.engine.found(a.home(".config/tool/token"), "synced/config/tool/token"), .ourLink)
        XCTAssertEqual(try recovered(a, .local), ["local key"])
    }

    /// Nothing for the check to find, but the index lost what only it knew: the remote/ file
    /// a link points at. The link waits for the file instead of leaving the profile.
    func testALinkToARemoteFileSurvivesARebuild() throws {
        let (a, b) = try twoMacsFollowing()
        try a.putHome(".config/tool/remote", "remote token")
        _ = try a.engine.add(path: a.home(".config/tool/remote").path, target: nil, cls: .remote)
        a.sync()
        b.sync()
        XCTAssertEqual(a.store.entry("remote/config/tool/remote")?.cached, false, "only in the bucket")
        foldJournal(a)
        a.engine.lockNow("test")
        try flip(a.paths.indexFile)

        try a.engine.unlock(password: password)
        XCTAssertEqual(a.engine.stateCopy()?.everSynced, false)
        a.engine.reconcile()
        a.sync()
        a.engine.reconcile()
        a.sync()
        b.sync()
        XCTAssertEqual(b.engine.stateCopy()?.links.map(\.path), ["~/.config/tool/remote"])
        XCTAssertEqual(try a.text("remote/config/tool/remote"), "remote token")
        XCTAssertEqual(a.engine.status().links.first?.state, "ok")
    }

    // MARK: - What a clean check costs

    /// Makes every file in `dirs` unreadable (mode 000), so whatever opens one fails. Returns what
    /// gives them their modes back; that also runs at the end of the test, should it stop early.
    func makeUnreadable(_ dirs: [URL]) throws -> (count: Int, restore: () -> Void) {
        var modes: [(String, mode_t)] = []
        for dir in dirs {
            for name in try FileManager.default.contentsOfDirectory(atPath: dir.path) {
                let path = dir.appendingPathComponent(name).path
                var st = stat()
                guard lstat(path, &st) == 0, st.st_mode & S_IFMT == S_IFREG else { continue }
                modes.append((path, st.st_mode & 0o7777))
            }
        }
        let restore = { for (path, mode) in modes { chmod(path, mode) } }
        addTeardownBlock(restore)
        for (path, _) in modes { XCTAssertEqual(chmod(path, 0), 0, path) }
        return (modes.count, restore)
    }

    /// When all is well the check opens no file and writes nothing: it lists the store and looks
    /// at each file's size, as unlocking already did. So it costs the same whatever the files
    /// hold. A slowdown that is pure computation, with no extra disk work, is not caught here.
    func testACleanUnlockOpensNoFileAndWritesNothing() throws {
        let a = try oneMac()
        for i in 0..<1000 {
            try a.store.createFile("local/many/dir\(i % 20)/file\(i)")
            try a.store.createFile("synced/many/dir\(i % 20)/file\(i)")
        }
        foldJournal(a)
        let keys = a.store.keys
        let localKey = a.store.localKey
        a.engine.lockNow("test")
        let index = try Data(contentsOf: a.paths.indexFile)
        let journal = try Data(contentsOf: a.paths.journalFile)

        let saved = SavedIndex(paths: a.paths, key: localKey)
        var loaded = try saved.load()
        saved.close()
        let unreadable = try makeUnreadable([a.paths.objectStore, a.paths.localStore])
        XCTAssertEqual(unreadable.count, 2000, "every file's content")
        let report = StoreCheck(paths: a.paths, keys: keys, localKey: localKey, now: Date(), macName: "a").run(&loaded.entries, loaded)
        unreadable.restore()
        XCTAssertFalse(report.changed, "no file had to be opened to find all is well")
        XCTAssertEqual(report.leftovers, [])
        XCTAssertEqual(try Data(contentsOf: a.paths.indexFile), index, "nothing was written")
        XCTAssertEqual(try Data(contentsOf: a.paths.journalFile), journal)

        try a.engine.unlock(password: password)
        XCTAssertEqual(try Data(contentsOf: a.paths.indexFile), index)
        XCTAssertEqual(try a.names("local/many/dir7").count, 50)
        XCTAssertEqual(notices(a), [])
    }
}

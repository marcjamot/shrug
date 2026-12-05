import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// The order in which a pass puts changes in the bucket, as another Mac may look at any moment.
final class PassOrderTests: ShrugTestCase {
    /// Both Macs follow a profile with ~/.kube/config linked to synced/kube/config, placed on both.
    func linkedOnBoth() throws -> (Mac, Mac) {
        let (a, b) = try twoMacsFollowing()
        _ = try a.engine.add(path: a.home(".kube/config").path, target: nil, cls: nil)
        try a.write("synced/kube/config", Data("context".utf8))
        a.sync()
        b.sync()
        try follow(b)
        XCTAssertEqual(b.engine.found(b.home(".kube/config"), "synced/kube/config"), .ourLink)
        return (a, b)
    }

    /// Runs `body` while the storage won't take a profile, as when a pass is cut just before it.
    func profilesRefused(_ body: () -> Void) {
        let profiles = bucket.appendingPathComponent("m/p")
        XCTAssertEqual(chmod(profiles.path, 0o500), 0)
        defer { chmod(profiles.path, 0o700) }
        body()
    }

    /// Passes and reconciles on both Macs, in both orders, more often than it takes for nothing
    /// more to change.
    func settle(_ a: Mac, _ b: Mac) {
        for _ in 0..<3 {
            for m in [a, b, b, a] {
                m.sync()
                m.engine.reconcile()
            }
        }
    }

    func target(_ m: Mac, _ path: String) -> String? {
        m.engine.stateCopy()?.links.first { $0.path == path }?.target
    }

    /// When an object last changed in the bucket, in nanoseconds.
    func changedAt(_ url: URL) -> Int64 {
        var st = stat()
        XCTAssertEqual(stat(url.path, &st), 0, url.lastPathComponent)
        return Int64(st.st_ctimespec.tv_sec) * 1_000_000_000 + Int64(st.st_ctimespec.tv_nsec)
    }

    func testAMovedLinkedFileKeepsItsLinkWhenAnotherMacLooksBeforeTheProfileIsUp() throws {
        let (a, b) = try linkedOnBoth()
        try a.rename("synced/kube/config", "synced/kube/work")
        a.engine.reconcile()
        profilesRefused { a.sync() }
        b.sync()
        b.engine.reconcile()

        settle(a, b)
        for m in [a, b] {
            let name = m.paths.home.lastPathComponent
            XCTAssertEqual(target(m, "~/.kube/config"), "synced/kube/work", "still in the profile, on \(name)")
            XCTAssertEqual(m.engine.found(m.home(".kube/config"), "synced/kube/work"), .ourLink, "placed on \(name)")
            XCTAssertEqual(try m.text("synced/kube/work"), "context")
            XCTAssertNil(m.store.entry("synced/kube/config"), "the old name is gone on \(name)")
        }
    }

    func testAMoveOfALinkedFileGoesUpAsFileThenProfileThenMarker() throws {
        let (a, _) = try linkedOnBoth()
        try a.rename("synced/kube/config", "synced/kube/work")
        a.sync()

        let file = changedAt(object(a, "synced/kube/work"))
        let profile = changedAt(bucket.appendingPathComponent(a.store.keys.profileKey("work")))
        let marker = changedAt(object(a, "synced/kube/config"))
        XCTAssertLessThan(file, profile, "the file before the profile")
        XCTAssertLessThan(profile, marker, "the profile before the delete marker")
        XCTAssertEqual(a.engine.status().waiting, 0)
    }

    func testADeleteMarkerWaitsForAProfileThatCouldntGoUp() throws {
        let (a, b) = try linkedOnBoth()
        try a.rename("synced/kube/config", "synced/kube/work")
        profilesRefused { a.sync() }
        XCTAssertEqual(a.store.rawEntry("synced/kube/config")?.dirty, true, "its marker waits")
        XCTAssertEqual(a.engine.status().waiting, 2, "the marker and the profile")
        let problem = try XCTUnwrap(a.engine.status().problem)
        XCTAssertTrue(problem.hasPrefix("1 file couldn't sync. The profile: couldn't upload"), problem)
        b.sync()
        XCTAssertEqual(try b.text("synced/kube/config"), "context", "B still has the old name")
        XCTAssertEqual(try b.text("synced/kube/work"), "context")

        a.sync()
        XCTAssertEqual(a.store.rawEntry("synced/kube/config")?.dirty, false, "it went up with the profile")
        XCTAssertEqual(a.engine.status().waiting, 0)
        XCTAssertNil(a.engine.status().problem)
        b.sync()
        XCTAssertNil(b.store.entry("synced/kube/config"))
    }

    func testADeleteWithNoProfileWaitingGoesUpInTheSamePass() throws {
        let (a, b) = try linkedOnBoth()
        try a.write("synced/notes", Data("old notes".utf8))
        a.sync()
        b.sync()
        try a.remove("synced/notes")
        a.sync()
        XCTAssertEqual(a.store.rawEntry("synced/notes")?.dirty, false)
        b.sync()
        XCTAssertNil(b.store.entry("synced/notes"))
    }

    /// A link this Mac never agreed to stays in the profile when its file is deleted here, and
    /// the profile waits for another change: neither waits for the other.
    func testAProfileLinkingToADeletedFileDoesntHoldUpItsMarker() throws {
        let (a, b) = try twoMacsFollowing()
        _ = try b.engine.add(path: b.home(".kube/config").path, target: nil, cls: nil)
        b.sync()
        a.sync()
        _ = try a.engine.add(path: a.home(".aws/credentials").path, target: nil, cls: nil)
        try a.remove("synced/kube/config")
        a.engine.reconcile()
        XCTAssertEqual(a.engine.stateCopy()?.links.count, 2, "the link stays in A's profile")
        a.sync()
        XCTAssertEqual(a.store.rawEntry("synced/kube/config")?.dirty, false, "the marker went up")
        XCTAssertEqual(a.engine.status().waiting, 0)

        b.sync()
        b.engine.reconcile()
        XCTAssertEqual(b.engine.status().links.map(\.path), ["~/.aws/credentials"], "deleting removed the link")
    }

    /// A scratch file never goes up, so a profile linking to one doesn't wait for it, nor do the
    /// delete markers.
    func testALinkedFileRenamedToAScratchNameDoesntHoldUpTheMarkers() throws {
        let (a, _) = try linkedOnBoth()
        try a.rename("synced/kube/config", "synced/kube/config.swp")
        a.sync()
        XCTAssertEqual(a.store.rawEntry("synced/kube/config")?.dirty, false, "the marker went up")
        XCTAssertEqual(a.engine.stateCopy()?.profileDirty, false)
    }
}

import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// A notice stays until you've read it, then it's gone for good.
final class NoticeTests: ShrugTestCase {
    func setUpMac() throws -> Mac {
        let a = mac("a")
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        return a
    }

    func notices(_ m: Mac) -> [String] { m.engine.status().notices }

    func testReadingANoticeRemovesOnlyThatOneForGood() throws {
        let a = try setUpMac()
        for note in ["first", "second", "third"] { a.engine.notify(note) }
        a.engine.readNotice("second")
        XCTAssertEqual(notices(a), ["first", "third"])
        a.engine.lockNow("test")
        try a.engine.unlock(password: password)
        XCTAssertEqual(notices(a), ["first", "third"], "still gone after a lock and an unlock")
        a.engine.readNotice("not a notice")
        XCTAssertEqual(notices(a), ["first", "third"])
    }

    func testANoticeAddedWhileAnotherIsReadStays() throws {
        let a = try setUpMac()
        for round in 0..<20 {
            a.engine.notify("old \(round)")
            DispatchQueue.concurrentPerform(iterations: 2) { i in
                if i == 0 { a.engine.readNotice("old \(round)") } else { a.engine.notify("new \(round)") }
            }
            XCTAssertEqual(notices(a), ["new \(round)"], "round \(round)")
            a.engine.readNotice("new \(round)")
        }
    }

    /// A link that needs you says so with its state, and counts on the icon: a notice about it
    /// would come back on every reconcile after you read it.
    func testALinkThatNeedsYouIsntAlsoANotice() throws {
        let (a, b) = try twoMacsFollowing()
        try a.write("synced/here", Data("here".utf8))
        a.engine.updateState {
            $0.links = [Link(path: "~/folder", target: "synced/here"), Link(path: "~/asked", target: "synced/here"),
                        Link(path: "~/Library/LaunchAgents/x.plist", target: "synced/here")]
            $0.approved = ["~/folder", "~/Library/LaunchAgents/x.plist"]
            $0.profileDirty = true
            $0.profileGen += 1
        }
        try FileManager.default.createDirectory(at: a.home("folder"), withIntermediateDirectories: false)
        for _ in 0..<2 {
            a.engine.reconcile()
            XCTAssertEqual(notices(a), [])
            XCTAssertEqual(a.engine.status().links.map(\.kind), [.needsYou, .needsYou, .needsYou])
        }
        a.sync()
        b.sync()
        b.engine.reconcile()
        XCTAssertEqual(notices(b), [], "nor on the Mac the links came to")
        XCTAssertEqual(b.engine.status().links.map(\.kind), [.needsYou, .needsYou, .needsYou])
    }

    func testNoticesOverTheSocket() throws {
        let a = try setUpMac()
        func send(_ args: [String: String] = [:]) -> IPCResponse { a.engine.handle(IPCRequest("notices", args)) }
        XCTAssertEqual(send().message, "No notices.")
        XCTAssertEqual(send(["clear": "1"]).message, "No notices to clear.")
        a.engine.notify("moved     ~/.gitconfig to ~/.gitconfig.old")
        a.engine.notify("The storage went back to an older synced/token; Shrug won't use it")
        let listed = send()
        XCTAssertTrue(listed.ok)
        XCTAssertEqual(listed.message, """
        moved     ~/.gitconfig to ~/.gitconfig.old
        The storage went back to an older synced/token; Shrug won't use it
        """)
        XCTAssertEqual(notices(a).count, 2, "listing them doesn't remove them")

        let cleared = send(["clear": "1"])
        XCTAssertTrue(cleared.ok)
        XCTAssertEqual(cleared.message, """
        Cleared 2 notices:
          moved     ~/.gitconfig to ~/.gitconfig.old
          The storage went back to an older synced/token; Shrug won't use it
        """)
        XCTAssertEqual(notices(a), [])
        a.engine.notify("one")
        XCTAssertEqual(send(["clear": "1"]).message, "Cleared 1 notice:\n  one")

        a.engine.notify("two")
        a.engine.lockNow("test")
        XCTAssertEqual(send().code, "password-needed", "the notices are sealed while locked")
        XCTAssertEqual(send(["clear": "1"]).code, "password-needed")
        try a.engine.unlock(password: password)
        XCTAssertEqual(notices(a), ["two"], "nothing was cleared while locked")
    }
}

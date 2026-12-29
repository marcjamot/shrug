import XCTest
@testable import ShrugCore

/// What the menu bar shows: what needs you, the icon, and the menu's lines.
final class StatusMenuTests: XCTestCase {
    let ejected = "not open: it was ejected (lock and unlock Shrug to open it again)"
    let stillOpen = "STILL OPEN: it couldn't be ejected, and Shrug keeps trying"
    let syncProblem = "1 file couldn't sync. synced/big.iso: it is larger than the 5 GB limit"

    func link(_ path: String, _ kind: LinkInfo.Kind, _ state: String? = nil) -> LinkInfo {
        LinkInfo(path: path, target: "default/synced/x", state: state ?? (kind == .ok ? "ok" : "\(kind)"), kind: kind)
    }

    /// Set up, unlocked, mounted, up to date, nothing wrong.
    func unlocked() -> StatusInfo {
        var s = StatusInfo(setUp: true, unlocked: true, touchID: true, mounted: true, mount: "/Users/someone/Shrug",
                           profile: "work", online: true)
        s.disk = DiskInfo(path: "/Users/someone/ShrugDisk")
        s.disk?.open = true
        return s
    }

    /// What status holds while locked: nothing that could name a file.
    func locked() -> StatusInfo {
        StatusInfo(setUp: true, unlocked: false, touchID: true, mounted: true, mount: "/Users/someone/Shrug")
    }

    func withDiskProblem(_ s: StatusInfo, _ problem: String) -> StatusInfo {
        var s = s
        s.disk = DiskInfo(path: "/Users/someone/ShrugDisk")
        s.disk?.problem = problem
        return s
    }

    // MARK: - What needs you

    func testNothingNeedsYouWhenAllIsWell() {
        var s = unlocked()
        s.waiting = 3
        s.links = [link("~/.kube/config", .ok), link("~/.npmrc", .handling), link("~/.aws/config", .yourChoice)]
        s.notices = ["moved     ~/.gitconfig to ~/.gitconfig.old (this Mac's own file, to make way for Shrug's link)"]
        XCTAssertEqual(s.needsYou, [])
        XCTAssertEqual(locked().needsYou, [])
    }

    func testEachKindOfProblemNeedsYouAlone() {
        var notMounted = unlocked()
        notMounted.mounted = false
        XCTAssertEqual(notMounted.needsYou, ["The Shrug folder isn't mounted"])

        XCTAssertEqual(withDiskProblem(unlocked(), ejected).needsYou, ["ShrugDisk: \(ejected)"])

        var sync = unlocked()
        sync.problem = syncProblem
        XCTAssertEqual(sync.needsYou, [syncProblem])

        var links = unlocked()
        links.links = [link("~/.ssh/config", .needsYou, "added on another Mac: 'shrug use work' to place it")]
        XCTAssertEqual(links.needsYou, ["~/.ssh/config: added on another Mac: 'shrug use work' to place it"])
    }

    func testEveryProblemNeedsYouTogetherMostPressingFirst() {
        var s = withDiskProblem(unlocked(), ejected)
        s.mounted = false
        s.problem = syncProblem
        s.links = [link("~/a", .needsYou, "a folder is in the way"), link("~/b", .ok), link("~/c", .yourChoice),
                   link("~/d", .handling), link("~/e", .needsYou, "not placed: not a plain path")]
        XCTAssertEqual(s.needsYou, ["The Shrug folder isn't mounted", "ShrugDisk: \(ejected)", syncProblem,
                                    "~/a: a folder is in the way", "~/e: not placed: not a plain path"])
    }

    func testWhileLockedTheFolderAndTheDiskStillNeedYou() {
        var s = withDiskProblem(locked(), stillOpen)
        s.mounted = false
        XCTAssertEqual(s.needsYou, ["The Shrug folder isn't mounted", "ShrugDisk: \(stillOpen)"])
    }

    func testAFolderNotMountedOnAMacNotSetUpIsntCounted() {
        let s = StatusInfo(setUp: false, unlocked: false, touchID: false, mounted: false, mount: "/Users/someone/Shrug")
        XCTAssertEqual(s.needsYou, [])
    }

    // MARK: - The icon

    func testWaitingUploadsAndLinksThatDontNeedYouLeaveTheIconBare() {
        var s = unlocked()
        s.waiting = 2
        s.links = [link("~/.kube/config", .ok), link("~/.npmrc", .handling),
                   link("~/.aws/config", .yourChoice, "removed on this Mac: 'shrug use work' to place it again")]
        let menu = StatusMenu(s)
        XCTAssertEqual(menu.count, 0)
        XCTAssertEqual(menu.tooltip, "Shrug: unlocked")
    }

    func testTheIconCountsWhatNeedsYouAndItsTooltipNamesTheFirst() {
        var s = withDiskProblem(unlocked(), ejected)
        s.waiting = 5
        s.problem = syncProblem
        s.links = [link("~/a", .needsYou, "a folder is in the way"), link("~/b", .yourChoice)]
        let menu = StatusMenu(s)
        XCTAssertEqual(menu.count, 3)
        XCTAssertEqual(menu.tooltip, "Shrug: unlocked\nShrugDisk: \(ejected)")
    }

    func testTheIconCountsEachNoticeAndItsTooltipNamesTheFirstCutShort() {
        var s = unlocked()
        s.notices = ["This Mac's keys file was damaged or missing, so Shrug used its copy and repaired it. "
                     + "Nothing was lost and nothing is needed from you.", "moved     ~/.npmrc to ~/.npmrc.old"]
        var menu = StatusMenu(s)
        XCTAssertEqual(menu.count, 2)
        XCTAssertEqual(menu.tooltip, "Shrug: unlocked\nThis Mac's keys file was damaged or missing, so Shrug used…")
        s.problem = syncProblem
        menu = StatusMenu(s)
        XCTAssertEqual(menu.count, 3)
        XCTAssertEqual(menu.tooltip, "Shrug: unlocked\n\(syncProblem)", "what needs you comes first")
    }

    func testTheIconCountsTheDiskLeftOpenWhileLocked() {
        let menu = StatusMenu(withDiskProblem(locked(), stillOpen))
        XCTAssertEqual(menu.count, 1)
        XCTAssertEqual(menu.tooltip, "Shrug: locked\nShrugDisk: \(stillOpen)")
    }

    // MARK: - The menu

    func testTheMenuWhenNothingIsWrong() {
        var s = unlocked()
        s.waiting = 2
        s.links = [link("~/.kube/config", .ok), link("~/.aws/config", .yourChoice)]
        XCTAssertEqual(StatusMenu(s).lines, [
            .info("Shrug: unlocked"),
            .info("2 waiting to upload"),
            .info("Profile: work"),
            .separator,
            .action("Lock Now", .lock),
            .action("Trust This Network…", .trustNetwork),
            .action("Open Shrug Folder", .openFolder),
            .action("Open ShrugDisk", .openDisk),
        ])
    }

    func testTheMenuListsEachGroupWithAClickToLockOrUnlockIt() {
        var s = unlocked()
        s.groups = [GroupInfo(name: "prod", unlocked: true), GroupInfo(name: "staging", unlocked: false, waiting: 2)]
        let menu = StatusMenu(s)
        XCTAssertEqual(menu.count, 0, "a locked group needs nothing from you")
        XCTAssertEqual(menu.lines, [
            .info("Shrug: unlocked"),
            .info("Up to date"),
            .info("Profile: work"),
            .separator,
            .info("Groups:"),
            .action("  prod: unlocked (click to lock)", .lockGroup("prod")),
            .action("  staging: locked (click to unlock)", .unlockGroup("staging")),
            .separator,
            .action("Lock Now", .lock),
            .action("Trust This Network…", .trustNetwork),
            .action("Open Shrug Folder", .openFolder),
            .action("Open ShrugDisk", .openDisk),
        ])
        s.open = [OpenInfo(id: 7, path: "staging/synced/kube/config"),
                  OpenInfo(id: 8, path: "staging/synced/token", who: "Terminal (ttys003)")]
        XCTAssertEqual(StatusMenu(s).lines[4...11], [
            .info("Groups:"),
            .action("  prod: unlocked (click to lock)", .lockGroup("prod")),
            .action("  staging: locked (click to unlock)", .unlockGroup("staging")),
            .separator,
            .info("Open in locked groups:"),
            .action("  staging/synced/kube/config: every program (click to lock)", .revoke(7)),
            .action("  staging/synced/token: Terminal (ttys003) (click to lock)", .revoke(8)),
            .separator,
        ])
        let at = Date(timeIntervalSince1970: 2_000_000_000)
        let utc = TimeZone(identifier: "UTC")!
        s.received = [ReceiptInfo(at: at, program: "kubectl", path: "prod/synced/token", how: .read),
                      ReceiptInfo(at: at, program: "a program, through ~/Shrug", path: "prod/synced/kube/config", how: .briefly),
                      ReceiptInfo(at: at, program: "ssh, in Code", path: "prod/synced/ssh/deploy", how: .signed, count: 3)]
        XCTAssertEqual(StatusMenu(s, zone: utc).lines[11...16], [
            .separator,
            .info("Used a secret since Shrug unlocked:"),
            .text("  03:33 kubectl: prod/synced/token", full: "03:33 kubectl: read prod/synced/token"),
            .text("  03:33 a program, through ~/Shrug: prod/synced/kube/config",
                  full: "03:33 a program, through ~/Shrug: was able to read prod/synced/kube/config for 5 seconds"),
            .text("  03:33 ssh, in Code: signed with prod/synced/ssh/deploy (3…",
                  full: "03:33 ssh, in Code: signed with prod/synced/ssh/deploy (3 times)"),
            .separator,
        ])
        s.received = (0..<10).map { ReceiptInfo(at: at, program: "p\($0)", path: "prod/synced/x", how: .read) }
        let lines = StatusMenu(s, zone: utc).lines
        XCTAssertEqual(lines[13], .text("  03:33 p2: prod/synced/x", full: "03:33 p2: read prod/synced/x"), "the latest eight")
        XCTAssertEqual(lines[21], .info("  and 2 more ('shrug status' lists more)"))
        (s.groups, s.open, s.received) = ([], [], [])
        XCTAssertFalse(StatusMenu(s).lines.contains(.info("Groups:")))
        XCTAssertFalse(StatusMenu(s).lines.contains(.info("Open in locked groups:")))
        XCTAssertFalse(StatusMenu(s).lines.contains(.info("Used a secret since Shrug unlocked:")))
    }

    func testTheMenuCountsTheKeysOfTheSSHAgentWhenThereAreAny() {
        var s = unlocked()
        s.agent = AgentInfo(socket: "/Users/someone/.shrug/agent.sock", keys: 1)
        XCTAssertTrue(StatusMenu(s).lines.contains(.info("SSH agent: 1 key")))
        s.agent?.keys = 0
        XCTAssertFalse(StatusMenu(s).lines.contains { if case .info(let text) = $0 { text.hasPrefix("SSH agent:") } else { false } })
    }

    func testTheMenuWhileLockedNamesNoGroup() {
        var s = locked()
        s.groups = nil
        XCTAssertFalse(StatusMenu(s).lines.contains(.info("Groups:")))
    }

    func testTheMenuWithOneOfEverythingPutsWhatNeedsYouFirst() {
        var s = withDiskProblem(unlocked(), ejected)
        s.mounted = false
        s.problem = syncProblem
        s.waiting = 1
        s.trustedHere = "home"
        s.agent = AgentInfo(socket: "/Users/someone/.shrug/agent.sock", keys: 2)
        s.links = [link("~/.kube/config", .ok), link("~/.npmrc", .needsYou, "a folder is in the way"),
                   link("~/.aws/config", .yourChoice), link("~/.netrc", .handling, "not placed yet")]
        s.notices = ["Shrug repaired this Mac's keys file."]
        XCTAssertEqual(StatusMenu(s).lines, [
            .info("Shrug: unlocked"),
            .info("Needs your attention:"),
            .text("  The Shrug folder isn't mounted", full: "The Shrug folder isn't mounted"),
            .text("  ShrugDisk: not open: it was ejected (lock and unlock Shrug…", full: "ShrugDisk: \(ejected)"),
            .text("  1 file couldn't sync. synced/big.iso: it is larger than the…", full: syncProblem),
            .text("  ~/.npmrc: a folder is in the way", full: "~/.npmrc: a folder is in the way"),
            .separator,
            .info("1 waiting to upload"),
            .info("Profile: work"),
            .info("Trusted network: home"),
            .info("SSH agent: 2 keys"),
            .separator,
            .info("Notices:"),
            .notice("  Shrug repaired this Mac's keys file.", full: "Shrug repaired this Mac's keys file."),
            .separator,
            .action("Lock Now", .lock),
            .action("Stop Trusting home", .stopTrusting),
            .action("Open Shrug Folder", .openFolder),
        ])
    }

    func testTheMenuWhileLockedWithTheDiskStillOpen() {
        XCTAssertEqual(StatusMenu(withDiskProblem(locked(), stillOpen)).lines, [
            .info("Shrug: locked"),
            .info("Needs your attention:"),
            .text("  ShrugDisk: STILL OPEN: it couldn't be ejected, and Shrug…",
                  full: "ShrugDisk: \(stillOpen)"),
            .separator,
            .action("Unlock", .unlock),
            .action("Unlock with Password…", .unlockWithPassword),
            .action("Open Shrug Folder", .openFolder),
        ])
    }

    func testTheMenuOnAMacNotSetUp() {
        let s = StatusInfo(setUp: false, unlocked: false, touchID: false, mounted: false, mount: "/Users/someone/Shrug")
        let menu = StatusMenu(s)
        XCTAssertEqual(menu.count, 0)
        XCTAssertEqual(menu.lines, [.info("Shrug: not set up"), .separator, .info("Run ./setup in the repo folder")])
    }

    func testTheMenuListsEightThingsThatNeedYouAndCountsTheRest() {
        var s = unlocked()
        s.links = (1...10).map { link("~/l\($0)", .needsYou, "a folder is in the way") }
        let menu = StatusMenu(s)
        XCTAssertEqual(menu.count, 10)
        let listed = menu.lines.filter { if case .text = $0 { return true } else { return false } }
        XCTAssertEqual(listed.count, 8)
        XCTAssertTrue(menu.lines.contains(.info("  and 2 more ('shrug links' lists them all)")))
    }

    func testALongNoticeIsOneShortLineThatShowsTheWholeText() {
        var s = unlocked()
        s.notices = ["This Mac's list of files in ~/Shrug didn't match the files kept here, so Shrug repaired it.\n"
                     + "Files in synced/ and remote/ come back from the storage."]
        let short = "This Mac's list of files in ~/Shrug didn't match the files…"
        XCTAssertTrue(StatusMenu(s).lines.contains(.notice("  " + short, full: s.notices[0])))
    }

    func testTheMenuListsTwoNoticesUnderTheirHeadingOldestFirst() {
        var s = unlocked()
        s.notices = ["moved     ~/.npmrc to ~/.npmrc.old (this Mac's own file, to make way for Shrug's link)",
                     "synced/dir/keep was missing from the storage; this Mac's copy went back up"]
        XCTAssertEqual(StatusMenu(s).lines, [
            .info("Shrug: unlocked"),
            .info("Up to date"),
            .info("Profile: work"),
            .separator,
            .info("Notices:"),
            .notice("  moved     ~/.npmrc to ~/.npmrc.old (this Mac's own file, to…", full: s.notices[0]),
            .notice("  synced/dir/keep was missing from the storage; this Mac's…", full: s.notices[1]),
            .separator,
            .action("Lock Now", .lock),
            .action("Trust This Network…", .trustNetwork),
            .action("Open Shrug Folder", .openFolder),
            .action("Open ShrugDisk", .openDisk),
        ])
    }

    func testTheMenuListsEightNoticesAndCountsTheRest() {
        var s = unlocked()
        s.notices = (1...10).map { "notice \($0)" }
        let menu = StatusMenu(s)
        XCTAssertEqual(menu.count, 10)
        let listed = menu.lines.compactMap { if case .notice(_, let full) = $0 { return full } else { return nil } }
        XCTAssertEqual(listed, (1...8).map { "notice \($0)" })
        XCTAssertTrue(menu.lines.contains(.info("  and 2 more ('shrug notices' lists them all)")))
    }

    // MARK: - Cutting a text to a line

    func testAShortTextIsShownWhole() {
        XCTAssertEqual(StatusMenu.short("Up to date"), "Up to date")
    }

    func testATextExactlyAtTheLimitIsShownWholeAndOneMoreIsCut() {
        let sixty = String(repeating: "word ", count: 11) + "words"
        XCTAssertEqual(sixty.count, StatusMenu.lineLimit)
        XCTAssertEqual(StatusMenu.short(sixty), sixty)
        XCTAssertEqual(StatusMenu.short(sixty + "!"), String(repeating: "word ", count: 11).dropLast() + "…")
    }

    func testATextIsCutAtAWord() {
        XCTAssertEqual(StatusMenu.short("aaa bbb ccc", limit: 10), "aaa bbb…")
        XCTAssertEqual(StatusMenu.short("aaa bbb ccc", limit: 8), "aaa bbb…", "a word that just fits is kept")
        XCTAssertEqual(StatusMenu.short("aaa bbb   ccc", limit: 10), "aaa bbb…", "no space before the dots")
    }

    func testATextWithNoSpaceIsCutInTheWord() {
        let long = String(repeating: "x", count: 100)
        XCTAssertEqual(StatusMenu.short(long), String(repeating: "x", count: StatusMenu.lineLimit - 1) + "…")
        XCTAssertEqual(StatusMenu.short(" " + long, limit: 10), " xxxxxxxx…", "a space at the start isn't a word")
    }

    func testMultiByteTextIsCutBetweenCharacters() {
        let text = String(repeating: "clé 🔑 été ", count: 10)
        let cut = StatusMenu.short(text)
        XCTAssertLessThanOrEqual(cut.count, StatusMenu.lineLimit)
        XCTAssertTrue(cut.hasSuffix("…"), cut)
        XCTAssertTrue(text.hasPrefix(cut.dropLast() + " "), "cut at a word: \(cut)")
        XCTAssertEqual(StatusMenu.short("日本語のテキスト", limit: 5), "日本語の…")
        let family = "👩‍👩‍👧‍👦"
        XCTAssertEqual(StatusMenu.short(family + family + family, limit: 2), family + "…")
    }

    func testLineBreaksBecomeSpaces() {
        XCTAssertEqual(StatusMenu.short("one\ntwo\r\nthree\n\nfour"), "one two three four")
    }
}

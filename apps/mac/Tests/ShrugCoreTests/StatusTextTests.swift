import XCTest
@testable import ShrugCore

/// What `shrug status` and `shrug links` print.
final class StatusTextTests: XCTestCase {
    let home = "/Users/someone"
    let now = Date(timeIntervalSince1970: 2_000_000_000)

    let ok = LinkInfo(path: "~/.kube/config", target: "default/synced/kube/config", state: "ok", kind: .ok)
    let onItsWay = LinkInfo(path: "~/.netrc", target: "default/synced/netrc", state: "waiting for its file to arrive",
                            kind: .handling)
    let needsYou = LinkInfo(path: "~/.npmrc", target: "default/synced/npmrc",
                            state: "added on another Mac: 'shrug use work' to place it", kind: .needsYou)
    let removed = LinkInfo(path: "~/.aws/config", target: "default/synced/aws/config",
                           state: "removed on this Mac: 'shrug use work' to place it again", kind: .yourChoice)

    func unlocked(_ links: [LinkInfo]) -> StatusInfo {
        var s = StatusInfo(setUp: true, unlocked: true, touchID: true, mounted: true, mount: home + "/Shrug",
                           device: "laptop", macs: ["laptop", "desktop"], profile: "work", storage: "gcs shrug-test",
                           online: true, lastSync: now.addingTimeInterval(-120), links: links)
        s.disk = DiskInfo(path: home + "/ShrugDisk")
        s.disk?.open = true
        s.disk?.used = 1_200_000_000
        s.disk?.free = 80_000_000_000
        return s
    }

    func linkLines(_ s: StatusInfo) -> [String] {
        Array(s.text(home: home, now: now).drop { !$0.hasPrefix("Links:") }.prefix { !$0.hasPrefix("Last:") })
    }

    func testStatusWithOneLinkOfEachKindListsOnlyTheOneThatNeedsYou() {
        XCTAssertEqual(unlocked([ok, onItsWay, needsYou, removed]).text(home: home, now: now), [
            "Shrug:     unlocked  [Touch ID on]",
            "Folder:    ~/Shrug",
            "Mac:       laptop  (all Macs: laptop, desktop)",
            "Profile:   work",
            "Storage:   gcs shrug-test: up to date (checked 2 min ago)",
            "Disk:      ~/ShrugDisk: 1.2 GB used, 80 GB free on this Mac",
            "Links:     1 working, 1 needs you, 1 on its way, 1 removed on this Mac:",
            "  ~/.npmrc: added on another Mac: 'shrug use work' to place it",
        ])
    }

    func testLinksThatDontNeedYouAreCountedButNotListed() {
        XCTAssertEqual(linkLines(unlocked([ok, removed])), ["Links:     1 working, 1 removed on this Mac"])
        XCTAssertEqual(linkLines(unlocked([ok, ok, onItsWay])), ["Links:     2 working, 1 on its way"])
        XCTAssertEqual(linkLines(unlocked([ok])), ["Links:     1 working"])
        XCTAssertEqual(linkLines(unlocked([])), ["Links:     none yet (shrug add <path>)"])
    }

    func testStatusListsTenLinksThatNeedYouAndCountsTheRest() {
        let lines = linkLines(unlocked(Array(repeating: needsYou, count: 12)))
        XCTAssertEqual(lines.first, "Links:     0 working, 12 need you:")
        XCTAssertEqual(lines.count, 12)
        XCTAssertEqual(lines.last, "  and 2 more ('shrug links' lists them all)")
    }

    func testStatusShowsTheRestAsBefore() {
        var s = unlocked([ok])
        s.problem = "1 file couldn't sync. default/synced/big.iso: too big"
        s.trusted = ["home", "office"]
        s.trustedHere = "home"
        s.held = "home"
        s.notices = ["moved     ~/.gitconfig to ~/.gitconfig.old"]
        s.lastEvent = "unlocked with Touch ID"
        s.mounted = false
        s.disk?.open = false
        let lines = s.text(home: home, now: now)
        XCTAssertEqual(lines.first, "Shrug:     unlocked (screen locked: staying unlocked on home)  [Touch ID on]")
        XCTAssertEqual(Array(lines.dropFirst(4)), [
            "Storage:   gcs shrug-test: problem: 1 file couldn't sync. default/synced/big.iso: too big",
            "Disk:      ~/ShrugDisk: closed",
            "Trusted:   home (this network), office",
            "Links:     1 working",
            "Notices:   (read them, then 'shrug notices clear')",
            "  moved     ~/.gitconfig to ~/.gitconfig.old",
            "Last:      unlocked with Touch ID",
        ])
        XCTAssertEqual(lines[1], "Folder:    ~/Shrug  (NOT mounted)")
    }

    func testStatusListsTheOtherGroupsAndWhetherEachIsUnlocked() {
        var s = unlocked([ok])
        XCTAssertFalse(s.text(home: home, now: now).contains { $0.hasPrefix("Groups:") }, "nothing to say with only default")
        s.groups = [GroupInfo(name: "prod", unlocked: true), GroupInfo(name: "staging", unlocked: false)]
        let lines = s.text(home: home, now: now)
        XCTAssertEqual(Array(lines[4...5]), [
            "Storage:   gcs shrug-test: up to date (checked 2 min ago)",
            "Groups:    prod: unlocked, staging: locked",
        ])
        s.groups = [GroupInfo(name: "prod", unlocked: false, waiting: 1), GroupInfo(name: "old", unlocked: false, waiting: 3)]
        XCTAssertEqual(s.text(home: home, now: now)[5],
                       "Groups:    prod: locked (1 change waits to upload until it unlocks), "
                       + "old: locked (3 changes wait to upload until it unlocks)")
    }

    func testStatusListsTheFilesThatAreOpenByThemselves() {
        var s = unlocked([ok])
        s.groups = [GroupInfo(name: "prod", unlocked: false)]
        s.open = []
        XCTAssertFalse(s.text(home: home, now: now).contains { $0.hasPrefix("Open:") })
        s.open = [OpenInfo(id: 1, path: "prod/synced/kube/config"), OpenInfo(id: 2, path: "prod/synced/token", until: now),
                  OpenInfo(id: 3, path: "prod/synced/ssh/deploy", who: "Terminal (ttys003)", signing: true)]
        XCTAssertEqual(Array(s.text(home: home, now: now)[5...8]), [
            "Groups:    prod: locked",
            "Open:      prod/synced/kube/config: every program",
            "           prod/synced/token: every program, for a few seconds",
            "           prod/synced/ssh/deploy: Terminal (ttys003), signing only",
        ])
    }

    func testStatusListsWhatProgramsUsed() throws {
        var s = unlocked([ok])
        s.received = []
        s.receivedBefore = 0
        XCTAssertFalse(s.text(home: home, now: now).contains { $0.hasPrefix("Used:") })
        s.received = [
            ReceiptInfo(at: now, program: "a program, through ~/Shrug", path: "prod/synced/kube/config", how: .briefly),
            ReceiptInfo(at: now.addingTimeInterval(60), program: "kubectl (through shrug run), in Terminal (ttys003)",
                        path: "prod/synced/token", how: .read),
            ReceiptInfo(at: now.addingTimeInterval(120), program: "ssh, in Code", path: "prod/synced/ssh/deploy", how: .signed, count: 3),
        ]
        s.receivedBefore = 2
        let zone = try XCTUnwrap(TimeZone(identifier: "UTC"))
        XCTAssertEqual(Array(s.text(home: home, now: now, zone: zone)[5...8]), [
            "Used:      03:33  a program, through ~/Shrug: was able to read prod/synced/kube/config for 5 seconds",
            "           03:34  kubectl (through shrug run), in Terminal (ttys003): read prod/synced/token",
            "           03:35  ssh, in Code: signed with prod/synced/ssh/deploy (3 times)",
            "  and 2 more",
        ])
    }

    func testStatusShowsWhereTheSSHAgentIsAndHowManyKeysItOffers() {
        var s = unlocked([ok])
        XCTAssertFalse(s.text(home: home, now: now).contains { $0.hasPrefix("SSH agent:") }, "it isn't running")
        for (keys, shown) in [(0, "no keys yet (put one in ~/Shrug/<group>/synced/ssh)"), (1, "offering 1 key"), (3, "offering 3 keys")] {
            s.agent = AgentInfo(socket: home + "/.shrug/agent.sock", keys: keys)
            XCTAssertEqual(s.text(home: home, now: now)[5], "SSH agent: ~/.shrug/agent.sock, \(shown)")
        }
    }

    func testStatusWhileLockedNamesNoLink() {
        var s = StatusInfo(setUp: true, unlocked: false, touchID: false, mounted: true, mount: home + "/Shrug")
        s.disk = DiskInfo(path: home + "/ShrugDisk")
        s.disk?.problem = "STILL OPEN: it couldn't be ejected, and Shrug keeps trying"
        XCTAssertEqual(s.text(home: home, now: now), [
            "Shrug:     locked",
            "Folder:    ~/Shrug",
            "Disk:      ~/ShrugDisk: STILL OPEN: it couldn't be ejected, and Shrug keeps trying",
            "Unlock to see more.",
        ])
    }

    func testStatusSaysWhetherShrugOpensAtLoginWhenThatIsKnown() {
        var s = unlocked([ok])
        s.trusted = ["home"]
        s.opensAtLogin = true
        XCTAssertEqual(s.text(home: home, now: now).drop { !$0.hasPrefix("Trusted:") }.prefix(3), [
            "Trusted:   home",
            "Login:     Shrug opens at login",
            "Links:     1 working",
        ])
        s.opensAtLogin = false
        XCTAssertTrue(s.text(home: home, now: now).contains("Login:     Shrug doesn't open at login"))
        s.opensAtLogin = nil
        XCTAssertFalse(s.text(home: home, now: now).contains { $0.hasPrefix("Login:") }, "outside the installed app")
    }

    func testStatusWhileLockedStillSaysWhetherShrugOpensAtLogin() {
        var s = StatusInfo(setUp: true, unlocked: false, touchID: false, mounted: true, mount: home + "/Shrug")
        s.opensAtLogin = false
        XCTAssertEqual(s.text(home: home, now: now), [
            "Shrug:     locked",
            "Folder:    ~/Shrug",
            "Login:     Shrug doesn't open at login",
            "Unlock to see more.",
        ])
    }

    func testShrugLinksMarksOnlyWhatNeedsYouWithBangs() {
        XCTAssertEqual([ok, onItsWay, needsYou, removed].map(\.listed), [
            "ok  ~/.kube/config -> default/synced/kube/config",
            "..  ~/.netrc -> default/synced/netrc: waiting for its file to arrive",
            "!!  ~/.npmrc -> default/synced/npmrc: added on another Mac: 'shrug use work' to place it",
            "--  ~/.aws/config -> default/synced/aws/config: removed on this Mac: 'shrug use work' to place it again",
        ])
    }
}

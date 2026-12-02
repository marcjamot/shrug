import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// What each link's state asks of you, as status gives it.
final class LinkStateTests: ShrugTestCase {
    func testEveryLinkStateSaysWhetherItNeedsYou() throws {
        let a = mac("a")
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        _ = try a.engine.use("work")
        try a.write("synced/here", Data("here".utf8))
        func link(_ name: String, to dest: String) throws {
            try FileManager.default.createSymbolicLink(atPath: a.home(name).path, withDestinationPath: dest)
        }
        try link("placed", to: a.paths.mount.path + "/synced/here")
        try link("arriving", to: a.paths.mount.path + "/synced/missing")
        try link("other", to: "/elsewhere")
        try a.putHome("mine", "this Mac's own, its file not here yet")
        try a.putHome("file", "this Mac's own")
        try FileManager.default.createDirectory(at: a.home("folder"), withIntermediateDirectories: false)
        let agreed = [
            Link(path: "~/placed", target: "synced/here"),
            Link(path: "~/arriving", target: "synced/missing"),
            Link(path: "~/soon", target: "synced/here"),
            Link(path: "~/empty", target: "synced/missing"),
            Link(path: "~/mine", target: "synced/missing"),
            Link(path: "~/file", target: "synced/here"),
            Link(path: "~/other", target: "synced/here"),
            Link(path: "~/folder", target: "synced/here"),
            Link(path: "~/Library/LaunchAgents/x.plist", target: "synced/here"),
        ]
        a.engine.updateState {
            $0.links = agreed + [Link(path: "~/asked", target: "synced/here"),
                                 Link(path: "~/gone", target: "synced/here")]
            $0.approved = Set(agreed.map(\.path))
            $0.removed = ["~/gone"]
        }

        XCTAssertEqual(a.engine.status().links.map { "\($0.path) \($0.kind): \($0.state)" }, [
            "~/placed ok: ok",
            "~/arriving handling: waiting for its file to arrive",
            "~/soon handling: not placed yet",
            "~/empty handling: waiting for its file to arrive",
            "~/mine handling: waiting for its file to arrive",
            "~/file handling: a real file is in the way",
            "~/other handling: another link is in the way",
            "~/folder needsYou: a folder is in the way",
            "~/Library/LaunchAgents/x.plist needsYou: not placed: programs there start by themselves",
            "~/asked needsYou: added on another Mac: 'shrug use work' to place it",
            "~/gone yourChoice: removed on this Mac: 'shrug use work' to place it again",
        ])
    }

    func testALinksKindCrossesTheSocket() throws {
        let sent = LinkInfo(path: "~/.npmrc", target: "synced/npmrc", state: "removed on this Mac", kind: .yourChoice)
        let json = try JSONFile.encode(sent)
        let fields = try JSONSerialization.jsonObject(with: json) as? [String: String]
        XCTAssertEqual(fields?["kind"], "yourChoice")
        XCTAssertEqual(try JSONFile.decode(LinkInfo.self, from: json).kind, .yourChoice)
    }
}

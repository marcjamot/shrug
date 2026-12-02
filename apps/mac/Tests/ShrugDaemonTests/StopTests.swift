import Darwin
import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// Stopping an engine that didn't start, or whose start failed: nothing it didn't start is
/// touched, since the folder and the disk may be another running Shrug's.
final class StopTests: ShrugTestCase {
    /// An engine whose socket is short enough for a Unix socket, and a disk that is already
    /// attached, as another Shrug at the same place would have it.
    private func engine() throws -> (Engine, ShrugPaths, FakeDisk) {
        let home = root.appendingPathComponent("a")
        let paths = ShrugPaths(state: home.appendingPathComponent(".shrug"), mount: home.appendingPathComponent("Shrug"),
                               home: home, socket: "/tmp/shrug-test-\(UUID().uuidString.prefix(8)).sock")
        try FileManager.default.createDirectory(at: paths.mount, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let disk = FakeDisk()
        try disk.create(key: "the other Shrug's")
        try disk.attach(key: "the other Shrug's")
        let engine = Engine(paths: paths, clock: time.clock, chip: FakeChip(), screen: ScreenWatch { nil },
                            network: NetworkWatch { nil }, disk: disk)
        return (engine, paths, disk)
    }

    private func mode(_ url: URL) -> Int {
        (try? FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int) ?? -1
    }

    private func logged(_ paths: ShrugPaths) -> String {
        (try? String(contentsOf: paths.logFile, encoding: .utf8)) ?? ""
    }

    func testStoppingAnEngineThatNeverStartedDoesNothing() throws {
        let (engine, paths, disk) = try engine()
        engine.stop()
        XCTAssertTrue(disk.isAttached)
        XCTAssertEqual(disk.asked, ["create", "attach"], "nothing asked of the disk")
        XCTAssertEqual(mode(paths.mount), 0o700, "the folder isn't sealed")
        XCTAssertFalse(logged(paths).contains("stopped"))
    }

    /// Another Shrug is running here: this one's start fails at its first step, and stopping
    /// it (as the app does after a failed start) leaves the other one working.
    func testAStartThatFailedLeavesAnotherShrugsThingsAlone() throws {
        let (engine, paths, disk) = try engine()
        let other = try UnixSocket.listen(paths.socket)
        defer {
            close(other)
            unlink(paths.socket)
        }
        XCTAssertThrowsError(try engine.start()) { XCTAssertTrue("\($0)".contains("already running")) }
        engine.stop()
        engine.stop()
        XCTAssertTrue(disk.isAttached)
        XCTAssertEqual(disk.asked, ["create", "attach"], "nothing asked of the disk")
        XCTAssertEqual(mode(paths.mount), 0o700, "the folder isn't sealed")
        XCTAssertNoThrow(close(try UnixSocket.connect(paths.socket)), "the other Shrug's socket still answers")
        XCTAssertFalse(logged(paths).contains("stopped"))
    }
}

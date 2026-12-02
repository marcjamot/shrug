import Darwin
import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// Requests that arrive while Shrug starts, as `start` takes the socket: they wait until what
/// must come first (the disk's reset) is done, then are answered as if they came just after.
/// (`start` itself mounts the folder for real, so the socket's part of it is driven here.)
final class StartTests: ShrugTestCase {
    private let socket = "/tmp/shrug-test-\(UUID().uuidString.prefix(8)).sock"

    /// A set-up Mac, locked, its disk ejected: as Shrug finds it when it starts.
    private func lockedMac() throws -> Mac {
        let a = mac("a")
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        a.engine.lockNow("test")
        XCTAssertFalse(a.disk.isAttached)
        return a
    }

    private func send(_ request: IPCRequest, then done: @escaping (IPCResponse?) -> Void) {
        let socket = socket
        DispatchQueue.global().async { done(try? IPCClient.send(request, socket: socket)) }
    }

    /// Something unlocks right as Shrug starts: the unlock waits for the reset, and ends with
    /// Shrug unlocked and its disk attached (the reset used to eject the disk it had just attached).
    func testAnUnlockDuringStartEndsWithTheDisk() throws {
        let a = try lockedMac()
        let server = IPCServer(socket: socket, engine: a.engine)
        let answered = expectation(description: "the unlock is answered")
        let lock = NSLock()
        var response: IPCResponse?
        try server.start(beforeAccepting: {
            send(IPCRequest("unlock", ["password": password])) { r in
                lock.lock()
                response = r
                lock.unlock()
                answered.fulfill()
            }
            Thread.sleep(forTimeInterval: 0.5) // connected, and waiting
            lock.lock()
            XCTAssertNil(response, "nothing is handled before the reset")
            lock.unlock()
            a.engine.disk.reset()
        })
        defer { server.stop() }
        wait(for: [answered], timeout: 20)
        XCTAssertEqual(response?.ok, true, response?.message ?? "no answer")
        XCTAssertTrue(a.engine.isUnlocked)
        XCTAssertTrue(a.disk.isAttached, "the disk the unlock attached is still there")
        XCTAssertEqual(a.engine.status().disk?.open, true)
    }

    /// A stop that comes right after start answers a request waiting meanwhile, or closes its
    /// connection: never leaves it hanging.
    func testAStopRightAfterStartLeavesNoRequestHanging() throws {
        let a = try lockedMac()
        let server = IPCServer(socket: socket, engine: a.engine)
        let ended = expectation(description: "the status call ends")
        try server.start(beforeAccepting: {
            send(IPCRequest("status")) { _ in ended.fulfill() }
            Thread.sleep(forTimeInterval: 0.3)
        })
        server.stop()
        wait(for: [ended], timeout: 10)
    }
}

import Darwin
import XCTest
@testable import ShrugDaemon

/// Who is at the other end of a socket.
final class CallerTests: XCTestCase {
    func testAProgramThatConnectsIsKnown() throws {
        let (here, there) = try connection()
        let caller = try XCTUnwrap(Caller(socket: here))
        XCTAssertEqual(caller.pid, getpid())
        XCTAssertEqual(caller.chain[0].path, Bundle.main.executableURL?.resolvingSymlinksInPath().path)
        XCTAssertEqual(caller.chain.dropFirst().first?.pid, getppid())
        XCTAssertTrue(caller.isStill(at: here))

        close(there)
        XCTAssertNil(Caller(socket: here), "nobody is there any more")
        XCTAssertFalse(caller.isStill(at: here))
    }

    func testAProgramThatChangesAfterAskingIsNoLongerTheOneThatAsked() throws {
        let child = try Child(self, "printf x >&3; read go <&3; exec /bin/sleep 60")
        try child.waitUntilItAsks()
        let caller = try XCTUnwrap(Caller(socket: child.socket))
        XCTAssertEqual(caller.pid, child.pid)
        XCTAssertEqual(caller.chain.dropFirst().first?.pid, getpid(), "started by this test")
        XCTAssertEqual(caller.signer, .apple)
        XCTAssertTrue(caller.isStill(at: child.socket))

        child.goOn()
        XCTAssertTrue(waitUntil { !caller.isStill(at: child.socket) }, "the same pid, but another program")
        XCTAssertTrue(waitUntil { Caller(socket: child.socket)?.chain[0].path == "/bin/sleep" })

        child.end()
        XCTAssertNil(Caller(socket: child.socket))
        XCTAssertFalse(caller.isStill(at: child.socket))
    }

    /// As after an upgrade that deletes the old version while it runs.
    func testAProgramWhoseParentsFileWasDeletedIsStillKnown() throws {
        let tmux = FileManager.default.temporaryDirectory.appendingPathComponent("tmux-\(UInt32.random(in: 0 ... .max))")
        addTeardownBlock { try? FileManager.default.removeItem(at: tmux) }
        // Built here because macOS doesn't run copies of its own programs. It starts a shell with the script.
        let program = "#include <stdlib.h>\nint main(int n, char **args) { return system(args[2]); }"
        let compiler = try Mounter.run("/usr/bin/cc", ["-x", "c", "-", "-o", tmux.path], input: Data(program.utf8))
        XCTAssertEqual(compiler.code, 0, compiler.output)
        let parent = try Child(self, "printf x >&3; read go <&3; true", shell: tmux.path)
        try parent.waitUntilItAsks()
        try FileManager.default.removeItem(at: tmux)

        let caller = try XCTUnwrap(Caller(socket: parent.socket))
        let deleted = caller.chain[1]
        XCTAssertEqual(deleted.pid, parent.pid)
        XCTAssertNil(deleted.path)
        XCTAssertTrue(deleted.name.hasPrefix("tmux-"), deleted.name)
        XCTAssertEqual(caller.described(deleted), "\(deleted.name) (its file can't be found)")
        XCTAssertEqual(caller.chain.dropFirst(2).first?.pid, getpid(), "and what started that one")
    }

    func testAProcessIsRunningUntilItEndsAndItsPidAloneIsNotEnough() throws {
        let child = try Child(self, "exec /bin/sleep 60")
        let started = try XCTUnwrap(Caller.started(child.pid))
        XCTAssertTrue(Caller.isRunning(child.pid, started: started))
        XCTAssertFalse(Caller.isRunning(child.pid, started: started - 1), "an earlier process with that pid")

        kill(child.pid, SIGKILL)
        XCTAssertTrue(waitUntil { !Caller.isRunning(child.pid, started: started) }, "ended, though not collected yet")
        child.end()
        XCTAssertFalse(Caller.isRunning(child.pid, started: started))

        let launchd = try XCTUnwrap(Caller.started(1), "root's processes too: `login` leads the sessions in Terminal")
        XCTAssertTrue(Caller.isRunning(1, started: launchd))
    }

    func testATerminalIsItsShellAndWhatThatStartsAndNothingElse() throws {
        var controller: Int32 = -1, device: Int32 = -1
        XCTAssertEqual(openpty(&controller, &device, nil, nil, nil), 0)
        defer { close(controller) }
        let path = String(cString: ttyname(device))
        close(device)
        let shell = try Child(self, """
            exec 0<>\(path); printf x >&3; read go <&3
            /bin/sh -c 'printf x >&3; read go <&3; true'; printf x >&3; read go <&3
            """, ownSession: true)

        try shell.waitUntilItAsks()
        let first = try XCTUnwrap(Caller(socket: shell.socket))
        let terminal = try XCTUnwrap(first.terminal)
        XCTAssertEqual(terminal.leader, shell.pid)
        XCTAssertEqual("/dev/" + terminal.name, path)

        shell.goOn()
        try shell.waitUntilItAsks()
        let command = try XCTUnwrap(Caller(socket: shell.socket))
        XCTAssertEqual(command.chain.dropFirst().first, first.chain[0], "what the shell started")
        XCTAssertEqual(command.terminal, terminal)
        XCTAssertEqual(command.asker, first.asker)
        XCTAssertFalse(first.isStill(at: shell.socket), "the shell asked before, not now")

        let (here, there) = try connection()
        defer { close(there) }
        XCTAssertNotEqual(try XCTUnwrap(Caller(socket: here)).terminal, terminal, "this test isn't in it")
        let daemon = try Child(self, "printf x >&3; read go <&3", ownSession: true)
        try daemon.waitUntilItAsks()
        let outside = try XCTUnwrap(Caller(socket: daemon.socket))
        XCTAssertNil(outside.terminal, "a session without a terminal")
        XCTAssertNotEqual(outside.asker, first.asker)

        shell.end()
        XCTAssertFalse(Caller.isRunning(terminal.leader, started: terminal.leaderStarted), "the terminal has closed")
    }

    func testTheOwnerReadsWhereARequestComesFrom() {
        let terminal = Caller.Terminal(device: 1, leader: 20, leaderStarted: 20, name: "ttys003")
        let helper = "/Users/me/Applications/Shrug.app/Contents/Helpers/shrug"
        let inTerminal = caller([helper, "/opt/homebrew/bin/kubectl", "/bin/zsh", "/usr/bin/login",
                                 "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"], terminal)
        XCTAssertEqual(inTerminal.origin,
                       "shrug, started by kubectl, started by zsh, started by login, in Terminal (ttys003)")
        XCTAssertEqual(inTerminal.asker, .terminal(terminal))

        let inApp = caller(["/usr/bin/ssh", "/usr/bin/git",
                            "/Applications/Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper"])
        XCTAssertEqual(inApp.origin, "ssh, started by git, started by Code Helper, in Code")
        XCTAssertEqual(inApp.asker, .program(3, started: 97), "everything the app started is one asker")

        XCTAssertEqual(caller(["/bin/zsh", "/opt/homebrew/bin/tmux"], terminal).origin,
                       "zsh, started by tmux, in tmux (ttys003)")
        let deleted = Caller.Program(pid: 2, started: 1, path: nil, shortName: "tmux")
        let upgraded = Caller(pid: 1, version: 1, chain: [Caller.Program(pid: 1, started: 2, path: "/bin/zsh"), deleted],
                              terminal: terminal, signer: .none)
        XCTAssertEqual(upgraded.origin, "zsh, started by tmux, in tmux (ttys003)", "though tmux's file is gone")
        XCTAssertEqual(caller(["/usr/bin/ssh"], terminal).origin, "ssh, in ttys003", "what started it has ended")
        XCTAssertEqual(caller(["/usr/local/bin/backup"]).origin, "backup, started in the background")
        XCTAssertNil(caller(["/usr/local/bin/backup"]).place)

        let signed = caller(["/opt/kubectl"], signer: .developer("Developer ID: Example Corp (TEAMID)"))
        XCTAssertEqual(signed.described(signed.chain[0]), "/opt/kubectl (signed by Developer ID: Example Corp (TEAMID))")
        XCTAssertEqual(inTerminal.described(inTerminal.chain[0]), "\(helper) (not signed)")
    }

    func testNamesCannotPlayTricksWithTheText() {
        let odd = caller(["/tmp/a\nb\u{1B}[2J\u{202E}hss", "/tmp/" + String(repeating: "x", count: 300),
                          "/tmp/\u{202E}gro.app/x"], signer: .developer("Corp\u{202E}\n"))
        let long = String(repeating: "x", count: 19) + "…" + String(repeating: "x", count: 20)
        XCTAssertEqual(odd.origin, "a?b?[2J?hss, started by \(long), started by x, in ?gro")
        XCTAssertEqual(odd.described(odd.chain[0]), "/tmp/a?b?[2J?hss (signed by Corp??)")
    }

    private func caller(_ paths: [String], _ terminal: Caller.Terminal? = nil, signer: Caller.Signer = .none) -> Caller {
        let chain = paths.enumerated().map { Caller.Program(pid: pid_t($0 + 1), started: UInt64(99 - $0), path: $1) }
        return Caller(pid: 1, version: 1, chain: chain, terminal: terminal, signer: signer)
    }

    /// Both ends of a connection. The first closes when the test ends.
    private func connection() throws -> (Int32, Int32) {
        let ends = try socketPair()
        addTeardownBlock { close(ends.0) }
        return ends
    }
}

/// True as soon as `condition` is, false if it still isn't after ten seconds.
private func waitUntil(_ condition: () -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(10)
    while !condition() {
        guard Date() < deadline else { return false }
        usleep(2_000)
    }
    return true
}

private func socketPair() throws -> (Int32, Int32) {
    var ends: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0 else { throw POSIXError(.EMFILE) }
    var one: Int32 = 1
    var limit = timeval(tv_sec: 10, tv_usec: 0)
    setsockopt(ends[0], SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    setsockopt(ends[0], SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
    return (ends[0], ends[1])
}

/// A shell script whose descriptor 3 is a connection to the test. It asks by writing an "x", and
/// waits for `goOn` with `read go`. Gone when the test ends.
private final class Child {
    let socket: Int32
    private(set) var pid: pid_t = 0
    private var ended = false

    init(_ test: XCTestCase, _ script: String, shell: String = "/bin/sh", ownSession: Bool = false) throws {
        let (here, there) = try socketPair()
        socket = here
        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        for fd: Int32 in 0...2 { posix_spawn_file_actions_addopen(&actions, fd, "/dev/null", O_RDWR, 0) }
        posix_spawn_file_actions_adddup2(&actions, there, 3)
        var attributes: posix_spawnattr_t?
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | (ownSession ? POSIX_SPAWN_SETSID : 0)))
        var arguments = [shell, "-c", script].map { strdup($0) } + [nil]
        defer { arguments.forEach { free($0) } }
        let failure = posix_spawn(&pid, shell, &actions, &attributes, &arguments, environ)
        close(there)
        test.addTeardownBlock { [self] in
            end()
            close(socket)
        }
        guard failure == 0 else {
            ended = true
            throw POSIXError(POSIXErrorCode(rawValue: failure) ?? .EINVAL)
        }
    }

    func waitUntilItAsks() throws {
        var byte: UInt8 = 0
        XCTAssertEqual(read(socket, &byte, 1), 1, "the script didn't get as far as asking")
    }

    func goOn() { write(socket, "\n", 1) }

    func end() {
        guard !ended else { return }
        ended = true
        kill(pid, SIGKILL)
        waitpid(pid, nil, 0)
    }
}

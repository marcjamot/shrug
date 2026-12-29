import Darwin
import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// The command line's socket.
final class IPCTests: ShrugTestCase {
    func withServer(_ engine: Engine, requestTimeout: Int = 30_000, maxWaiting: Int = 24, _ body: (String) throws -> Void) throws {
        let socket = "/tmp/shrug-test-\(UUID().uuidString.prefix(8)).sock"
        let server = IPCServer(socket: socket, engine: engine)
        server.requestTimeout = requestTimeout
        server.maxWaiting = maxWaiting
        try server.start()
        defer { server.stop() }
        try body(socket)
    }

    /// Sends raw bytes and returns the answer, or nil if the connection closed without one.
    func raw(_ socket: String, _ bytes: Data) throws -> IPCResponse? {
        let fd = try UnixSocket.connect(socket)
        defer { close(fd) }
        Descriptor.writeAll(fd, bytes)
        shutdown(fd, SHUT_WR)
        return UnixSocket.readLine(fd, limit: 1 << 20).flatMap { try? JSONFile.decode(IPCResponse.self, from: $0) }
    }

    /// Every command a second time, right after the first: it does nothing more, and what it
    /// says is either the same or that there is nothing left to do. Nothing is asked twice.
    func testEveryCommandCanBeRunTwiceInARow() throws {
        let touch = FakeTouchID()
        let network = FakeNetwork(TrustedNetworkTests.home)
        let a = mac("a", touchID: touch, network: network.watch)
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        func run(_ cmd: String, _ args: [String: String] = [:]) throws -> IPCResponse { try a.engine.answer(IPCRequest(cmd, args)) }
        /// The messages of two runs, and that the second left the Mac's state as the first did.
        func twice(_ cmd: String, _ args: [String: String] = [:], file: StaticString = #filePath, line: UInt = #line) throws -> [String] {
            let first = try run(cmd, args)
            let after = snapshot()
            let second = try run(cmd, args)
            XCTAssertEqual(snapshot(), after, "\(cmd) changed something the second time", file: file, line: line)
            return [(first.ok ? "" : "error: ") + first.message, (second.ok ? "" : "error: ") + second.message]
        }
        /// What a command could change: the lock, the profile, the links, the groups, the
        /// trusted networks, the notices and the files. (Not what moves by itself: uploads, free space.)
        func snapshot() -> String {
            let s = a.engine.status()
            let files: [String] = a.engine.store.map { $0.all().filter { $0.1.kind != .deleted }.map(\.0).sorted() } ?? []
            let links: [String] = s.links.map { "\($0.path) -> \($0.target): \($0.state)" }
            let groups: [String] = (s.groups ?? []).map { "\($0.name) \($0.unlocked)" }
            var lines: [String] = ["unlocked \(s.unlocked)", "profile \(s.profile ?? "-")"]
            lines.append("links " + links.joined(separator: ", "))
            lines.append("groups " + groups.joined(separator: ", "))
            lines.append("open " + (s.open ?? []).map(\.path).joined(separator: ", "))
            lines.append("trusted " + (s.trusted ?? []).joined(separator: ", "))
            lines.append("notices " + s.notices.joined(separator: " | "))
            lines.append("files " + files.joined(separator: ", "))
            return lines.joined(separator: "\n")
        }

        XCTAssertEqual(try twice("use", ["name": "work"]), ["Created profile 'work'; this Mac follows it.", "This Mac follows 'work'."])
        XCTAssertEqual(try twice("group", ["do": "create", "name": "prod", "password": password]), [
            "Made the group 'prod', unlocked. Its folder is \(a.paths.contract(a.paths.mount))/prod.",
            "error: There is already a group called 'prod'",
        ])
        XCTAssertEqual(try run("group", ["do": "create", "name": "prod"]).message, "There is already a group called 'prod'",
                       "said without asking for the password")
        XCTAssertEqual(try twice("lock", ["group": "prod"]), ["Locked prod", "prod is already locked"])
        XCTAssertEqual(try twice("unlock", ["group": "prod"]), ["Unlocked prod", "Unlocked prod"])
        XCTAssertEqual(touch.prompts.count, 1, "the second unlock had nothing to ask")

        try a.putHome(".npmrc", "token")
        try a.putHome(".aws/credentials", "key")
        let npmrc = a.home(".npmrc").path
        XCTAssertEqual(try twice("add", ["path": npmrc]), [
            "linked    ~/.npmrc -> default/synced/npmrc", "linked    ~/.npmrc -> default/synced/npmrc",
        ])
        XCTAssertEqual(try a.text("synced/npmrc"), "token", "the file is still the one that moved in")
        XCTAssertEqual(try twice("add", ["path": a.home(".aws/credentials").path, "group": "prod"]), [
            "linked    ~/.aws/credentials -> prod/synced/aws/credentials",
            "linked    ~/.aws/credentials -> prod/synced/aws/credentials",
        ])
        XCTAssertEqual(try a.text("prod/synced/aws/credentials"), "key")
        let file = "prod/synced/aws/credentials"
        XCTAssertEqual(try twice("unlock", ["file": file]), Array(repeating: "prod is unlocked, and \(file) with it", count: 2))
        XCTAssertEqual(try twice("lock", ["file": file]), [
            "Locked prod: a single file can't be locked while its whole group is unlocked", "\(file) is already locked",
        ])
        XCTAssertEqual(try twice("unlock", ["file": file]), [
            "Unlocked \(file) for every program. 'shrug lock \(file)' locks it again, and so does locking Shrug.",
            "\(file) is already unlocked for every program",
        ])
        XCTAssertEqual(touch.prompts.count, 2)
        XCTAssertEqual(try twice("lock", ["file": file]), ["Locked \(file)", "\(file) is already locked"])
        XCTAssertTrue(try run("unlock", ["group": "prod"]).ok)
        XCTAssertEqual(try twice("links").count, 2)
        let removed = try twice("remove", ["path": npmrc])
        XCTAssertEqual(removed[0], removed[1])
        XCTAssertTrue(removed[0].hasPrefix("Removed the link at ~/.npmrc on this Mac only"), removed[0])

        XCTAssertEqual(try twice("trust", ["name": "home", "password": password])[1], "Trusting this network as 'home'")
        XCTAssertEqual(a.engine.status().trusted, ["home"])
        XCTAssertEqual(try twice("untrust", ["name": "home"])[1], "error: No network is trusted")
        a.engine.notify("a notice")
        XCTAssertEqual(try twice("notices", ["clear": "1"]), ["Cleared 1 notice:\n  a notice", "No notices to clear."])
        XCTAssertEqual(try twice("status").count, 2)
        XCTAssertEqual(try twice("group"), Array(repeating: "default  unlocked (opens with Shrug)\nprod     unlocked", count: 2))

        try a.remove("prod/synced/aws/credentials")
        XCTAssertEqual(try a.names("prod/synced"), [], "the folder the link made went with its last file")
        XCTAssertEqual(try twice("group", ["do": "delete", "name": "prod"]), [
            "Deleted the group 'prod'.", "error: There is no group called 'prod' ('shrug group' lists them)",
        ])
        XCTAssertEqual(try twice("unlock"), ["Unlocked", "Unlocked"])
        XCTAssertEqual(try twice("lock"), ["Locked", "Locked"])
        XCTAssertEqual(try twice("lock", ["group": "prod"])[1], "Shrug is locked, and every group with it")
        XCTAssertEqual(try twice("unlock", ["password": password]), ["Unlocked", "Unlocked"])
        let config = String(decoding: try JSONFile.encode(storage), as: UTF8.self)
        XCTAssertEqual(try twice("setup", ["storage": config, "password": password, "device": "a", "create": "1"]),
                       Array(repeating: "error: This Mac is already set up", count: 2))
        XCTAssertEqual(try a.text("synced/npmrc"), "token", "and nothing of it was touched")
    }

    func testStatusWhileLockedNamesNothing() throws {
        let (a, _) = try macWithProd()
        _ = try a.engine.use("work")
        try a.putHome(".kube/config", "x")
        _ = try a.engine.add(path: a.home(".kube/config").path, target: nil, cls: nil)
        _ = try a.engine.lockGroup("prod")
        _ = try a.engine.unlockFile(config, password: nil)
        XCTAssertEqual(a.engine.status().open?.map(\.path), [config])
        a.engine.lockNow("test")
        try withServer(a.engine) { socket in
            let r = try IPCClient.send(IPCRequest("status"), socket: socket)
            XCTAssertEqual(r.status?.unlocked, false)
            XCTAssertNil(r.status?.profile)
            XCTAssertEqual(r.status?.links.count, 0)
            XCTAssertNil(r.status?.open)
            XCTAssertFalse(String(decoding: try JSONFile.encode(r), as: UTF8.self).contains("kube"))
        }
    }

    func testLinksListsEveryLinkAndWhatIsWrongWithIt() throws {
        let (a, _) = try twoMacsFollowing()
        try withServer(a.engine) { socket in
            XCTAssertEqual(try IPCClient.send(IPCRequest("links"), socket: socket).message,
                           "No links yet: 'shrug add <path>' makes one.")
            for name in [".kube/config", ".npmrc"] {
                try a.putHome(name, "x")
                _ = try a.engine.add(path: a.home(name).path, target: nil, cls: nil)
            }
            // A folder takes one link's place.
            unlink(a.home(".npmrc").path)
            try FileManager.default.createDirectory(at: a.home(".npmrc"), withIntermediateDirectories: false)
            let r = try IPCClient.send(IPCRequest("links"), socket: socket)
            XCTAssertTrue(r.ok, r.message)
            XCTAssertEqual(r.message, """
            ok  ~/.kube/config -> default/synced/kube/config
            !!  ~/.npmrc -> default/synced/npmrc: a folder is in the way
            """)
            // Locked, it names nothing: the command line asks for the password first.
            a.engine.lockNow("test")
            let locked = try IPCClient.send(IPCRequest("links"), socket: socket)
            XCTAssertEqual(locked.code, "password-needed")
            XCTAssertFalse(locked.message.contains("kube"))
        }
    }

    func testUnlockWithoutTouchIDAsksForThePassword() throws {
        let (a, _) = try twoMacs()
        a.engine.lockNow("test")
        try withServer(a.engine) { socket in
            XCTAssertEqual(try IPCClient.send(IPCRequest("unlock"), socket: socket).code, "password-needed")
            XCTAssertFalse(try IPCClient.send(IPCRequest("unlock", ["password": "wrong"]), socket: socket).ok)
            XCTAssertTrue(try IPCClient.send(IPCRequest("unlock", ["password": password]), socket: socket).ok)
            XCTAssertTrue(a.engine.isUnlocked)
        }
    }

    func testLinksFromAnotherMacAreAgreedToOverTheSocket() throws {
        let (a, b) = try twoMacsFollowing()
        try a.putHome(".kube/config", "context")
        _ = try a.engine.add(path: a.home(".kube/config").path, target: nil, cls: nil)
        a.sync()
        b.sync()
        try withServer(b.engine) { socket in
            let asked = try IPCClient.send(IPCRequest("use", ["name": "work"]), socket: socket)
            XCTAssertEqual(asked.code, "confirm-links")
            XCTAssertEqual(asked.list, ["~/.kube/config"])
            XCTAssertEqual(asked.message, "~/.kube/config -> default/synced/kube/config")
            let agreed = try IPCClient.send(IPCRequest("use", ["name": "work", "approve": #"["~/.kube/config"]"#]),
                                            socket: socket)
            XCTAssertTrue(agreed.ok, agreed.message)
        }
        XCTAssertEqual(b.engine.found(b.home(".kube/config"), "synced/kube/config"), .ourLink)
    }

    func testAProgramIsShownAsItselfWhateverItSays() throws {
        let (a, _) = try macWithProd()
        _ = try a.engine.lockGroup("prod")
        let window = FakePrompter(.once)
        a.engine.prompter = window
        let me = (try XCTUnwrap(Bundle.main.executablePath) as NSString).lastPathComponent
        try withServer(a.engine) { socket in
            let got = try IPCClient.send(IPCRequest("get", ["path": config, "command": "/usr/bin/true"]), socket: socket)
            XCTAssertEqual(got.secrets, [Data("prod cluster".utf8).base64EncodedString()], got.message)
            let ran = try IPCClient.send(IPCRequest("run", ["paths": "[\"\(config)\"]", "command": "/usr/bin/true"]), socket: socket)
            XCTAssertEqual(ran.secrets, got.secrets, ran.message)
            XCTAssertEqual(window.questions.map(\.headline), Array(repeating: "\(me) wants to read a file in a locked group", count: 2))
            XCTAssertEqual(a.engine.status().received?.map(\.count), [2])
            for args in [[:], ["paths": "[]"], ["paths": "x"]] {
                XCTAssertEqual(try IPCClient.send(IPCRequest("run", args), socket: socket).message, "Bad request")
            }
        }
        XCTAssertEqual(a.engine.handle(IPCRequest("get", ["path": config])).message,
                       "Shrug can't tell which program is asking, so it refused the request")
    }

    /// A socket can be handed on: to Shrug's own `shrug`, say, as the place for its errors, so that it ends a
    /// request another program began. Here a shell stands in for it.
    func testARequestThatAnotherProgramEndsIsRefused() throws {
        let (a, touch) = try macWithProd()
        _ = try a.engine.use("work")
        _ = try a.engine.lockGroup("prod")
        try withServer(a.engine) { socket in
            for (command, args) in [
                ("get", #""path":"\#(config)""#),
                ("run", #""paths":"[\"\#(config)\"]","command":"/usr/bin/true""#),
                ("unlock", #""group":"prod""#),
                ("add", #""path":"\#(a.home(".x").path)","group":"prod""#),
            ] {
                let fd = try UnixSocket.connect(socket)
                defer { close(fd) }
                XCTAssertTrue(Descriptor.writeAll(fd, Data(#"{"cmd":"\#(command)","args":{\#(args),"rest":""#.utf8)))
                // Connections are taken in order: once this is answered, that one was too.
                XCTAssertTrue(try IPCClient.send(IPCRequest("status"), socket: socket).ok)

                // It reads the answer as well: macOS tells who last used a connection, reading included.
                let other = Process(), out = Pipe()
                other.executableURL = URL(fileURLWithPath: "/bin/sh")
                other.arguments = ["-c", #"echo '"}}' >&2; read -r answer <&2; printf '%s\n' "$answer""#]
                other.standardOutput = out
                other.standardError = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
                try other.run()
                defer { other.waitUntilExit() }
                let answer = try XCTUnwrap(UnixSocket.readLine(out.fileHandleForReading.fileDescriptor, limit: 1 << 20))
                XCTAssertEqual(try JSONFile.decode(IPCResponse.self, from: answer).message,
                               "Shrug can't tell which program is asking, so it refused the request")
            }
        }
        XCTAssertEqual(a.engine.status().received, [])
        XCTAssertEqual(touch.prompts, [])
    }

    /// And `shrug` itself never uses a connection like that.
    func testAConnectionToAServerIsToldFromOneBetweenPrograms() throws {
        try withServer(mac("a").engine) { socket in
            let fd = try UnixSocket.connect(socket)
            XCTAssertTrue(UnixSocket.leadsToServer(fd))
            close(fd)
        }
        var ends: [Int32] = [-1, -1]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends), 0)
        XCTAssertFalse(UnixSocket.leadsToServer(ends[0]))
        ends.forEach { close($0) }
        XCTAssertEqual(pipe(&ends), 0)
        XCTAssertFalse(UnixSocket.leadsToServer(ends[1]))
        ends.forEach { close($0) }
    }

    /// `shrug unlock`, and every other command that can take a fingerprint, whichever program sends it.
    func testACommandThatTakesAFingerprintNamesWhoAsksAndNoHolds() throws {
        let screen = FakeScreen()
        let (a, touch) = try macWithProd(screen: screen.watch, network: FakeNetwork(TrustedNetworkTests.home).watch)
        _ = try a.engine.use("work")
        let me = (try XCTUnwrap(Bundle.main.executablePath) as NSString).lastPathComponent
        let path = "\(home(a))/\(config)", link = a.home(".x").path
        let commands: [(cmd: String, args: [String: String], reason: String, what: String)] = [
            ("unlock", ["file": config], "unlock \(path) for every program", path),
            ("unlock", ["group": "prod"], "unlock prod", "prod"),
            ("unlock", [:], "unlock Shrug", "Shrug"),
            ("add", ["path": link, "group": "prod"], "unlock prod to add a link", "prod"),
            ("add", ["path": link], "unlock Shrug to add a link", "Shrug"),
            ("remove", ["path": link], "unlock Shrug to remove a link", "Shrug"),
            ("use", [:], "unlock Shrug to choose a profile", "Shrug"),
            ("links", [:], "unlock Shrug to list the links", "Shrug"),
            ("notices", [:], "unlock Shrug to see the notices", "Shrug"),
            ("group", [:], "unlock Shrug to list the groups", "Shrug"),
            ("group", ["do": "delete", "name": "none"], "unlock Shrug to delete a group", "Shrug"),
            ("untrust", [:], "unlock Shrug to stop trusting a network", "Shrug"),
            ("trust", [:], "trust the network this Mac is on", "this network"),
        ]
        try withServer(a.engine) { socket in
            for (cmd, args, reason, what) in commands {
                func send(_ more: [String: String] = [:]) throws -> String {
                    try IPCClient.send(IPCRequest(cmd, args.merging(more) { $1 }), socket: socket).message
                }
                func lock() throws {
                    if what == "Shrug" { a.engine.lockNow("test") } else { _ = try a.engine.lockGroup("prod") }
                }
                func isDone() -> Bool {
                    switch what {
                    case "Shrug": a.engine.isUnlocked
                    case "prod": a.engine.isGroupOpen("prod")
                    case path: a.engine.access.isUnlocked(config)
                    default: a.engine.status().trusted == ["home"]
                    }
                }
                try lock()
                let asked = touch.prompts.count
                screen.show(ScreenLockTests.locked)
                XCTAssertEqual(try send(), "The screen is locked or someone else is using this Mac, so Shrug can't ask you. Try again when "
                    + (cmd == "trust" ? "you're back." : "you're back, or unlock with 'shrug unlock --password'."))
                XCTAssertEqual(a.engine.lastEventText, cmd == "trust" ? "Didn't let \(me) trust this network while you were away"
                    : "Stayed locked while you were away: \(me) asked to unlock \(what)")
                XCTAssertEqual(touch.prompts.count, asked)

                screen.show(ScreenLockTests.open)
                touch.answering { throw TouchIDError.cancelled }
                XCTAssertTrue(try send().hasSuffix("Touch ID was cancelled"))
                XCTAssertEqual(touch.prompts.last, "\(reason), as requested by \(me)")
                XCTAssertEqual(try send(), "This was refused a moment ago. Try again in a few seconds.")
                XCTAssertEqual(touch.prompts.count, asked + 1)
                if cmd == "unlock" {
                    XCTAssertTrue(try send(["password": password]).hasPrefix("Unlocked"), "the password works at once")
                    XCTAssertTrue(isDone())
                    try lock()
                }

                // Shrug locks while the prompt is up: the finger that comes after it opens nothing.
                time.advance(4)
                touch.answering {}
                touch.holding(DispatchSemaphore(value: 0))
                let held = AskingTests.Running { try send() }
                XCTAssertTrue(eventually { touch.prompts.count == asked + 2 })
                a.engine.lockNow("test")
                XCTAssertEqual(try held.value(), "Shrug locked before the request was answered", reason)
                XCTAssertFalse(a.engine.isUnlocked, reason)
                try a.engine.unlock(password: password)
                XCTAssertEqual(isDone(), what == "Shrug")

                try lock()
                touch.holding(nil)
                time.advance(4)
                _ = try send()
                XCTAssertTrue(isDone(), reason)
                XCTAssertEqual(touch.prompts.count, asked + 3)
            }
            // A command can take two, one after the other.
            a.engine.lockNow("test")
            XCTAssertEqual(try IPCClient.send(IPCRequest("add", ["path": a.home(".y").path, "group": "prod"]), socket: socket).message,
                           "linked    ~/.y -> prod/synced/y")
            XCTAssertEqual(touch.prompts.suffix(2), ["unlock Shrug to add a link, as requested by \(me)",
                                                     "unlock prod to add a link, as requested by \(me)"])
        }
        a.engine.lockNow("test")
        for (cmd, args) in [("unlock", [:]), ("links", ["password": password])] {
            XCTAssertEqual(a.engine.handle(IPCRequest(cmd, args)).message,
                           "Shrug can't tell which program is asking, so it refused the request")
        }
        // From the menu, it's the owner who asks.
        try a.engine.unlock(password: nil)
        try a.engine.unlockGroup("prod", password: nil)
        XCTAssertEqual(touch.prompts.suffix(2), ["unlock your vault", "unlock prod"])
    }

    /// Whatever other programs do with the socket, `shrug lock` is answered.
    func testProgramsThatDontSendOrReadDontKeepLockOut() throws {
        let (a, _) = try macWithProd()
        func silent(_ socket: String) throws -> Int32 {
            let fd = try UnixSocket.connect(socket)
            addTeardownBlock { close(fd) }
            return fd
        }
        /// Whether the other end closed the connection, or began to answer.
        func hasMoved(_ fd: Int32) -> Bool {
            var end = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            return poll(&end, 1, 10_000) == 1
        }
        try withServer(a.engine) { socket in
            let silent = try (0..<2 * IPCServer.maxConnections).map { _ in try silent(socket) }
            XCTAssertTrue(try IPCClient.send(IPCRequest("lock"), socket: socket).ok)
            XCTAssertFalse(a.engine.isUnlocked)
            XCTAssertTrue(hasMoved(silent[0]), "the oldest made room")
        }
        try withServer(a.engine, requestTimeout: 100) { socket in
            XCTAssertTrue(hasMoved(try silent(socket)), "after a while")
        }

        // More than a connection holds for a program that doesn't read it.
        let big = Data(repeating: 0x41, count: 200_000)
        try a.engine.unlock(password: password)
        try a.write("synced/big", big)
        try withServer(a.engine) { socket in
            let asking = try (0..<IPCServer.maxConnections).map { _ in
                let fd = try silent(socket)
                try UnixSocket.send(IPCRequest("get", ["path": "synced/big"]), to: fd)
                XCTAssertTrue(hasMoved(fd))
                return fd
            }
            XCTAssertTrue(try IPCClient.send(IPCRequest("lock"), socket: socket).ok)
            XCTAssertFalse(a.engine.isUnlocked)
            func answer(_ fd: Int32) throws -> IPCResponse? {
                try UnixSocket.readLine(fd, limit: 1 << 20).map { try JSONFile.decode(IPCResponse.self, from: $0) }
            }
            XCTAssertNil(try answer(asking[0]), "the oldest made room")
            for fd in asking.dropFirst() { XCTAssertEqual(try answer(fd)?.secrets, [big.base64EncodedString()], "a slow reader gets it all") }
        }
    }

    func testProgramsThatWaitForTheOwnerLeaveRoomForOtherCommands() throws {
        let (a, touch) = try macWithProd()
        let files = (1...5).map { "prod/synced/\($0)" }
        for file in files { try a.write(file, Data("x".utf8)) }
        _ = try a.engine.lockGroup("prod")
        let window = FakePrompter { _ in nil }
        a.engine.prompter = window
        try withServer(a.engine, maxWaiting: 4) { socket in
            func get(_ file: String) throws -> IPCResponse { try IPCClient.send(IPCRequest("get", ["path": file]), socket: socket) }
            let waiting = files.prefix(4).map { file in AskingTests.Running { try get(file) } }
            XCTAssertTrue(eventually { window.waitingCounts.last == 3 || window.questions.last?.waiting == 3 })
            XCTAssertEqual(try get(files[4]).message, "Too many requests are waiting for an answer. Try again in a moment.")
            XCTAssertTrue(try IPCClient.send(IPCRequest("status"), socket: socket).ok)
            XCTAssertTrue(try IPCClient.send(IPCRequest("lock"), socket: socket).ok)
            for request in waiting { XCTAssertEqual(try request.value().message, "Shrug locked before the request was answered") }

            // The same for programs that ask to unlock.
            touch.holding(DispatchSemaphore(value: 0))
            let lock = NSLock()
            var answers: [String] = []
            let unlocks = (0..<8).map { _ in
                AskingTests.Running {
                    let answer = try IPCClient.send(IPCRequest("unlock"), socket: socket).message
                    lock.withLock { answers.append(answer) }
                }
            }
            XCTAssertTrue(eventually { lock.withLock { answers.count } == 4 })
            XCTAssertEqual(lock.withLock { answers }, Array(repeating: "\(Refused.tooMany)", count: 4))
            XCTAssertTrue(eventually { touch.prompts.count == 1 })
            XCTAssertTrue(try IPCClient.send(IPCRequest("status"), socket: socket).ok)
            // The places for the Shrug password aren't for commands that don't look at it.
            for (cmd, args) in [("links", [:]), ("group", ["do": "list"]), ("get", ["path": files[0]])] {
                XCTAssertEqual(try IPCClient.send(IPCRequest(cmd, args.merging(["password": "x"]) { $1 }), socket: socket).message,
                               "\(Refused.tooMany)", cmd)
            }
            XCTAssertTrue(try IPCClient.send(IPCRequest("unlock", ["password": password]), socket: socket).ok, "you, meanwhile")
            XCTAssertTrue(try IPCClient.send(IPCRequest("lock"), socket: socket).ok)
            for unlock in unlocks { try unlock.value() }
            XCTAssertEqual(lock.withLock { answers.suffix(4) }, Array(repeating: "\(Refused.shrugLocked)", count: 4),
                           "also those that waited behind the one that showed")
            XCTAssertEqual(touch.prompts.count, 1)
        }
    }

    func testStoppingReleasesTheSocketForTheNextStart() throws {
        let (a, _) = try twoMacs()
        let socket = "/tmp/shrug-test-\(UUID().uuidString.prefix(8)).sock"
        for _ in 0..<3 {
            let server = IPCServer(socket: socket, engine: a.engine)
            try server.start() // refuses while an earlier server's socket still answers
            XCTAssertTrue(try IPCClient.send(IPCRequest("status"), socket: socket).ok)
            server.stop()
            XCTAssertThrowsError(try UnixSocket.connect(socket), "closed by the time stop returns")
        }
    }

    func testBadRequestsAreAnsweredOrDropped() throws {
        let (a, _) = try twoMacs()
        try withServer(a.engine) { socket in
            XCTAssertEqual(try raw(socket, Data("not json\n".utf8))?.message, "Bad request")
            XCTAssertEqual(try IPCClient.send(IPCRequest("explode"), socket: socket).message, "Unknown command 'explode'")
            XCTAssertNil(try raw(socket, Data(repeating: 0x41, count: IPCServer.requestLimit + 10)), "too long: dropped")
            XCTAssertTrue(try IPCClient.send(IPCRequest("status"), socket: socket).ok, "and still answering")
        }
    }

    func testQuitIsAnsweredBeforeTheAppIsAskedToStopAndOnlyOnce() throws {
        let engine = mac("a").engine
        let answered = DispatchSemaphore(value: 0)
        let called = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var calls: [Bool] = []
        engine.onQuit = {
            // Waits for the command line to have its answer, which it can't get in time if it
            // comes only after this.
            let afterAnswer = answered.wait(timeout: .now() + 5) == .success
            lock.withLock { calls.append(afterAnswer) }
            called.signal()
        }
        XCTAssertEqual(engine.handle(IPCRequest("quit")).message, "Quitting")
        XCTAssertTrue(lock.withLock { calls.isEmpty }, "not by the answer itself: only once it is sent")
        try withServer(engine) { socket in
            let r = try IPCClient.send(IPCRequest("quit"), socket: socket)
            answered.signal()
            XCTAssertTrue(r.ok, r.message)
            XCTAssertEqual(called.wait(timeout: .now() + 10), .success)
            XCTAssertTrue(try IPCClient.send(IPCRequest("status"), socket: socket).ok)
        }
        XCTAssertEqual(lock.withLock { calls }, [true])
    }

    func testTheCommandLineCanTellWhichProcessAnswers() throws {
        try withServer(mac("a").engine) { socket in
            let fd = try UnixSocket.connect(socket)
            defer { close(fd) }
            XCTAssertEqual(UnixSocket.peer(fd), getpid())
        }
    }

    func testWaitingForAProcessToEndIsBounded() throws {
        let quick = try Process.run(URL(fileURLWithPath: "/bin/sleep"), arguments: ["0.3"])
        XCTAssertTrue(IPCClient.waitUntilGone(quick.processIdentifier, seconds: 10))
        let slow = try Process.run(URL(fileURLWithPath: "/bin/sleep"), arguments: ["30"])
        defer { slow.terminate() }
        let start = Date()
        XCTAssertFalse(IPCClient.waitUntilGone(slow.processIdentifier, seconds: 0.3))
        XCTAssertLessThan(Date().timeIntervalSince(start), 5)
    }

    func testAProcessThatEndedButWasNotCollectedCountsAsGone() {
        var pid: pid_t = 0
        let argv: [UnsafeMutablePointer<CChar>?] = [strdup("/usr/bin/true"), nil]
        defer { argv.forEach { free($0) } }
        XCTAssertEqual(posix_spawn(&pid, "/usr/bin/true", nil, nil, argv, nil), 0)
        defer { waitpid(pid, nil, 0) }
        XCTAssertTrue(IPCClient.waitUntilGone(pid, seconds: 10))
        XCTAssertEqual(kill(pid, 0), 0, "it is still there, waiting to be collected")
    }
}

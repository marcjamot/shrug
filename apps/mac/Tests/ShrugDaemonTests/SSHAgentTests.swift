import XCTest
@testable import ShrugCore
@testable import ShrugDaemon
@testable import ShrugSSH
import ShrugNFS

/// Macs with SSH keys, and the ssh that wants to sign in with them.
extension ShrugTestCase {
    var deploy: String { "prod/synced/ssh/deploy" }
    var challenge: Data { Data("sign this".utf8) }
    var old: SSHPublicKey { get throws { try SSHPrivateKey(contents: sshFixture("ed25519")).publicKey } }
    var new: SSHPublicKey { get throws { try SSHPrivateKey(contents: sshFixture("another")).publicKey } }

    func sshFixture(_ name: String) throws -> Data {
        try Data(contentsOf: Bundle.module.url(forResource: "Fixtures", withExtension: nil)!.appendingPathComponent("ssh/\(name)"))
    }

    /// A Mac with a key in prod, which is locked again, and a window.
    func macWithKey(_ key: String = "ed25519", at path: String = "prod/synced/ssh/deploy", screen: ScreenWatch = ScreenWatch { nil },
                    _ answer: @escaping (AccessQuestion) -> AccessAnswer? = { _ in .deny }) throws -> (Mac, FakeTouchID, FakePrompter) {
        let (a, touch) = try macWithProd(screen: screen)
        try put(sshFixture(key), a, path)
        a.sync()
        a.engine.agent.tick()
        _ = try a.engine.lockGroup("prod")
        let window = FakePrompter(answer)
        a.engine.prompter = window
        a.engine.access.isRunning = { _, _ in true }
        return (a, touch, window)
    }

    func put(_ key: Data, _ m: Mac, _ path: String) throws {
        try m.mkdirs(Store.parent(path))
        try m.write(path, key)
    }

    /// ssh, which git runs in a terminal tab.
    func ssh(tab: Int32 = 3) -> Caller {
        func program(_ pid: pid_t, _ path: String) -> Caller.Program { .init(pid: pid, started: UInt64(pid), path: path) }
        return Caller(pid: 90, version: 1, chain: [
            program(90, "/usr/bin/ssh"), program(80, "/usr/bin/git"), program(70, "/System/Applications/Utilities/Terminal.app/Terminal"),
        ], terminal: .init(device: tab, leader: 60, leaderStarted: 60, name: "ttys00\(tab)"), signer: .apple)
    }
}

/// Signing in with a key that stays in Shrug: which keys ssh is offered, and what a signature takes.
final class SSHAgentTests: ShrugTestCase {
    func isLocked(_ m: Mac) -> Bool { m.engine.status().open == [] && groups(m) == [GroupInfo(name: "prod", unlocked: false)] }

    // MARK: - What is offered

    func testAKeyIsOfferedByItsPlaceAlsoWhileItsGroupIsLocked() throws {
        let (a, touch, window) = try macWithKey()
        for (path, content) in [("synced/ssh/config", Data("Host *".utf8)), ("synced/ssh/id.pub", try sshFixture("ed25519.pub")),
                                ("synced/id", try sshFixture("another")), ("synced/ssh/old/id", try sshFixture("another"))] {
            try put(content, a, path)
        }
        func offered() -> [String] { a.engine.agent.identities().map(\.comment) }
        XCTAssertEqual(a.engine.agent.identities(), [try SSHPublicKey(blob: old.blob, comment: "\(home(a))/\(deploy)")])

        try put(sshFixture("another"), a, "local/ssh/id")
        XCTAssertEqual(offered(), ["\(home(a))/default/local/ssh/id", "\(home(a))/\(deploy)"])
        // The same key twice is one key, and the one that can be used without asking.
        try put(sshFixture("ed25519"), a, "synced/ssh/copy")
        XCTAssertEqual(offered(), ["\(home(a))/default/local/ssh/id", "\(home(a))/default/synced/ssh/copy"])
        for path in ["local/ssh/id", "synced/ssh/copy"] { try a.remove(path) }
        XCTAssertEqual(offered(), ["\(home(a))/\(deploy)"])
        XCTAssertEqual(touch.prompts, [])
        XCTAssertEqual(window.questions.count, 0)
    }

    func testWhileShrugIsLockedKeysAreOfferedWithoutTheirNames() throws {
        let (a, touch, _) = try macWithKey()
        a.engine.lockNow("test")
        XCTAssertEqual(a.engine.agent.identities(), [try SSHPublicKey(blob: old.blob, comment: "Shrug (locked)")])
        XCTAssertFalse(String(decoding: try JSONFile.encode(a.engine.status()), as: UTF8.self).contains("deploy"))
        XCTAssertEqual(touch.prompts, [])

        // Shrug starts again: it doesn't know any keys until it's unlocked.
        let again = Mac(root, "a", clock: time, touchID: touch, chip: a.chip)
        touch.answering { throw TouchIDError.cancelled }
        XCTAssertEqual(again.engine.agent.identities(), [])
        XCTAssertEqual(touch.prompts, ["unlock Shrug because a program is looking for an SSH key in \(home(a))"])
        touch.answering {}
        time.advance(4)
        XCTAssertEqual(again.engine.agent.identities().map(\.comment), ["\(home(a))/\(deploy)"])
        XCTAssertEqual(touch.prompts.count, 2)
        XCTAssertTrue(isLocked(again))
    }

    func testAKeyWhosePassphraseCantBeUsedIsNotOfferedAndYouAreToldOnce() throws {
        let (a, _, _) = try macWithKey()
        let path = "synced/ssh/my key", file = "\(home(a))/default/synced/ssh/my"
        let notice = "\(file) key has a passphrase in a format that Shrug doesn't support, so its SSH agent can't offer the key. To convert it, "
            + "run 'ssh-keygen -p -f \(file)\\ key'. You can keep the same passphrase, or leave the new one empty to remove it."
        try put(sshFixture("passphrase_pem"), a, path)
        a.engine.tick()
        XCTAssertTrue(eventually { !a.engine.status().notices.isEmpty })
        XCTAssertEqual(a.engine.status().notices, [notice])
        XCTAssertEqual(a.engine.agent.identities().count, 1)
        _ = a.engine.clearNotices()
        a.sync() // uploaded, it's another version of the file
        a.engine.agent.tick()
        XCTAssertEqual(a.engine.status().notices, [])

        // Each time it becomes so again.
        for _ in 0..<2 {
            try a.write(path, sshFixture("another"))
            XCTAssertEqual(a.engine.agent.identities().count, 2)
            XCTAssertEqual(a.engine.status().notices, [], "no longer true")
            try a.write(path, sshFixture("passphrase_pem"))
            XCTAssertEqual(a.engine.agent.identities().count, 1)
            XCTAssertEqual(a.engine.status().notices, [notice])
        }
    }

    /// What Shrug noted about these files before it could use them.
    func testKeysThatCouldNotBeUsedBeforeAreLookedAtAgain() throws {
        let (a, _, _) = try macWithKey("passphrase")
        try put(sshFixture("passphrase"), a, "synced/ssh/id")
        a.sync()
        let old = ["synced/ssh/id", deploy].map { path in
            let e = a.store.entry(path)!
            return "{\"path\":\"\(path)\",\"seen\":\"\(e.gen) \(e.size) \(e.mtime.timeIntervalSince1970) \(e.version ?? "")\","
                + "\"toldOfPassphrase\":true,\"toldOfLink\":false}"
        }
        let records = try JSONFile.decode([SSHKeyRecord].self, from: Data("[\(old.joined(separator: ","))]".utf8))
        let notice = "\(home(a))/default/synced/ssh/id has a passphrase, so Shrug's SSH agent can't offer it. Shrug already encrypts the file, "
            + "so you can remove the passphrase with 'ssh-keygen -p -f \(home(a))/default/synced/ssh/id', or keep using the file directly."
        a.engine.updateState {
            $0.sshKeys = records
            $0.notices = [notice]
        }

        XCTAssertEqual(a.engine.agent.identities().map(\.comment), ["\(home(a))/default/synced/ssh/id"], "prod is locked")
        XCTAssertEqual(a.engine.status().notices, [])
        try a.remove("synced/ssh/id")
        try a.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(a.engine.agent.identities(), [try SSHPublicKey(blob: new.blob, comment: "\(home(a))/\(deploy)")])
    }

    func testKeysInRemoteAreOfferedOnceTheyHaveBeenFetched() throws {
        let far = "prod/remote/ssh/far"
        let (a, _, _) = try macWithKey("another", at: far)
        let storage = BusyStorage(FolderStorage(root: bucket))
        a.engine.makeStorage = { _, _ in storage }
        func offered() -> [String] { a.engine.agent.identities().map(\.comment) }
        // As another Mac's file, which this one hasn't seen before.
        func forget() throws {
            a.engine.lockNow("test")
            try a.engine.unlock(password: password)
            a.engine.updateState { $0.sshKeys = nil }
        }
        try forget()
        try put(bytes(Int(Agent.maxKeySize) + 1), a, "remote/ssh/dump")
        a.sync()
        a.engine.agent.tick()
        try offline { XCTAssertFalse(isRefused(a.fs.read(try a.lookup("remote/ssh/dump"), offset: 0, count: 1, a.ctx)), "it wasn't fetched") }
        XCTAssertEqual(offered(), [], "prod is locked")

        try a.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(offered(), [], "listing doesn't fetch")
        offline { a.engine.agent.tick() }
        a.engine.agent.tick()
        XCTAssertEqual(offered(), [], "the storage couldn't be reached a moment ago")
        time.advance(Agent.fetchPause)
        // The storage takes its time, and nobody waits for it.
        storage.after(.get) { XCTAssertEqual(try? AskingTests.Running { offered() }.value(), []) }
        a.engine.agent.tick()
        XCTAssertEqual(offered(), ["\(home(a))/\(far)"])

        // Also once it's locked, or gone from the storage.
        _ = try a.engine.lockGroup("prod")
        offline { a.engine.agent.tick() }
        XCTAssertEqual(offered(), ["\(home(a))/\(far)"])

        // Locked while it's on its way: it isn't kept, and nothing is learned from it.
        try forget()
        try a.engine.unlockGroup("prod", password: password)
        storage.after(.get) { _ = try? a.engine.lockGroup("prod") }
        a.engine.agent.tick()
        XCTAssertEqual(offered(), [])
        try a.engine.unlockGroup("prod", password: password)
        try offline { XCTAssertThrowsError(try a.read(far)) }
    }

    func testALinkThatGetsInTheAgentsWayIsToldOnce() throws {
        let (a, _, _) = try macWithKey()
        try a.engine.unlockGroup("prod", password: nil)
        _ = try a.engine.use("work")
        for (name, group, folder) in [("id", "default", nil), ("server", "prod", nil), ("far", "prod", FileClass.remote)] {
            try a.putHome(".ssh/\(name)", String(decoding: sshFixture("another"), as: UTF8.self))
            _ = try a.engine.add(path: a.home(".ssh/\(name)").path, target: nil, cls: folder, group: group)
        }
        a.engine.agent.tick()
        XCTAssertEqual(a.engine.status().notices, ["~/.ssh/far", "~/.ssh/server"].map {
            "\($0) is a link to an SSH key in prod. ssh opens that file before it asks Shrug's SSH agent, so you're asked "
                + "about the file first. To sign in without the key leaving Shrug, run 'shrug remove \($0)' and point ssh "
                + "at ~/.shrug/agent.sock (see the README)."
        })
        _ = a.engine.clearNotices()
        a.sync()
        a.engine.agent.tick()
        XCTAssertEqual(a.engine.status().notices, [])
    }

    // MARK: - Signing

    func testOnceIsOneSignatureAndTheKeyStaysInShrug() throws {
        let (a, touch, window) = try macWithKey { _ in .allow(.once, .fingerprint) }
        let agent = a.engine.agent!
        let signature = try XCTUnwrap(agent.sign(challenge, with: old.blob, for: ssh(), user: "deploy", server: "SHA256:abc"))
        XCTAssertTrue(try old.isValid(signature: signature, of: challenge))
        XCTAssertEqual(window.questions.first?.headline, "ssh wants to sign in as deploy with an SSH key")
        XCTAssertEqual(touch.prompts, ["let ssh sign once with the SSH key \(home(a))/\(deploy)"])
        XCTAssertEqual(a.engine.status().received?.map { "\($0.program): \($0.how.rawValue) \($0.path)" },
                       ["ssh, started by git, in Terminal (ttys003): signed \(deploy)"])
        XCTAssertTrue(isLocked(a))

        window.answering { _ in .deny }
        XCTAssertTrue(isRefused(a.fs.read(try a.lookup(deploy), offset: 0, count: 100, a.ctx)))
        XCTAssertNil(agent.sign(challenge, with: try old.blob, for: ssh()))
        XCTAssertEqual(window.questions.count, 3)

        // In the default group nothing is asked.
        try put(sshFixture("another"), a, "synced/ssh/id")
        XCTAssertNotNil(agent.sign(challenge, with: try new.blob, for: ssh()))
        XCTAssertEqual(window.questions.count, 3)
        XCTAssertEqual(a.engine.status().received?.last?.path, "default/synced/ssh/id")
    }

    func testATerminalsApprovalSignsAgainButDoesntGiveTheKey() throws {
        let (a, _, window) = try macWithKey { _ in .allow(.terminal, .fingerprint) }
        for _ in 0..<2 { XCTAssertNotNil(a.engine.agent.sign(challenge, with: try old.blob, for: ssh())) }
        XCTAssertEqual(window.questions.count, 1)

        window.answering { _ in .deny }
        XCTAssertThrowsError(try a.engine.asking.secret(deploy, for: ssh(), shownAs: "cat", use: .read))
        XCTAssertNil(a.engine.agent.sign(challenge, with: try old.blob, for: ssh(tab: 4)))
        // Another computer, through the same terminal: the approval isn't for that.
        XCTAssertNil(a.engine.agent.sign(challenge, with: try old.blob, for: ssh(), forwarded: true))
        XCTAssertEqual(window.questions.count, 4)
        XCTAssertEqual(window.questions.last?.options.map(\.choice), [.once])
        XCTAssertEqual(window.questions.last?.details.last, "The request comes through a server you're signed in to "
            + "(agent forwarding), so Once is the only choice.")
    }

    /// What is open is open to the programs on this Mac, not to a server.
    func testAnotherComputerIsAlwaysAskedAboutWhateverIsOpen() throws {
        let (a, touch, window) = try macWithKey()
        let agent = a.engine.agent!
        try put(sshFixture("another"), a, "synced/ssh/id")
        try a.engine.unlockGroup("prod", password: password)
        a.engine.access.isRunning = { _, _ in true }
        func sign(_ key: SSHPublicKey, forwarded: Bool = true) -> Data? {
            time.advance(4)
            return agent.sign(challenge, with: key.blob, for: ssh(), forwarded: forwarded)
        }
        for (key, path, group) in [(try old, deploy, "prod"), (try new, "default/synced/ssh/id", "default")] {
            window.answering { _ in .deny }
            let (asked, prompts) = (window.questions.count, touch.prompts.count)
            XCTAssertNotNil(sign(key, forwarded: false))
            XCTAssertEqual(window.questions.count, asked, "a program on this Mac")
            XCTAssertNil(sign(key))
            let question = try XCTUnwrap(window.questions.last)
            XCTAssertEqual(question.details.prefix(2), ["Key: \(home(a))/\(path)", "Group: \(group)"])
            XCTAssertEqual(question.options.map(\.title), ["Once"])
            XCTAssertEqual(a.engine.status().lastEvent, "Didn't let ssh sign with \(path)")
            XCTAssertEqual(touch.prompts.count, prompts)

            window.answering { _ in .allow(.once, .fingerprint) }
            for _ in 0..<2 { XCTAssertTrue(try key.isValid(signature: XCTUnwrap(sign(key)), of: challenge)) }
            XCTAssertEqual(window.questions.count, asked + 3, "each time")
            XCTAssertEqual(touch.prompts.dropFirst(prompts), ArraySlice(repeating: "let ssh sign once with the SSH key \(home(a))/\(path)", count: 2))
            // A lock before the signature is handed over wins.
            touch.answering { a.engine.lockNow("test") }
            XCTAssertNil(sign(key))
            touch.answering {}
            try a.engine.unlockGroup("prod", password: password)
        }

        // Nor by a file that is open by itself; and where no fingerprint will do, the password does.
        _ = try a.engine.lockGroup("prod")
        _ = try a.engine.unlockFile(deploy, password: password)
        touch.restartMac()
        for key in [try old, try new] {
            var answers = ["not the password", password]
            window.answering { _ in .allow(.once, .password(answers.removeFirst())) }
            XCTAssertNotNil(sign(key))
            XCTAssertEqual(window.questions.suffix(2).map(\.problem), [nil, "Wrong password"])
            XCTAssertEqual(window.questions.last?.passwordOnly, true)
        }
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: false)])
    }

    func testWhileShrugIsLockedOnlyAKnownKeyIsWorthAsking() throws {
        let (a, touch, window) = try macWithKey { _ in .allow(.once, .fingerprint) }
        a.engine.lockNow("test")
        let agent = a.engine.agent!
        XCTAssertNil(agent.sign(challenge, with: try new.blob, for: ssh(), forwarded: true), "a server fishing for keys")
        var rsa = SSHWriter()
        for part in [Data("ssh-rsa".utf8), Data([3]), Data([5])] { rsa.string(part) }
        XCTAssertNil(agent.sign(challenge, with: rsa.data, for: ssh()), "SHA-1")
        XCTAssertEqual(touch.prompts, [])

        XCTAssertNotNil(agent.sign(challenge, with: try old.blob, for: ssh()))
        XCTAssertEqual(touch.prompts, ["unlock Shrug because ssh asked for an SSH key", "let ssh sign once with the SSH key \(home(a))/\(deploy)"])
        XCTAssertTrue(isLocked(a))
        a.engine.lockNow("test")
        XCTAssertNotNil(agent.sign(challenge, with: try old.blob, for: ssh(), forwarded: true))
        XCTAssertEqual(touch.prompts[2], "unlock Shrug because ssh asked for an SSH key on behalf of a server you're signed in to")
        XCTAssertEqual(window.questions.count, 2)
    }

    /// Fetched for one signature, and refused where it can't be.
    func testAKeyInRemoteIsFetchedForEachSignature() throws {
        let far = "prod/remote/ssh/far"
        let (a, _, window) = try macWithKey("another", at: far) { _ in .allow(.once, .fingerprint) }
        try a.engine.unlockGroup("prod", password: password)
        try offline {
            a.engine.replicator.forget() // as after a restart
            XCTAssertNil(a.engine.agent.sign(challenge, with: try new.blob, for: ssh()))
        }
        XCTAssertEqual(a.engine.status().lastEvent, "Couldn't sign for ssh: Can't reach the storage, and \(far) isn't on this Mac")

        _ = try a.engine.lockGroup("prod")
        for _ in 0..<2 {
            try offline { XCTAssertNil(a.engine.agent.sign(challenge, with: try new.blob, for: ssh())) }
            XCTAssertEqual(a.engine.status().lastEvent, "Can't reach the storage, and \(far) isn't on this Mac")
            time.advance(Asking.cooldown + 1)
            XCTAssertTrue(try new.isValid(signature: XCTUnwrap(a.engine.agent.sign(challenge, with: try new.blob, for: ssh())), of: challenge))
        }
        XCTAssertEqual(window.questions.count, 4)
        XCTAssertEqual(a.engine.status().received?.map(\.path), [far])
    }

    func testALockOrAProgramThatChangedGetsNoSignature() throws {
        let (a, touch, window) = try macWithKey { _ in .allow(.once, .fingerprint) }
        let agent = a.engine.agent!
        XCTAssertNil(agent.sign(challenge, with: try old.blob, for: ssh(), isStillThere: { false }))
        XCTAssertNil(agent.sign(challenge, with: try old.blob, for: ssh(), isStillThere: {
            _ = try? a.engine.lockGroup("prod")
            return true
        }))
        XCTAssertEqual(a.engine.status().received, [])
        // What a terminal may do, taken back in the menu.
        window.answering { _ in .allow(.terminal, .fingerprint) }
        XCTAssertNil(agent.sign(challenge, with: try old.blob, for: ssh(), isStillThere: {
            for key in a.engine.status().open ?? [] { a.engine.endAccess(key.id) }
            return true
        }))
        XCTAssertEqual(a.engine.status().received, [])
        window.answering { _ in .allow(.once, .fingerprint) }
        touch.answering { a.engine.lockNow("test") }
        XCTAssertNil(agent.sign(challenge, with: try old.blob, for: ssh()))
        XCTAssertFalse(a.engine.isUnlocked)
        try a.engine.unlock(password: password)
        XCTAssertEqual(a.engine.status().received, [])
    }

    func testAKeyReplacedOnAnotherMacNeedsANewApproval() throws {
        let (a, _) = try macWithProd()
        try put(sshFixture("ed25519"), a, deploy)
        a.sync()
        let (b, _) = try joining()
        b.sync()
        try b.engine.unlockGroup("prod", password: password)
        b.engine.agent.tick()
        _ = try b.engine.lockGroup("prod")
        let window = FakePrompter { _ in .allow(.file, .fingerprint) }
        b.engine.prompter = window
        XCTAssertNotNil(b.engine.agent.sign(challenge, with: try old.blob, for: ssh()))
        XCTAssertEqual(b.engine.status().open?.map(\.path), [deploy])

        try a.write(deploy, sshFixture("another"))
        a.sync()
        b.sync()
        XCTAssertTrue(isLocked(b))
        XCTAssertNil(b.engine.agent.sign(challenge, with: try old.blob, for: ssh()))
        XCTAssertEqual(window.questions.count, 2)
        // Now that the file was opened, its new key is known.
        XCTAssertEqual(b.engine.agent.identities().map(\.blob), [try new.blob])
        XCTAssertNotNil(b.engine.agent.sign(challenge, with: try new.blob, for: ssh()))
    }

    // MARK: - The socket

    func testOpenSSHUsesTheAgent() throws {
        // A socket's path can't be longer than about 100 bytes.
        try FileManager.default.removeItem(at: root)
        root = FileManager.default.temporaryDirectory.appendingPathComponent("ssh-\(UInt32.random(in: 0 ... .max))")
        bucket = root.appendingPathComponent("bucket")
        try FileManager.default.createDirectory(at: bucket, withIntermediateDirectories: true)
        let (a, _, window) = try macWithKey { _ in .allow(.once, .fingerprint) }
        a.engine.agent.start()
        defer { a.engine.agent.stop() }
        XCTAssertEqual(a.engine.status().agent, AgentInfo(socket: a.paths.agentSocket, keys: 1))

        func run(_ tool: String, _ arguments: [String]) throws -> (status: Int32, output: String) {
            let process = Process(), output = Pipe()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/" + tool)
            process.arguments = arguments
            process.environment = ["SSH_AUTH_SOCK": a.paths.agentSocket, "PATH": "/usr/bin:/bin"]
            process.standardInput = FileHandle.nullDevice
            process.standardOutput = output
            process.standardError = output
            try process.run()
            let said = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            process.waitUntilExit()
            return (process.terminationStatus, said)
        }
        let line = try "ssh-ed25519 \(old.blob.base64EncodedString()) \(home(a))/\(deploy)\n"
        let listed = try run("ssh-add", ["-L"])
        XCTAssertEqual(listed.output, line)
        XCTAssertEqual(listed.status, 0)

        // As git does to sign a commit: only the public key is in a file.
        try a.putHome("deploy.pub", line)
        try a.putHome("commit", "a commit")
        let signed = try run("ssh-keygen", ["-Y", "sign", "-n", "git", "-f", a.home("deploy.pub").path, a.home("commit").path])
        XCTAssertEqual(signed.status, 0, signed.output)
        XCTAssertEqual(window.questions.map(\.headline), ["ssh-keygen wants to sign data with an SSH key"])
        XCTAssertEqual(a.engine.status().received?.map(\.path), [deploy])

        // The path is taken: Shrug goes on without a second agent.
        let second = Agent(engine: a.engine)
        second.start()
        XCTAssertNil(second.info)
        XCTAssertEqual(a.engine.status().lastEvent, "The SSH agent couldn't start: An SSH agent is already running at \(a.paths.agentSocket)")
    }

    func testAPathThatIsTooLongForASocketOnlyStopsTheAgent() throws {
        let (a, _) = try macWithProd()
        a.engine.agent.start()
        XCTAssertNil(a.engine.agent.info)
        XCTAssertTrue(a.engine.status().lastEvent?.hasPrefix("The SSH agent couldn't start: The path") == true)
        a.engine.agent.stop()
    }
}

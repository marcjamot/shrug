import XCTest
@testable import ShrugCore
@testable import ShrugDaemon
@testable import ShrugSSH

/// Signing in with a key that has a passphrase: when the owner is asked for it, what is remembered
/// and for how long, and the passphrases that are in macOS's keychain.
final class SSHPassphraseTests: ShrugTestCase {
    /// Of the fixtures.
    let passphrase = "open sesame"
    let mine = "synced/ssh/id"

    func given(_ question: AccessQuestion) -> AccessAnswer { question.proof == .passphrase ? .passphrase(passphrase) : .allow(.once, .fingerprint) }

    func sign(_ m: Mac, _ key: SSHPublicKey? = nil, forwarded: Bool = false, withdrawn: @escaping () -> Bool = { false }) throws -> Data? {
        let key = try key ?? new
        let signature = m.engine.agent.sign(challenge, with: key.blob, for: ssh(), user: "deploy", forwarded: forwarded, withdrawn: withdrawn)
        if let signature { XCTAssertTrue(key.isValid(signature: signature, of: challenge)) }
        return signature
    }

    // MARK: - Asking

    func testThePassphraseIsAskedForOnceUntilTheKeyLocks() throws {
        let (a, touch, window) = try macWithKey("passphrase", given)
        XCTAssertEqual(a.engine.agent.identities().map(\.comment), ["\(home(a))/\(deploy)"])
        for _ in 0..<2 { XCTAssertNotNil(try sign(a)) }
        XCTAssertEqual(window.questions.map(\.proof), [.fingerprint, .passphrase, .fingerprint])
        XCTAssertEqual(touch.prompts, Array(repeating: "let ssh sign once with the SSH key \(home(a))/\(deploy)", count: 2))
        XCTAssertEqual(a.engine.status().received?.map { "\($0.how.rawValue) \($0.path) \($0.count)" }, ["signed \(deploy) 2"])
        let question = window.questions[1]
        XCTAssertEqual(question.headline, "ssh wants to sign in as deploy with an SSH key that has a passphrase")
        XCTAssertEqual(question.details.prefix(2), ["Key: \(home(a))/\(deploy)", "Group: prod (locked)"])
        XCTAssertEqual(question.instruction, "Enter the key's passphrase. Shrug keeps it only in memory, until you lock the key or the group prod, "
            + "Shrug locks, or the key file changes.")
        XCTAssertEqual(question.options.count, 0)

        // The file and the group are locked already: the owner wants it to be over all the same.
        func inTheMenu() throws {
            window.answering { $0.proof == .passphrase ? .deny : .allow(.terminal, .fingerprint) }
            XCTAssertNotNil(try sign(a))
            window.answering(given)
            for key in a.engine.status().open ?? [] { a.engine.endAccess(key.id) }
        }
        let locks: [(String, () throws -> Void)] = [
            ("the file", { _ = try a.engine.lockFile(self.deploy) }), ("the group", { _ = try a.engine.lockGroup("prod") }),
            ("what a terminal may do", inTheMenu),
            ("Shrug", {
                a.engine.lockNow("test")
                try a.engine.unlock(password: self.password)
            }),
        ]
        for (what, lock) in locks {
            try lock()
            let asked = window.questions.count
            for _ in 0..<2 { XCTAssertNotNil(try sign(a), what) }
            XCTAssertEqual(window.questions.dropFirst(asked).map(\.proof), [.fingerprint, .passphrase, .fingerprint], what)
        }
        let log = try String(contentsOf: a.paths.logFile, encoding: .utf8)
        XCTAssertFalse((log + String(decoding: try JSONFile.encode(a.engine.status()), as: UTF8.self)).contains(passphrase))
    }

    func testWhereNothingLocksOnlyThePassphraseIsAskedFor() throws {
        let (a, touch, window) = try macWithKey()
        try put(sshFixture("passphrase"), a, mine)
        var answers = ["", "open  sesame", passphrase]
        window.answering { _ in .passphrase(answers.removeFirst()) }
        XCTAssertNotNil(try sign(a))
        XCTAssertEqual(window.questions.map(\.problem), [nil, "Wrong passphrase", "Wrong passphrase"])
        XCTAssertEqual(window.questions.last?.instruction,
                       "Enter the key's passphrase. Shrug keeps it only in memory, until Shrug locks or the key file changes.")
        XCTAssertNotNil(try sign(a))
        XCTAssertEqual(window.questions.count, 3)

        // Another file, even if it's the same key with the same passphrase. Whoever says no isn't asked again right away.
        try a.write(mine, sshFixture("passphrase"))
        window.answering { _ in .deny }
        for _ in 0..<2 { XCTAssertNil(try sign(a)) }
        XCTAssertEqual(window.questions.count, 4)
        XCTAssertEqual(a.engine.status().lastEvent, "Didn't let ssh sign with default/\(mine)")
        time.advance(Asking.cooldown + 1)
        window.answering(given)
        XCTAssertNotNil(try sign(a))
        XCTAssertEqual(window.questions.count, 5)
        XCTAssertEqual(touch.prompts, [])

        // Who reads the file gets it as it is.
        XCTAssertEqual(try a.read(mine), try sshFixture("passphrase"))
        XCTAssertEqual(try a.engine.secrets(["default/\(mine)"], for: ssh(), .get, stillThere: { true }), [try sshFixture("passphrase")])
        XCTAssertEqual(window.questions.count, 5)
    }

    func testAServerNeedsThePassphraseOnTopOfTheApproval() throws {
        let (a, _, window) = try macWithKey { self.given($0) }
        try put(sshFixture("passphrase"), a, mine)
        for _ in 0..<2 { XCTAssertNotNil(try sign(a, forwarded: true)) }
        XCTAssertEqual(window.questions.map(\.proof), [.fingerprint, .passphrase, .fingerprint])
        XCTAssertEqual(window.questions[1].details.last, "The request comes through a server you're signed in to (agent forwarding).")
        window.answering { _ in .deny }
        XCTAssertNil(try sign(a, forwarded: true))
    }

    func testRequestsForOneKeyShareTheQuestionAndOthersWaitTheirTurn() throws {
        let (a, _, window) = try macWithKey { $0.proof == .passphrase ? nil : .allow(.once, .fingerprint) }
        try put(sshFixture("passphrase"), a, mine)
        let same = (0..<3).map { _ in AskingTests.Running { try self.sign(a) } }
        XCTAssertTrue(eventually { window.isShowing })
        let other = AskingTests.Running { try self.sign(a, self.old) }
        XCTAssertTrue(eventually { window.waitingCounts.last == 1 })
        window.answer(.passphrase(passphrase))
        for request in same + [other] { XCTAssertNotNil(try request.value()) }
        XCTAssertEqual(window.questions.map(\.proof), [.passphrase, .fingerprint])
    }

    func testTheQuestionEndsWithWhateverEndsTheRequest() throws {
        let screen = FakeScreen()
        let (a, _, window) = try macWithKey("passphrase", screen: screen.watch) { _ in nil }
        let isGone = Flag()
        let ends: [(String, () throws -> Void)] = [
            ("Shrug locks", { a.engine.lockNow("test") }), ("the group locks", { _ = try a.engine.lockGroup("prod") }),
            ("ssh is gone", isGone.raise), ("the screen locks", { screen.show(ScreenLockTests.locked) }),
            ("the key changes", { try a.write(self.deploy, self.sshFixture("ed25519")) }),
        ]
        for (what, end) in ends {
            try a.engine.unlockGroup("prod", password: password)
            try a.write(deploy, sshFixture("passphrase"))
            let request = AskingTests.Running { try self.sign(a, withdrawn: { isGone.isRaised }) }
            XCTAssertTrue(eventually { window.isShowing }, what)
            XCTAssertEqual(window.questions.last?.proof, .passphrase)
            try end()
            XCTAssertNil(try request.value(), what)
            XCTAssertFalse(window.isShowing, what)
            isGone.lower()
            screen.show(ScreenLockTests.open)
            time.advance(Asking.cooldown + 1)
        }
        XCTAssertEqual(a.engine.status().received, [])
    }

    /// Working out the key from a passphrase is slow, here more than a minute.
    /// ssh first opened the file through its link in ~/.ssh, and the owner chose "Open briefly".
    func testTypingThePassphraseMayTakeLongerThanTheFileIsBrieflyOpen() throws {
        let (a, _, window) = try macWithKey("passphrase") { $0.proof == .passphrase ? nil : .allow(.briefly, .fingerprint) }
        func runOut() {
            time.advance(Access.brief + 1)
            XCTAssertTrue(eventually { a.engine.status().open?.isEmpty != false }, "the file is no longer open")
            usleep(300_000)
            XCTAssertTrue(window.isShowing, "it stays until it's answered")
        }
        func endInTheMenu() { for key in a.engine.status().open ?? [] { a.engine.endAccess(key.id) } }
        let ends: [(String, () throws -> Void)] = [
            ("the menu, right before that time", {
                endInTheMenu()
                self.time.advance(Access.brief + 1)
            }),
            ("the menu after that time, for the file unlocked meanwhile", {
                _ = try a.engine.unlockFile(self.deploy, password: self.password)
                self.time.advance(Access.brief + 1)
                endInTheMenu()
            }),
            ("the file locks", { _ = try a.engine.lockFile(self.deploy) }),
            ("the file locks after that time", {
                runOut()
                _ = try a.engine.lockFile(self.deploy)
            }),
            ("the group locks after that time", {
                runOut()
                _ = try a.engine.lockGroup("prod")
            }),
            ("an answer after that time", {
                runOut()
                window.answer(.passphrase(self.passphrase))
            }),
        ]
        for (what, end) in ends {
            XCTAssertEqual(try a.read(deploy), try sshFixture("passphrase"), what)
            let request = AskingTests.Running { try self.sign(a) }
            XCTAssertTrue(eventually { window.isShowing }, what)
            XCTAssertEqual(window.questions.last?.proof, .passphrase, what)
            try end()
            XCTAssertEqual(try request.value() != nil, what.hasPrefix("an answer"), what)
            XCTAssertFalse(window.isShowing, what)
            time.advance(Asking.cooldown + 1)
        }
        // The next one needs an approval of its own.
        window.answering { _ in .deny }
        XCTAssertNil(try sign(a))
        XCTAssertEqual(window.questions.last?.proof, .fingerprint)
    }

    func testNothingWaitsForAPassphraseThatIsBeingTried() throws {
        let (a, _, window) = try macWithKey { self.given($0) }
        try put(sshFixture("passphrase_slow"), a, mine)
        try put(sshFixture("ed25519"), a, "synced/ssh/other")
        let slow = AskingTests.Running { try self.sign(a) }
        XCTAssertTrue(eventually { window.questions.count == 1 && !window.isShowing })
        XCTAssertEqual(a.engine.agent.identities().count, 2)
        XCTAssertNotNil(try sign(a, old))
        a.engine.lockNow("test")
        XCTAssertFalse(a.engine.isUnlocked)
        XCTAssertNil(try slow.value())
    }

    // MARK: - The keychain

    /// Whoever can read the file can use it with the keychain too. For any other key, Shrug doesn't start ssh-add.
    func testTheKeychainIsOnlyForKeysThatEveryProgramCanRead() throws {
        let (a, _, window) = try macWithKey("passphrase")
        try mount(a, deploy, "another")
        let tried = try standIn(a, "echo ran; exec /usr/bin/ssh-add -q '\(a.paths.mount.path)/\(deploy)'")
        let file = try a.lookup(deploy)
        for choice in [AccessChoice.once, .terminal] {
            window.answering { question in
                guard question.proof == .passphrase else { return .allow(choice, .fingerprint) }
                XCTAssertNil(a.engine.access.key(self.deploy, for: nil, use: .read), "nobody else can read it meanwhile")
                return .passphrase(self.passphrase)
            }
            XCTAssertNotNil(try sign(a))
            window.answering { _ in .deny }
            XCTAssertTrue(isRefused(a.fs.read(file, offset: 0, count: 100, a.ctx)))
            _ = try a.engine.lockFile(deploy)
            time.advance(Asking.cooldown + 1)
        }
        window.answering { $0.proof == .passphrase ? .deny : .allow(.briefly, .fingerprint) }
        XCTAssertEqual(try a.read(deploy), try sshFixture("passphrase"))
        XCTAssertNil(try sign(a))
        XCTAssertEqual(try tried(), [])

        // That it wasn't tried doesn't mean that the keychain has none.
        time.advance(Access.brief + 1)
        window.answering { _ in .deny }
        for (times, open) in [(1, { _ = try a.engine.unlockFile(self.deploy, password: self.password) }),
                              (2, { try a.engine.unlockGroup("prod", password: self.password) })] {
            try open()
            let asked = window.questions.count
            XCTAssertNotNil(try sign(a))
            XCTAssertEqual(try tried().count, times)
            XCTAssertEqual(window.questions.count, asked)
        }
    }

    /// Only a file that ssh-add can read without a passphrase: no test may use the real keychain.
    func testSSHAddOpensTheKeyWithoutAskingTheOwner() throws {
        let (a, _, window) = try macWithKey { self.given($0) }
        try put(sshFixture("passphrase"), a, mine)
        try mount(a, mine, "another")
        for _ in 0..<2 { XCTAssertNotNil(try sign(a)) }
        XCTAssertEqual(window.questions.count, 0)

        // Another key than the file in Shrug has.
        try mount(a, mine, "ed25519")
        XCTAssertNotNil(try sign(a))
        XCTAssertEqual(window.questions.map(\.proof), [.passphrase])
    }

    func testAKeyIsAlsoLookedForAtItsLinks() throws {
        let (a, _, window) = try macWithKey()
        _ = try a.engine.use("work")
        try a.putHome(".ssh/id", String(decoding: sshFixture("passphrase"), as: UTF8.self))
        _ = try a.engine.add(path: a.home(".ssh/id").path, target: nil, cls: nil)
        a.engine.mounted = true
        let tried = try standIn(a, "echo \"$@\"; echo \"$SSH_ASKPASS_REQUIRE\" $(/usr/bin/tty)")
        XCTAssertNil(try sign(a))
        let places = [a.paths.mount.path + "/default/" + mine, a.home(".ssh/id").path]
        XCTAssertEqual(try tried(), places.flatMap { ["-q -k --apple-use-keychain \($0)", "never not a tty"] })
        XCTAssertEqual(window.questions.map(\.proof), [.passphrase])

        // The keychain had nothing, so it isn't tried again right away. The owner may save it later.
        time.advance(Asking.cooldown + 1)
        XCTAssertNil(try sign(a))
        XCTAssertEqual(try tried().count, 4)
        time.advance(Passphrases.keychainPause)
        XCTAssertNil(try sign(a))
        XCTAssertEqual(try tried().count, 8)
        // A link that was removed isn't a place any more.
        try FileManager.default.removeItem(at: a.home(".ssh/id"))
        a.engine.lockNow("test")
        try a.engine.unlock(password: password)
        time.advance(Asking.cooldown + 1)
        XCTAssertNil(try sign(a))
        XCTAssertEqual(try tried().count, 10)
        XCTAssertEqual(window.questions.count, 4)
    }

    func testOnlyTheProgramThatShrugStartedCanHandOverTheKey() throws {
        let (a, _, window) = try macWithKey("passphrase", given)
        try mount(a, deploy, "another")
        // As its child, which is another process, and as itself. The owner is only asked if the keychain didn't do.
        let add = "/usr/bin/ssh-add -q '\(a.paths.mount.path)/\(deploy)'"
        for (script, asked) in [("\(add); true", 1), ("exec \(add)", 0)] {
            _ = try standIn(a, script)
            _ = try a.engine.lockGroup("prod")
            try a.engine.unlockGroup("prod", password: password)
            let before = window.questions.count
            XCTAssertNotNil(try sign(a))
            XCTAssertEqual(window.questions.count, before + asked, script)
        }
    }

    func testSSHAddThatHangsIsStopped() throws {
        let (a, _, window) = try macWithKey("passphrase", given)
        a.engine.mounted = true
        try a.engine.unlockGroup("prod", password: password)
        let tried = try standIn(a, "echo $$; exec /bin/sleep 600")
        func isStopped() -> Bool { eventually { (try? tried().last).flatMap { pid_t($0) }.map { kill($0, 0) != 0 } == true } }
        a.engine.agent.keychain.timeout = 0.5
        XCTAssertNotNil(try sign(a))
        XCTAssertEqual(window.questions.map(\.proof), [.passphrase])
        XCTAssertTrue(isStopped())

        // Locked in the middle: nobody is asked about anything.
        a.engine.agent.keychain.timeout = 600
        let unlockFile = { _ = try a.engine.unlockFile(self.deploy, password: self.password) }
        let unlockGroup = { try a.engine.unlockGroup("prod", password: self.password) }
        for (what, unlock, lock) in [("the file", unlockFile, { _ = try a.engine.lockFile(self.deploy) }),
                                     ("the file, in the menu", unlockFile, { a.engine.status().open?.forEach { a.engine.endAccess($0.id) } }),
                                     ("the group", unlockGroup, { _ = try a.engine.lockGroup("prod") }),
                                     ("Shrug", unlockGroup, { a.engine.lockNow("test") })] {
            _ = try a.engine.lockGroup("prod")
            try unlock()
            let (before, asked) = (try tried().count, window.questions.count)
            let request = AskingTests.Running { try self.sign(a) }
            XCTAssertTrue(eventually { (try? tried().count) == before + 1 })
            try lock()
            XCTAssertNil(try request.value(), what)
            XCTAssertTrue(isStopped(), what)
            XCTAssertEqual(window.questions.count, asked, what)
        }
    }

    /// A folder at ~/Shrug with a file that needs no passphrase, where the real one shows Shrug's.
    private func mount(_ m: Mac, _ path: String, _ key: String) throws {
        let file = m.paths.mount.appendingPathComponent(GroupPath.shown(path))
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try sshFixture(key).write(to: file)
        chmod(file.path, 0o600)
        m.engine.mounted = true
    }

    /// Runs a script where Shrug runs ssh-add. Returns the lines it has written so far.
    private func standIn(_ m: Mac, _ script: String) throws -> () throws -> [String] {
        let tool = root.appendingPathComponent("tool-\(UUID().uuidString)"), output = tool.appendingPathExtension("out")
        FileManager.default.createFile(atPath: output.path, contents: nil)
        try Data("#!/bin/sh\nexec >>'\(output.path)'\n\(script)\n".utf8).write(to: tool)
        chmod(tool.path, 0o700)
        m.engine.agent.keychain.tool = tool.path
        return { try String(contentsOf: output, encoding: .utf8).split(separator: "\n").map(String.init) }
    }
}

/// Raised on one thread, and looked at on another.
private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var raised = false
    var isRaised: Bool { lock.withLock { raised } }
    func raise() { lock.withLock { raised = true } }
    func lower() { lock.withLock { raised = false } }
}

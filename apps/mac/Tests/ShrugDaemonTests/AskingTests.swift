import LocalAuthentication
import XCTest
@testable import ShrugCore
@testable import ShrugDaemon
import ShrugNFS

/// What the owner is asked when a program wants a file of a locked group, and what each answer opens.
final class AskingTests: ShrugTestCase {
    let token = "prod/synced/token"
    let sign = AccessUse.sign(user: "deploy", server: "SHA256:abc", forwarded: false)

    /// A Mac with two files in prod, which is locked, and a window. Every terminal is still open.
    func lockedProd(_ decide: @escaping (AccessQuestion) -> AccessAnswer? = { _ in nil }) throws -> (Mac, FakeTouchID, FakePrompter) {
        let (a, touch) = try macWithProd()
        try a.write(token, Data("another secret".utf8))
        a.sync()
        _ = try a.engine.lockGroup("prod")
        let window = FakePrompter(decide)
        a.engine.prompter = window
        a.engine.access.isRunning = { _, _ in true }
        return (a, touch, window)
    }

    /// kubectl running `shrug get` in a terminal tab, or without one.
    func kubectl(tab: Int32? = 3) -> Caller {
        func program(_ pid: pid_t, _ path: String) -> Caller.Program { .init(pid: pid, started: UInt64(pid), path: path) }
        return Caller(pid: 90, version: 1, chain: [
            program(90, "/usr/local/bin/shrug"), program(80, "/opt/homebrew/bin/kubectl"),
            program(70, tab == nil ? "/Applications/Code.app/Contents/MacOS/Code" : "/System/Applications/Utilities/Terminal.app/Terminal"),
        ], terminal: tab.map { .init(device: $0, leader: 60, leaderStarted: 60, name: "ttys00\($0)") }, signer: .none)
    }

    func ask(_ m: Mac, _ path: String, _ caller: Caller, use: AccessUse = .read,
             withdrawn: @escaping () -> Bool = { false }) throws -> Approval {
        try m.engine.asking.secret(path, for: caller, shownAs: "kubectl", use: use, withdrawn: withdrawn)
    }

    /// Runs `body` on a thread of its own, as each request does.
    final class Running<T>: @unchecked Sendable {
        private let done = DispatchSemaphore(value: 0)
        private var result: Result<T, Error>?

        init(_ body: @escaping () throws -> T) {
            Thread { [self] in
                result = Result(catching: body)
                done.signal()
            }.start()
        }

        /// Its outcome, once.
        func value() throws -> T {
            guard done.wait(timeout: .now() + 10) == .success else { throw ShrugError("still waiting") }
            return try result!.get()
        }
    }

    func assertRefused<T>(_ message: String, _ body: @autoclosure () throws -> T, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try body(), file: file, line: line) { XCTAssertEqual("\($0)", message, file: file, line: line) }
    }

    func isLocked(_ m: Mac) -> Bool { m.engine.status().open == [] && groups(m) == [GroupInfo(name: "prod", unlocked: false)] }

    // MARK: - Through ~/Shrug

    func testAProgramThatOpensAFileIsOfferedThreeWaysAndTheNarrowestComesFirst() throws {
        let (a, touch, window) = try lockedProd { _ in .allow(.briefly, .fingerprint) }
        let id = try a.lookup(config)
        let before = try a.fs.getattr(id).get().mtime
        XCTAssertEqual(try a.text(config), "prod cluster")

        let question = try XCTUnwrap(window.questions.first)
        XCTAssertEqual(question.headline, "A program wants to read a file in a locked group")
        XCTAssertEqual(question.details, [
            "File: \(home(a))/\(config)", "Group: prod (locked)",
            "The program is opening the file through ~/Shrug, so Shrug can't tell which program it is.",
        ])
        XCTAssertEqual(question.options.map(\.title), ["Open briefly", "Unlock file", "Unlock prod"])
        XCTAssertEqual(question.options.map(\.explanation), [
            "Any program can read the file for 5 seconds. Then it locks again.",
            "Any program can read the file until you lock it or Shrug locks. Changing it means unlocking the whole group.",
            "Any program can read and change every file in prod until you lock the group or Shrug locks.",
        ])
        XCTAssertEqual(question.selected, .briefly)
        XCTAssertFalse(question.passwordOnly)
        XCTAssertEqual(touch.prompts, ["open \(home(a))/\(config) to every program for 5 seconds because a program wants to read it"])
        XCTAssertFalse(window.isShowing)

        // For those seconds, that file, and it is noted.
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(window.questions.count, 1)
        let status = a.engine.status()
        XCTAssertEqual(status.lastEvent, "Opened \(config) to every program for 5 seconds")
        XCTAssertEqual(status.open?.map(\.openTo), ["every program, for a few seconds"])
        XCTAssertEqual(status.received?.map { "\($0.program) \($0.how.rawValue) \($0.path)" }, ["a program, through ~/Shrug briefly \(config)"])
        time.advance(6)
        a.engine.access.expire()
        XCTAssertNotEqual(try a.fs.getattr(id).get().mtime, before, "macOS reads it again")
        XCTAssertTrue(isLocked(a))

        // Without a window, the narrowest is what the fingerprint is for.
        a.engine.prompter = nil
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(touch.prompts.count, 2)
        XCTAssertEqual(touch.prompts[1], touch.prompts[0])
        XCTAssertEqual(a.engine.status().received?.map(\.count), [2])
        a.engine.lockNow("test")
        XCTAssertNil(a.engine.status().received)
        try a.engine.unlock(password: nil)
        XCTAssertEqual(a.engine.status().received, [])
    }

    func testUnlockingTheFileOrTheGroupLastsUntilItsLocked() throws {
        let (a, touch, window) = try lockedProd { _ in .allow(.file, .fingerprint) }
        for _ in 0..<2 { XCTAssertEqual(try a.text(config), "prod cluster") }
        time.advance(60)
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(touch.prompts, ["unlock \(home(a))/\(config) for every program because a program wants to read it"])
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: false)])

        window.answering { _ in .allow(.group, .fingerprint) }
        XCTAssertEqual(try a.text(token), "another secret")
        XCTAssertEqual(touch.prompts.last, "unlock prod because a program wants to read \(home(a))/\(token)")
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: true)])
        try a.write(config, Data("edited".utf8))
        XCTAssertEqual(window.questions.count, 2)
        XCTAssertEqual(a.engine.status().received, [], "what is open to every program isn't noted")
    }

    func testPreviewsNeverAsk() throws {
        let (a, _, window) = try lockedProd { _ in .deny }
        let id = try a.lookup(config)
        // A search that hung may still run while the next one is set up.
        let lock = NSLock()
        var programs: (String) -> [String] = { _ in [] }
        a.engine.holders = { path in lock.withLock { programs }(path) }
        func read(_ found: @escaping (String) -> [String]) -> Int {
            lock.withLock { programs = found }
            time.advance(11) // past what Shrug remembers, and past a refusal
            let before = window.questions.count
            XCTAssertTrue(isRefused(a.fs.read(id, offset: 0, count: 100, a.ctx)))
            return window.questions.count - before
        }
        XCTAssertEqual(read { _ in ["QuickLookUIService"] }, 0)
        XCTAssertEqual(read { _ in ["kubectl", "Finder"] }, 0)
        XCTAssertEqual(read { _ in ["kubectl"] }, 1)
        XCTAssertEqual(read { _ in [] }, 1)

        // The search hangs: the read doesn't, and neither do those after it.
        let gate = DispatchSemaphore(value: 0)
        a.engine.holdersTimeout = 0.05
        for _ in 0..<2 { XCTAssertEqual(read { _ in gate.wait(); return [] }, 0) }
        gate.signal()
        a.engine.holdersTimeout = 5
        XCTAssertEqual(read { path in path.hasSuffix("/Shrug/\(self.config)") ? [] : ["Finder"] }, 1)
    }

    /// Only a search that says it's a preview keeps a file from being downloaded, where nothing is locked.
    func testAnOpenFileIsReadAlsoWhenShrugCantTellInTimeWhoReadsIt() throws {
        let (a, _, window) = try lockedProd()
        try a.engine.unlockGroup("prod", password: nil)
        let files = ["remote/far", "prod/remote/far"]
        for file in files { try a.write(file, Data("far away".utf8)) }
        a.sync()
        let gate = DispatchSemaphore(value: 0)
        defer { gate.signal() }
        a.engine.holdersTimeout = 0.05
        a.engine.holders = { _ in gate.wait(); return [] }
        for file in files { XCTAssertEqual(try a.text(file), "far away") }

        // One file of a locked group, opened by itself.
        _ = try a.engine.lockGroup("prod")
        _ = try a.engine.unlockFile("prod/remote/far", password: nil)
        XCTAssertTrue(isRefused(a.fs.read(try a.lookup("prod/remote/far"), offset: 0, count: 100, a.ctx)))
        XCTAssertEqual(window.questions.count, 0)
    }

    // MARK: - A program that asks Shrug itself

    func testAProgramThatAsksShrugIsNamedAndOfferedWhatCanBeKeptToIt() throws {
        let (a, touch, window) = try lockedProd()
        func question(_ caller: Caller, _ use: AccessUse = .read) throws -> AccessQuestion {
            time.advance(4)
            window.answering { _ in .deny }
            assertRefused("The request was not allowed", try ask(a, config, caller, use: use))
            return try XCTUnwrap(window.questions.last)
        }
        let inTab = try question(kubectl())
        XCTAssertEqual(inTab.headline, "kubectl wants to read a file in a locked group")
        XCTAssertEqual(inTab.details, [
            "File: \(home(a))/\(config)", "Group: prod (locked)",
            "Asked by: shrug, started by kubectl, started by Terminal, in Terminal (ttys003)", "Program: /usr/local/bin/shrug (not signed)",
        ])
        XCTAssertEqual(inTab.options.prefix(2).map { "\($0.title): \($0.explanation)" }, [
            "Once: Only kubectl, this one time.",
            "This terminal: Programs in Terminal (ttys003) can read the file until that terminal closes, you lock the file, or Shrug locks.",
        ])
        XCTAssertEqual(inTab.options.map(\.choice), [.once, .terminal, .file, .group])
        XCTAssertEqual(inTab.selected, .once)
        XCTAssertEqual(a.engine.status().lastEvent, "\(config) stayed locked: kubectl asked for it")
        XCTAssertEqual(try question(kubectl(tab: nil)).options.map(\.choice), [.once, .file, .group])

        let exposed = " While the command runs, your other programs can also read the secret from the command's environment variables."
        XCTAssertEqual(try question(kubectl(), .run).options.prefix(2).map(\.explanation), [
            "Only this command, this one time." + exposed, inTab.options[1].explanation + exposed,
        ])

        let login = try question(kubectl(), sign)
        XCTAssertEqual(login.headline, "kubectl wants to sign in as deploy with an SSH key")
        XCTAssertEqual(login.details.prefix(3), ["Key: \(home(a))/\(config)", "Group: prod (locked)", "Server key: SHA256:abc"])
        XCTAssertEqual(login.options.prefix(2).map(\.explanation), [
            "Only kubectl, for this one signature. The key stays in Shrug.",
            "Programs in Terminal (ttys003) can sign with this key until that terminal closes, you lock the key, or Shrug locks. "
                + "The key stays in Shrug.",
        ])
        XCTAssertEqual(try question(kubectl(), .sign(user: "deploy", server: nil, forwarded: false)).details[2], "Server: unknown")
        let forwarded = try question(kubectl(), .sign(user: nil, server: nil, forwarded: true))
        XCTAssertEqual(forwarded.headline, "kubectl wants to sign data with an SSH key")
        XCTAssertFalse(forwarded.details.contains { $0.hasPrefix("Server") }, "it isn't a login")
        XCTAssertEqual(forwarded.options.map(\.choice), [.once])
        XCTAssertEqual(forwarded.details.last, "The request comes through a server you're signed in to (agent forwarding), "
            + "so Once is the only choice.")
        // An answer that wasn't offered opens nothing.
        time.advance(4)
        window.answering { _ in .allow(.group, .fingerprint) }
        assertRefused("The request was not allowed", try ask(a, config, kubectl(), use: .sign(user: nil, server: nil, forwarded: true)))
        XCTAssertEqual(touch.prompts, [])

        // The fingerprint dialog says what was chosen.
        func chose(_ choice: AccessChoice, _ use: AccessUse = .read) throws -> [String?] {
            window.answering { _ in .allow(choice, .fingerprint) }
            time.advance(4)
            _ = try ask(a, config, kubectl(), use: use)
            defer { _ = try? a.engine.lockGroup("prod") }
            return [touch.prompts.last, a.engine.status().lastEvent]
        }
        let path = "\(home(a))/\(config)"
        XCTAssertEqual(try chose(.once), ["let kubectl read \(path) once", "Let kubectl read \(config) once"])
        XCTAssertEqual(try chose(.once, sign), ["let kubectl sign once with the SSH key \(path)", "Let kubectl sign once with \(config)"])
        XCTAssertEqual(try chose(.terminal), ["let programs in Terminal (ttys003) read \(path)",
                                              "Let programs in Terminal (ttys003) read \(config)"])
        XCTAssertEqual(try chose(.terminal, sign), ["let programs in Terminal (ttys003) sign with the SSH key \(path)",
                                                    "Let programs in Terminal (ttys003) sign with \(config)"])
        XCTAssertEqual(try chose(.file), ["unlock \(path) for every program because kubectl asked for it",
                                          "Unlocked \(config) for every program"])
        XCTAssertEqual(try chose(.group), ["unlock prod because kubectl asked for \(path)", "Unlocked prod"])
    }

    func testOnceIsForOneRequestAndLeavesEverythingLocked() throws {
        let (a, _, window) = try lockedProd { _ in .allow(.once, .fingerprint) }
        guard case .file(let key?) = try ask(a, config, kubectl()).permit else { return XCTFail("no key") }
        XCTAssertEqual(try a.store.open(config, key: key).read(offset: 0, count: 100), Data("prod cluster".utf8))
        XCTAssertTrue(isLocked(a))
        _ = try ask(a, config, kubectl())
        XCTAssertEqual(window.questions.count, 2)
    }

    func testATerminalsApprovalIsForThatTerminalAndEndsWithIt() throws {
        let (a, touch, window) = try lockedProd { _ in .allow(.terminal, .fingerprint) }
        _ = try ask(a, config, kubectl(), use: sign)
        _ = try ask(a, config, kubectl(), use: sign)
        XCTAssertEqual(window.questions.count, 1)
        XCTAssertEqual(a.engine.status().open?.map(\.openTo), ["Terminal (ttys003), signing only"])

        window.answering { _ in .deny }
        XCTAssertThrowsError(try ask(a, config, kubectl()), "signing isn't reading")
        XCTAssertThrowsError(try ask(a, config, kubectl(tab: 4), use: sign), "another terminal")
        XCTAssertTrue(isRefused(a.fs.read(try a.lookup(config), offset: 0, count: 100, a.ctx)), "nor any program")
        XCTAssertEqual(window.questions.count, 4)
        a.engine.access.isRunning = { _, _ in false }
        XCTAssertThrowsError(try ask(a, config, kubectl(), use: sign), "the terminal closed")
        XCTAssertEqual(window.questions.count, 5)
        XCTAssertEqual(touch.prompts.count, 1)
    }

    func testOneFingerprintUnlocksShrugAndTheFileAProgramNamed() throws {
        let (a, touch, window) = try lockedProd { _ in .allow(.once, .fingerprint) }
        a.engine.lockNow("test")
        guard case .file(_?) = try ask(a, config, kubectl()).permit else { return XCTFail("no key") }
        XCTAssertEqual(window.questions.last?.details.last, "Shrug is locked. Allowing this also unlocks Shrug, "
            + "which opens the default group to every program.")
        XCTAssertEqual(touch.prompts, ["unlock Shrug and let kubectl read \(home(a))/\(config) once"])
        XCTAssertTrue(a.engine.isUnlocked)
        XCTAssertTrue(isLocked(a))

        a.engine.lockNow("test")
        window.answering { _ in .allow(.group, .fingerprint) }
        assertRefused("There is no file at \(home(a))/prod/synced/nope", try ask(a, "prod/synced/nope", kubectl()))
        XCTAssertTrue(isLocked(a))
        assertRefused("There is no file at \(home(a))/prod/synced/nope", try ask(a, "prod/synced/nope", kubectl()))
        XCTAssertEqual(window.questions.count, 2, "unlocked, that's known without asking")

        // A file of the default group: Shrug itself is all there is to unlock.
        try a.write("synced/plain", Data("in default".utf8))
        a.engine.lockNow("test")
        guard case .group = try ask(a, "synced/plain", kubectl()).permit else { return XCTFail("open") }
        XCTAssertEqual(touch.prompts.last, "unlock Shrug because kubectl asked for \(home(a))/default/synced/plain")
        XCTAssertEqual(window.questions.count, 2)
    }

    // MARK: - No

    func testNoIsForThatAskerAndThatFile() throws {
        let (a, _, window) = try lockedProd { _ in .deny }
        let id = try a.lookup(config)
        for _ in 0..<3 { XCTAssertTrue(isRefused(a.fs.read(id, offset: 0, count: 100, a.ctx))) }
        XCTAssertEqual(window.questions.count, 1, "macOS tries a refused read again right away")
        XCTAssertEqual(a.engine.status().lastEvent, "\(config) stayed locked: a program tried to read it")

        assertRefused("The request was not allowed", try ask(a, config, kubectl()))
        assertRefused("This was refused a moment ago. Try again in a few seconds.", try ask(a, config, kubectl()))
        XCTAssertEqual(window.questions.count, 2)
        window.answering { _ in .allow(.once, .fingerprint) }
        _ = try ask(a, config, kubectl(tab: 4))
        window.answering { _ in .allow(.briefly, .fingerprint) }
        XCTAssertEqual(try a.text(token), "another secret")
        XCTAssertEqual(window.questions.count, 4)
        time.advance(4)
        XCTAssertEqual(try a.text(config), "prod cluster")
    }

    // MARK: - Many at once

    func testQuestionsComeOneAtATimeAndAnAnswerLetsEveryoneThroughItCovers() throws {
        let (a, touch, window) = try lockedProd()
        for choice in [AccessChoice.group, .briefly] {
            window.answering { _ in nil }
            let shown = window.questions.count
            let counts = window.waitingCounts.count
            // Three reads of one file, and another file.
            let first = Running { try a.text(self.config) }
            XCTAssertTrue(eventually { window.isShowing })
            let same = (0..<2).map { _ in Running { try a.text(self.config) } }
            let other = Running { try a.text(self.token) }
            XCTAssertTrue(eventually { window.waitingCounts.count > counts })
            XCTAssertEqual(window.waitingCounts.last, 1, "the same file again isn't another question")
            XCTAssertEqual(window.questions.count, shown + 1)

            window.answering { _ in .allow(.file, .fingerprint) }
            window.answer(.allow(choice, .fingerprint))
            for reader in [first] + same { XCTAssertEqual(try reader.value(), "prod cluster") }
            XCTAssertEqual(try other.value(), "another secret")
            XCTAssertEqual(window.questions.count, shown + (choice == .group ? 1 : 2), "prod covers the other file too")
            _ = try a.engine.lockGroup("prod")
            time.advance(4)
        }
        XCTAssertEqual(touch.prompts.count, 3)
    }

    func testRequestsFromOneTerminalShareAQuestionButNotOnce() throws {
        let (a, _, window) = try lockedProd()
        for choice in [AccessChoice.terminal, .once] {
            window.answering { _ in nil }
            let shown = window.questions.count
            let first = Running { try self.ask(a, self.config, self.kubectl()) }
            XCTAssertTrue(eventually { window.isShowing })
            let second = Running { try self.ask(a, self.config, self.kubectl()) }
            usleep(30_000) // it has joined by now; if not, it's asked for all the same
            window.answering { _ in choice == .once ? .deny : .allow(choice, .fingerprint) }
            window.answer(.allow(choice, .fingerprint))
            XCTAssertNoThrow(try first.value())
            if choice == .terminal {
                XCTAssertNoThrow(try second.value())
                XCTAssertEqual(window.questions.count, shown + 1)
            } else {
                assertRefused("The request was not allowed", try second.value())
                XCTAssertEqual(window.questions.count, shown + 2, "the second is asked about on its own")
            }
            _ = try a.engine.lockGroup("prod")
        }
    }

    func testAnAnswerThatComesLateIsNotTakenForTheNextQuestion() throws {
        let (a, touch, _) = try lockedProd()
        let window = LatePrompter()
        a.engine.prompter = window
        var gone = false
        let state = NSLock()
        let first = Running { try self.ask(a, self.config, self.kubectl()) { state.withLock { gone } } }
        XCTAssertTrue(eventually { window.answers.count == 1 })
        let second = Running { try self.ask(a, self.token, self.kubectl(tab: 4)) }

        // The program stopped waiting: its question goes, and the next one shows.
        state.withLock { gone = true }
        XCTAssertThrowsError(try first.value())
        XCTAssertTrue(eventually { window.answers.count == 2 })
        let answers = window.answers
        answers.first?(.allow(.group, .fingerprint))
        usleep(50_000) // long enough for a wrongly taken answer to be acted on
        answers.last?(.deny)
        answers.last?(.allow(.group, .fingerprint))
        assertRefused("The request was not allowed", try second.value())
        XCTAssertEqual(touch.prompts, [])
        XCTAssertTrue(isLocked(a))
    }

    /// Keeps the way to answer every question, also after it closed.
    final class LatePrompter: AccessPrompter, @unchecked Sendable {
        private let lock = NSLock()
        private var kept: [(AccessAnswer) -> Void] = []
        var answers: [(AccessAnswer) -> Void] { lock.withLock { kept } }
        func show(_ question: AccessQuestion, answer: @escaping (AccessAnswer) -> Void) { lock.withLock { kept.append(answer) } }
        func waiting(_ count: Int) {}
        func close() {}
    }

    /// macOS gives up on a read after a while: one whose turn comes too late is refused, not asked
    /// about when nobody waits for it any more.
    func testAReadThatWaitsTooLongForItsTurnIsRefused() throws {
        let (a, _, window) = try lockedProd()
        a.engine.asking.ordinaryTime = 0.1
        a.engine.asking.leastTime = 0.05
        let first = Running { try self.ask(a, self.token, self.kubectl()) }
        XCTAssertTrue(eventually { window.isShowing })
        XCTAssertTrue(isRefused(a.fs.read(try a.lookup(config), offset: 0, count: 100, a.ctx)))
        XCTAssertFalse(a.engine.asking.change("change", config, group: "prod"))
        XCTAssertEqual(window.questions.count, 1)
        window.answer(.deny)
        XCTAssertThrowsError(try first.value())

        // Nor does a question stay after the read is over. (Shown however slow this Mac is.)
        a.engine.asking.leastTime = -60
        XCTAssertTrue(isRefused(a.fs.read(try a.lookup(config), offset: 0, count: 100, a.ctx)))
        XCTAssertEqual(window.questions.count, 2, "its turn came at once: that nobody was served before isn't a refusal")
        XCTAssertFalse(window.isShowing)
        a.engine.asking.directTime = 0.1
        assertRefused("Nobody answered in time", try ask(a, config, kubectl()))
    }

    func testOnlySoManyRequestsWait() throws {
        let (a, _, window) = try lockedProd()
        let shown = Running { try self.ask(a, self.config, self.kubectl(tab: 1)) }
        XCTAssertTrue(eventually { window.isShowing })
        let waiting = [shown] + (2...8).map { tab in Running { try self.ask(a, self.config, self.kubectl(tab: Int32(tab))) } }
        XCTAssertTrue(eventually { window.waitingCounts.last == 7 })
        assertRefused("Too many requests are waiting for an answer. Try again in a moment.", try ask(a, config, kubectl(tab: 9)))
        a.engine.lockNow("test")
        for request in waiting { assertRefused("Shrug locked before the request was answered", try request.value()) }
    }

    /// macOS has 64 threads for ~/Shrug and the rest of Shrug together.
    func testProgramsThatWaitForTheFolderLeaveThreadsForTheRest() throws {
        let (a, touch, _) = try lockedProd()
        // The dialog for the password stays up too: nobody answers anything.
        touch.answering { throw TouchIDError.usePassword("no fingerprint in reach") }
        a.engine.askPassword = { _, _, _, _ in }
        a.engine.asking.ordinaryTime = 60
        let change = { a.engine.asking.change("change", self.config, group: "prod") }
        let read = { a.engine.asking.read(self.config) != nil }
        let unlock = { a.engine.asking.unlockShrug("open", self.config) }
        for asks in [[change, read], [unlock]] { // first with Shrug unlocked, then locked
            let lock = NSLock()
            var refused = 0
            let waiting = (0..<Asking.maxThroughFolder + 8).map { i in
                Running { if !asks[i % asks.count]() { lock.withLock { refused += 1 } } }
            }
            XCTAssertTrue(eventually { lock.withLock { refused } == 8 })
            a.engine.lockNow("test")
            for request in waiting { try request.value() }
            XCTAssertEqual(refused, waiting.count)
        }
    }

    // MARK: - Locking meanwhile

    func testLockingEndsTheQuestionAndEveryoneWhoWaits() throws {
        let (a, touch, window) = try lockedProd()
        let id = try a.lookup(config)
        let reads = (0..<2).map { _ in Running { self.isRefused(a.fs.read(id, offset: 0, count: 100, a.ctx)) } }
        XCTAssertTrue(eventually { window.isShowing })
        let direct = Running { try self.ask(a, self.token, self.kubectl()) }
        XCTAssertTrue(eventually { window.waitingCounts.last == 1 })
        a.engine.lockNow("test")
        for read in reads { XCTAssertTrue(try read.value()) }
        assertRefused("Shrug locked before the request was answered", try direct.value())
        XCTAssertFalse(window.isShowing)
        XCTAssertFalse(a.engine.isUnlocked)
        XCTAssertEqual(window.questions.count, 1)

        // A finger just before the lock, or after it on a dialog that is still up, is for nothing.
        window.answering { _ in .allow(.group, .fingerprint) }
        touch.answering { a.engine.lockNow("test") }
        try a.engine.unlock(password: password)
        XCTAssertTrue(isRefused(a.fs.read(try a.lookup(config), offset: 0, count: 100, a.ctx)))
        XCTAssertFalse(a.engine.isUnlocked)

        // The dialog itself closes too. (Nobody signals the gate.)
        touch.answering { XCTFail("answered") }
        touch.holding(DispatchSemaphore(value: 0))
        try a.engine.unlock(password: password)
        let again = try a.lookup(config)
        let read = Running { self.isRefused(a.fs.read(again, offset: 0, count: 100, a.ctx)) }
        XCTAssertTrue(eventually { touch.prompts.count == 2 })
        a.engine.lockNow("test")
        XCTAssertTrue(try read.value())
        XCTAssertFalse(a.engine.isUnlocked)
    }

    /// A change, and Shrug itself, have no window of their own: only the fingerprint dialog.
    func testLockingEndsAQuestionAboutAChangeOrShrugItself() throws {
        let (a, touch, _) = try lockedProd()
        let gate = DispatchSemaphore(value: 0) // nobody signals it
        let change = { a.engine.asking.change("change", self.config, group: "prod") }
        let unlock = { a.engine.asking.unlockShrug("open", self.config) }
        for ask in [change, unlock] {
            // The dialog closes, also when Shrug was locked already.
            touch.answering { XCTFail("the dialog stayed up") }
            touch.holding(gate)
            let shown = touch.prompts.count
            let asked = Running(ask)
            XCTAssertTrue(eventually { touch.prompts.count == shown + 1 })
            a.engine.lockNow("test")
            XCTAssertFalse(try asked.value())
            XCTAssertFalse(a.engine.isUnlocked)
            XCTAssertEqual(a.engine.lastEventText, "Locked: test", "that is what happened last")

            // A finger on it that comes just after the lock is for nothing.
            if ask() { XCTFail("asked about again right away") }
            XCTAssertEqual(touch.prompts.count, shown + 1)
        }
        time.advance(4)
        let done = DispatchSemaphore(value: 0)
        done.signal()
        touch.holding(done)
        touch.answering { a.engine.lockNow("test") }
        XCTAssertFalse(unlock())
        XCTAssertFalse(a.engine.isUnlocked)
        try a.engine.unlock(password: password)
        done.signal()
        XCTAssertFalse(change())
        XCTAssertFalse(a.engine.isUnlocked)

        // Nor does one show for a program that was still waiting for its turn.
        try a.engine.unlock(password: password)
        let shown = touch.prompts.count
        time.whenRead { a.engine.lockNow("test") }
        XCTAssertFalse(change())
        XCTAssertEqual(touch.prompts.count, shown)
    }

    func testLockingEndsTheQuestionForTheShrugPassword() throws {
        let (a, touch, _) = try lockedProd()
        touch.answering { throw TouchIDError.usePassword("you chose the Shrug password") }
        let lock = NSLock()
        var dialog: (isOver: () -> Bool, answer: (String?) throws -> Void)?
        a.engine.askPassword = { _, _, isOver, answer in lock.withLock { dialog = (isOver, answer) } }
        for ask in [{ a.engine.asking.change("change", self.config, group: "prod") },
                    { a.engine.asking.unlockShrug("open", self.config) }] {
            lock.withLock { dialog = nil }
            let asked = Running(ask)
            XCTAssertTrue(eventually { lock.withLock { dialog != nil } })
            let shown = try XCTUnwrap(lock.withLock { dialog })
            XCTAssertFalse(shown.isOver())
            a.engine.lockNow("test")
            XCTAssertFalse(try asked.value())
            XCTAssertTrue(shown.isOver(), "the dialog closes")
            assertRefused("Shrug locked before the request was answered", try shown.answer(password))
            XCTAssertFalse(a.engine.isUnlocked)
        }
        try a.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: true)], "by hand it opens as always")
    }

    /// An approval says itself whether it still stands: a lock right after it counts too.
    func testAnApprovalEndsWithTheLockThatFollowsIt() throws {
        let (a, _, window) = try lockedProd()
        try a.write("synced/plain", Data("in default".utf8))
        func relock() throws {
            a.engine.lockNow("test")
            try a.engine.unlock(password: password)
        }
        for choice in [AccessChoice.once, .terminal, .file, .group] {
            for lock in [{ _ = try a.engine.lockGroup("prod") }, { _ = try a.engine.lockFile(self.config) }, relock] {
                window.answering { _ in .allow(choice, .fingerprint) }
                let approval = try ask(a, config, kubectl())
                XCTAssertTrue(approval.stands())
                try lock()
                XCTAssertFalse(approval.stands(), "\(choice)")
            }
        }
        let approval = try ask(a, "synced/plain", kubectl())
        _ = try a.engine.lockGroup("prod")
        XCTAssertTrue(approval.stands(), "nothing to do with it")
        try relock()
        XCTAssertFalse(approval.stands())
    }

    /// Shrug was locked too, and the lock lands after the fingerprint, while Shrug opens.
    func testALockAfterTheFingerprintWins() throws {
        let (a, touch, window) = try lockedProd()
        for choice in [AccessChoice.once, .terminal, .file, .group] {
            a.engine.lockNow("test")
            window.answering { _ in .allow(choice, .fingerprint) }
            a.engine.makeStorage = {
                _ = try a.engine.lockFile(self.config)
                return try Storage.make($0, $1)
            }
            XCTAssertThrowsError(try ask(a, config, kubectl())) {
                XCTAssertTrue("\($0)".contains("was locked again before it finished unlocking"), "\($0)")
            }
            a.engine.makeStorage = Storage.make
            XCTAssertTrue(isLocked(a))
            time.advance(4)
        }
        XCTAssertEqual(touch.prompts.count, 4)
    }

    func testAFileOpenedByHandMeanwhileNeedsNoAnswer() throws {
        let (a, _, window) = try lockedProd()
        let read = Running { try a.text(self.config) }
        XCTAssertTrue(eventually { window.isShowing })
        _ = try a.engine.unlockFile(config, password: password)
        XCTAssertEqual(try read.value(), "prod cluster")
        XCTAssertFalse(window.isShowing)
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: false)])
    }

    // MARK: - Without a fingerprint

    func testWhereNoFingerprintCanOpenTheGroupTheWindowTakesThePassword() throws {
        let (a, _, _) = try lockedProd()
        a.engine.lockNow("test")
        let touch = FakeTouchID()
        let again = Mac(root, "a", clock: time, touchID: touch, chip: a.chip)
        try again.engine.unlock(password: password)
        touch.restartMac()
        assertRefused("Shrug needs your Shrug password before it can ask about this. Run 'shrug unlock' first.",
                      try ask(again, config, kubectl()))
        XCTAssertTrue(isRefused(again.fs.read(try again.lookup(config), offset: 0, count: 100, again.ctx)))

        var answers: [AccessAnswer] = [.allow(.file, .password("not the password")), .allow(.file, .password(password))]
        let window = FakePrompter { _ in answers.removeFirst() }
        again.engine.prompter = window
        XCTAssertEqual(try again.text(config), "prod cluster")
        XCTAssertEqual(window.questions.map(\.passwordOnly), [true, true])
        XCTAssertEqual(window.questions.map(\.problem), [nil, "Wrong password"])
        XCTAssertEqual(window.questions.map(\.selected), [.briefly, .file], "what was chosen stays chosen")
        XCTAssertEqual(groups(again), [GroupInfo(name: "prod", unlocked: false)])
        XCTAssertEqual(touch.prompts, [])
    }

    func testChoosingThePasswordAtTheFingerprintDialogAsksForItInTheWindow() throws {
        let (a, touch, window) = try lockedProd()
        touch.answering { throw TouchIDError.usePassword("you chose the Shrug password") }
        window.answering { [password] in .allow(.file, $0.passwordOnly ? .password(password) : .fingerprint) }
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(window.questions.map(\.passwordOnly), [false, true])

        // Without a window there is nowhere to give it, and it isn't asked for again right away.
        a.engine.prompter = nil
        for _ in 0..<3 { XCTAssertTrue(isRefused(a.fs.read(try a.lookup(token), offset: 0, count: 100, a.ctx))) }
        XCTAssertEqual(touch.prompts.count, 2)
        time.advance(4)

        // A fingerprint taken in the window itself needs no dialog.
        touch.answering {}
        window.answering { _ in .allow(.file, .authenticated(LAContext())) }
        a.engine.prompter = window
        XCTAssertEqual(try a.text(token), "another secret")
        XCTAssertEqual(touch.prompts.last, "(in the window)")
    }

    func testAnApprovalThatCantOpenTheFileSaysWhy() throws {
        let (a, _, window) = try lockedProd()
        try a.engine.unlockGroup("prod", password: nil)
        try a.write("prod/remote/dump", bytes(70_000))
        a.sync()
        _ = try a.engine.lockGroup("prod")
        window.answering { _ in .allow(.file, .fingerprint) }
        let id = try a.lookup("prod/remote/dump")
        let why = "Can't reach the storage, and prod/remote/dump isn't on this Mac"
        try offline {
            assertRefused(why, try ask(a, "prod/remote/dump", kubectl()))
            XCTAssertTrue(isRefused(a.fs.read(id, offset: 0, count: 100, a.ctx)))
        }
        XCTAssertEqual(a.engine.status().lastEvent, why)
        XCTAssertTrue(isLocked(a))
        time.advance(4)
        XCTAssertEqual(try a.read("prod/remote/dump"), bytes(70_000))
    }
}

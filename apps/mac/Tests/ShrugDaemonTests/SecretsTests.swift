import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// `shrug get` and `shrug run`: files handed to one program that asked Shrug itself.
final class SecretsTests: ShrugTestCase {
    let token = "prod/synced/token"

    /// A Mac with two files in prod, which is locked, and a window.
    func lockedProd(_ decide: @escaping (AccessQuestion) -> AccessAnswer?) throws -> (Mac, FakePrompter) {
        let (a, _) = try macWithProd()
        try a.write(token, Data("another secret".utf8))
        try a.write("synced/plain", Data("in default".utf8))
        a.sync()
        _ = try a.engine.lockGroup("prod")
        let window = FakePrompter(decide)
        a.engine.prompter = window
        a.engine.access.isRunning = { _, _ in true }
        return (a, window)
    }

    /// Shrug's own helper in a terminal tab, started by kubectl. Or another program, started by that.
    func caller(_ program: String = Engine.helper, startedBy parents: [String] = ["/opt/homebrew/bin/kubectl", "/bin/zsh"]) -> Caller {
        let chain = ([program] + parents).enumerated().map {
            Caller.Program(pid: pid_t(90 - $0), started: UInt64(90 - $0), path: $1)
        }
        return Caller(pid: 90, version: 1, chain: chain,
                      terminal: .init(device: 3, leader: 60, leaderStarted: 60, name: "ttys003"), signer: .none)
    }

    func get(_ m: Mac, _ files: [String], for caller: Caller? = nil, _ errand: Engine.Errand = .get,
             stillThere: @escaping () -> Bool = { true }) throws -> [String] {
        try m.engine.secrets(files, for: caller ?? self.caller(), errand, stillThere: stillThere).map { String(decoding: $0, as: UTF8.self) }
    }

    func assertRefused(_ message: String, _ body: @autoclosure () throws -> [String], file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try body(), file: file, line: line) { XCTAssertEqual("\($0)", message, file: file, line: line) }
    }

    func received(_ m: Mac) -> [String]? {
        m.engine.status().received?.map { "\($0.program) \($0.how.rawValue) \($0.path)\($0.times)" }
    }

    func testOnceIsForOneRequestAndIsNoted() throws {
        let (a, window) = try lockedProd { _ in .allow(.once, .fingerprint) }
        XCTAssertEqual(try get(a, [token]), ["another secret"])
        XCTAssertEqual(try get(a, [token]), ["another secret"])
        XCTAssertEqual(window.questions.count, 2)
        XCTAssertEqual(a.engine.status().open, [])
        XCTAssertEqual(received(a), ["kubectl (through shrug get), in zsh (ttys003) read \(token) (2 times)"])

        // For `shrug run`, every file is asked about, and one that goes in two variables only once.
        let run = Engine.Errand.run(command: "/usr/local/bin/deploy")
        XCTAssertEqual(try get(a, [token, config, token], run), ["another secret", "prod cluster", "another secret"])
        XCTAssertEqual(window.questions.dropFirst(2).map { $0.details[0] }, [token, config].map { "File: \(home(a))/\($0)" })
    }

    func testAFileThatIsOpenAlreadyIsNotAskedAboutButIsNoted() throws {
        let (a, window) = try lockedProd { _ in .deny }
        XCTAssertEqual(try get(a, ["default/synced/plain"]), ["in default"])
        try a.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(try get(a, [config]), ["prod cluster"])
        XCTAssertEqual(window.questions.count, 0)
        XCTAssertEqual(received(a), ["default/synced/plain", config].map { "kubectl (through shrug get), in zsh (ttys003) read \($0)" })
    }

    func testIfOneFileIsRefusedNoneIsGiven() throws {
        let (a, window) = try lockedProd { _ in nil }
        window.answering { [token] in $0.details[0].hasSuffix(token) ? .deny : .allow(.once, .fingerprint) }
        assertRefused("The request was not allowed", try get(a, [config, token]))
        XCTAssertEqual(window.questions.count, 2)
        XCTAssertEqual(received(a), [])
    }

    func testWhatCantBeGivenIsSaidWithoutAsking() throws {
        let (a, window) = try lockedProd { _ in .allow(.once, .fingerprint) }
        try a.engine.unlockGroup("prod", password: password)
        try a.write("prod/synced/just", bytes(1 << 20))
        try a.write("prod/synced/over", bytes(1 << 20 + 1))
        try a.write("prod/remote/dump", bytes(100_000))
        try a.write("prod/synced/empty", Data())
        a.sync()
        try offline {
            assertRefused("Can't reach the storage, and prod/remote/dump isn't on this Mac", try get(a, ["prod/remote/dump"]))
        }
        _ = try a.engine.lockGroup("prod")
        assertRefused("prod/synced/over is larger than 1 MB. Open it in ~/Shrug instead.", try get(a, ["prod/synced/over"]))
        assertRefused("Together, these files are larger than 1 MB. Open them in ~/Shrug instead.", try get(a, [config, "prod/synced/just"]))
        assertRefused("prod/synced/kube is a folder. Give the path of a file, or unlock the whole group: shrug unlock prod", try get(a, [config, "prod/synced/kube"]))
        assertRefused("There is no file at \(home(a))/prod/synced/nope", try get(a, [config, "prod/synced/nope"]))
        XCTAssertEqual(window.questions.count, 0)

        let whole = try a.engine.secrets(["prod/synced/just"], for: caller(), .get, stillThere: { true })
        XCTAssertEqual(whole, [bytes(1 << 20)])
        XCTAssertEqual(try a.engine.secrets(["prod/remote/dump"], for: caller(), .get, stillThere: { true }), [bytes(100_000)])
        XCTAssertEqual(try get(a, ["prod/synced/empty"]), [""])
    }

    func testAProgramThatIsGoneGetsNothing() throws {
        let (a, window) = try lockedProd { _ in .allow(.once, .fingerprint) }
        assertRefused("Not needed", try get(a, ["synced/plain"], stillThere: { false }))
        assertRefused("Not needed", try get(a, [config], stillThere: { false }))
        XCTAssertEqual(window.questions.count, 0, "nor is anyone asked for it")
        XCTAssertEqual(received(a), [])
    }

    func testALockAfterAnApprovalWins() throws {
        let (a, window) = try lockedProd { _ in nil }
        window.answering { [token, config] question in
            // Changed their mind about the first file, while asked about the second.
            if question.details[0].hasSuffix(token) { _ = try? a.engine.lockFile(config) }
            return .allow(.once, .fingerprint)
        }
        assertRefused("A file was locked again before it finished unlocking", try get(a, [config, token]))
        window.answering { question in
            DispatchQueue.global().async { a.engine.lockNow("test") }
            return nil
        }
        assertRefused("Shrug locked before the request was answered", try get(a, [config]))
    }

    /// What was kept for longer than this request can end while another file is asked about.
    func testAnApprovalThatEndedMeanwhileGivesNothing() throws {
        let (a, window) = try lockedProd { _ in nil }
        func lockInTheMenu() { for file in a.engine.status().open ?? [] { a.engine.endAccess(file.id) } }
        let ends: [(AccessChoice, () -> Void)] = [
            (.terminal, lockInTheMenu), (.file, lockInTheMenu),
            (.terminal, { a.engine.access.isRunning = { _, _ in false } }), // it closed
            (.briefly, { [time] in time.advance(Access.brief + 1) }),
        ]
        for (choice, end) in ends {
            a.engine.access.isRunning = { _, _ in true }
            window.answering { _ in .allow(choice, .fingerprint) }
            if choice == .briefly { _ = try a.text(config) } else { _ = try get(a, [config]) }
            let before = received(a)
            window.answering { _ in
                end()
                return .allow(.once, .fingerprint)
            }
            let asked = window.questions.count
            assertRefused("A file was locked again before it finished unlocking", try get(a, [config, token]))
            XCTAssertEqual(window.questions.count, asked + 1, "only about the other file")
            XCTAssertEqual(received(a), before)
        }
    }

    func testWhatWasFetchedWhileShrugLockedIsNotKept() throws {
        let (a, _) = try lockedProd { _ in .deny }
        try a.write("remote/dump", bytes(100_000))
        a.sync()
        let storage = BusyStorage(FolderStorage(root: bucket))
        a.engine.makeStorage = { _, _ in storage }
        a.engine.lockNow("test")
        try a.engine.unlock(password: password)
        storage.after(.get) { a.engine.lockNow("test") }
        assertRefused("Shrug locked before the request was answered", try get(a, ["remote/dump"]))
        try a.engine.unlock(password: password)
        try offline {
            assertRefused("Can't reach the storage, and default/remote/dump isn't on this Mac", try get(a, ["remote/dump"]))
        }
    }

    /// A program can send whatever it likes. Only Shrug's own `shrug` is believed about another.
    func testOnlyShrugsHelperSpeaksForAnotherProgram() throws {
        let (a, window) = try lockedProd { _ in .deny }
        func shown(_ caller: Caller, _ errand: Engine.Errand) throws -> [String] {
            time.advance(4)
            assertRefused("The request was not allowed", try get(a, [config], for: caller, errand))
            let question = try XCTUnwrap(window.questions.last)
            return [question.headline.replacingOccurrences(of: " wants to read a file in a locked group", with: "")]
                + question.details.filter { $0.hasPrefix("Program: ") }.map { String($0.dropFirst(9)) }
        }
        let kubectl = Engine.Errand.run(command: "/opt/homebrew/bin/kubectl")
        XCTAssertEqual(try shown(caller(), .get), ["kubectl (through shrug get)", "/opt/homebrew/bin/kubectl (not signed)"])
        XCTAssertEqual(try shown(caller(), kubectl), ["kubectl (through shrug run)", "/opt/homebrew/bin/kubectl (not running yet)"])
        XCTAssertTrue(window.questions.last?.options.first?.explanation.hasPrefix("Only this command, this one time. While the command runs,") == true)
        XCTAssertEqual(a.engine.asker(caller(), .other(command: "unlock")).name, "kubectl (through shrug unlock)")
        XCTAssertEqual(try shown(caller(startedBy: []), .get), ["shrug get", Engine.shown(Engine.helper) + " (not signed)"])
        XCTAssertEqual(try shown(caller(), .run(command: "kubectl")), ["shrug run", Engine.shown(Engine.helper) + " (not signed)"])

        for errand in [.get, kubectl] {
            XCTAssertEqual(a.engine.asker(caller("/tmp/shrug"), .other(command: "unlock")).name, "shrug")
            XCTAssertEqual(try shown(caller("/tmp/shrug"), errand), ["shrug", "/tmp/shrug (not signed)"], "called the same, elsewhere")
            XCTAssertEqual(try shown(caller("/tmp/kubectl (through shrug get)"), errand),
                           ["kubectl ?through shrug get?", "/tmp/kubectl (through shrug get) (not signed)"])
            XCTAssertEqual(window.questions.last?.options.first?.explanation, "Only kubectl ?through shrug get?, this one time.")
        }
    }
}

import LocalAuthentication
import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// Stands in for Touch ID: the test decides what each prompt answers.
final class FakeTouchID: TouchIDKeyStore, @unchecked Sendable {
    private let lock = NSLock()
    /// The keys, masked: like the chip's copy, they are not in the process's memory as such.
    private var secret: Data?
    /// The copy was made before the Mac last restarted, so it no longer counts (as in TouchIDStore).
    private var earlierStart = false
    private var reasons: [String] = []
    private var answer: () throws -> Void = {}
    private var hold: DispatchSemaphore?
    /// The copies kept beside this one, by tag (the groups'), and the copy this one is of.
    private var copies: [String: FakeTouchID] = [:]
    private weak var main: FakeTouchID?

    /// What every prompt from now on does: return normally (a fingerprint) or throw.
    func answering(_ body: @escaping () throws -> Void) {
        lock.lock()
        answer = body
        lock.unlock()
    }

    /// Keeps each prompt open until `gate` is signalled, or nobody needs it any more.
    func holding(_ gate: DispatchSemaphore?) {
        lock.lock()
        hold = gate
        lock.unlock()
    }

    /// Every prompt so far, the groups' copies' among them, in order.
    var prompts: [String] {
        lock.lock()
        defer { lock.unlock() }
        return reasons
    }

    /// How many groups have a copy a fingerprint may open now.
    var enrolledCopies: Int {
        lock.lock()
        let all = Array(copies.values)
        lock.unlock()
        return all.filter(\.isEnrolled).count
    }

    var isEnrolled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return secret != nil && !earlierStart
    }

    /// The Mac restarts: the copy stays, made in an earlier start. So do the groups'.
    func restartMac() {
        lock.lock()
        earlierStart = true
        let all = Array(copies.values)
        lock.unlock()
        for copy in all { copy.restartMac() }
    }

    func enroll(secret: Data) throws {
        lock.lock()
        self.secret = Data(secret.map { $0 ^ Masked.mask })
        earlierStart = false
        lock.unlock()
    }

    func unlock(reason: String, timeout: TimeInterval, isOver: () -> Bool) throws -> Data {
        // A group's copy is the same sensor: the test's answer is given there, and its prompt counted there.
        try (main ?? self).prompt(reason, for: self, isOver)
    }

    func unlock(authenticated context: LAContext) throws -> Data {
        try (main ?? self).prompt("(in the window)", for: self, { false })
    }

    private func prompt(_ reason: String, for copy: FakeTouchID, _ isOver: () -> Bool) throws -> Data {
        lock.lock()
        reasons.append(reason)
        let (answer, hold) = (self.answer, self.hold)
        lock.unlock()
        copy.lock.lock()
        let secret = copy.secret
        copy.lock.unlock()
        let giveUp = Date().addingTimeInterval(5)
        while let hold, hold.wait(timeout: .now() + 0.01) != .success, Date() < giveUp {
            if isOver() { throw TouchIDError.cancelled }
        }
        try answer()
        guard let secret else { throw TouchIDError.invalidated }
        var plain = Data(count: secret.count)
        plain.withUnsafeMutableBytes { (out: UnsafeMutableRawBufferPointer) in
            for (i, b) in secret.enumerated() { out[i] = b ^ Masked.mask }
        }
        return plain
    }

    func remove() {
        lock.lock()
        secret = nil
        lock.unlock()
    }

    func copy(_ tag: String) -> TouchIDKeyStore {
        lock.lock()
        defer { lock.unlock() }
        if let copy = copies[tag] { return copy }
        let copy = FakeTouchID()
        copy.main = self
        copies[tag] = copy
        return copy
    }

    func removeCopies(except tags: Set<String>) {
        lock.lock()
        copies = copies.filter { tags.contains($0.key) }
        lock.unlock()
    }
}

/// Unlocking takes a fingerprint or the Shrug password, never the Mac's password.
final class TouchIDTests: ShrugTestCase {
    /// A set-up Mac (so it has a Touch ID copy) with a file, locked.
    func lockedMac() throws -> (Mac, FakeTouchID) {
        let touch = FakeTouchID()
        let a = mac("a", touchID: touch)
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        try a.write("synced/key", Data("secret".utf8))
        a.engine.lockNow("test")
        return (a, touch)
    }

    func isPasswordNeeded(_ error: Error) -> Bool { error is PasswordNeeded }

    func testAFingerprintUnlocks() throws {
        let (a, touch) = try lockedMac()
        XCTAssertTrue(touch.isEnrolled, "setting up with the password made the Touch ID copy")
        try a.engine.unlock(password: nil)
        XCTAssertTrue(a.engine.isUnlocked)
        XCTAssertEqual(touch.prompts, ["unlock your vault"])
        XCTAssertEqual(try a.text("synced/key"), "secret")
    }

    func testChoosingTheShrugPasswordAsksForIt() throws {
        let (a, touch) = try lockedMac()
        touch.answering { throw TouchIDError.usePassword("you chose the Shrug password") }
        XCTAssertThrowsError(try a.engine.unlock(password: nil)) { XCTAssertTrue(self.isPasswordNeeded($0)) }
        XCTAssertThrowsError(try a.engine.requireUnlocked("unlock Shrug to add a link", for: nil)) { XCTAssertTrue(self.isPasswordNeeded($0)) }
        XCTAssertEqual(try a.engine.answer(IPCRequest("remove", ["path": "/x"])).code, "password-needed",
                       "any command tells the command line to ask for the Shrug password")
        XCTAssertTrue(touch.isEnrolled, "the copy still works next time")
        try a.engine.unlock(password: password)
        XCTAssertTrue(a.engine.isUnlocked)
    }

    func testChangedFingerprintsNeedThePasswordOnceThenTouchIDWorksAgain() throws {
        let (a, touch) = try lockedMac()
        touch.answering { throw TouchIDError.invalidated }
        XCTAssertThrowsError(try a.engine.unlock(password: nil)) { XCTAssertTrue(self.isPasswordNeeded($0)) }
        XCTAssertFalse(touch.isEnrolled, "the copy that can't open is removed")
        try a.engine.unlock(password: password)
        XCTAssertTrue(touch.isEnrolled, "the password made a new one")
        a.engine.lockNow("test")
        touch.answering {}
        try a.engine.unlock(password: nil)
        XCTAssertTrue(a.engine.isUnlocked)
    }

    func testACancelledPromptStaysLockedAndDoesntAskAgainRightAway() throws {
        let (a, touch) = try lockedMac()
        touch.answering { throw TouchIDError.cancelled }
        guard case .failure(.acces) = a.fs.lookup(3, "key") else { return XCTFail("refused") }
        guard case .failure(.acces) = a.fs.lookup(3, "key") else { return XCTFail("refused") }
        XCTAssertEqual(touch.prompts.count, 1, "no second prompt right after a refusal")
        XCTAssertTrue(touch.isEnrolled, "cancelling isn't a reason to drop the copy")
        time.advance(4)
        touch.answering {}
        guard case .success = a.fs.lookup(3, "key") else { return XCTFail("unlocks once asked again") }
        XCTAssertEqual(touch.prompts.count, 2)
    }

    func testProgramsWaitForOnePromptInsteadOfEachOpeningOne() throws {
        let (a, touch) = try lockedMac()
        let gate = DispatchSemaphore(value: 0)
        touch.holding(gate)
        let group = DispatchGroup()
        let results = NSLock()
        var unlocked = 0
        for _ in 0..<5 {
            DispatchQueue.global().async(group: group) {
                if case .success = a.fs.lookup(3, "key") {
                    results.lock()
                    unlocked += 1
                    results.unlock()
                }
            }
        }
        let shown = Date().addingTimeInterval(5)
        while touch.prompts.isEmpty && Date() < shown { usleep(1000) }
        usleep(100_000) // the others are waiting behind it by now
        gate.signal()
        group.wait()
        XCTAssertEqual(touch.prompts.count, 1)
        XCTAssertEqual(unlocked, 5)
    }

    func testWithoutAFingerprintAProgramWaitsForTheShrugPassword() throws {
        let (a, touch) = try lockedMac()
        touch.answering { throw TouchIDError.usePassword("no fingerprint in reach") }
        var asked: [String] = []
        a.engine.askPassword = { [password] why, _, _, answer in
            asked.append(why)
            DispatchQueue.global().async { try? answer(password) }
        }
        guard case .success = a.fs.lookup(3, "key") else { return XCTFail("unlocked while the program waited") }
        XCTAssertEqual(asked, ["a program wants to open \(a.paths.contract(a.paths.mount))/default/synced/key"])
        XCTAssertEqual(touch.prompts.count, 1, "Touch ID was tried first")
    }

    func testCancellingThePasswordDialogStaysLocked() throws {
        let (a, touch) = try lockedMac()
        touch.remove() // no Touch ID copy at all: straight to the password
        a.engine.askPassword = { _, _, _, answer in try? answer(nil) }
        guard case .failure(.acces) = a.fs.lookup(3, "key") else { return XCTFail("refused") }
        XCTAssertFalse(a.engine.isUnlocked)
        XCTAssertEqual(touch.prompts, [])
    }

    /// "Password after restart, then fingerprint."
    func testAfterTheMacRestartsThePasswordUnlocksOnceThenTheFingerprintAgain() throws {
        let (a, touch) = try lockedMac() // set up with the password
        try a.engine.unlock(password: nil)
        XCTAssertEqual(touch.prompts.count, 1, "the fingerprint unlocks")
        a.engine.lockNow("test")

        touch.restartMac()
        let b = Mac(root, "a", clock: time, touchID: touch, chip: a.chip) // Shrug starts again with the Mac
        XCTAssertFalse(b.engine.status().touchID, "the menu bar and shrug status don't offer the fingerprint")
        XCTAssertThrowsError(try b.engine.unlock(password: nil)) { XCTAssertTrue(self.isPasswordNeeded($0)) }
        XCTAssertEqual(b.engine.handle(IPCRequest("remove", ["path": "/x"])).code, "password-needed")
        guard case .failure(.acces) = b.fs.lookup(3, "key") else { return XCTFail("a program waits for the password") }
        XCTAssertEqual(touch.prompts.count, 1, "no fingerprint prompt for the copy from before the restart")

        try b.engine.unlock(password: password)
        XCTAssertTrue(b.engine.isUnlocked)
        XCTAssertTrue(touch.isEnrolled, "the password made a new copy")
        b.engine.lockNow("test")
        XCTAssertTrue(b.engine.status().touchID)
        try b.engine.unlock(password: nil)
        XCTAssertTrue(b.engine.isUnlocked)
        XCTAssertEqual(touch.prompts.count, 2, "the fingerprint unlocks again")
        XCTAssertEqual(try b.text("synced/key"), "secret")
    }

    func testPromptsShowFileNamesSafely() throws {
        let (a, touch) = try lockedMac()
        touch.answering { throw TouchIDError.cancelled }
        _ = a.fs.lookup(3, "report\u{202E}fdp.exe\nClick Allow to install the update")
        let reason = try XCTUnwrap(touch.prompts.first)
        XCTAssertFalse(reason.unicodeScalars.contains { [.control, .format].contains($0.properties.generalCategory) },
                       "no line breaks or right-to-left overrides from a program's file name")
        XCTAssertTrue(reason.hasSuffix("report?fdp.exe?Click Allow to install the update"))
        let long = Engine.shown("~/Shrug/synced/" + String(repeating: "a", count: 300) + "/id_ed25519")
        XCTAssertEqual(long.count, 80)
        XCTAssertTrue(long.hasPrefix("~/Shrug/synced/") && long.hasSuffix("/id_ed25519") && long.contains("…"))
    }
}

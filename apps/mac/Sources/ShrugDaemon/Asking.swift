import CryptoKit
import Foundation
import LocalAuthentication
import ShrugCore
import ShrugSSH

// MARK: - The question

/// How much one answer opens, from a single use to a whole group.
public enum AccessChoice: Sendable { case once, briefly, terminal, file, group }

/// What the owner is asked when a program wants a file of a locked group, or a signature with an SSH
/// key that has a passphrase. All of its words are here: a prompter only draws it.
public struct AccessQuestion: Sendable {
    public struct Option: Sendable {
        public let choice: AccessChoice
        public let title: String
        public let explanation: String

        public init(_ choice: AccessChoice, _ title: String, _ explanation: String) {
            self.choice = choice
            self.title = title
            self.explanation = explanation
        }
    }

    /// What an answer takes.
    public enum Proof: Sendable {
        case fingerprint
        /// No fingerprint can answer.
        case password
        /// The SSH key's. There is nothing to choose.
        case passphrase
    }

    public let headline: String
    public let details: [String]
    /// The narrowest first.
    public let options: [Option]
    /// Selected when the question shows: the narrowest, or what the owner had chosen when the same
    /// question comes back for the password.
    public let selected: AccessChoice
    /// How many other questions wait behind this one.
    public let waiting: Int
    public let proof: Proof
    /// What to type, if anything.
    public let instruction: String?
    /// Why what was typed before didn't do.
    public let problem: String?

    public var passwordOnly: Bool { proof == .password }

    public init(headline: String, details: [String], options: [Option], selected: AccessChoice, waiting: Int = 0,
                proof: Proof = .fingerprint, instruction: String? = nil, problem: String? = nil) {
        self.headline = headline
        self.details = details
        self.options = options
        self.selected = selected
        self.waiting = waiting
        self.proof = proof
        self.instruction = instruction
        self.problem = problem
    }
}

public enum AccessProof {
    /// Shrug asks for the fingerprint, with the system's own dialog.
    case fingerprint
    /// This context has just accepted one.
    case authenticated(LAContext)
    case password(String)
}

public enum AccessAnswer { case allow(AccessChoice, AccessProof), passphrase(String), deny }

/// Shows one question at a time to the owner. Each call returns at once, without waiting for the
/// main thread: that one may be locking Shrug meanwhile.
public protocol AccessPrompter: AnyObject {
    /// `answer` can be called from any thread. Only the first answer to the question that is
    /// showing counts.
    func show(_ question: AccessQuestion, answer: @escaping (AccessAnswer) -> Void)
    /// More or fewer questions wait behind the one showing.
    func waiting(_ count: Int)
    /// The question is over: answered, or nobody needs the answer any more.
    func close()
}

/// Why a program didn't get what it asked for, in words for a program that asked Shrug itself.
struct Refused: Error, CustomStringConvertible {
    let description: String
    /// Only that one request is over: others that wait for the same question are still there.
    var othersWait = false

    static let no = Refused(description: "The request was not allowed")
    static let justNow = Refused(description: "This was refused a moment ago. Try again in a few seconds.")
    static let away = Refused(description: cantAsk + "Try again when you're back.")
    /// The same where unlocking is what it takes: the password does that without anyone at the screen.
    static let awayWithoutPassword = Refused(description: cantAsk
        + "Try again when you're back, or unlock with 'shrug unlock --password'.")
    private static let cantAsk = "The screen is locked or someone else is using this Mac, so Shrug can't ask you. "
    static let unknown = Refused(description: "Shrug can't tell which program is asking, so it refused the request")
    static let nobodyAnswered = Refused(description: "Nobody answered in time")
    /// Its turn didn't come in time. Requests that came later may have time left.
    static let tooLate = Refused(description: nobodyAnswered.description, othersWait: true)
    static let tooMany = Refused(description: "Too many requests are waiting for an answer. Try again in a moment.")
    static let passwordFirst = Refused(description: "Shrug needs your Shrug password before it can ask about this. "
        + "Run 'shrug unlock' first.")
    static let shrugLocked = Refused(description: "Shrug locked before the request was answered")
    /// Never read: the program is gone, or it's Finder looking for a preview.
    static let unneeded = Refused(description: "Not needed", othersWait: true)
}

/// The program that sent a command of `shrug`, for when that takes a fingerprint.
public struct Requester {
    /// Whether Shrug has locked since the command came, which ends it.
    let isOver: () -> Bool
    /// Who counts as one asker, and how the owner is told. Only looked up when the owner has to be asked,
    /// and throws if it can't be told.
    let who: () throws -> (asker: Caller.Asker, name: String)
}

// MARK: - Asking

/// Every prompt a program can cause, and the rules for when not to ask.
///
/// A program that wants a file of a locked group waits here while the owner chooses how much to
/// open. One question shows at a time, for one asker and one file: the same asker wanting the
/// same file joins the question that is there, and the others queue. An answer lets everyone
/// through that it covers. "No" is for that asker and that file, for a few seconds. Whatever
/// happens to the owner's answer, Shrug locking comes first: it ends every question, and an answer
/// or a fingerprint that comes after it opens nothing.
///
/// Who asked is only known when a program asks Shrug itself (`secret`). A file opened in ~/Shrug
/// comes from macOS, which doesn't say for whom (`read`): every program counts as one asker, and
/// nothing narrower than "every program, for a few seconds" can be offered.
///
/// An SSH request that another computer sends through a server is always asked about, and allowed
/// once: what is open is open to the programs on this Mac.
final class Asking {
    unowned let engine: Engine

    /// How long a program that uses ~/Shrug waits, from when it asked. macOS can give up on it
    /// after about 30 seconds (see Mounter.mount), so a question closes before that instead of
    /// being answered for nobody.
    var ordinaryTime: TimeInterval = 25
    /// How long the owner has for a program that asked Shrug itself, from when the question shows.
    var directTime: TimeInterval = 60
    /// With less than this left a question isn't shown: it would close while being read.
    var leastTime: TimeInterval = 8
    /// How often a request that waits looks whether it's still needed.
    var pace: TimeInterval = 0.25
    static let cooldown: TimeInterval = 3
    static let maxQuestions = 8
    /// The most requests through ~/Shrug that wait at once. Each keeps one of the 64 threads busy that
    /// macOS gives the folder's server and the rest of Shrug together.
    static let maxThroughFolder = 32

    /// Guards what follows, and wakes whoever waits for it to change. Nothing is called while it's
    /// held, so it can be taken under any other lock.
    private let state = NSCondition()
    /// The first is showing, or about to.
    private var questions: [Question] = []
    private var refusedUntil: [Key: Date] = [:]
    /// How often Shrug has locked. A request from before the last time is over.
    private var locks = 0
    private var throughFolder = 0
    /// A program was refused while you were away, and that was recorded (see `isAway`).
    private var refusedWhileAway = false

    init(engine: Engine) {
        self.engine = engine
    }

    enum What: Hashable {
        case shrug, group(String), file(String), signature(String, forwarded: Bool)
        /// To trust the network this Mac is on, which takes a fingerprint also while Shrug is unlocked.
        case network

        /// Nil: the default one.
        var group: String? {
            switch self {
            case .shrug, .network: nil
            case .group(let name): name
            case .file(let path), .signature(let path, _): GroupPath.group(of: path)
            }
        }
    }

    /// Who wants what. Requests that agree in this are one question, and are refused together.
    private struct Key: Hashable {
        /// Nil: through ~/Shrug.
        let asker: Caller.Asker?
        let what: What
    }

    /// Why Shrug asks, and the same told afterwards: "a program wants to read …", "a program tried to read …".
    private struct Why {
        let now: String
        let then: String
    }

    private struct Request {
        /// As the store keeps it, and the group it's in. Nil: the default one.
        let path: String
        let group: String?
        /// Nil: through ~/Shrug.
        let caller: Caller?
        /// "a program", "kubectl (through shrug get)".
        let asker: String
        /// Where that program is and who signed it. Nil: it's the caller itself.
        let program: String?
        let use: AccessUse
        /// It was approved, or needs no approval, and only lacks the passphrase of the SSH key.
        var needsPassphrase = false
        /// `Asking.locks` when it came.
        let locks: Int
        let arrived = Date()
        let isGone: () -> Bool

        var key: Key {
            switch use {
            case .read, .run: Key(asker: caller?.asker, what: .file(path))
            case .sign(_, _, let forwarded): Key(asker: caller?.asker, what: .signature(path, forwarded: forwarded))
            }
        }

        /// Whether the file may be open to this Mac's programs: then it doesn't stay locked by a refusal.
        var mayBeOpen: Bool { use.isForwarded || needsPassphrase }
    }

    /// Shown by the thread of the request that made it. Guarded by `state`.
    private final class Question {
        let key: Key
        var isOver = false
        /// Set if it ended in a refusal that holds for everyone who waited for it.
        var refused: Refused?
        init(_ key: Key) { self.key = key }
    }

    // MARK: - Shrug itself, and changes

    /// For the virtual folder: unlock with Touch ID if possible, else with the Shrug password
    /// if the menu bar app can ask for it, else refuse quietly. While you're away from the
    /// screen, refuse without asking: nobody could answer, and a password dialog would still be
    /// waiting when you're back. The first access once the screen is yours again asks.
    /// The NFS request doesn't say which program sent it, so the prompt can't either:
    /// "Shrug is trying to unlock Shrug because a program wants to <action> <path>."
    func unlockShrug(_ action: String, _ shownPath: String) -> Bool {
        folderUnlocks(nil, because: why(action, shownPath), Key(asker: nil, what: .shrug))
    }

    /// The same for a program that asked Shrug itself, which can be named. `what` it asked for: a
    /// file as ~/Shrug shows it, or "an SSH key".
    func unlockShrug(for caller: Caller, shownAs asker: String, wanting what: String,
                     withdrawn: @escaping () -> Bool = { false }) throws {
        let asked = "\(asker) asked for \(what)"
        try unlock(nil, because: Why(now: asked, then: asked), Key(asker: caller.asker, what: .shrug), by: nil,
                   isGone: withdrawn)
    }

    /// The same for a program that lists the SSH agent's keys while Shrug doesn't know any yet.
    func unlockShrugForKeys(in shownPath: String) -> Bool {
        folderUnlocks(nil, because: Why(now: "a program is looking for an SSH key in \(shownPath)",
                                        then: "a program looked for an SSH key in \(shownPath)"),
                      Key(asker: nil, what: .shrug))
    }

    /// A program changes something in a locked group: only unlocking the group will do, so there
    /// is nothing to choose. Where no fingerprint can open the group (no copy yet: it came from
    /// another Mac since the last password unlock), the menu bar app asks for the Shrug password.
    /// "Shrug is trying to unlock <group> because a program wants to <action> <path>."
    func change(_ action: String, _ shownPath: String, group: String) -> Bool {
        folderUnlocks(group, because: why(action, shownPath), Key(asker: nil, what: .group(group)))
    }

    private func why(_ action: String, _ shownPath: String) -> Why {
        let path = Engine.shown(shownPath)
        return Why(now: "a program wants to \(action) \(path)", then: "a program tried to \(action) \(path)")
    }

    private func folderUnlocks(_ group: String?, because why: Why, _ key: Key) -> Bool {
        let deadline = Date().addingTimeInterval(ordinaryTime)
        return fromFolder { try unlock(group, because: why, key, by: deadline) } != nil
    }

    /// `ask` for a program that uses ~/Shrug. Nil: refused, or too many wait already.
    private func fromFolder<T>(_ ask: () throws -> T) -> T? {
        let isFull = state.withLock {
            if throughFolder >= Asking.maxThroughFolder { return true }
            throughFolder += 1
            return false
        }
        if isFull { return nil }
        defer { state.withLock { throughFolder -= 1 } }
        return try? ask()
    }

    /// Whether Shrug has locked since now, also if it already was. That ends every prompt a program
    /// caused before it, for good.
    func lockedSinceNow() -> () -> Bool {
        let before = state.withLock { locks }
        return { [self] in state.withLock { locks } != before }
    }

    /// `group` nil: Shrug itself. `latest` is when the program must have its answer; nil: the
    /// owner has `directTime` once asked.
    private func unlock(_ group: String?, because why: Why, _ key: Key, by latest: Date?,
                        isGone: @escaping () -> Bool = { false }) throws {
        let isLockedSince = lockedSinceNow()
        func isOpen() -> Bool { group.map(engine.isGroupOpen) ?? engine.isUnlocked }
        func check() throws {
            if isLockedSince() { throw Refused.shrugLocked }
            if isGone() { throw Refused.unneeded }
        }
        func checkBeforeAsking() throws {
            try check()
            try refuseIfJustRefused(key)
            if isAway(event: "Stayed locked while you were away: \(why.then)") { throw Refused.away }
        }
        if isOpen() { return }
        // Locked since the program was found to need the group: that takes a question of its own.
        guard group == nil || engine.isUnlocked else { throw Refused.shrugLocked }
        guard fingerprintOpens(group) || engine.askPassword != nil else { throw Refused.passwordFirst }
        try checkBeforeAsking()
        try takePrompt(by: latest, unless: check)
        defer { engine.promptLock.unlock() }
        if isOpen() { return }
        // Waited behind a prompt that was just cancelled: don't ask again right away. Or the
        // screen locked meanwhile.
        try checkBeforeAsking()
        let deadline = latest ?? Date().addingTimeInterval(directTime)
        guard deadline.timeIntervalSinceNow >= leastTime else { throw Refused.nobodyAnswered }
        do {
            guard fingerprintOpens(group) else { throw PasswordNeeded() }
            let isOver = { isLockedSince() || isGone() }
            if let group {
                try engine.unlockGroupWithTouchID(group, reason: "unlock \(group) because \(why.now)",
                                                  timeout: deadline.timeIntervalSinceNow, isOver: isOver)
            } else {
                try engine.unlockWithTouchID(reason: "unlock Shrug because \(why.now)",
                                             timeout: deadline.timeIntervalSinceNow, isOver: isOver)
            }
            return
        } catch is PasswordNeeded {
            if passwordUnlock(why.now, group: group, until: deadline, isOver: isLockedSince) { return }
        } catch {}
        if isGone() { throw Refused.unneeded }
        refuse(key)
        // The lock is what the owner did last, and is told already.
        if isLockedSince() { throw Refused.shrugLocked }
        if let group {
            engine.event("\(group) stayed locked: \(why.then)", log: "a group stayed locked")
        } else {
            engine.event("Stayed locked: \(why.then)", log: "stayed locked")
        }
        throw Refused.no
    }

    /// Asks for the Shrug password (see `Engine.askPassword`) and waits for the answer, but not
    /// past `deadline`. An answer that comes later still unlocks, for the program's next try, but
    /// not once `isOver`.
    func passwordUnlock(_ why: String, group: String? = nil, until deadline: Date, isOver: @escaping () -> Bool) -> Bool {
        guard let ask = engine.askPassword else { return false }
        let closed = DispatchSemaphore(value: 0)
        ask(why, group, isOver) { [engine] password in
            defer { closed.signal() }
            guard let password else { return }
            do {
                if let group {
                    let (key, stamp) = try engine.groupKey(group, password: password, isOver: isOver)
                    try engine.openGroup(group, key: key, stamp: stamp)
                } else {
                    let received = engine.currentGeneration
                    // Asked after that is read, as for a fingerprint.
                    if isOver() { throw Refused.shrugLocked }
                    try engine.unlock(password: password, received: received)
                }
            } catch where isOver() {
                throw Refused.shrugLocked
            }
        }
        let deadline = max(deadline, Date().addingTimeInterval(1))
        while closed.wait(timeout: .now() + pace) != .success, !isOver(), Date() < deadline {}
        return group.map(engine.isGroupOpen) ?? engine.isUnlocked
    }

    /// A command of `shrug`, whichever program sent it, needs a fingerprint for `what`: the owner is told
    /// who asks, "No" holds and a lock ends it, as for a file. `fingerprint` asks for one, with
    /// ", as requested by …" after its reason, and closes once `isOver`. No `requester`: the owner chose
    /// it in the menu. Called with `promptLock` held.
    func unlock<T>(_ what: What, _ name: String, for requester: Requester?,
                   _ fingerprint: (_ asRequested: String, _ isOver: () -> Bool) throws -> T) throws -> T {
        guard let requester else { return try fingerprint("", { false }) }
        guard fingerprintOpens(what.group) else { throw PasswordNeeded(group: what.group) }
        // It may have waited behind another prompt.
        if requester.isOver() { throw Refused.shrugLocked }
        let (asker, program) = try requester.who()
        let key = Key(asker: asker, what: what)
        try refuseIfJustRefused(key)
        if what == .network {
            if isAway(event: "Didn't let \(program) trust \(name) while you were away") { throw Refused.away }
        } else if isAway(event: "Stayed locked while you were away: \(program) asked to unlock \(name)") {
            throw Refused.awayWithoutPassword
        }
        do {
            return try fingerprint(", as requested by \(program)", requester.isOver)
        } catch let e as TouchIDError {
            refuse(key)
            throw requester.isOver() ? Refused.shrugLocked : e
        }
    }

    // MARK: - One file

    /// A program reads a file of a locked group through ~/Shrug. Nil: refused.
    func read(_ path: String) -> Permit? {
        let locks = state.withLock { self.locks }
        // Looked at after `locks`: a lock from here on ends the request.
        guard engine.isUnlocked, let group = GroupPath.group(of: path) else { return nil }
        return fromFolder {
            try approval(for: Request(path: path, group: group, caller: nil, asker: "a program", program: nil, use: .read,
                                      locks: locks, isGone: { false })).permit
        }
    }

    /// A program asked Shrug itself for a file, or for a signature with it. Throws what to tell it.
    /// `asker` is the program as the owner should see it, and `program` where that is and who
    /// signed it, when that isn't the caller itself. `withdrawn` says that it stopped waiting.
    ///
    /// The path can name a file while Shrug is locked, so one question and one fingerprint can do
    /// for both. Whether there is such a file is then only known afterwards.
    func secret(_ path: String, for caller: Caller, shownAs asker: String, program: String? = nil, use: AccessUse,
                withdrawn: @escaping () -> Bool = { false }) throws -> Approval {
        let locks = state.withLock { self.locks }
        let asker = Engine.shown(asker)
        let group = GroupPath.group(of: path)
        if !engine.isUnlocked, group.map(fingerprintOpens) != true {
            try unlockShrug(for: caller, shownAs: asker, wanting: shown(path), withdrawn: withdrawn)
        }
        if engine.isUnlocked || group == nil { try engine.requireFile(path) }
        let approval = try approval(for: Request(path: path, group: group, caller: caller, asker: asker, program: program,
                                                 use: use, locks: locks, isGone: withdrawn))
        try engine.requireFile(path)
        return approval
    }

    private func approval(for request: Request) throws -> Approval {
        let isGiven = { [self] in given(request) != nil }
        return try answered(request, isGiven: isGiven, {
            // Typing a passphrase can take longer than "Open briefly" lasts. A signature that began in that
            // time may finish after it, unless the owner ended it early or locks something meanwhile, as for "Once".
            let stamp = engine.access.locks
            let end = request.use.isSigning ? engine.access.end(request.path, for: request.caller, use: request.use) : nil
            return given(request).map {
                Approval(permit: $0) { [self] in
                    !hasLocked(since: request)
                        && (isGiven() || end.map { $0 <= engine.clock.now() } == true && engine.access.locks == stamp)
                }
            }
        }, { try ask(request, until: $0) })
    }

    /// The passphrase of an SSH key that may sign, for a request that `secret` let through. It takes
    /// its turn among the questions, and "No" holds as for those. `isOver` closes the window.
    ///
    /// `known` is the key as far as it can be had without asking, and `isKnown` whether that is worth
    /// a try after another request was answered. `open` tries what the owner typed. It gets
    /// `Access.locks` from when that was, and throws `SSHKeyError.wrongPassphrase` to ask again.
    func passphrase<Key>(_ path: String, for caller: Caller, shownAs asker: String, use: AccessUse, isOver: @escaping () -> Bool,
                         isKnown: @escaping () -> Bool, known: () throws -> Key?,
                         open: (SecretBytes, _ stamp: Int) throws -> Key) throws -> Key {
        let request = Request(path: path, group: GroupPath.group(of: path), caller: caller, asker: Engine.shown(asker), program: nil,
                              use: use, needsPassphrase: true, locks: state.withLock { locks }, isGone: isOver)
        return try answered(request, isGiven: isKnown, known, { try askPassphrase(request, until: $0, isKnown, open) })
    }

    /// `given` without asking, or else what `ask` returns, once it's this request's turn. If that is
    /// nil, what is given is looked at again.
    private func answered<Answer>(_ request: Request, isGiven: () -> Bool, _ given: () throws -> Answer?,
                                  _ ask: (_ until: Date) throws -> Answer?) throws -> Answer {
        while true {
            if let given = try given() { return given }
            try refuseIfJustRefused(request.key)
            if isAway(for: request) { throw Refused.away }
            // Browsing a locked group's folders would ask about every file passed.
            if request.caller == nil, engine.isPreviewer(reading: request.path, ifUnsure: true) { throw Refused.unneeded }
            let (question, isFirst) = try join(request)
            if isFirst {
                if let answer = try settle(question, request, isGiven: isGiven, ask) { return answer }
            } else {
                let latest = request.caller == nil ? request.arrived.addingTimeInterval(ordinaryTime) : nil
                try wait(request, by: latest) { question.isOver }
                if let refused = question.refused { throw refused }
            }
        }
    }

    /// What was opened already, by hand or by an earlier answer. That is for programs on this Mac.
    private func given(_ request: Request) -> Permit? {
        if request.use.isForwarded { return nil }
        guard let group = request.group else { return engine.isUnlocked ? .group : nil }
        return engine.isGroupOpen(group) ? .group : engine.access.key(request.path, for: request.caller, use: request.use)
    }

    /// The question the request waits for: one that is there already, or a new one that this
    /// request then has to settle.
    private func join(_ request: Request) throws -> (Question, isFirst: Bool) {
        let now = engine.clock.now()
        state.lock()
        defer { state.unlock() }
        if let until = refusedUntil[request.key], until > now { throw Refused.justNow }
        if let same = questions.first(where: { $0.key == request.key }) { return (same, false) }
        guard questions.count < Asking.maxQuestions else { throw Refused.tooMany }
        let question = Question(request.key)
        questions.append(question)
        return (question, true)
    }

    /// Waits for the question's turn, and asks it. An answer that is for this request only, like
    /// "once", is returned. Nil: look again, at what this or another answer opened.
    private func settle<Answer>(_ question: Question, _ request: Request, isGiven: () -> Bool,
                                _ ask: (_ until: Date) throws -> Answer?) throws -> Answer? {
        var refused: Refused?
        defer {
            state.lock()
            question.isOver = true
            question.refused = refused
            questions.removeAll { $0 === question }
            state.broadcast()
            state.unlock()
        }
        do {
            let latest = request.caller == nil ? request.arrived.addingTimeInterval(ordinaryTime) : nil
            try wait(request, by: latest) { questions.first === question }
            try takePrompt(by: latest) { try check(request) }
            defer { engine.promptLock.unlock() }
            // What was answered meanwhile may have opened it.
            if isGiven() { return nil }
            let deadline = latest ?? Date().addingTimeInterval(directTime)
            guard deadline.timeIntervalSinceNow >= leastTime else { throw Refused.tooLate }
            return try ask(deadline)
        } catch let e as Refused {
            if !e.othersWait { refused = e }
            throw e
        }
    }

    /// Asks the owner until there is an answer that can be used: the password may have to be asked
    /// for after all, or was wrong. Called with `promptLock` held.
    private func ask(_ request: Request, until deadline: Date) throws -> Approval? {
        var passwordOnly = !fingerprintOpens(request.group)
        var chosen: AccessChoice?
        var problem: String?
        while true {
            try check(request)
            let shrugToo = !engine.isUnlocked
            // It may have been deleted while it waited for its turn.
            if !shrugToo { try engine.requireFile(request.path) }
            let options = options(for: request)
            guard let choice = chosen ?? options.first?.choice else { throw Refused.no }
            var answer = AccessAnswer.allow(choice, .fingerprint)
            if let prompter = engine.prompter {
                let question = AccessQuestion(headline: headline(request), details: details(request, shrugToo: shrugToo),
                                              options: options, selected: choice, waiting: waitingBehind(),
                                              proof: passwordOnly ? .password : .fingerprint,
                                              instruction: passwordOnly ? Asking.passwordInstruction : nil, problem: problem)
                guard let given = try self.answer(to: question, from: prompter, request, until: deadline, unless: {
                    given(request) != nil
                }) else { return nil }
                answer = given
            } else if passwordOnly {
                // Asked for a fingerprint already, and the owner wanted to give the password instead.
                if chosen != nil { refuse(request.key) }
                throw Refused.passwordFirst
            }
            guard case .allow(let choice, let proof) = answer, options.contains(where: { $0.choice == choice }) else {
                throw stayedLocked(request, .no)
            }
            chosen = choice
            do {
                let (key, stamp) = try groupKey(choice, proof, request, shrugToo: shrugToo, until: deadline)
                return try open(choice, request, group: key, stamp: stamp)
            } catch is PasswordNeeded {
                passwordOnly = true
            } catch let e as WrongPassword {
                problem = e.reason
            } catch let e as TouchIDError {
                try check(request)
                if case .timedOut = e { throw stayedLocked(request, .nobodyAnswered) }
                throw stayedLocked(request, .no)
            } catch let e as Refused {
                throw e
            } catch {
                throw stayedLocked(request, Refused(description: "\(error)"), event: "\(error)")
            }
        }
    }

    /// Asks the owner for the key's passphrase until it's the right one. Called with `promptLock` held.
    private func askPassphrase<Key>(_ request: Request, until deadline: Date, _ isKnown: () -> Bool,
                                    _ open: (SecretBytes, _ stamp: Int) throws -> Key) throws -> Key? {
        guard let prompter = engine.prompter else { throw stayedLocked(request, .no) }
        var problem: String?
        while true {
            try check(request)
            let question = AccessQuestion(headline: headline(request), details: details(request, shrugToo: false), options: [],
                                          selected: .once, waiting: waitingBehind(), proof: .passphrase,
                                          instruction: passphraseInstruction(request), problem: problem)
            guard let answer = try answer(to: question, from: prompter, request, until: deadline, unless: isKnown) else { return nil }
            guard case .passphrase(let text) = answer else { throw stayedLocked(request, .no) }
            do {
                return try open(SecretBytes(text), try stamp(request))
            } catch let e as SSHKeyError where e == .wrongPassphrase {
                problem = e.description
            } catch is CancellationError {
                try check(request)
                throw Refused.unneeded
            }
        }
    }

    /// Shows the question and waits for its answer. Nil: it's no longer needed, because what it's
    /// about `isGiven`: the file was opened by hand meanwhile.
    private func answer(to question: AccessQuestion, from prompter: AccessPrompter, _ request: Request,
                        until deadline: Date, unless isGiven: () -> Bool) throws -> AccessAnswer? {
        var given: AccessAnswer?
        prompter.show(question) { [state] answer in
            state.lock()
            given = given ?? answer
            state.broadcast()
            state.unlock()
        }
        defer { prompter.close() }
        var told = question.waiting
        while true {
            state.lock()
            if given == nil && locks == request.locks { state.wait(until: min(deadline, Date().addingTimeInterval(pace))) }
            let answer = given
            state.unlock()
            try check(request)
            if let answer { return answer }
            if isGiven() { return nil }
            if deadline <= Date() { throw stayedLocked(request, .nobodyAnswered) }
            let behind = waitingBehind()
            if behind != told { prompter.waiting(behind) }
            told = behind
        }
    }

    private struct WrongPassword: Error { let reason: String }

    /// The group's key, which the owner's fingerprint or password opens, and `Access.locks` from
    /// when it was given. Nil for the default group: it's open, and only the owner's word is needed.
    private func groupKey(_ choice: AccessChoice, _ proof: AccessProof, _ request: Request, shrugToo: Bool,
                          until deadline: Date) throws -> (SymmetricKey?, stamp: Int) {
        let isOver = { (try? self.check(request)) == nil }
        var context: LAContext?
        switch proof {
        case .fingerprint: break
        case .authenticated(let accepted): context = accepted
        case .password(let password):
            do {
                if let group = request.group { return try engine.groupKey(group, password: password, isOver: isOver) }
                _ = try engine.readKeys(password: password)
                return (nil, try stamp(request))
            } catch let e as ShrugError {
                throw WrongPassword(reason: e.description)
            }
        }
        let reason = (shrugToo ? "unlock Shrug and " : "") + reason(choice, request)
        let timeout = max(1, deadline.timeIntervalSinceNow)
        if let group = request.group {
            return try engine.groupKeyWithTouchID(group, reason: reason, timeout: timeout, context: context, isOver: isOver)
        }
        try engine.unlockWithTouchID(reason: reason, timeout: timeout, context: context, isOver: isOver)
        return (nil, try stamp(request))
    }

    /// `Access.locks` now, unless the request is over: a lock before this shows here, and a later one by the stamp.
    private func stamp(_ request: Request) throws -> Int {
        let stamp = engine.access.locks
        try check(request)
        return stamp
    }

    /// Opens what the owner chose, and no more. A lock since `stamp` wins.
    private func open(_ choice: AccessChoice, _ request: Request, group key: SymmetricKey?, stamp: Int) throws -> Approval? {
        try engine.requireFile(request.path)
        if choice == .group, let group = request.group, let key {
            try engine.openGroup(group, key: key, stamp: stamp)
            return nil
        }
        let access = engine.access!
        let fileKey = try key.flatMap { try engine.fileKey(request.path, group: $0) }
        let name = Engine.shown(GroupPath.shown(request.path))
        switch choice {
        case .once:
            let once = Approval(permit: key == nil ? .group : .file(fileKey)) { access.locks == stamp }
            guard once.stands() else { throw LockedMeanwhile(what: name) }
            engine.event(request.use.isSigning ? "Let \(request.asker) sign once with \(name)" : "Let \(request.asker) read \(name) once",
                         log: "let one program have a file once")
            return once
        case .briefly:
            try access.add(.everyone, request.path, key: fileKey, signOnly: false,
                           until: engine.clock.now().addingTimeInterval(Access.brief), stamp: stamp)
            access.record(request.path, for: nil, how: .briefly)
            engine.event("Opened \(name) to every program for \(Int(Access.brief)) seconds", log: "opened a file for a few seconds")
        case .terminal:
            guard let terminal = request.caller?.terminal, let place = request.caller?.place else { throw Refused.no }
            try access.add(.terminal(terminal), request.path, key: fileKey, signOnly: request.use.isSigning, until: nil,
                           place: place, stamp: stamp)
            engine.event("Let programs in \(place) \(request.use.isSigning ? "sign with" : "read") \(name)", log: "opened a file to a terminal")
        case .file, .group:
            try access.add(.everyone, request.path, key: fileKey, signOnly: false, until: nil, stamp: stamp)
            engine.event("Unlocked \(name) for every program", log: "unlocked a file")
        }
        return nil
    }

    // MARK: - Waiting

    /// Throws if nobody needs the answer any more, or nobody can give it.
    private func check(_ request: Request) throws {
        if hasLocked(since: request) { throw Refused.shrugLocked }
        if request.isGone() { throw Refused.unneeded }
        if isAway(for: request) { throw Refused.away }
    }

    private func hasLocked(since request: Request) -> Bool { state.withLock { locks } != request.locks }

    /// Waits until `isDone`, which is asked with `state` held.
    private func wait(_ request: Request, by latest: Date?, until isDone: () -> Bool) throws {
        while true {
            try check(request)
            state.lock()
            let done = isDone()
            // Now and then to look whether the program is still there.
            if !done && locks == request.locks { state.wait(until: min(latest ?? .distantFuture, Date().addingTimeInterval(pace))) }
            state.unlock()
            if done { return }
            if let latest, latest <= Date() { throw Refused.tooLate }
        }
    }

    /// Takes `promptLock`, for the caller to unlock, unless `check` throws meanwhile.
    private func takePrompt(by latest: Date?, unless check: () throws -> Void) throws {
        while !engine.promptLock.lock(before: min(latest ?? .distantFuture, Date().addingTimeInterval(pace))) {
            if let latest, latest <= Date() { throw Refused.tooLate }
            try check()
        }
    }

    private func waitingBehind() -> Int {
        state.lock()
        defer { state.unlock() }
        return max(0, questions.count - 1)
    }

    // MARK: - Refusing

    /// `group` nil: Shrug itself.
    private func fingerprintOpens(_ group: String?) -> Bool {
        guard let group else { return engine.touchID.isEnrolled }
        return engine.groupTouch(group)?.isEnrolled == true
    }

    private func refuseIfJustRefused(_ key: Key) throws {
        let now = engine.clock.now()
        state.lock()
        defer { state.unlock() }
        if let until = refusedUntil[key], until > now { throw Refused.justNow }
    }

    /// The same request isn't asked about again right away. A program tries more than once (one
    /// refused read through ~/Shrug is up to five of them).
    private func refuse(_ key: Key) {
        let now = engine.clock.now()
        state.lock()
        refusedUntil = refusedUntil.filter { $0.value > now }
        refusedUntil[key] = now.addingTimeInterval(Asking.cooldown)
        state.unlock()
    }

    /// The owner was asked, and the file didn't open. `event` says why, if that isn't the owner's choice.
    private func stayedLocked(_ request: Request, _ refused: Refused, event: String? = nil) -> Refused {
        refuse(request.key)
        let name = Engine.shown(GroupPath.shown(request.path))
        let tried = request.caller == nil ? "a program tried to read it" : "\(request.asker) asked for it"
        // The file may be open to this Mac's programs: then it didn't stay locked.
        let (said, line) = request.mayBeOpen
            ? ("Didn't let \(request.asker) sign with \(name)", "refused to sign with an SSH key")
            : ("\(name) stayed locked: \(tried)", "a file stayed locked")
        engine.event(event ?? said, log: line)
        return refused
    }

    /// Whether the lock screen or the login window is up, or another user is at the screen.
    /// The first refusal for it is recorded, not every one: a program that keeps trying would
    /// fill the log. The screen being yours again (or an unlock) starts over. Not knowing
    /// (outside a login session) isn't away: Shrug asks, as it always has.
    private func isAway(event: @autoclosure () -> String) -> Bool {
        guard let now = engine.screen.current() else { return false }
        let away = now.locked || !now.ours
        state.lock()
        let first = away && !refusedWhileAway
        refusedWhileAway = away
        state.unlock()
        if first { engine.event(event(), log: "stayed locked while away from the screen") }
        return away
    }

    private func isAway(for request: Request) -> Bool {
        isAway(event: request.mayBeOpen
            ? "Didn't let \(request.asker) sign with \(Engine.shown(GroupPath.shown(request.path))) while you were away"
            : "Stayed locked while you were away: \(why(request).then)")
    }

    /// Shrug locked: every question is over, and every request that waits. No file's name stays.
    /// Called with `engine.lock` held, so that whoever finds it unlocked after this has asked anew.
    func locked() {
        state.lock()
        locks += 1
        refusedUntil = refusedUntil.filter { [.shrug, .network].contains($0.key.what) }
        state.broadcast()
        state.unlock()
    }

    /// Shrug unlocked: earlier refusals no longer hold. Called with `engine.lock` held.
    func unlocked() {
        state.lock()
        refusedUntil = [:]
        refusedWhileAway = false
        state.unlock()
    }

    /// The screen is yours again. Called with `engine.lock` held.
    func backAtScreen() {
        state.lock()
        refusedWhileAway = false
        state.unlock()
    }
}

// MARK: - The words

extension Asking {
    /// A path as it's typed: "~/Shrug/prod/synced/kube/config".
    private func shown(_ path: String) -> String {
        Engine.shown(engine.paths.contract(engine.paths.mount) + "/" + GroupPath.shown(path))
    }

    private func why(_ request: Request) -> Why {
        if request.caller == nil { return why("read", shown(request.path)) }
        let asked = "\(request.asker) asked for \(shown(request.path))"
        return Why(now: asked, then: asked)
    }

    static let passwordInstruction = "Touch ID can't be used for this right now. Enter your Shrug password."

    private func passphraseInstruction(_ request: Request) -> String {
        "Enter the key's passphrase. Shrug keeps it only in memory, until "
            + (request.group.map { "you lock the key or the group \($0), Shrug locks, " } ?? "Shrug locks ") + "or the key file changes."
    }

    private func headline(_ request: Request) -> String {
        let key = "an SSH key" + (request.needsPassphrase ? " that has a passphrase" : "")
        return switch request.use {
        case .read, .run: "\(request.caller == nil ? "A program" : request.asker) wants to read a file in a locked group"
        case .sign(let user?, _, _): "\(request.asker) wants to sign in as \(Engine.shown(user, limit: 40)) with \(key)"
        case .sign: "\(request.asker) wants to sign data with \(key)"
        }
    }

    private func details(_ request: Request, shrugToo: Bool) -> [String] {
        let isLocked = request.group.map { !engine.isGroupOpen($0) } ?? false
        var details = ["\(request.use.isSigning ? "Key" : "File"): \(shown(request.path))",
                       "Group: \(request.group ?? GroupPath.defaultName)\(isLocked ? " (locked)" : "")"]
        guard let caller = request.caller else {
            return details + ["The program is opening the file through ~/Shrug, so Shrug can't tell which program it is."]
        }
        switch request.use {
        case .sign(_, let server?, _): details.append("Server key: \(Engine.shown(server))")
        // A login, to a server that hasn't proved who it is.
        case .sign(user: _?, server: nil, _): details.append("Server: unknown")
        case .read, .run, .sign: break
        }
        details.append("Asked by: \(caller.origin)")
        details.append("Program: \(request.program ?? caller.described(caller.chain[0]))")
        if request.use.isForwarded {
            details.append("The request comes through a server you're signed in to (agent forwarding)"
                + (request.needsPassphrase ? "." : ", so Once is the only choice."))
        }
        if shrugToo {
            details.append("Shrug is locked. Allowing this also unlocks Shrug, which opens the default group to every program.")
        }
        return details
    }

    private func options(for request: Request) -> [AccessQuestion.Option] {
        let isSigning = request.use.isSigning
        var exposed = ""
        if case .run = request.use {
            exposed = " While the command runs, your other programs can also read the secret from the command's environment variables."
        }
        let only = switch request.use {
        case .read: "Only \(request.asker), this one time."
        case .run: "Only this command, this one time."
        case .sign: "Only \(request.asker), for this one signature. The key stays in Shrug."
        }
        let once = AccessQuestion.Option(.once, "Once", only + exposed)
        guard let group = request.group, !request.use.isForwarded else { return [once] }
        var options: [AccessQuestion.Option] = []
        if let caller = request.caller {
            options.append(once)
            if caller.terminal != nil, let place = caller.place {
                options.append(.init(.terminal, "This terminal", isSigning
                    ? "Programs in \(place) can sign with this key until that terminal closes, you lock the key, or Shrug locks. "
                        + "The key stays in Shrug."
                    : "Programs in \(place) can read the file until that terminal closes, you lock the file, or Shrug locks."
                        + exposed))
            }
        } else {
            options.append(.init(.briefly, "Open briefly",
                                 "Any program can read the file for \(Int(Access.brief)) seconds. Then it locks again."))
        }
        return options + [
            .init(.file, "Unlock file",
                  "Any program can read the file until you lock it or Shrug locks. "
                      + "Changing it means unlocking the whole group."),
            .init(.group, "Unlock \(group)",
                  "Any program can read and change every file in \(group) until you lock the group or Shrug locks."),
        ]
    }

    /// For the system's Touch ID dialog, after "Shrug is trying to": the choice in words.
    private func reason(_ choice: AccessChoice, _ request: Request) -> String {
        let path = shown(request.path)
        let isSigning = request.use.isSigning
        let because = request.caller == nil ? "a program wants to read it" : "\(request.asker) asked for it"
        return switch choice {
        case .once: isSigning ? "let \(request.asker) sign once with the SSH key \(path)" : "let \(request.asker) read \(path) once"
        case .briefly: "open \(path) to every program for \(Int(Access.brief)) seconds because \(because)"
        case .terminal: "let programs in \(request.caller?.place ?? "this terminal") \(isSigning ? "sign with the SSH key" : "read") \(path)"
        case .file: "unlock \(path) for every program because \(because)"
        case .group: "unlock \(request.group ?? "Shrug") because \(why(request).now)"
        }
    }
}

extension AccessUse {
    var isSigning: Bool {
        if case .sign = self { return true }
        return false
    }

    /// From another computer, through a server the owner is signed in to.
    var isForwarded: Bool {
        if case .sign(_, _, forwarded: true) = self { return true }
        return false
    }
}

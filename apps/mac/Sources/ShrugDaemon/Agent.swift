import Foundation
import ShrugCore
import ShrugSSH

/// A file in one of the `ssh` folders, as it was when Shrug last read it.
struct SSHKeyRecord: Codable, Equatable {
    /// As the store keeps it: "prod/synced/ssh/deploy".
    var path: String
    /// The public key in base64. Nil: a file the agent has nothing to offer from, such as ssh's own
    /// config, or a key in a format that can't be used here.
    var blob: String?
    /// Differs once the file has changed.
    var seen: String
    /// You have had the notice that this key's passphrase can't be used, or that a link gets in the way.
    var toldOfPassphrase = false
    var toldOfLink = false
}

/// The SSH agent: signs in for ssh and git with keys kept in Shrug, which never leave it.
///
/// It offers the private keys that lie directly in the `ssh` folder of a group's synced/, local/ or
/// remote/, where `shrug add ~/.ssh/<key>` puts them. Which public key belongs to which file is
/// learned by reading the file, while its group is unlocked, and kept in the settings: so a
/// locked group's keys are offered too, and only a signature needs the group's, or the owner's
/// answer (see Asking).
///
/// A key with a passphrase tells its public key without it. To sign, the passphrase comes from the
/// owner, who gives it once until it's forgotten (see Passphrases), or for a file that is open to every
/// program it can stay with macOS (see Keychain).
///
/// While Shrug is locked, only the public keys stay in memory. Every `ssh` lists the keys
/// first, and that would otherwise ask to unlock without being able to say who wants it.
final class Agent {
    unowned let engine: Engine

    static let folders = ["local/ssh", "remote/ssh", "synced/ssh"]
    static let maxKeySize: Int64 = 1 << 16
    /// How long to wait after a file couldn't be fetched, before trying any again.
    static let fetchPause: TimeInterval = 60

    let passphrases: Passphrases
    let keychain: Keychain

    /// Held while files are fetched to learn their keys, which can take long. Taken before any other lock.
    private let fetching = NSLock()
    /// Guarded by `fetching`.
    private var nextFetch = Date.distantPast
    /// Held while the records are brought up to date. Taken before any lock but that.
    private let learning = NSLock()
    /// Guards the state below. Nothing is called while it's held.
    private let lock = NSLock()
    private var server: SSHAgentServer?
    /// The public keys offered when Shrug was last unlocked, in base64. Nil: it hasn't been.
    private var remembered: [String]?

    init(engine: Engine) {
        self.engine = engine
        passphrases = Passphrases(engine: engine)
        keychain = Keychain(engine: engine)
    }

    /// The owner locked these files.
    func locked(where isLocked: (String) -> Bool) {
        passphrases.forget(where: isLocked)
        keychain.stop(where: isLocked)
    }

    // MARK: - Lifecycle

    /// Shrug works without its agent, so a failure is only told.
    func start() {
        let server = SSHAgentServer(socketPath: engine.paths.agentSocket, identities: { [weak engine] in
            withExtendedLifetime(engine) { engine?.agent.identities() ?? [] }
        }, sign: { [weak engine] request in
            withExtendedLifetime(engine) { engine?.agent.answer(request) }
        })
        server.log = { [weak engine] in engine?.log($0) }
        do {
            try server.start()
        } catch {
            return engine.event("The SSH agent couldn't start: \(error)", log: "the SSH agent couldn't start")
        }
        lock.withLock { self.server = server }
    }

    func stop() {
        let running = lock.withLock {
            defer { server = nil }
            return server
        }
        running?.stop()
    }

    /// Where ssh finds the agent, and how many keys it offers. Nil: it isn't running.
    var info: (socket: String, keys: Int)? {
        lock.withLock { server }.map { ($0.socketPath, offered().count) }
    }

    // MARK: - Which keys there are

    /// Every second while Shrug is unlocked, on a thread of its own: reading a file can wait for
    /// whoever is changing it, or for the storage.
    func tick() {
        guard learning.try() else { return }
        let elsewhere = learn()
        learning.unlock()
        if !elsewhere.isEmpty { fetch(elsewhere) }
    }

    private func learnNow() { learning.withLock { _ = learn() } }

    /// Reads the files that are new or changed, in the groups that are unlocked. What is known of a
    /// locked group's files stays, for as long as they are there. Returns the files that would have
    /// to be fetched first.
    private func learn() -> [String] {
        guard let store = engine.store, let state = engine.stateCopy() else { return [] }
        passphrases.forgetChanged(in: store)
        let before = state.sshKeys ?? []
        let known = Dictionary(before.map { ($0.path, $0) }, uniquingKeysWith: { first, _ in first })
        let open = store.openGroups
        var elsewhere: [String] = []
        var records = before.filter { record in
            guard let group = GroupPath.group(of: record.path), !open.contains(group) else { return false }
            return store.hasGroup(group) && store.entry(record.path)?.kind == .file
        }
        for group in [""] + open.map({ $0 + "/" }) {
            for folder in Agent.folders.map({ group + $0 }) {
                for name in store.children(folder) where !name.hasSuffix(".pub") && !Store.isScratch(name) {
                    let path = folder + "/" + name
                    guard let entry = store.entry(path), entry.kind == .file else { continue }
                    var record = known[path]
                    if record?.seen != Agent.seen(entry) {
                        if store.hasLocalCopy(path, entry) || !Agent.canBeKey(entry) {
                            // Nil: its group locked just now, or the disk failed. Looked at again.
                            record = (try? look(at: path, entry, record) { try read(store, path) }) ?? record
                        } else {
                            elsewhere.append(path)
                        }
                    }
                    if let record { records.append(record) }
                }
            }
        }
        for i in records.indices where records[i].blob != nil && !records[i].toldOfLink {
            records[i].toldOfLink = tellOfLink(to: records[i].path, state)
        }
        records.sort { $0.path < $1.path }
        // Locked meanwhile, the store is empty: that says nothing about the keys.
        guard engine.store === store else { return [] }
        if records != before { engine.updateState { $0.sshKeys = records } }
        let blobs = Agent.offered(records, open).compactMap(\.blob)
        lock.withLock { remembered = blobs }
        return elsewhere
    }

    /// Learns the keys in remote/ whose files aren't on this Mac. Nothing waits for it.
    private func fetch(_ paths: [String]) {
        guard fetching.try() else { return }
        defer { fetching.unlock() }
        guard engine.clock.now() >= nextFetch else { return }
        for path in paths {
            guard let store = engine.store, store.isOpen(GroupPath.group(of: path)), let entry = store.entry(path) else { continue }
            let known = engine.stateCopy()?.sshKeys?.first { $0.path == path }
            // Another tick may have fetched it just now.
            if known?.seen == Agent.seen(entry) { continue }
            let record = try? look(at: path, entry, known) { try engine.contents(path, .group) }
            guard engine.store === store, store.isOpen(GroupPath.group(of: path)) else {
                // It may have come after a lock dropped the rest.
                engine.replicator.forget()
                continue
            }
            guard let record else {
                nextFetch = engine.clock.now().addingTimeInterval(Agent.fetchPause)
                continue
            }
            learning.withLock {
                engine.updateState { $0.sshKeys = ($0.sshKeys ?? []).filter { $0.path != path } + [record] }
            }
        }
        learnNow()
    }

    /// Differs once the file has changed, but not when it's uploaded. The number in front changes when
    /// Shrug learns to use more keys, so that every file is looked at again.
    static func seen(_ e: Entry) -> String { "2 \(e.gen) \(e.size) \(e.editedAt.timeIntervalSince1970)" }

    private static func canBeKey(_ e: Entry) -> Bool { (1...maxKeySize).contains(e.size) }

    /// What there is to know of a file that is new or has changed. Throws if `read` does.
    private func look(at path: String, _ entry: Entry, _ known: SSHKeyRecord?, _ read: () throws -> Data) throws -> SSHKeyRecord {
        var record = known ?? SSHKeyRecord(path: path, seen: "")
        record.seen = Agent.seen(entry)
        record.blob = nil
        guard Agent.canBeKey(entry) else { return record }
        var contents = try read()
        defer { Wipe.data(&contents) }
        do {
            record.blob = try Agent.publicKey(in: contents).blob.base64EncodedString()
            // Whatever the notice said, it's no longer so.
            if record.toldOfPassphrase {
                let notice = shown(path) + Agent.hasPassphrase
                engine.updateState { $0.notices.removeAll { $0.hasPrefix(notice) } }
            }
            record.toldOfPassphrase = false
        } catch SSHKeyError.passphraseProtected {
            if !record.toldOfPassphrase { engine.notify(passphraseNotice(path)) }
            record.toldOfPassphrase = true
        } catch is SSHKeyError {
            // Not a key, or one that can't be used here.
        }
        return record
    }

    private static func publicKey(in contents: Data) throws -> SSHPublicKey {
        do {
            return try SSHPrivateKey(contents: contents).publicKey
        } catch SSHKeyError.needsPassphrase(let publicKey) {
            return publicKey
        }
    }

    /// A file in an unlocked group, whose content is on this Mac.
    private func read(_ store: Store, _ path: String) throws -> Data {
        let l = store.fileLock(path)
        l.lock()
        defer { l.unlock() }
        return try store.open(path, writable: false).read(offset: 0, count: Int(Agent.maxKeySize))
    }

    /// The keys to offer, one for each public key: of several files with the same one, a file that
    /// can be used without asking.
    private static func offered(_ records: [SSHKeyRecord], _ open: Set<String>) -> [SSHKeyRecord] {
        let isOpen = { (record: SSHKeyRecord) in GroupPath.group(of: record.path).map(open.contains) ?? true }
        var blobs: Set<String> = []
        return (records.filter(isOpen) + records.filter { !isOpen($0) }).filter { record in
            record.blob.map { blobs.insert($0).inserted } ?? false
        }
    }

    private func offered() -> [SSHKeyRecord] {
        guard let store = engine.store, let records = engine.stateCopy()?.sshKeys else { return [] }
        return Agent.offered(records, store.openGroups)
    }

    // MARK: - Listing

    /// What `ssh-add -L` shows. Asks only if Shrug hasn't been unlocked since it started: then it
    /// doesn't know any keys yet.
    func identities() -> [SSHPublicKey] {
        let mount = engine.paths.contract(engine.paths.mount)
        if !engine.isUnlocked, lock.withLock({ remembered }) == nil {
            guard engine.asking.unlockShrugForKeys(in: mount) else { return [] }
        }
        learnNow()
        let keys = offered()
        guard engine.isUnlocked else {
            return (lock.withLock { remembered } ?? []).compactMap { publicKey($0, "Shrug (locked)") }
        }
        return keys.compactMap { publicKey($0.blob, Engine.shown(mount + "/" + GroupPath.shown($0.path), limit: .max)) }
    }

    private func publicKey(_ blob: String?, _ comment: String) -> SSHPublicKey? {
        blob.flatMap { Data(base64Encoded: $0) }.flatMap { try? SSHPublicKey(blob: $0, comment: comment) }
    }

    // MARK: - Signing

    private func answer(_ request: SSHSignRequest) -> Data? {
        let socket = request.connection.fileDescriptor
        guard let caller = Caller(socket: socket) else { return nil }
        return sign(request.data, with: request.publicKeyBlob, flags: request.flags, for: caller, user: request.user,
                    server: request.destination?.fingerprint, forwarded: request.connection.isForwarded,
                    withdrawn: { request.isWithdrawn }, isStillThere: { caller.isStill(at: socket) })
    }

    /// Nil: refused. The private key is in memory only while this makes the signature.
    ///
    /// `user` is who the program signs in as (nil: the data isn't a login), and `server` the
    /// fingerprint of the server, if it proved who it is. `forwarded`: the request comes from
    /// another computer, through a server the owner is signed in to.
    func sign(_ data: Data, with publicKey: Data, flags: SSHSignFlags = [], for caller: Caller, user: String? = nil,
              server: String? = nil, forwarded: Bool = false, withdrawn: @escaping () -> Bool = { false },
              isStillThere: () -> Bool = { true }) -> Data? {
        let blob = publicKey.base64EncodedString()
        let program = caller.name
        // Nobody is asked about what can't be signed anyway: RSA with SHA-1, or a key Shrug doesn't have.
        guard let type = try? SSHPublicKey(blob: publicKey).type,
              type != "ssh-rsa" || !flags.isDisjoint(with: [.rsaSHA256, .rsaSHA512]) else { return nil }
        // Shrug locking ends the request, also before it has become a question.
        var store: Store?
        let isOver = { [engine] in withdrawn() || engine.store !== store }
        do {
            if !engine.isUnlocked {
                guard lock.withLock({ remembered })?.contains(blob) != false else { return nil }
                try engine.asking.unlockShrug(
                    for: caller, shownAs: program,
                    wanting: forwarded ? "an SSH key on behalf of a server you're signed in to" : "an SSH key",
                    withdrawn: withdrawn)
            }
            learnNow()
            store = engine.store
            guard store != nil, let record = offered().first(where: { $0.blob == blob }) else { return nil }
            let use = AccessUse.sign(user: user, server: server, forwarded: forwarded)
            let approval = try engine.asking.secret(record.path, for: caller, shownAs: program, use: use, withdrawn: isOver)
            guard let key = try privateKey(record, publicKey, approval, for: caller, use, isOver) else { return nil }
            let signature = try key.sign(data, flags: flags)
            // The program may have become another, and the owner may have taken it back.
            guard isStillThere(), !isOver(), approval.stands() else { return nil }
            let starter = caller.chain.dropFirst().first.map { ", started by \($0.name)" } ?? ""
            engine.access.record(record.path, for: caller, shownAs: program + starter, how: .signed)
            return signature
        } catch is Refused {
            return nil
        } catch is CancellationError {
            return nil
        } catch {
            // The error may name the file, so the log doesn't get it.
            if !isOver() { engine.event("Couldn't sign for \(program): \(error)", log: "a request to sign with an SSH key failed") }
            return nil
        }
    }

    /// The key an approval is for. Nil if the approval ended, or if the file has another key by now:
    /// it was replaced on another Mac while its group was locked. That one is offered from now on; the
    /// owner was asked about the old one.
    private func privateKey(_ record: SSHKeyRecord, _ publicKeyBlob: Data, _ approval: Approval, for caller: Caller, _ use: AccessUse,
                            _ isOver: @escaping () -> Bool) throws -> SSHPrivateKey? {
        guard let entry = engine.store?.entry(record.path) else { return nil }
        let found: SSHPublicKey?
        if Agent.canBeKey(entry) {
            var contents = try engine.contents(record.path, approval.permit)
            defer { Wipe.data(&contents) }
            guard !isOver(), approval.stands() else {
                // It may have come after a lock dropped the rest.
                engine.replicator.forget()
                return nil
            }
            do {
                let key = try SSHPrivateKey(contents: contents)
                if key.publicKey.blob == publicKeyBlob { return key }
                found = key.publicKey
            } catch SSHKeyError.needsPassphrase(let publicKey) {
                if publicKey.blob == publicKeyBlob {
                    return try protectedKey(record.path, Agent.seen(entry), contents, publicKey, for: caller, use,
                                            isOver: { isOver() || !approval.stands() })
                }
                found = publicKey
            } catch is SSHKeyError {
                found = nil
            }
        } else {
            found = nil
        }
        learning.withLock {
            engine.updateState { state in
                guard let i = state.sshKeys?.firstIndex(of: record) else { return }
                state.sshKeys?[i].blob = found?.blob.base64EncodedString()
            }
        }
        return nil
    }

    /// A key that needs its passphrase: the one the owner gave before, the one in macOS's keychain if
    /// every program can read the file already, or one that the owner is asked for now.
    private func protectedKey(_ path: String, _ seen: String, _ contents: Data, _ publicKey: SSHPublicKey, for caller: Caller,
                              _ use: AccessUse, isOver: @escaping () -> Bool) throws -> SSHPrivateKey {
        let isOver = { [engine] in isOver() || engine.store?.entry(path).map(Agent.seen) != seen }
        func open(_ passphrase: SecretBytes) throws -> SSHPrivateKey {
            try SSHPrivateKey(contents: contents, passphrase: passphrase, isCancelled: isOver)
        }
        func isOpenToAll() -> Bool { engine.store?.isOpen(GroupPath.group(of: path)) == true || engine.access.isUnlocked(path) }
        return try engine.asking.passphrase(path, for: caller, shownAs: caller.name, use: use, isOver: isOver, isKnown: { [passphrases] in
            passphrases.passphrase(path, seen: seen) != nil
        }, known: {
            if let passphrase = passphrases.passphrase(path, seen: seen) { return try open(passphrase) }
            let stamp = engine.access.locks
            guard !passphrases.isKnown(path, seen: seen), isOpenToAll() else { return nil }
            let isOver = { isOver() || !isOpenToAll() }
            if let key = keychain.key(path, publicKey.blob, isOver: isOver) { return key }
            if !isOver() { passphrases.remember(path, seen: seen, nil, stamp: stamp) }
            return nil
        }, open: { typed, stamp in
            let key = try open(typed)
            passphrases.remember(path, seen: seen, typed, stamp: stamp)
            // What gave the approval may have been taken back, which `stamp` doesn't show.
            if isOver() { passphrases.forget { $0 == path } }
            return key
        })
    }

    // MARK: - Notices

    /// For a key in a format whose passphrase can't be used here (see `SSHKeyError.passphraseProtected`).
    private func passphraseNotice(_ path: String) -> String {
        let path = shown(path)
        return path + Agent.hasPassphrase + " in a format that Shrug doesn't support, so its SSH agent can't offer the key. "
            + "To convert it, run 'ssh-keygen -p -f \(typed(path))'. You can keep the same passphrase, or leave the new one empty to remove it."
    }

    /// How that notice goes on after the path, also in earlier versions.
    private static let hasPassphrase = " has a passphrase"

    /// All of a path as ~/Shrug shows it.
    private func shown(_ path: String) -> String {
        Engine.shown(engine.paths.contract(engine.paths.mount) + "/" + GroupPath.shown(path), limit: .max)
    }

    /// Whether there is a link of Shrug's to the key, which the owner now knows about. Only a link
    /// into a group that locks makes ssh ask twice.
    private func tellOfLink(to path: String, _ state: LocalState) -> Bool {
        guard let group = GroupPath.group(of: path),
              let place = state.recorded.filter({ $0.value == path }).keys.min() else { return false }
        let link = Engine.shown(place, limit: .max)
        let socket = engine.paths.contract(URL(fileURLWithPath: engine.paths.agentSocket))
        engine.notify("\(link) is a link to an SSH key in \(group). ssh opens that file before it asks Shrug's SSH agent, "
            + "so you're asked about the file first. To sign in without the key leaving Shrug, run 'shrug remove \(typed(link))' "
            + "and point ssh at \(socket) (see the README).")
        return true
    }

    /// A path as it's typed in a shell. A file's name can come from any program or another Mac, and
    /// the notice asks the owner to copy it into a command.
    private func typed(_ path: String) -> String {
        path.map { $0.isLetter || $0.isNumber || "~/._-".contains($0) ? "\($0)" : "\\\($0)" }.joined()
    }
}

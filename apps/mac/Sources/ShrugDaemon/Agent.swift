import Foundation
import ShrugCore
import ShrugSSH

/// A file in one of the `ssh` folders, as it was when Shrug last read it.
struct SSHKeyRecord: Codable, Equatable {
    /// As the store keeps it: "prod/synced/ssh/deploy".
    var path: String
    /// The public key in base64. Nil: a file the agent has nothing to offer from, such as a key
    /// with a passphrase, or ssh's own config.
    var blob: String?
    /// Differs once the file has changed.
    var seen: String
    /// You have had the notice that this key has a passphrase, or that a link gets in the way.
    var toldOfPassphrase = false
    var toldOfLink = false
}

/// The SSH agent: signs in for ssh and git with keys kept in Shrug, which never leave it.
///
/// It offers the private keys that lie directly in the `ssh` folder of a group's synced/ or
/// local/, where `shrug add ~/.ssh/<key>` puts them. Which public key belongs to which file is
/// learned by reading the file, while its group is unlocked, and kept in the settings: so a
/// locked group's keys are offered too, and only a signature needs the group's, or the owner's
/// answer (see Asking).
///
/// While Shrug is locked, only the public keys stay in memory. Every `ssh` lists the keys
/// first, and that would otherwise ask to unlock without being able to say who wants it.
final class Agent {
    unowned let engine: Engine

    static let folders = ["local/ssh", "synced/ssh"]
    static let maxKeySize: Int64 = 1 << 16

    /// Held while the records are brought up to date. Taken before any other lock.
    private let learning = NSLock()
    /// Guards the state below. Nothing is called while it's held.
    private let lock = NSLock()
    private var server: SSHAgentServer?
    /// The public keys offered when Shrug was last unlocked, in base64. Nil: it hasn't been.
    private var remembered: [String]?

    init(engine: Engine) { self.engine = engine }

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
    /// whoever is changing it.
    func tick() {
        guard learning.try() else { return }
        defer { learning.unlock() }
        learn()
    }

    private func learnNow() {
        learning.lock()
        defer { learning.unlock() }
        learn()
    }

    /// Reads the files that are new or changed, in the groups that are unlocked. What is known of a
    /// locked group's files stays, for as long as they are there.
    private func learn() {
        guard let store = engine.store, let state = engine.stateCopy() else { return }
        let before = state.sshKeys ?? []
        let known = Dictionary(before.map { ($0.path, $0) }, uniquingKeysWith: { first, _ in first })
        let open = store.openGroups
        var records = before.filter { record in
            guard let group = GroupPath.group(of: record.path), !open.contains(group) else { return false }
            return store.hasGroup(group) && store.entry(record.path)?.kind == .file
        }
        for group in [""] + open.map({ $0 + "/" }) {
            for folder in Agent.folders.map({ group + $0 }) {
                for name in store.children(folder) where !name.hasSuffix(".pub") && !Store.isScratch(name) {
                    let path = folder + "/" + name
                    if let record = look(at: path, known[path], store) { records.append(record) }
                }
            }
        }
        for i in records.indices where records[i].blob != nil && !records[i].toldOfLink {
            records[i].toldOfLink = tellOfLink(to: records[i].path, state)
        }
        records.sort { $0.path < $1.path }
        // Locked meanwhile, the store is empty: that says nothing about the keys.
        guard engine.store === store else { return }
        if records != before { engine.updateState { $0.sshKeys = records } }
        let blobs = Agent.offered(records, open).compactMap(\.blob)
        lock.withLock { remembered = blobs }
    }

    private func look(at path: String, _ known: SSHKeyRecord?, _ store: Store) -> SSHKeyRecord? {
        guard let e = store.entry(path), e.kind == .file else { return nil }
        let seen = "\(e.gen) \(e.size) \(e.mtime.timeIntervalSince1970) \(e.version ?? "")"
        if let known, known.seen == seen { return known }
        var record = known ?? SSHKeyRecord(path: path, seen: seen)
        record.seen = seen
        record.blob = nil
        guard e.size > 0, e.size <= Agent.maxKeySize else { return record }
        do {
            record.blob = try key(store, path, .group).publicKey.blob.base64EncodedString()
        } catch SSHKeyError.passphraseProtected {
            if !record.toldOfPassphrase { tellOfPassphrase(path) }
            record.toldOfPassphrase = true
        } catch is SSHKeyError {
            // Not a key, or one that can't be used here.
        } catch {
            return known // its group locked just now, or the disk failed: looked at again
        }
        return record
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
        do {
            if !engine.isUnlocked {
                guard lock.withLock({ remembered })?.contains(blob) != false else { return nil }
                try engine.asking.unlockShrug(
                    for: caller, shownAs: program,
                    wanting: forwarded ? "an SSH key on behalf of a server you're signed in to" : "an SSH key",
                    withdrawn: withdrawn)
            }
            learnNow()
            guard let store = engine.store, let record = offered().first(where: { $0.blob == blob }) else { return nil }
            // Shrug locking ends the request, also before it has become a question.
            let isOver = { [engine] in withdrawn() || engine.store !== store }
            let approval = try engine.asking.secret(record.path, for: caller, shownAs: program,
                                                    use: .sign(user: user, server: server, forwarded: forwarded),
                                                    withdrawn: isOver)
            guard let key = try privateKey(store, record, approval.permit) else { return nil }
            let signature = try key.sign(data, flags: flags)
            // The program may have become another, and the owner may have taken it back.
            guard isStillThere(), !isOver(), approval.stands() else { return nil }
            let starter = caller.chain.dropFirst().first.map { ", started by \($0.name)" } ?? ""
            engine.access.record(record.path, for: caller, shownAs: program + starter, how: .signed)
            return signature
        } catch is Refused {
            return nil
        } catch {
            engine.log("a request to sign with an SSH key failed") // the error may name the file
            return nil
        }
    }

    /// Nil if the file has another key by now: it was replaced on another Mac while its group was
    /// locked. That one is offered from now on; the owner was asked about the old one.
    private func privateKey(_ store: Store, _ record: SSHKeyRecord, _ permit: Permit) throws -> SSHPrivateKey? {
        var found: SSHPrivateKey?
        do {
            found = try key(store, record.path, permit)
        } catch is StaleFileKey {
            engine.access.changed(record.path)
            return nil
        } catch is SSHKeyError {}
        let blob = found?.publicKey.blob.base64EncodedString()
        if blob == record.blob { return found }
        learning.lock()
        defer { learning.unlock() }
        engine.updateState { state in
            guard let i = state.sshKeys?.firstIndex(of: record) else { return }
            state.sshKeys?[i].blob = blob
        }
        return nil
    }

    /// Reads a file in synced/ or local/, whose content is always on this Mac.
    private func key(_ store: Store, _ path: String, _ permit: Permit) throws -> SSHPrivateKey {
        let l = store.fileLock(path)
        l.lock()
        defer { l.unlock() }
        let file: EncryptedFile
        switch permit {
        case .group: file = try store.open(path, writable: false)
        case .file(let key?): file = try store.open(path, key: key)
        case .file(nil): throw SSHKeyError.notAPrivateKey // it was empty
        }
        guard file.size <= Agent.maxKeySize else { throw SSHKeyError.notAPrivateKey }
        var contents = try file.read(offset: 0, count: Int(file.size))
        defer { Wipe.data(&contents) }
        return try SSHPrivateKey(contents: contents)
    }

    // MARK: - Notices

    private func tellOfPassphrase(_ path: String) {
        let path = Engine.shown(engine.paths.contract(engine.paths.mount) + "/" + GroupPath.shown(path), limit: .max)
        engine.notify("\(path) has a passphrase, so Shrug's SSH agent can't offer it. Shrug already encrypts the file, "
            + "so you can remove the passphrase with 'ssh-keygen -p -f \(typed(path))', or keep using the file directly.")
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

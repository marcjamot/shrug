import Darwin
import Foundation
import ShrugCore
import ShrugNFS

/// One program's connection to Shrug's socket, for the requests that depend on who asks.
struct IPCConnection {
    let socket: Int32
    /// Nil: it was gone already.
    private let opener: Caller.Peer?

    /// Right after it was accepted, before anything is read from it.
    init(_ socket: Int32) {
        self.socket = socket
        opener = Caller.Peer(at: socket)
    }

    /// Whoever asks, once the whole request has been read. Nil if that can't be told. Also nil if
    /// another program than the one that opened the connection was the last to use it: it may only
    /// have been handed the socket, and not know what it was part of.
    ///
    /// Who to name to the owner, not a proof of identity: a program that manages to turn into another
    /// before its connection is accepted is taken for that one.
    var caller: Caller? {
        guard let opener, let caller = Caller(socket: socket), caller.isSame(opener) else { return nil }
        return caller
    }
}

/// Answers `shrug` over the Unix socket.
///
/// Other programs can't keep `shrug lock` out by filling the socket: a request has to come at once, the
/// connection that has waited longest for its program to send or to read makes room for a new one, and
/// only some of the requests that can wait for the owner or the storage are taken at a time.
final class IPCServer {
    /// Requests are one short JSON line.
    static let requestLimit = 1 << 16
    static let maxConnections = 32
    /// How many more than `maxWaiting` for those that the Shrug password answers: the owner has just typed it.
    static let maxWaitingWithPassword = 2

    let socketPath: String
    unowned let engine: Engine
    /// How many connections can be requests that may have to wait.
    var maxWaiting = 24
    /// How many milliseconds a program can pause while it sends its request.
    var requestTimeout = 3000
    private var acceptor: AcceptLoop?
    /// Guards what follows.
    private let lock = NSLock()
    /// The connections that wait for their program: to send its request, or to read the answer. The one
    /// that has waited longest is first.
    private var idle: [Int32] = []
    private var answering = 0
    private var waiting = 0

    init(socket: String, engine: Engine) {
        socketPath = socket
        self.engine = engine
    }

    /// `beforeAccepting` runs once the socket is taken, before any request is handled.
    func start(beforeAccepting: () -> Void = {}) throws {
        let fd = try UnixSocket.listen(socketPath)
        beforeAccepting()
        acceptor = try AcceptLoop(listening: fd, name: "shrug.ipc") { [weak self] client in
            guard let self else { close(client); return }
            self.accepted(client)
        }
    }

    func stop() {
        acceptor?.stop()
        acceptor = nil
        unlink(socketPath)
    }

    private func accepted(_ client: Int32) {
        let connection = IPCConnection(client)
        // Only this user may talk to Shrug, a few commands at a time.
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(client, &uid, &gid) == 0, uid == getuid(), makeRoom(for: client) else {
            close(client)
            return
        }
        UnixSocket.ignoreHangups(client)
        var timeout = timeval(tv_sec: requestTimeout / 1000, tv_usec: Int32(requestTimeout % 1000 * 1000))
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        Thread { [weak self] in
            defer { close(client) }
            guard let self else { return }
            defer { self.lock.withLock { self.idle.removeAll { $0 == client } } }
            guard var line = UnixSocket.readLine(client, limit: IPCServer.requestLimit) else { return }
            // It may hold the Shrug password or the bucket's secret: overwritten once read.
            let decoded = try? JSONFile.decode(IPCRequest.self, from: line)
            Wipe.data(&line)
            guard self.startAnswering(client) else { return }
            let response: IPCResponse
            if let request = decoded {
                response = self.answer(request, from: connection)
            } else {
                response = IPCResponse(ok: false, message: "Bad request")
            }
            // The program may never read it.
            self.lock.withLock {
                self.answering -= 1
                self.idle.append(client)
            }
            try? UnixSocket.send(response, to: client)
            // Only once answered: stopping closes the socket and ends the process.
            if decoded?.cmd == "quit" { self.engine.onQuit?() }
        }.start()
    }

    /// False: every connection is being answered already.
    private func makeRoom(for client: Int32) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if idle.count + answering >= IPCServer.maxConnections {
            guard !idle.isEmpty else { return false }
            // Its own thread closes it.
            shutdown(idle.removeFirst(), SHUT_RDWR)
        }
        idle.append(client)
        return true
    }

    /// False: `client` had to make room before its request came.
    private func startAnswering(_ client: Int32) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let i = idle.firstIndex(of: client) else { return false }
        idle.remove(at: i)
        answering += 1
        return true
    }

    private func answer(_ request: IPCRequest, from connection: IPCConnection) -> IPCResponse {
        if ["status", "lock", "quit"].contains(request.cmd) { return engine.handle(request, from: connection) }
        let most = maxWaiting + (IPCServer.passwordAnswers(request) ? IPCServer.maxWaitingWithPassword : 0)
        let isFull = lock.withLock {
            if waiting >= most { return true }
            waiting += 1
            return false
        }
        if isFull { return IPCResponse(ok: false, message: "\(Refused.tooMany)") }
        defer { lock.withLock { waiting -= 1 } }
        return engine.handle(request, from: connection)
    }

    /// Whether the request brings the Shrug password to a command that then asks the owner nothing.
    /// Any program can add a password to the others, which don't look at it.
    private static func passwordAnswers(_ request: IPCRequest) -> Bool {
        guard request.args["password"] != nil else { return false }
        return ["unlock", "trust", "setup"].contains(request.cmd) || (request.cmd == "group" && request.args["do"] == "create")
    }
}

extension Engine {
    /// `connection` is what the request came over, for the commands that depend on who asks.
    func handle(_ r: IPCRequest, from connection: IPCConnection? = nil) -> IPCResponse {
        func ok(_ message: String) -> IPCResponse { IPCResponse(ok: true, message: message) }
        func outcome(_ o: Outcome) -> IPCResponse {
            switch o {
            case .done(let m): return ok(m)
            case .confirm(let links):
                return IPCResponse(ok: false, message: links.map { "\($0.path) -> \(GroupPath.shown($0.target))" }.joined(separator: "\n"),
                                   code: "confirm-links", list: links.map(\.path))
            }
        }
        func known() throws -> (caller: Caller, socket: Int32) {
            guard let connection, let caller = connection.caller else { throw Refused.unknown }
            return (caller, connection.socket)
        }
        func deliver(_ files: [String]?, _ errand: Errand) throws -> IPCResponse {
            let (caller, socket) = try known()
            guard let files, !files.isEmpty else { throw ShrugError("Bad request") }
            var found = try secrets(files, for: caller, errand) { caller.isStill(at: socket) }
            defer { for i in found.indices { Wipe.data(&found[i]) } }
            return IPCResponse(ok: true, message: "", secrets: found.map { $0.base64EncodedString() })
        }
        let a = r.args
        // For every command that can take a fingerprint: without it, the owner would seem to have asked.
        let requester = Requester(isOver: asking.lockedSinceNow()) {
            let caller = try known().caller
            return (caller.asker, self.asker(caller, .other(command: r.cmd)).name)
        }
        do {
            switch r.cmd {
            case "status":
                return IPCResponse(ok: true, message: "", status: status())
            case "unlock":
                if let file = a["file"] {
                    let said = try unlockFile(file, password: a["password"], for: requester)
                    disk.settle()
                    return ok(said)
                }
                if let group = a["group"], group != GroupPath.defaultName {
                    try unlockGroup(group, password: a["password"], for: requester)
                    disk.settle()
                    return ok("Unlocked \(group)")
                }
                try unlock(password: a["password"], for: requester)
                disk.settle() // so ~/ShrugDisk is there when the command returns
                return ok("Unlocked")
            case "lock":
                if let file = a["file"] { return ok(try lockFile(file)) }
                if let group = a["group"] {
                    guard group != GroupPath.defaultName else {
                        throw ShrugError("The default group locks with Shrug: 'shrug lock' locks everything")
                    }
                    return ok(try lockGroup(group))
                }
                lockNow("locked from the command line")
                return ok("Locked")
            case "get":
                return try deliver(a["path"].map { [$0] }, .get)
            case "run":
                let files = a["paths"].flatMap { try? JSONFile.decode([String].self, from: Data($0.utf8)) }
                return try deliver(files, .run(command: a["command"] ?? ""))
            case "group":
                switch a["do"] {
                case "create": return ok(try createGroup(a["name"] ?? "", password: a["password"]))
                case "delete": return ok(try deleteGroup(a["name"] ?? "", for: requester))
                default: return ok(try groupList(for: requester))
                }
            case "probe":
                let (config, creds) = try Engine.storageArgs(a)
                return IPCResponse(ok: true, message: "", code: try probe(config, creds) ? "has-vault" : "empty")
            case "setup":
                let (config, creds) = try Engine.storageArgs(a)
                let names = try setup(config, creds, password: a["password"] ?? "", deviceName: a["device"] ?? "",
                                      create: a["create"] == "1")
                disk.settle()
                return IPCResponse(ok: true, message: "Set up and unlocked", list: names)
            case "use":
                return outcome(try use(a["name"], approve: Engine.approvals(a), for: requester))
            case "add":
                let cls = a["class"].flatMap(FileClass.init(rawValue:))
                return outcome(try add(path: a["path"] ?? "", target: a["target"], cls: cls, group: a["group"], for: requester))
            case "remove":
                return ok(try remove(path: a["path"] ?? "", for: requester))
            case "links":
                return ok(try links(for: requester))
            case "trust":
                return ok(try trust(name: a["name"], password: a["password"], for: requester))
            case "untrust":
                return ok(try untrust(name: a["name"], for: requester))
            case "notices":
                try requireUnlocked("unlock Shrug to see the notices", for: requester)
                guard a["clear"] == "1" else {
                    let notes = stateCopy()?.notices ?? []
                    return ok(notes.isEmpty ? "No notices." : notes.joined(separator: "\n"))
                }
                let cleared = clearNotices()
                guard !cleared.isEmpty else { return ok("No notices to clear.") }
                let head = cleared.count == 1 ? "Cleared 1 notice:" : "Cleared \(cleared.count) notices:"
                return ok(([head] + cleared.map { "  " + $0 }).joined(separator: "\n"))
            case "login":
                guard let set = a["set"] else { return ok(loginItem.state) }
                return ok(try openAtLogin(set == "on"))
            case "quit":
                return ok("Quitting") // and then the app stops (see `accepted`)
            default:
                return IPCResponse(ok: false, message: "Unknown command '\(r.cmd)'")
            }
        } catch let e as PasswordNeeded {
            // Touch ID can't unlock for this (or isn't set up): the command line asks for the
            // Shrug password, unlocks with it and tries again.
            return IPCResponse(ok: false, message: e.description, code: "password-needed", list: e.group.map { [$0] })
        } catch {
            return IPCResponse(ok: false, message: "\(error)")
        }
    }

    /// "approve" is JSON: ["~/.ssh/config"], the links you agreed to place on this Mac. Missing
    /// means you haven't been asked yet; an empty list means you said no for now.
    static func approvals(_ a: [String: String]) -> Set<String>? {
        guard let json = a["approve"], let paths = try? JSONFile.decode([String].self, from: Data(json.utf8)) else {
            return nil
        }
        return Set(paths)
    }

    static func storageArgs(_ a: [String: String]) throws -> (StorageConfig, Credentials?) {
        guard let json = a["storage"], let config = try? JSONFile.decode(StorageConfig.self, from: Data(json.utf8)) else {
            throw ShrugError("No storage given")
        }
        var creds: Credentials?
        if let id = a["access-id"], let secret = a["secret"], !id.isEmpty { creds = Credentials(accessID: id, secret: secret) }
        return (config, creds)
    }

    /// While locked, nothing that could name a file.
    public func status() -> StatusInfo {
        var base = StatusInfo(setUp: paths.isSetUp, unlocked: isUnlocked, touchID: touchID.isEnrolled, mounted: mounted,
                              mount: paths.mount.path)
        base.disk = disk.status(unlocked: false)
        base.opensAtLogin = opensAtLogin
        guard let st = stateCopy(), let store = store else { return base }
        var info = base
        info.device = st.deviceName
        info.macs = st.macs
        info.profile = st.profile
        info.storage = st.storage.summary
        info.online = replicator.online
        info.lastSync = replicator.lastSync
        info.problem = replicator.problem
        info.waiting = store.waitingCount + (st.profileDirty ? 1 : 0)
        info.links = linkInfos()
        info.notices = st.notices
        let trusted = st.trusted ?? []
        info.trusted = trusted.map(\.name)
        info.trustedHere = trustedNetwork(among: trusted)?.name
        info.held = heldOpenBy
        info.disk = disk.status(unlocked: true)
        info.groups = groupInfos()
        info.open = access.open(hiding: store.openGroups)
        let received = access.received()
        info.received = received.list
        info.receivedBefore = received.more
        info.agent = agent.info.map { AgentInfo(socket: $0.socket, keys: $0.keys) }
        lock.lock()
        info.lastEvent = lastEventText
        lock.unlock()
        return info
    }
}

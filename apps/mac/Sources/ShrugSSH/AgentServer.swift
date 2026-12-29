import Darwin
import Foundation

/// An SSH agent on a Unix socket (OpenSSH's PROTOCOL.agent). It lists keys and passes on
/// requests to sign; adding, removing and locking keys is refused. Only programs of this user
/// can connect. Every connection has its own thread, so one waiting for the user to answer
/// never blocks others.
public final class SSHAgentServer {
    enum Message {
        static let failure: UInt8 = 5
        static let requestIdentities: UInt8 = 11
        static let identitiesAnswer: UInt8 = 12
        static let signRequest: UInt8 = 13
        static let signResponse: UInt8 = 14
        static let success: UInt8 = 6
        static let `extension`: UInt8 = 27
    }

    /// As in OpenSSH's agent.
    static let maxMessage = 256 << 10
    static let maxConnections = 64

    private final class Answer: @unchecked Sendable {
        var signature: Data?
        let ready = DispatchSemaphore(value: 0)
    }

    public let socketPath: String
    public var log: (String) -> Void = { _ in }
    private let identities: () -> [SSHPublicKey]
    private let sign: (SSHSignRequest) -> Data?
    private var acceptor: DispatchSourceRead?
    private let lock = NSLock()
    private var connections: [ObjectIdentifier: AgentConnection] = [:]
    private var running = false

    /// Both callbacks run on threads of the server, several at a time.
    /// - identities: the keys to offer.
    /// - sign: the signature from `SSHPrivateKey.sign`, or nil to refuse. May block while the
    ///   user is asked; `SSHSignRequest.onWithdrawal` tells when there's no point in asking.
    public init(socketPath: String, identities: @escaping () -> [SSHPublicKey], sign: @escaping (SSHSignRequest) -> Data?) {
        self.socketPath = socketPath
        self.identities = identities
        self.sign = sign
    }

    deinit { stop() }

    public func start() throws {
        let fd = try SSHAgentServer.listeningSocket(at: socketPath)
        // Never block in accept() if a waiting connection went away in the meantime.
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: DispatchQueue(label: "shrug.ssh.accept"))
        source.setEventHandler { [weak self] in
            let client = accept(fd, nil, nil)
            guard client >= 0 else {
                if errno == EMFILE || errno == ENFILE { usleep(100_000) } // or this would spin until one is free
                return
            }
            guard let self else { close(client); return }
            self.accepted(client)
        }
        // Runs once nothing accepts on the descriptor any more.
        source.setCancelHandler { close(fd) }
        lock.lock()
        running = true
        acceptor = source
        lock.unlock()
        source.resume()
    }

    /// Stops accepting, withdraws the requests being answered and closes their connections.
    public func stop() {
        lock.lock()
        let source = acceptor
        let open = Array(connections.values)
        acceptor = nil
        running = false
        lock.unlock()
        guard let source else { return }
        unlink(socketPath)
        source.cancel()
        // Wakes each connection's thread; the descriptor closes once nothing uses it.
        for connection in open { shutdown(connection.fd, SHUT_RDWR) }
    }

    static func listeningSocket(at socketPath: String) throws -> Int32 {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let path = Array(socketPath.utf8)
        guard path.count < MemoryLayout.size(ofValue: address.sun_path) else {
            throw SSHAgentError("The path of the SSH agent's socket is too long: \(socketPath)")
        }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path) } // the rest is zeros
        func withAddress(_ call: (UnsafePointer<sockaddr>, socklen_t) -> Int32) -> Int32 {
            withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { call($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
            }
        }

        // One left behind is replaced, but nothing else is: not a socket in use, nor a file.
        var existing = stat()
        if lstat(socketPath, &existing) == 0 {
            guard existing.st_mode & S_IFMT == S_IFSOCK else {
                throw SSHAgentError("Can't create the SSH agent's socket at \(socketPath): a file is in the way")
            }
            let probe = socket(AF_UNIX, SOCK_STREAM, 0)
            defer { close(probe) }
            guard withAddress({ connect(probe, $0, $1) }) != 0 else {
                throw SSHAgentError("An SSH agent is already running at \(socketPath)")
            }
            unlink(socketPath)
        }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        // Nobody can connect before listen(), so the socket is never open to others.
        guard fd >= 0, withAddress({ bind(fd, $0, $1) }) == 0, chmod(socketPath, 0o600) == 0, listen(fd, 64) == 0 else {
            let reason = String(cString: strerror(errno))
            if fd >= 0 { close(fd) }
            throw SSHAgentError("Can't start the SSH agent at \(socketPath): \(reason)")
        }
        return fd
    }

    private func accepted(_ fd: Int32) {
        let connection = AgentConnection(fd) // closes the descriptor if it's refused below
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, uid == getuid() else {
            log("refused an SSH agent connection: another user")
            return
        }
        // Accepted sockets inherit O_NONBLOCK on macOS; connections are served blocking.
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK)
        // A client that hangs up early makes writes fail instead of killing the process.
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        lock.lock()
        let full = connections.count >= SSHAgentServer.maxConnections
        let serve = running && !full
        if serve { connections[ObjectIdentifier(connection)] = connection }
        lock.unlock()
        guard serve else {
            if full { log("refused an SSH agent connection: too many open") }
            return
        }
        let t = Thread { [weak self] in
            while let message = connection.receive(limit: SSHAgentServer.maxMessage),
                  let answer = self?.answer(to: message, on: connection),
                  connection.send(answer) {}
            guard let self else { return }
            self.lock.lock()
            self.connections[ObjectIdentifier(connection)] = nil
            self.lock.unlock()
        }
        t.name = "shrug.ssh.conn"
        t.start()
    }

    private func answer(to message: Data, on connection: AgentConnection) -> Data {
        var reader = SSHReader(message)
        var out = SSHWriter()
        do {
            switch try reader.u8() {
            case Message.requestIdentities:
                let keys = identities()
                out.u8(Message.identitiesAnswer)
                out.u32(UInt32(keys.count))
                for key in keys {
                    out.string(key.blob)
                    out.string(key.comment)
                }
            case Message.signRequest:
                let request = SSHSignRequest(publicKeyBlob: Data(try reader.string()), data: Data(try reader.string()),
                                             flags: SSHSignFlags(rawValue: try reader.u32()), connection: connection.info)
                guard let signature = signature(for: request, on: connection) else { return Data([Message.failure]) }
                out.u8(Message.signResponse)
                out.string(signature)
            case Message.extension:
                guard try reader.text() == "session-bind@openssh.com" else { return Data([Message.failure]) }
                try connection.bind(reader)
                out.u8(Message.success)
            default:
                return Data([Message.failure])
            }
        } catch {
            return Data([Message.failure])
        }
        return out.data
    }

    /// Asks the app on a thread of its own, and meanwhile looks whether the client is still there.
    private func signature(for request: SSHSignRequest, on connection: AgentConnection) -> Data? {
        let answer = Answer()
        let t = Thread { [sign] in
            answer.signature = sign(request)
            answer.ready.signal()
        }
        t.name = "shrug.ssh.sign"
        t.start()
        while answer.ready.wait(timeout: .now() + .milliseconds(200)) == .timedOut {
            guard connection.isHungUp else { continue }
            request.withdraw()
            answer.ready.wait()
            break
        }
        return answer.signature
    }
}

public struct SSHAgentError: Error, CustomStringConvertible {
    public let description: String
    init(_ d: String) { description = d }
}

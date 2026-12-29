import Darwin
import Foundation

/// A client told the agent which SSH session its connection is used for, and proved it with the
/// server's signature (session-bind@openssh.com in OpenSSH's PROTOCOL.agent).
public struct SSHSessionBinding {
    /// The server's key, without a certificate around it.
    public let hostKey: SSHPublicKey
    public let sessionID: Data
    /// The agent is made available on that server, rather than used to log in to it.
    public let isForwarding: Bool
}

public struct SSHConnectionInfo {
    /// The client's socket, to find out who it is. Open for as long as the request is being
    /// answered: don't close it, read from it or write to it.
    public let fileDescriptor: Int32
    /// The servers on the way, in order. Empty for clients that don't say, such as older ones.
    public let bindings: [SSHSessionBinding]
    /// The client says that the request comes from a server the agent is forwarded to. False can
    /// also mean that the client is too old to say.
    public let isForwarded: Bool
}

/// A client asks for a signature. Anything it asks with is unverified, except what the
/// connection's bindings say.
public final class SSHSignRequest: @unchecked Sendable {
    /// The key to sign with, which may be one the agent never listed.
    public let publicKeyBlob: Data
    public let data: Data
    public let flags: SSHSignFlags
    public let connection: SSHConnectionInfo
    /// The user name on the server, if this is a login. Safe to show: without control characters.
    public let user: String?
    /// The key of the server being logged in to. Nil unless a binding proves that the signature
    /// is for that server only.
    public let destination: SSHPublicKey?

    private let lock = NSLock()
    private var withdrawn = false
    private var handlers: [() -> Void] = []

    init(publicKeyBlob: Data, data: Data, flags: SSHSignFlags, connection: SSHConnectionInfo) {
        self.publicKeyBlob = publicKeyBlob
        self.data = data
        self.flags = flags
        self.connection = connection
        let login = SSHLogin(signing: data, with: publicKeyBlob)
        user = login?.user
        if let login, let last = connection.bindings.last, !last.isForwarding, last.sessionID == login.sessionID,
           login.hostKey == nil || login.hostKey == last.hostKey.blob {
            destination = last.hostKey
        } else {
            destination = nil
        }
    }

    /// The client is gone, or the server stops: nobody waits for the answer.
    public var isWithdrawn: Bool {
        lock.lock()
        defer { lock.unlock() }
        return withdrawn
    }

    /// Runs `handler` once if the request is withdrawn before it's answered, on a thread of the
    /// server, or right away if it already is.
    public func onWithdrawal(_ handler: @escaping () -> Void) {
        lock.lock()
        let now = withdrawn
        if !now { handlers.append(handler) }
        lock.unlock()
        if now { handler() }
    }

    func withdraw() {
        lock.lock()
        withdrawn = true
        let waiting = handlers
        handlers = []
        lock.unlock()
        for handler in waiting { handler() }
    }
}

/// One client connection. The descriptor closes when the last user lets go, so a late answer can
/// never land on a descriptor number the system has given to someone else meanwhile.
final class AgentConnection: @unchecked Sendable {
    /// As in OpenSSH's agent.
    static let maxBindings = 16

    let fd: Int32
    // Only the thread that serves the connection uses these.
    private var bindings: [SSHSessionBinding] = []
    private var isForwarded = false

    init(_ fd: Int32) { self.fd = fd }
    deinit { close(fd) }

    var info: SSHConnectionInfo { SSHConnectionInfo(fileDescriptor: fd, bindings: bindings, isForwarded: isForwarded) }

    /// Whether the other end is gone, without reading what it may have sent before that.
    var isHungUp: Bool {
        var state = pollfd(fd: fd, events: Int16(POLLHUP), revents: 0) // macOS only tells if asked
        return poll(&state, 1, 0) > 0
    }

    func bind(_ body: SSHReader) throws {
        var body = body
        let hostKeyBlob = try body.string()
        let sessionID = Data(try body.string())
        let signature = try body.string()
        let isForwarding = try body.bool()
        guard body.rest.isEmpty else { throw MalformedMessage() }
        // Kept even if the rest fails: better to call a connection forwarded once too often.
        if isForwarding { isForwarded = true }

        let sent = try SSHPublicKey(blob: hostKeyBlob)
        guard sent.isValid(signature: signature, of: sessionID) else { throw MalformedMessage() }
        let hostKey = try SSHPublicKey(blob: sent.plainBlob)
        if let known = bindings.first(where: { $0.sessionID == sessionID }), known.hostKey == hostKey { return }
        guard bindings.count < AgentConnection.maxBindings,
              // Once used to log in, a connection can't move on to another session.
              bindings.allSatisfy({ $0.isForwarding && $0.sessionID != sessionID }) else { throw MalformedMessage() }
        bindings.append(SSHSessionBinding(hostKey: hostKey, sessionID: sessionID, isForwarding: isForwarding))
    }

    /// The next message, or nil if the client is gone or sent something that can't be one.
    func receive(limit: Int) -> Data? {
        guard let head = read(count: 4) else { return nil }
        let length = head.reduce(0) { $0 << 8 | Int($1) }
        return (1...limit).contains(length) ? read(count: length) : nil
    }

    private func read(count: Int) -> Data? {
        var out = Data(count: count)
        var got = 0
        while got < count {
            let n = out.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress! + got, count - got) }
            if n < 0, errno == EINTR { continue }
            if n <= 0 { return nil }
            got += n
        }
        return out
    }

    /// False if the client stopped taking data.
    func send(_ message: Data) -> Bool {
        var framed = SSHWriter()
        framed.string(message)
        return framed.data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                let n = write(fd, raw.baseAddress! + offset, raw.count - offset)
                if n < 0, errno == EINTR { continue }
                if n <= 0 { return false }
                offset += n
            }
            return true
        }
    }
}

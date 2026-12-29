import Darwin
import Foundation

/// A socket like an agent's, for one program to hand over one key, as ssh-add does. It lies in a
/// folder of its own that only this user can open, and goes with this value.
public final class SSHKeyHandover {
    private static let addIdentity: UInt8 = 17
    private static let addConstrainedIdentity: UInt8 = 25

    public let socketPath: String
    private let folder: String
    private let listener: Int32

    public init() throws {
        var template = Array((NSTemporaryDirectory() + "ssh-key.XXXXXX").utf8CString)
        guard mkdtemp(&template) != nil else { throw SSHAgentError("Can't make a folder for a socket: \(String(cString: strerror(errno)))") }
        folder = String(cString: template)
        socketPath = folder + "/agent"
        do {
            listener = try SSHAgentServer.listeningSocket(at: socketPath)
        } catch {
            rmdir(folder)
            throw error
        }
        _ = fcntl(listener, F_SETFL, fcntl(listener, F_GETFL) | O_NONBLOCK)
    }

    deinit {
        close(listener)
        unlink(socketPath)
        rmdir(folder)
    }

    /// Waits for the key with this public key, and takes no other. Nil once `isOver`, which is asked
    /// several times a second.
    ///
    /// `isSender` says whether the right program is at the other end of a connection. It is asked
    /// before anything is read, and again once the key has been.
    public func receive(_ publicKeyBlob: Data, from isSender: (_ fileDescriptor: Int32) -> Bool, until isOver: () -> Bool) -> SSHPrivateKey? {
        var connection: AgentConnection?
        while !isOver() {
            var waiting = pollfd(fd: connection?.fd ?? listener, events: Int16(POLLIN), revents: 0)
            guard poll(&waiting, 1, 20) > 0 else { continue }
            guard let open = connection else {
                connection = accepted(from: isSender)
                continue
            }
            guard var message = open.receive(limit: SSHAgentServer.maxMessage) else {
                connection = nil
                continue
            }
            defer { message.wipe() }
            var reader = SSHReader(message)
            if let kind = try? reader.u8(), [SSHKeyHandover.addIdentity, SSHKeyHandover.addConstrainedIdentity].contains(kind),
               let key = try? SSHPrivateKey(added: reader), key.publicKey.blob == publicKeyBlob, isSender(open.fd) {
                _ = open.send(Data([SSHAgentServer.Message.success]))
                return key
            }
            if !open.send(Data([SSHAgentServer.Message.failure])) { connection = nil }
        }
        return nil
    }

    private func accepted(from isSender: (Int32) -> Bool) -> AgentConnection? {
        let fd = accept(listener, nil, nil)
        guard fd >= 0 else { return nil }
        let connection = AgentConnection(fd) // closes it, if it's refused below
        guard isSender(fd) else { return nil }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK)
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        // A message that stops halfway mustn't keep `isOver` from being asked.
        var limit = timeval(tv_sec: 1, tv_usec: 0)
        for option in [SO_RCVTIMEO, SO_SNDTIMEO] {
            setsockopt(fd, SOL_SOCKET, option, &limit, socklen_t(MemoryLayout<timeval>.size))
        }
        return connection
    }
}

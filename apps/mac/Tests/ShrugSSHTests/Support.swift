import Darwin
import XCTest
@testable import ShrugSSH

let keyNames = ["ed25519", "ecdsa256", "ecdsa384", "ecdsa521", "rsa"]

func fixture(_ name: String) throws -> Data {
    try Data(contentsOf: Bundle.module.url(forResource: "Fixtures", withExtension: nil)!.appendingPathComponent(name))
}

func fixtureText(_ name: String) throws -> String { String(decoding: try fixture(name), as: UTF8.self) }

func fixtureKey(_ name: String) throws -> SSHPrivateKey { try SSHPrivateKey(contents: fixture(name)) }

extension SSHPublicKey {
    /// As it's known of a key file whose passphrase isn't.
    func withoutComment() throws -> SSHPublicKey { try SSHPublicKey(blob: blob) }
}

/// A folder with a path short enough for a socket, gone when the test ends.
func temporaryFolder(_ test: XCTestCase) throws -> URL {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("ssh-\(UInt32.random(in: 0 ... .max))")
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    test.addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
    return folder
}

/// Runs one of OpenSSH's own tools, which only sees the agent it's given.
func runTool(_ tool: String, _ arguments: [String], agent: String, input: Data = Data()) throws -> (status: Int32, output: String) {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/\(tool)")
    process.arguments = arguments
    process.environment = ["SSH_AUTH_SOCK": agent, "PATH": "/usr/bin:/bin"]
    let stdin = Pipe(), stdout = Pipe()
    process.standardInput = stdin
    process.standardOutput = stdout
    process.standardError = stdout
    try process.run()
    stdin.fileHandleForWriting.write(input)
    try stdin.fileHandleForWriting.close()
    let output = String(decoding: stdout.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
    process.waitUntilExit()
    return (process.terminationStatus, output)
}

func withSocketAddress(_ path: String, _ call: (UnsafePointer<sockaddr>, socklen_t) -> Int32) -> Int32 {
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: Array(path.utf8)) }
    return withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { call($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
}

/// Speaks the agent protocol like any program on this Mac could.
final class AgentClient {
    let fd: Int32

    init(_ path: String) throws {
        fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var limit = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
        let r = withSocketAddress(path) { connect(fd, $0, $1) }
        guard r == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno)!) }
    }

    deinit { close(fd) }

    func sendRaw(_ data: Data) { data.withUnsafeBytes { _ = write(fd, $0.baseAddress!, $0.count) } }

    func send(_ message: Data) {
        var framed = SSHWriter()
        framed.string(message)
        sendRaw(framed.data)
    }

    /// Nil if the agent hung up.
    func receive() -> Data? {
        func read(_ count: Int) -> Data? {
            var out = Data()
            while out.count < count {
                var buffer = [UInt8](repeating: 0, count: count - out.count)
                let n = Darwin.read(fd, &buffer, buffer.count)
                if n <= 0 { return nil }
                out.append(contentsOf: buffer.prefix(n))
            }
            return out
        }
        guard let head = read(4) else { return nil }
        return read(head.reduce(0) { $0 << 8 | Int($1) })
    }

    func ask(_ message: Data) -> Data? {
        send(message)
        return receive()
    }

    func sign(_ data: Data, with key: SSHPublicKey, flags: UInt32 = 4) -> Data? { ask(signRequest(data, with: key, flags: flags)) }
}

let failure = Data([5])
let success = Data([6])

func signRequest(_ data: Data, with key: SSHPublicKey, flags: UInt32 = 4) -> Data {
    var w = SSHWriter()
    w.u8(13)
    w.string(key.blob)
    w.string(data)
    w.u32(flags)
    return w.data
}

/// What ssh sends once it has verified the server with `host` for the session.
func bindRequest(host: SSHPublicKey, session: Data, signature: Data, forwarding: Bool) -> Data {
    var w = SSHWriter()
    w.u8(27)
    w.string("session-bind@openssh.com")
    w.string(host.blob)
    w.string(session)
    w.string(signature)
    w.u8(forwarding ? 1 : 0)
    return w.data
}

func loginData(session: Data, user: String, key: SSHPublicKey, host: SSHPublicKey? = nil) -> Data {
    var w = SSHWriter()
    w.string(session)
    w.u8(50)
    w.string(user)
    w.string("ssh-connection")
    w.string(host == nil ? "publickey" : "publickey-hostbound-v00@openssh.com")
    w.u8(1)
    w.string(key.type)
    w.string(key.blob)
    if let host { w.string(host.blob) }
    return w.data
}

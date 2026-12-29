import Darwin
import Foundation

/// One JSON line each way over a Unix socket that only this user can open.
public struct IPCRequest: Codable, Sendable {
    public var cmd: String
    public var args: [String: String]

    public init(_ cmd: String, _ args: [String: String] = [:]) {
        self.cmd = cmd
        self.args = args
    }
}

public struct IPCResponse: Codable, Sendable {
    public var ok: Bool
    public var message: String
    /// Machine-readable outcome: "password-needed", "confirm-links", "has-vault", "empty".
    public var code: String?
    public var status: StatusInfo?
    /// Profile names, the paths of the links waiting for you to agree to them, or with
    /// "password-needed" the group the password has to unlock, if it's one.
    public var list: [String]?
    /// The files that "get" or "run" asked for, in that order, in base64.
    public var secrets: [String]?

    public init(ok: Bool, message: String, code: String? = nil, status: StatusInfo? = nil, list: [String]? = nil,
                secrets: [String]? = nil) {
        self.ok = ok
        self.message = message
        self.code = code
        self.status = status
        self.list = list
        self.secrets = secrets
    }
}

public struct LinkInfo: Codable, Sendable {
    /// What a link's state asks of you.
    public enum Kind: String, Codable, Sendable {
        /// In place, showing its file.
        case ok
        /// Shrug is on it and nothing is needed: its file is on its way, or the next check places it,
        /// moving this Mac's own file or link aside (or taking in a file a program saved over it).
        case handling
        /// You're needed: to agree to it, to clear a folder in its way, or because it can't be placed.
        case needsYou
        /// You took it off this Mac.
        case yourChoice
    }

    public var path: String
    public var target: String
    /// "ok", or what's wrong, in words.
    public var state: String
    public var kind: Kind

    public init(path: String, target: String, state: String, kind: Kind) {
        self.path = path
        self.target = target
        self.state = state
        self.kind = kind
    }
}

/// A group, for status: only known while Shrug is unlocked.
public struct GroupInfo: Codable, Equatable, Sendable {
    public var name: String
    public var unlocked: Bool
    /// Changes to its files that wait for it to unlock before they can upload.
    public var waiting: Int

    public init(name: String, unlocked: Bool, waiting: Int = 0) {
        self.name = name
        self.unlocked = unlocked
        self.waiting = waiting
    }

    /// "unlocked", or "locked" with what waits for it.
    public var state: String {
        if unlocked { return "unlocked" }
        if waiting == 0 { return "locked" }
        return "locked (\(waiting == 1 ? "1 change waits" : "\(waiting) changes wait") to upload until it unlocks)"
    }
}

/// A file of a locked group that is open by itself, for status.
public struct OpenInfo: Codable, Equatable, Sendable {
    public var id: Int
    /// As ~/Shrug shows it: "prod/synced/kube/config".
    public var path: String
    /// The terminal it's open in ("Terminal (ttys003)"), or nil for every program.
    public var who: String?
    /// Only for signing with it, as an SSH key.
    public var signing: Bool
    /// Set when it's only open for a few seconds.
    public var until: Date?

    public init(id: Int, path: String, who: String? = nil, signing: Bool = false, until: Date? = nil) {
        self.id = id
        self.path = path
        self.who = who
        self.signing = signing
        self.until = until
    }

    /// "every program", "every program, for a few seconds", "Terminal (ttys003), signing only".
    var openTo: String {
        (who ?? "every program") + (until == nil ? "" : ", for a few seconds") + (signing ? ", signing only" : "")
    }
}

/// A file of Shrug's that a program got, or had something signed with, for status.
public struct ReceiptInfo: Codable, Equatable, Sendable {
    /// Text, so that an older `shrug` can still read a status with a new one in it.
    public struct How: RawRepresentable, Codable, Equatable, Sendable {
        public let rawValue: String
        public init(rawValue: String) { self.rawValue = rawValue }
        public static let read = How(rawValue: "read")
        public static let signed = How(rawValue: "signed")
        /// Open to every program for `briefSeconds`.
        public static let briefly = How(rawValue: "briefly")
    }

    public static let briefSeconds = 5

    /// The last time.
    public var at: Date
    /// "kubectl (through shrug run), in Terminal (ttys003)".
    public var program: String
    /// As ~/Shrug shows it: "prod/synced/token".
    public var path: String
    public var how: How
    public var count: Int

    public init(at: Date, program: String, path: String, how: How, count: Int = 1) {
        self.at = at
        self.program = program
        self.path = path
        self.how = how
        self.count = count
    }

    /// "read prod/synced/token".
    var what: String {
        switch how {
        case .signed: "signed with \(path)"
        case .briefly: "was able to read \(path) for \(ReceiptInfo.briefSeconds) seconds"
        default: "read \(path)"
        }
    }

    /// "14:02".
    func time(in zone: TimeZone) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = zone
        let parts = calendar.dateComponents([.hour, .minute], from: at)
        return String(format: "%02d:%02d", parts.hour ?? 0, parts.minute ?? 0)
    }

    /// " (3 times)", or nothing for once.
    var times: String { count > 1 ? " (\(count) times)" : "" }
}

/// The SSH agent, for status.
public struct AgentInfo: Codable, Equatable, Sendable {
    /// Where ssh finds it.
    public var socket: String
    /// How many keys it offers.
    public var keys: Int

    public init(socket: String, keys: Int) {
        self.socket = socket
        self.keys = keys
    }
}

/// ~/ShrugDisk, for status: there while Shrug is unlocked, or when something is wrong with it.
public struct DiskInfo: Codable, Sendable {
    /// Where it shows (~/ShrugDisk).
    public var path: String
    public var open = false
    /// Being made or attached (or giving space back first).
    public var opening = false
    /// What's wrong: why it isn't open when it should be, or that it is when it shouldn't.
    public var problem: String?
    /// Bytes its files take.
    public var used: Int64?
    /// Bytes free on this Mac's own disk, which is what the disk can still grow into.
    public var free: Int64?

    public init(path: String) { self.path = path }
}

/// While locked, only the first few fields are filled: names stay hidden.
public struct StatusInfo: Codable, Sendable {
    public var setUp: Bool
    public var unlocked: Bool
    public var touchID: Bool
    public var mounted: Bool
    public var mount: String
    public var device: String?
    public var macs: [String]
    public var profile: String?
    public var storage: String?
    /// nil before the first attempt.
    public var online: Bool?
    public var lastSync: Date?
    public var problem: String?
    public var waiting: Int
    public var links: [LinkInfo]
    public var notices: [String]
    public var lastEvent: String?
    /// Names of the networks this Mac trusts (see `shrug trust`).
    public var trusted: [String]?
    /// The trusted network this Mac is on now.
    public var trustedHere: String?
    /// The trusted network keeping Shrug unlocked while the screen is locked.
    public var held: String?
    public var disk: DiskInfo?
    /// Whether Shrug opens at login; nil outside the installed app, which alone can.
    public var opensAtLogin: Bool?
    /// The groups besides the default one, by name.
    public var groups: [GroupInfo]?
    /// The files of locked groups that are open by themselves.
    public var open: [OpenInfo]?
    /// What programs got since Shrug unlocked, the latest last, and how many more came before those.
    public var received: [ReceiptInfo]?
    public var receivedBefore: Int?
    /// Nil: it isn't running.
    public var agent: AgentInfo?

    public init(setUp: Bool, unlocked: Bool, touchID: Bool, mounted: Bool, mount: String, device: String? = nil,
                macs: [String] = [], profile: String? = nil, storage: String? = nil, online: Bool? = nil,
                lastSync: Date? = nil, problem: String? = nil, waiting: Int = 0, links: [LinkInfo] = [],
                notices: [String] = [], lastEvent: String? = nil) {
        self.setUp = setUp
        self.unlocked = unlocked
        self.touchID = touchID
        self.mounted = mounted
        self.mount = mount
        self.device = device
        self.macs = macs
        self.profile = profile
        self.storage = storage
        self.online = online
        self.lastSync = lastSync
        self.problem = problem
        self.waiting = waiting
        self.links = links
        self.notices = notices
        self.lastEvent = lastEvent
    }

    /// What needs you, one line each, most pressing first: the folder not mounted, a problem with
    /// ~/ShrugDisk, a sync problem, then each link that needs you. While locked only the first two
    /// can be known.
    public var needsYou: [String] {
        var lines: [String] = []
        if setUp && !mounted { lines.append("The Shrug folder isn't mounted") }
        if let p = disk?.problem { lines.append("ShrugDisk: \(p)") }
        if let p = problem { lines.append(p) }
        for l in links where l.kind == .needsYou { lines.append("\(l.path): \(l.state)") }
        return lines
    }
}

public enum Descriptor {
    /// Writes everything, retrying short writes. False if the descriptor stopped taking data.
    @discardableResult
    public static func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                let n = write(fd, raw.baseAddress! + offset, raw.count - offset)
                if n <= 0 { return false }
                offset += n
            }
            return true
        }
    }
}

public enum UnixSocket {
    static func address(_ path: String) throws -> sockaddr_un {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        let capacity = MemoryLayout.size(ofValue: addr.sun_path)
        guard bytes.count < capacity else { throw ShrugError("Socket path too long: \(path)") }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.copyBytes(from: bytes)
            raw[bytes.count] = 0
        }
        return addr
    }

    /// A peer that hangs up early makes writes fail instead of killing the process with SIGPIPE.
    public static func ignoreHangups(_ fd: Int32) {
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    }

    public static func connect(_ path: String) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ShrugError("socket() failed") }
        ignoreHangups(fd)
        var addr = try address(path)
        let r = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard r == 0 else {
            close(fd)
            throw ShrugError("Shrug is not running (open the Shrug app first)")
        }
        return fd
    }

    /// The process at the other end of a connection.
    public static func peer(_ fd: Int32) -> pid_t? {
        var pid: pid_t = 0
        var size = socklen_t(MemoryLayout<pid_t>.size)
        return getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) == 0 ? pid : nil
    }

    /// Whether `fd` is a connection to a server's Unix socket, as Shrug's is, and not to a socket without a name,
    /// as programs make to talk with those they start.
    public static func leadsToServer(_ fd: Int32) -> Bool {
        var peer = sockaddr_un()
        var size = socklen_t(MemoryLayout<sockaddr_un>.size)
        let r = withUnsafeMutablePointer(to: &peer) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(fd, $0, &size) }
        }
        return r == 0 && peer.sun_family == sa_family_t(AF_UNIX) && peer.sun_path.0 != 0
    }

    public static func listen(_ path: String) throws -> Int32 {
        if let probe = try? connect(path) {
            close(probe)
            throw ShrugError("Shrug is already running")
        }
        unlink(path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ShrugError("socket() failed") }
        var addr = try address(path)
        let old = umask(0o077)
        let r = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        umask(old)
        guard r == 0, Darwin.listen(fd, SOMAXCONN) == 0 else {
            close(fd)
            throw ShrugError("Cannot listen on \(path): \(String(cString: strerror(errno)))")
        }
        chmod(path, 0o600)
        return fd
    }

    /// One line (without its newline), at most `limit` bytes. Nil if the peer closed first or
    /// sent more than that. Anything after the newline is ignored: one request per connection.
    ///
    /// A request can hold the Shrug password, so the line is read into one buffer grown by hand
    /// (a Data or array growing by itself leaves its old copies behind), and every buffer is
    /// overwritten before it's let go. The caller overwrites the line it gets (see Wipe).
    public static func readLine(_ fd: Int32, limit: Int) -> Data? {
        var buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: min(limit + 1, 4096), alignment: 1)
        var filled = 0
        defer {
            Wipe.bytes(UnsafeMutableRawBufferPointer(rebasing: buffer[0..<filled]))
            buffer.deallocate()
        }
        while true {
            if filled == buffer.count {
                // Full without a newline: more than `limit`, or time to grow.
                if filled > limit { return nil }
                let bigger = UnsafeMutableRawBufferPointer.allocate(byteCount: min(buffer.count * 2, limit + 1), alignment: 1)
                bigger.copyMemory(from: UnsafeRawBufferPointer(buffer))
                Wipe.bytes(buffer)
                buffer.deallocate()
                buffer = bigger
            }
            let n = read(fd, buffer.baseAddress! + filled, buffer.count - filled)
            if n <= 0 { return nil }
            let start = filled
            filled += n
            if let end = buffer[start..<filled].firstIndex(of: 0x0A) {
                return Data(bytes: buffer.baseAddress!, count: end)
            }
        }
    }

    /// One JSON value on one line. It may hold a password or a file: overwritten once sent.
    public static func send<T: Encodable>(_ value: T, to fd: Int32) throws {
        var data = try JSONFile.encode(value)
        defer { Wipe.data(&data) }
        data.removeAll { $0 == 0x0A }
        data.append(0x0A)
        guard Descriptor.writeAll(fd, data) else { throw ShrugError("The connection to Shrug broke") }
    }
}

public enum IPCClient {
    /// Biggest answer the command line accepts (a status lists every link).
    static let answerLimit = 4 << 20

    public static func send(_ request: IPCRequest, socket path: String) throws -> IPCResponse {
        let fd = try UnixSocket.connect(path)
        defer { close(fd) }
        return try send(request, over: fd)
    }

    /// The same over a connection already made.
    public static func send(_ request: IPCRequest, over fd: Int32) throws -> IPCResponse {
        try UnixSocket.send(request, to: fd)
        guard var line = UnixSocket.readLine(fd, limit: answerLimit) else { throw ShrugError("No answer from Shrug") }
        defer { Wipe.data(&line) }
        return try JSONFile.decode(IPCResponse.self, from: line)
    }

    /// Waits at most `seconds` for process `pid` to end; true if it did. A process that has ended
    /// but that its parent hasn't collected yet counts as ended, as does a number now another user's.
    public static func waitUntilGone(_ pid: pid_t, seconds: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        while true {
            var info = proc_bsdinfo()
            if proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) <= 0 { return true }
            guard Date() < deadline else { return false }
            usleep(100_000)
        }
    }
}

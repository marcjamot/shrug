import Darwin
import Foundation
import Security

/// The process at the other end of a Unix socket: what started it, which terminal it's in and
/// who signed it.
///
/// The pid and its version, the terminal and the start times are the kernel's word. Names, paths
/// and signers are for the owner to read: any program can be called `ssh`, or run the real one.
struct Caller {
    struct Program: Equatable {
        let pid: pid_t
        /// In microseconds. With the pid it names one process: a pid alone is used again.
        let started: UInt64
        /// Nil for a parent whose file was deleted while it runs, as an upgrade does. The caller
        /// itself always has one.
        let path: String?
        /// What the kernel calls it: the start of its file's name.
        var shortName = ""

        var name: String { Engine.shown(path.map { ($0 as NSString).lastPathComponent } ?? shortName, limit: 40) }
    }

    /// A terminal device and the process that leads the session on it (the tab's shell, or the
    /// `login` that started it). Lasts until that process ends.
    struct Terminal: Hashable {
        let device: dev_t
        let leader: pid_t
        let leaderStarted: UInt64
        /// Like "ttys003".
        let name: String
    }

    enum Signer: Equatable {
        case apple
        /// As Apple's certificate names them: "Developer ID: Example Corp (TEAMID)".
        case developer(String)
        /// No signature, one that isn't intact, one that Apple doesn't vouch for, or a program on
        /// a network mount.
        case none
    }

    /// Who counts as one asker when requests are merged or refused.
    enum Asker: Hashable {
        case terminal(Terminal)
        /// Without a terminal: the program at the top, with everything it started.
        case program(pid_t, started: UInt64)
    }

    /// A process while it runs one program.
    struct Peer: Equatable {
        let pid: pid_t
        /// Changes when the process turns into another program (exec).
        let version: Int32

        /// Whoever last used the other end. Nil once that process has ended, and for another user's.
        init?(at fd: Int32) {
            guard let token = Caller.token(fd) else { return nil }
            (pid, version) = (audit_token_to_pid(token), audit_token_to_pidversion(token))
        }
    }

    let pid: pid_t
    /// As in `Peer`.
    let version: Int32
    /// The process, then each parent, up to but not including launchd. Never empty.
    let chain: [Program]
    let terminal: Terminal?
    let signer: Signer

    static let maxLevels = 16
}

// MARK: - Looking

extension Caller {
    /// Whoever last used the other end, so only call this once the whole request has been read.
    /// Nil if that can't be told. That is who to name to the owner, not a proof of who wrote the request.
    init?(socket fd: Int32) {
        guard var token = Caller.token(fd) else { return nil }
        let pid = audit_token_to_pid(token), version = audit_token_to_pidversion(token)
        guard let entry = Entry(pid),
              // Only answers for this very process, not for another that got its pid.
              let path = Caller.path({ proc_pidpath_audittoken(&token, $0, $1) }) else { return nil }
        let asker = Program(pid: pid, started: entry.started, path: path, shortName: entry.name)
        let terminal = Caller.terminal(of: entry)
        let signer = Signer(of: asker, [kSecGuestAttributeAudit: withUnsafeBytes(of: token) { Data($0) }])

        self.init(pid: pid, version: version, chain: [asker] + Caller.parents(of: entry), terminal: terminal, signer: signer)
        guard isStill(at: fd) else { return nil }
    }

    /// Whether the same process, still running the same program, is at the other end. Asked right
    /// before a secret is sent.
    func isStill(at fd: Int32) -> Bool { Peer(at: fd).map(isSame) ?? false }

    func isSame(_ peer: Peer) -> Bool { peer.pid == pid && peer.version == version }

    static func isRunning(_ pid: pid_t, started: UInt64) -> Bool { self.started(pid) == started }

    /// Nil if no such process runs.
    static func started(_ pid: pid_t) -> UInt64? { Entry(pid)?.started }

    /// The kernel looks this up now, from the pid that last used the other end. Nil once that
    /// process has ended, and for another user's.
    private static func token(_ fd: Int32) -> audit_token_t? {
        var token = audit_token_t()
        var size = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) == 0,
              size == MemoryLayout<audit_token_t>.size, audit_token_to_euid(token) == getuid() else { return nil }
        return token
    }

    private static func parents(of asker: Entry) -> [Program] {
        var parents: [Program] = []
        var child = asker
        while child.parent > 1, parents.count < maxLevels - 1 {
            // A parent that has ended, or whose pid is a younger process's by now, has left its
            // children to launchd.
            guard let parent = Entry(child.parent), parent.started <= child.started else { break }
            let path = path { proc_pidpath(parent.pid, $0, $1) }
            guard path != nil || isRunning(parent.pid, started: parent.started) else { break }
            parents.append(Program(pid: parent.pid, started: parent.started, path: path, shortName: parent.name))
            child = parent
        }
        return parents
    }

    private static func terminal(of asker: Entry) -> Terminal? {
        guard let device = asker.terminal, let leader = Entry(getsid(asker.pid)), leader.terminal == device,
              leader.started <= asker.started else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        guard devname_r(device, S_IFCHR, &buffer, Int32(buffer.count)) != nil else { return nil }
        let name = String(cString: buffer)
        // For a device it doesn't know, macOS makes a name up.
        var info = stat()
        guard stat("/dev/" + name, &info) == 0, info.st_rdev == device else { return nil }
        return Terminal(device: device, leader: leader.pid, leaderStarted: leader.started, name: name)
    }

    private static func path(_ read: (UnsafeMutablePointer<CChar>, UInt32) -> Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        guard read(&buffer, UInt32(buffer.count)) > 0 else { return nil }
        return String(cString: buffer)
    }

    /// A running process in the kernel's list. `proc_pidinfo` would refuse to tell about other
    /// users' processes, and the sessions in Terminal are led by `login`, which runs as root.
    private struct Entry {
        let pid: pid_t
        let parent: pid_t
        let started: UInt64
        let terminal: dev_t?
        let name: String

        init?(_ pid: pid_t) {
            var info = kinfo_proc()
            var size = MemoryLayout<kinfo_proc>.size
            var query = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
            guard pid > 0, sysctl(&query, UInt32(query.count), &info, &size, nil, 0) == 0,
                  size == MemoryLayout<kinfo_proc>.size, info.kp_proc.p_pid == pid,
                  // Ended, but not collected by its parent yet.
                  Int32(info.kp_proc.p_stat) != SZOMB else { return nil }
            self.pid = pid
            parent = info.kp_eproc.e_ppid
            let start = info.kp_proc.p_un.__p_starttime
            started = UInt64(clamping: start.tv_sec) &* 1_000_000 &+ UInt64(clamping: start.tv_usec)
            terminal = info.kp_eproc.e_tdev == -1 ? nil : info.kp_eproc.e_tdev
            name = withUnsafeBytes(of: &info.kp_proc.p_comm) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
        }
    }
}

extension Caller.Signer {
    /// `guest` is how macOS finds the process: by its audit token, or by its pid.
    init(of program: Caller.Program, _ guest: [CFString: Any]) {
        self = .none
        var found: SecCode?
        guard let path = program.path, Self.isOnThisMac(path),
              SecCodeCopyGuestWithAttributes(nil, guest as CFDictionary, [], &found) == errSecSuccess, let code = found,
              // Anyone can make a certificate with any name on it, except one from Apple.
              Self.meets("anchor apple generic", code) else { return }
        var onDisk: SecStaticCode?
        var details: CFDictionary?
        guard SecCodeCopyStaticCode(code, [], &onDisk) == errSecSuccess, let onDisk,
              SecCodeCopySigningInformation(onDisk, SecCSFlags(rawValue: kSecCSSigningInformation), &details) == errSecSuccess,
              let info = details as? [String: Any],
              // The pid may run another program by now.
              (info[kSecCodeInfoMainExecutable as String] as? URL)?.path == path else { return }
        if Self.meets("anchor apple", code) {
            self = .apple
            return
        }
        var name: CFString?
        guard let certificate = (info[kSecCodeInfoCertificates as String] as? [SecCertificate])?.first,
              SecCertificateCopyCommonName(certificate, &name) == errSecSuccess, let name else { return }
        let developer = (name as String).replacingOccurrences(of: "Developer ID Application:", with: "Developer ID:")
        // An App Store certificate names Apple; the team is the developer.
        let team = info[kSecCodeInfoTeamIdentifier as String] as? String
        self = .developer(team.map { developer.contains($0) ? developer : "\(developer) (\($0))" } ?? developer)
    }

    /// macOS reads the program's file to check it. On a network mount that can hang, and ~/Shrug
    /// is one: Shrug would end up asking the owner about its own read.
    static func isOnThisMac(_ path: String) -> Bool {
        var mounts: UnsafeMutablePointer<statfs>?
        let count = getmntinfo_r_np(&mounts, MNT_NOWAIT)
        defer { free(mounts) }
        guard count > 0 else { return false }
        return !UnsafeBufferPointer(start: mounts, count: Int(count)).contains { mount in
            let folder = withUnsafeBytes(of: mount.f_mntonname) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
            return mount.f_flags & UInt32(MNT_LOCAL) == 0 && path.hasPrefix(folder + "/")
        }
    }

    private static func meets(_ rule: String, _ code: SecCode) -> Bool {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess, let requirement else {
            return false
        }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }
}

// MARK: - Telling the owner

extension Caller {
    var asker: Asker {
        if let terminal { return .terminal(terminal) }
        let top = chain[chain.count - 1]
        return .program(top.pid, started: top.started)
    }

    /// The program's own name. Only Shrug says "(through shrug get)", not a program that is called that.
    var name: String { String(chain[0].name.map { "()".contains($0) ? "?" : $0 }) }

    /// "Terminal (ttys003)", or "Code" without a terminal. Nil for a program that launchd started
    /// in the background.
    var place: String? {
        guard chain.count > 1 else { return terminal?.name }
        let top = chain[chain.count - 1]
        let app = top.path?.split(separator: "/").first { $0.hasSuffix(".app") && $0.count > 4 }
        let name = app.map { Engine.shown(String($0.dropLast(4)), limit: 40) } ?? top.name
        return terminal.map { "\(name) (\($0.name))" } ?? name
    }

    /// "shrug, started by kubectl, started by zsh, in Terminal (ttys003)".
    var origin: String {
        chain.prefix(4).map(\.name).joined(separator: ", started by ")
            + (place.map { ", in \($0)" } ?? ", started in the background")
    }

    /// "/opt/homebrew/bin/kubectl (signed by Developer ID: Example Corp (TEAMID))", for the caller
    /// or one of its parents.
    func described(_ program: Program) -> String {
        guard let path = program.path else { return "\(program.name) (its file can't be found)" }
        let signer = program == chain[0] ? signer : Signer(of: program, [kSecGuestAttributePid: program.pid])
        return "\(Engine.shown(path)) (\(signer))"
    }
}

extension Caller.Signer: CustomStringConvertible {
    var description: String {
        switch self {
        case .apple: "from Apple"
        case .developer(let name): "signed by \(Engine.shown(name))"
        case .none: "not signed"
        }
    }
}

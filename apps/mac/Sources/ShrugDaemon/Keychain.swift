import Darwin
import Foundation
import ShrugCore
import ShrugSSH

/// Opens an SSH key with the passphrase that macOS keeps for it in the keychain (`UseKeychain` in
/// ssh's config, `ssh-add --apple-use-keychain`).
///
/// Only Apple's own ssh and ssh-add may read those passphrases. So ssh-add opens the key, and hands
/// it to a socket that is there for that one time, as it would to an agent. It finds the passphrase
/// by the path it is given for the key, and reads the file there: in ~/Shrug, or through a link.
///
/// Any program can do the same with a file it can read, or take the socket's place while ssh-add
/// runs. So this is only for a file that is open to every program (see `Agent.protectedKey`).
final class Keychain {
    unowned let engine: Engine
    /// Tests stand in for it.
    var tool = "/usr/bin/ssh-add"
    /// How long it may take. It has to work out the key from the passphrase, twice.
    var timeout: TimeInterval = 10

    /// Guards the state below. Nothing is called while it's held, so it can be taken under any other lock.
    private let lock = NSLock()
    /// The ssh-adds that run, and the file each is for.
    private var running: [pid_t: String] = [:]
    /// Waits for ssh-adds that were stopped. One that is waiting for ~/Shrug only ends after that.
    private let ending = DispatchQueue(label: "shrug.ssh-add")

    init(engine: Engine) { self.engine = engine }

    /// Nil if the keychain has no passphrase for the key at any of the places where it can be found.
    func key(_ path: String, _ publicKeyBlob: Data, isOver: () -> Bool) -> SSHPrivateKey? {
        guard engine.mounted else { return nil }
        for place in places(of: path) where !isOver() {
            if let key = load(path, at: place, publicKeyBlob, isOver: isOver) { return key }
        }
        return nil
    }

    /// These files lock. An ssh-add that got to one after that would make Shrug ask the owner about it.
    func stop(where isLocked: (String) -> Bool) {
        lock.withLock { for (child, path) in running where isLocked(path) { kill(child, SIGKILL) } }
    }

    /// Where ssh and the owner may have found the key when its passphrase was saved: in ~/Shrug, and
    /// at Shrug's links to it.
    private func places(of path: String) -> [String] {
        let links = (engine.stateCopy()?.recorded ?? [:]).filter { $0.value == path }.keys.sorted().map(engine.paths.expand)
        return [engine.mountURL(path).path] + links.filter { engine.found($0, path) == .ourLink }.map(\.path)
    }

    private func load(_ path: String, at place: String, _ publicKeyBlob: Data, isOver: () -> Bool) -> SSHPrivateKey? {
        guard let handover = try? SSHKeyHandover(), let child = spawn(place, agent: handover.socketPath) else { return nil }
        lock.withLock { running[child] = path }
        // Until it is waited for, no other process can get its number.
        defer {
            lock.withLock { running[child] = nil }
            kill(child, SIGKILL)
            ending.async {
                var status: Int32 = 0
                while waitpid(child, &status, 0) < 0, errno == EINTR {}
            }
        }
        let deadline = Date().addingTimeInterval(timeout)
        var sender: Caller.Peer?
        return handover.receive(publicKeyBlob, from: { connection in
            guard let peer = Caller.Peer(at: connection), peer.pid == child, sender == nil || sender == peer else { return false }
            sender = peer
            return true
        }, until: { isOver() || Date() >= deadline || Keychain.hasEnded(child) })
    }

    /// Without a terminal, input or a program to ask with, so that it can't ask for the passphrase.
    /// `-k`: only the key, not a certificate beside it.
    private func spawn(_ place: String, agent socket: String) -> pid_t? {
        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        posix_spawn_file_actions_init(&actions)
        posix_spawnattr_init(&attributes)
        defer {
            posix_spawn_file_actions_destroy(&actions)
            posix_spawnattr_destroy(&attributes)
        }
        for fd in 0...2 as ClosedRange<Int32> { posix_spawn_file_actions_addopen(&actions, fd, "/dev/null", O_RDWR, 0) }
        // Shrug itself ignores some signals, which ssh-add would inherit.
        var signals = sigset_t(), none = sigset_t()
        sigfillset(&signals)
        sigemptyset(&none)
        posix_spawnattr_setsigdefault(&attributes, &signals)
        posix_spawnattr_setsigmask(&attributes, &none)
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF
            | POSIX_SPAWN_SETSIGMASK))

        var arguments = [tool, "-q", "-k", "--apple-use-keychain", place].map { strdup($0 as String) } + [nil]
        var environment = ["SSH_AUTH_SOCK=\(socket)", "SSH_ASKPASS_REQUIRE=never"].map { strdup($0 as String) } + [nil]
        defer { (arguments + environment).forEach { free($0) } }
        var child: pid_t = 0
        let failure = posix_spawn(&child, tool, &actions, &attributes, &arguments, &environment)
        guard failure == 0 else {
            engine.log("ssh-add couldn't start: \(String(cString: strerror(failure)))")
            return nil
        }
        return child
    }

    private static func hasEnded(_ child: pid_t) -> Bool {
        var info = siginfo_t()
        return waitid(P_PID, id_t(child), &info, WEXITED | WNOHANG | WNOWAIT) == 0 && info.si_pid == child
    }
}

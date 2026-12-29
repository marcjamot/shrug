import Foundation
import ShrugSSH

/// The passphrases of SSH keys that the owner has typed, and which keys macOS's keychain has none
/// for. In memory only, each until its file changes, or the file, its group or Shrug locks.
final class Passphrases {
    private struct Known {
        /// The file it's for, as it was (see `Agent.seen`).
        let seen: String
        /// Nil: none yet, and the keychain has none.
        let passphrase: SecretBytes?
        /// Whether the keychain has none is worth a new look after a while: the owner may have saved it.
        let until: Date
    }

    static let keychainPause: TimeInterval = 60

    unowned let engine: Engine
    /// Guards the state below. Nothing is called while it's held, so it can be taken under any other lock.
    private let lock = NSLock()
    /// By the file's path, as the store keeps it.
    private var known: [String: Known] = [:]

    init(engine: Engine) { self.engine = engine }

    func passphrase(_ path: String, seen: String) -> SecretBytes? { known(path, seen)?.passphrase }

    /// Whether looking in the keychain, or asking for a passphrase that is known, would be in vain.
    func isKnown(_ path: String, seen: String) -> Bool { known(path, seen) != nil }

    private func known(_ path: String, _ seen: String) -> Known? {
        let now = engine.clock.now()
        return lock.withLock { known[path].flatMap { $0.seen == seen && now < $0.until ? $0 : nil } }
    }

    /// `passphrase` nil: the keychain has none. `stamp` is `Access.locks` from when this was
    /// found out: a lock since then wins.
    func remember(_ path: String, seen: String, _ passphrase: SecretBytes?, stamp: Int) {
        let until = passphrase == nil ? engine.clock.now().addingTimeInterval(Passphrases.keychainPause) : .distantFuture
        lock.withLock { known[path] = Known(seen: seen, passphrase: passphrase, until: until) }
        // A lock counts first and forgets after that, so one of the two sees the other.
        if engine.access.locks != stamp { forget { $0 == path } }
    }

    func forget(where isOver: (String) -> Bool) {
        for path in lock.withLock({ Array(known.keys) }) where isOver(path) { lock.withLock { known[path] = nil } }
    }

    /// Forgets those whose file changed or went.
    func forgetChanged(in store: Store) {
        for (path, old) in lock.withLock({ known }) where store.entry(path).map(Agent.seen) != old.seen {
            lock.withLock { if known[path]?.seen == old.seen { known[path] = nil } }
        }
    }
}

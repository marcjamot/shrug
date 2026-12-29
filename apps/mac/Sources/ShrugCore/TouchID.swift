import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Why Touch ID didn't hand over the keys.
public enum TouchIDError: Error, CustomStringConvertible {
    /// You chose "Use Shrug Password…", Touch ID can't be used right now (no sensor in reach,
    /// too many failed tries), or the Mac restarted since the copy was made: the Shrug password
    /// is the way in.
    case usePassword(String)
    /// This copy can never open again (the fingerprints changed since it was made, or it's
    /// damaged). The Shrug password makes a new one.
    case invalidated
    case cancelled
    case timedOut

    public var description: String {
        switch self {
        case .usePassword(let why): return "Touch ID can't unlock (\(why)): use the Shrug password"
        case .invalidated: return "Touch ID needs setting up again: use the Shrug password once"
        case .cancelled: return "Touch ID was cancelled"
        case .timedOut: return "Touch ID prompt timed out"
        }
    }
}

/// A copy of the vault keys that only a fingerprint can open.
public protocol TouchIDKeyStore {
    /// Whether there's a copy a fingerprint may open now. False means the Shrug password.
    var isEnrolled: Bool { get }
    func enroll(secret: Data) throws
    /// Shows the Touch ID prompt with `reason` ("Shrug is trying to <reason>"). Blocks until
    /// answered, or closes the prompt: after `timeout` seconds, or once `isOver`, asked a few
    /// times a second, says that nobody needs the answer any more. Throws a TouchIDError.
    func unlock(reason: String, timeout: TimeInterval, isOver: () -> Bool) throws -> Data
    /// The same with a fingerprint that `context` has just accepted: shows nothing.
    func unlock(authenticated context: LAContext) throws -> Data
    func remove()
    /// Another copy kept beside this one under `tag`, with its own fingerprint prompt: a
    /// group's. The tag is all that tells the copies apart, and says nothing by itself.
    func copy(_ tag: String) -> TouchIDKeyStore
    /// Removes every such copy whose tag isn't in `tags`.
    func removeCopies(except tags: Set<String>)
}

extension TouchIDKeyStore {
    public func unlock(reason: String, timeout: TimeInterval) throws -> Data {
        try unlock(reason: reason, timeout: timeout, isOver: { false })
    }
}

/// Keeps a copy of the vault keys that only this Mac's Secure Enclave can open, and only
/// after a fingerprint enrolled when the copy was made. The Mac's own password never opens it:
/// without a fingerprint, only the full Shrug password works.
///
/// The copy counts only until the Mac restarts: the first unlock after a restart takes the
/// Shrug password, which makes a new copy.
public struct TouchIDStore: TouchIDKeyStore {
    struct Blob: Codable {
        var seKey: String
        var ephemeral: String
        var sealed: String
        var created: Date
        /// Which rule guards the key (see `policy`). Copies from before it was recorded also
        /// opened with the Mac password, so they're never used.
        var policy: Int?
        /// The start of the Mac the copy was made in (see BootSession). Copies from before it
        /// was recorded count as made in an earlier one. Someone who can edit this file could
        /// set it to the current start; they would still need the fingerprint.
        var boot: String?

        /// Made under the current rule, in `start`.
        func usable(in start: String?) -> Bool {
            policy == TouchIDStore.policy && start != nil && boot == start
        }
    }

    /// 2: the enrolled fingerprints only (biometryCurrentSet), no Mac password.
    static let policy = 2

    public let url: URL
    let boot: BootSession
    static let info = Data("shrug-touchid-v1".utf8)

    public init(url: URL, boot: BootSession = .system) {
        self.url = url
        self.boot = boot
    }

    public static var available: Bool {
        SecureEnclave.isAvailable && ProcessInfo.processInfo.environment["SHRUG_NO_TOUCHID"] == nil
    }

    /// Whether the file is a copy made under the current rule since the Mac last started (it may
    /// still fail to open).
    public var hasCurrentCopy: Bool {
        (try? JSONFile.load(Blob.self, from: url))?.usable(in: boot.current()) ?? false
    }

    public var isEnrolled: Bool { TouchIDStore.available && hasCurrentCopy }

    public func enroll(secret: Data) throws {
        guard TouchIDStore.available else { return }
        var error: Unmanaged<CFError>?
        // biometryCurrentSet, not biometryAny: someone who knows the Mac password could add their
        // own finger in System Settings, and with biometryAny that finger would open the copy.
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], &error)
        else { throw ShrugError("Cannot create Touch ID access control") }
        let box = try EnclaveBox.seal(secret, access: access, label: TouchIDStore.info)
        let blob = Blob(
            seKey: box.key.base64EncodedString(),
            ephemeral: box.ephemeral.base64EncodedString(),
            sealed: box.sealed.base64EncodedString(),
            created: Date(),
            policy: TouchIDStore.policy,
            boot: boot.current())
        try JSONFile.save(blob, to: url)
    }

    public func unlock(reason: String, timeout: TimeInterval, isOver: () -> Bool) throws -> Data {
        // Before anything that could show a prompt.
        let box = try usableBox()

        // Asking for the fingerprint first gives clear answers (fallback, cancel, lockout) and
        // offers the Shrug password instead of the Mac's. The Secure Enclave then accepts the
        // context that was just checked, without asking again.
        let context = LAContext()
        context.localizedFallbackTitle = "Use Shrug Password…"
        var unusable: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &unusable) else {
            throw TouchIDError.usePassword(unusable?.localizedDescription ?? "Touch ID can't be used right now")
        }
        let answer = Answer()
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, error in
            answer.finish(ok ? nil : error ?? TouchIDError.cancelled)
        }
        let failure: Answer.Failure
        do {
            failure = try answer.wait(timeout, isOver)
        } catch {
            context.invalidate()
            throw error
        }
        if let error = failure.error { throw TouchIDStore.classify(error) }
        return try open(box, context)
    }

    public func unlock(authenticated context: LAContext) throws -> Data { try open(usableBox(), context) }

    /// The copy, if a fingerprint may open it now.
    private func usableBox() throws -> EnclaveBox {
        guard TouchIDStore.available else { throw TouchIDError.usePassword("Touch ID is not available") }
        guard let blob = try? JSONFile.load(Blob.self, from: url), blob.policy == TouchIDStore.policy
        else { throw TouchIDError.invalidated }
        guard blob.usable(in: boot.current()) else {
            throw TouchIDError.usePassword("this is the first unlock since the Mac restarted")
        }
        guard let box = EnclaveBox(key: blob.seKey, ephemeral: blob.ephemeral, sealed: blob.sealed)
        else { throw TouchIDError.invalidated }
        return box
    }

    private func open(_ box: EnclaveBox, _ context: LAContext) throws -> Data {
        do {
            return try box.open(label: TouchIDStore.info, context: context)
        } catch {
            // The fingerprint was fine, so the key itself is gone: the enrolled fingers changed.
            throw TouchIDError.invalidated
        }
    }

    static func classify(_ error: Error) -> TouchIDError {
        if let e = error as? TouchIDError { return e }
        guard let la = error as? LAError else { return .cancelled }
        switch la.code {
        case .userFallback: return .usePassword("you chose the Shrug password")
        case .authenticationFailed: return .usePassword("the fingerprint wasn't recognized")
        case .biometryLockout: return .usePassword("too many failed tries")
        case .biometryNotAvailable, .biometryNotEnrolled, .biometryNotPaired, .biometryDisconnected, .passcodeNotSet,
             .notInteractive:
            return .usePassword(la.localizedDescription)
        default: return .cancelled
        }
    }

    public func remove() {
        try? FileManager.default.removeItem(at: url)
    }

    /// touchid.json keeps its copies beside it, as touchid.<tag>.json.
    public func copy(_ tag: String) -> TouchIDKeyStore {
        TouchIDStore(url: url.deletingPathExtension().appendingPathExtension(tag).appendingPathExtension("json"), boot: boot)
    }

    public func removeCopies(except tags: Set<String>) {
        let dir = url.deletingLastPathComponent()
        let head = url.deletingPathExtension().lastPathComponent + "."
        for name in (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
        where name.hasPrefix(head) && name.hasSuffix(".json") && name != url.lastPathComponent {
            let tag = String(name.dropFirst(head.count).dropLast(5))
            if !tag.isEmpty, !tag.contains("."), !tags.contains(tag) {
                try? FileManager.default.removeItem(at: dir.appendingPathComponent(name))
            }
        }
    }
}

/// Where the Touch ID copy asks which start of the Mac this is, so tests can answer instead of macOS.
public struct BootSession: Sendable {
    /// Nil when macOS doesn't say.
    public let current: @Sendable () -> String?

    public init(_ current: @escaping @Sendable () -> String?) { self.current = current }

    /// A new one each time the Mac starts; the same through sleep, logout and app restarts.
    /// (kern.boottime would move when the clock is set.)
    public static let system = BootSession {
        var size = 0
        guard sysctlbyname("kern.bootsessionuuid", nil, &size, nil, 0) == 0, size > 1 else { return nil }
        var bytes = [CChar](repeating: 0, count: size)
        guard sysctlbyname("kern.bootsessionuuid", &bytes, &size, nil, 0) == 0 else { return nil }
        return String(cString: bytes)
    }
}

/// The answer from the Touch ID prompt, handed from its callback to the waiting thread.
private final class Answer: @unchecked Sendable {
    struct Failure { let error: Error? }
    private let lock = NSLock()
    private let done = DispatchSemaphore(value: 0)
    private var result: Failure?

    func finish(_ error: Error?) {
        lock.lock()
        result = Failure(error: error)
        lock.unlock()
        done.signal()
    }

    /// Throws `timedOut`, or `cancelled` once `isOver`.
    func wait(_ timeout: TimeInterval, _ isOver: () -> Bool) throws -> Failure {
        let deadline = DispatchTime.now() + timeout
        while done.wait(timeout: min(deadline, .now() + 0.2)) != .success {
            if isOver() { throw TouchIDError.cancelled }
            if .now() >= deadline { throw TouchIDError.timedOut }
        }
        lock.lock()
        defer { lock.unlock() }
        return result ?? Failure(error: TouchIDError.cancelled)
    }
}

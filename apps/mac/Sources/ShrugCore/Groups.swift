import CryptoKit
import Foundation

/// Groups: the folders at the top of ~/Shrug. Each has its own local/, synced/ and remote/.
///
///     ~/Shrug/default/synced/ssh/id_ed25519
///     ~/Shrug/prod/synced/kube/config
///
/// `default` opens when Shrug unlocks. Every other group has a key of its own and stays locked,
/// its names visible and its contents not, until it is unlocked too (a fingerprint).
///
/// Inside Shrug, and in the bucket, a path in the default group has no group in front of it
/// ("synced/ssh/id_ed25519", as before there were groups), and a path in any other group
/// starts with the group's name ("prod/synced/kube/config"). `shown` and `stored` go between
/// that and what you see in ~/Shrug.
public enum GroupPath {
    /// The group that opens with Shrug.
    public static let defaultName = "default"
    /// The three folders every group has.
    public static let folders = ["local", "synced", "remote"]

    /// Whether a new group can be called this: letters, digits, "-" and "_", starting with a
    /// letter or digit, at most 32, and none of the names that already mean something.
    public static func isValidName(_ name: String) -> Bool {
        guard (1...32).contains(name.utf8.count), name != defaultName, !folders.contains(name),
              let first = name.utf8.first, isAlphanumeric(first)
        else { return false }
        return name.utf8.allSatisfy { isAlphanumeric($0) || $0 == 0x2D || $0 == 0x5F }
    }

    private static func isAlphanumeric(_ c: UInt8) -> Bool {
        (0x30...0x39).contains(c) || (0x41...0x5A).contains(c) || (0x61...0x7A).contains(c)
    }

    private static func first(_ path: String) -> Substring {
        path.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
    }

    /// The group a stored path is in: nil for the default group (and for no path at all).
    public static func group(of path: String) -> String? {
        let head = first(path)
        return head.isEmpty || head == defaultName || folders.contains(String(head)) ? nil : String(head)
    }

    /// A stored path without its group: "prod/synced/x" and "synced/x" are both "synced/x".
    public static func inGroup(_ path: String) -> String {
        guard let group = group(of: path) else { return path }
        return path.count > group.count ? String(path.dropFirst(group.count + 1)) : ""
    }

    /// Whether a stored path is one of a group's three folders: "synced", "prod/remote".
    public static func isFolder(_ path: String) -> Bool { folders.contains(inGroup(path)) }

    /// A stored path as ~/Shrug shows it: "synced/x" is "default/synced/x".
    public static func shown(_ path: String) -> String {
        folders.contains(String(first(path))) ? defaultName + "/" + path : path
    }

    /// What ~/Shrug shows, as it is stored: "default/synced/x" is "synced/x". A path that
    /// starts with one of the three folders is taken as the default group's, as it was before
    /// there were groups.
    public static func stored(_ shown: String) -> String {
        shown.hasPrefix(defaultName + "/") ? String(shown.dropFirst(defaultName.count + 1)) : shown
    }
}

/// A group as the bucket keeps it (`m/g/…`, sealed like the other metadata).
public struct GroupRecord: Codable, Equatable, Sendable {
    public var name: String
    public var createdAt: Date
    /// The group's key, wrapped with the Shrug password.
    public var keyring: Keyring
    /// Tells the group's key from any other (see `GroupKeys.check`).
    public var check: String
    /// Set once the group was deleted. The record stays, so every Mac hears of it.
    public var deletedAt: Date?

    public init(name: String, createdAt: Date, keyring: Keyring, check: String, deletedAt: Date? = nil) {
        self.name = name
        self.createdAt = createdAt
        self.keyring = keyring
        self.check = check
        self.deletedAt = deletedAt
    }
}

/// The keys that seal a group's contents, derived from the group's own random key. That key
/// comes from nowhere else: not from the vault key, so an unlocked Shrug holds nothing that
/// opens a locked group.
public struct GroupKeys: @unchecked Sendable {
    /// Seals what is kept in the bucket too (synced/ and remote/).
    public let shared: SymmetricKey
    /// Seals what stays on this Mac (local/, and files that only last until Shrug locks).
    public let local: SymmetricKey

    /// `localKey` is this Mac's own key: what stays here opens only with both.
    public init(key: SymmetricKey, localKey: SymmetricKey) {
        shared = ShrugCrypto.subkey(key, "shrug-group-content-v1")
        local = HKDF<SHA256>.deriveKey(inputKeyMaterial: key, salt: localKey.rawData,
                                       info: Data("shrug-group-local-v1".utf8), outputByteCount: 32)
    }

    /// A short value only this key gives, kept in the group's record: a key that doesn't give
    /// it belongs to another group, or to an earlier one of the same name.
    public static func check(_ key: SymmetricKey) -> String {
        ShrugCrypto.hmacHex(ShrugCrypto.subkey(key, "shrug-group-check-v1"), "check")
    }
}

extension VaultKeys {
    /// The bucket name of a group's record.
    public func groupKey(_ name: String) -> String { "m/g/" + ShrugCrypto.hmacHex(names, "group:" + name) }
}

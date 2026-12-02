import CryptoKit
import Foundation
import Security

/// Data sealed by one Mac's security chip (see `ChipSeal`).
public struct ChipSealed: Codable, Equatable, Sendable {
    /// The chip's private key, in a form only the chip that made it can use.
    public var key: String
    public var ephemeral: String
    public var sealed: String

    public init(key: String, ephemeral: String, sealed: String) {
        self.key = key
        self.ephemeral = ephemeral
        self.sealed = sealed
    }
}

/// Seals data so that only this Mac's security chip can open it again, with no prompt.
/// ~/.shrug/keyring.json is sealed this way on top of the Shrug password, so a copy of it
/// taken off this Mac (a stolen disk, a backup) is no use for guessing the password elsewhere.
public protocol ChipSeal {
    var isAvailable: Bool { get }
    func seal(_ data: Data) throws -> ChipSealed
    /// Throws if this Mac's chip didn't seal it (it came from another Mac, or the chip was reset).
    func open(_ sealed: ChipSealed) throws -> Data
}

/// The Secure Enclave: its key never leaves the chip, so what it seals opens only on this Mac.
public struct SecureEnclaveSeal: ChipSeal {
    static let info = Data("shrug-keyring-chip-v1".utf8)

    public init() {}

    public var isAvailable: Bool { SecureEnclave.isAvailable }

    public func seal(_ data: Data) throws -> ChipSealed {
        var error: Unmanaged<CFError>?
        // No fingerprint or password: the Shrug password is still needed inside. After first
        // unlock, not when unlocked: unlocking over SSH while the screen is locked must work.
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &error)
        else { throw ShrugError("Cannot create the security chip's access control") }
        let box = try EnclaveBox.seal(data, access: access, label: SecureEnclaveSeal.info)
        return ChipSealed(
            key: box.key.base64EncodedString(),
            ephemeral: box.ephemeral.base64EncodedString(),
            sealed: box.sealed.base64EncodedString())
    }

    public func open(_ s: ChipSealed) throws -> Data {
        guard let box = EnclaveBox(key: s.key, ephemeral: s.ephemeral, sealed: s.sealed)
        else { throw ShrugError("The security chip's seal is damaged") }
        do {
            return try box.open(label: SecureEnclaveSeal.info)
        } catch {
            throw ShrugError("This Mac's security chip can't open it")
        }
    }
}

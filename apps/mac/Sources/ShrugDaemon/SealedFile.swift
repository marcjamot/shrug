import CryptoKit
import Foundation
import ShrugCore

/// The two files this Mac keeps sealed with its local key: its settings and its index of ~/Shrug.
/// The settings are kept as two copies (see TwoCopies): nothing works without them.
enum SealedFile {
    case state, index

    private var label: String { self == .state ? "shrug-state-v1" : "shrug-index-v1" }

    func url(_ paths: ShrugPaths) -> URL { self == .state ? paths.stateFile : paths.indexFile }

    private func copies(_ paths: ShrugPaths) -> TwoCopies { TwoCopies(paths.stateFile, paths.stateCopy) }

    /// What setting up again does, and what it costs.
    private static let startAgain = "Move ~/.shrug away and run ./setup to join your vault again: what reached the "
        + "storage comes back, files in local/ and ~/ShrugDisk don't."
    static let bothUnusable = "This Mac's Shrug settings are damaged, and there is no good copy of them. " + startAgain
    static let bothMissing = "This Mac's Shrug settings are missing, and so is their copy. " + startAgain
    /// Told once the first copy of the settings couldn't be used.
    static let copyUsed = "This Mac's Shrug settings were damaged or missing, so Shrug used their copy, which may "
        + "lack the very last change, and repaired them. Nothing is needed from you."

    /// The plain contents, or nil if the file doesn't exist yet.
    func read(_ paths: ShrugPaths, key: SymmetricKey) throws -> Data? {
        if self == .state { return try SealedFile.settings(paths, key: key)?.value }
        let url = url(paths)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        guard let sealed = try? Data(contentsOf: url),
              let plain = try? ShrugCrypto.open(sealed, key: ShrugCrypto.subkey(key, label), aad: Data(label.utf8))
        else { throw ShrugError("Can't decrypt this Mac's index of ~/Shrug") }
        return plain
    }

    /// The settings: the first copy that opens, the other put right from it. Says whether the
    /// second copy had to stand in.
    static func settings(_ paths: ShrugPaths, key: SymmetricKey) throws -> TwoCopies.Found<Data>? {
        let label = SealedFile.state.label
        return try SealedFile.state.copies(paths).read(
            { try ShrugCrypto.open($0, key: ShrugCrypto.subkey(key, label), aad: Data(label.utf8)) },
            failed: { _ in ShrugError(bothUnusable) })
    }

    func write(_ plain: Data, _ paths: ShrugPaths, key: SymmetricKey) throws {
        let sealed = try ShrugCrypto.seal(plain, key: ShrugCrypto.subkey(key, label), aad: Data(label.utf8))
        if self == .state {
            try copies(paths).write(sealed)
        } else {
            try JSONFile.writeAtomically(sealed, to: url(paths))
        }
    }
}

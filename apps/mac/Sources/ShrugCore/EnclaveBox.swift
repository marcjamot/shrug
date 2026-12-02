import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Data sealed with a key only this Mac's Secure Enclave can use, as `SecureEnclaveSeal` and
/// `TouchIDStore` keep it, each in its own file: the chip's private key (in a form only the
/// chip that made it can use), the public half of a one-time key, and the data, sealed with a
/// key the two agree on.
struct EnclaveBox {
    var key: Data
    var ephemeral: Data
    var sealed: Data

    /// Nil if any part isn't base64.
    init?(key: String, ephemeral: String, sealed: String) {
        guard let key = Data(base64Encoded: key), let ephemeral = Data(base64Encoded: ephemeral),
              let sealed = Data(base64Encoded: sealed)
        else { return nil }
        self.init(key: key, ephemeral: ephemeral, sealed: sealed)
    }

    init(key: Data, ephemeral: Data, sealed: Data) {
        self.key = key
        self.ephemeral = ephemeral
        self.sealed = sealed
    }

    /// Makes a new chip key under `access` and seals `data` for it. `label` tells the uses
    /// apart: it goes into the derived key and is authenticated with the data.
    static func seal(_ data: Data, access: SecAccessControl, label: Data) throws -> EnclaveBox {
        let chipKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: chipKey.publicKey)
        return EnclaveBox(
            key: chipKey.dataRepresentation,
            ephemeral: ephemeral.publicKey.rawRepresentation,
            sealed: try ShrugCrypto.seal(data, key: kek(shared, label: label), aad: label))
    }

    /// Throws if this Mac's chip can't use the key, or the data wasn't sealed for it with `label`.
    /// `context`: an authentication already checked, which the chip accepts without asking again.
    func open(label: Data, context: LAContext? = nil) throws -> Data {
        let chipKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: key, authenticationContext: context)
        let shared = try chipKey.sharedSecretFromKeyAgreement(
            with: P256.KeyAgreement.PublicKey(rawRepresentation: ephemeral))
        return try ShrugCrypto.open(sealed, key: EnclaveBox.kek(shared, label: label), aad: label)
    }

    static func kek(_ shared: SharedSecret, label: Data) -> SymmetricKey {
        shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(), sharedInfo: label, outputByteCount: 32)
    }
}

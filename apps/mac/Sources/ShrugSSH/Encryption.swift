import CommonCrypto
import Foundation

/// How a key file in OpenSSH's own format is encrypted with its passphrase: bcrypt and AES, which
/// is what ssh-keygen writes. (aes256-ctr since OpenSSH 7.6, and aes256-cbc before it.)
struct Encryption {
    /// ssh-keygen's own is 24. More than this is a file made to keep Shrug busy: it would take
    /// more than ten seconds for each signature.
    static let maxRounds: UInt32 = 2000

    private let mode: CCMode
    private let keySize: Int
    private let salt: Data
    private let rounds: Int

    /// Nil: ssh may know it, but this doesn't.
    init?(cipher: String, kdf: String, options: Data) {
        let modes = ["ctr": CCMode(kCCModeCTR), "cbc": CCMode(kCCModeCBC)]
        let sizes = ["aes128": kCCKeySizeAES128, "aes192": kCCKeySizeAES192, "aes256": kCCKeySizeAES256]
        let parts = cipher.split(separator: "-").map(String.init)
        var options = SSHReader(options)
        guard kdf == "bcrypt", parts.count == 2, let size = sizes[parts[0]], let mode = modes[parts[1]],
              let salt = try? options.string(), !salt.isEmpty, let rounds = try? options.u32(), options.rest.isEmpty,
              (1...Encryption.maxRounds).contains(rounds) else { return nil }
        (self.mode, keySize, self.salt, self.rounds) = (mode, size, Data(salt), Int(rounds))
    }

    /// The content, for the caller to overwrite. Only its own form tells whether the passphrase was right.
    func open(_ sealed: Data, _ passphrase: SecretBytes, _ isCancelled: () -> Bool) throws -> Data {
        guard !sealed.isEmpty, sealed.count % kCCBlockSizeAES128 == 0 else { throw SSHKeyError.damaged }
        var key = try BcryptPBKDF.key(passphrase, salt: salt, rounds: rounds, count: keySize + kCCBlockSizeAES128,
                                      isCancelled: isCancelled)
        defer { key.wipe() }
        var cryptor: CCCryptorRef?
        defer { CCCryptorRelease(cryptor) }
        let made = key.withUnsafeBytes { key in
            CCCryptorCreateWithMode(CCOperation(kCCDecrypt), mode, CCAlgorithm(kCCAlgorithmAES), CCPadding(ccNoPadding),
                                    key.baseAddress! + keySize, key.baseAddress!, keySize, nil, 0, 0,
                                    CCModeOptions(kCCModeOptionCTR_BE), &cryptor)
        }
        guard made == kCCSuccess else { throw SSHKeyError.damaged }
        var opened = Data(count: sealed.count)
        var count = 0
        let updated = opened.withUnsafeMutableBytes { out in
            sealed.withUnsafeBytes { CCCryptorUpdate(cryptor, $0.baseAddress, $0.count, out.baseAddress, out.count, &count) }
        }
        guard updated == kCCSuccess, count == sealed.count else {
            opened.wipe()
            throw SSHKeyError.damaged
        }
        return opened
    }
}

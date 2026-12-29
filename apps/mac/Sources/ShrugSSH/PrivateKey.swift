import CryptoKit
import Foundation
import Security

/// The flags of a signature request, which only matter for RSA keys.
public struct SSHSignFlags: OptionSet {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }

    public static let rsaSHA256 = SSHSignFlags(rawValue: 2)
    public static let rsaSHA512 = SSHSignFlags(rawValue: 4)
}

/// A private key that can sign. The buffers used while parsing are overwritten afterwards. The
/// file's contents stay the caller's to overwrite, and CryptoKit and Security keep the key in
/// their own memory for as long as this value lives.
public struct SSHPrivateKey {
    private enum Secret {
        case ed25519(Curve25519.Signing.PrivateKey)
        case ecdsa(any ECDSAPrivateKey)
        case rsa(SecKey)
    }

    static let maxFileSize = 1 << 16

    /// With the comment that came with the key, if there was one.
    public let publicKey: SSHPublicKey
    private let secret: Secret

    /// Reads a key file: OpenSSH's own format, or the older PEM formats for RSA ("RSA PRIVATE KEY")
    /// and, as far as CryptoKit reads them, for ECDSA ("EC PRIVATE KEY", "PRIVATE KEY"). Throws
    /// `SSHKeyError`.
    ///
    /// Only OpenSSH's own format can be read with a passphrase (see `Encryption`). Without one,
    /// `needsPassphrase` tells the public key, which the file has in the clear. Trying a passphrase
    /// is slow on purpose; it throws CancellationError soon after `isCancelled` says so.
    public init(contents: Data, passphrase: SecretBytes? = nil, isCancelled: () -> Bool = { false }) throws {
        guard contents.count <= SSHPrivateKey.maxFileSize else { throw SSHKeyError.notAPrivateKey }
        let labels = ["OPENSSH PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "PRIVATE KEY", "ENCRYPTED PRIVATE KEY",
                      "DSA PRIVATE KEY"]
        guard let (label, header) = labels.lazy.compactMap({ label in
            contents.range(of: Data("-----BEGIN \(label)-----".utf8)).map { (label, $0) }
        }).first else { throw SSHKeyError.notAPrivateKey }
        if label == "ENCRYPTED PRIVATE KEY" { throw SSHKeyError.passphraseProtected }
        if label == "DSA PRIVATE KEY" { throw SSHKeyError.unsupported("DSA") }

        let afterHeader = contents[header.upperBound...]
        guard let footer = afterHeader.range(of: Data("-----END \(label)-----".utf8)) else { throw SSHKeyError.damaged }
        let body = afterHeader[..<footer.lowerBound]
        if body.range(of: Data("ENCRYPTED".utf8)) != nil, body.range(of: Data("Proc-Type:".utf8)) != nil {
            throw SSHKeyError.passphraseProtected
        }
        guard var decoded = Data(base64Encoded: body, options: .ignoreUnknownCharacters) else { throw SSHKeyError.damaged }
        defer { decoded.wipe() }
        do {
            switch label {
            case "OPENSSH PRIVATE KEY": (secret, publicKey) = try SSHPrivateKey.openSSH(decoded, passphrase, isCancelled)
            case "RSA PRIVATE KEY":
                secret = .rsa(try SSHPrivateKey.rsa(pkcs1: decoded))
                publicKey = try SSHPrivateKey.publicKey(of: secret)
            default:
                guard let key = ecdsaCurves.lazy.compactMap({ try? $0.init(derRepresentation: decoded) as any ECDSAPrivateKey }).first
                else { throw SSHKeyError.oldFormat }
                secret = .ecdsa(key)
                publicKey = try SSHPrivateKey.publicKey(of: secret)
            }
        } catch let error as SSHKeyError {
            throw error
        } catch let error as CancellationError {
            throw error
        } catch {
            throw SSHKeyError.damaged
        }
    }

    /// Reads a key as ssh-add hands it to an agent (OpenSSH's PROTOCOL.agent), without the message's number.
    init(added message: SSHReader) throws {
        var message = message
        secret = try SSHPrivateKey.secret(&message)
        publicKey = try SSHPrivateKey.publicKey(of: secret, comment: message.text())
    }

    /// The format is described in OpenSSH's PROTOCOL.key.
    private static func openSSH(_ decoded: Data, _ passphrase: SecretBytes?, _ isCancelled: () -> Bool) throws -> (Secret, SSHPublicKey) {
        let magic = Data("openssh-key-v1\0".utf8)
        guard decoded.starts(with: magic) else { throw SSHKeyError.damaged }
        var outer = SSHReader(decoded.dropFirst(magic.count))
        let cipher = try outer.text(), kdf = try outer.text(), kdfOptions = try outer.string()
        let count = try outer.u32()
        let publicBlob = try outer.string()
        guard count == 1 else { throw SSHKeyError.unsupported("a file with \(count) keys") }
        let sealed = try outer.string()
        guard cipher != "none" else { return try checked(sealed, publicBlob) }

        guard let encryption = Encryption(cipher: cipher, kdf: kdf, options: kdfOptions) else { throw SSHKeyError.passphraseProtected }
        guard let publicKey = try? SSHPublicKey(blob: publicBlob) else { throw SSHKeyError.damaged }
        guard publicKey.isPlain else { throw SSHKeyError.unsupported(publicKey.type) }
        guard let passphrase else { throw SSHKeyError.needsPassphrase(publicKey) }
        var opened = try encryption.open(sealed, passphrase, isCancelled)
        defer { opened.wipe() }
        // The same random number twice, unless the passphrase is wrong.
        var start = SSHReader(opened)
        guard try start.u32() == start.u32() else { throw SSHKeyError.wrongPassphrase }
        return try checked(opened, publicBlob)
    }

    /// The part of the file that holds the secret, which has to fit the public key before it.
    private static func checked(_ opened: Data, _ publicBlob: Data) throws -> (Secret, SSHPublicKey) {
        var inner = SSHReader(opened)
        guard try inner.u32() == inner.u32() else { throw SSHKeyError.damaged }
        let secret = try secret(&inner)
        let publicKey = try publicKey(of: secret, comment: String(decoding: inner.string(), as: UTF8.self))
        guard publicKey.blob == publicBlob, inner.rest.enumerated().allSatisfy({ $1 == UInt8(truncatingIfNeeded: $0 + 1) }) else {
            throw SSHKeyError.damaged
        }
        return (secret, publicKey)
    }

    /// A key's type and numbers, which a file and a message to an agent have in the same form.
    private static func secret(_ inner: inout SSHReader) throws -> Secret {
        let type = try inner.text()
        if type == "ssh-ed25519" {
            _ = try inner.string() // the public half
            let both = try inner.string() // the secret half, then the public one again
            guard both.count == 64 else { throw SSHKeyError.damaged }
            return .ed25519(try Curve25519.Signing.PrivateKey(rawRepresentation: both.prefix(32)))
        }
        if type == "ssh-rsa" {
            let n = try inner.mpint(), e = try inner.mpint(), d = try inner.mpint()
            let qInverse = try inner.mpint(), p = try inner.mpint(), q = try inner.mpint()
            guard n.count <= RSA.maxModulusBytes else { throw SSHKeyError.unsupported("RSA with more than 16384 bits") }
            guard [e, d, qInverse, p, q].allSatisfy({ !$0.isEmpty && $0.count <= n.count }) else { throw SSHKeyError.damaged }
            var pkcs1 = RSA.privatePKCS1(n: n, e: e, d: d, p: p, q: q, qInverse: qInverse)
            defer { pkcs1.wipe() }
            return .rsa(try rsa(pkcs1: pkcs1))
        }
        guard let curve = ecdsaCurves.first(where: { type == "ecdsa-sha2-\($0.curve)" }) else { throw SSHKeyError.unsupported(type) }
        _ = try inner.string() // the curve again
        _ = try inner.string() // the public half
        guard var number = try inner.mpint().leftPadded(to: curve.size) else { throw SSHKeyError.damaged }
        defer { number.wipe() }
        return .ecdsa(try curve.init(rawRepresentation: number))
    }

    /// Signs once to check that the numbers belong together: a signature made with a damaged RSA
    /// key could give the key away.
    private static func rsa(pkcs1: Data) throws -> SecKey {
        let probe = Data("probe".utf8) as CFData
        let algorithm = SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA256
        guard let key = RSA.key(pkcs1: pkcs1, isPrivate: true),
              let half = SecKeyCopyPublicKey(key),
              let signature = SecKeyCreateSignature(key, algorithm, probe, nil),
              SecKeyVerifySignature(half, algorithm, probe, signature, nil) else { throw SSHKeyError.damaged }
        return key
    }

    private static func publicKey(of secret: Secret, comment: String = "") throws -> SSHPublicKey {
        var blob = SSHWriter()
        switch secret {
        case .ed25519(let key):
            blob.string("ssh-ed25519")
            blob.string(key.publicKey.rawRepresentation)
        case .ecdsa(let key):
            let curve = Swift.type(of: key).curve
            blob.string("ecdsa-sha2-\(curve)")
            blob.string(curve)
            blob.string(key.point)
        case .rsa(let key):
            guard let numbers = RSA.publicNumbers(of: key) else { throw SSHKeyError.damaged }
            blob.string("ssh-rsa")
            blob.mpint(numbers.exponent)
            blob.mpint(numbers.modulus)
        }
        return try SSHPublicKey(blob: blob.data, comment: comment)
    }

    /// The signature in SSH's format, ready to be the answer to an agent's client.
    public func sign(_ data: Data, flags: SSHSignFlags = []) throws -> Data {
        var out = SSHWriter()
        switch secret {
        case .ed25519(let key):
            out.string(publicKey.type)
            out.string(try key.signature(for: data))
        case .ecdsa(let key):
            let raw = try key.rawSignature(of: data)
            var halves = SSHWriter()
            halves.mpint(raw.prefix(raw.count / 2))
            halves.mpint(raw.suffix(raw.count / 2))
            out.string(publicKey.type)
            out.string(halves.data)
        case .rsa(let key):
            guard !flags.isDisjoint(with: [.rsaSHA256, .rsaSHA512]) else { throw SSHKeyError.sha1Refused }
            let name = flags.contains(.rsaSHA256) ? "rsa-sha2-256" : "rsa-sha2-512"
            var error: Unmanaged<CFError>?
            guard let signature = SecKeyCreateSignature(key, RSA.algorithm(name)!, data as CFData, &error) as Data? else {
                throw error?.takeRetainedValue() ?? SSHKeyError.damaged as Error
            }
            out.string(name)
            out.string(signature)
        }
        return out.data
    }
}

public enum SSHKeyError: Error, Equatable, CustomStringConvertible {
    case notAPrivateKey
    case notAPublicKey
    /// With a passphrase that can't be used here: in an older format, for example.
    case passphraseProtected
    /// The passphrase opens it. With the public key, which needs none.
    case needsPassphrase(SSHPublicKey)
    case wrongPassphrase
    case damaged
    /// A PEM file that ssh-keygen can turn into OpenSSH's own format.
    case oldFormat
    /// With what it is, for example "ssh-dss".
    case unsupported(String)
    /// The other side asked for RSA with SHA-1 ("ssh-rsa").
    case sha1Refused

    public var description: String {
        switch self {
        case .notAPrivateKey: return "This is not an SSH private key"
        case .notAPublicKey: return "This is not an SSH public key"
        case .passphraseProtected: return "This SSH key is protected by a passphrase. Remove it with: ssh-keygen -p -f <key file>"
        case .needsPassphrase: return "This SSH key needs its passphrase"
        case .wrongPassphrase: return "Wrong passphrase"
        case .damaged: return "This SSH key is damaged or incomplete"
        case .oldFormat:
            return "This SSH key is in an older format that is not supported. Convert it with: ssh-keygen -p -f <key file>"
        case .unsupported(let kind): return "This kind of SSH key is not supported: \(kind)"
        case .sha1Refused: return "The server asked for an RSA signature with SHA-1 (ssh-rsa), which is no longer safe"
        }
    }
}

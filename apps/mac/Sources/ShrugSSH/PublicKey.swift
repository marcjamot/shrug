import CryptoKit
import Foundation

public struct SSHPublicKey: Hashable {
    /// For example "ssh-ed25519" or "ecdsa-sha2-nistp256".
    public let type: String
    /// The key as it goes over the wire, and in base64 in a .pub file.
    public let blob: Data
    public let comment: String
    /// The blob without a certificate around it. The same as `blob` for a key that has none.
    let plainBlob: Data

    public init(blob: Data, comment: String = "") throws {
        do {
            var reader = SSHReader(blob)
            type = try reader.text()
            plainBlob = try SSHPublicKey.withoutCertificate(type, blob)
        } catch {
            throw SSHKeyError.notAPublicKey
        }
        self.blob = Data(blob)
        self.comment = comment
    }

    /// A line from a .pub file: type, base64 and an optional comment.
    public init(line: String) throws {
        let parts = line.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(maxSplits: 2, whereSeparator: { $0 == " " || $0 == "\t" })
        guard parts.count >= 2, !line.hasPrefix("-----") else { throw SSHKeyError.notAPublicKey }
        guard let blob = Data(base64Encoded: String(parts[1])) else { throw SSHKeyError.damaged }
        try self.init(blob: blob, comment: parts.count > 2 ? String(parts[2]) : "")
        guard type == parts[0] else { throw SSHKeyError.damaged }
    }

    /// As ssh shows it: "SHA256:" and base64 without padding. A certificate has its key's.
    public var fingerprint: String {
        "SHA256:" + Data(SHA256.hash(data: plainBlob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    /// Of a type that can be used here, without a certificate around it.
    var isPlain: Bool { SSHPublicKey.fieldCount(type) != nil }

    /// Fields after the type, for the types that can be checked here.
    private static func fieldCount(_ type: String) -> Int? {
        switch type {
        case "ssh-ed25519": return 1
        case "ssh-rsa": return 2
        default: return ecdsaCurves.contains { type == "ecdsa-sha2-\($0.curve)" } ? 2 : nil
        }
    }

    private static func withoutCertificate(_ type: String, _ blob: Data) throws -> Data {
        let suffix = "-cert-v01@openssh.com"
        let isCertificate = type.hasSuffix(suffix)
        let plainType = isCertificate ? String(type.dropLast(suffix.count)) : type
        guard let fields = fieldCount(plainType) else { return Data(blob) }
        var reader = SSHReader(blob)
        _ = try reader.string() // the type
        if isCertificate { _ = try reader.string() } // a nonce
        var plain = SSHWriter()
        plain.string(plainType)
        for _ in 0..<fields { plain.string(try reader.string()) }
        guard isCertificate || reader.rest.isEmpty else { throw MalformedMessage() }
        return plain.data
    }

    /// Whether this key made `signature` (in SSH's format) over `data`. False for key types this
    /// library can't check, and for signatures with SHA-1.
    func isValid(signature: Data, of data: Data) -> Bool {
        (try? checks(signature, data)) ?? false
    }

    private func checks(_ signature: Data, _ data: Data) throws -> Bool {
        var key = SSHReader(plainBlob)
        var made = SSHReader(signature)
        let type = try key.text()
        let algorithm = try made.text()
        let bytes = try made.string()
        if type == "ssh-rsa" {
            let exponent = try key.mpint()
            let modulus = try key.mpint()
            guard let algorithm = RSA.algorithm(algorithm), modulus.count <= RSA.maxModulusBytes, exponent.count <= modulus.count,
                  let rsa = RSA.key(pkcs1: RSA.publicPKCS1(modulus: modulus, exponent: exponent), isPrivate: false) else {
                return false
            }
            return SecKeyVerifySignature(rsa, algorithm, data as CFData, bytes as CFData, nil)
        }
        guard algorithm == type else { return false }
        if type == "ssh-ed25519" {
            return try Curve25519.Signing.PublicKey(rawRepresentation: key.string()).isValidSignature(bytes, for: data)
        }
        guard let curve = ecdsaCurves.first(where: { type == "ecdsa-sha2-\($0.curve)" }),
              try key.text() == curve.curve else { return false }
        var halves = SSHReader(bytes)
        guard let r = try halves.mpint().leftPadded(to: curve.size),
              let s = try halves.mpint().leftPadded(to: curve.size) else { return false }
        return curve.isValid(rawSignature: r + s, of: data, by: try key.string())
    }
}

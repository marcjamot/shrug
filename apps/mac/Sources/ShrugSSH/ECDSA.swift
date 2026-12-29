import CryptoKit
import Foundation

/// What the three NIST curves have in common. Each signs with the hash SSH prescribes for it.
protocol ECDSAPrivateKey {
    /// As in the key type "ecdsa-sha2-<curve>".
    static var curve: String { get }
    /// Bytes in the secret number, and in each half of a signature.
    static var size: Int { get }
    static func isValid(rawSignature: Data, of data: Data, by point: Data) -> Bool

    init<D: ContiguousBytes>(rawRepresentation: D) throws
    init<Bytes: RandomAccessCollection>(derRepresentation: Bytes) throws where Bytes.Element == UInt8
    var point: Data { get }
    func rawSignature(of data: Data) throws -> Data
}

let ecdsaCurves: [any ECDSAPrivateKey.Type] = [
    P256.Signing.PrivateKey.self, P384.Signing.PrivateKey.self, P521.Signing.PrivateKey.self,
]

extension P256.Signing.PrivateKey: ECDSAPrivateKey {
    static let curve = "nistp256"
    static let size = 32
    var point: Data { publicKey.x963Representation }
    func rawSignature(of data: Data) throws -> Data { try signature(for: data).rawRepresentation }
    static func isValid(rawSignature: Data, of data: Data, by point: Data) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: point),
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: rawSignature) else { return false }
        return key.isValidSignature(signature, for: data)
    }
}

extension P384.Signing.PrivateKey: ECDSAPrivateKey {
    static let curve = "nistp384"
    static let size = 48
    var point: Data { publicKey.x963Representation }
    func rawSignature(of data: Data) throws -> Data { try signature(for: data).rawRepresentation }
    static func isValid(rawSignature: Data, of data: Data, by point: Data) -> Bool {
        guard let key = try? P384.Signing.PublicKey(x963Representation: point),
              let signature = try? P384.Signing.ECDSASignature(rawRepresentation: rawSignature) else { return false }
        return key.isValidSignature(signature, for: data)
    }
}

extension P521.Signing.PrivateKey: ECDSAPrivateKey {
    static let curve = "nistp521"
    static let size = 66
    var point: Data { publicKey.x963Representation }
    func rawSignature(of data: Data) throws -> Data { try signature(for: data).rawRepresentation }
    static func isValid(rawSignature: Data, of data: Data, by point: Data) -> Bool {
        guard let key = try? P521.Signing.PublicKey(x963Representation: point),
              let signature = try? P521.Signing.ECDSASignature(rawRepresentation: rawSignature) else { return false }
        return key.isValidSignature(signature, for: data)
    }
}

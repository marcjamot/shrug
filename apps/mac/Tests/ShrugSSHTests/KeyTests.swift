import XCTest
@testable import ShrugSSH

final class KeyTests: XCTestCase {
    func testReadsEveryKindOfKeyAsSSHDoes() throws {
        let all = try temporaryFolder(self).appendingPathComponent("all.pub")
        try Data(keyNames.map { try fixtureText("\($0).pub") }.joined().utf8).write(to: all)
        let shown = try runTool("ssh-keygen", ["-lf", all.path], agent: "").output
        for name in keyNames {
            let key = try fixtureKey(name).publicKey
            XCTAssertEqual(key, try SSHPublicKey(line: fixtureText("\(name).pub")), name)
            XCTAssertEqual(key.comment, "throwaway test key")
            XCTAssertTrue(shown.contains(" \(key.fingerprint) "), shown)
        }
        XCTAssertEqual(try fixtureKey("rsa_pem").publicKey.blob, try fixtureKey("rsa").publicKey.blob)
        XCTAssertEqual(try fixtureKey("ecdsa_pkcs8").publicKey.blob, try fixtureKey("ecdsa521").publicKey.blob)
        XCTAssertEqual(try fixtureKey("ecdsa_pem").publicKey.type, "ecdsa-sha2-nistp256")
        // A certificate has the fingerprint of the key in it.
        XCTAssertEqual(try SSHPublicKey(line: fixtureText("ed25519-cert.pub")).fingerprint,
                       try fixtureKey("ed25519").publicKey.fingerprint)
    }

    func testSaysWhyAKeyCannotBeUsed() throws {
        func assertRefused(_ contents: Data, _ expected: SSHKeyError, line: UInt = #line) {
            XCTAssertThrowsError(try SSHPrivateKey(contents: contents), line: line) {
                XCTAssertEqual($0 as? SSHKeyError, expected, line: line)
            }
        }
        assertRefused(try fixture("passphrase"), .passphraseProtected)
        assertRefused(try fixture("passphrase_pem"), .passphraseProtected)
        assertRefused(try fixture("ecdsa_pem_explicit_curve"), .oldFormat)
        assertRefused(try fixture("ed25519.pub"), .notAPrivateKey)
        assertRefused(Data(), .notAPrivateKey)
        for name in keyNames + ["rsa_pem"] {
            let whole = try fixture(name)
            assertRefused(whole.prefix(whole.count - 40), .damaged)
            // The middle is missing, but it still looks like a key file.
            assertRefused(whole.prefix(150) + whole.suffix(100), .damaged)
        }
        for line in ["", "ssh-ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----", "ssh-ed25519 AAAA", "ssh-ed25519 !!!!"] {
            XCTAssertThrowsError(try SSHPublicKey(line: line)) { XCTAssertTrue($0 is SSHKeyError, line) }
        }
    }

    /// One flipped bit, tried at places all over the file, gives an error, or a key that still works because the bit was in
    /// a part that doesn't matter (like the comment). Never a crash or a key that signs wrongly.
    func testFlippedBitsNeverGiveAWrongKey() throws {
        for name in keyNames {
            let original = try fixtureKey(name)
            let lines = try fixtureText(name).split(separator: "\n")
            let decoded = Data(base64Encoded: lines[1..<(lines.count - 1)].joined())!
            for position in stride(from: 0, to: decoded.count, by: name == "rsa" ? 211 : 29) {
                var flipped = decoded
                flipped[position] ^= 1 << (position % 8)
                let file = Data("\(lines[0])\n\(flipped.base64EncodedString())\n\(lines.last!)\n".utf8)
                do {
                    let key = try SSHPrivateKey(contents: file)
                    XCTAssertEqual(key.publicKey.blob, original.publicKey.blob)
                    let signature = try key.sign(Data("x".utf8), flags: .rsaSHA512)
                    XCTAssertTrue(original.publicKey.isValid(signature: signature, of: Data("x".utf8)), "\(name) \(position)")
                } catch {
                    XCTAssertTrue(error is SSHKeyError, "\(name) \(position): \(error)")
                }
            }
        }
    }

    /// The numbers OpenSSH leaves out are computed exactly as ssh-keygen does for a PEM file.
    func testCompletesRSAKeys() throws {
        let pem = try fixtureText("rsa_pem").split(separator: "\n")
        let expected = Data(base64Encoded: pem.dropFirst().dropLast().joined())!
        let openSSH = try fixtureText("rsa").split(separator: "\n")
        var outer = SSHReader(Data(base64Encoded: openSSH.dropFirst().dropLast().joined())!.dropFirst(15))
        for _ in 0..<3 { _ = try outer.string() }
        _ = try outer.u32()
        _ = try outer.string()
        var inner = SSHReader(try outer.string())
        for _ in 0..<2 { _ = try inner.u32() }
        _ = try inner.string()
        let n = try inner.mpint(), e = try inner.mpint(), d = try inner.mpint()
        let qInverse = try inner.mpint(), p = try inner.mpint(), q = try inner.mpint()
        XCTAssertEqual(RSA.privatePKCS1(n: n, e: e, d: d, p: p, q: q, qInverse: qInverse), expected)
    }

    func testSignaturesOnlyFitTheirKeyAndData() throws {
        let data = Data("data".utf8)
        for name in keyNames {
            let key = try fixtureKey(name)
            for flags in [SSHSignFlags.rsaSHA256, .rsaSHA512] {
                let signature = try key.sign(data, flags: flags)
                XCTAssertTrue(key.publicKey.isValid(signature: signature, of: data), name)
                XCTAssertFalse(key.publicKey.isValid(signature: signature, of: data + [0]), name)
                XCTAssertFalse(key.publicKey.isValid(signature: signature.dropLast(), of: data), name)
                XCTAssertFalse(try fixtureKey("ecdsa_pem").publicKey.isValid(signature: signature, of: data), name)
            }
        }
        XCTAssertThrowsError(try fixtureKey("rsa").sign(data)) { XCTAssertEqual($0 as? SSHKeyError, .sha1Refused) }
    }

    func testWipingReachesTheBytesThatSlicesShare() {
        var secret = Data(repeating: 7, count: 100)
        let slice = secret[20..<60]
        secret.wipe()
        XCTAssertEqual(slice, Data(count: 40))
        XCTAssertTrue(secret.isEmpty)
    }
}

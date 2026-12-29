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
        assertRefused(try fixture("passphrase"), .needsPassphrase(try fixtureKey("ed25519").publicKey.withoutComment()))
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

    /// The same vectors as in OpenBSD's own tests.
    func testDerivesKeysFromPassphrasesAsOpenBSDDoes() throws {
        for (rounds, salt, expected) in [
            (4, "salt", "5bbf0cc293587f1c3635555c27796598d47e579071bf427e9d8fbe842aba34d9"),
            (4, "\0", "c12b566235eee04c212598970a579a67"),
            (8, "salt", "e1367ec5151a33faac4cc1c144cd23fa15d5548493ecc99b9b5d9c0d3b27bec7"
                + "6227ea66088b849b20ab7aa478010246e74bba51723fefa9f9474d6508845e8d"),
        ] {
            let key = try BcryptPBKDF.key(SecretBytes("password"), salt: Data(salt.utf8), rounds: rounds, count: expected.count / 2)
            XCTAssertEqual(key.map { String(format: "%02x", $0) }.joined(), expected)
        }
    }

    /// Takes more than a second in a debug build: each try works out a key, which is slow on purpose.
    func testReadsKeysThatSSHKeygenGaveAPassphrase() throws {
        let file = try temporaryFolder(self).appendingPathComponent("key")
        for (name, cipher, passphrase, rounds) in [
            ("ed25519", "aes256-ctr", "short", 1),
            ("ecdsa256", "aes256-ctr", "longer than one block of the hash, which is 128 bytes: " + String(repeating: "x", count: 100), 2),
            ("ecdsa384", "aes192-ctr", "with spaces, \"quotes\", ø and 🔑", 1),
            ("ecdsa521", "aes128-ctr", "correct horse battery staple", 3),
            ("rsa", "aes256-cbc", "from before OpenSSH 7.6", 1),
        ] {
            try? FileManager.default.removeItem(at: file)
            try fixture(name).write(to: file)
            chmod(file.path, 0o600)
            let made = try runTool("ssh-keygen", ["-p", "-P", "", "-N", passphrase, "-a", "\(rounds)", "-Z", cipher, "-f", file.path], agent: "")
            XCTAssertEqual(made.status, 0, made.output)
            let contents = try Data(contentsOf: file)
            let plain = try fixtureKey(name).publicKey, known = try plain.withoutComment()
            XCTAssertThrowsError(try SSHPrivateKey(contents: contents)) {
                XCTAssertEqual($0 as? SSHKeyError, .needsPassphrase(known), "\(name): known without the passphrase")
            }
            let key = try SSHPrivateKey(contents: contents, passphrase: SecretBytes(passphrase))
            XCTAssertEqual(key.publicKey, plain)
            XCTAssertTrue(plain.isValid(signature: try key.sign(Data("x".utf8), flags: .rsaSHA512), of: Data("x".utf8)), name)
            for wrong in ["", String(passphrase.dropLast())] {
                XCTAssertThrowsError(try SSHPrivateKey(contents: contents, passphrase: SecretBytes(wrong))) {
                    XCTAssertEqual($0 as? SSHKeyError, .wrongPassphrase, name)
                }
            }
        }
    }

    func testAPassphraseFileThatCannotBeUsedIsRefusedBeforeAnyWork() throws {
        func changed(_ old: Data, _ new: Data) throws -> Data {
            let lines = try fixtureText("passphrase").split(separator: "\n")
            var decoded = Data(base64Encoded: lines.dropFirst().dropLast().joined())!
            decoded.replaceSubrange(try XCTUnwrap(decoded.range(of: old)), with: new)
            return Data("\(lines[0])\n\(decoded.base64EncodedString())\n\(lines.last!)\n".utf8)
        }
        // The rounds are followed by the number of keys, which is 1.
        let once = Data([0, 0, 0, 1, 0, 0, 0, 1])
        for rounds: UInt32 in [0, Encryption.maxRounds + 1, .max] {
            let many = withUnsafeBytes(of: rounds.bigEndian) { Data($0) } + once.suffix(4)
            XCTAssertThrowsError(try SSHPrivateKey(contents: changed(once, many), passphrase: SecretBytes("open sesame"))) {
                XCTAssertEqual($0 as? SSHKeyError, .passphraseProtected)
            }
        }
        for (old, new) in [("aes256-ctr", "aes256-gcm"), ("bcrypt", "scrypt")] {
            XCTAssertThrowsError(try SSHPrivateKey(contents: changed(Data(old.utf8), Data(new.utf8)))) {
                XCTAssertEqual($0 as? SSHKeyError, .passphraseProtected)
            }
        }
        var asked = 0
        XCTAssertThrowsError(try SSHPrivateKey(contents: fixture("passphrase"), passphrase: SecretBytes("open sesame"), isCancelled: {
            asked += 1
            return asked == 2
        })) { XCTAssertTrue($0 is CancellationError) }
    }

    /// One flipped bit, tried at places all over the file, gives an error, or a key that still works because the bit was in
    /// a part that doesn't matter (like the comment). Never a crash or a key that signs wrongly.
    func testFlippedBitsNeverGiveAWrongKey() throws {
        for name in keyNames + ["passphrase"] {
            let passphrase = name == "passphrase" ? SecretBytes("open sesame") : nil
            let original = try SSHPrivateKey(contents: fixture(name), passphrase: passphrase)
            let lines = try fixtureText(name).split(separator: "\n")
            let decoded = Data(base64Encoded: lines[1..<(lines.count - 1)].joined())!
            for position in stride(from: 0, to: decoded.count, by: name == "rsa" ? 211 : 29) {
                var flipped = decoded
                flipped[position] ^= 1 << (position % 8)
                let file = Data("\(lines[0])\n\(flipped.base64EncodedString())\n\(lines.last!)\n".utf8)
                do {
                    let key = try SSHPrivateKey(contents: file, passphrase: passphrase)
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

import Darwin
import XCTest
@testable import ShrugSSH

final class AgentTests: XCTestCase {
    private static let keys = Result { try keyNames.map(fixtureKey) }
    private var folder: URL!
    private var socketPath: String { folder.appendingPathComponent("agent").path }

    override func setUpWithError() throws { folder = try temporaryFolder(self) }

    /// An agent with every fixture key. It signs whatever it's asked to, unless `sign` says otherwise.
    private func startAgent(sign: ((SSHSignRequest) -> Data?)? = nil) throws -> SSHAgentServer {
        let keys = try AgentTests.keys.get()
        let server = SSHAgentServer(socketPath: socketPath, identities: { keys.map(\.publicKey) }, sign: sign ?? { request in
            try? keys.first { $0.publicKey.blob == request.publicKeyBlob }?.sign(request.data, flags: request.flags)
        })
        try server.start()
        addTeardownBlock { server.stop() }
        return server
    }

    // MARK: OpenSSH's own tools

    func testOpenSSHListsTheKeys() throws {
        _ = try startAgent()
        let listed = try runTool("ssh-add", ["-L"], agent: socketPath)
        XCTAssertEqual(listed.status, 0)
        XCTAssertEqual(listed.output, try keyNames.map { try fixtureText("\($0).pub") }.joined())
        let short = try runTool("ssh-add", ["-l"], agent: socketPath)
        XCTAssertEqual(short.status, 0)
        for name in keyNames { XCTAssertTrue(short.output.contains(try fixtureKey(name).publicKey.fingerprint), short.output) }
    }

    /// All at once, as when several programs use the agent.
    func testOpenSSHSignsThroughTheAgentAndVerifies() throws {
        _ = try startAgent()
        DispatchQueue.concurrentPerform(iterations: keyNames.count) { i in
            do {
                try signAndVerify(with: keyNames[i])
            } catch {
                XCTFail("\(keyNames[i]): \(error)")
            }
        }
    }

    private func signAndVerify(with name: String) throws {
        // Only the public half is there, so the signature has to come from the agent.
        let message = Data("signed through the agent".utf8)
        let file = folder.appendingPathComponent(name).path
        try message.write(to: URL(fileURLWithPath: file))
        try fixture("\(name).pub").write(to: URL(fileURLWithPath: file + ".key.pub"))
        try (Data("me@example.com ".utf8) + fixture("\(name).pub")).write(to: URL(fileURLWithPath: file + ".signers"))
        let signed = try runTool("ssh-keygen", ["-Y", "sign", "-n", "file", "-f", file + ".key.pub", file], agent: socketPath)
        XCTAssertEqual(signed.status, 0, "\(name): \(signed.output)")
        let verified = try runTool("ssh-keygen", ["-Y", "verify", "-n", "file", "-I", "me@example.com", "-f", file + ".signers",
                                                  "-s", file + ".sig"], agent: "", input: message)
        XCTAssertEqual(verified.status, 0, "\(name): \(verified.output)")
    }

    func testRefusesToAddRemoveOrLockKeys() throws {
        _ = try startAgent()
        let key = folder.appendingPathComponent("new")
        try fixture("ed25519").write(to: key)
        chmod(key.path, 0o600)
        XCTAssertNotEqual(try runTool("ssh-add", [key.path], agent: socketPath).status, 0)
        XCTAssertNotEqual(try runTool("ssh-add", ["-D"], agent: socketPath).status, 0)
        let client = try AgentClient(socketPath)
        for type: UInt8 in [1, 9, 17, 18, 19, 20, 21, 22, 23, 25, 26, 200] {
            XCTAssertEqual(client.ask(Data([type]) + Data(count: 20)), failure, "message \(type)")
        }
    }

    // MARK: A key handed over once

    func testSSHAddHandsOverTheKeyThatIsExpectedAndNoOther() throws {
        for (name, options) in [("ed25519", []), ("ecdsa384", ["-t", "60"]), ("rsa", ["-c"])] {
            let handover = try SSHKeyHandover()
            let file = folder.appendingPathComponent(name), other = folder.appendingPathComponent("ecdsa521")
            for (url, key) in [(file, name), (other, "ecdsa521")] {
                try fixture(key).write(to: url)
                chmod(url.path, 0o600)
            }
            var results: [Int32] = []
            let added = expectation(description: "added")
            Thread {
                for url in [other, file] {
                    results.append((try? runTool("ssh-add", options + [url.path], agent: handover.socketPath).status) ?? -1)
                }
                added.fulfill()
            }.start()
            let deadline = Date().addingTimeInterval(10)
            let expected = try fixtureKey(name).publicKey
            let key = try XCTUnwrap(handover.receive(expected.blob, from: { _ in true }, until: { Date() > deadline }))
            wait(for: [added], timeout: 10)
            XCTAssertNotEqual(results[0], 0, "another key")
            XCTAssertEqual(results[1], 0, name)
            XCTAssertTrue(expected.isValid(signature: try key.sign(Data("x".utf8), flags: .rsaSHA256), of: Data("x".utf8)))
        }
    }

    /// Takes a second: that is how long half a message is waited for.
    func testAHandoverOnlyListensToTheRightProgramAndLeavesNothing() throws {
        var handover: SSHKeyHandover? = try SSHKeyHandover()
        let path = try XCTUnwrap(handover?.socketPath)
        var info = stat()
        XCTAssertEqual(stat((path as NSString).deletingLastPathComponent, &info), 0)
        XCTAssertEqual(info.st_mode & 0o777, 0o700)
        let client = try AgentClient(path)
        client.send(Data([11]))
        var asked = 0
        XCTAssertNil(handover?.receive(Data(), from: { _ in false }, until: {
            asked += 1
            return asked > 3
        }))
        XCTAssertNil(client.receive(), "it hung up")

        // The right program, asking for something else, and then sending half a message.
        let sender = try AgentClient(path)
        sender.send(Data([11]))
        sender.sendRaw(Data([0, 0, 1, 0, 17]))
        let deadline = Date().addingTimeInterval(0.1)
        XCTAssertNil(handover?.receive(Data(), from: { _ in true }, until: { Date() > deadline }))
        XCTAssertEqual(sender.receive(), failure)
        handover = nil
        XCTAssertFalse(FileManager.default.fileExists(atPath: (path as NSString).deletingLastPathComponent))
    }

    // MARK: Asking the user

    func testARefusalReachesTheClient() throws {
        _ = try startAgent { _ in nil }
        let line = folder.appendingPathComponent("key.pub"), file = folder.appendingPathComponent("file")
        try fixture("ed25519.pub").write(to: line)
        try Data("x".utf8).write(to: file)
        let signed = try runTool("ssh-keygen", ["-Y", "sign", "-n", "file", "-f", line.path, file.path], agent: socketPath)
        XCTAssertNotEqual(signed.status, 0)
        XCTAssertTrue(signed.output.contains("agent refused operation"), signed.output)
    }

    func testRefusesSHA1() throws {
        _ = try startAgent()
        let client = try AgentClient(socketPath)
        XCTAssertEqual(client.sign(Data("x".utf8), with: try fixtureKey("rsa").publicKey, flags: 0), failure)
    }

    func testAWaitingSignatureBlocksNobodyElse() throws {
        let key = try fixtureKey("ed25519")
        let asked = expectation(description: "asked")
        let answered = DispatchSemaphore(value: 0)
        _ = try startAgent { request in
            if request.data == Data("slow".utf8) {
                asked.fulfill()
                answered.wait()
            }
            return try? key.sign(request.data)
        }
        let slow = try AgentClient(socketPath), quick = try AgentClient(socketPath)
        slow.send(signRequest(Data("slow".utf8), with: key.publicKey))
        wait(for: [asked], timeout: 5)
        XCTAssertEqual(quick.sign(Data("quick".utf8), with: key.publicKey)?.first, 14)
        XCTAssertEqual(quick.ask(Data([11]))?.first, 12)
        answered.signal()
        XCTAssertEqual(slow.receive()?.first, 14)
    }

    func testAClientThatLeavesWithdrawsItsRequest() throws {
        let asked = expectation(description: "asked"), withdrawn = expectation(description: "withdrawn")
        _ = try startAgent { request in
            let gone = DispatchSemaphore(value: 0)
            request.onWithdrawal { gone.signal() }
            asked.fulfill()
            XCTAssertEqual(gone.wait(timeout: .now() + 5), .success)
            XCTAssertTrue(request.isWithdrawn)
            request.onWithdrawal { withdrawn.fulfill() } // too late to wait for it: runs right away
            return nil
        }
        var client: AgentClient? = try AgentClient(socketPath)
        client?.send(signRequest(Data("x".utf8), with: try fixtureKey("ed25519").publicKey))
        client?.sendRaw(Data([0, 0, 0, 1, 11])) // something unread doesn't hide that it left
        wait(for: [asked], timeout: 5)
        client = nil
        wait(for: [withdrawn], timeout: 5)
    }

    func testStoppingWithdrawsRequests() throws {
        let asked = expectation(description: "asked"), withdrawn = expectation(description: "withdrawn")
        let server = try startAgent { request in
            request.onWithdrawal { withdrawn.fulfill() }
            asked.fulfill()
            return self.waitUntilWithdrawn(request)
        }
        let client = try AgentClient(socketPath)
        client.send(signRequest(Data("x".utf8), with: try fixtureKey("ed25519").publicKey))
        wait(for: [asked], timeout: 5)
        server.stop()
        wait(for: [withdrawn], timeout: 5)
        XCTAssertNil(client.receive())
        XCTAssertFalse(FileManager.default.fileExists(atPath: socketPath))
        XCTAssertThrowsError(try AgentClient(socketPath))
    }

    private func waitUntilWithdrawn(_ request: SSHSignRequest) -> Data? {
        let gone = DispatchSemaphore(value: 0)
        request.onWithdrawal { gone.signal() }
        _ = gone.wait(timeout: .now() + 5)
        return nil
    }

    // MARK: Who and where

    /// Sends the messages on one connection, then asks to sign `data`: what the app gets to know.
    private func request(for data: Data, after messages: [(Data, answer: Data)]) throws -> SSHSignRequest {
        var seen: SSHSignRequest?
        let server = try startAgent { request in
            seen = request
            return nil
        }
        defer { server.stop() }
        let client = try AgentClient(socketPath)
        for (message, answer) in messages { XCTAssertEqual(client.ask(message), answer) }
        XCTAssertEqual(client.sign(data, with: try fixtureKey("ed25519").publicKey), failure)
        return try XCTUnwrap(seen)
    }

    func testTellsTheAppWhereALoginGoes() throws {
        let key = try fixtureKey("ed25519").publicKey
        let session = Data("session".utf8), other = Data("other session".utf8)
        for name in keyNames {
            let host = try fixtureKey(name)
            let bind = bindRequest(host: host.publicKey, session: session,
                                   signature: try host.sign(session, flags: .rsaSHA512), forwarding: false)
            let login = try request(for: loginData(session: session, user: "marc", key: key), after: [(bind, success)])
            XCTAssertEqual(login.user, "marc")
            XCTAssertEqual(login.destination?.fingerprint, host.publicKey.fingerprint)
            XCTAssertFalse(login.connection.isForwarded)
        }

        let host = try fixtureKey("ecdsa256")
        let bind = bindRequest(host: host.publicKey, session: session, signature: try host.sign(session), forwarding: false)
        let hostBound = loginData(session: session, user: "marc", key: key, host: host.publicKey)
        XCTAssertNotNil(try request(for: hostBound, after: [(bind, success)]).destination)
        // For another session or server than the one that was proved, the destination is unknown.
        XCTAssertNil(try request(for: loginData(session: other, user: "marc", key: key), after: [(bind, success)]).destination)
        let elsewhere = loginData(session: session, user: "marc", key: key, host: try fixtureKey("rsa").publicKey)
        XCTAssertNil(try request(for: elsewhere, after: [(bind, success)]).destination)
        // Not a login, or one for another key, or a name that would garble the question.
        XCTAssertNil(try request(for: Data("SSHSIG".utf8), after: []).user)
        XCTAssertNil(try request(for: loginData(session: session, user: "marc", key: host.publicKey), after: []).user)
        XCTAssertNil(try request(for: loginData(session: session, user: "a\u{202E}b\n", key: key), after: []).user)
    }

    func testAForgedBindingIsRefused() throws {
        let host = try fixtureKey("ecdsa256"), session = Data("session".utf8)
        let forged = bindRequest(host: host.publicKey, session: session,
                                 signature: try fixtureKey("ecdsa384").sign(session), forwarding: true)
        let seen = try request(for: Data(), after: [(forged, failure)])
        XCTAssertTrue(seen.connection.bindings.isEmpty)
        XCTAssertTrue(seen.connection.isForwarded, "forwarding counts even when the server isn't proved")
    }

    func testFollowsForwarding() throws {
        let key = try fixtureKey("ed25519").publicKey
        let first = try fixtureKey("rsa"), second = try fixtureKey("ed25519")
        let hop = Data("hop".utf8), last = Data("last".utf8)
        // The second server has a certificate; the app sees the key in it.
        let certificate = try SSHPublicKey(line: fixtureText("ed25519-cert.pub"))
        let throughFirst = bindRequest(host: first.publicKey, session: hop, signature: try first.sign(hop, flags: .rsaSHA256),
                                       forwarding: true)
        let toSecond = bindRequest(host: certificate, session: last, signature: try second.sign(last), forwarding: false)
        let further = bindRequest(host: first.publicKey, session: Data("more".utf8),
                                  signature: try first.sign(Data("more".utf8), flags: .rsaSHA256), forwarding: false)

        let seen = try request(for: loginData(session: last, user: "marc", key: key),
                               after: [(throughFirst, success), (toSecond, success), (further, failure)])
        XCTAssertTrue(seen.connection.isForwarded)
        XCTAssertEqual(seen.connection.bindings.map(\.hostKey.blob), [first.publicKey.blob, second.publicKey.blob])
        XCTAssertEqual(seen.destination?.blob, second.publicKey.blob)
        // The connection to the first server can't be used to log in there as well.
        XCTAssertNil(try request(for: loginData(session: hop, user: "marc", key: key), after: [(throughFirst, success)]).destination)
    }

    // MARK: Hostile clients

    func testMalformedMessagesAreRefused() throws {
        _ = try startAgent()
        let key = try fixtureKey("ed25519")
        let session = Data("session".utf8)
        let messages = [signRequest(Data("data".utf8), with: key.publicKey),
                        bindRequest(host: key.publicKey, session: session, signature: try key.sign(session), forwarding: false)]
        let client = try AgentClient(socketPath)
        for message in messages {
            for length in 1..<message.count { XCTAssertEqual(client.ask(message.prefix(length)), failure, "\(length)") }
            // Every length in the message claims far more than there is.
            for position in 1..<(message.count - 4) {
                var huge = message
                huge.replaceSubrange(position..<(position + 4), with: [0xFF, 0xFF, 0xFF, 0xFF])
                XCTAssertNotNil(client.ask(huge))
            }
        }
        for head: [UInt8] in [[0, 0, 0, 0], [0xFF, 0xFF, 0xFF, 0xFF], [0, 4, 0, 1]] {
            let hostile = try AgentClient(socketPath)
            hostile.sendRaw(Data(head))
            XCTAssertNil(hostile.receive(), "hung up on")
        }
        XCTAssertEqual(client.ask(Data([11]))?.first, 12)
    }

    func testLimitsOpenConnections() throws {
        _ = try startAgent()
        var clients = try (0..<SSHAgentServer.maxConnections).map { _ in try AgentClient(socketPath) }
        for client in clients { XCTAssertEqual(client.ask(Data([11]))?.first, 12) }
        XCTAssertNil(try AgentClient(socketPath).ask(Data([11])))
        clients.removeAll()
        let deadline = Date() + 5
        while try AgentClient(socketPath).ask(Data([11])) == nil {
            guard Date() < deadline else { return XCTFail("no room after everybody left") }
        }
    }

    // MARK: The socket

    func testTheSocketIsPrivateAndReplacesOnlyALeftover() throws {
        let server = try startAgent()
        var info = stat()
        XCTAssertEqual(lstat(socketPath, &info), 0)
        XCTAssertEqual(info.st_mode & 0o777, 0o600)
        XCTAssertThrowsError(try startAgent()) { XCTAssertTrue("\($0)".contains("already running"), "\($0)") }
        XCTAssertNotNil(try AgentClient(socketPath).ask(Data([11])), "the first one still answers")

        server.stop()

        // Left behind by an agent that crashed.
        let crashed = socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertEqual(withSocketAddress(socketPath) { Darwin.bind(crashed, $0, $1) }, 0)
        close(crashed)
        let next = try startAgent()
        XCTAssertNotNil(try AgentClient(socketPath).ask(Data([11])))
        next.stop()

        try Data("mine".utf8).write(to: URL(fileURLWithPath: socketPath))
        XCTAssertThrowsError(try startAgent())
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: socketPath)), Data("mine".utf8))
    }
}

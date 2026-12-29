import XCTest
@testable import ShrugCore

/// ~/.ssh/config is the owner's file: turning ssh on and off changes only Shrug's own lines.
final class SSHConfigTests: TempDirTestCase {
    let block = "# SSH keys come from Shrug\nHost *\n  IdentityAgent ~/.shrug/agent.sock\n"
    var file: URL { dir.appendingPathComponent(".ssh/config") }
    var config: SSHConfig { SSHConfig(paths: paths()) }

    func paths(agentSocket: String? = nil) -> ShrugPaths {
        ShrugPaths(state: dir.appendingPathComponent(".shrug"), mount: dir.appendingPathComponent("Shrug"), home: dir,
                   socket: dir.appendingPathComponent("s").path, agentSocket: agentSocket)
    }

    func write(_ text: String) throws {
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: file)
    }

    func text() throws -> String { String(decoding: try Data(contentsOf: file), as: UTF8.self) }

    func mode(_ url: URL) throws -> Int {
        try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as! Int
    }

    func testOnThenOffGivesTheFileBack() throws {
        XCTAssertFalse(try config.isOn())
        _ = try config.turn(false)
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
        _ = try config.turn(true)
        XCTAssertEqual(try text(), block)
        XCTAssertEqual(try mode(file), 0o600)
        XCTAssertEqual(try mode(file.deletingLastPathComponent()), 0o700)
        _ = try config.turn(false)
        XCTAssertEqual(try text(), "")

        for (before, after) in [("", ""), ("\n", "\n"), ("Host a\n  User b", "Host a\n  User b\n"),
                                ("Host a\n  User b\n\n", "Host a\n  User b\n\n"), ("Host a\r\n  User b\r\n", "Host a\r\n  User b\r\n")] {
            try write(before)
            _ = try config.turn(true)
            XCTAssertTrue(try config.isOn(), before)
            XCTAssertTrue(try text().hasSuffix(block), before)
            let on = try text()
            _ = try config.turn(true)
            XCTAssertEqual(try text(), on, "already on")
            _ = try config.turn(false)
            XCTAssertEqual(try text(), after, before)
        }

        // Settings for some hosts that came later stay.
        try write("User a\n\n\(block)\n# mine\nHost b\n  IdentityAgent none\n")
        _ = try config.turn(false)
        XCTAssertEqual(try text(), "User a\n\n# mine\nHost b\n  IdentityAgent none\n")
    }

    func testALinkAndPermissionsAreKept() throws {
        let real = dir.appendingPathComponent("dotfiles/ssh_config")
        try FileManager.default.createDirectory(at: real.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(atPath: file.path, withDestinationPath: "../dotfiles/ssh_config")
        for before in [nil, "User a\n"] {
            if let before {
                try Data(before.utf8).write(to: real)
                try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: real.path)
            }
            _ = try config.turn(true)
            XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: file.path), "../dotfiles/ssh_config")
            XCTAssertTrue(try text().hasSuffix(block))
        }
        XCTAssertEqual(try mode(real), 0o644)

        try FileManager.default.setAttributes([.posixPermissions: 0o400], ofItemAtPath: real.path)
        XCTAssertThrowsError(try config.turn(false))
        XCTAssertTrue(try text().hasSuffix(block))
    }

    func testAnotherAgentForEveryHostIsInTheWay() throws {
        for other in ["IdentityAgent ~/op.sock", "Host *\n  identityagent=\"~/a b/op.sock\"", "Host x\nHOST \"*\"\nIdentityAgent = none",
                      "Match all\n IdentityAgent SSH_AUTH_SOCK"] {
            try write(other + "\n")
            XCTAssertThrowsError(try config.turn(true), other) { XCTAssertTrue("\($0)".contains("a different SSH agent"), "\($0)") }
            XCTAssertEqual(try text(), other + "\n")
        }
        try write("Host x\n  IdentityAgent ~/op.sock\nHost * !y\n  IdentityAgent none\n")
        _ = try config.turn(true)
        XCTAssertTrue(try config.isOn())

        try Data([0xFF, 0x0A]).write(to: file)
        XCTAssertThrowsError(try config.turn(true))
        XCTAssertEqual(try Data(contentsOf: file), Data([0xFF, 0x0A]))
    }

    func testLinesWrittenOrChangedByHandAreLeftForTheOwner() throws {
        for (content, lines) in [("Host *\n  IdentityAgent \"\(dir.path)/.shrug/agent.sock\"\n", ["Line 2 of"]),
                                 ("IdentityAgent=%d/.shrug/agent.sock\n", ["Line 1 of"]),
                                 (block + "  ForwardAgent yes\n", ["line 1 (", "line 3 ("]),
                                 (block + "\n  User a\n", ["line 1 (", "line 3 ("])] {
            try write(content)
            XCTAssertTrue(try config.isOn(), content)
            _ = try config.turn(true)
            XCTAssertThrowsError(try config.turn(false), content) { error in
                for line in lines { XCTAssertTrue("\(error)".contains(line), "\(error)") }
            }
            XCTAssertEqual(try text(), content)
        }
    }

    func testSSHReadsTheLineAsMeant() throws {
        func agent() throws -> String? {
            let ssh = Process()
            let out = Pipe()
            ssh.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
            ssh.arguments = ["-G", "-F", file.path, "somehost"]
            ssh.standardOutput = out
            ssh.standardError = FileHandle.nullDevice
            try ssh.run()
            let output = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            ssh.waitUntilExit()
            return output.split(separator: "\n").first { $0.hasPrefix("identityagent ") }.map { String($0.dropFirst(14)) }
        }
        try write("Host other\n  User a")
        let socket = "/private/tmp/shrug test/agent.sock"
        _ = try SSHConfig(paths: paths(agentSocket: socket)).turn(true)
        XCTAssertEqual(try agent(), socket)
    }
}

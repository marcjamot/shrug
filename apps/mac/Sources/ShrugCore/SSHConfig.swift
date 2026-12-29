import Darwin
import Foundation

/// The lines in ~/.ssh/config that have ssh, and so git, use Shrug's SSH agent. The file is the
/// owner's: only those lines are ever added or removed.
public struct SSHConfig {
    private static let comment = "# SSH keys come from Shrug"

    private let paths: ShrugPaths
    private let file: URL

    public init(paths: ShrugPaths) {
        self.paths = paths
        file = paths.home.appendingPathComponent(".ssh/config")
    }

    public func isOn() throws -> Bool {
        agents(try lines()).first?.isShrugs == true
    }

    /// The state now, in a line.
    public func state() throws -> String {
        try isOn() ? "ssh and git use the SSH keys in Shrug." : "ssh and git don't use the SSH keys in Shrug."
    }

    /// Adds or removes Shrug's lines, and says what it did (or that it already was so).
    public func turn(_ on: Bool) throws -> String {
        var lines = try lines()
        let agents = agents(lines)
        let isOn = agents.first?.isShrugs == true
        if on {
            if isOn { return "ssh and git already use the SSH keys in Shrug." }
            // ssh takes the first one that applies to a host.
            if let other = agents.first {
                throw ShrugError("Line \(other.line + 1) of ~/.ssh/config (\(written(lines[other.line]))) already sets a different "
                    + "SSH agent for every host, so ssh wouldn't use Shrug's. Remove that line first.")
            }
            var text = lines.joined(separator: "\n")
            // By its bytes: to Swift "\r\n" is one character, which "\n" doesn't end.
            if !text.isEmpty { text += text.utf8.last == UInt8(ascii: "\n") ? "\n" : "\n\n" }
            try save(text + block.joined(separator: "\n") + "\n")
            return "ssh and git now use the SSH keys in Shrug."
        }
        let start = blockStart(lines)
        let byHand = agents.first { agent in agent.isShrugs && !(start.map { agent.line == $0 + 2 } ?? false) }
        if isOn, let byHand {
            let (number, text) = (byHand.line + 1, written(lines[byHand.line]))
            if let comment = lines.firstIndex(of: Self.comment) {
                throw ShrugError("The lines Shrug added to ~/.ssh/config have been changed. To turn this off, remove "
                    + "line \(comment + 1) (\(Self.comment)) and line \(number) (\(text)) by hand.")
            }
            throw ShrugError("Line \(number) of ~/.ssh/config (\(text)) wasn't added by Shrug. Remove it yourself to turn this off.")
        }
        guard let start else { return "Nothing to change: ssh and git don't use the SSH keys in Shrug." }
        // With the blank line that went in before them.
        lines.removeSubrange((start > 0 && lines[start - 1].isEmpty ? start - 1 : start)..<start + block.count)
        try save(lines.joined(separator: "\n"))
        return "ssh and git no longer use the SSH keys in Shrug."
    }

    private var block: [String] {
        let socket = paths.contract(URL(fileURLWithPath: paths.agentSocket))
        return [Self.comment, "Host *", "  IdentityAgent " + (socket.contains(" ") ? "\"\(socket)\"" : socket)]
    }

    private func written(_ line: String) -> String { line.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// Where Shrug's lines are, as it wrote them: nil also when more settings now follow under them.
    private func blockStart(_ lines: [String]) -> Int? {
        lines.indices.first { start in
            guard lines[start...].starts(with: block) else { return false }
            let next = lines[(start + block.count)...].lazy.compactMap(setting).first
            return next == nil || next?.keyword == "host" || next?.keyword == "match"
        }
    }

    /// The IdentityAgent lines that apply to every host: those at the top, and under `Host *`.
    private func agents(_ lines: [String]) -> [(line: Int, isShrugs: Bool)] {
        var everyHost = true
        var found: [(line: Int, isShrugs: Bool)] = []
        for (number, line) in lines.enumerated() {
            guard let (keyword, values) = setting(line) else { continue }
            switch keyword {
            case "host": everyHost = values == ["*"]
            case "match": everyHost = values.map { $0.lowercased() } == ["all"]
            case "identityagent" where everyHost: found.append((number, isShrugs(values.first ?? "")))
            default: break
            }
        }
        return found
    }

    /// A line's keyword, in lower case, and its words, as ssh reads them. Nil for a blank line or a comment.
    private func setting(_ line: String) -> (keyword: String, values: [String])? {
        let text = written(line)
        guard !text.hasPrefix("#"), let parts = text.wholeMatch(of: #/"?([A-Za-z0-9]+)"?(?:\s*=\s*|\s+|$)(.*)/#) else { return nil }
        let values = parts.2.matches(of: #/"([^"]*)"|'([^']*)'|(\S+)/#).map { String($0.1 ?? $0.2 ?? $0.3 ?? "") }
        return (parts.1.lowercased(), Array(values.prefix { !$0.hasPrefix("#") }))
    }

    private func isShrugs(_ value: String) -> Bool {
        var path = value.replacingOccurrences(of: "%d", with: paths.home.path)
            .replacingOccurrences(of: "${HOME}", with: paths.home.path)
        if path.hasPrefix("~/") { path = paths.home.path + path.dropFirst() }
        return path.hasPrefix("/")
            && paths.canonical(URL(fileURLWithPath: path)) == paths.canonical(URL(fileURLWithPath: paths.agentSocket))
    }

    /// The file's lines; joined by newlines they are the file again. A missing file is an empty one.
    private func lines() throws -> [String] {
        let target = try target()
        let data: Data
        do {
            data = try Data(contentsOf: target)
        } catch CocoaError.fileReadNoSuchFile where target.path == file.path
                    || FileManager.default.fileExists(atPath: target.deletingLastPathComponent().path) {
            return [""]
        } catch {
            throw ShrugError("Can't read ~/.ssh/config (\(error.localizedDescription))")
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw ShrugError("~/.ssh/config isn't a text file, so Shrug left it alone.")
        }
        return text.components(separatedBy: "\n")
    }

    /// The file itself, or the one it leads to if it's a link.
    private func target() throws -> URL {
        var path = file.path
        for _ in 0..<32 {
            guard let next = try? FileManager.default.destinationOfSymbolicLink(atPath: path) else {
                return URL(fileURLWithPath: path)
            }
            let folder = (path as NSString).deletingLastPathComponent
            path = next.hasPrefix("/") ? next : (ShrugPaths.realpath(folder) ?? folder) + "/" + next
        }
        throw ShrugError("Can't read ~/.ssh/config (too many links)")
    }

    private func save(_ text: String) throws {
        let target = try target()
        var info = stat()
        let exists = stat(target.path, &info) == 0
        // Renaming a new file into place would get around a file that's read-only.
        if exists && access(target.path, W_OK) != 0 {
            throw ShrugError("Can't write ~/.ssh/config (\(String(cString: strerror(errno))))")
        }
        let folder = file.deletingLastPathComponent().path
        if !FileManager.default.fileExists(atPath: folder) {
            try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: false,
                                                    attributes: [.posixPermissions: 0o700])
        }
        try JSONFile.writeAtomically(Data(text.utf8), to: target, mode: exists ? info.st_mode & 0o7777 : 0o600)
    }
}

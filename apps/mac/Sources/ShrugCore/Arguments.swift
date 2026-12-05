/// What `shrug` is asked to do, read from its words before anything is sent to the app.
public enum ShrugCommand: Equatable, Sendable {
    /// Print the help: asked for, or no command given (which is an error).
    case help(asked: Bool)
    case status
    /// `group`: that group, and Shrug with it; nil is Shrug alone, which opens the default group.
    case unlock(password: Bool, group: String? = nil)
    /// `group`: only that group; nil locks everything.
    case lock(group: String? = nil)
    case setup(Setup)
    /// `folder` is "local" or "remote" when one was picked; `group` the group when one was.
    case add(path: String, target: String?, folder: String?, group: String? = nil)
    case group(Group)
    case remove(path: String)
    case links
    case use(profile: String?)
    case trust(name: String?)
    case untrust(name: String?)
    /// List the notices, or remove them all.
    case notices(clear: Bool)
    /// Say whether Shrug opens at login, or turn that on or off.
    case login(on: Bool?)
    case quit

    /// What `shrug group` does.
    public enum Group: Equatable, Sendable {
        case list
        case create(String)
        case delete(String)
    }

    /// setup's options. What isn't given is asked for, or has a default.
    public struct Setup: Equatable, Sendable {
        public var storage, bucket, path, region, device, profile: String?

        public init(storage: String? = nil, bucket: String? = nil, path: String? = nil, region: String? = nil,
                    device: String? = nil, profile: String? = nil) {
            (self.storage, self.bucket, self.path) = (storage, bucket, path)
            (self.region, self.device, self.profile) = (region, device, profile)
        }
    }
}

/// Why the words can't be read, in one line that points at the help.
public struct ArgumentError: Error, Equatable {
    public let message: String

    init(_ what: String) { message = what + " (see 'shrug help')" }
}

/// Reads `shrug`'s words, and holds the help, which names every option the reader takes.
public enum Arguments {
    /// What a command takes: its options, each with whether it takes a value, and its words in
    /// order, of which the first `required` must be given.
    struct Takes {
        var options: [String: Bool] = [:]
        var words: [String] = []
        var required = 0
    }

    static let takes: [String: Takes] = [
        "status": Takes(),
        "unlock": Takes(options: ["--password": false], words: ["group"]),
        "lock": Takes(words: ["group"]),
        "group": Takes(words: ["list|create|delete", "name"]),
        "setup": Takes(options: Dictionary(uniqueKeysWithValues: ["--storage", "--bucket", "--path", "--region",
                                                                  "--device", "--profile"].map { ($0, true) })),
        "add": Takes(options: ["--local": false, "--remote": false, "--group": true], words: ["path", "where"], required: 1),
        "remove": Takes(words: ["path"], required: 1),
        "links": Takes(),
        "use": Takes(words: ["profile"]),
        "trust": Takes(words: ["name"]),
        "untrust": Takes(words: ["name"]),
        "notices": Takes(words: ["clear"]),
        "login": Takes(words: ["on|off"]),
        "quit": Takes(),
    ]

    /// Options that can't be given together: gcs's and the folder's.
    static let apart = [("--local", "--remote"), ("--bucket", "--path"), ("--region", "--path")]

    /// Each command's lines in the help, in the order shown.
    static let help: [(command: String, text: String)] = [
        ("setup", """
              setup                    Set up this Mac (./setup runs this). Asks for what isn't given:
                                       --storage gcs|folder, --bucket <name> (gcs) or --path <folder>,
                                       --profile <name>. Also --device <name> (default: this Mac's
                                       name) and --region <region> (gcs, if Google asks for one)
            """),
        ("unlock", """
              unlock [<group>]         Unlock (Touch ID, or the Shrug password). The first unlock after
                                       the Mac restarts takes the Shrug password. --password skips Touch ID.
                                       Unlocking opens the default group; with <group>, that group too
            """),
        ("lock", """
              lock [<group>]           Lock now: everything, or only <group>
            """),
        ("group", """
              group                    List the groups and whether each is unlocked. A group is a folder
                                       at the top of ~/Shrug with a lock of its own; default opens with
                                       Shrug, any other when you need it (a fingerprint)
              group create <name>      Make a group, on every Mac (asks for the Shrug password)
              group delete <name>      Delete a group that has no files left in it
            """),
        ("add", """
              add <path> [<where>]     Make <path> (in your home folder) come from Shrug. A file already
                                       there moves into Shrug, or to <path>.old if Shrug already has that
                                       file; a missing one is created empty. <where> is the place in
                                       ~/Shrug (default default/synced/<path>); --local or --remote picks
                                       another folder, --group <name> another group
            """),
        ("remove", """
              remove <path>            Take that link off this Mac only. The file stays in ~/Shrug; delete
                                       it there to remove the link on every Mac
            """),
        ("links", """
              links                    List every link and its state; !! marks those that need you
            """),
        ("use", """
              use [<profile>]          Follow a profile (a new name creates one). Without a name, list them.
                                       A file in the way of a link you agree to moves to <path>.old
            """),
        ("trust", """
              trust [<name>]           Trust the network this Mac is on: Shrug stays unlocked there when
                                       the screen locks, until the Mac leaves it, sleeps or you switch user
            """),
        ("untrust", """
              untrust [<name>]         Stop trusting a network (this one, unless you name another)
            """),
        ("status", """
              status                   Lock state, profile, storage, disk, and the links that need you
            """),
        ("notices", """
              notices [clear]          Show every notice in full. clear removes them, once you've read them
            """),
        ("login", """
              login [on|off]           Open Shrug when you log in to this Mac (on), or not (off). Without
                                       either, say which it does
            """),
        ("quit", """
              quit                     Lock, eject ~/ShrugDisk, unmount ~/Shrug and quit, as the menu's Quit
                                       does. Waits until Shrug is gone
            """),
    ]

    public static let usage = "Usage: shrug <command>\n\n" + help.map(\.text).joined(separator: "\n")
        + "\n\nAnswers can also be piped in, one per line, in the order they're asked."

    /// The words after `shrug`, or the one line saying what's wrong with them. Options may come
    /// anywhere among the words; -h or --help anywhere asks for the help.
    public static func read(_ all: [String]) -> Result<ShrugCommand, ArgumentError> {
        guard let name = all.first else { return .success(.help(asked: false)) }
        if ["help", "-h", "--help"].contains(name) || all.contains("-h") || all.contains("--help") {
            return .success(.help(asked: true))
        }
        guard let takes = takes[name] else { return .failure(ArgumentError("unknown command '\(name)'")) }
        var given: [String: String] = [:]
        var words: [String] = []
        var rest = all.dropFirst()
        while let word = rest.popFirst() {
            guard word.hasPrefix("-") else {
                words.append(word)
                continue
            }
            guard let needsValue = takes.options[word] else {
                return .failure(ArgumentError("\(name) has no option \(word)"))
            }
            guard given[word] == nil else { return .failure(ArgumentError("\(word) is given twice")) }
            if needsValue {
                guard let value = rest.first, !value.hasPrefix("-") else {
                    return .failure(ArgumentError("\(word) needs a value"))
                }
                given[word] = rest.removeFirst()
            } else {
                given[word] = ""
            }
        }
        for (a, b) in apart where given[a] != nil && given[b] != nil {
            return .failure(ArgumentError("\(a) and \(b) can't go together"))
        }
        let storageOptions = ["gcs": ["--path"], "folder": ["--bucket", "--region"]]
        if let storage = given["--storage"], let wrong = storageOptions[storage]?.first(where: { given[$0] != nil }) {
            return .failure(ArgumentError("\(wrong) and --storage \(storage) can't go together"))
        }
        if words.count > takes.words.count {
            return .failure(ArgumentError("too many words for \(name): '\(words[takes.words.count])'"))
        }
        if words.count < takes.required {
            return .failure(ArgumentError("\(name) needs a \(takes.words[words.count])"))
        }
        let first = words.first
        switch name {
        case "status": return .success(.status)
        case "unlock": return .success(.unlock(password: given["--password"] != nil, group: first))
        case "lock": return .success(.lock(group: first))
        case "group":
            switch (first, words.count > 1 ? words[1] : nil) {
            case (nil, _), ("list", nil): return .success(.group(.list))
            case ("create", let name?): return .success(.group(.create(name)))
            case ("delete", let name?): return .success(.group(.delete(name)))
            case ("create", nil), ("delete", nil): return .failure(ArgumentError("group \(first ?? "") needs a name"))
            case ("list", _): return .failure(ArgumentError("group list takes no name"))
            default: return .failure(ArgumentError("group takes list, create or delete, not '\(first ?? "")'"))
            }
        case "setup":
            return .success(.setup(.init(storage: given["--storage"], bucket: given["--bucket"], path: given["--path"],
                                         region: given["--region"], device: given["--device"],
                                         profile: given["--profile"])))
        case "add":
            let folder = given["--local"] != nil ? "local" : given["--remote"] != nil ? "remote" : nil
            return .success(.add(path: words[0], target: words.count > 1 ? words[1] : nil, folder: folder,
                                 group: given["--group"]))
        case "remove": return .success(.remove(path: words[0]))
        case "links": return .success(.links)
        case "use": return .success(.use(profile: first))
        case "trust": return .success(.trust(name: first))
        case "notices":
            guard first == nil || first == "clear" else {
                return .failure(ArgumentError("notices takes only clear, not '\(first ?? "")'"))
            }
            return .success(.notices(clear: first != nil))
        case "login":
            guard first == nil || first == "on" || first == "off" else {
                return .failure(ArgumentError("login takes on or off, not '\(first ?? "")'"))
            }
            return .success(.login(on: first.map { $0 == "on" }))
        case "quit": return .success(.quit)
        default: return .success(.untrust(name: first)) // the last command left
        }
    }
}

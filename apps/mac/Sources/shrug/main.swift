import Darwin
import Foundation
import ShrugCore

// shrug: the command line for Shrug. Every command but ssh is answered by the running Shrug app.

func die(_ message: String) -> Never {
    fputs("shrug: \(message)\n", stderr)
    exit(1)
}

// Shrug believes what this program sends it, and macOS only tells which program last used a connection. Another
// one could connect to Shrug, write a request and start this one with that connection for its input or output, so
// that the request looks like this one's: then it neither reads nor writes.
if [STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO].contains(where: UnixSocket.leadsToServer) { exit(1) }

let command: ShrugCommand
switch Arguments.read(Array(CommandLine.arguments.dropFirst())) {
case .success(let read): command = read
case .failure(let error): die(error.message)
}

let interactive = isatty(0) == 1

/// One answer: typed (hidden for secrets) or read from a pipe.
func ask(_ prompt: String, secret: Bool = false, default fallback: String? = nil) -> String {
    let shown = fallback.map { "\(prompt) [\($0)]: " } ?? "\(prompt): "
    var answer: String
    if interactive && secret {
        var buffer = [CChar](repeating: 0, count: 1024)
        guard let p = readpassphrase(shown, &buffer, buffer.count, RPP_REQUIRE_TTY) else { die("Cannot read input") }
        answer = String(cString: p)
        memset(&buffer, 0, buffer.count)
    } else {
        print(shown, terminator: "")
        fflush(stdout)
        guard let line = readLine(strippingNewline: true) else { die("No answer given") }
        answer = line
        if !interactive { print(secret ? "" : line) }
    }
    answer = answer.trimmingCharacters(in: .whitespaces)
    if answer.isEmpty, let fallback { return fallback }
    return answer
}

func absolute(_ path: String) -> String {
    let expanded = (path as NSString).expandingTildeInPath
    return URL(fileURLWithPath: expanded, relativeTo: URL(fileURLWithPath: FileManager.default.currentDirectoryPath))
        .standardizedFileURL.path
}

let paths = ShrugPaths.current()

func rawSend(_ cmd: String, _ a: [String: String] = [:]) -> IPCResponse {
    do {
        return try IPCClient.send(IPCRequest(cmd, a), socket: paths.socket)
    } catch {
        die("\(error)")
    }
}

/// Sends a command. If Shrug is locked and only the Shrug password can unlock it (no
/// fingerprint, or you chose the password), asks for it, unlocks and sends the command again.
func send(_ cmd: String, _ a: [String: String] = [:]) -> IPCResponse {
    let r = rawSend(cmd, a)
    guard r.code == "password-needed", cmd != "unlock" else { return r }
    // With a group: the password has to unlock that group, not only Shrug.
    var unlock = ["password": ask("Shrug password", secret: true)]
    if let group = r.list?.first { unlock["group"] = group }
    let unlocked = rawSend("unlock", unlock)
    guard unlocked.ok else { die(unlocked.message) }
    return rawSend(cmd, a)
}

/// The files a program gets from Shrug. Never asks for the Shrug password here, as `send` does:
/// this terminal may be driven by the very program that wants them. Shrug's window takes it.
func secrets(_ cmd: String, _ a: [String: String], count: Int) -> [Data] {
    let r = rawSend(cmd, a)
    guard r.ok else { die(r.message) }
    let found = (r.secrets ?? []).compactMap { Data(base64Encoded: $0) }
    guard found.count == count else { die("Can't read Shrug's answer") }
    return found
}

/// A file as ~/Shrug shows it, also when it's given as a path into that folder.
func shown(_ file: String) -> String {
    guard let shown = Arguments.file(file, mounts: [paths.mount.path, paths.canonical(paths.mount)], home: paths.home.path,
                                     folder: FileManager.default.currentDirectoryPath) else { die("\(file) isn't in ~/Shrug") }
    return shown
}

/// The program a shell would start for a command: that file if it has a "/" in it, else the first in PATH.
func program(_ command: String) -> String? {
    let folders = (ProcessInfo.processInfo.environment["PATH"] ?? "/usr/bin:/bin")
        .split(separator: ":", omittingEmptySubsequences: false).map { $0.isEmpty ? "." : $0 }
    let places = command.contains("/") ? [command] : folders.map { "\($0)/\(command)" }
    return places.map { place in
        if place.hasPrefix("/") { return place }
        return FileManager.default.currentDirectoryPath + "/" + (place.hasPrefix("./") ? String(place.dropFirst(2)) : place)
    }.first { place in
        var isFolder: ObjCBool = false
        return FileManager.default.fileExists(atPath: place, isDirectory: &isFolder) && !isFolder.boolValue
            && access(place, X_OK) == 0
    }
}

func run(_ cmd: String, _ a: [String: String] = [:]) -> Never { run(send(cmd, a)) }

func run(_ r: IPCResponse, then: () -> Void = {}) -> Never {
    if r.ok {
        if !r.message.isEmpty { print(r.message) }
        then()
        exit(0)
    }
    die(r.message)
}

func defaultDeviceName() -> String {
    let host = ProcessInfo.processInfo.hostName
    return host.hasSuffix(".local") ? String(host.dropLast(6)) : host
}

/// Runs a command that may first ask which links from another Mac to place here. A file or
/// link of this Mac's in the way of one you agree to moves aside to <path>.old.
func runAgreeing(_ cmd: String, _ a: [String: String], then: () -> Void = {}) -> Never {
    let r = send(cmd, a)
    guard r.code == "confirm-links" else { run(r, then: then) }
    print("The profile links these on this Mac, and they aren't here yet:")
    for line in r.message.split(separator: "\n") { print("  \(line)") }
    print("A file or link this Mac already has at one of them is kept, renamed to end in .old.")
    var approved: [String]?
    while approved == nil {
        switch ask("Place them? (y/n)") {
        case "y", "Y", "yes": approved = r.list ?? []
        case "n", "N", "no":
            approved = []
            print("They'll wait until you run 'shrug use' again.")
        default: print("Type y or n.")
        }
    }
    var request = a
    if let json = try? JSONFile.encode(approved) { request["approve"] = String(decoding: json, as: UTF8.self) }
    run(send(cmd, request), then: then)
}

/// The end of setup: turns ssh's use of Shrug's keys on or off as `wanted`, else asks, if
/// someone is there to answer and it's off.
func setUpSSH(_ wanted: Bool?) {
    let config = SSHConfig(paths: paths)
    do {
        var on = wanted
        if on == nil, interactive, try !config.isOn() {
            print("ssh and git can use the SSH keys in Shrug. You can change your answer later with 'shrug ssh on' or 'shrug ssh off'.")
            while on == nil {
                switch ask("Let ssh and git use the SSH keys in Shrug? (y/n)", default: "n") {
                case "y", "Y", "yes": on = true
                case "n", "N", "no": return
                default: print("Type y or n.")
                }
            }
        }
        if let on { print(try config.turn(on)) }
    } catch {
        fputs("shrug: \(error)\n", stderr) // the rest of setup is done
    }
}

switch command {
case .status:
    let r = send("status")
    guard r.ok, let s = r.status else { die(r.message) }
    for line in s.text(home: paths.home.path) { print(line) }

case .unlock(let password, let group, let file):
    var a: [String: String] = [:]
    a["group"] = group
    a["file"] = file.map(shown)
    if !password {
        let r = send("unlock", a)
        if r.ok { print(r.message); exit(0) }
        guard r.code == "password-needed" else { die(r.message) }
    }
    a["password"] = ask("Shrug password", secret: true)
    run("unlock", a)

case .lock(let group, let file):
    var a: [String: String] = [:]
    a["group"] = group
    a["file"] = file.map(shown)
    run("lock", a)

case .get(let file):
    let content = secrets("get", ["path": shown(file)], count: 1)[0]
    guard Descriptor.writeAll(STDOUT_FILENO, content) else { die("Can't print the file: \(String(cString: strerror(errno)))") }

case .run(let env, let command):
    guard let program = program(command[0]) else { die("Can't find the command '\(command[0])'") }
    let files = env.map { shown($0.file) }
    guard let json = try? JSONFile.encode(files) else { die("Can't send the request") }
    let contents = secrets("run", ["paths": String(decoding: json, as: UTF8.self), "command": program], count: files.count)
    for (i, content) in contents.enumerated() {
        guard let value = EnvSecret.value(of: content) else {
            die("\(files[i]) isn't plain text, so it can't go in an environment variable")
        }
        setenv(env[i].name, value, 1)
    }
    var arguments = command.map { strdup($0) } + [nil]
    execv(program, &arguments)
    die("Can't run \(command[0]): \(String(cString: strerror(errno)))")

case .group(.list):
    run("group")

case .group(.create(let name)):
    // The Shrug password wraps the new group's key. Asked once the name is known to be fine.
    var a = ["do": "create", "name": name]
    var r = rawSend("group", a)
    if r.code == "password-needed" {
        a["password"] = ask("Shrug password", secret: true)
        r = rawSend("group", a)
    }
    run(r)

case .group(.delete(let name)):
    run("group", ["do": "delete", "name": name])

case .setup(let given):
    var a: [String: String] = [:]
    let kind = given.storage ?? ask("Storage (gcs, or folder)", default: "gcs")
    var config: StorageConfig
    switch kind {
    case "gcs":
        let bucket = given.bucket ?? ask("Bucket name")
        print("Shrug needs an HMAC key for a service account that can only use this bucket")
        print("(Cloud Storage > Settings > Interoperability).")
        a["access-id"] = ask("Access ID")
        a["secret"] = ask("Secret", secret: true)
        config = StorageConfig(kind: "gcs", bucket: bucket)
    case "folder":
        config = StorageConfig(kind: "folder", path: absolute(given.path ?? ask("Folder")))
    default:
        die("Unknown storage '\(kind)': use gcs or folder")
    }
    // Google accepts "auto"; pass the bucket's location if it ever asks for one.
    if let region = given.region { config.region = region }
    guard let json = try? JSONFile.encode(config) else { die("Bad storage settings") }
    a["storage"] = String(decoding: json, as: UTF8.self)
    a["device"] = given.device ?? defaultDeviceName()
    let wantedProfile = given.profile

    let probe = send("probe", a)
    guard probe.ok else { die(probe.message) }
    if probe.code == "empty" {
        print("There's no vault there yet, so this is your first Mac. Choose a Shrug password")
        print("and keep it in your password manager.")
        let p1 = ask("New Shrug password", secret: true)
        if interactive {
            guard p1 == ask("Repeat it", secret: true) else { die("Passwords do not match") }
        }
        a["password"] = p1
        a["create"] = "1"
    } else {
        a["password"] = ask("Shrug password", secret: true)
    }
    let r = send("setup", a)
    guard r.ok else { die(r.message) }
    print("\(a["device"]!) is set up and unlocked.")
    let names = r.list ?? []
    let profile: String
    if let wantedProfile {
        profile = wantedProfile
    } else if names.isEmpty {
        profile = ask("Name a profile for this Mac's links", default: "default")
    } else {
        print("Profiles: \(names.joined(separator: ", "))")
        profile = ask("Profile to follow (a new name creates one)", default: names[0])
    }
    runAgreeing("use", ["name": profile]) { setUpSSH(given.ssh) }

case .add(let path, let target, let folder, let group):
    var a = ["path": absolute(path)]
    if let target { a["target"] = target }
    if let folder { a["class"] = folder }
    if let group { a["group"] = group }
    runAgreeing("add", a)

case .remove(let path):
    run("remove", ["path": absolute(path)])

case .links:
    run("links")

case .trust(let name):
    // Always confirmed, even when unlocked: a fingerprint, or else the Shrug password.
    var a: [String: String] = [:]
    if let name { a["name"] = name }
    var r = rawSend("trust", a)
    if r.code == "password-needed" {
        a["password"] = ask("Shrug password", secret: true)
        r = rawSend("trust", a)
    }
    guard r.ok else { die(r.message) }
    print(r.message)

case .untrust(let name):
    run("untrust", name.map { ["name": $0] } ?? [:])

case .notices(let clear):
    run("notices", clear ? ["clear": "1"] : [:])

case .login(let on):
    run("login", on.map { ["set": $0 ? "on" : "off"] } ?? [:])

case .ssh(let on):
    // Without a request, so that it works while Shrug is locked or not running.
    do {
        let config = SSHConfig(paths: paths)
        print(try on.map(config.turn) ?? config.state())
    } catch {
        die("\(error)")
    }

case .quit:
    // Waits for the process that answers to end, so that afterwards no Shrug is running.
    guard let fd = try? UnixSocket.connect(paths.socket) else {
        print("Shrug isn't running.")
        exit(0)
    }
    guard let app = UnixSocket.peer(fd) else { die("Can't tell which process Shrug is") }
    let r: IPCResponse
    do { r = try IPCClient.send(IPCRequest("quit"), over: fd) } catch { die("\(error)") }
    close(fd)
    guard r.ok else { die(r.message) }
    guard IPCClient.waitUntilGone(app, seconds: 15) else {
        die("Shrug is still running 15 seconds after it was asked to quit")
    }
    print("Shrug quit.")

case .use(let profile):
    if let profile { runAgreeing("use", ["name": profile]) }
    run("use")

case .help(let asked):
    print(Arguments.usage)
    exit(asked ? 0 : 1)
}

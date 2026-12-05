import Darwin
import Foundation
import ShrugCore

// shrug: the command line for Shrug. Every command is answered by the running Shrug app.

func die(_ message: String) -> Never {
    fputs("shrug: \(message)\n", stderr)
    exit(1)
}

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

func run(_ cmd: String, _ a: [String: String] = [:]) -> Never { run(send(cmd, a)) }

func run(_ r: IPCResponse) -> Never {
    if r.ok {
        if !r.message.isEmpty { print(r.message) }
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
func runAgreeing(_ cmd: String, _ a: [String: String]) -> Never {
    let r = send(cmd, a)
    guard r.code == "confirm-links" else { run(r) }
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
    run(send(cmd, request))
}

switch command {
case .status:
    let r = send("status")
    guard r.ok, let s = r.status else { die(r.message) }
    for line in s.text(home: paths.home.path) { print(line) }

case .unlock(let password, let group):
    var a: [String: String] = group.map { ["group": $0] } ?? [:]
    if !password {
        let r = send("unlock", a)
        if r.ok { print(r.message); exit(0) }
        guard r.code == "password-needed" else { die(r.message) }
    }
    a["password"] = ask("Shrug password", secret: true)
    run("unlock", a)

case .lock(let group):
    run("lock", group.map { ["group": $0] } ?? [:])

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
    runAgreeing("use", ["name": profile])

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

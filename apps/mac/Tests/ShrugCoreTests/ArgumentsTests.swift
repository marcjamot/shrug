import XCTest
@testable import ShrugCore

/// Reading `shrug`'s words: each command takes what it takes, and nothing else.
final class ArgumentsTests: XCTestCase {
    func read(_ line: String) -> Result<ShrugCommand, ArgumentError> {
        Arguments.read(line.split(separator: " ").map(String.init))
    }

    func accepts(_ line: String, _ expected: ShrugCommand, file: StaticString = #filePath, line number: UInt = #line) {
        XCTAssertEqual(read(line), .success(expected), line, file: file, line: number)
    }

    func refuses(_ line: String, _ why: String, file: StaticString = #filePath, line number: UInt = #line) {
        XCTAssertEqual(read(line), .failure(ArgumentError(why)), line, file: file, line: number)
    }

    func testTheHelpNamesEveryOptionTheReaderTakesAndNoOther() throws {
        XCTAssertEqual(Set(Arguments.help.map(\.command)), Set(Arguments.takes.keys), "every command has its help")
        let option = try Regex("--[a-z]+")
        for (command, text) in Arguments.help {
            let named = Set(text.matches(of: option).map { String(text[$0.range]) })
            XCTAssertEqual(named, Set(Arguments.takes[command]?.options.keys.map { $0 } ?? []), command)
            for name in named {
                let words = [command, name] + (Arguments.takes[command]?.options[name] == true ? ["x"] : [])
                    + (command == "add" ? ["~/a"] : [])
                XCTAssertNoThrow(try Arguments.read(words).get(), "\(command) \(name) is read")
            }
        }
        XCTAssertTrue(Arguments.usage.hasPrefix("Usage: shrug <command>\n\n  setup "))
    }

    func testHelpIsAskedForOrShownWhenNothingIsGiven() {
        accepts("", .help(asked: false))
        accepts("help", .help(asked: true))
        accepts("-h", .help(asked: true))
        accepts("--help", .help(asked: true))
        accepts("add --help", .help(asked: true))
        accepts("setup --bucket -h", .help(asked: true))
    }

    func testEveryErrorPointsAtTheHelp() {
        XCTAssertEqual(ArgumentError("unknown command 'x'").message, "unknown command 'x' (see 'shrug help')")
    }

    func testAnUnknownCommandIsNamed() {
        refuses("stauts", "unknown command 'stauts'")
        refuses("--local", "unknown command '--local'")
    }

    func testCommandsThatTakeNothing() {
        accepts("status", .status)
        accepts("links", .links)
        refuses("links now", "too many words for links: 'now'")
        refuses("status --all", "status has no option --all")
        refuses("links -v", "links has no option -v")
    }

    func testUnlock() {
        accepts("unlock", .unlock(password: false))
        accepts("unlock --password", .unlock(password: true))
        refuses("unlock --pasword", "unlock has no option --pasword")
        refuses("unlock --password --password", "--password is given twice")
        accepts("unlock prod", .unlock(password: false, group: "prod"))
        accepts("unlock --password prod", .unlock(password: true, group: "prod"))
        refuses("unlock prod now", "too many words for unlock: 'now'")
    }

    func testLockTakesAGroupOrNothing() {
        accepts("lock", .lock())
        accepts("lock prod", .lock(group: "prod"))
        refuses("lock prod now", "too many words for lock: 'now'")
        refuses("lock --all", "lock has no option --all")
    }

    func testGroup() {
        accepts("group", .group(.list))
        accepts("group list", .group(.list))
        accepts("group create prod", .group(.create("prod")))
        accepts("group delete prod", .group(.delete("prod")))
        refuses("group create", "group create needs a name")
        refuses("group delete", "group delete needs a name")
        refuses("group list prod", "group list takes no name")
        refuses("group rename prod", "group takes list, create or delete, not 'rename'")
        refuses("group create a b", "too many words for group: 'b'")
    }

    func testSetupTakesItsSixOptionsAnywhere() {
        accepts("setup", .setup(.init()))
        accepts("setup --storage gcs --bucket shrug-test --region auto --device laptop --profile work",
                .setup(.init(storage: "gcs", bucket: "shrug-test", region: "auto", device: "laptop", profile: "work")))
        accepts("setup --profile work --path ~/bucket --storage folder",
                .setup(.init(storage: "folder", path: "~/bucket", profile: "work")))
        accepts("setup --bucket shrug-test", .setup(.init(bucket: "shrug-test")))
    }

    func testSetupRefusesWhatItDoesntTake() {
        refuses("setup --bucket", "--bucket needs a value")
        refuses("setup --bucket --profile work", "--bucket needs a value")
        refuses("setup --profile work --profile home", "--profile is given twice")
        refuses("setup --bucket shrug-test --path ~/bucket", "--bucket and --path can't go together")
        refuses("setup --region auto --path ~/bucket", "--region and --path can't go together")
        refuses("setup --storage folder --bucket shrug-test", "--bucket and --storage folder can't go together")
        refuses("setup --storage folder --region auto", "--region and --storage folder can't go together")
        refuses("setup --storage gcs --path ~/bucket", "--path and --storage gcs can't go together")
        refuses("setup --buckt shrug-test", "setup has no option --buckt")
        refuses("setup gcs", "too many words for setup: 'gcs'")
    }

    func testAdd() {
        accepts("add ~/.npmrc", .add(path: "~/.npmrc", target: nil, folder: nil))
        accepts("add ~/.npmrc synced/npm/rc", .add(path: "~/.npmrc", target: "synced/npm/rc", folder: nil))
        accepts("add --local ~/.zsh_history", .add(path: "~/.zsh_history", target: nil, folder: "local"))
        accepts("add ~/big.iso --remote", .add(path: "~/big.iso", target: nil, folder: "remote"))
        accepts("add ~/.kube/config --group prod", .add(path: "~/.kube/config", target: nil, folder: nil, group: "prod"))
        accepts("add --group prod --local ~/.kube/config",
                .add(path: "~/.kube/config", target: nil, folder: "local", group: "prod"))
        accepts("add ~/.kube/config prod/synced/kube/config",
                .add(path: "~/.kube/config", target: "prod/synced/kube/config", folder: nil))
        refuses("add ~/.kube/config --group", "--group needs a value")
        refuses("add", "add needs a path")
        refuses("add --local", "add needs a path")
        refuses("add --lcoal ~/.npmrc", "add has no option --lcoal")
        refuses("add ~/.npmrc --local --remote", "--local and --remote can't go together")
        refuses("add ~/.npmrc --local --local", "--local is given twice")
        refuses("add ~/a synced/a extra", "too many words for add: 'extra'")
    }

    func testRemove() {
        accepts("remove ~/.npmrc", .remove(path: "~/.npmrc"))
        refuses("remove", "remove needs a path")
        refuses("remove ~/a ~/b", "too many words for remove: '~/b'")
        refuses("remove --all", "remove has no option --all")
    }

    func testNotices() {
        accepts("notices", .notices(clear: false))
        accepts("notices clear", .notices(clear: true))
        refuses("notices all", "notices takes only clear, not 'all'")
        refuses("notices clear all", "too many words for notices: 'all'")
        refuses("notices --clear", "notices has no option --clear")
    }

    func testLoginTakesOnOffOrNothing() {
        accepts("login", .login(on: nil))
        accepts("login on", .login(on: true))
        accepts("login off", .login(on: false))
        refuses("login maybe", "login takes on or off, not 'maybe'")
        refuses("login on off", "too many words for login: 'off'")
        refuses("login --on", "login has no option --on")
        XCTAssertTrue(Arguments.usage.contains("\n  login [on|off]           Open Shrug when you log in"))
    }

    func testQuitTakesNothing() {
        accepts("quit", .quit)
        refuses("quit now", "too many words for quit: 'now'")
        refuses("quit --force", "quit has no option --force")
        XCTAssertTrue(Arguments.usage.contains("\n  quit                     Lock, eject ~/ShrugDisk"))
    }

    func testUseTrustAndUntrustTakeOneNameOrNone() {
        accepts("use", .use(profile: nil))
        accepts("use work", .use(profile: "work"))
        accepts("trust", .trust(name: nil))
        accepts("trust home", .trust(name: "home"))
        accepts("untrust", .untrust(name: nil))
        accepts("untrust home", .untrust(name: "home"))
        refuses("use work home", "too many words for use: 'home'")
        refuses("trust home office", "too many words for trust: 'office'")
        refuses("untrust home office", "too many words for untrust: 'office'")
        refuses("use --new work", "use has no option --new")
        refuses("trust --name home", "trust has no option --name")
        refuses("untrust --all", "untrust has no option --all")
    }
}

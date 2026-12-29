import Foundation
import ShrugCore

/// `shrug get` and `shrug run`: files handed to one program that asked Shrug itself, over the
/// command line's socket. Each file of a locked group goes past the owner first (see Asking).
///
/// Shrug's own `shrug` asks for another program: the one that started it (`get`), or the one it
/// is about to become (`run`). The owner is told about that one. Any other program can use the
/// socket too, and is shown as itself, whatever it says (but see `IPCConnection.caller`).
extension Engine {
    enum Errand { case get, run(command: String), other(command: String) }

    /// The most one request gets, all of its files together.
    static let secretLimit: Int64 = 1 << 20

    /// The `shrug` that comes with this app, as the kernel names it: in the app, or beside this
    /// program in a development build.
    static let helper: String = {
        let bundle = Bundle.main.bundleURL
        let folder = bundle.pathExtension == "app" ? bundle.appendingPathComponent("Contents/Helpers") : bundle
        return (ShrugPaths.realpath(folder.path) ?? folder.path) + "/shrug"
    }()

    /// The content of each file, in the order asked. One question for each that needs one; if any
    /// is refused, nothing is returned. `stillThere`: whether the program that asked still waits.
    func secrets(_ shownPaths: [String], for caller: Caller, _ errand: Errand,
                 stillThere: @escaping () -> Bool) throws -> [Data] {
        guard paths.isSetUp else { throw ShrugError("Not set up yet: run ./setup") }
        let wanted = shownPaths.map(GroupPath.stored)
        // One file can go in two variables, and is asked about once.
        let files = wanted.enumerated().filter { wanted.firstIndex(of: $1) == $0 }.map(\.element)
        let asker = asker(caller, errand)
        var approvals: [Approval] = []
        for file in files {
            // Before the owner is asked, where that can be known.
            if isUnlocked { try requireSmall(files) }
            let isOpen = GroupPath.group(of: file).map(isGroupOpen) ?? true
            approvals.append(try asking.secret(file, for: caller, shownAs: asker.name, program: isOpen ? nil : asker.program(),
                                               use: asker.use, withdrawn: { !stillThere() }))
        }
        // Read once all are approved.
        let read = Result {
            try requireSmall(files)
            return try zip(files, approvals).map { ($0, try contents($0, $1.permit)) }
        }
        do {
            guard stillThere() else { throw Refused.unneeded }
            // Whatever ended an approval meanwhile wins, and explains a read that failed because of it.
            guard isUnlocked else { throw Refused.shrugLocked }
            guard approvals.allSatisfy({ $0.stands() }) else {
                throw LockedMeanwhile(what: files.count == 1 ? name(files[0]) : "A file")
            }
        } catch {
            // What was fetched may have come after a lock dropped the rest.
            replicator.forget()
            throw error
        }
        let found = Dictionary(uniqueKeysWithValues: try read.get())
        for file in files { access.record(file, for: caller, shownAs: asker.name, how: .read) }
        return wanted.compactMap { found[$0] }
    }

    /// The program to tell the owner about, where it is when that isn't the caller itself, and what
    /// becomes of the file.
    func asker(_ caller: Caller, _ errand: Errand) -> (name: String, program: () -> String?, use: AccessUse) {
        guard caller.chain[0].path == Engine.helper else { return (caller.name, { nil }, .read) }
        func starter(_ command: String) -> (name: String, program: () -> String?, use: AccessUse) {
            guard caller.chain.count > 1 else { return (command, { nil }, .read) }
            return ("\(caller.chain[1].name) (through \(command))", { caller.described(caller.chain[1]) }, .read)
        }
        switch errand {
        case .get: return starter("shrug get")
        case .other(let command): return starter("shrug \(command)")
        case .run(let command):
            guard command.hasPrefix("/") else { return ("shrug run", { nil }, .run) }
            // Said after the path, where a signer would be: a path can end in "(from Apple)".
            return ("\(Engine.shown((command as NSString).lastPathComponent, limit: 40)) (through shrug run)",
                    { "\(Engine.shown(command)) (not running yet)" }, .run)
        }
    }

    private func name(_ path: String) -> String { Engine.shown(GroupPath.shown(path), limit: .max) }

    /// Throws unless every one is a file, and all of them together fit in one answer.
    private func requireSmall(_ files: [String]) throws {
        var total: Int64 = 0
        for file in files {
            try requireFile(file)
            let size = store?.entry(file)?.size ?? 0
            guard size <= Engine.secretLimit else { throw tooLarge(file) }
            total += size
        }
        guard total <= Engine.secretLimit else {
            throw ShrugError("Together, these files are larger than 1 MB. Open them in ~/Shrug instead.")
        }
    }

    private func tooLarge(_ file: String) -> ShrugError {
        ShrugError("\(name(file)) is larger than 1 MB. Open it in ~/Shrug instead.")
    }

    /// All of a file, whatever folder it's in, for something that asked Shrug itself.
    func contents(_ file: String, _ permit: Permit) throws -> Data {
        let changed = ShrugError("\(name(file)) changed while it was being read. Try again.")
        guard let store, let entry = store.entry(file) else { throw changed }
        let isElsewhere = !store.hasLocalCopy(file, entry)
        defer {
            // The group is still locked: what was fetched doesn't stay in memory.
            if isElsewhere, case .file = permit { replicator.forget() }
        }
        switch fs.content(store, file, entry, offset: 0, count: UInt32(Engine.secretLimit), permit) {
        case .success(let (data, isWhole)):
            guard isWhole else { throw tooLarge(file) }
            return data
        case .failure(.io):
            throw ShrugError(isElsewhere ? "Can't reach the storage, and \(name(file)) isn't on this Mac" : "Can't read \(name(file))")
        case .failure:
            throw changed
        }
    }
}

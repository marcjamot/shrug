import Darwin
import Foundation
import ShrugCore

/// The result of a command that may need answers first.
enum Outcome {
    case done(String)
    /// Links from the profile that wait for you to agree to them on this Mac.
    case confirm([Link])
}

/// Links are what profiles describe: paths on this Mac that show files in ~/Shrug.
/// Shrug keeps three views and moves what is towards what should be:
///   desired   the profile's links
///   recorded  the links Shrug itself placed here (it only ever removes those)
///   actual    what's on disk
///
/// Profiles come from the bucket, so a link is checked before anything is done for it, and
/// placing links never creates or takes in content for synced/ or remote/: a link whose file
/// hasn't arrived yet waits for it. A link is only placed at a path you agreed to on this Mac
/// (`shrug add`, or answering `shrug use`), so whoever can change a profile can't put a link
/// at, say, ~/.zshenv on every Mac that follows it. Only `shrug add` moves a file into Shrug.
/// Where this Mac has its own file or link at a path you agreed to, agreeing is the choice:
/// it moves aside to "<path>.old" (see `moveAside`) once Shrug's file is here, and the link
/// takes its place. Nothing is deleted or overwritten.
///
/// Removing a link (`shrug remove`, or deleting it yourself) is for this Mac only: the profile
/// and your other Macs keep it, nothing is put back at the path (the file stays in ~/Shrug),
/// and `shrug use` offers it again. Deleting a linked file in ~/Shrug removes its link on every
/// Mac; renaming it there, or moving it to another group, moves the link along.
///
/// A link's target is a path as the store keeps it (see GroupPath): "synced/ssh/id_ed25519" in
/// the default group, which ~/Shrug shows as default/synced/ssh/id_ed25519. A link into a
/// locked group is placed like any other; reading through it asks to unlock the group.
extension Engine {
    enum Found: Equatable { case nothing, ourLink, otherLink, file, folder }

    func mountURL(_ target: String) -> URL { paths.mount.appendingPathComponent(GroupPath.shown(target)) }

    /// Where a link to a file in the default group pointed before there were groups, when its
    /// three folders were at the top of ~/Shrug. Nil for a target in another group.
    private func oldMountURL(_ target: String) -> URL? {
        GroupPath.group(of: target) == nil ? paths.mount.appendingPathComponent(target) : nil
    }

    private func points(_ url: URL, at place: URL) -> Bool {
        guard let dest = try? FileManager.default.destinationOfSymbolicLink(atPath: url.path) else { return false }
        return dest == place.path || paths.canonical(URL(fileURLWithPath: dest)) == paths.canonical(place)
    }

    /// A link to `target` from before there were groups counts as Shrug's link to it too:
    /// `reconcile` points it at the file's place today.
    func found(_ url: URL, _ target: String) -> Found {
        var st = stat()
        guard lstat(url.path, &st) == 0 else { return .nothing }
        switch st.st_mode & S_IFMT {
        case S_IFLNK:
            return points(url, at: mountURL(target)) || oldMountURL(target).map { points(url, at: $0) } == true
                ? .ourLink : .otherLink
        case S_IFREG: return .file
        default: return .folder
        }
    }

    /// A file in one of a group's three folders, like synced/ssh/id_ed25519 or
    /// prod/synced/kube/config, that can sync.
    static func isValidTarget(_ t: String) -> Bool {
        let parts = t.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.first != Substring(GroupPath.defaultName), Store.fileClass(t) != nil, !GroupPath.isFolder(t),
              GroupPath.group(of: t).map(GroupPath.isValidName) ?? true
        else { return false }
        return parts.allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." } && !Store.isScratch(String(parts.last!))
    }

    /// Why a link mustn't be placed on this Mac, or nil if it's fine.
    func problem(_ link: Link) -> String? {
        guard Engine.isValidTarget(link.target) else { return "'\(GroupPath.shown(link.target))' isn't a file Shrug can keep" }
        guard link.path.hasPrefix("~/") else { return "Shrug only links files in your home folder" }
        let parts = link.path.dropFirst(2).split(separator: "/", omittingEmptySubsequences: false)
        guard !parts.isEmpty, parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else { return "not a plain path" }
        // Compared as the Mac's disk compares names, ignoring case: ~/library/launchagents is
        // ~/Library/LaunchAgents, even while that folder doesn't exist yet.
        let real = Engine.folded(paths.canonical(link.path))
        let forbidden = [
            (paths.mount, "it's inside ~/Shrug"),
            (paths.state, "it's inside Shrug's own folder"),
            (paths.home.appendingPathComponent("Library/LaunchAgents"), "programs there start by themselves"),
        ]
        for (place, why) in forbidden {
            let p = Engine.folded(paths.canonical(place))
            if real == p || real.hasPrefix(p + "/") { return why }
        }
        return nil
    }

    /// One spelling per name on a disk that ignores case and Unicode normalization.
    static func folded(_ path: String) -> String {
        path.folding(options: .caseInsensitive, locale: nil).precomposedStringWithCanonicalMapping
    }

    /// Whether you agreed to a link at this path on this Mac. A link Shrug placed counts.
    func isApproved(_ path: String, _ st: LocalState) -> Bool {
        st.recorded[path] != nil || st.approved?.contains(path) == true
    }

    /// Links still waiting for you to agree to them. One that already points at its file in
    /// ~/Shrug changes nothing on disk, so it doesn't ask.
    func unapproved(_ links: [Link], _ st: LocalState) -> [Link] {
        links.filter {
            problem($0) == nil && !isApproved($0.path, st) && found(paths.expand($0.path), $0.target) != .ourLink
        }
    }

    /// Whether Shrug has the link's file here to show (a local/ file is made when missing),
    /// in a group this Mac knows.
    private func available(_ target: String, _ store: Store) -> Bool {
        guard store.isInKnownGroup(target) else { return false }
        return store.entry(target)?.kind == .file || Store.fileClass(target) == .local && !store.isDirectory(target)
    }

    /// A link Shrug placed for this path that now points at the old place of a moved file.
    private func isRetargeted(_ link: Link, _ recorded: [String: String]) -> Bool {
        recorded[link.path].map { found(paths.expand(link.path), $0) == .ourLink } ?? false
    }

    /// Moves what's at `url` (a file, or a link, which isn't followed) aside in its own folder,
    /// to "<name>.old", or the first free one of "<name>.old 2", "<name>.old 3"… Never replaces
    /// anything. Returns the suffix the name got, like ".old 2".
    private func moveAside(_ url: URL) throws -> String {
        for n in 1...1000 {
            let suffix = n == 1 ? ".old" : ".old \(n)"
            let to = url.path + suffix
            if renamex_np(url.path, to, UInt32(RENAME_EXCL)) == 0 { return suffix }
            if errno == EEXIST { continue }
            // A disk that can't refuse to replace in the same step: check first.
            if errno == ENOTSUP || errno == EINVAL {
                var st = stat()
                if lstat(to, &st) == 0 { continue }
                if errno == ENOENT && rename(url.path, to) == 0 { return suffix }
            }
            throw ShrugError("can't move it to \(url.lastPathComponent + suffix): \(String(cString: strerror(errno)))")
        }
        throw ShrugError("can't move it aside: \(url.lastPathComponent).old to .old 1000 are all taken")
    }

    private func place(_ url: URL, _ target: String) throws {
        let parent = url.deletingLastPathComponent()
        if !FileManager.default.fileExists(atPath: parent.path) {
            try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        }
        guard symlink(mountURL(target).path, url.path) == 0 else {
            throw ShrugError("can't create the link: \(String(cString: strerror(errno)))")
        }
    }

    /// Takes the real file at `url` into Shrug, and deletes it. One that a program saves
    /// meanwhile is taken in again, a few times at most: only what Shrug has is deleted.
    private func moveIn(_ url: URL, to target: String, _ store: Store) throws {
        for _ in 0..<5 {
            let taken = try store.importFile(from: url, to: target)
            if Store.FileStamp(url) == taken {
                unlink(url.path)
                return
            }
        }
        throw ShrugError("\(paths.contract(url)) keeps changing, so it was left as it was. "
                         + "An earlier version of it is in ~/Shrug/\(GroupPath.shown(target))")
    }

    /// Makes the links on disk match the profile. Returns what it did, for the command line.
    @discardableResult
    func reconcile() -> [String] {
        reconcileLock.lock()
        defer { reconcileLock.unlock() }
        guard let store = store, let st = stateCopy(), st.everSynced else { return [] }
        var recorded = st.recorded
        var notes: [String] = []
        var notices: [String] = []
        var deleted: [Link] = []
        var removedHere: Set<String> = []
        var filesChanged = false
        func notice(_ note: String) {
            notes.append(note)
            notices.append(note)
        }
        // A link that stays skipped or waiting isn't a notice: its state says so, and a notice
        // would come back on every run after you read it.
        for link in st.links {
            // Shrug locked meanwhile: this store knows no files any more, so every one would look deleted.
            guard self.store === store else { return notes }
            if let problem = problem(link) {
                notes.append("skipped   \(link.path): \(problem)")
                continue
            }
            let url = paths.expand(link.path)
            if !isApproved(link.path, st) && found(url, link.target) != .ourLink {
                if st.removed?.contains(link.path) == true { continue } // you removed it here
                notes.append("waiting   \(link.path): linked on another Mac. "
                             + "Run 'shrug use \(st.profile ?? "<profile>")' to place it here")
                continue
            }
            let have = available(link.target, store)
            do {
                switch found(url, link.target) {
                case .ourLink:
                    if store.entry(link.target) == nil && !store.isDirectory(link.target) {
                        guard self.store === store else { return notes } // locked since, as above
                        if recorded[link.path] == link.target {
                            deleted.append(link)
                            recorded[link.path] = nil
                            unlink(url.path)
                            notice("unlinked  \(link.path) (its file in ~/Shrug was deleted)")
                            break
                        }
                        guard have else { break } // its file hasn't arrived yet
                        try store.createFile(link.target)
                        filesChanged = true
                    }
                    if !points(url, at: mountURL(link.target)) {
                        // From before there were groups: it points where the file used to show.
                        unlink(url.path)
                        try place(url, link.target)
                        notes.append("relinked  \(link.path) -> \(GroupPath.shown(link.target))")
                    }
                    recorded[link.path] = link.target
                case .nothing:
                    if recorded[link.path] == link.target {
                        // You deleted Shrug's link: that's a `shrug remove`, for this Mac only.
                        recorded[link.path] = nil
                        removedHere.insert(link.path)
                        notice("removed   \(link.path) on this Mac only (you deleted its link). "
                               + "Your other Macs keep it; the file stays in ~/Shrug/\(GroupPath.shown(link.target))")
                        break
                    }
                    guard have else { break }
                    if store.entry(link.target) == nil {
                        try store.createFile(link.target)
                        filesChanged = true
                    }
                    try place(url, link.target)
                    recorded[link.path] = link.target
                    notes.append("linked    \(link.path) -> \(GroupPath.shown(link.target))")
                case .file where recorded[link.path] == link.target:
                    // A program saved by replacing Shrug's link with a real file: that's an edit.
                    filesChanged = true
                    try moveIn(url, to: link.target, store)
                    try place(url, link.target)
                    notes.append("restored  \(link.path) (a program had replaced the link; its file is in Shrug now)")
                case .otherLink where isRetargeted(link, recorded):
                    // Pointed at its new place once its file is here, so a file this Mac never had
                    // can't look deleted later; a local/ one is made, as for any link to local/.
                    guard have else { break } // its file hasn't arrived yet
                    if store.entry(link.target) == nil {
                        try store.createFile(link.target)
                        filesChanged = true
                    }
                    unlink(url.path)
                    try place(url, link.target)
                    recorded[link.path] = link.target
                    notes.append("relinked  \(link.path) -> \(GroupPath.shown(link.target))")
                case .file, .otherLink:
                    // Agreed to here, and this Mac has its own file or link there: it moves
                    // aside to make way, once Shrug's file is here to take its place.
                    guard have else { break }
                    if store.entry(link.target) == nil {
                        try store.createFile(link.target)
                        filesChanged = true
                    }
                    let what = found(url, link.target) == .file ? "file" : "link"
                    let old = link.path + (try moveAside(url))
                    notice("moved     \(link.path) to \(old) (this Mac's own \(what), to make way for Shrug's link)")
                    do {
                        try place(url, link.target)
                    } catch {
                        throw ShrugError("\(error) (this Mac's own \(what) is at \(old))")
                    }
                    recorded[link.path] = link.target
                    notes.append("linked    \(link.path) -> \(GroupPath.shown(link.target))")
                case .folder:
                    notes.append("skipped   \(link.path): a folder is in the way")
                }
            } catch let locked as GroupLocked {
                // Taking a file in takes its group's key: it waits, and isn't a failure.
                notes.append("waiting   \(link.path): \(locked.group) is locked")
            } catch {
                notice("failed    \(link.path): \(error)")
            }
        }
        if !deleted.isEmpty { editProfile { links in links.removeAll { deleted.contains($0) } } }
        let wanted = Set(st.links.map(\.path))
        for (path, target) in recorded where !wanted.contains(path) {
            let url = paths.expand(path)
            if found(url, target) == .ourLink {
                unlink(url.path)
                notes.append("unlinked  \(path)")
            }
            recorded[path] = nil
        }
        // Reconciling runs every minute: a failure that's still there is noticed once, until read.
        let fresh = notices.filter { !st.notices.contains($0) }
        // Agreeing, and removing here, are for a path while it's in the profile: if it leaves
        // and comes back, ask again.
        let stale = st.approved.map { !$0.isSubset(of: wanted) } ?? false
        let staleRemoved = st.removed.map { !$0.isSubset(of: wanted) } ?? false
        if recorded != st.recorded || !fresh.isEmpty || stale || staleRemoved || !removedHere.isEmpty {
            updateState {
                $0.recorded = recorded
                $0.notices = Array(($0.notices + fresh).suffix(20))
                if !removedHere.isEmpty {
                    $0.approved?.subtract(removedHere)
                    $0.removed = ($0.removed ?? []).union(removedHere)
                }
                let inProfile = $0.links.map(\.path)
                if let agreed = $0.approved { $0.approved = agreed.intersection(inProfile) }
                if let gone = $0.removed { $0.removed = gone.intersection(inProfile) }
            }
        }
        if filesChanged { localChange() }
        return notes
    }

    /// Where `add` puts a file by default: its path, minus the dot that hides the first
    /// folder, so Finder shows it. ~/.kube/config -> synced/kube/config.
    func defaultTarget(_ tilde: String, _ cls: FileClass) -> String {
        var parts = String(tilde.dropFirst(2)).split(separator: "/").map(String.init)
        if let first = parts.first, first.count > 1, first.hasPrefix(".") { parts[0] = String(first.dropFirst()) }
        return cls.rawValue + "/" + parts.joined(separator: "/")
    }

    private func editProfile(_ body: (inout [Link]) -> Void) {
        let now = clock.nowMs
        updateState {
            body(&$0.links)
            $0.links.sort { $0.path < $1.path }
            $0.profileDirty = true
            $0.profileGen += 1
            $0.profileEditedAt = now
        }
        passSoon()
    }

    /// Catches up with the bucket first: links must never be judged against an old picture.
    private func catchUp() throws {
        replicator.pass(wait: true)
        guard stateCopy()?.everSynced == true else {
            throw ShrugError("Can't reach the storage yet. On a new Mac, Shrug needs one complete sync before it places links.")
        }
    }

    /// Links `path` to `target` (by default its own path in synced/). When Shrug has no file
    /// there yet, this Mac's file moves in, or an empty one is made. When Shrug has one, this
    /// Mac's own file or link moves aside to "<path>.old".
    ///
    /// `target` is the place as ~/Shrug shows it ("prod/synced/kube/config"), or without a
    /// group, which means the default one. `group` puts it in that group instead. The group
    /// must be unlocked, which asks for a fingerprint if it isn't.
    func add(path: String, target: String?, cls: FileClass?, group: String? = nil, for requester: Requester? = nil) throws -> Outcome {
        try requireUnlocked("unlock Shrug to add a link", for: requester)
        try catchUp()
        guard let st = stateCopy() else { throw ShrugError("Shrug is locked") }
        guard st.profile != nil else { throw ShrugError("Pick a profile first: shrug use <name>") }
        let url = paths.expand(path)
        let tilde = paths.contract(url)
        guard tilde.hasPrefix("~/") else { throw ShrugError("Shrug only links files in your home folder") }
        var place = target.map(GroupPath.stored) ?? defaultTarget(tilde, cls ?? .synced)
        if let group {
            // A place that names a group has to name this one; one that names none goes in it.
            let wanted = group == GroupPath.defaultName ? nil : group
            if let other = GroupPath.group(of: place), other != wanted {
                throw ShrugError("\(GroupPath.shown(place)) is in the group \(other), not \(group)")
            }
            if let wanted, GroupPath.group(of: place) == nil { place = wanted + "/" + place }
        }
        let link = Link(path: tilde, target: place)
        if let problem = problem(link) { throw ShrugError("Can't link \(tilde): \(problem)") }
        if let group = GroupPath.group(of: place) {
            guard knownGroup(group) != nil else {
                throw ShrugError("There is no group called '\(group)': 'shrug group create \(group)' makes it")
            }
            try requireGroupUnlocked(group, "unlock \(group) to add a link", for: requester)
        }
        guard let store = store else { throw ShrugError("Shrug is locked") }
        let here = found(url, link.target)
        guard here != .folder else { throw ShrugError("\(tilde) is a folder: Shrug links single files") }
        if let why = store.obstacle(link.target) {
            throw ShrugError("Can't link \(tilde): \(why). Choose another place for it, or another group with --group")
        }
        if store.entry(link.target) == nil {
            if here == .file || here == .otherLink {
                try moveIn(url, to: link.target, store)
            } else {
                try store.createFile(link.target)
            }
        }
        let nothingThere = found(url, link.target) == .nothing
        updateState {
            if nothingThere { $0.recorded[tilde] = nil }
            $0.approved = ($0.approved ?? []).union([tilde]) // added here, so agreed to here
            $0.removed?.remove(tilde)
        }
        editProfile { links in
            links.removeAll { $0.path == tilde }
            links.append(link)
        }
        let notes = reconcile()
        guard isUnlocked || found(url, link.target) == .ourLink else {
            throw ShrugError("Shrug locked before it could link \(tilde). The file is in ~/Shrug/\(GroupPath.shown(link.target)). "
                             + "Run the command again to link it")
        }
        return .done((notes.isEmpty ? ["linked    \(tilde) -> \(GroupPath.shown(link.target))"] : notes).joined(separator: "\n"))
    }

    /// Takes a link off this Mac only: the profile and your other Macs keep it, and nothing is
    /// put back at the path. `shrug use` offers it again.
    func remove(path: String, for requester: Requester? = nil) throws -> String {
        try requireUnlocked("unlock Shrug to remove a link", for: requester)
        // Not while a reconcile is between reading and saving what it placed.
        reconcileLock.lock()
        defer { reconcileLock.unlock() }
        guard let st = stateCopy() else { throw ShrugError("Shrug is locked") }
        let tilde = paths.contract(paths.expand(path))
        guard let link = st.links.first(where: { $0.path == tilde }) else { throw ShrugError("\(tilde) isn't a Shrug link") }
        let url = paths.expand(tilde)
        // Only Shrug's own link goes, also one still pointing at a moved file's old place.
        if found(url, link.target) == .ourLink || st.recorded[tilde].map({ found(url, $0) == .ourLink }) == true {
            unlink(url.path)
        }
        updateState {
            $0.recorded[tilde] = nil
            $0.approved?.remove(tilde)
            $0.removed = ($0.removed ?? []).union([tilde])
        }
        return "Removed the link at \(tilde) on this Mac only; your other Macs keep it. "
            + "The file stays in ~/Shrug/\(GroupPath.shown(link.target)): delete it there to remove the link on every Mac."
    }

    /// After a rename in ~/Shrug: links to what moved follow it.
    func renamed(_ from: String, _ to: String) {
        func moved(_ target: String) -> String? {
            target == from ? to : target.hasPrefix(from + "/") ? to + target.dropFirst(from.count) : nil
        }
        guard stateCopy()?.links.contains(where: { moved($0.target) != nil }) == true else { return }
        editProfile { links in
            for i in links.indices {
                if let t = moved(links[i].target) { links[i].target = t }
            }
        }
        reconcileSoon()
    }

    /// Lists the profiles (no name), or makes this Mac follow one (created if new).
    ///
    /// First asks which of the profile's links you agree to place on this Mac (`approve`: nil
    /// until asked; the paths you agreed to, possibly none). Where this Mac has its own file or
    /// link at one you agreed to, it moves aside to "<path>.old". Links you didn't agree to
    /// wait, and the next `shrug use` asks again.
    func use(_ name: String?, approve: Set<String>? = nil, for requester: Requester? = nil) throws -> Outcome {
        try requireUnlocked("unlock Shrug to choose a profile", for: requester)
        if name != nil { try catchUp() }
        guard let s = session(), let st = stateCopy() else { throw ShrugError("Shrug is locked") }
        guard let name, !name.isEmpty else {
            let names: [String]
            do {
                names = try replicator.profileNames(s)
                updateState { $0.profileNames = names }
            } catch StorageError.offline {
                names = st.profileNames
            }
            let list = names.map { $0 == st.profile ? "\($0)  (this Mac)" : $0 }
            return .done(list.isEmpty ? "No profiles yet: 'shrug use <name>' makes one." : list.joined(separator: "\n"))
        }
        var profile: Profile
        var version: String?
        var isNew = false
        if name == st.profile {
            profile = Profile(name: name, links: st.links, editedAt: st.profileEditedAt ?? clock.nowMs)
            version = st.profileVersion
        } else {
            let key = s.keys.profileKey(name)
            let found = try s.storage.list(prefix: key).first { $0.key == key }
            if let found {
                profile = try s.keys.openMeta(Profile.self, s.storage.get(key, version: found.version), key: key)
                version = found.version
            } else {
                profile = Profile(name: name, links: [], editedAt: clock.nowMs)
                isNew = true
            }
        }
        let pending = unapproved(profile.links, st)
        if approve == nil && !pending.isEmpty { return .confirm(pending) }
        let agreed = Set(pending.map(\.path)).intersection(approve ?? [])
        let switching = name != st.profile
        updateState {
            $0.profile = name
            $0.links = profile.links
            $0.profileEditedAt = profile.editedAt
            $0.profileVersion = version
            $0.profileDirty = isNew || (!switching && $0.profileDirty)
            $0.profileGen += 1
            if !$0.profileNames.contains(name) { $0.profileNames = ($0.profileNames + [name]).sorted() }
            if !agreed.isEmpty {
                $0.approved = ($0.approved ?? []).union(agreed)
                $0.removed?.subtract(agreed)
            }
        }
        passSoon()
        let notes = reconcile()
        let head = isNew ? "Created profile '\(name)'; this Mac follows it." : "This Mac follows '\(name)'."
        return .done(([head] + notes).joined(separator: "\n"))
    }

    /// Every link in the profile, one per line, with what's wrong with those that don't work.
    func links(for requester: Requester? = nil) throws -> String {
        try requireUnlocked("unlock Shrug to list the links", for: requester)
        let lines = linkInfos().map(\.listed)
        return lines.isEmpty ? "No links yet: 'shrug add <path>' makes one." : lines.joined(separator: "\n")
    }

    /// Each link's state in words, and what it asks of you.
    func linkInfos() -> [LinkInfo] {
        guard let st = stateCopy(), let store = store else { return [] }
        return st.links.map { link in
            let state: String
            let kind: LinkInfo.Kind
            let waiting = "waiting for its file to arrive"
            if let problem = problem(link) {
                (state, kind) = ("not placed: \(problem)", .needsYou)
            } else if !isApproved(link.path, st) && found(paths.expand(link.path), link.target) != .ourLink {
                (state, kind) = st.removed?.contains(link.path) == true
                    ? ("removed on this Mac: 'shrug use \(st.profile ?? "<profile>")' to place it again", .yourChoice)
                    : ("added on another Mac: 'shrug use \(st.profile ?? "<profile>")' to place it", .needsYou)
            } else {
                switch found(paths.expand(link.path), link.target) {
                case .ourLink: (state, kind) = store.entry(link.target) == nil ? (waiting, .handling) : ("ok", .ok)
                case .nothing: (state, kind) = (available(link.target, store) ? "not placed yet" : waiting, .handling)
                case .file where !available(link.target, store), .otherLink where !available(link.target, store):
                    (state, kind) = (waiting, .handling)
                case .file: (state, kind) = ("a real file is in the way", .handling)
                case .otherLink: (state, kind) = ("another link is in the way", .handling)
                case .folder: (state, kind) = ("a folder is in the way", .needsYou)
                }
            }
            return LinkInfo(path: link.path, target: GroupPath.shown(link.target), state: state, kind: kind)
        }
    }
}

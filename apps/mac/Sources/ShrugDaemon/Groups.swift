import CryptoKit
import Foundation
import LocalAuthentication
import ShrugCore

/// Groups: the folders at the top of ~/Shrug (see GroupPath). `default` opens with Shrug.
/// Every other group has a random key of its own, kept in three places:
///
/// - In the bucket, in the group's record, wrapped with the Shrug password. Every Mac gets it
///   from there.
/// - On this Mac, in a Touch ID copy of its own (see `enroll`), which a fingerprint opens.
///   Made when the group is made here, and at every unlock by password for the groups that
///   lack one: the password is only ever asked to unlock Shrug, and the groups follow by finger.
/// - In memory, only while the group is unlocked (see `Store.openGroup`).
///
/// So an unlocked Shrug holds nothing that opens a locked group. A group made on another Mac
/// has no copy here until the next unlock by password; before that, unlocking it takes the
/// password once. A group locks when Shrug locks, or when you lock it yourself.
///
/// One file of a locked group can be opened by itself, by hand (`unlockFile`) or when a program
/// asks (see Asking). The group's key is then only used to work out that file's own (see Access),
/// and forgotten.
extension Engine {
    // MARK: - What this Mac knows

    func knownGroup(_ name: String) -> KnownGroup? {
        stateCopy()?.groups?.first { $0.record.name == name }
    }

    func requireGroup(_ name: String) throws -> KnownGroup {
        guard let group = knownGroup(name) else {
            throw ShrugError("There is no group called '\(name)' ('shrug group' lists them)")
        }
        return group
    }

    func isGroupOpen(_ name: String) -> Bool { store?.isOpen(name) ?? false }

    /// The groups besides the default one, for status and the menu.
    func groupInfos() -> [GroupInfo] {
        guard let st = stateCopy(), let store = store else { return [] }
        let open = store.openGroups
        var waiting: [String: Int] = [:]
        for (path, e) in store.pending() where e.kind == .file && !Store.isScratch(Store.name(path)) {
            if let group = GroupPath.group(of: path), !open.contains(group) { waiting[group, default: 0] += 1 }
        }
        return (st.groups ?? []).map {
            GroupInfo(name: $0.record.name, unlocked: open.contains($0.record.name), waiting: waiting[$0.record.name] ?? 0)
        }
    }

    /// Replaces the groups this Mac knows: after a pass, or a change made here. A group that
    /// is gone locks and loses its Touch ID copy, and so does one whose key changed (deleted
    /// and made again under the same name).
    func setKnownGroups(_ groups: [KnownGroup]) {
        let before = stateCopy()?.groups ?? []
        let sorted = groups.sorted { $0.record.name < $1.record.name }
        guard sorted != before else { return }
        updateState { $0.groups = sorted }
        for old in before where sorted.first(where: { $0.record.name == old.record.name })?.record.check != old.record.check {
            access.lock(group: old.record.name)
            store?.closeGroup(old.record.name)
            groupTouch(old.record.name)?.remove()
            // What was read of its remote/ files goes from memory too.
            replicator.forget()
        }
        store?.setGroups(Set(sorted.map(\.record.name)))
        // The folders at the top of ~/Shrug changed: a listing the system kept is out of date.
        dropCachedContents()
    }

    // MARK: - Touch ID copies

    /// What `touchid-tags.json` holds: the key that names the copies, as it is or sealed.
    private struct TagFile: Codable {
        var key: String?
        var chip: ChipSealed?
    }

    /// The name of a group's Touch ID copy, which doesn't give the group's name away: a keyed
    /// hash, whose key this Mac's security chip seals. It can be worked out while Shrug is
    /// locked, which is what lets one fingerprint unlock Shrug and a group together. Nil when
    /// there is no key yet and `create` doesn't ask for one.
    func groupTag(_ name: String, create: Bool = false) -> String? {
        tagLock.lock()
        defer { tagLock.unlock() }
        if tagKey == nil { tagKey = readTagKey() }
        if tagKey == nil && create { tagKey = makeTagKey() }
        return tagKey.map { ShrugCrypto.hmacHex($0, "group:" + name) }
    }

    private func readTagKey() -> SymmetricKey? {
        guard let file = try? JSONFile.load(TagFile.self, from: paths.touchIDTagsFile) else { return nil }
        var raw: Data?
        if let sealed = file.chip {
            raw = chip.isAvailable ? try? chip.open(sealed) : nil
        } else if let hex = file.key {
            raw = Data(hex: hex)
        }
        return raw.flatMap { $0.count == 32 ? SymmetricKey(data: $0) : nil }
    }

    private func makeTagKey() -> SymmetricKey? {
        let raw = ShrugCrypto.random(32)
        var file = TagFile(key: raw.hex)
        if chip.isAvailable, let sealed = try? chip.seal(raw) { file = TagFile(chip: sealed) }
        do {
            try JSONFile.save(file, to: paths.touchIDTagsFile)
        } catch {
            log("saving the names of the groups' Touch ID copies failed: \(error)")
            return nil
        }
        return SymmetricKey(data: raw)
    }

    /// A group's Touch ID copy, or nil if nothing names the copies yet.
    func groupTouch(_ name: String, create: Bool = false) -> TouchIDKeyStore? {
        groupTag(name, create: create).map(touchID.copy)
    }

    /// Makes the copy of a group's key that a fingerprint opens. It carries Shrug's own keys
    /// too, so one fingerprint unlocks Shrug and the group together when both are locked.
    /// Only where Touch ID works: where Shrug's own copy was made.
    func enroll(group name: String, key: SymmetricKey) {
        guard touchID.isEnrolled, let own = ownKeys(), let touch = groupTouch(name, create: true) else { return }
        do {
            try touch.enroll(secret: own.master.rawData + own.local.rawData + key.rawData)
        } catch {
            log("Touch ID enroll for a group: \(error)")
        }
    }

    /// After an unlock by password: every group that lacks a Touch ID copy gets one, and
    /// copies of groups that are gone go. No group is unlocked by this, and no key kept.
    func enrollGroups(password: String, cache: KEKCache) {
        guard touchID.isEnrolled, let groups = stateCopy()?.groups, !groups.isEmpty else { return }
        var tags: Set<String> = []
        for group in groups {
            guard let tag = groupTag(group.record.name, create: true) else { continue }
            tags.insert(tag)
            if touchID.copy(tag).isEnrolled { continue }
            guard let key = try? groupKey(group, password: password, cache: cache) else {
                log("a group's key didn't open with the Shrug password")
                continue
            }
            enroll(group: group.record.name, key: key)
        }
        touchID.removeCopies(except: tags)
    }

    /// A group's key, from its record and the Shrug password.
    private func groupKey(_ group: KnownGroup, password: String, cache: KEKCache? = nil) throws -> SymmetricKey {
        let key = try group.record.keyring.open(password: password, cache: cache)
        guard GroupKeys.check(key) == group.record.check else {
            throw ShrugError("The key of the group '\(group.record.name)' is damaged in the storage")
        }
        return key
    }

    // MARK: - Unlocking and locking

    /// Unlocks a group that Shrug knows, with its key. Shrug must be unlocked. `stamp` is
    /// `access.locks` from when the unlock was received: the group stays locked if the owner has
    /// locked anything since.
    func openGroup(_ name: String, key: SymmetricKey, stamp: Int) throws {
        _ = try requireGroup(name)
        guard let report = store?.openGroup(name, key: key) else { throw ShrugError("Shrug is locked") }
        if report.changed {
            log("found content of a group whose names were lost: \(report.restored) restored, "
                + "\(report.recoveredSynced + report.recoveredLocal) under made-up names")
            let folders = [report.syncedFolder, report.localFolder].compactMap { $0 }
                .map { paths.contract(paths.mount) + "/" + GroupPath.shown($0) }
            notify("This Mac's list of files had lost some in \(name), and Shrug found them again when \(name) unlocked."
                + (folders.isEmpty ? "" : " Those whose names couldn't be found are kept under made-up names in "
                    + folders.joined(separator: " and ") + "."))
        }
        // Looked at last: a lock that comes after this finds the group open, and closes it.
        guard access.locks == stamp else {
            closeGroup(name)
            throw LockedMeanwhile(what: name)
        }
        event("Unlocked \(name)", log: "unlocked a group")
        // What waited for it can upload now.
        passSoon()
    }

    /// One fingerprint: the group, and Shrug too if it is locked. PasswordNeeded when only the
    /// Shrug password can unlock the group now: no copy a fingerprint may open (the group came
    /// from another Mac, or the Mac restarted), or you chose the password. `isOver` as for
    /// `groupKeyWithTouchID`.
    func unlockGroupWithTouchID(_ name: String, reason: String, timeout: TimeInterval = 60,
                                isOver: () -> Bool = { false }) throws {
        let (key, stamp) = try groupKeyWithTouchID(name, reason: reason, timeout: timeout, isOver: isOver)
        try openGroup(name, key: key, stamp: stamp)
    }

    /// A group's key from its Touch ID copy: one fingerprint, which unlocks Shrug too if it is
    /// locked. The group stays locked. `stamp` is `access.locks` when the finger was accepted.
    /// PasswordNeeded as for `unlockGroupWithTouchID`.
    ///
    /// `context` holds a fingerprint already given: then nothing is shown. `isOver` closes the
    /// prompt, and a fingerprint that comes after it opens nothing.
    func groupKeyWithTouchID(_ name: String, reason: String, timeout: TimeInterval = 60, context: LAContext? = nil,
                             isOver: () -> Bool = { false }) throws -> (key: SymmetricKey, stamp: Int) {
        guard let touch = groupTouch(name), touch.isEnrolled else { throw PasswordNeeded(group: name) }
        var secret = Data()
        defer { Wipe.data(&secret) }
        do {
            secret = try context.map(touch.unlock(authenticated:))
                ?? touch.unlock(reason: reason, timeout: timeout, isOver: isOver)
        } catch TouchIDError.invalidated {
            touch.remove()
            log("a group's Touch ID copy no longer opens (fingerprints changed?): the password makes a new one")
            throw PasswordNeeded(group: name)
        } catch TouchIDError.usePassword {
            throw PasswordNeeded(group: name)
        }
        // Received once the finger is accepted, as for Shrug itself (see `opened`).
        let stamp = access.locks
        let received = currentGeneration
        // Asked after those are read: a lock from here on is seen by them.
        if isOver() { throw TouchIDError.cancelled }
        guard secret.count == 96 else {
            touch.remove()
            throw PasswordNeeded(group: name)
        }
        let part = { SymmetricKey(data: secret.dropFirst(32 * $0).prefix(32)) }
        if !isUnlocked { try opened(part(0), part(1), received: received) }
        let known: KnownGroup
        do {
            known = try requireGroup(name)
        } catch {
            // No such group any more: its copy has nothing left to open.
            if isUnlocked { touch.remove() }
            throw error
        }
        let key = part(2)
        // The copy is from an earlier group of the name.
        guard GroupKeys.check(key) == known.record.check else {
            touch.remove()
            throw PasswordNeeded(group: name)
        }
        return (key, stamp)
    }

    /// The same from the Shrug password. The next one takes a fingerprint.
    func groupKey(_ name: String, password: String, isOver: () -> Bool = { false }) throws -> (key: SymmetricKey, stamp: Int) {
        let stamp = access.locks
        let received = currentGeneration
        if isOver() { throw TouchIDError.cancelled }
        try unlock(password: password, received: received)
        let key = try groupKey(try requireGroup(name), password: password)
        enroll(group: name, key: key)
        return (key, stamp)
    }

    /// `shrug unlock <group>`, and the menu: a fingerprint, or the Shrug password when one is
    /// given. Unlocks Shrug too if it is locked. PasswordNeeded when only the password will do.
    /// `requester` as for `unlock`.
    public func unlockGroup(_ name: String, password: String?, for requester: Requester? = nil) throws {
        guard paths.isSetUp else { throw ShrugError("Not set up yet: run ./setup") }
        if let password {
            let (key, stamp) = try groupKey(name, password: password)
            return try openGroup(name, key: key, stamp: stamp)
        }
        try requireGroupUnlocked(name, "unlock \(name)", for: requester)
    }

    /// For commands that need a group unlocked: at once when it is, otherwise one Touch ID
    /// prompt, which unlocks Shrug too if that is locked.
    func requireGroupUnlocked(_ name: String, _ reason: String, for requester: Requester?) throws {
        if isGroupOpen(name) { return }
        promptLock.lock()
        defer { promptLock.unlock() }
        if isGroupOpen(name) { return }
        // While Shrug is locked only unlocking can tell whether there is such a group.
        if isUnlocked { _ = try requireGroup(name) }
        do {
            try asking.unlock(.group(name), name, for: requester) { asRequested, isOver in
                try unlockGroupWithTouchID(name, reason: reason + asRequested, isOver: isOver)
            }
        } catch let e as PasswordNeeded {
            throw e
        } catch let e as Refused {
            throw e
        } catch let e as ShrugError {
            throw e
        } catch {
            throw ShrugError("\(name) stayed locked: \(error)")
        }
    }

    /// Locks one group: its keys leave memory, and what the system kept of its files goes on
    /// the next open. Files opened by themselves lock with it. Changes to its files that hadn't
    /// uploaded yet wait for the next unlock.
    public func lockGroup(_ name: String) throws -> String {
        // First, also when there is nothing to lock: an unlock received before this must not win.
        let hadOpenFiles = access.lock(group: name)
        guard let store = store else { return "Shrug is locked, and every group with it" }
        _ = try requireGroup(name)
        guard store.isOpen(name) || hadOpenFiles else { return "\(name) is already locked" }
        closeGroup(name)
        event("Locked \(name)", log: "locked a group")
        return "Locked \(name)"
    }

    private func closeGroup(_ name: String) {
        store?.closeGroup(name)
        replicator.forget()
        dropCachedContents()
    }

    // MARK: - One file

    /// `shrug unlock <file>`: opens one file of a locked group to every program, to read, until it
    /// is locked again. Its group stays locked. Takes a fingerprint, or the Shrug password when one
    /// is given, and unlocks Shrug too if it is locked. PasswordNeeded when only the password will do.
    /// `requester` as for `unlock`.
    public func unlockFile(_ shownPath: String, password: String?, for requester: Requester? = nil) throws -> String {
        guard paths.isSetUp else { throw ShrugError("Not set up yet: run ./setup") }
        let path = GroupPath.stored(shownPath)
        guard let group = GroupPath.group(of: path) else {
            try unlock(password: password, for: requester)
            try requireFile(path)
            return "\(name(path)) is in the default group, which opens with Shrug"
        }
        if let password {
            let stamp = access.locks
            try unlock(password: password)
            if let said = try alreadyOpen(path, in: group) { return said }
            let key = try groupKey(try requireGroup(group), password: password)
            enroll(group: group, key: key)
            return try openFile(path, group: key, stamp: stamp)
        }
        promptLock.lock()
        defer { promptLock.unlock() }
        // While Shrug is locked only unlocking can tell whether there is such a file.
        let shrugToo = !isUnlocked
        if !shrugToo, let said = try alreadyOpen(path, in: group) { return said }
        let shown = Engine.shown(paths.contract(paths.mount) + "/" + GroupPath.shown(path))
        do {
            let (key, stamp) = try asking.unlock(.file(path), shown, for: requester) { asRequested, isOver in
                try groupKeyWithTouchID(group, reason: (shrugToo ? "unlock Shrug and " : "")
                    + "unlock \(shown) for every program" + asRequested, isOver: isOver)
            }
            if let said = try alreadyOpen(path, in: group) { return said }
            return try openFile(path, group: key, stamp: stamp)
        } catch let e as TouchIDError {
            throw ShrugError("\(name(path)) stayed locked: \(e)")
        }
    }

    /// `shrug lock <file>`: takes back every way it was opened by itself. In an unlocked group the
    /// whole group locks, since its key opens the file too.
    public func lockFile(_ shownPath: String) throws -> String {
        let path = GroupPath.stored(shownPath)
        // First, as in `lockGroup`.
        let wasOpen = access.lock(path: path)
        guard let store = store else { return "Shrug is locked, and every file with it" }
        try requireFile(path)
        guard let group = GroupPath.group(of: path) else {
            throw ShrugError("\(name(path)) is in the default group, which locks with Shrug: 'shrug lock' locks everything")
        }
        if store.isOpen(group) {
            _ = try lockGroup(group)
            return "Locked \(group): a single file can't be locked while its whole group is unlocked"
        }
        guard wasOpen else { return "\(name(path)) is already locked" }
        event("Locked \(name(path))", log: "locked a file")
        return "Locked \(name(path))"
    }

    /// Ends one entry of what is open by itself, chosen in the menu (see `OpenInfo.id`).
    public func endAccess(_ id: Int) {
        if let path = access.revoke(id) { event("Locked \(name(path))", log: "locked a file") }
    }

    /// A path as `shrug` takes it, safe to print, and whole so that it can be copied.
    private func name(_ path: String) -> String { Engine.shown(GroupPath.shown(path), limit: .max) }

    /// Throws unless there is such a file, in words.
    func requireFile(_ path: String) throws {
        guard let store = store else { throw ShrugError("Shrug is locked") }
        if store.entry(path)?.kind == .file { return }
        guard store.isDirectory(path) else {
            throw ShrugError("There is no file at \(paths.contract(paths.mount))/\(name(path))")
        }
        throw ShrugError("\(name(path)) is a folder. Give the path of a file, or unlock the whole group: shrug unlock "
            + (GroupPath.group(of: path) ?? GroupPath.defaultName))
    }

    /// What to say of a file that every program can read already. Nil: it's locked.
    private func alreadyOpen(_ path: String, in group: String) throws -> String? {
        try requireFile(path)
        if isGroupOpen(group) { return "\(group) is unlocked, and \(name(path)) with it" }
        return access.isUnlocked(path) ? "\(name(path)) is already unlocked for every program" : nil
    }

    private func openFile(_ path: String, group key: SymmetricKey, stamp: Int) throws -> String {
        try access.add(.everyone, path, key: fileKey(path, group: key), signOnly: false, until: nil, stamp: stamp)
        event("Unlocked \(name(path)) for every program", log: "unlocked a file")
        return "Unlocked \(name(path)) for every program. 'shrug lock \(name(path))' locks it again, and so does locking Shrug."
    }

    /// See `Access.derive`.
    func fileKey(_ path: String, group key: SymmetricKey) throws -> FileKey? {
        do {
            return try access.derive(path, group: key)
        } catch StorageError.offline {
            throw ShrugError("Can't reach the storage, and \(name(path)) isn't on this Mac")
        }
    }

    // MARK: - Making, deleting, listing

    static let groupNameRules = "A group's name is up to 32 letters, digits, - or _, starts with a letter or digit, "
        + "and isn't default, local, synced or remote."

    /// Makes a group, here and for every Mac, and leaves it unlocked. Takes the Shrug password,
    /// which wraps the new key (PasswordNeeded without it), and the storage, where a group's
    /// record is only ever written over nothing or over a deleted group's: two Macs can't make
    /// a group of the same name with different keys.
    public func createGroup(_ name: String, password: String?) throws -> String {
        guard paths.isSetUp else { throw ShrugError("Not set up yet: run ./setup") }
        guard GroupPath.isValidName(name) else { throw ShrugError("'\(name)' can't be a group. " + Engine.groupNameRules) }
        // Said before the password is asked for, where this Mac already knows.
        let taken = ShrugError("There is already a group called '\(name)'")
        guard knownGroup(name) == nil else { throw taken }
        guard let password else { throw PasswordNeeded() }
        let cache = KEKCache()
        let rings = try readKeys(password: password, cache: cache)
        try unlock(password: password)
        replicator.pass(wait: true)
        guard let s = session() else { throw ShrugError("Shrug is locked") }
        guard knownGroup(name) == nil else { throw taken }
        let key = SymmetricKey(size: .bits256)
        let kek = cache.derive(password, salt: rings.vault.saltData, iterations: rings.vault.iterations)
        let record = GroupRecord(
            name: name, createdAt: clock.nowMs,
            keyring: try Keyring.wrap(key, salt: rings.vault.saltData, iterations: rings.vault.iterations, kek: kek),
            check: GroupKeys.check(key))
        let object = s.keys.groupKey(name)
        let version: String
        do {
            // Only the record of a deleted group is replaced. Any other is a group this Mac
            // hasn't taken (another Mac made it just now, or the pass above didn't get that
            // far): replacing it would lose that group's key, and every file in it.
            let old = try s.storage.list(prefix: object).first { $0.key == object }
            if let old {
                let data = try s.storage.get(object, version: old.version)
                guard let there = try? s.keys.openMeta(GroupRecord.self, data, key: object), there.deletedAt != nil else {
                    passSoon()
                    throw ShrugError("The storage already has a group called '\(name)', which this Mac hasn't taken yet "
                        + "(or can't read). 'shrug group' lists it once it has; otherwise pick another name.")
                }
            }
            version = try s.storage.put(object, data: s.keys.sealMeta(record, key: object), replacing: old?.version)
        } catch StorageError.offline {
            throw ShrugError("Making a group needs the storage, and this Mac can't reach it now")
        } catch StorageError.conflict {
            passSoon()
            throw ShrugError("Another Mac changed the group '\(name)' just now. Try again in a moment.")
        }
        setKnownGroups((stateCopy()?.groups ?? []) + [KnownGroup(record: record, version: version)])
        enroll(group: name, key: key)
        try openGroup(name, key: key, stamp: access.locks)
        log("made a group")
        return "Made the group '\(name)', unlocked. Its folder is \(paths.contract(paths.mount))/\(name)."
    }

    /// Deletes a group that has nothing left in it, for every Mac.
    public func deleteGroup(_ name: String, for requester: Requester? = nil) throws -> String {
        try requireUnlocked("unlock Shrug to delete a group", for: requester)
        _ = try requireGroup(name)
        replicator.pass(wait: true)
        guard let s = session() else { throw ShrugError("Shrug is locked") }
        // Deleted on another Mac already, and that pass found nothing left of it here.
        guard let known = knownGroup(name) else { return "Deleted the group '\(name)'." }
        guard s.store.tree(name).allSatisfy({ $0.1.unsaved }) else {
            throw ShrugError("\(name) still has files or folders in it. Move or delete them first: "
                + "\(paths.contract(paths.mount))/\(name)")
        }
        var record = known.record
        record.deletedAt = clock.nowMs
        let object = s.keys.groupKey(name)
        do {
            // Already deleted on another Mac, and only kept here for its files: nothing to write.
            if known.deletedVersion == nil {
                _ = try s.storage.put(object, data: s.keys.sealMeta(record, key: object), replacing: known.version)
            }
        } catch StorageError.offline {
            throw ShrugError("Deleting a group needs the storage, and this Mac can't reach it now")
        } catch StorageError.conflict {
            passSoon()
            throw ShrugError("Another Mac changed the group '\(name)' just now. Try again in a moment.")
        }
        setKnownGroups((stateCopy()?.groups ?? []).filter { $0.record.name != name })
        log("deleted a group")
        return "Deleted the group '\(name)'."
    }

    /// `shrug group`: every group and whether it is unlocked.
    public func groupList(for requester: Requester? = nil) throws -> String {
        try requireUnlocked("unlock Shrug to list the groups", for: requester)
        let groups = groupInfos()
        let width = max(GroupPath.defaultName.count, groups.map(\.name.count).max() ?? 0)
        func line(_ name: String, _ state: String) -> String {
            name + String(repeating: " ", count: width - name.count + 2) + state
        }
        var lines = [line(GroupPath.defaultName, "unlocked (opens with Shrug)")]
        for g in groups { lines.append(line(g.name, g.state)) }
        if groups.isEmpty { lines.append("No other groups yet: 'shrug group create <name>' makes one.") }
        return lines.joined(separator: "\n")
    }
}

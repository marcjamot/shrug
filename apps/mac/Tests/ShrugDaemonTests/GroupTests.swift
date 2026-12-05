import CryptoKit
import XCTest
@testable import ShrugCore
@testable import ShrugDaemon
import ShrugNFS

/// Groups: the folders at the top of ~/Shrug. `default` opens with Shrug; every other group
/// has a key of its own and opens when it's used, with a fingerprint.
final class GroupTests: ShrugTestCase {
    let config = "prod/synced/kube/config"

    /// A set-up Mac with Touch ID, the group prod (unlocked) and a file in it.
    func macWithProd(_ name: String = "a", touch: FakeTouchID? = FakeTouchID(), screen: ScreenWatch = ScreenWatch { nil },
                     network: NetworkWatch = NetworkWatch { nil }) throws -> (Mac, FakeTouchID) {
        let a = mac(name, touchID: touch, screen: screen, network: network)
        _ = try a.engine.setup(storage, nil, password: password, deviceName: name, create: try !hasVault())
        _ = try a.engine.createGroup("prod", password: password)
        try a.mkdirs("prod/synced/kube")
        try a.write(config, Data("prod cluster".utf8))
        a.sync()
        return (a, touch ?? FakeTouchID())
    }

    /// A second Mac that joins the vault, with Touch ID.
    func joining(_ name: String = "b") throws -> (Mac, FakeTouchID) {
        let touch = FakeTouchID()
        let b = mac(name, touchID: touch)
        _ = try b.engine.setup(storage, nil, password: password, deviceName: name, create: false)
        return (b, touch)
    }

    /// A Mac that sets the vault up before `macWithProd` joins it as "a": it knows no group yet.
    func joiningLater() throws -> (Mac, FakeTouchID) {
        let touch = FakeTouchID()
        let b = mac("b", touchID: touch)
        _ = try b.engine.setup(storage, nil, password: password, deviceName: "b", create: true)
        b.sync()
        return (b, touch)
    }

    func hasVault() throws -> Bool {
        FileManager.default.fileExists(atPath: bucket.appendingPathComponent(VaultKeys.keyringKey).path)
    }

    func groups(_ m: Mac) -> [GroupInfo] { m.engine.status().groups ?? [] }

    func isRefused<T>(_ result: Result<T, NFSStat>) -> Bool {
        if case .failure(.acces) = result { return true }
        return false
    }

    func home(_ m: Mac) -> String { m.paths.contract(m.paths.mount) }

    // MARK: - Making and listing

    func testAGroupIsAFolderOfItsOwnBesideDefault() throws {
        let (a, _) = try macWithProd()
        XCTAssertEqual(try a.names(""), [VaultFS.neverIndex, "default", "prod"])
        XCTAssertEqual(try a.names("prod"), ["local", "synced", "remote"])
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: true)])
        XCTAssertEqual(try a.names("synced"), [], "nothing of it shows in the default group")

        // Each of its three folders works as in default.
        try a.write("prod/local/only-here", Data("this Mac".utf8))
        try a.write("prod/remote/archive", bytes(70_000))
        a.sync()
        XCTAssertEqual(try a.text("prod/local/only-here"), "this Mac")
        XCTAssertEqual(try a.read("prod/remote/archive"), bytes(70_000))
        XCTAssertNil(a.engine.status().problem)

        let group = try a.lookup("prod")
        XCTAssertTrue(isRefused(a.fs.create(group, "stray", mode: nil, exclusive: true, a.ctx)))
        XCTAssertTrue(isRefused(a.fs.mkdir(group, "stray", mode: nil, a.ctx)))
        XCTAssertTrue(isRefused(a.fs.mkdir(a.fs.rootID, "staging", mode: nil, a.ctx)), "a group isn't made with mkdir")
    }

    func testMakingAGroupTakesAGoodNameAndTheShrugPassword() throws {
        let (a, _) = try macWithProd()
        for bad in ["", "default", "local", "synced", "remote", "a/b", ".hidden", "-x", "has space",
                    String(repeating: "a", count: 33)] {
            XCTAssertThrowsError(try a.engine.createGroup(bad, password: password), bad) {
                XCTAssertTrue("\($0)".contains("can't be a group"), "\($0)")
            }
        }
        XCTAssertThrowsError(try a.engine.createGroup("prod", password: password)) {
            XCTAssertTrue("\($0)".contains("already a group called 'prod'"), "\($0)")
        }
        XCTAssertThrowsError(try a.engine.createGroup("staging", password: nil)) { XCTAssertTrue($0 is PasswordNeeded) }
        XCTAssertThrowsError(try a.engine.createGroup("staging", password: "not the password"))
        XCTAssertEqual(groups(a).map(\.name), ["prod"])
        XCTAssertEqual(try a.engine.createGroup("staging-2_b", password: password),
                       "Made the group 'staging-2_b', unlocked. Its folder is \(home(a))/staging-2_b.")
        XCTAssertEqual(groups(a).map(\.name), ["prod", "staging-2_b"])
        XCTAssertEqual(try a.engine.groupList(), """
        default      unlocked (opens with Shrug)
        prod         unlocked
        staging-2_b  unlocked
        """)
    }

    func testMakingAGroupNeedsTheStorage() throws {
        let (a, _) = try macWithProd()
        try offline {
            XCTAssertThrowsError(try a.engine.createGroup("staging", password: password)) {
                XCTAssertTrue("\($0)".contains("needs the storage"), "\($0)")
            }
        }
        XCTAssertEqual(groups(a).map(\.name), ["prod"])
    }

    /// A group another Mac made, which this Mac hasn't taken yet (here its pass ends early; the
    /// other Mac making it a moment before does the same): making one of the same name would
    /// replace the record that holds the first one's key.
    func testMakingAGroupNeverReplacesOneThisMacHasntTakenYet() throws {
        let (b, _) = try joiningLater()
        let (a, _) = try macWithProd()
        let record = bucket.appendingPathComponent(a.store.keys.groupKey("prod"))
        let before = try Data(contentsOf: record)
        // A vault that looks like a newer Shrug's: b's pass stops before it reads the groups.
        let keyring = bucket.appendingPathComponent(VaultKeys.keyringKey)
        let good = try Data(contentsOf: keyring)
        var newer = try LocalUpgrade.object(good)
        newer["version"] = Migrations.current + 1
        try tamper(keyring, LocalUpgrade.data(newer))
        XCTAssertThrowsError(try b.engine.createGroup("prod", password: password)) {
            XCTAssertTrue("\($0)".contains("already has a group called 'prod'"), "\($0)")
        }
        XCTAssertEqual(groups(b), [], "this Mac still doesn't know it")
        XCTAssertEqual(try Data(contentsOf: record), before, "and its record is as it was")

        try tamper(keyring, good)
        b.engine.lockNow("test") // the newer vault it saw is forgotten with the lock
        try b.engine.unlock(password: password)
        b.sync()
        try b.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(try b.text(config), "prod cluster")
    }

    /// The group's key is its own: nothing an unlocked Shrug holds opens what is in it.
    func testAGroupsFilesDontOpenWithShrugsOwnKeys() throws {
        let (a, _) = try macWithProd()
        try a.write("synced/plain", Data("in default".utf8))
        a.sync()
        let own = object(a, "synced/plain")
        XCTAssertNoThrow(try ObjectFormat.verifiedHeader(of: own, keys: a.store.keys, objectKey: a.store.objectKey("synced/plain")))
        let inGroup = object(a, config)
        let key = a.store.objectKey(config)
        XCTAssertThrowsError(try ObjectFormat.verifiedHeader(of: inGroup, keys: a.store.keys, objectKey: key),
                             "the vault key doesn't open its contents")
        XCTAssertNoThrow(try ObjectFormat.verifiedHeader(of: inGroup, keys: a.store.keys, objectKey: key,
                                                         content: a.store.sharedKey(config)))
        _ = try a.engine.lockGroup("prod")
        XCTAssertNil(a.store.sharedKey(config), "locked, the key is nowhere in Shrug")
        XCTAssertThrowsError(try a.store.contentKey(config, local: false)) { XCTAssertTrue($0 is GroupLocked) }
        XCTAssertNoThrow(try ObjectFormat.verifiedHeader(of: inGroup, keys: a.store.keys, objectKey: key, content: nil),
                         "its name and size can still be checked")
    }

    // MARK: - Locked and unlocked

    func testALockedGroupShowsItsNamesAndAsksBeforeItsContents() throws {
        let (a, touch) = try macWithProd()
        try a.write("synced/plain", Data("in default".utf8))
        XCTAssertEqual(try a.engine.lockGroup("prod"), "Locked prod")
        XCTAssertEqual(try a.engine.lockGroup("prod"), "prod is already locked")
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: false)])

        XCTAssertEqual(try a.names("prod/synced/kube"), ["config"], "names show")
        let id = try a.lookup(config)
        XCTAssertEqual(try a.fs.getattr(id).get().size, 12, "and sizes")
        XCTAssertEqual(try a.text("synced/plain"), "in default")
        XCTAssertEqual(touch.prompts, [], "none of that asks")

        touch.answering { throw TouchIDError.cancelled }
        XCTAssertTrue(isRefused(a.fs.read(id, offset: 0, count: 100, a.ctx)))
        XCTAssertEqual(touch.prompts, ["unlock prod because a program is reading \(home(a))/prod/synced/kube/config"])
        XCTAssertTrue(a.engine.isUnlocked, "Shrug itself stays as it was")
        XCTAssertEqual(try a.text("synced/plain"), "in default")

        time.advance(4)
        touch.answering {}
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(touch.prompts.count, 2)
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: true)])
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(touch.prompts.count, 2, "unlocked, it doesn't ask again")
    }

    func testNothingChangesInALockedGroup() throws {
        let (a, touch) = try macWithProd()
        try a.write("synced/plain", Data("in default".utf8))
        _ = try a.engine.lockGroup("prod")
        touch.answering { throw TouchIDError.cancelled }
        let id = try a.lookup(config)
        let dir = try a.lookup("prod/synced/kube")
        let top = try a.lookup("prod/synced")
        let own = try a.lookup("synced")
        var shorter = NFSSetAttrs()
        shorter.size = 0
        XCTAssertTrue(isRefused(a.fs.write(id, offset: 0, data: Data("x".utf8), a.ctx)))
        XCTAssertTrue(isRefused(a.fs.setattr(id, shorter, a.ctx)))
        XCTAssertTrue(isRefused(a.fs.create(dir, "new", mode: nil, exclusive: true, a.ctx)))
        XCTAssertTrue(isRefused(a.fs.mkdir(top, "new", mode: nil, a.ctx)))
        XCTAssertTrue(isRefused(a.fs.remove(dir, "config", a.ctx)))
        XCTAssertTrue(isRefused(a.fs.rmdir(top, "kube", a.ctx)))
        XCTAssertTrue(isRefused(a.fs.rename(dir, "config", dir, "other", a.ctx)))
        XCTAssertTrue(isRefused(a.fs.rename(dir, "config", own, "config", a.ctx)), "nothing moves out")
        XCTAssertTrue(isRefused(a.fs.rename(own, "plain", dir, "plain", a.ctx)), "and nothing moves in")
        XCTAssertEqual(touch.prompts.count, 1, "one refusal answers them all for a moment")

        time.advance(4)
        touch.answering {}
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(try a.names("prod/synced"), ["kube"])
        XCTAssertEqual(try a.names("prod/synced/kube"), ["config"])
        XCTAssertEqual(try a.text("synced/plain"), "in default")
    }

    func testAChangeAsksToUnlockItsGroup() throws {
        let (a, touch) = try macWithProd()
        _ = try a.engine.lockGroup("prod")
        try a.write("prod/synced/kube/new", Data("made after a fingerprint".utf8))
        XCTAssertEqual(touch.prompts, ["unlock prod because a program is saving in \(home(a))/prod/synced/kube"])
        XCTAssertEqual(try a.text("prod/synced/kube/new"), "made after a fingerprint")
    }

    func testOneFingerprintUnlocksShrugAndTheGroupTogether() throws {
        let (a, touch) = try macWithProd()
        a.engine.lockNow("test")
        XCTAssertEqual(touch.enrolledCopies, 1, "the group has a Touch ID copy of its own")
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(touch.prompts, ["unlock prod because a program is opening \(home(a))/prod/synced/kube"])
        XCTAssertTrue(a.engine.isUnlocked)
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: true)])
    }

    func testLockingShrugLocksEveryGroupAndUnlockingOpensOnlyDefault() throws {
        let (a, touch) = try macWithProd()
        try a.write("synced/plain", Data("in default".utf8))
        a.engine.lockNow("test")
        XCTAssertNil(a.engine.status().groups, "locked, status names no group")
        XCTAssertEqual(try a.names(""), [VaultFS.neverIndex, "default"], "and neither does the folder")

        XCTAssertEqual(try a.text("synced/plain"), "in default")
        XCTAssertEqual(touch.prompts.count, 1)
        XCTAssertTrue(a.engine.isUnlocked)
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: false)], "a fingerprint for default opens default")
        XCTAssertEqual(try a.names(""), [VaultFS.neverIndex, "default", "prod"])

        try a.engine.unlockGroup("prod", password: nil)
        XCTAssertEqual(touch.prompts.last, "unlock prod")
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: true)])
        try a.engine.unlockGroup("prod", password: nil)
        XCTAssertEqual(touch.prompts.count, 2, "already unlocked: nothing to ask")

        XCTAssertThrowsError(try a.engine.unlockGroup("nope", password: nil)) {
            XCTAssertTrue("\($0)".contains("no group called 'nope'"), "\($0)")
        }
        XCTAssertThrowsError(try a.engine.lockGroup("nope"))
    }

    func testUnlockingAGroupWhileShrugIsLockedUnlocksBoth() throws {
        let (a, touch) = try macWithProd()
        a.engine.lockNow("test")
        try a.engine.unlockGroup("prod", password: nil)
        XCTAssertEqual(touch.prompts, ["unlock prod"])
        XCTAssertTrue(a.engine.isUnlocked)
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: true)])
        XCTAssertEqual(try a.text(config), "prod cluster")
    }

    func testGroupsFollowTheScreenLikeDefault() throws {
        let screen = FakeScreen()
        let network = FakeNetwork(TrustedNetworkTests.home)
        let (a, touch) = try macWithProd(screen: screen.watch, network: network.watch)
        _ = try a.engine.trust(name: "home", password: password)
        a.engine.checkScreen()

        // On a trusted network a locked screen locks nothing, a group no more than default.
        screen.show(ScreenLockTests.locked)
        a.engine.checkScreen()
        a.engine.checkNetwork()
        XCTAssertTrue(a.engine.isUnlocked)
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: true)])
        XCTAssertEqual(try a.text(config), "prod cluster")

        // A group that is locked stays locked behind the screen: nobody is there to ask.
        _ = try a.engine.lockGroup("prod")
        XCTAssertTrue(isRefused(a.fs.read(try a.lookup(config), offset: 0, count: 100, a.ctx)))
        XCTAssertEqual(touch.prompts, [])

        // Anywhere else, the screen locking locks Shrug and every group with it.
        screen.show(ScreenLockTests.open)
        a.engine.checkScreen()
        try a.engine.unlockGroup("prod", password: nil)
        network.join(TrustedNetworkTests.cafe)
        a.engine.checkNetwork()
        screen.show(ScreenLockTests.locked)
        a.engine.checkScreen()
        XCTAssertFalse(a.engine.isUnlocked)
        screen.show(ScreenLockTests.open)
        a.engine.checkScreen()
        try a.engine.unlock(password: nil)
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: false)])
    }

    func testAGroupLocksAgainAfterARestartOfShrug() throws {
        let (a, touch) = try macWithProd()
        a.engine.lockNow("test")
        let again = Mac(root, "a", clock: time, touchID: touch, chip: a.chip)
        try again.engine.unlock(password: nil)
        XCTAssertEqual(groups(again), [GroupInfo(name: "prod", unlocked: false)], "the group is remembered, locked")
        XCTAssertEqual(try again.text(config), "prod cluster")
        XCTAssertEqual(touch.prompts.count, 2, "one fingerprint for Shrug, one for the group")
    }

    // MARK: - Without a fingerprint

    func testWithoutTouchIDAGroupTakesTheShrugPassword() throws {
        let (a, _) = try macWithProd(touch: nil)
        _ = try a.engine.lockGroup("prod")
        XCTAssertThrowsError(try a.engine.unlockGroup("prod", password: nil)) {
            XCTAssertEqual(($0 as? PasswordNeeded)?.group, "prod")
        }
        let r = a.engine.handle(IPCRequest("unlock", ["group": "prod"]))
        XCTAssertEqual(r.code, "password-needed")
        XCTAssertEqual(r.list, ["prod"], "the command line unlocks that group with the password it asks for")
        XCTAssertThrowsError(try a.engine.unlockGroup("prod", password: "not the password"))
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: false)])

        // A program opening a file: the menu bar app asks for the password, for that group.
        var asked: [String] = []
        a.engine.askPassword = { [password] why, group, done in
            asked.append("\(group ?? "-"): \(why)")
            DispatchQueue.global().async {
                try? a.engine.unlockGroup(group ?? "", password: password)
                done()
            }
        }
        XCTAssertEqual(try a.text(config), "prod cluster")
        XCTAssertEqual(asked, ["prod: a program is reading \(home(a))/prod/synced/kube/config"])

        _ = try a.engine.lockGroup("prod")
        try a.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: true)])
    }

    func testChoosingThePasswordAtTheFingerprintPromptAsksForIt() throws {
        let (a, touch) = try macWithProd()
        _ = try a.engine.lockGroup("prod")
        touch.answering { throw TouchIDError.usePassword("you chose the Shrug password") }
        XCTAssertThrowsError(try a.engine.unlockGroup("prod", password: nil)) {
            XCTAssertEqual(($0 as? PasswordNeeded)?.group, "prod")
        }
        XCTAssertEqual(touch.enrolledCopies, 1, "the copy still works next time")
        try a.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(try a.text(config), "prod cluster")
    }

    func testChangedFingerprintsNeedThePasswordOnceForAGroup() throws {
        let (a, touch) = try macWithProd()
        _ = try a.engine.lockGroup("prod")
        touch.answering { throw TouchIDError.invalidated }
        XCTAssertThrowsError(try a.engine.unlockGroup("prod", password: nil)) { XCTAssertTrue($0 is PasswordNeeded) }
        XCTAssertEqual(touch.enrolledCopies, 0, "the copy that can't open is removed")
        touch.answering {}
        try a.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(touch.enrolledCopies, 1, "the password made a new one")
        _ = try a.engine.lockGroup("prod")
        try a.engine.unlockGroup("prod", password: nil)
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: true)])
    }

    /// After the Mac restarts the password unlocks Shrug once, and that is all it's asked for:
    /// the groups have their fingerprint copies again.
    func testAfterTheMacRestartsOnePasswordUnlockBringsTheGroupsFingerprintBack() throws {
        let (a, touch) = try macWithProd()
        a.engine.lockNow("test")
        touch.restartMac()
        let again = Mac(root, "a", clock: time, touchID: touch, chip: a.chip)
        XCTAssertEqual(touch.enrolledCopies, 0)
        try again.engine.unlock(password: password)
        XCTAssertEqual(groups(again), [GroupInfo(name: "prod", unlocked: false)], "the password unlocked Shrug, not the group")
        XCTAssertEqual(touch.enrolledCopies, 1)
        XCTAssertEqual(try again.text(config), "prod cluster")
        XCTAssertEqual(touch.prompts, ["unlock prod because a program is reading \(home(again))/prod/synced/kube/config"])
    }

    // MARK: - Moving between groups

    func testMovingAFileToAnotherGroupSealsItAgainAndItsLinkFollows() throws {
        let (a, _) = try macWithProd()
        _ = try a.engine.use("work")
        let link = a.home(".npmrc")
        try a.putHome(".npmrc", "token")
        _ = try a.engine.add(path: link.path, target: nil, cls: nil)
        a.sync()
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: link.path),
                       a.paths.mount.appendingPathComponent("default/synced/npmrc").path)

        try a.rename("synced/npmrc", "prod/synced/npmrc")
        a.engine.reconcile()
        XCTAssertEqual(try a.text("prod/synced/npmrc"), "token")
        XCTAssertEqual(try a.names("synced"), [])
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: link.path),
                       a.paths.mount.appendingPathComponent("prod/synced/npmrc").path, "the link follows")
        XCTAssertEqual(a.engine.status().links.map(\.target), ["prod/synced/npmrc"])
        XCTAssertEqual(a.engine.status().links.map(\.state), ["ok"])
        a.sync()
        XCTAssertNil(a.engine.status().problem)
        let key = a.store.objectKey("prod/synced/npmrc")
        XCTAssertThrowsError(try ObjectFormat.verifiedHeader(of: object(a, "prod/synced/npmrc"), keys: a.store.keys, objectKey: key),
                             "what went up is sealed with the group's key")

        // And back, a folder at a time.
        try a.rename("prod/synced/kube", "synced/kube")
        XCTAssertEqual(try a.text("synced/kube/config"), "prod cluster")
        _ = try a.engine.lockGroup("prod")
        XCTAssertEqual(try a.text("synced/kube/config"), "prod cluster", "in default now, it opens with Shrug")
        a.sync()
        XCTAssertNoThrow(try ObjectFormat.verifiedHeader(of: object(a, "synced/kube/config"), keys: a.store.keys,
                                                         objectKey: a.store.objectKey("synced/kube/config")))
    }

    func testAMoveBetweenGroupsReachesAnotherMac() throws {
        let (a, _) = try macWithProd()
        try a.write("synced/token", Data("moves".utf8))
        a.sync()
        let (b, _) = try joining()
        b.sync()
        try b.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(try b.text("synced/token"), "moves")

        try a.rename("synced/token", "prod/synced/token")
        try a.rename(config, "synced/config")
        a.sync()
        b.sync()
        XCTAssertNil(b.engine.status().problem)
        XCTAssertEqual(try b.names("synced"), ["config"])
        XCTAssertEqual(try b.names("prod/synced"), ["kube", "token"])
        XCTAssertEqual(try b.text("prod/synced/token"), "moves")
        XCTAssertEqual(try b.text("synced/config"), "prod cluster")
    }

    func testAFileThatLastsUntilLockMovesBetweenGroupsToo() throws {
        let (a, _) = try macWithProd()
        _ = try a.engine.createGroup("staging", password: password)
        try a.write("prod/synced/.env.swp", Data("scratch".utf8))
        try a.rename("prod/synced/.env.swp", "staging/synced/.env.swp")
        _ = try a.engine.lockGroup("prod")
        XCTAssertEqual(try a.text("staging/synced/.env.swp"), "scratch", "it opens with the group it is in now")
    }

    // MARK: - Other Macs

    func testAGroupReachesAnotherMacLocked() throws {
        let (a, _) = try macWithProd()
        a.sync()
        let (b, touch) = try joining()
        b.sync()
        XCTAssertNil(b.engine.status().problem)
        XCTAssertEqual(try b.names(""), [VaultFS.neverIndex, "default", "prod"])
        XCTAssertEqual(groups(b), [GroupInfo(name: "prod", unlocked: false)])
        XCTAssertEqual(try b.names("prod/synced/kube"), ["config"], "its names came down")
        XCTAssertEqual(touch.enrolledCopies, 0, "this Mac never had the group's key")

        // So the first unlock here takes the Shrug password, once.
        XCTAssertThrowsError(try b.engine.unlockGroup("prod", password: nil)) {
            XCTAssertEqual(($0 as? PasswordNeeded)?.group, "prod")
        }
        try b.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(try b.text(config), "prod cluster", "and its contents were already here")
        XCTAssertEqual(touch.enrolledCopies, 1)
        _ = try b.engine.lockGroup("prod")
        XCTAssertEqual(try b.text(config), "prod cluster")
        XCTAssertEqual(touch.prompts, ["unlock prod because a program is reading \(home(b))/prod/synced/kube/config"])
    }

    func testUnlockingShrugWithThePasswordReadiesEveryGroupForAFingerprint() throws {
        let (a, _) = try macWithProd()
        a.sync()
        let (b, touch) = try joining()
        b.sync()
        b.engine.lockNow("test")
        try b.engine.unlock(password: password)
        XCTAssertEqual(touch.enrolledCopies, 1)
        XCTAssertEqual(groups(b), [GroupInfo(name: "prod", unlocked: false)], "readied, not unlocked")
        XCTAssertEqual(try b.text(config), "prod cluster")
        XCTAssertEqual(touch.prompts.count, 1)
    }

    func testEditsInAGroupSyncBothWays() throws {
        let (a, _) = try macWithProd()
        a.sync()
        let (b, _) = try joining()
        b.sync()
        try b.engine.unlockGroup("prod", password: password)
        try b.write(config, Data("edited on b".utf8))
        try b.write("prod/remote/dump", bytes(200_000, seed: 3))
        b.sync()
        a.sync()
        XCTAssertEqual(try a.text(config), "edited on b")
        XCTAssertEqual(try a.read("prod/remote/dump"), bytes(200_000, seed: 3), "a remote file downloads when read")
        try a.remove(config)
        a.sync()
        b.sync()
        XCTAssertEqual(try b.names("prod/synced/kube"), [])
        XCTAssertNil(a.engine.status().problem)
        XCTAssertNil(b.engine.status().problem)
    }

    func testAChangeInALockedGroupWaitsForItToUnlock() throws {
        let (a, _) = try macWithProd()
        a.sync()
        let (b, _) = try joining()
        b.sync()
        try b.engine.unlockGroup("prod", password: password)

        try a.write(config, Data("version 2".utf8))
        try a.write("synced/plain", Data("in default".utf8))
        _ = try a.engine.lockGroup("prod")
        a.settle()
        a.sync()
        XCTAssertNil(a.engine.status().problem, "waiting isn't a problem")
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: false, waiting: 1)])
        XCTAssertEqual(groups(a).first?.state, "locked (1 change waits to upload until it unlocks)")
        b.sync()
        XCTAssertEqual(try b.text(config), "prod cluster")
        XCTAssertEqual(try b.text("synced/plain"), "in default", "the rest syncs meanwhile")

        try a.engine.unlockGroup("prod", password: nil)
        a.sync()
        XCTAssertEqual(groups(a), [GroupInfo(name: "prod", unlocked: true)])
        b.sync()
        XCTAssertEqual(try b.text(config), "version 2")
    }

    func testALockedGroupStillTakesWhatOtherMacsChange() throws {
        let (a, _) = try macWithProd()
        a.sync()
        let (b, touch) = try joining()
        b.sync()
        try b.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(try b.text(config), "prod cluster")
        _ = try b.engine.lockGroup("prod")

        try a.write(config, Data("version 2, longer".utf8))
        try a.write("prod/synced/kube/new", Data("made on a".utf8))
        try a.write("prod/synced/old", Data("x".utf8))
        a.sync()
        b.sync()
        try a.remove("prod/synced/old")
        a.sync()
        b.sync()
        XCTAssertNil(b.engine.status().problem)
        XCTAssertEqual(touch.prompts, [], "syncing never asks")
        XCTAssertEqual(try b.names("prod/synced"), ["kube"])
        XCTAssertEqual(try b.names("prod/synced/kube"), ["config", "new"])
        XCTAssertEqual(try b.fs.getattr(try b.lookup(config)).get().size, 17)
        XCTAssertEqual(try b.text(config), "version 2, longer")
        XCTAssertEqual(try b.text("prod/synced/kube/new"), "made on a")
        XCTAssertEqual(touch.prompts.count, 1)
    }

    /// A locked group's download is checked as far as it can be without the group's key, and
    /// the rest when the file is read.
    func testDamageInALockedGroupsDownloadIsCaught() throws {
        let (a, _) = try macWithProd()
        a.sync()
        let (b, _) = try joining()
        b.sync()

        // The header, or a size that doesn't fit it: never used.
        try a.write(config, Data("version 2".utf8))
        a.sync()
        let url = object(a, config)
        let good = try Data(contentsOf: url)
        var bad = good
        bad[20] ^= 0xFF
        try tamper(url, bad)
        b.sync()
        try tamper(url, good + Data(count: 100))
        b.sync()
        XCTAssertEqual(try b.fs.getattr(try b.lookup(config)).get().size, 12, "this Mac keeps what it had")

        // The contents: caught when the group unlocks and the file is read. Nothing wrong is ever shown.
        bad = good
        bad[bad.count - 5] ^= 0xFF
        try tamper(url, bad)
        b.sync()
        try b.engine.unlockGroup("prod", password: password)
        guard case .failure(.io) = b.fs.read(try b.lookup(config), offset: 0, count: 100, b.ctx) else {
            return XCTFail("damaged content doesn't read")
        }
        try a.write(config, Data("version 3".utf8))
        a.sync()
        b.sync()
        XCTAssertEqual(try b.text(config), "version 3", "the next good version replaces it")
    }

    // MARK: - Deleting

    func testAGroupWithNothingInItCanBeDeleted() throws {
        let (a, touchA) = try macWithProd()
        a.sync()
        let (b, touchB) = try joining()
        b.sync()
        try b.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(touchB.enrolledCopies, 1)

        XCTAssertThrowsError(try a.engine.deleteGroup("prod")) {
            XCTAssertEqual("\($0)", "prod still has files or folders in it. Move or delete them first: \(home(a))/prod")
        }
        XCTAssertThrowsError(try a.engine.deleteGroup("nope"))
        try a.remove(config)
        try a.fs.rmdir(try a.lookup("prod/synced"), "kube", a.ctx).get()
        XCTAssertEqual(try a.engine.deleteGroup("prod"), "Deleted the group 'prod'.")
        XCTAssertEqual(try a.names(""), [VaultFS.neverIndex, "default"])
        XCTAssertEqual(groups(a), [])
        XCTAssertEqual(touchA.enrolledCopies, 0, "its Touch ID copy went with it")
        guard case .failure(.noent) = a.fs.lookup(a.fs.rootID, "prod") else { return XCTFail("the folder is gone") }

        b.sync()
        XCTAssertNil(b.engine.status().problem)
        XCTAssertEqual(try b.names(""), [VaultFS.neverIndex, "default"])
        XCTAssertEqual(touchB.enrolledCopies, 0)

        // The name is free again, for a group with a new key.
        _ = try a.engine.createGroup("prod", password: password)
        try a.write("prod/synced/again", Data("second prod".utf8))
        a.sync()
        b.sync()
        XCTAssertEqual(groups(b), [GroupInfo(name: "prod", unlocked: false)])
        try b.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(try b.text("prod/synced/again"), "second prod")
    }

    func testAGroupDeletedElsewhereStaysWhileThisMacHasFilesInIt() throws {
        let (a, _) = try macWithProd()
        try a.remove(config)
        try a.fs.rmdir(try a.lookup("prod/synced"), "kube", a.ctx).get()
        a.sync()
        let (b, _) = try joining()
        b.sync()
        try b.engine.unlockGroup("prod", password: password)
        try b.write("prod/local/mine", Data("only on b".utf8))

        _ = try a.engine.deleteGroup("prod")
        b.sync()
        XCTAssertEqual(groups(b).map(\.name), ["prod"], "kept: its files would be out of reach")
        XCTAssertEqual(try b.text("prod/local/mine"), "only on b")
        let notices = b.engine.status().notices.filter { $0.contains("was deleted on another Mac") }
        XCTAssertEqual(notices.count, 1)
        b.engine.readNotice(notices[0])
        b.sync()
        XCTAssertFalse(b.engine.status().notices.contains { $0.contains("was deleted on another Mac") }, "said once")

        try b.rename("prod/local/mine", "local/mine")
        XCTAssertEqual(try b.engine.deleteGroup("prod"), "Deleted the group 'prod'.")
        XCTAssertEqual(try b.text("local/mine"), "only on b")
        XCTAssertEqual(try b.names(""), [VaultFS.neverIndex, "default"])
    }

    // MARK: - Links

    func testALinkCanPointIntoAGroup() throws {
        let (a, touch) = try macWithProd()
        _ = try a.engine.use("work")
        let link = a.home(".aws/credentials")
        try a.putHome(".aws/credentials", "key")
        _ = try a.engine.add(path: link.path, target: nil, cls: nil, group: "prod")
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: link.path),
                       a.paths.mount.appendingPathComponent("prod/synced/aws/credentials").path)
        XCTAssertEqual(try a.text("prod/synced/aws/credentials"), "key")
        XCTAssertEqual(a.engine.status().links.map(\.target), ["prod/synced/aws/credentials"])
        XCTAssertThrowsError(try a.engine.add(path: a.home(".x").path, target: nil, cls: nil, group: "nope"))
        // A place that names a group has to name the one asked for.
        for (place, group) in [("prod/synced/x", "default"), ("synced/x", "prod2"), ("default/synced/x", "nope")] {
            XCTAssertThrowsError(try a.engine.add(path: a.home(".x").path, target: place, cls: nil, group: group), place)
        }
        XCTAssertThrowsError(try a.engine.add(path: a.home(".x").path, target: "prod/synced/x", cls: nil, group: "default")) {
            XCTAssertEqual("\($0)", "prod/synced/x is in the group prod, not default")
        }

        // The link stays where it is while the group is locked; opening it asks.
        _ = try a.engine.lockGroup("prod")
        a.engine.reconcile()
        XCTAssertEqual(a.engine.status().links.map(\.state), ["ok"])
        XCTAssertEqual(try a.text("prod/synced/aws/credentials"), "key")
        XCTAssertEqual(touch.prompts.count, 1)

        // Adding to a locked group unlocks it first.
        _ = try a.engine.lockGroup("prod")
        try a.putHome(".netrc", "login")
        _ = try a.engine.add(path: a.home(".netrc").path, target: "prod/synced/netrc", cls: nil)
        XCTAssertEqual(touch.prompts.count, 2)
        XCTAssertEqual(try a.text("prod/synced/netrc"), "login")

        // A place that names no group goes in the one asked for; one that names it is fine too.
        try a.putHome(".y", "y")
        try a.putHome(".z", "z")
        _ = try a.engine.add(path: a.home(".y").path, target: "synced/y", cls: nil, group: "prod")
        _ = try a.engine.add(path: a.home(".z").path, target: "prod/synced/z", cls: nil, group: "prod")
        XCTAssertEqual(try a.text("prod/synced/y"), "y")
        XCTAssertEqual(try a.text("prod/synced/z"), "z")
    }

    func testAnotherMacPlacesALinkIntoAGroupOnceItUnlocks() throws {
        let (a, _) = try macWithProd()
        _ = try a.engine.use("work")
        try a.putHome(".aws/credentials", "key")
        _ = try a.engine.add(path: a.home(".aws/credentials").path, target: nil, cls: nil, group: "prod")
        a.sync()
        let (b, _) = try joining()
        b.sync()
        try follow(b)
        b.sync()
        b.engine.reconcile()
        let link = b.home(".aws/credentials")
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: link.path),
                       b.paths.mount.appendingPathComponent("prod/synced/aws/credentials").path,
                       "a link is only a path: it's placed while the group is locked")
        try b.engine.unlockGroup("prod", password: password)
        XCTAssertEqual(try b.text("prod/synced/aws/credentials"), "key")
    }

    // MARK: - The command line

    func testTheCommandLinesGroupCommands() throws {
        let (a, touch) = try macWithProd()
        func run(_ cmd: String, _ args: [String: String] = [:]) -> IPCResponse { a.engine.handle(IPCRequest(cmd, args)) }

        XCTAssertEqual(run("group", ["do": "list"]).message, """
        default  unlocked (opens with Shrug)
        prod     unlocked
        """)
        XCTAssertEqual(run("lock", ["group": "prod"]).message, "Locked prod")
        XCTAssertEqual(run("group").message, """
        default  unlocked (opens with Shrug)
        prod     locked
        """)
        XCTAssertFalse(run("lock", ["group": "default"]).ok, "default locks with Shrug, not alone")
        XCTAssertTrue(a.engine.isUnlocked)
        XCTAssertEqual(run("unlock", ["group": "prod"]).message, "Unlocked prod")
        XCTAssertEqual(touch.prompts, ["unlock prod"])
        XCTAssertEqual(run("unlock", ["group": "default"]).message, "Unlocked", "default is Shrug itself")

        let needs = run("group", ["do": "create", "name": "staging"])
        XCTAssertEqual(needs.code, "password-needed")
        let made = run("group", ["do": "create", "name": "staging", "password": password])
        XCTAssertTrue(made.ok, made.message)
        XCTAssertEqual(run("status").status?.groups, [GroupInfo(name: "prod", unlocked: true), GroupInfo(name: "staging", unlocked: true)])
        XCTAssertEqual(run("group", ["do": "delete", "name": "staging"]).message, "Deleted the group 'staging'.")
        XCTAssertFalse(run("group", ["do": "delete", "name": "prod"]).ok)

        a.engine.lockNow("test")
        XCTAssertNil(run("status").status?.groups)
        XCTAssertEqual(run("lock", ["group": "prod"]).message, "Shrug is locked, and every group with it")
    }

    // MARK: - A lost index

    /// With the list of files gone, what the default keys can't open is kept, and found again
    /// when its group unlocks.
    func testALostIndexFindsAGroupsFilesAgainWhenItUnlocks() throws {
        let (a, touch) = try macWithProd()
        try a.write("synced/plain", Data("in default".utf8))
        try a.write("prod/local/only-here", Data("this Mac".utf8))
        a.sync()
        a.engine.lockNow("test")
        try FileManager.default.removeItem(at: a.paths.indexFile)
        try? FileManager.default.removeItem(at: a.paths.journalFile)

        let again = Mac(root, "a", clock: time, touchID: touch, chip: a.chip)
        try again.engine.unlock(password: nil)
        again.sync()
        XCTAssertEqual(try again.text("synced/plain"), "in default")
        try again.engine.unlockGroup("prod", password: nil)
        again.sync()
        XCTAssertEqual(try again.text(config), "prod cluster")
        let kept = try again.store.tree("prod/local").filter { $0.1.kind == .file }.map { try again.text($0.0) }
        XCTAssertEqual(kept, ["this Mac"], "what was only on this Mac is kept, under a made-up name if need be")
    }
}

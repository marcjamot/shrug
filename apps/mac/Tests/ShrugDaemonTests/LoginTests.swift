import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// Opening at login: one place asks macOS, and outside the installed app it plainly can't.
final class LoginTests: ShrugTestCase {
    /// Stands in for macOS: remembers whether Shrug opens at login, or refuses to change it.
    final class FakeLogin: @unchecked Sendable {
        var on = false
        var refuse = false
        var changes = 0

        var item: LoginItem {
            LoginItem(isOn: { self.on }, set: { on in
                guard !self.refuse else {
                    throw NSError(domain: "test", code: 1,
                                  userInfo: [NSLocalizedDescriptionKey: "Operation not permitted"])
                }
                self.on = on
                self.changes += 1
            })
        }
    }

    func testOutsideTheInstalledAppNothingIsAskedOfMacOS() throws {
        guard Bundle.main.bundleIdentifier != "app.shrug.Shrug" else { return XCTFail("tests must not be the app") }
        let item = LoginItem.system
        XCTAssertNil(item.isOn())
        XCTAssertEqual(item.state, "Only the installed Shrug can open at login.")
        for on in [true, false] {
            XCTAssertThrowsError(try item.turn(on)) {
                XCTAssertEqual("\($0)", "Only the installed Shrug can open at login.")
            }
        }
        XCTAssertNil(item.enable(), "setup says nothing about it")
    }

    func testTurningItOnAndOffSaysWhatItDid() throws {
        let fake = FakeLogin()
        let engine = mac("a").engine
        engine.loginItem = fake.item
        XCTAssertEqual(engine.opensAtLogin, false)
        XCTAssertEqual(try engine.openAtLogin(true), "Shrug opens at login.")
        XCTAssertEqual(engine.opensAtLogin, true)
        XCTAssertEqual(try engine.openAtLogin(true), "Shrug already opens at login.")
        XCTAssertEqual(try engine.openAtLogin(false), "Shrug no longer opens at login.")
        XCTAssertEqual(try engine.openAtLogin(false), "Shrug already doesn't open at login.")
        XCTAssertEqual(engine.opensAtLogin, false)
        XCTAssertEqual(fake.changes, 2, "macOS is asked only when something changes")
    }

    func testARefusalFromMacOSIsSaid() {
        let fake = FakeLogin()
        fake.refuse = true
        XCTAssertThrowsError(try fake.item.turn(true)) {
            XCTAssertEqual("\($0)", "Couldn't make Shrug open at login (Operation not permitted)")
        }
        XCTAssertEqual(fake.item.enable(),
                       "Couldn't make Shrug open at login (Operation not permitted); use Open at Login in its menu.")
        fake.on = true
        XCTAssertThrowsError(try fake.item.turn(false)) {
            XCTAssertEqual("\($0)", "Couldn't stop Shrug opening at login (Operation not permitted)")
        }
    }

    func testSetupMakesShrugOpenAtLoginOnce() throws {
        let fake = FakeLogin()
        let a = mac("a")
        a.engine.loginItem = fake.item
        _ = try a.engine.setup(storage, nil, password: password, deviceName: "a", create: true)
        XCTAssertTrue(fake.on)
        XCTAssertNil(fake.item.enable(), "already on: nothing to say")
        XCTAssertEqual(fake.changes, 1)
    }

    func testShrugLoginOutsideTheInstalledAppSaysItCant() {
        let engine = mac("a").engine
        let asked = engine.handle(IPCRequest("login"))
        XCTAssertTrue(asked.ok)
        XCTAssertEqual(asked.message, "Only the installed Shrug can open at login.")
        for set in ["on", "off"] {
            let r = engine.handle(IPCRequest("login", ["set": set]))
            XCTAssertFalse(r.ok, set)
            XCTAssertEqual(r.message, "Only the installed Shrug can open at login.")
        }
        XCTAssertNil(engine.status().opensAtLogin)
    }

    func testShrugLoginTurnsItOnAndOffAndStatusFollows() throws {
        let fake = FakeLogin()
        let (a, _) = try twoMacs()
        a.engine.loginItem = fake.item
        func send(_ args: [String: String] = [:]) -> String {
            let r = a.engine.handle(IPCRequest("login", args))
            XCTAssertTrue(r.ok, r.message)
            return r.message
        }
        XCTAssertEqual(send(), "Shrug doesn't open at login.")
        XCTAssertEqual(send(["set": "on"]), "Shrug opens at login.")
        XCTAssertEqual(send(), "Shrug opens at login.")
        XCTAssertEqual(send(["set": "on"]), "Shrug already opens at login.")
        XCTAssertEqual(a.engine.status().opensAtLogin, true)
        a.engine.lockNow("test")
        XCTAssertEqual(a.engine.status().opensAtLogin, true, "known while locked too")
        XCTAssertEqual(send(["set": "off"]), "Shrug no longer opens at login.", "no unlock needed")
        XCTAssertEqual(send(["set": "off"]), "Shrug already doesn't open at login.")
        XCTAssertEqual(a.engine.status().opensAtLogin, false)
    }
}

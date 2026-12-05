import AppKit
import ShrugCore
import ShrugDaemon

/// The menu bar icon: lock state and how many things need you. What it and its menu show is
/// worked out by `StatusMenu`.
final class MenuController: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let engine: Engine
    var item: NSStatusItem!
    /// The password dialog is showing (main thread only): never more than one.
    var askingPassword = false

    init(engine: Engine) {
        self.engine = engine
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.mainMenu = MenuController.editingMenu()
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        engine.onChange = { [weak self] in self?.refreshIcon() }
        // A program needs ~/Shrug and Touch ID can't unlock: ask for the Shrug password.
        engine.askPassword = { [weak self] why, group, done in
            DispatchQueue.main.async {
                guard let self else { return done() }
                self.askPassword(why: why, group: group, done: done)
            }
        }
        refreshIcon()
        Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in self?.refreshIcon() }
    }

    func applicationWillTerminate(_ notification: Notification) {
        engine.stop()
    }

    /// Shrug has no menu bar of its own, so nothing would turn ⌘V into Paste in its dialogs, and
    /// a password from a password manager couldn't be pasted. This menu is never shown; it only
    /// supplies the usual editing keys.
    static func editingMenu() -> NSMenu {
        let edit = NSMenu(title: "Edit")
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        let editItem = NSMenuItem(title: "Edit", action: nil, keyEquivalent: "")
        editItem.submenu = edit
        let main = NSMenu()
        main.addItem(NSMenuItem(title: "Shrug", action: nil, keyEquivalent: "")) // the app menu's place
        main.addItem(editItem)
        return main
    }

    // MARK: - Icon

    /// The lock, open or closed, and after it how many things need you (nothing when none do).
    func refreshIcon() {
        let s = engine.status()
        let shown = StatusMenu(s)
        let symbol = s.unlocked ? "lock.open.fill" : "lock.fill"
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: s.unlocked ? "Shrug unlocked" : "Shrug locked")
        image?.isTemplate = true
        item.button?.image = image
        item.button?.title = shown.count > 0 ? " \(shown.count)" : ""
        item.button?.imagePosition = .imageLeading
        item.button?.toolTip = shown.tooltip
    }

    // MARK: - Menu

    /// Draws the lines `StatusMenu` works out, then the login item and Quit.
    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        for line in StatusMenu(engine.status()).lines {
            switch line {
            case .separator: menu.addItem(.separator())
            case .info(let text): menu.addItem(disabled(text))
            case .text(let short, let full):
                let chosen = action(short, #selector(showText(_:)))
                chosen.representedObject = full
                menu.addItem(chosen)
            case .notice(let short, let full):
                let chosen = action(short, #selector(readNotice(_:)))
                chosen.representedObject = full
                menu.addItem(chosen)
            case .action(let title, let what):
                let chosen = action(title, selector(what))
                switch what {
                case .unlockGroup(let name), .lockGroup(let name): chosen.representedObject = name
                default: break
                }
                menu.addItem(chosen)
            }
        }
        menu.addItem(.separator())
        // Only the installed app can open at login.
        if let on = engine.opensAtLogin {
            let login = action("Open at Login", #selector(toggleLogin(_:)))
            login.state = on ? .on : .off
            menu.addItem(login)
        }
        menu.addItem(action("Quit Shrug", #selector(quit)))
    }

    func disabled(_ title: String) -> NSMenuItem {
        let i = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        i.isEnabled = false
        return i
    }

    func action(_ title: String, _ sel: Selector) -> NSMenuItem {
        let i = NSMenuItem(title: title, action: sel, keyEquivalent: "")
        i.target = self
        return i
    }

    func selector(_ action: StatusMenu.Action) -> Selector {
        switch action {
        case .lock: #selector(lockNow)
        case .unlock: #selector(unlockTouchID)
        case .unlockWithPassword: #selector(unlockPassword)
        case .trustNetwork: #selector(trustNetwork)
        case .stopTrusting: #selector(untrustNetwork)
        case .openFolder: #selector(openFolder)
        case .openDisk: #selector(openDisk)
        case .unlockGroup: #selector(unlockGroup(_:))
        case .lockGroup: #selector(lockGroup(_:))
        }
    }

    // MARK: - Actions

    /// Runs `work` off the main thread, shows its error if it fails, then calls `then`.
    func background(_ work: @escaping () throws -> Void, then: (() -> Void)? = nil) {
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                try work()
            } catch {
                DispatchQueue.main.async { self.alert("\(error)") }
            }
            then?()
            DispatchQueue.main.async { self.refreshIcon() }
        }
    }

    @objc func unlockTouchID() { unlock(forcePassword: false) }
    @objc func unlockPassword() { unlock(forcePassword: true) }

    func unlock(forcePassword: Bool) {
        if engine.status().touchID && !forcePassword {
            background {
                do {
                    try self.engine.unlock(password: nil)
                } catch is PasswordNeeded {
                    DispatchQueue.main.async { self.askPassword() }
                }
            }
        } else {
            askPassword()
        }
    }

    /// A group chosen in the menu while locked: a fingerprint, or the Shrug password where no
    /// fingerprint can unlock it yet.
    @objc func unlockGroup(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String else { return }
        background {
            do {
                try self.engine.unlockGroup(name, password: nil)
            } catch is PasswordNeeded {
                DispatchQueue.main.async { self.askPassword(group: name) }
            }
        }
    }

    @objc func lockGroup(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String else { return }
        background { _ = try self.engine.lockGroup(name) }
    }

    /// The Shrug password dialog. `why` says what a program was doing when it asked; `group` is
    /// the group to unlock, when it isn't only Shrug; `done` runs once the dialog is closed
    /// (after unlocking, if a password was given).
    func askPassword(why: String? = nil, group: String? = nil, done: (() -> Void)? = nil) {
        guard !askingPassword else { done?(); return }
        askingPassword = true
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        let what = group ?? "Shrug"
        alert.messageText = "Unlock \(what)"
        alert.informativeText = why.map { "\(what) is locked and \($0).\n\nEnter your Shrug password to unlock." }
            ?? (group.map { "Enter your Shrug password to unlock \($0)." } ?? "Enter your Shrug password.")
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        alert.accessoryView = field
        alert.addButton(withTitle: "Unlock")
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = field
        let answered = alert.runModal() == .alertFirstButtonReturn
        askingPassword = false
        guard answered else { done?(); return }
        let password = field.stringValue
        background({
            if let group {
                try self.engine.unlockGroup(group, password: password)
            } else {
                try self.engine.unlock(password: password)
            }
        }, then: done)
    }

    @objc func lockNow() {
        engine.lockNow("locked from the menu")
        refreshIcon()
    }

    /// Asks what to call the network, then for a fingerprint (or the Shrug password).
    @objc func trustNetwork() {
        guard let name = ask("Trust This Network",
                             "On this network, Shrug stays unlocked when the screen locks. It locks when the Mac "
                                 + "leaves the network, sleeps, or you switch to another user.\n\n"
                                 + "Anyone who gets past the Mac's lock screen here can then read your files.",
                             button: "Trust", value: "home")
        else { return }
        background {
            do {
                _ = try self.engine.trust(name: name, password: nil)
            } catch is PasswordNeeded {
                DispatchQueue.main.async {
                    guard let password = self.ask("Trust This Network", "Enter your Shrug password to confirm.",
                                                  button: "Trust", secret: true)
                    else { return }
                    self.background { _ = try self.engine.trust(name: name, password: password) }
                }
            }
        }
    }

    @objc func untrustNetwork() {
        background { _ = try self.engine.untrust(name: nil) }
    }

    /// A dialog with one field. Nil if cancelled.
    func ask(_ title: String, _ text: String, button: String, secret: Bool = false, value: String = "") -> String? {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = text
        let frame = NSRect(x: 0, y: 0, width: 260, height: 24)
        let field = secret ? NSSecureTextField(frame: frame) : NSTextField(frame: frame)
        field.stringValue = value
        alert.accessoryView = field
        alert.addButton(withTitle: button)
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = field
        return alert.runModal() == .alertFirstButtonReturn ? field.stringValue : nil
    }

    @objc func openFolder() {
        NSWorkspace.shared.open(engine.paths.mount)
    }

    @objc func openDisk() {
        NSWorkspace.shared.open(engine.paths.disk)
    }

    /// Turns opening at login the other way from the check mark it was chosen with.
    @objc func toggleLogin(_ sender: NSMenuItem) {
        let on = sender.state == .off
        background { _ = try self.engine.openAtLogin(on) }
    }

    /// A problem chosen in the menu: its whole text.
    @objc func showText(_ sender: NSMenuItem) {
        alert(sender.representedObject as? String ?? sender.title)
    }

    /// A notice chosen in the menu: its whole text, and then it's gone, read.
    @objc func readNotice(_ sender: NSMenuItem) {
        guard let note = sender.representedObject as? String else { return }
        alert(note)
        background { self.engine.readNotice(note) }
    }

    @objc func quit() { NSApp.terminate(nil) }

    func alert(_ message: String) {
        NSApp.activate(ignoringOtherApps: true)
        let a = NSAlert()
        a.messageText = "Shrug"
        a.informativeText = message
        a.runModal()
    }
}

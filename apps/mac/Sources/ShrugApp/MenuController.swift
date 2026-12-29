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
        engine.askPassword = { [weak self] why, group, isOver, answer in
            DispatchQueue.main.async { self?.askPassword(why: why, group: group, isOver: isOver, answer: answer) }
        }
        engine.prompter = PromptWindow()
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
                case .revoke(let id): chosen.representedObject = id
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
        case .revoke: #selector(endAccess(_:))
        }
    }

    // MARK: - Actions

    /// Runs `work` off the main thread, and shows its error if it fails. On a thread of its own: programs
    /// that wait for ~/Shrug can take every thread macOS shares out, and locking can't wait for them.
    func background(_ work: @escaping () throws -> Void) {
        let thread = Thread {
            do {
                try work()
            } catch {
                DispatchQueue.main.async { self.alert("\(error)") }
            }
            DispatchQueue.main.async { self.refreshIcon() }
        }
        thread.qualityOfService = .userInitiated
        thread.start()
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

    /// A file chosen in the menu while it's open by itself: it locks again.
    @objc func endAccess(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? Int else { return }
        background { self.engine.endAccess(id) }
    }

    /// The Shrug password dialog. `group` is the group to unlock, when it isn't only Shrug. For a
    /// program: `why` says what it wants, `isOver` closes the dialog, and `answer` takes the password
    /// and unlocks (see `Engine.askPassword`).
    func askPassword(why: String? = nil, group: String? = nil, isOver: (() -> Bool)? = nil,
                     answer: ((String?) throws -> Void)? = nil) {
        guard !askingPassword else { return background { try answer?(nil) } }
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
        let watch = Timer(timeInterval: 0.2, repeats: true) { _ in
            guard isOver?() == true, NSApp.modalWindow === alert.window else { return }
            NSApp.stopModal(withCode: .abort)
            // The dialog only looks at that when an event comes.
            if let nudge = NSEvent.otherEvent(with: .applicationDefined, location: .zero, modifierFlags: [], timestamp: 0,
                                              windowNumber: 0, context: nil, subtype: 0, data1: 0, data2: 0) {
                NSApp.postEvent(nudge, atStart: true)
            }
        }
        RunLoop.main.add(watch, forMode: .common)
        let answered = alert.runModal() == .alertFirstButtonReturn
        watch.invalidate()
        alert.window.orderOut(nil)
        askingPassword = false
        let password = answered ? field.stringValue : nil
        background {
            if let answer { return try answer(password) }
            guard let password else { return }
            if let group {
                try self.engine.unlockGroup(group, password: password)
            } else {
                try self.engine.unlock(password: password)
            }
        }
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

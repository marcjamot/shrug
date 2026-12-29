import AppKit
import ShrugDaemon

/// The window that asks how much to open when a program wants a file of a locked group, and for the
/// passphrase of an SSH key. It draws an `AccessQuestion` and hands back what the owner chose; when
/// to ask, and what an answer opens, is decided in `Asking`.
///
/// It turns up while the owner is busy with something else, so nothing meant for another program
/// may answer it. It comes to the front without taking the keyboard, which it takes once nobody
/// has typed for a second. Allow can't be clicked in the first second, and Return never presses it
/// (except after typing a password). Escape is Don't Allow.
final class PromptWindow: AccessPrompter {
    static let settling: TimeInterval = 1

    /// Main thread only, as everything that isn't AccessPrompter's.
    private var panel: NSPanel?
    private var view: QuestionView?
    private var timer: Timer?

    func show(_ question: AccessQuestion, answer: @escaping (AccessAnswer) -> Void) {
        onMain { [self] in
            dismiss()
            let view = QuestionView(question) { [weak self] in
                self?.dismiss()
                answer($0)
            }
            let panel = PromptPanel(contentRect: NSRect(origin: .zero, size: view.fittingSize),
                                    styleMask: [.titled, .nonactivatingPanel], backing: .buffered, defer: false)
            panel.title = "Shrug"
            panel.contentView = view
            panel.initialFirstResponder = view.firstControl
            panel.isReleasedWhenClosed = false
            panel.hidesOnDeactivate = false
            panel.worksWhenModal = true
            panel.level = .floating
            panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
            panel.setAccessibilitySubrole(.dialog)
            panel.center()
            panel.orderFrontRegardless()
            (self.panel, self.view) = (panel, view)
            // It doesn't have the keyboard, so VoiceOver wouldn't say that it's there.
            NSAccessibility.post(element: panel, notification: .announcementRequested, userInfo: [
                .announcement: question.headline, .priority: NSAccessibilityPriorityLevel.high.rawValue,
            ])
            settle(shownAt: ProcessInfo.processInfo.systemUptime)
        }
    }

    func waiting(_ count: Int) {
        onMain { [self] in
            guard let panel, let view else { return }
            view.showWaiting(count)
            // Grows and shrinks at the bottom.
            let old = panel.frame
            panel.setContentSize(view.fittingSize)
            panel.setFrameOrigin(NSPoint(x: old.minX, y: old.maxY - panel.frame.height))
        }
    }

    func close() { onMain { [self] in dismiss() } }

    private func dismiss() {
        timer?.invalidate()
        panel?.orderOut(nil)
        (timer, panel, view) = (nil, nil, nil)
    }

    private func settle(shownAt: TimeInterval) {
        let timer = Timer(timeInterval: 0.1, repeats: true) { [weak self] timer in
            guard let self, let panel = self.panel else { return timer.invalidate() }
            guard ProcessInfo.processInfo.systemUptime - shownAt >= PromptWindow.settling else { return }
            self.view?.canAllow = true
            guard panel.isKeyWindow || CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: .keyDown)
                    >= PromptWindow.settling else { return }
            panel.makeKey()
            timer.invalidate()
        }
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    /// In order, and also while another dialog of Shrug's keeps the main queue busy.
    private func onMain(_ body: @escaping () -> Void) {
        CFRunLoopPerformBlock(CFRunLoopGetMain(), CFRunLoopMode.commonModes.rawValue, body)
        CFRunLoopWakeUp(CFRunLoopGetMain())
    }
}

private final class PromptPanel: NSPanel {
    override var canBecomeKey: Bool { true }
}

/// What the window shows.
final class QuestionView: NSView {
    private static let width: CGFloat = 480
    private static let margin: CGFloat = 20
    private static let iconSize: CGFloat = 40
    private static let gap: CGFloat = 14
    private static let textWidth = width - 2 * margin - iconSize - gap
    /// How far an explanation is indented: under its radio button's title.
    private static let indent: CGFloat = 20

    private let question: AccessQuestion
    private let answer: (AccessAnswer) -> Void
    private var choices: [NSButton] = []
    /// For the Shrug password, or the SSH key's passphrase.
    private let password = NSSecureTextField()
    private var isTyped: Bool { question.proof != .fingerprint }
    private let allow = NSButton()
    private let waitingLabel = NSTextField(labelWithString: "")

    var canAllow = false { didSet { allow.isEnabled = canAllow } }

    func showWaiting(_ count: Int) {
        waitingLabel.stringValue = count == 1 ? "1 more request is waiting" : "\(count) more requests are waiting"
        waitingLabel.isHidden = count == 0
    }

    var firstControl: NSView? { isTyped ? password : choices.first { $0.state == .on } }

    init(_ question: AccessQuestion, answer: @escaping (AccessAnswer) -> Void) {
        self.question = question
        self.answer = answer
        super.init(frame: .zero)
        build()
        showWaiting(question.waiting)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("not from a nib") }

    private func build() {
        let icon = NSImageView(image: NSImage(systemSymbolName: "lock.fill", accessibilityDescription: nil) ?? NSImage())
        icon.symbolConfiguration = .init(pointSize: 30, weight: .regular)
        icon.contentTintColor = .controlAccentColor
        icon.cell?.setAccessibilityElement(false)

        let text = column(spacing: 6)
        text.addArrangedSubview(label(question.headline, font: .boldSystemFont(ofSize: NSFont.systemFontSize)))
        for detail in question.details {
            text.addArrangedSubview(label(detail, font: .systemFont(ofSize: NSFont.smallSystemFontSize)))
        }
        text.setCustomSpacing(16, after: text.arrangedSubviews[text.arrangedSubviews.count - 1])
        if !question.options.isEmpty {
            let options = optionList()
            text.addArrangedSubview(options)
            text.setCustomSpacing(16, after: options)
        }

        if isTyped {
            text.addArrangedSubview(label(question.instruction ?? ""))
            let name = question.proof == .passphrase ? "Passphrase" : "Shrug password"
            password.placeholderString = name
            password.cell?.setAccessibilityLabel(name)
            password.widthAnchor.constraint(equalToConstant: 260).isActive = true
            text.addArrangedSubview(password)
            if let problem = question.problem {
                let shown = label(problem, font: .systemFont(ofSize: NSFont.smallSystemFontSize))
                shown.textColor = .systemRed
                text.addArrangedSubview(shown)
            }
        }
        waitingLabel.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        waitingLabel.textColor = .secondaryLabelColor
        text.setCustomSpacing(14, after: text.arrangedSubviews[text.arrangedSubviews.count - 1])
        text.addArrangedSubview(waitingLabel)

        let deny = NSButton(title: "Don't Allow", target: self, action: #selector(denied))
        deny.keyEquivalent = "\u{1b}"
        allow.title = isTyped ? "Allow" : "Allow with Touch ID…"
        allow.bezelStyle = .rounded
        allow.target = self
        allow.action = #selector(allowed)
        allow.isEnabled = false
        // Return does nothing while there is only something to choose.
        allow.keyEquivalent = "\r"
        allow.keyEquivalentModifierMask = isTyped ? [] : .command
        let buttons = NSStackView(views: [deny, allow])
        buttons.spacing = 10

        for view in [icon, text, buttons] {
            view.translatesAutoresizingMaskIntoConstraints = false
            addSubview(view)
        }
        NSLayoutConstraint.activate([
            widthAnchor.constraint(equalToConstant: Self.width),
            icon.leadingAnchor.constraint(equalTo: leadingAnchor, constant: Self.margin),
            icon.topAnchor.constraint(equalTo: topAnchor, constant: Self.margin),
            icon.widthAnchor.constraint(equalToConstant: Self.iconSize),
            icon.heightAnchor.constraint(equalToConstant: Self.iconSize),
            text.leadingAnchor.constraint(equalTo: icon.trailingAnchor, constant: Self.gap),
            text.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -Self.margin),
            text.topAnchor.constraint(equalTo: topAnchor, constant: Self.margin),
            buttons.topAnchor.constraint(equalTo: text.bottomAnchor, constant: Self.margin),
            buttons.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -Self.margin),
            buttons.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -Self.margin),
        ])
    }

    /// One radio button for each option, with its explanation under it. A single option is only
    /// told: there is nothing to choose.
    private func optionList() -> NSStackView {
        let list = column(spacing: 2)
        for option in question.options {
            let explanation = label(option.explanation, font: .systemFont(ofSize: NSFont.smallSystemFontSize),
                                    width: Self.textWidth - Self.indent)
            explanation.textColor = .secondaryLabelColor
            if question.options.count == 1 {
                list.addArrangedSubview(label(option.title))
                explanation.preferredMaxLayoutWidth = Self.textWidth
                list.addArrangedSubview(explanation)
                break
            }
            let choice = NSButton(radioButtonWithTitle: option.title, target: self, action: #selector(chose))
            choice.state = option.choice == question.selected ? .on : .off
            // Read out together, and not once more as a text of its own.
            choice.cell?.setAccessibilityLabel("\(option.title). \(option.explanation)")
            explanation.cell?.setAccessibilityElement(false)
            choices.append(choice)
            list.addArrangedSubview(choice)
            let indented = NSStackView(views: [explanation])
            indented.edgeInsets.left = Self.indent
            list.addArrangedSubview(indented)
            list.setCustomSpacing(10, after: indented)
        }
        if !choices.isEmpty {
            list.setAccessibilityRole(.radioGroup)
            list.setAccessibilityLabel(question.headline)
        }
        return list
    }

    private func column(spacing: CGFloat) -> NSStackView {
        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = spacing
        return stack
    }

    private func label(_ text: String, font: NSFont = .systemFont(ofSize: NSFont.systemFontSize),
                       width: CGFloat = QuestionView.textWidth) -> NSTextField {
        let label = NSTextField(wrappingLabelWithString: text)
        label.font = font
        label.isSelectable = false
        label.preferredMaxLayoutWidth = width
        return label
    }

    /// Radio buttons that share an action take turns by themselves.
    @objc private func chose() {}

    @objc private func denied() { answer(.deny) }

    @objc private func allowed() {
        let choice = choices.firstIndex { $0.state == .on }.map { question.options[$0].choice } ?? question.selected
        guard isTyped else { return answer(.allow(choice, .fingerprint)) }
        let typed = password.stringValue
        guard !typed.isEmpty else { return }
        password.stringValue = ""
        answer(question.proof == .passphrase ? .passphrase(typed) : .allow(choice, .password(typed)))
    }
}

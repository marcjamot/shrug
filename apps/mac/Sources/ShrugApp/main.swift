import AppKit
import Foundation
import ShrugCore
import ShrugDaemon

// Shrug.app: hosts the engine and shows the menu bar icon.
// `ShrugApp --headless` runs the same engine without UI (used for testing).

/// Where the app is in its life, for a request to stop (SIGTERM, SIGINT, SIGHUP).
///
/// The signals are noticed on a queue of their own, never the main one: `start` runs on the
/// main thread before the run loop does, and can run the main run loop itself while it waits
/// for a tool, so a stop on the main queue could land in the middle of it. Here a request
/// before `start` begins just exits, as nothing was started; one during `start` waits for it
/// to end; one after runs `stop` on the main queue, where the menu's work runs too. So `stop`
/// never overlaps `start`, and runs once.
final class Life: @unchecked Sendable {
    enum Phase { case notStarted, starting, running, stopping }

    private let lock = NSLock()
    private var phase = Phase.notStarted
    private var stopWhenStarted = false
    private var engine: Engine?

    func stopRequested() {
        lock.lock()
        defer { lock.unlock() }
        switch phase {
        case .notStarted: exit(0)
        case .starting: stopWhenStarted = true
        case .running:
            phase = .stopping
            let engine = engine
            DispatchQueue.main.async {
                engine?.stop()
                exit(0)
            }
        case .stopping: break
        }
    }

    /// Runs `start`. If it fails, or a stop was asked for meanwhile, undoes what it got to and exits.
    func start(_ engine: Engine) {
        lock.lock()
        self.engine = engine
        phase = .starting
        lock.unlock()
        do {
            try engine.start()
        } catch {
            fputs("Shrug could not start: \(error)\n", stderr)
            stopNow(code: 1)
        }
        lock.lock()
        let stop = stopWhenStarted
        phase = stop ? .stopping : .running
        lock.unlock()
        if stop { stopNow(code: 0) }
    }

    private func stopNow(code: Int32) -> Never {
        lock.lock()
        phase = .stopping
        lock.unlock()
        engine?.stop()
        exit(code)
    }
}

func installSignalHandlers(_ onSignal: @escaping () -> Void) -> [DispatchSourceSignal] {
    let queue = DispatchQueue(label: "shrug.signals")
    return [SIGINT, SIGTERM, SIGHUP].map { sig in
        signal(sig, SIG_IGN)
        let s = DispatchSource.makeSignalSource(signal: sig, queue: queue)
        s.setEventHandler(handler: onSignal)
        s.resume()
        return s
    }
}

// First of all: from here on a signal never kills Shrug halfway.
let life = Life()
let sources = installSignalHandlers { life.stopRequested() }
let engine = Engine(paths: .current())
engine.onQuit = { life.stopRequested() }
life.start(engine)

// The signals themselves are ignored, so a source that's let go would leave them unanswered:
// each is kept for as long as the run loop runs, which is until the process ends.
if CommandLine.arguments.contains("--headless") {
    withExtendedLifetime(sources) { RunLoop.main.run() }
} else {
    let app = NSApplication.shared
    let delegate = MenuController(engine: engine)
    app.delegate = delegate
    app.setActivationPolicy(.accessory)
    // The app holds its delegate weakly: kept the same way.
    withExtendedLifetime((sources, delegate)) { app.run() }
}

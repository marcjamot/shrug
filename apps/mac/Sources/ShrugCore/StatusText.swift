import Foundation

extension StatusInfo {
    /// What `shrug status` prints, one line each. `home` is shown as ~; `now` is for "checked … ago",
    /// and `zone` for times of day.
    public func text(home: String, now: Date = Date(), zone: TimeZone = .current) -> [String] {
        var out: [String] = []
        guard setUp else { return ["Not set up. Run ./setup in the repo folder."] }
        func tilde(_ path: String) -> String {
            path.hasPrefix(home + "/") ? "~/" + path.dropFirst(home.count + 1) : path
        }
        let heldBy = held.map { " (screen locked: staying unlocked on \($0))" } ?? ""
        out.append("Shrug:     \(unlocked ? "unlocked" : "locked")\(heldBy)\(touchID ? "  [Touch ID on]" : "")")
        out.append("Folder:    \(tilde(mount))\(mounted ? "" : "  (NOT mounted)")")
        func diskLine() {
            guard let d = disk else { return }
            let state: String
            if d.open {
                let free = d.free.map { ", \(StatusInfo.size($0)) free on this Mac" } ?? ""
                state = "\(StatusInfo.size(d.used ?? 0)) used" + free
            } else {
                state = d.problem ?? (d.opening ? "opening" : "closed")
            }
            out.append("Disk:      \(tilde(d.path)): \(state)")
        }
        // Known in the installed app only, locked or not.
        func loginLine() {
            guard let on = opensAtLogin else { return }
            out.append("Login:     " + (on ? "Shrug opens at login" : "Shrug doesn't open at login"))
        }
        guard unlocked else {
            diskLine()
            loginLine()
            out.append("Unlock to see more.")
            return out
        }
        let others = macs.count > 1 ? "  (all Macs: \(macs.joined(separator: ", ")))" : ""
        out.append("Mac:       \(device ?? "-")\(others)")
        out.append("Profile:   \(profile ?? "none yet (shrug use <name>)")")
        let changes = waiting == 1 ? "1 change waiting" : "\(waiting) changes waiting"
        let state: String
        if let problem {
            state = "problem: \(problem)"
        } else if online == false {
            state = "offline" + (waiting > 0 ? ", \(changes)" : "")
        } else if online == nil {
            state = "not checked yet"
        } else if waiting > 0 {
            state = changes
        } else {
            state = "up to date" + (lastSync.map { " (checked \(StatusInfo.ago($0, now: now)))" } ?? "")
        }
        out.append("Storage:   \(storage ?? "-"): \(state)")
        if let groups, !groups.isEmpty {
            out.append("Groups:    " + groups.map { "\($0.name): \($0.state)" }.joined(separator: ", "))
        }
        for (i, file) in (open ?? []).enumerated() {
            out.append((i == 0 ? "Open:      " : "           ") + "\(file.path): \(file.openTo)")
        }
        for (i, r) in (received ?? []).enumerated() {
            out.append((i == 0 ? "Used:      " : "           ") + "\(r.time(in: zone))  \(r.program): \(r.what)\(r.times)")
        }
        if let more = receivedBefore, more > 0 { out.append("  and \(more) more") }
        if let agent {
            let keys = switch agent.keys {
            case 0: "no keys yet (put one in ~/Shrug/<group>/synced/ssh)"
            case 1: "offering 1 key"
            default: "offering \(agent.keys) keys"
            }
            out.append("SSH agent: \(tilde(agent.socket)), \(keys)")
        }
        diskLine()
        if let trusted, !trusted.isEmpty {
            let names = trusted.map { $0 == trustedHere ? "\($0) (this network)" : $0 }
            out.append("Trusted:   \(names.joined(separator: ", "))")
        }
        loginLine()
        // Counts, and only the links that need you, a few at most: `shrug links` lists them all.
        if links.isEmpty {
            out.append("Links:     none yet (shrug add <path>)")
        } else {
            func count(_ kind: LinkInfo.Kind) -> Int { links.filter { $0.kind == kind }.count }
            let needed = links.filter { $0.kind == .needsYou }
            var counts = ["\(count(.ok)) working"]
            if !needed.isEmpty { counts.append(needed.count == 1 ? "1 needs you" : "\(needed.count) need you") }
            if count(.handling) > 0 { counts.append("\(count(.handling)) on its way") }
            if count(.yourChoice) > 0 { counts.append("\(count(.yourChoice)) removed on this Mac") }
            out.append("Links:     " + counts.joined(separator: ", ") + (needed.isEmpty ? "" : ":"))
            for l in needed.prefix(10) { out.append("  \(l.path): \(l.state)") }
            if needed.count > 10 { out.append("  and \(needed.count - 10) more ('shrug links' lists them all)") }
        }
        if !notices.isEmpty {
            out.append("Notices:   (read them, then 'shrug notices clear')")
            for n in notices { out.append("  \(n)") }
        }
        if let lastEvent { out.append("Last:      \(lastEvent)") }
        return out
    }

    static func ago(_ d: Date, now: Date) -> String {
        let s = Int(now.timeIntervalSince(d))
        if s < 60 { return "just now" }
        if s < 3600 { return "\(s / 60) min ago" }
        if s < 86400 { return "\(s / 3600) h ago" }
        return "\(s / 86400) days ago"
    }

    /// "1.2 GB", as Finder would put it.
    static func size(_ bytes: Int64) -> String {
        let units = ["bytes", "KB", "MB", "GB", "TB"]
        var value = Double(bytes)
        var unit = 0
        while value >= 1000, unit < units.count - 1 {
            value /= 1000
            unit += 1
        }
        return unit == 0 ? "\(bytes) bytes" : String(format: value < 10 ? "%.1f %@" : "%.0f %@", value, units[unit])
    }
}

extension LinkInfo {
    /// Its line in `shrug links`, marked "!!" only when it needs you: ".." when Shrug is on it,
    /// "--" when you removed it here.
    public var listed: String {
        switch kind {
        case .ok: "ok  \(path) -> \(target)"
        case .handling: "..  \(path) -> \(target): \(state)"
        case .needsYou: "!!  \(path) -> \(target): \(state)"
        case .yourChoice: "--  \(path) -> \(target): \(state)"
        }
    }
}

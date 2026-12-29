import Foundation

/// What the menu bar shows for a status: the icon's number and tooltip, and the menu's lines
/// above Open at Login and Quit. Worked out here so tests can read it; the app only draws it.
public struct StatusMenu: Equatable, Sendable {
    public enum Action: Equatable, Sendable {
        case lock, unlock, unlockWithPassword, trustNetwork, stopTrusting, openFolder, openDisk
        /// Unlock or lock the group of that name.
        case unlockGroup(String), lockGroup(String)
        /// Lock what is open by itself under this id (see `OpenInfo`).
        case revoke(Int)
    }

    public enum Line: Equatable, Sendable {
        case separator
        /// A line to read.
        case info(String)
        /// A text cut to fit a line (see `short`); choosing it shows the whole of it.
        case text(String, full: String)
        /// A notice, cut to fit; choosing it shows the whole of it, and so reads it: it goes.
        case notice(String, full: String)
        case action(String, Action)
    }

    /// The most things that need you, receipts, and notices the menu lists; the rest are counted.
    static let listed = 8
    /// The most characters a notice or a problem takes on its line.
    public static let lineLimit = 60

    /// How many things need you and notices wait, shown after the lock on the icon; nothing shows for 0.
    public var count: Int
    /// The headline, and the first thing that needs you, or else the first notice.
    public var tooltip: String
    public var lines: [Line] = []

    /// `zone` is for times of day.
    public init(_ s: StatusInfo, zone: TimeZone = .current) {
        let headline = !s.setUp ? "Shrug: not set up" : s.unlocked ? "Shrug: unlocked" : "Shrug: locked"
        let needsYou = s.needsYou
        count = needsYou.count + s.notices.count
        let first = needsYou.first ?? s.notices.first.map { StatusMenu.short($0) }
        tooltip = first.map { headline + "\n" + $0 } ?? headline
        lines.append(.info(headline))
        if !needsYou.isEmpty {
            lines.append(.info("Needs your attention:"))
            for text in needsYou.prefix(StatusMenu.listed) {
                lines.append(.text("  " + StatusMenu.short(text), full: text))
            }
            if needsYou.count > StatusMenu.listed {
                lines.append(.info("  and \(needsYou.count - StatusMenu.listed) more ('shrug links' lists them all)"))
            }
            lines.append(.separator)
        }
        if s.unlocked {
            if let line = StatusMenu.storageLine(s) { lines.append(.info(line)) }
            if let p = s.profile { lines.append(.info("Profile: \(p)")) }
            if let here = s.trustedHere { lines.append(.info("Trusted network: \(here)")) }
            if let keys = s.agent?.keys, keys > 0 {
                lines.append(.info("SSH agent: \(keys == 1 ? "1 key" : "\(keys) keys")"))
            }
            // Each group with its state; clicking one unlocks or locks it.
            if let groups = s.groups, !groups.isEmpty {
                if lines.last != .separator { lines.append(.separator) }
                lines.append(.info("Groups:"))
                for g in groups {
                    lines.append(g.unlocked
                        ? .action("  \(g.name): unlocked (click to lock)", .lockGroup(g.name))
                        : .action("  \(g.name): locked (click to unlock)", .unlockGroup(g.name)))
                }
            }
            if let open = s.open, !open.isEmpty {
                if lines.last != .separator { lines.append(.separator) }
                lines.append(.info("Open in locked groups:"))
                for file in open {
                    lines.append(.action("  \(StatusMenu.short(file.path)): \(file.openTo) (click to lock)", .revoke(file.id)))
                }
            }
            if let received = s.received, !received.isEmpty {
                if lines.last != .separator { lines.append(.separator) }
                lines.append(.info("Used a secret since Shrug unlocked:"))
                for r in received.suffix(StatusMenu.listed) {
                    let who = "\(r.time(in: zone)) \(r.program): "
                    let text = who + (r.how == .signed ? r.what : r.path) + r.times
                    lines.append(.text("  " + StatusMenu.short(text), full: who + r.what + r.times))
                }
                let more = received.count - StatusMenu.listed
                if more > 0 { lines.append(.info("  and \(more) more ('shrug status' lists more)")) }
            }
            if !s.notices.isEmpty {
                if lines.last != .separator { lines.append(.separator) }
                lines.append(.info("Notices:"))
                for n in s.notices.prefix(StatusMenu.listed) {
                    lines.append(.notice("  " + StatusMenu.short(n), full: n))
                }
                let more = s.notices.count - StatusMenu.listed
                if more > 0 { lines.append(.info("  and \(more) more ('shrug notices' lists them all)")) }
            }
        }
        if lines.last != .separator { lines.append(.separator) }
        guard s.setUp else {
            lines.append(.info("Run ./setup in the repo folder"))
            return
        }
        if s.unlocked {
            lines.append(.action("Lock Now", .lock))
            if let here = s.trustedHere {
                lines.append(.action("Stop Trusting \(here)", .stopTrusting))
            } else {
                lines.append(.action("Trust This Network…", .trustNetwork))
            }
        } else {
            lines.append(.action("Unlock" + (s.touchID ? "" : "…"), .unlock))
            if s.touchID { lines.append(.action("Unlock with Password…", .unlockWithPassword)) }
        }
        lines.append(.action("Open Shrug Folder", .openFolder))
        if s.disk?.open == true { lines.append(.action("Open ShrugDisk", .openDisk)) }
    }

    /// Uploads waiting, offline, or up to date. A sync problem shows with what needs you instead.
    static func storageLine(_ s: StatusInfo) -> String? {
        if s.online == false { return s.waiting > 0 ? "Offline, \(s.waiting) waiting to upload" : "Offline" }
        if s.waiting > 0 { return "\(s.waiting) waiting to upload" }
        if s.problem != nil { return nil }
        return s.online == nil ? "Not checked yet" : "Up to date"
    }

    /// `text` on one line of at most `limit` characters: line breaks become spaces, and a longer
    /// text is cut at its last space that leaves room for "…" (in a word when it has none).
    public static func short(_ text: String, limit: Int = lineLimit) -> String {
        let line = text.split(whereSeparator: \.isNewline).joined(separator: " ")
        guard line.count > limit else { return line }
        let room = line.prefix(limit - 1)
        var cut = line[room.endIndex] == " " ? room : room.lastIndex(of: " ").map { room[..<$0] } ?? room
        while cut.last == " " { cut = cut.dropLast() }
        return (cut.isEmpty ? room : cut) + "…"
    }
}

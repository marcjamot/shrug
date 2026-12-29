import CryptoKit
import Darwin
import XCTest
@testable import ShrugCore
@testable import ShrugDaemon

/// Bytes the test must know without holding them: kept XORed with `mask`, so a search for the
/// real bytes never finds the test's own copy.
struct Masked {
    static let mask: UInt8 = 0x5C
    let name: String
    let bytes: [UInt8]

    init(_ name: String, maskedBytes: [UInt8]) {
        self.name = name
        bytes = maskedBytes
    }

    init(_ name: String, key: SymmetricKey) {
        self.init(name, maskedBytes: key.withUnsafeBytes { $0.map { $0 ^ Masked.mask } })
    }

    /// Text that isn't secret, masked so it can be joined to bytes that are.
    init(text: String) {
        self.init(text, maskedBytes: text.utf8.map { $0 ^ Masked.mask })
    }

    /// The lowercase hex form of the same bytes, masked too.
    func hex(_ name: String) -> Masked {
        let digits = Array("0123456789abcdef".utf8)
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count * 2)
        for b in bytes {
            out.append(digits[Int((b ^ Masked.mask) >> 4)] ^ Masked.mask)
            out.append(digits[Int((b ^ Masked.mask) & 0x0F)] ^ Masked.mask)
        }
        return Masked(name, maskedBytes: out)
    }

    /// A password nobody else has, made masked: letters and digits, so it needs no escaping in JSON.
    static func randomPassword(_ name: String, length: Int) -> Masked {
        let letters = Array("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789".utf8)
        return Masked(name, maskedBytes: (0..<length).map { _ in letters.randomElement()! ^ Masked.mask })
    }

    /// The real bytes, only for as long as `body` runs, in a buffer overwritten afterwards.
    func withPlain<T>(_ body: (UnsafeRawBufferPointer) throws -> T) rethrows -> T {
        let plain = UnsafeMutableRawBufferPointer.allocate(byteCount: max(bytes.count, 1), alignment: 1)
        defer {
            memset_s(plain.baseAddress, plain.count, 0, plain.count)
            plain.deallocate()
        }
        for (i, b) in bytes.enumerated() { plain[i] = b ^ Masked.mask }
        return try body(UnsafeRawBufferPointer(rebasing: plain[0..<bytes.count]))
    }
}

/// Searches this process's own memory for secrets, without ever holding them in the clear:
/// each page is copied into a buffer of the search's own and XORed there, and the needles are
/// masked the same way, so the real bytes only ever appear in the memory being searched.
enum MemorySearch {
    struct Hit: CustomStringConvertible {
        let name: String
        let address: UInt64
        let tag: UInt32
        var description: String { "\(name) at 0x\(String(address, radix: 16)) (region tag \(tag))" }
    }

    /// Second mask, applied to the copied pages. The needles are the references XORed with both,
    /// so a page XORed with this one matches a needle exactly where it holds the real bytes.
    static let pageMask: UInt8 = 0xA3

    static var underThreadSanitizer: Bool {
        dlsym(UnsafeMutableRawPointer(bitPattern: -2), "__tsan_init") != nil // RTLD_DEFAULT
    }

    static func find(_ secrets: [Masked]) -> [Hit] {
        let task = mach_task_self_
        let pageSize = Int(vm_page_size)
        let chunkPages = 256
        let longest = secrets.map(\.bytes.count).max() ?? 0
        precondition(longest > 0 && longest < pageSize)

        // The search's own buffers, skipped below: the copied pages and the needles.
        let chunk = UnsafeMutableRawBufferPointer.allocate(byteCount: (chunkPages + 1) * pageSize, alignment: pageSize)
        let needles = UnsafeMutableRawBufferPointer.allocate(byteCount: secrets.reduce(0) { $0 + $1.bytes.count },
                                                             alignment: 16)
        let states = UnsafeMutableBufferPointer<Int32>.allocate(capacity: chunkPages)
        defer {
            memset_s(chunk.baseAddress, chunk.count, 0, chunk.count)
            memset_s(needles.baseAddress, needles.count, 0, needles.count)
            chunk.deallocate()
            needles.deallocate()
            states.deallocate()
        }
        var ranges: [(start: Int, count: Int, name: String)] = []
        var at = 0
        for s in secrets {
            for (i, b) in s.bytes.enumerated() { needles[at + i] = b ^ Masked.mask ^ pageMask }
            ranges.append((at, s.bytes.count, s.name))
            at += s.bytes.count
        }
        let own = [chunk, needles].map { (UInt64(UInt(bitPattern: $0.baseAddress)), UInt64($0.count)) }
        func isOwn(_ address: UInt64) -> Bool { own.contains { address >= $0.0 && address < $0.0 + $0.1 } }

        var hits: [Hit] = []
        // Copies `count` bytes at `address` and looks for every needle in them.
        func search(_ address: UInt64, _ count: Int, tag: UInt32) {
            var copied: mach_vm_size_t = 0
            guard mach_vm_read_overwrite(task, address, mach_vm_size_t(count),
                                         mach_vm_address_t(UInt(bitPattern: chunk.baseAddress)), &copied) == KERN_SUCCESS
            else { return }
            let n = Int(copied)
            let words = chunk.baseAddress!.assumingMemoryBound(to: UInt64.self)
            let wordMask = UInt64(pageMask) &* 0x0101_0101_0101_0101
            // Not `for i in 0..<…`: over the whole process's memory that takes seconds in a debug build.
            var word = 0
            while word < n / 8 {
                words[word] ^= wordMask
                word += 1
            }
            for i in (n / 8 * 8)..<n { chunk[i] ^= pageMask }
            for r in ranges {
                var from = chunk.baseAddress!
                var left = n
                while left >= r.count, let found = memmem(from, left, needles.baseAddress! + r.start, r.count) {
                    let offset = found - chunk.baseAddress!
                    let hit = address + UInt64(offset)
                    if !isOwn(hit) { hits.append(Hit(name: r.name, address: hit, tag: tag)) }
                    from = found + 1
                    left = n - offset - 1
                }
            }
        }

        var address: mach_vm_address_t = 0
        var depth: natural_t = 0
        while true {
            var size: mach_vm_size_t = 0
            var info = vm_region_submap_info_data_64_t()
            var infoCount = mach_msg_type_number_t(
                MemoryLayout<vm_region_submap_info_data_64_t>.size / MemoryLayout<natural_t>.size)
            let kr = withUnsafeMutablePointer(to: &info) {
                $0.withMemoryRebound(to: Int32.self, capacity: Int(infoCount)) {
                    mach_vm_region_recurse(task, &address, &size, &depth, $0, &infoCount)
                }
            }
            guard kr == KERN_SUCCESS else { break }
            if info.is_submap != 0 {
                depth += 1
                continue
            }
            defer { address += size }
            // Secrets only ever land in memory the process can write: heap, stacks, globals.
            let readWrite = VM_PROT_READ | VM_PROT_WRITE
            guard info.protection & readWrite == readWrite, info.share_mode != SM_EMPTY,
                  info.pages_resident > 0 || info.pages_swapped_out > 0
            else { continue }
            // Only the pages that hold something: present, or compressed. Untouched ones are zeros,
            // and reading them would make the kernel fill them in.
            let filled = VM_PAGE_QUERY_PAGE_PRESENT | VM_PAGE_QUERY_PAGE_PAGED_OUT
            let pages = UInt64(size) / UInt64(pageSize)
            var page: UInt64 = 0
            while page < pages {
                let batch = min(UInt64(chunkPages), pages - page)
                var got = mach_vm_size_t(batch)
                let start = address + page * UInt64(pageSize)
                guard mach_vm_page_range_query(task, start, batch * UInt64(pageSize),
                                               mach_vm_address_t(UInt(bitPattern: states.baseAddress)), &got) == KERN_SUCCESS
                else { break }
                // Runs of pages with content. A run that ends at the batch's end takes a little of
                // the next page too, so a needle across the two is still found.
                var i = 0
                while i < Int(got) {
                    guard states[i] & filled != 0 else { i += 1; continue }
                    var j = i
                    while j < Int(got), states[j] & filled != 0 { j += 1 }
                    let extra = (j == Int(got) && page + batch < pages) ? longest - 1 : 0
                    search(start + UInt64(i * pageSize), (j - i) * pageSize + extra, tag: info.user_tag)
                    i = j
                }
                page += batch
            }
        }
        return hits
    }
}

/// Locked means no keys in memory (see Engine), and the Shrug password, which opens everything
/// and can't be changed, isn't left behind either. Nor is the passphrase of an SSH key.
final class MemoryTests: ShrugTestCase {
    func testLockingLeavesNoKeyOrPasswordInMemory() throws {
        try XCTSkipIf(MemorySearch.underThreadSanitizer,
                      "Thread Sanitizer brings its own malloc, which doesn't clear freed blocks as macOS does, so the search would find small copies that macOS clears in a normal run")
        // Long enough that Swift keeps it outside the String value, as a real password would be.
        let secret = Masked.randomPassword("the password", length: 24)
        let touch = FakeTouchID()
        let a = mac("a", touchID: touch)
        _ = try secret.withPlain {
            try a.engine.setup(storage, nil, password: String(decoding: $0, as: UTF8.self), deviceName: "a", create: true)
        }
        let master = Masked("the master key", key: a.store.keys.master)
        let local = Masked("the local key", key: a.store.localKey)
        let disk = Masked("the disk key", key: ShrugCrypto.subkey(a.store.localKey, "shrug-disk-v1"))
        try a.write("synced/key", Data("secret".utf8))
        _ = try secret.withPlain { try a.engine.createGroup("prod", password: String(decoding: $0, as: UTF8.self)) }
        let group = Masked("the group's key", key: try secret.withPlain {
            try XCTUnwrap(a.engine.knownGroup("prod")).record.keyring.open(password: String(decoding: $0, as: UTF8.self))
        })
        let shared = Masked("the group's content key", key: try XCTUnwrap(a.store.sharedKey("prod/synced/key")))
        for path in ["prod/synced/key", "prod/synced/locked"] { try a.write(path, Data("secret".utf8)) }
        a.engine.lockNow("test")

        try a.engine.unlock(password: nil)
        XCTAssertEqual(touch.prompts, ["unlock your vault"], "the fingerprint unlocked")
        XCTAssertEqual(try a.text("synced/key"), "secret")
        a.engine.lockNow("test")

        // `shrug unlock`, as the command line sends it, from a buffer overwritten once written.
        let socket = "/tmp/shrug-test-\(UUID().uuidString.prefix(8)).sock"
        let server = IPCServer(socket: socket, engine: a.engine)
        try server.start()
        let request = Masked("request", maskedBytes: Masked(text: #"{"cmd":"unlock","args":{"password":""#).bytes
                             + secret.bytes + Masked(text: "\"}}\n").bytes)
        let fd = try UnixSocket.connect(socket)
        request.withPlain { line in
            var sent = 0
            while sent < line.count {
                let n = Darwin.write(fd, line.baseAddress! + sent, line.count - sent)
                if n <= 0 { break }
                sent += n
            }
        }
        let answer = UnixSocket.readLine(fd, limit: 1 << 20).flatMap { try? JSONFile.decode(IPCResponse.self, from: $0) }
        close(fd)
        server.stop()
        XCTAssertEqual(answer?.message, "Unlocked")
        XCTAssertEqual(try a.text("synced/key"), "secret")
        // Files of a group opened by themselves: each has its own key until it's locked, and the
        // group's keys don't stay.
        func open(_ path: String) throws -> Masked {
            _ = try a.engine.unlockFile(path, password: nil)
            XCTAssertEqual(try a.text(path), "secret")
            guard case .file(let key?)? = a.engine.access.key(path, for: nil, use: .read) else {
                throw ShrugError("\(path) isn't open")
            }
            return Masked("the key of \(path)", key: key.key)
        }
        let file = try open("prod/synced/key")
        let locked = try open("prod/synced/locked")
        _ = try a.engine.lockFile("prod/synced/locked")
        // Of the fixture passphrase_random, which nothing else uses.
        let passphrase = Masked("the passphrase", maskedBytes: [
            8, 40, 12, 53, 56, 26, 11, 26, 5, 23, 30, 54, 48, 45, 16, 16, 56, 19, 13, 101, 108, 5, 104, 48,
        ])
        let privateKey = Masked("the private key", maskedBytes: [
            151, 124, 74, 201, 190, 158, 187, 201, 38, 247, 186, 242, 18, 21, 154, 198,
            163, 55, 140, 97, 254, 48, 249, 224, 198, 38, 229, 48, 41, 22, 236, 58,
        ])
        try put(sshFixture("passphrase_random"), a, "synced/ssh/id")
        a.engine.prompter = FakePrompter { _ in passphrase.withPlain { .passphrase(String(decoding: $0, as: UTF8.self)) } }
        let key = try XCTUnwrap(a.engine.agent.identities().first)
        XCTAssertNotNil(a.engine.agent.sign(challenge, with: key.blob, for: ssh()))
        // Unlocked, the master key is in memory: a search that misses it would prove nothing below. An SSH
        // key's passphrase stays that long too, but the private key only while it signs.
        XCTAssertEqual(Set(MemorySearch.find([master, file, passphrase, privateKey, locked, group, shared]).map(\.name)),
                       [master.name, file.name, passphrase.name],
                       "a key that should be gone is here, or the search itself is broken")
        a.engine.lockNow("test")
        XCTAssertFalse(a.engine.isUnlocked)

        let hits = MemorySearch.find([master, local, disk, disk.hex("the disk key in hex"), secret, file, group, shared,
                                      passphrase, privateKey])
        XCTAssertTrue(hits.isEmpty, "left in memory after locking: \(hits)")
    }
}

import Foundation

/// Memory for something secret, such as a passphrase. Overwritten when nothing uses it any more.
public final class SecretBytes: @unchecked Sendable {
    let raw: UnsafeMutableRawBufferPointer

    init(count: Int) {
        raw = .allocate(byteCount: count, alignment: 8)
        memset_s(raw.baseAddress, count, 0, count)
    }

    public convenience init(_ text: String) {
        var text = text
        self.init(count: text.utf8.count)
        text.withUTF8 { raw.copyMemory(from: UnsafeRawBufferPointer($0)) }
    }

    deinit {
        memset_s(raw.baseAddress, raw.count, 0, raw.count)
        raw.deallocate()
    }
}

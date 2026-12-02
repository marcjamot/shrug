import Darwin
import Foundation

/// Overwrites secrets (the Shrug password, as it comes over the socket) before their memory is
/// given back. macOS clears small blocks when they are freed, but not larger ones.
public enum Wipe {
    /// memset_s, which the compiler may not drop even though nothing reads the bytes again.
    public static func bytes(_ buffer: UnsafeMutableRawBufferPointer) {
        guard let base = buffer.baseAddress, buffer.count > 0 else { return }
        memset_s(base, buffer.count, 0, buffer.count)
    }

    /// Overwrites the bytes where they are and empties `data`. Through the shared storage on
    /// purpose: a mutable access would first copy bytes another Data still shares, and overwrite
    /// the copy. (Data keeps up to 14 bytes inline, out of reach here; nothing secret is that short.)
    public static func data(_ data: inout Data) {
        data.withUnsafeBytes { bytes(UnsafeMutableRawBufferPointer(mutating: $0)) }
        data = Data()
    }
}

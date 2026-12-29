import Foundation
import Security

/// RSA through the Security framework, which takes keys as PKCS#1 (RFC 8017, appendix A.1).
enum RSA {
    /// As in ssh, which accepts no larger modulus.
    static let maxModulusBytes = 16384 / 8

    static func algorithm(_ name: String) -> SecKeyAlgorithm? {
        switch name {
        case "rsa-sha2-256": return .rsaSignatureMessagePKCS1v15SHA256
        case "rsa-sha2-512": return .rsaSignatureMessagePKCS1v15SHA512
        default: return nil
        }
    }

    static func key(pkcs1: Data, isPrivate: Bool) -> SecKey? {
        SecKeyCreateWithData(pkcs1 as CFData, [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: isPrivate ? kSecAttrKeyClassPrivate : kSecAttrKeyClassPublic,
        ] as CFDictionary, nil)
    }

    static func publicPKCS1(modulus: Data, exponent: Data) -> Data { sequence([modulus, exponent]) }

    /// OpenSSH leaves out the two exponents d mod (p-1) and d mod (q-1), which PKCS#1 needs.
    /// The caller overwrites the result.
    static func privatePKCS1(n: Data, e: Data, d: Data, p: Data, q: Data, qInverse: Data) -> Data {
        var dp = remainder(of: d, moduloOneLessThan: p)
        var dq = remainder(of: d, moduloOneLessThan: q)
        defer {
            dp.wipe()
            dq.wipe()
        }
        return sequence([Data(), n, e, d, p, q, dp, dq, qInverse])
    }

    /// The modulus and exponent of a key's public half.
    static func publicNumbers(of key: SecKey) -> (modulus: Data, exponent: Data)? {
        guard let half = SecKeyCopyPublicKey(key),
              let der = SecKeyCopyExternalRepresentation(half, nil) as Data?,
              let numbers = derValue(der, tag: 0x30)?.value,
              let modulus = derValue(numbers, tag: 0x02),
              let exponent = derValue(modulus.rest, tag: 0x02) else { return nil }
        return (modulus.value.drop { $0 == 0 }, exponent.value.drop { $0 == 0 })
    }

    private static func derValue(_ data: Data, tag: UInt8) -> (value: Data, rest: Data)? {
        var rest = data
        guard rest.popFirst() == tag, let first = rest.popFirst() else { return nil }
        var length = Int(first)
        if first >= 0x80 {
            guard first <= 0x84 else { return nil }
            length = 0
            for _ in 0..<(first & 0x7F) {
                guard let next = rest.popFirst() else { return nil }
                length = length << 8 | Int(next)
            }
        }
        guard length <= rest.count else { return nil }
        return (rest.prefix(length), rest.dropFirst(length))
    }

    /// A DER sequence of numbers. The buffers get their full size at once: growing would leave
    /// copies of the secret numbers behind.
    private static func sequence(_ numbers: [Data]) -> Data {
        let room = numbers.reduce(16) { $0 + $1.count + 8 }
        var body = Data(capacity: room)
        for number in numbers.map({ $0.drop { $0 == 0 } }) {
            let needsZero = (number.first ?? 0x80) & 0x80 != 0
            body.append(0x02)
            appendLength(number.count + (needsZero ? 1 : 0), to: &body)
            if needsZero { body.append(0) }
            body.append(number)
        }
        defer { body.wipe() }
        var out = Data(capacity: room)
        out.append(0x30)
        appendLength(body.count, to: &out)
        out.append(body)
        return out
    }

    private static func appendLength(_ length: Int, to out: inout Data) {
        if length < 0x80 {
            out.append(UInt8(length))
        } else if length < 0x100 {
            out.append(contentsOf: [0x81, UInt8(length)])
        } else {
            out.append(contentsOf: [0x82, UInt8(length >> 8), UInt8(length & 0xFF)])
        }
    }

    /// `value` mod (`prime` - 1), one bit at a time. Takes the same steps whatever the bits are.
    static func remainder(of value: Data, moduloOneLessThan prime: Data) -> Data {
        // Least significant first, with room for the bit that doubling can carry out.
        let words = (prime.count + 7) / 8 + 1
        var modulus = [UInt64](repeating: 0, count: words)
        var remainder = modulus
        var reduced = modulus
        defer {
            for i in 0..<words {
                modulus[i] = 0
                remainder[i] = 0
                reduced[i] = 0
            }
        }
        for (i, byte) in prime.reversed().enumerated() { modulus[i / 8] |= UInt64(byte) << (i % 8 * 8) }
        modulus[0] &= ~1 // a prime is odd
        for byte in value {
            for bit in (0..<8).reversed() {
                var carry = UInt64(byte >> bit & 1)
                var borrow: UInt64 = 0
                for i in 0..<words {
                    let doubled = remainder[i] << 1 | carry
                    carry = remainder[i] >> 63
                    remainder[i] = doubled
                    let (a, under1) = doubled.subtractingReportingOverflow(modulus[i])
                    let (b, under2) = a.subtractingReportingOverflow(borrow)
                    reduced[i] = b
                    borrow = under1 || under2 ? 1 : 0
                }
                let keep = 0 &- borrow // all ones if the modulus didn't fit
                for i in 0..<words { remainder[i] = remainder[i] & keep | reduced[i] & ~keep }
            }
        }
        var out = Data(count: prime.count)
        for i in 0..<prime.count { out[prime.count - 1 - i] = UInt8(truncatingIfNeeded: remainder[i / 8] >> (i % 8 * 8)) }
        return out
    }
}

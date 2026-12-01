import Foundation

/// HDSet `communicate::FPGAProtocol` frame (builder FUN_00554450, see docs/PROTOCOL.md):
///
///     55 55 55 55 55 55 55 D5 | b0 b1 b2 | w1 u16 BE | w2 u16 BE | len u16 BE | data[len] | CRC32 LE
///
/// CRC-32/IEEE (zlib) over everything after D5. `len` is 0x0010 (16 bytes) or 0x0200 (512 bytes, zero-padded).
/// What b0/b1/b2/w1/w2 mean (port, card index, register, read/write) is NOT known yet.
public struct FPGAFrame: Equatable, Sendable {
    public static let preamble: [UInt8] = [0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0xD5]

    public var b0: UInt8, b1: UInt8, b2: UInt8
    public var w1: UInt16, w2: UInt16
    public var data: Data

    public init(b0: UInt8, b1: UInt8 = 0, b2: UInt8 = 0, w1: UInt16 = 0, w2: UInt16 = 0, data: Data = Data()) {
        self.b0 = b0; self.b1 = b1; self.b2 = b2; self.w1 = w1; self.w2 = w2; self.data = data
    }

    /// Same sizing rules as HDSet: empty -> 16 zero bytes; b0 == 1 -> first 16 bytes; else pad to 512.
    public func encode() -> Data {
        var block: Data
        if data.isEmpty { block = Data(count: 16) }
        else if b0 == 1 && data.count >= 16 { block = data.prefix(16) }
        else if data.count < 512 { block = data + Data(count: 512 - data.count) }
        else { block = data }
        let len: UInt16 = block.count == 16 ? 0x0010 : 0x0200
        var body = Data([b0, b1, b2, UInt8(w1 >> 8), UInt8(w1 & 0xFF), UInt8(w2 >> 8), UInt8(w2 & 0xFF),
                         UInt8(len >> 8), UInt8(len & 0xFF)])
        body.append(block)
        let c = CRC32.compute(body)
        return Data(Self.preamble) + body + Data([UInt8(c & 0xFF), UInt8(c >> 8 & 0xFF), UInt8(c >> 16 & 0xFF), UInt8(c >> 24)])
    }

    public enum DecodeError: Error, Equatable { case tooShort, badPreamble, badLength, badCRC }

    public static func decode(_ d: Data) throws(DecodeError) -> FPGAFrame {
        let b = [UInt8](d)
        guard b.count >= 8 + 9 + 4 else { throw .tooShort }
        guard Array(b[0..<8]) == preamble else { throw .badPreamble }
        let len = Int(UInt16(b[15]) << 8 | UInt16(b[16]))
        // Data longer than 512 is appended unpadded, so trust the buffer size, not just `len`.
        let bodyEnd = b.count - 4
        guard bodyEnd >= 17 + min(len, 16) else { throw .badLength }
        let body = Data(b[8..<bodyEnd])
        let got = UInt32(b[bodyEnd]) | UInt32(b[bodyEnd+1]) << 8 | UInt32(b[bodyEnd+2]) << 16 | UInt32(b[bodyEnd+3]) << 24
        guard CRC32.compute(body) == got else { throw .badCRC }
        return FPGAFrame(b0: b[8], b1: b[9], b2: b[10],
                         w1: UInt16(b[11]) << 8 | UInt16(b[12]), w2: UInt16(b[13]) << 8 | UInt16(b[14]),
                         data: Data(b[17..<bodyEnd]))
    }
}

/// CRC-32/IEEE, reflected, poly 0xEDB88320, init/xorout 0xFFFFFFFF (same table as HDSet 0xf908d0 / zlib).
public enum CRC32 {
    static let table: [UInt32] = (0..<256).map { i in
        var c = UInt32(i)
        for _ in 0..<8 { c = c & 1 != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1 }
        return c
    }
    public static func compute(_ d: Data) -> UInt32 {
        var c: UInt32 = 0xFFFFFFFF
        for b in d { c = table[Int((c ^ UInt32(b)) & 0xFF)] ^ (c >> 8) }
        return ~c
    }
}

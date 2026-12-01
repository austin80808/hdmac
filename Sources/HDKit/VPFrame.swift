import Foundation

/// HDSet "VP" frame (builder FUN_00c72210, reply parser FUN_00b27c20; see docs/PROTOCOL.md).
///
///     request:  56 50 00 08 | cmd u16 BE |               len u16 BE | payload | sum16 BE | AA
///     reply:    56 50 00 0A | cmd u16 BE | status u16 BE | len u16 BE | payload | sum16 BE | AA
///
/// Byte 3 is the header length (8 or 10). sum16 = 16-bit sum of every byte before it, from 'V'.
public struct VPFrame: Equatable, Sendable {
    public static let trailer: UInt8 = 0xAA

    public var command: UInt16
    /// Present on replies (10-byte header). 0 = OK (FUN_00b27c20 requires 0).
    public var status: UInt16?
    public var payload: Data

    public init(command: UInt16, payload: Data = Data(), status: UInt16? = nil) {
        self.command = command; self.payload = payload; self.status = status
    }

    public var isReply: Bool { status != nil }
    public var headerLength: Int { status == nil ? 8 : 10 }
    /// Replies may set the high byte (0xFFAA accepted for 0xAA), so match on the low byte too.
    public func answers(_ request: UInt16) -> Bool { command == request || command & 0x00FF == request && command >> 8 == 0xFF }

    public func encode() -> Data {
        precondition(payload.count <= 0xFFFF, "VP payload too long")
        var d = Data([0x56, 0x50, 0x00, UInt8(headerLength)])
        d.append(contentsOf: be16(command))
        if let status { d.append(contentsOf: be16(status)) }
        d.append(contentsOf: be16(UInt16(payload.count)))
        d.append(payload)
        d.append(contentsOf: be16(Self.sum16(d)))
        d.append(Self.trailer)
        return d
    }

    public static func sum16<C: Collection>(_ bytes: C) -> UInt16 where C.Element == UInt8 {
        bytes.reduce(UInt16(0)) { $0 &+ UInt16($1) }
    }

    public enum DecodeError: Error, Equatable {
        case badMagic, badTrailer, badChecksum(expected: UInt16, got: UInt16)
    }
}

func be16(_ v: UInt16) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xFF)] }

/// Pulls whole VP frames (requests or replies) out of a byte stream.
public struct VPFrameParser: Sendable {
    private var buf = [UInt8]()
    public private(set) var droppedBytes = 0
    public init() {}

    public mutating func feed(_ data: Data) -> [Result<VPFrame, VPFrame.DecodeError>] {
        buf.append(contentsOf: data)
        var out: [Result<VPFrame, VPFrame.DecodeError>] = []
        while true {
            guard let start = findMagic() else {
                let keep = min(buf.count, 3)
                droppedBytes += buf.count - keep
                buf = Array(buf.suffix(keep)); break
            }
            if start > 0 { droppedBytes += start; buf.removeFirst(start) }
            let hl = Int(buf[3])
            guard buf.count >= hl else { break }
            let cmd = UInt16(buf[4]) << 8 | UInt16(buf[5])
            let status: UInt16? = hl == 10 ? UInt16(buf[6]) << 8 | UInt16(buf[7]) : nil
            let len = Int(UInt16(buf[hl - 2]) << 8 | UInt16(buf[hl - 1]))
            let total = hl + len + 3
            guard buf.count >= total else { break }
            let frame = Array(buf[0..<total])
            buf.removeFirst(total)
            let got = UInt16(frame[hl + len]) << 8 | UInt16(frame[hl + len + 1])
            let want = VPFrame.sum16(frame[0..<(hl + len)])
            if frame[total - 1] != VPFrame.trailer { out.append(.failure(.badTrailer)); continue }
            if got != want { out.append(.failure(.badChecksum(expected: want, got: got))); continue }
            out.append(.success(VPFrame(command: cmd, payload: Data(frame[hl..<(hl + len)]), status: status)))
        }
        return out
    }

    /// `56 50 00 08` or `56 50 00 0A`.
    private func findMagic() -> Int? {
        guard buf.count >= 4 else { return nil }
        for i in 0...(buf.count - 4) where buf[i] == 0x56 && buf[i+1] == 0x50 && buf[i+2] == 0 && (buf[i+3] == 8 || buf[i+3] == 10) {
            return i
        }
        return nil
    }
}

/// VP commands recovered so far. Meanings for other ids seen in HDSet are unknown.
public enum VPCommand {
    /// Device-ID query; empty payload. Literal frame in FUN_00b29940.
    public static let getDeviceID: UInt16 = 0x00AA
    /// Serial COM baud rates HDSet tries, in order (static init 0x47c5a0).
    public static let serialBauds = [115200, 256000]
    /// Serial discovery probe / device-info query: empty payload (0xb23a60), sent at 115200 then 256000 baud.
    public static let probe: UInt16 = 0x0000
    /// Brightness for VP6/8/10/12, VP2060, VP3060, VP4060, VP620A/820A: payload `03 <value 1-100> <auto 0/1>`.
    /// Other models use sending-card command 0x13 (payload not decoded). VP 0x90 exists in HDSet but is unreachable.
    public static let brightnessA9: UInt16 = 0x00A9

    public static func brightnessA9(percent: Int, auto: Bool) -> VPFrame {
        VPFrame(command: brightnessA9, payload: Data([0x03, UInt8(clamping: max(0, min(100, percent))), auto ? 1 : 0]))
    }
}

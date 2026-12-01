import Foundation

/// Finds every VP, FPGA and hdrpc frame in an arbitrary byte dump (serial log, TCP stream, pcap payloads).
public enum ScannedFrame: Sendable {
    case vp(offset: Int, VPFrame)
    case fpga(offset: Int, length: Int, FPGAFrame)
    case rpc(offset: Int, HDRPCFrame)

    public var offset: Int {
        switch self { case .vp(let o, _), .fpga(let o, _, _), .rpc(let o, _): o }
    }

    public var summary: String {
        switch self {
        case .vp(let o, let f):
            let name = VPCommand.name(f.command).map { " (\($0))" } ?? ""
            let st = f.status.map { String(format: " status=0x%04X", $0) } ?? ""
            return String(format: "@%06d VP %@ cmd=0x%04X%@%@ len=%d  %@", o, f.isReply ? "reply  " : "request",
                          f.command, name, st, f.payload.count,
                          f.payload.prefix(32).spacedHex + (f.payload.count > 32 ? " …" : ""))
        case .fpga(let o, let n, let f):
            let nz = f.data.lastIndex(where: { $0 != 0 }).map { f.data.prefix(upTo: $0 + 1) } ?? Data()
            return String(format: "@%06d FPGA %@ | port=%02X card=%02X group=%04X block=%d  %@", o,
                          f.label, f.b1, f.b2, f.w2, n - 21,
                          nz.prefix(32).spacedHex + (nz.count > 32 ? " …" : ""))
        case .rpc(let o, let f):
            return String(format: "@%06d RPC %@ code=%d  %@", o, f.type == HDRPCFrame.request ? "request " : "response",
                          f.code, String(decoding: f.json.prefix(200), as: UTF8.self))
        }
    }
}

public enum FrameScanner {
    public static func scan(_ data: Data) -> [ScannedFrame] {
        let b = [UInt8](data)
        var out: [ScannedFrame] = []
        var i = 0
        while i + 8 <= b.count {
            if b[i] == 0x56, b[i+1] == 0x50, b[i+2] == 0x00, b[i+3] == 8 || b[i+3] == 10 {
                let hl = Int(b[i+3])
                if i + hl <= b.count {
                    let len = Int(UInt16(b[i+hl-2]) << 8 | UInt16(b[i+hl-1]))
                    let end = min(b.count, i + hl + len + 3)
                    var p = VPFrameParser()
                    if case .success(let f)? = p.feed(Data(b[i..<end])).first {
                        out.append(.vp(offset: i, f)); i = end; continue
                    }
                }
            }
            if b[i] == 0x55, b[i+1] == 0xAA, b[i+2] == 0x55, b[i+3] == 0xAA,
               let (f, used) = HDRPCFrame.decode(Data(b[i...])) {
                out.append(.rpc(offset: i, f)); i += used; continue
            }
            if b[i] == 0x55, Array(b[i..<(i+8)]) == FPGAFrame.preamble, i + 17 <= b.count {
                let len = Int(UInt16(b[i+15]) << 8 | UInt16(b[i+16]))
                let total = 8 + 9 + len + 4
                if i + total <= b.count, let f = try? FPGAFrame.decode(Data(b[i..<(i + total)])) {
                    out.append(.fpga(offset: i, length: total, f)); i += total; continue
                }
            }
            i += 1
        }
        return out
    }
}

public extension VPCommand {
    static func name(_ cmd: UInt16) -> String? {
        switch cmd & 0x00FF == 0xAA ? 0xAA : cmd {
        case getDeviceID: "device ID"
        case brightnessA9: "brightness A9"
        case brightness90: "brightness 90"
        default: nil
        }
    }
}

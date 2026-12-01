import Foundation

/// A receiving card's parameter tables, keyed by FPGA W1 table id
/// (docs/PROTOCOL.md "Receiving-card parameter path"):
///   1 basic parameters (512 B) · 2 scan table (512 B) · 3 gamma (512 B)
///   4 trace table (chunked, ≤ 0x1000 B on send) · 5 / 0x15 connection tables (chunked)
public struct ReceivingConfig: Equatable, Sendable {
    public var tables: [UInt16: Data]
    public init(tables: [UInt16: Data] = [:]) { self.tables = tables }

    public static let names: [UInt16: String] = [
        1: "basic", 2: "scan", 3: "gamma", 4: "trace", 5: "connection", 0x15: "connection-2",
        0: "sender layout", 0x22: "sender layout (rest)",
    ]
    /// Tables HDSet writes back per port (sender-side 0 / 0x22 are excluded).
    public static let writable: [UInt16] = [1, 2, 3, 4, 5, 0x15]
    public static let block = 512
    public static let traceSendCap = 0x1000

    public var summary: String {
        tables.keys.sorted().map { "\(Self.names[$0] ?? String(format: "0x%X", $0)) \(tables[$0]!.count) B" }.joined(separator: " · ")
    }

    /// FPGA frames to send this config to one port (B2 = card or 0xFF for all), in HDSet's order.
    public func sendFrames(port: UInt8, card: UInt8 = CardAddress.allCards, save: Bool) -> [FPGAFrame] {
        var out: [FPGAFrame] = []
        for id in Self.writable {
            guard var d = tables[id], !d.isEmpty else { continue }
            if id == 4 { d = d.prefix(Self.traceSendCap) }
            let chunks = stride(from: 0, to: d.count, by: Self.block).map { d[$0..<min($0 + Self.block, d.count)] }
            for (i, c) in chunks.enumerated() {
                out.append(FPGAFrame(b0: FPGAClass.paramData.rawValue, b1: port, b2: card, w1: id,
                                     w2: id >= 4 ? UInt16(i) : 0, data: Data(c)))
            }
        }
        if save {
            out.append(FPGAFrame(b0: FPGAClass.control.rawValue, b1: port, b2: card, w1: FPGAControl.saveParamsToReceivingCard.rawValue))
            out.append(FPGAFrame(b0: FPGAClass.control.rawValue, b1: port, b2: 0, w1: FPGAControl.cascadedAsyncNotify.rawValue))
        }
        return out
    }

    /// Reassembles read-back replies: per table id, data ordered by W2 (chunk index).
    public static func assemble(_ replies: [FPGAFrame]) -> ReceivingConfig {
        var parts: [UInt16: [UInt16: Data]] = [:]
        for r in replies { parts[r.w1, default: [:]][r.w2] = r.data }
        var t: [UInt16: Data] = [:]
        for (id, chunks) in parts { t[id] = chunks.keys.sorted().reduce(Data()) { $0 + chunks[$1]! } }
        return ReceivingConfig(tables: t)
    }
}

public extension ParamSnapshot {
    init(source: String, port: Int, index: Int, config: ReceivingConfig, takenAt: Date = .now) {
        self.init(takenAt: takenAt, source: source, port: port, index: index, bytes: config.tables[1] ?? Data())
        format = "hdmac-recv-params/2"
        tables = Dictionary(uniqueKeysWithValues: config.tables.map { (String($0.key), $0.value.hex) })
    }

    /// All tables; a v1 snapshot (single block) is treated as table 1 (basic).
    var config: ReceivingConfig {
        guard let t = tables else { return ReceivingConfig(tables: [1: bytes]) }
        return ReceivingConfig(tables: Dictionary(uniqueKeysWithValues: t.compactMap { k, v in
            UInt16(k).flatMap { id in Data(hex: v).map { (id, $0) } } }))
    }
}

public extension Controller {
    /// Read-back (B0=1, W1=2, B1=port, B2=card): 6000 ms for the first reply, then a 500 ms
    /// silence window re-armed on each reply, as HDSet does. No end-of-set marker exists.
    func readConfig(_ a: CardAddress) async throws -> ReceivingConfig {
        try await send(FPGAFrame.control(.readBackReceivingParams, a).encode())
        let accept: (FPGAFrame) -> Bool = { $0.b0 != FPGAClass.control.rawValue && $0.replyPort == a.port & 7 && $0.b2 == a.card }
        var replies = try await collect(for: .milliseconds(6000), until: { $0.contains(where: accept) }).filter(accept)
        guard !replies.isEmpty else { throw Failure.timeout("read back") }
        while true {
            let more = try await collect(for: .milliseconds(500), until: { $0.contains(where: accept) }).filter(accept)
            if more.isEmpty { break }
            replies += more
        }
        return ReceivingConfig.assemble(replies)
    }

    /// Sends tables to RAM; with `save`, follows with save (W1=3) and notify (W1=7) like HDSet.
    /// HDSet sends without per-frame acks; replies, if any, are drained.
    func writeConfig(_ cfg: ReceivingConfig, port: UInt8, card: UInt8 = CardAddress.allCards, save: Bool) async throws -> Int {
        let frames = cfg.sendFrames(port: port, card: card, save: save)
        for f in frames {
            try await send(f.encode())
            _ = try await collect(for: .milliseconds(20))
        }
        return frames.count
    }
}

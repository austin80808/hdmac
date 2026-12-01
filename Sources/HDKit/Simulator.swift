import Foundation

/// A fake controller that answers the frames HDKit knows. Built from the same static-analysis
/// notes as the client, so it proves the code paths work end to end — not that real hardware agrees.
public final class SimulatedController: @unchecked Sendable {
    public var name = "HDSim-T901"
    public var typeCode: UInt8 = 0x10
    public var deviceID = "SIM0001HD"
    public private(set) var brightness = 80
    public private(set) var autoBrightness = false
    /// Per (port, card): tables by W1 id, chunks by W2; plus what's been saved.
    public private(set) var ram: [CardAddress: [UInt16: [UInt16: Data]]] = [:]
    public private(set) var flash: [CardAddress: [UInt16: [UInt16: Data]]] = [:]
    public var cardsPerPort = 4
    private let lock = NSLock()

    public init() {
        for c in 0..<UInt8(cardsPerPort) {
            let a = CardAddress(port: 0, card: c)
            func table(_ seed: Int) -> Data { Data((0..<512).map { UInt8(($0 * seed + Int(c)) & 0xFF) }) }
            ram[a] = [1: [0: table(7)], 2: [0: table(3)], 3: [0: table(1)], 4: [0: table(5), 1: table(11)]]
            flash[a] = ram[a]
        }
    }

    /// Discovery announce (type 4), version 0x01000001 so there is no variable tail.
    public func announce() -> Data {
        var b = [UInt8](repeating: 0, count: 0x4E)
        b[0] = 0x01; b[1] = 0x00; b[2] = 0x00; b[3] = 0x01   // version 0x01000001 LE
        b[4] = 0x04; b[5] = 0x00                              // type 4
        for i in 0..<15 { b[6 + i] = UInt8(0xA0 + i) }         // identity block (placeholder)
        b[0x15] = typeCode
        let nameBytes = Array(name.utf8.prefix(255))
        b[0x4D] = UInt8(nameBytes.count)
        return Data(b + nameBytes + [0])
    }

    /// Handles one inbound chunk; returns bytes to send back.
    public func handle(_ input: Data) -> Data {
        lock.lock(); defer { lock.unlock() }
        if input == DiscoveryPacket.probe { return announce() }
        var out = Data()
        for f in FrameScanner.scan(input) {
            switch f {
            case .vp(_, let r) where !r.isReply: out += reply(vp: r).encode()
            case .rpc(_, let r) where r.type == HDRPCFrame.request: out += reply(rpc: r).encode()
            case .fpga(_, _, let r): out += reply(fpga: r).map { $0.encode() }.reduce(Data(), +)
            default: break
            }
        }
        return out
    }

    func reply(vp r: VPFrame) -> VPFrame {
        switch r.command {
        case VPCommand.getDeviceID:
            let id = Array(deviceID.utf8)
            return VPFrame(command: r.command, payload: Data(be16(UInt16(id.count)) + id + [0, 0, 0, 0]), status: 0)
        case VPCommand.brightnessA9 where r.payload.count == 3:
            brightness = Int(r.payload[1]); autoBrightness = r.payload[2] != 0
            return VPFrame(command: r.command, status: 0)
        case VPCommand.probe:
            // Placeholder device-info payload: 3 FPGA version bytes, then name (real layout unknown).
            return VPFrame(command: r.command, payload: Data([0xF0, 0x01, 0x02] + Array(name.utf8)), status: 0)
        default:
            return VPFrame(command: r.command, status: 0x0001)   // unknown command
        }
    }

    func reply(rpc r: HDRPCFrame) -> HDRPCFrame {
        let id = (r.object?["id"] as? String) ?? ""
        let obj: [String: Any] = ["hdrpc": "1.0", "id": id, "method": r.object?["method"] ?? "", "result": ["id": deviceID]]
        return HDRPCFrame(type: HDRPCFrame.response, json: (try? JSONSerialization.data(withJSONObject: obj)) ?? Data())
    }

    func targets(_ port: UInt8, _ card: UInt8) -> [CardAddress] {
        card == CardAddress.allCards ? (0..<UInt8(cardsPerPort)).map { CardAddress(port: port, card: $0) }
                                     : [CardAddress(port: port, card: card)]
    }

    func reply(fpga r: FPGAFrame) -> [FPGAFrame] {
        let fb = { (w1: UInt16, card: UInt8, data: Data) in
            FPGAFrame(b0: FPGAClass.feedback.rawValue, b1: 0xF8 | (r.b1 & 7), b2: card, w1: w1, w2: r.w2, data: data)
        }
        switch (FPGAClass(rawValue: r.b0), r.w1) {
        case (.control?, FPGAControl.readBackReceivingParams.rawValue):
            let card = r.b2 == CardAddress.allCards ? 0 : r.b2
            let tables = ram[CardAddress(port: r.b1, card: card)] ?? [:]
            var out: [FPGAFrame] = []
            for id in tables.keys.sorted() { for w2 in tables[id]!.keys.sorted() {
                out.append(FPGAFrame(b0: FPGAClass.feedback.rawValue, b1: 0xF8 | (r.b1 & 7), b2: card, w1: id, w2: w2, data: tables[id]![w2]!))
            } }
            return out
        case (.control?, FPGAControl.saveParamsToReceivingCard.rawValue):
            for a in targets(r.b1, r.b2) { flash[a] = ram[a] }
            return []   // HDSet expects no per-frame reply
        case (.control?, FPGAControl.cascadedAsyncNotify.rawValue):
            return []
        case (.control?, FPGAControl.probeReceivingCard.rawValue):
            return (0..<UInt8(cardsPerPort)).map { fb(r.w1, $0, Data()) }
        case (.control?, 0x1C05), (.control?, 0x1C07):
            // Three 16-byte records in block 0; magic 5A A5 at [4..5].
            guard r.w2 == 0 else { return [] }
            var d = Data(count: 512); d[0] = 3; d[4] = 0x5A; d[5] = 0xA5
            for i in 0..<3 { for j in 0..<16 { d[0x10 + i * 16 + j] = UInt8((r.w1 == 0x1C05 ? 0x10 : 0x70) + i * 16 + j) } }
            return [FPGAFrame(b0: FPGAClass.feedback.rawValue, b1: 0xF8 | (r.b1 & 7), b2: r.b2, w1: BlockRead.replyCode, w2: r.w2, data: d)]
        case (.paramData?, 0x1405), (.paramData?, 0x1407), (.control?, 0):
            return []   // arm / barrier: no reply
        case (.paramData?, let id):
            for a in targets(r.b1, r.b2) {
                if r.w2 == 0 { ram[a, default: [:]][id] = [:] }   // a new send of this table starts at chunk 0
                ram[a, default: [:]][id, default: [:]][r.w2] = r.data
            }
            return []
        default:
            return []
        }
    }
}

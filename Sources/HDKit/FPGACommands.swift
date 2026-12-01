import Foundation

/// Field meanings recovered from HDSet's own frame dump (FPGAProtocol slot 14, FUN_00553460).
/// See docs/PROTOCOL.md "Receiving-card parameters (FPGA frame semantics)".
public enum FPGAClass: UInt8, Sendable {
    case control = 1      // host -> device request
    case paramData = 2    // host -> device parameter block
    case feedback = 3     // device -> host
}

public enum FPGAControl: UInt16, Sendable, CaseIterable {
    case probeReceivingCard = 0x0001
    case readBackReceivingParams = 0x0002
    case saveParamsToReceivingCard = 0x0003   // "solidify": RAM -> receiving-card flash
    case sendingCardStatus = 0x0004
    case fpgaTemperature = 0x0005
    case hdmiInput = 0x0006
    case cascadedAsyncNotify = 0x0007
    case probeSendingCard = 0x0008
    case lockFrame = 0x0010
    case unlockFrame = 0x0011
    case readSendingCardStatus = 0x00FF

    public var label: String {
        switch self {
        case .probeReceivingCard: "probe receiving card"
        case .readBackReceivingParams: "read back receiving-card params"
        case .saveParamsToReceivingCard: "save params to receiving card"
        case .sendingCardStatus: "sending-card status"
        case .fpgaTemperature: "FPGA temperature"
        case .hdmiInput: "HDMI input"
        case .cascadedAsyncNotify: "notify (after save)"
        case .probeSendingCard: "probe sending card"
        case .lockFrame: "lock frame"
        case .unlockFrame: "unlock frame"
        case .readSendingCardStatus: "read sending-card status"
        }
    }
}

/// W1 when B0 == 2. Order 1..5 is inferred (decompiler dropped the jump table).
public enum FPGAParamBlock: UInt16, Sendable {
    case basic = 1, scanTable = 2, gamma = 3, traceTable = 4, connection = 5, connection2 = 0x15

    public var label: String {
        switch self {
        case .basic: "basic params"; case .scanTable: "scan table"; case .gamma: "gamma"
        case .traceTable: "trace table"; case .connection: "connection relationship"
        case .connection2: "connection relationship (2)"
        }
    }
}

/// Which receiving card(s) a frame targets.
public struct CardAddress: Hashable, Sendable, Codable, CustomStringConvertible {
    public var port: UInt8          // sending-card net port (B1)
    public var card: UInt8          // receiving-card index on that port (B2); 0xFF = all
    public static let allCards: UInt8 = 0xFF
    public init(port: UInt8, card: UInt8) { self.port = port; self.card = card }
    public static func all(port: UInt8) -> CardAddress { .init(port: port, card: allCards) }
    public var description: String { "port \(port), " + (card == Self.allCards ? "all cards" : "card \(card)") }
}

public extension FPGAFrame {
    static func control(_ c: FPGAControl, _ a: CardAddress, group: UInt16 = 0) -> FPGAFrame {
        FPGAFrame(b0: FPGAClass.control.rawValue, b1: a.port, b2: a.card, w1: c.rawValue, w2: group)
    }
    static func params(_ block: FPGAParamBlock, _ a: CardAddress, data: Data, group: UInt16 = 0) -> FPGAFrame {
        FPGAFrame(b0: FPGAClass.paramData.rawValue, b1: a.port, b2: a.card, w1: block.rawValue, w2: group, data: data)
    }

    /// Codes recovered from HDSet 4.0.39 call sites ("Current receiving-card codes").
    static let knownCodes: [UInt16: String] = [
        0x1300: "receiver test", 0x1401: "correction coeff. view", 0x1402: "correction coeff. view",
        0x1403: "correction coeff. save", 0x1404: "correction coeff. save",
        0x1405: "lamp-board flash arm", 0x1C05: "lamp-board flash read",
        0x1406: "lamp-board layout", 0x1C06: "lamp-board layout read", 0x1408: "lamp-board ID write",
        0x1407: "card ID arm", 0x1C07: "card ID read",
        0x1420: "lamp-board layout set", 0x1430: "lamp-board layout commit",
        0xE280: "block reply",
    ]

    /// Replies encode the port as 0xF8 | p (FUN_00552da0); ports above 0x40 read as 0.
    var replyPort: UInt8 { b1 & 0xF8 == 0xF8 ? b1 & 0x07 : (b1 > 0x40 ? 0 : b1) }

    var label: String {
        if let k = Self.knownCodes[w1] { return k }
        return switch FPGAClass(rawValue: b0) {
        case .control: FPGAControl(rawValue: w1)?.label ?? String(format: "control 0x%04X", w1)
        case .paramData: FPGAParamBlock(rawValue: w1)?.label ?? String(format: "param block 0x%04X", w1)
        case .feedback: String(format: "feedback 0x%04X", w1)
        case nil: String(format: "class %d", b0)
        }
    }
}

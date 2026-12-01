import Foundation

/// Where a controller was found and how to reach it again.
public enum Endpoint: Hashable, Codable, Sendable, CustomStringConvertible {
    case serial(path: String, baud: Int)
    case net(host: String, port: UInt16, udp: Bool)

    public var description: String {
        switch self {
        case .serial(let p, let b): "\(p) @ \(b)"
        case .net(let h, let p, let u): "\(u ? "udp" : "tcp")://\(h):\(p)"
        }
    }
}

public struct SendCardInfo: Codable, Sendable, Hashable {
    public var model: String
    public var firmware: String
    public var serial: String?
    public var extra: [String: String] = [:]
    public init(model: String, firmware: String, serial: String? = nil, extra: [String: String] = [:]) {
        self.model = model; self.firmware = firmware; self.serial = serial; self.extra = extra
    }
}

public struct ReceiveCardStatus: Codable, Sendable, Hashable, Identifiable {
    public var id: String { "\(port)-\(index)" }
    public var port: Int
    public var index: Int
    public var model: String
    public var firmware: String
    public var temperatureC: Double?
    public var voltageV: Double?
    public var linkOK: Bool
    public init(port: Int, index: Int, model: String, firmware: String,
                temperatureC: Double? = nil, voltageV: Double? = nil, linkOK: Bool) {
        self.port = port; self.index = index; self.model = model; self.firmware = firmware
        self.temperatureC = temperatureC; self.voltageV = voltageV; self.linkOK = linkOK
    }
}

/// A saved receiving-card configuration: the raw parameter block plus where it came from.
/// Stored as JSON so it diffs cleanly in git.
public struct ParamSnapshot: Codable, Sendable, Equatable {
    public var format = "hdmac-recv-params/1"
    /// v2: every table by W1 id ("1" basic, "2" scan, "3" gamma, "4" trace, ...), hex.
    public var tables: [String: String]?
    public var takenAt: Date
    public var source: String
    public var port: Int
    public var index: Int
    public var bytesHex: String

    public init(takenAt: Date = .now, source: String, port: Int, index: Int, bytes: Data) {
        self.takenAt = takenAt; self.source = source; self.port = port; self.index = index
        self.bytesHex = bytes.hex
    }
    public var bytes: Data { Data(hex: bytesHex) ?? Data() }
}

public extension Data {
    var hex: String { map { String(format: "%02x", $0) }.joined() }
    var spacedHex: String { map { String(format: "%02X", $0) }.joined(separator: " ") }
    init?(hex: String) {
        let s = hex.filter { !$0.isWhitespace }
        guard s.count % 2 == 0 else { return nil }
        var out = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            guard let b = UInt8(s[i..<j], radix: 16) else { return nil }
            out.append(b); i = j
        }
        self = out
    }
}

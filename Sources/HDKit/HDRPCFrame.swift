import Foundation

/// Newer-firmware JSON-RPC envelope "hdrpc" (builder FUN_00b299b0, parser FUN_00b27f40).
///
///     55 AA 55 AA | N u16 LE (= J+12) | type u16 LE | J u32 LE | code u32 LE | JSON[J] | sum16 LE
///
/// type 0x2001 = request, 0x2002 = response; code 0 = success. sum16 covers every byte before it
/// (the parser also accepts a sum that skips the magic).
public struct HDRPCFrame: Equatable, Sendable {
    public static let magic: [UInt8] = [0x55, 0xAA, 0x55, 0xAA]
    public static let request: UInt16 = 0x2001
    public static let response: UInt16 = 0x2002

    public var type: UInt16
    public var code: UInt32
    public var json: Data

    public init(type: UInt16, code: UInt32 = 0, json: Data) { self.type = type; self.code = code; self.json = json }

    public static func call(_ method: String, id: String = "{\(UUID().uuidString.lowercased())}") -> HDRPCFrame {
        let obj: [String: Any] = ["hdrpc": "1.0", "id": id, "method": method]
        let j = (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data()
        return HDRPCFrame(type: request, json: j)
    }

    public func encode() -> Data {
        let n = UInt16(json.count + 12)
        var d = Data(Self.magic)
        d.append(contentsOf: le16(n)); d.append(contentsOf: le16(type))
        d.append(contentsOf: le32(UInt32(json.count))); d.append(contentsOf: le32(code))
        d.append(json)
        d.append(contentsOf: le16(VPFrame.sum16(d)))
        return d
    }

    /// Returns the frame and bytes consumed, or nil if `d` doesn't start with a whole valid frame.
    public static func decode(_ d: Data) -> (HDRPCFrame, Int)? {
        let b = [UInt8](d)
        guard b.count >= 18, Array(b[0..<4]) == magic else { return nil }
        let n = Int(UInt16(b[4]) | UInt16(b[5]) << 8)
        guard n >= 12, n < 0x1001, b.count >= n + 6 else { return nil }
        let type = UInt16(b[6]) | UInt16(b[7]) << 8
        let j = Int(UInt32(b[8]) | UInt32(b[9]) << 8 | UInt32(b[10]) << 16 | UInt32(b[11]) << 24)
        let code = UInt32(b[12]) | UInt32(b[13]) << 8 | UInt32(b[14]) << 16 | UInt32(b[15]) << 24
        guard j == n - 12 else { return nil }
        let sum = UInt16(b[n + 4]) | UInt16(b[n + 5]) << 8
        guard sum == VPFrame.sum16(b[0..<(n + 4)]) || sum == VPFrame.sum16(b[4..<(n + 4)]) else { return nil }
        return (HDRPCFrame(type: type, code: code, json: Data(b[16..<(16 + j)])), n + 6)
    }

    public var object: [String: Any]? { (try? JSONSerialization.jsonObject(with: json)) as? [String: Any] }

    /// `result.id` from a GetDeviceID response, validated like HDSet (1..256 printable ASCII).
    public var deviceID: String? {
        guard type == Self.response, code == 0, let o = object, o["error"] == nil,
              let r = o["result"] as? [String: Any], let id = r["id"] as? String,
              (1...256).contains(id.utf8.count), id.utf8.allSatisfy({ (0x21...0x7E).contains($0) }) else { return nil }
        return id
    }
}

func le16(_ v: UInt16) -> [UInt8] { [UInt8(v & 0xFF), UInt8(v >> 8)] }
func le32(_ v: UInt32) -> [UInt8] { (0..<4).map { UInt8(v >> (8 * $0) & 0xFF) } }

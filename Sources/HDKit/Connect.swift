import Foundation

/// Opens a Transport from a short spec: `udp:HOST[:PORT]`, `tcp:HOST[:PORT]`, `serial:/dev/cu.X[@BAUD]`.
/// A bare host means UDP on 7421 (HDSet sends VP broadcasts to 7421).
public enum Connect {
    public static let defaultPort: UInt16 = 7421

    public static func open(_ spec: String) async throws -> Transport {
        if spec.hasPrefix("serial:") || spec.hasPrefix("/dev/") {
            let s = spec.hasPrefix("serial:") ? String(spec.dropFirst(7)) : spec
            let parts = s.split(separator: "@")
            #if os(macOS)
            return try SerialTransport(path: String(parts[0]), baud: parts.count > 1 ? Int(parts[1]) ?? 115200 : 115200)
            #else
            _ = parts
            throw TransportError.openFailed("USB serial isn't available on iOS; connect over the network")
            #endif
        }
        var kind = NetTransport.Kind.udp
        var rest = spec
        if spec.hasPrefix("tcp:") { kind = .tcp; rest = String(spec.dropFirst(4)) }
        else if spec.hasPrefix("udp:") { rest = String(spec.dropFirst(4)) }
        let hp = rest.split(separator: ":")
        let port = hp.count > 1 ? UInt16(hp[1]) ?? defaultPort : defaultPort
        return try await NetTransport(host: String(hp[0]), port: port, kind: kind)
    }
}

import Foundation
import Darwin

/// A controller that answered the UDP search (HSearchDevice, docs/PROTOCOL.md "Discovery").
public struct DiscoveredDevice: Hashable, Sendable, Identifiable, Codable {
    public var id: String { ip }
    public var ip: String
    public var name: String
    /// Byte 0x15 of the announce. Possibly related to deviceinfo.xml FPGA_ID_0 (unproven).
    public var typeCode: UInt8
    /// 15-byte identity block at offset 6 (meaning not yet decoded).
    public var identityHex: String
    public var version: UInt32
}

public enum DiscoveryPacket {
    public static let listenPort: UInt16 = 9526
    public static let devicePort: UInt16 = 9527
    /// Probe: version 0x01000000 (LE) + type 1 (LE). FUN_00b91950.
    public static let probe = Data([0x00, 0x00, 0x00, 0x01, 0x01, 0x00])

    /// Parses a type-4 announce, or a type-5 (type 4 with 4 extra bytes at 6..<10).
    public static func parse(_ d: Data, from ip: String) -> DiscoveredDevice? {
        var b = [UInt8](d)
        guard b.count >= 6 else { return nil }
        let version = UInt32(b[0]) | UInt32(b[1]) << 8 | UInt32(b[2]) << 16 | UInt32(b[3]) << 24
        let type = UInt16(b[4]) | UInt16(b[5]) << 8
        if type == 5, b.count >= 10 { b.removeSubrange(6..<10) } else if type != 4 { return nil }
        guard b.count >= 0x4F else { return nil }
        let n = Int(b[0x4D])
        guard b.count >= 0x4E + n else { return nil }
        let name = String(bytes: b[0x4E..<(0x4E + n)], encoding: .isoLatin1) ?? ""
        return DiscoveredDevice(ip: ip, name: name, typeCode: b[0x15],
                                identityHex: Data(b[6..<21]).spacedHex, version: version)
    }

    /// HDSet hides these type codes from its list (cmp 0x26 / 0x27 / 100...199).
    public static func hiddenByHDSet(_ t: UInt8) -> Bool { t == 0x26 || t == 0x27 || (100...199).contains(t) }
}

/// Broadcasts the probe from every IPv4 interface and collects announces.
/// Schedule matches HDSet: every 200 ms for ~2 s.
public enum Discovery {
    public static func search(duration: Duration = .seconds(2), probePort: UInt16 = DiscoveryPacket.devicePort,
                              listenPort: UInt16 = DiscoveryPacket.listenPort,
                              extraTargets: [String] = []) async throws -> [DiscoveredDevice] {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw TransportError.openFailed("udp socket") }
        defer { close(fd) }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in(); addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = listenPort.bigEndian; addr.sin_addr.s_addr = INADDR_ANY
        let bound = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        guard bound == 0 else { throw TransportError.openFailed("bind UDP \(listenPort): \(String(cString: strerror(errno)))") }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)

        let targets = ["255.255.255.255"] + broadcastAddresses() + extraTargets
        var found: [String: DiscoveredDevice] = [:]
        let deadline = ContinuousClock.now + duration
        var nextProbe = ContinuousClock.now
        while ContinuousClock.now < deadline {
            if ContinuousClock.now >= nextProbe {
                for t in Set(targets) { sendTo(fd, t, probePort, DiscoveryPacket.probe) }
                nextProbe = ContinuousClock.now + .milliseconds(200)
            }
            var buf = [UInt8](repeating: 0, count: 2048)
            var from = sockaddr_in(); var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &len) } }
            if n > 0 {
                let ip = String(cString: inet_ntoa(from.sin_addr))
                if let dev = DiscoveryPacket.parse(Data(buf[0..<n]), from: ip) { found[ip] = dev }
            } else {
                try await Task.sleep(for: .milliseconds(20))
            }
        }
        return found.values.sorted { $0.ip < $1.ip }
    }

    static func sendTo(_ fd: Int32, _ host: String, _ port: UInt16, _ data: Data) {
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = port.bigEndian
        inet_pton(AF_INET, host, &a.sin_addr)
        _ = data.withUnsafeBytes { p in
            withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(fd, p.baseAddress, data.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        }
    }

    /// Directed broadcast (ip | ~mask) of each up IPv4 interface, like HDSet's per-adapter search.
    public static func broadcastAddresses() -> [String] {
        var out: [String] = []
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return out }
        defer { freeifaddrs(ifap) }
        for p in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let i = p.pointee
            guard i.ifa_flags & UInt32(IFF_UP) != 0, i.ifa_flags & UInt32(IFF_LOOPBACK) == 0,
                  let a = i.ifa_addr, a.pointee.sa_family == sa_family_t(AF_INET), let m = i.ifa_netmask else { continue }
            let ip = a.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr }
            let mask = m.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr }
            var b = in_addr(s_addr: ip | ~mask)
            out.append(String(cString: inet_ntoa(b)))
            _ = withUnsafeMutablePointer(to: &b) { $0 }
        }
        return out
    }
}

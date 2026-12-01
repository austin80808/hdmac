// hdsim: a fake Huidu controller for testing hdctl / HDMac without hardware.
//   UDP 9527  discovery probe -> type-4 announce (sent to the prober's port 9526)
//   UDP 7421  VP / FPGA / hdrpc requests -> replies (back to sender)
//   TCP 7421  same, as a stream
import Foundation
import Darwin
import Network
import HDKit

let sim = SimulatedController()
// Loopback only by default (no firewall prompt). HDSIM_BIND=0.0.0.0 to expose on the LAN.
let bindAddr = ProcessInfo.processInfo.environment["HDSIM_BIND"] ?? "127.0.0.1"
let commandPort = UInt16(ProcessInfo.processInfo.environment["HDSIM_PORT"] ?? "7421") ?? 7421

func udpServer(port: UInt16, replyPort: UInt16?) -> Thread {
    let t = Thread {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, 4); setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, 4)
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, 4)
        var a = sockaddr_in(); a.sin_family = sa_family_t(AF_INET); a.sin_port = port.bigEndian; inet_pton(AF_INET, bindAddr, &a.sin_addr)
        guard withUnsafePointer(to: &a, { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, 16) } }) == 0 else {
            print("hdsim: cannot bind UDP \(port): \(String(cString: strerror(errno)))"); exit(1)
        }
        var buf = [UInt8](repeating: 0, count: 65536)
        while true {
            var from = sockaddr_in(); var len = socklen_t(16)
            let n = withUnsafeMutablePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buf, buf.count, 0, $0, &len) } }
            guard n > 0 else { continue }
            let out = sim.handle(Data(buf[0..<n]))
            guard !out.isEmpty else { continue }
            if let rp = replyPort { from.sin_port = rp.bigEndian }
            _ = out.withUnsafeBytes { p in withUnsafePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, p.baseAddress, out.count, 0, $0, 16) } } }
            FileHandle.standardError.write("hdsim: \(n) bytes in, \(out.count) bytes out (udp \(port))\n".data(using: .utf8)!)
        }
    }
    t.start(); return t
}

func tcpServer(port: UInt16) throws -> NWListener {
    let params = NWParameters.tcp
    params.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(bindAddr), port: NWEndpoint.Port(rawValue: port)!)
    let l = try NWListener(using: params)
    l.newConnectionHandler = { c in
        c.start(queue: .global())
        func loop() {
            c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { d, _, done, err in
                if let d, !d.isEmpty {
                    let out = sim.handle(d)
                    if !out.isEmpty { c.send(content: out, completion: .contentProcessed { _ in }) }
                }
                if done || err != nil { c.cancel() } else { loop() }
            }
        }
        loop()
    }
    l.start(queue: .global()); return l
}

_ = udpServer(port: DiscoveryPacket.devicePort, replyPort: DiscoveryPacket.listenPort)
_ = udpServer(port: commandPort, replyPort: nil)
let listener = try tcpServer(port: commandPort)
print("hdsim: '\(sim.name)' id \(sim.deviceID) — discovery UDP 9527, commands UDP+TCP \(commandPort). Ctrl-C to stop.")
dispatchMain()

import Foundation
import HDKit

let usage = """
hdctl — native macOS tool for Huidu LED controllers (protocol reverse-engineered from HDSet 4.0.39.16)

Find and inspect
  hdctl ports                              USB-serial ports macOS sees
  hdctl discover [--also HOST] [--secs N]  UDP search (probe to :9527, answers on :9526)
  hdctl id      -c CONN                    Device ID (VP 0xAA, falls back to JSON GetDeviceID)
  hdctl probe   -c CONN                    VP 0x0000 device-info probe; on serial without @BAUD tries 115200, 256000

Brightness (writes — need --yes)
  hdctl brightness -c CONN --set PCT [--auto] --yes     VP 0xA9 (VP-series boxes; others use cmd 0x13, not decoded)

Receiving-card reads (HDSet 4.0.39's own sequences; FPGA frames, normally over USB serial)
  hdctl lamp-boards -c CONN --port P --card N     Lamp-board flash detect + read-back (0x1405 / 0x1C05 x8)
  hdctl card-ids    -c CONN --port P --card N     Card ID / flash-ID read (0x1407 + barrier / 0x1C07 x8)

Receiving-card parameters (FPGA frames on the device link; HDSet's full-send recipe)
  hdctl read  -c CONN --port P --card N -o FILE.json    Read back all tables (basic, scan, gamma, trace, ...)
  hdctl write -c CONN --port P [--card N|all] -i FILE.json [--basic-only] [--save] --yes
                                            Send tables (default: all cards on the port, like HDSet);
                                            --save then sends save (W1=3) + notify (W1=7)
  hdctl diff  A.json B.json                 Byte-level diff of two snapshots

Debug
  hdctl decode <file|-> | --hex "<hex>"     Label every VP / FPGA / JSON frame in a byte dump
  Any connected command accepts --capture FILE to save every byte sent and received.

CONN: udp:HOST[:PORT] (default port 7421), tcp:HOST[:PORT], serial:/dev/cu.X[@BAUD]
"""

struct Args {
    var list: [String]
    init(_ a: [String]) { list = a }
    func value(_ k: String) -> String? { list.firstIndex(of: k).flatMap { $0 + 1 < list.count ? list[$0 + 1] : nil } }
    func has(_ k: String) -> Bool { list.contains(k) }
    var positional: [String] {
        var out: [String] = []; var skip = false
        for (i, a) in list.enumerated() {
            if skip { skip = false; continue }
            if a.hasPrefix("-") { skip = !["--yes", "--auto", "--save"].contains(a) && i + 1 < list.count; continue }
            out.append(a)
        }
        return out
    }
}

func fail(_ s: String, code: Int32 = 1) -> Never { FileHandle.standardError.write((s + "\n").data(using: .utf8)!); exit(code) }

func withController<T>(_ a: Args, _ body: (Controller) async throws -> T) async -> T {
    guard let spec = a.value("-c") ?? a.value("--conn") else { fail("Missing -c CONN.\n\n" + usage, code: 2) }
    do {
        let c = Controller(transport: try await Connect.open(spec))
        defer { Task { await c.close() } }
        do {
            let r = try await body(c)
            if let f = a.value("--capture") { try await c.capture().write(to: URL(fileURLWithPath: f)) }
            return r
        } catch {
            if let f = a.value("--capture") { try? await c.capture().write(to: URL(fileURLWithPath: f)) }
            throw error
        }
    } catch { fail("Error: \(error)") }
}

func cardAddress(_ a: Args) -> CardAddress {
    guard let p = a.value("--port").flatMap(UInt8.init) else { fail("Missing --port P (sending-card net port).", code: 2) }
    let c = a.value("--card")
    return CardAddress(port: p, card: c == nil || c == "all" ? CardAddress.allCards : UInt8(c!) ?? 0)
}

func requireYes(_ a: Args, _ what: String) {
    if !a.has("--yes") {
        fail("This writes to the controller (\(what)). The command meaning comes from static analysis and has not been\n" +
             "confirmed on hardware. Re-run with --yes to send it.", code: 3)
    }
}

let a = Args(Array(CommandLine.arguments.dropFirst()))
guard let cmd = a.list.first else { print(usage); exit(0) }
let rest = Args(Array(a.list.dropFirst()))

switch cmd {
case "ports":
    let ports = SerialTransport.candidatePorts()
    print(ports.isEmpty ? "No USB-serial ports found. Plug the controller in; CP210x needs the Silicon Labs driver." : ports.joined(separator: "\n"))

case "discover":
    let secs = Double(rest.value("--secs") ?? "2") ?? 2
    let extra = rest.value("--also").map { [$0] } ?? []
    do {
        let devs = try await Discovery.search(duration: .milliseconds(Int(secs * 1000)), extraTargets: extra)
        if devs.isEmpty { print("No controllers answered in \(secs)s.") }
        for d in devs {
            print(String(format: "%-15@  %-24@  type=0x%02X  ver=0x%08X  id-block=%@%@", d.ip, d.name, d.typeCode, d.version,
                         d.identityHex, DiscoveryPacket.hiddenByHDSet(d.typeCode) ? "  (HDSet hides this type)" : ""))
        }
    } catch { fail("Discovery failed: \(error)") }

case "id":
    let id = await withController(rest) { try await $0.deviceID() }
    print(id)

case "brightness":
    guard let v = rest.value("--set").flatMap(Int.init), (0...100).contains(v) else { fail("Use --set 0-100.", code: 2) }
    requireYes(rest, "brightness \(v)%")
    await withController(rest) { try await $0.setBrightness(v, auto: rest.has("--auto")) }
    print("Brightness set to \(v)%.")

case "probe":
    guard let spec = rest.value("-c") else { fail("Missing -c CONN.", code: 2) }
    let isSerial = spec.hasPrefix("serial:") || spec.hasPrefix("/dev/")
    let specs = isSerial && !spec.contains("@") ? VPCommand.serialBauds.map { "\(spec)@\($0)" } : [spec]
    var done = false
    for s in specs where !done {
        do {
            let c = Controller(transport: try await Connect.open(s))
            await c.setTimeout(.milliseconds(isSerial ? 500 : 3000))   // HDSet waits 500 ms per baud
            if let p = try? await c.probe() {
                print("\(s): device answered, \(p.count)-byte info payload (layout not decoded yet)")
                print(p.spacedHex); done = true
            } else { print("\(s): no answer") }
            await c.close()
        } catch { print("\(s): \(error)") }
    }
    if !done { exit(1) }

case "read":
    let addr = cardAddress(rest)
    guard let out = rest.value("-o") else { fail("Missing -o FILE.json", code: 2) }
    let spec = rest.value("-c") ?? ""
    guard addr.card != CardAddress.allCards else { fail("Read back one card at a time: --card N", code: 2) }
    let cfg = await withController(rest) { try await $0.readConfig(addr) }
    let snap = ParamSnapshot(source: spec, port: Int(addr.port), index: Int(addr.card), config: cfg)
    let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys]; enc.dateEncodingStrategy = .iso8601
    do { try enc.encode(snap).write(to: URL(fileURLWithPath: out)) } catch { fail("Cannot write \(out): \(error)") }
    print("Read \(cfg.summary) from \(addr) → \(out)")

case "write":
    let addr = cardAddress(rest)
    guard let inp = rest.value("-i"), let d = FileManager.default.contents(atPath: inp) else { fail("Missing or unreadable -i FILE.json", code: 2) }
    let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
    guard let snap = try? dec.decode(ParamSnapshot.self, from: d) else { fail("\(inp) is not an hdctl snapshot.") }
    let save = rest.has("--save")
    var cfg = snap.config
    if rest.has("--basic-only") { cfg.tables = cfg.tables.filter { $0.key == 1 } }
    requireYes(rest, "\(cfg.summary) to \(addr)\(save ? ", then save" : "")")
    let n = await withController(rest) { try await $0.writeConfig(cfg, port: addr.port, card: addr.card, save: save) }
    print("Sent \(n) frame(s) to \(addr)\(save ? " and saved" : " (not saved)"): \(cfg.summary)")

case "diff":
    let p = rest.positional
    guard p.count == 2 else { fail("Usage: hdctl diff A.json B.json", code: 2) }
    let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
    func load(_ f: String) -> ParamSnapshot {
        guard let d = FileManager.default.contents(atPath: f), let s = try? dec.decode(ParamSnapshot.self, from: d) else { fail("Cannot read \(f)") }
        return s
    }
    let ca = load(p[0]).config, cb = load(p[1]).config
    var n = 0
    for id in Set(ca.tables.keys).union(cb.tables.keys).sorted() {
    let x = ca.tables[id] ?? Data(), y = cb.tables[id] ?? Data()
    let tname = ReceivingConfig.names[id] ?? String(format: "0x%X", id)
    for i in 0..<max(x.count, y.count) {
        let u = i < x.count ? x[i] : nil, v = i < y.count ? y[i] : nil
        if u != v {
            n += 1
            print(String(format: "%@ 0x%04X  %@ → %@", tname, i, u.map { String(format: "%02X", $0) } ?? "--", v.map { String(format: "%02X", $0) } ?? "--"))
        }
    }
    }
    print(n == 0 ? "Identical (\(ca.summary))." : "\(n) byte(s) differ.")

case "lamp-boards", "card-ids":
    let a = cardAddress(rest)
    let kind: BlockRead = cmd == "lamp-boards" ? .lampBoards : .cardIDs
    let r = await withController(rest) { try await $0.blockRead(kind, a) }
    print("\(kind.label), \(a): \(r.count) record(s) (field layout not decoded yet)")
    for (i, rec) in r.records.enumerated() { print(String(format: "  %3d  ", i) + rec.spacedHex) }

case "decode":
    let data: Data
    if rest.value("--hex") != nil {
        guard let d = Data(hex: Array(rest.list.dropFirst()).joined()) else { fail("Not valid hex.", code: 2) }
        data = d
    } else if let path = rest.positional.first {
        data = path == "-" ? FileHandle.standardInput.readDataToEndOfFile() : (FileManager.default.contents(atPath: path) ?? Data())
    } else { fail(usage, code: 2) }
    let frames = FrameScanner.scan(data)
    frames.forEach { print($0.summary) }
    print("\(frames.count) frame(s) in \(data.count) bytes")

case "help", "-h", "--help":
    print(usage)

default:
    fail(usage, code: 2)
}

import Foundation
import Combine

/// UI state and actions shared by the macOS and iOS apps. No AppKit/UIKit here.
@MainActor
public final class SessionModel: ObservableObject {
    @Published public var devices: [DiscoveredDevice] = []
    @Published public var searching = false
    @Published public var connSpec = "udp:127.0.0.1"
    @Published public var deviceID: String?
    @Published public var brightness: Double = 80
    @Published public var autoBrightness = false
    @Published public var port = 0
    @Published public var card = 0
    @Published public var allCards = false
    @Published public var snapshot: ParamSnapshot?
    @Published public var log: [String] = []
    @Published public var busy = false
    @Published public var alsoProbe = "127.0.0.1"
    @Published public var confirmWrite: Bool? = nil   // nil = no dialog, else save-to-flash?
    @Published public var confirmBrightness = false

    public init() {}

    public var address: CardAddress { CardAddress(port: UInt8(port), card: allCards ? CardAddress.allCards : UInt8(card)) }

    public func note(_ s: String) { log.append("\(Date.now.formatted(date: .omitted, time: .standard))  \(s)") }

    public func search() async {
        searching = true; defer { searching = false }
        do {
            let extra = alsoProbe.isEmpty ? [] : [alsoProbe]
            devices = try await Discovery.search(duration: .seconds(2), extraTargets: extra)
            note("Search found \(devices.count) controller(s)")
        } catch { note("Search failed: \(error)") }
    }

    /// Opens a connection, runs `body`, logs every frame exchanged, closes.
    public func run(_ what: String, _ body: @escaping (Controller) async throws -> Void) async {
        busy = true; defer { busy = false }
        do {
            let c = Controller(transport: try await Connect.open(connSpec))
            do { try await body(c); note("✓ \(what)") } catch { note("✗ \(what): \(error)") }
            for f in FrameScanner.scan(await c.capture()) { note("   " + f.summary.drop { $0 != " " }.trimmingCharacters(in: .whitespaces)) }
            await c.close()
        } catch { note("✗ Could not connect to \(connSpec): \(error)") }
    }

    public func readID() async { await run("Device ID") { c in let id = try await c.deviceID(); await MainActor.run { self.deviceID = id } } }

    public func applyBrightness() async {
        let v = Int(brightness), auto = autoBrightness
        await run("Brightness \(v)%") { try await $0.setBrightness(v, auto: auto) }
    }

    public func probe() async {
        await run("Probe (VP 0x0000)") { c in let p = try await c.probe(); await MainActor.run { self.note("   probe reply: \(p.count) bytes") } }
    }

    public func readParams() async {
        let a = address.card == CardAddress.allCards ? CardAddress(port: address.port, card: 0) : address
        let spec = connSpec
        await run("Read params, \(a)") { c in
            let cfg = try await c.readConfig(a)
            await MainActor.run {
                self.snapshot = ParamSnapshot(source: spec, port: Int(a.port), index: Int(a.card), config: cfg)
                self.note("   " + cfg.summary)
            }
        }
    }

    public func blockRead(_ kind: BlockRead) async {
        let a = address.card == CardAddress.allCards ? CardAddress(port: address.port, card: 0) : address
        await run("\(kind.label.capitalized), \(a)") { c in
            let r = try await c.blockRead(kind, a)
            await MainActor.run {
                self.note("   \(r.count) record(s); field layout not decoded yet")
                for (i, rec) in r.records.enumerated() { self.note(String(format: "   %3d  ", i) + rec.spacedHex) }
            }
        }
    }

    public func writeParams(save: Bool) async {
        guard let s = snapshot else { return }
        let a = address, cfg = s.config
        await run("Send params to \(a)\(save ? " + save" : "")") {
            let n = try await $0.writeConfig(cfg, port: a.port, card: a.card, save: save)
            await MainActor.run { self.note("   \(n) frame(s): \(cfg.summary)") }
        }
    }

    // MARK: Snapshot files

    public var snapshotFileName: String { snapshot.map { "recv-port\($0.port)-card\($0.index).json" } ?? "snapshot.json" }

    public func encodedSnapshot() throws -> Data {
        guard let s = snapshot else { throw CocoaError(.fileWriteUnknown) }
        let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys]; enc.dateEncodingStrategy = .iso8601
        return try enc.encode(s)
    }

    public func loadSnapshot(_ d: Data, name: String) {
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        if let s = try? dec.decode(ParamSnapshot.self, from: d) { snapshot = s; note("Opened \(name) (\(s.bytes.count) bytes)") }
        else { note("\(name) is not an HDMac snapshot") }
    }
}

public func hexDump(_ d: Data) -> String {
    stride(from: 0, to: d.count, by: 16).map { o in
        String(format: "%04X  ", o) + d[o..<min(o + 16, d.count)].map { String(format: "%02X", $0) }.joined(separator: " ")
    }.joined(separator: "\n")
}

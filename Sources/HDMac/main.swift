import SwiftUI
import AppKit
import UniformTypeIdentifiers
import HDKit

@MainActor
final class AppModel: ObservableObject {
    @Published var devices: [DiscoveredDevice] = []
    @Published var searching = false
    @Published var connSpec = "udp:127.0.0.1"
    @Published var deviceID: String?
    @Published var brightness: Double = 80
    @Published var autoBrightness = false
    @Published var family: Controller.BrightnessFamily = .a9
    @Published var port = 0
    @Published var card = 0
    @Published var allCards = false
    @Published var snapshot: ParamSnapshot?
    @Published var log: [String] = []
    @Published var busy = false
    @Published var alsoProbe = "127.0.0.1"
    @Published var confirmWrite: Bool? = nil   // nil = no dialog, else save-to-flash?
    @Published var confirmBrightness = false

    var address: CardAddress { CardAddress(port: UInt8(port), card: allCards ? CardAddress.allCards : UInt8(card)) }

    func note(_ s: String) { log.append("\(Date.now.formatted(date: .omitted, time: .standard))  \(s)") }

    func search() async {
        searching = true; defer { searching = false }
        do {
            let extra = alsoProbe.isEmpty ? [] : [alsoProbe]
            devices = try await Discovery.search(duration: .seconds(2), extraTargets: extra)
            note("Search found \(devices.count) controller(s)")
        } catch { note("Search failed: \(error)") }
    }

    /// Opens a connection, runs `body`, logs every frame exchanged, closes.
    func run(_ what: String, _ body: @escaping (Controller) async throws -> Void) async {
        busy = true; defer { busy = false }
        do {
            let c = Controller(transport: try await Connect.open(connSpec))
            do { try await body(c); note("✓ \(what)") } catch { note("✗ \(what): \(error)") }
            for f in FrameScanner.scan(await c.capture()) { note("   " + f.summary.drop { $0 != " " }.trimmingCharacters(in: .whitespaces)) }
            await c.close()
        } catch { note("✗ Could not connect to \(connSpec): \(error)") }
    }

    func readID() async { await run("Device ID") { c in let id = try await c.deviceID(); await MainActor.run { self.deviceID = id } } }

    func applyBrightness() async {
        let v = Int(brightness), auto = autoBrightness, fam = family
        await run("Brightness \(v)% (\(fam.rawValue))") { try await $0.setBrightness(v, auto: auto, family: fam) }
    }

    func readParams() async {
        let a = address.card == CardAddress.allCards ? CardAddress(port: address.port, card: 0) : address
        let spec = connSpec
        await run("Read params, \(a)") { c in
            let d = try await c.readReceivingParams(a)
            await MainActor.run { self.snapshot = ParamSnapshot(source: spec, port: Int(a.port), index: Int(a.card), bytes: d) }
        }
    }

    func writeParams(save: Bool) async {
        guard let s = snapshot else { return }
        let a = address
        await run("Write params to \(a)\(save ? " + save to flash" : "")") {
            try await $0.writeReceivingParams(a, block: .basic, data: s.bytes, saveToFlash: save)
        }
    }

    func saveSnapshot() {
        guard let s = snapshot else { return }
        let p = NSSavePanel(); p.allowedContentTypes = [.json]
        p.nameFieldStringValue = "recv-port\(s.port)-card\(s.index).json"
        guard p.runModal() == .OK, let url = p.url else { return }
        let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys]; enc.dateEncodingStrategy = .iso8601
        do { try enc.encode(s).write(to: url); note("Saved snapshot → \(url.lastPathComponent)") } catch { note("Save failed: \(error)") }
    }

    func openSnapshot() {
        let p = NSOpenPanel(); p.allowedContentTypes = [.json]
        guard p.runModal() == .OK, let url = p.url, let d = try? Data(contentsOf: url) else { return }
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        if let s = try? dec.decode(ParamSnapshot.self, from: d) { snapshot = s; note("Opened \(url.lastPathComponent) (\(s.bytes.count) bytes)") }
        else { note("\(url.lastPathComponent) is not an HDMac snapshot") }
    }
}

struct ContentView: View {
    @StateObject var m = AppModel()

    var body: some View {
        NavigationSplitView {
            List(m.devices, selection: Binding(get: { m.devices.first { "udp:\($0.ip)" == m.connSpec }?.id },
                                               set: { if let ip = $0 { m.connSpec = "udp:\(ip)" } })) { d in
                VStack(alignment: .leading, spacing: 2) {
                    Text(d.name.isEmpty ? d.ip : d.name).font(.headline)
                    Text("\(d.ip) · type 0x\(String(d.typeCode, radix: 16, uppercase: true))").font(.caption).foregroundStyle(.secondary)
                }
            }
            .overlay { if m.devices.isEmpty && !m.searching { ContentUnavailableView("No controllers", systemImage: "display", description: Text("Press Search, or type a connection on the right.")) } }
            .toolbar {
                Button { Task { await m.search() } } label: { Label("Search", systemImage: "antenna.radiowaves.left.and.right") }
                    .disabled(m.searching)
            }
            .navigationSplitViewColumnWidth(min: 220, ideal: 240)
        } detail: {
            VStack(spacing: 0) {
                Form {
                    Section("Connection") {
                        TextField("Connection", text: $m.connSpec, prompt: Text("udp:HOST  ·  tcp:HOST:PORT  ·  serial:/dev/cu.X@115200"))
                        HStack {
                            Button("Read device ID") { Task { await m.readID() } }
                            if let id = m.deviceID { Text(id).font(.body.monospaced()).textSelection(.enabled) }
                        }
                    }
                    Section("Brightness") {
                        HStack {
                            Slider(value: $m.brightness, in: 0...100, step: 1)
                            Text("\(Int(m.brightness))%").monospacedDigit().frame(width: 44, alignment: .trailing)
                        }
                        Picker("Command family", selection: $m.family) {
                            Text("VP 0xA9").tag(Controller.BrightnessFamily.a9)
                            Text("VP 0x90").tag(Controller.BrightnessFamily.b90)
                        }.pickerStyle(.segmented)
                        Toggle("Auto brightness (A9 only)", isOn: $m.autoBrightness).disabled(m.family != .a9)
                        Button("Apply brightness…") { m.confirmBrightness = true }
                    }
                    Section("Receiving-card parameters") {
                        HStack {
                            Stepper("Net port \(m.port)", value: $m.port, in: 0...15)
                            Stepper("Card \(m.card)", value: $m.card, in: 0...254).disabled(m.allCards)
                            Toggle("All cards on port", isOn: $m.allCards)
                        }
                        HStack {
                            Button("Read from card") { Task { await m.readParams() } }
                            Button("Open file…") { m.openSnapshot() }
                            Button("Save file…") { m.saveSnapshot() }.disabled(m.snapshot == nil)
                            Spacer()
                            Button("Write to RAM…") { m.confirmWrite = false }.disabled(m.snapshot == nil)
                            Button("Write + save to flash…") { m.confirmWrite = true }.disabled(m.snapshot == nil)
                        }
                        if let s = m.snapshot {
                            Text("\(s.bytes.count) bytes from port \(s.port), card \(s.index) · \(s.takenAt.formatted())")
                                .font(.caption).foregroundStyle(.secondary)
                            ScrollView { Text(hexDump(s.bytes)).font(.system(.caption, design: .monospaced)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                                .frame(height: 120)
                        }
                    }
                }
                .formStyle(.grouped)
                .disabled(m.busy)

                Divider()
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 1) {
                            ForEach(Array(m.log.enumerated()), id: \.offset) { i, line in
                                Text(line).font(.system(.caption, design: .monospaced)).textSelection(.enabled).id(i)
                            }
                        }.padding(8).frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(height: 150)
                    .background(.background.secondary)
                    .onChange(of: m.log.count) { proxy.scrollTo(m.log.count - 1) }
                }
            }
            .navigationTitle("HDMac")
            .navigationSubtitle(m.connSpec)
            .toolbar { if m.busy || m.searching { ProgressView().controlSize(.small) } }
        }
        .confirmationDialog("Send brightness \(Int(m.brightness))% with VP 0x\(m.family.rawValue)?", isPresented: $m.confirmBrightness) {
            Button("Send") { Task { await m.applyBrightness() } }
        } message: { Text("This command was decoded from HDSet and has not been confirmed on your hardware.") }
        .confirmationDialog(m.confirmWrite == true ? "Write and save to the card's flash?" : "Write parameters to the card's RAM?",
                            isPresented: Binding(get: { m.confirmWrite != nil }, set: { if !$0 { m.confirmWrite = nil } })) {
            Button(m.confirmWrite == true ? "Write and save" : "Write", role: m.confirmWrite == true ? .destructive : nil) {
                let save = m.confirmWrite == true; Task { await m.writeParams(save: save) }
            }
        } message: {
            Text("Target: \(m.address.description). Wrong parameters can make the screen show garbage until correct ones are written back. Keep a saved snapshot of the original first.")
        }
        .frame(minWidth: 860, minHeight: 640)
        .onAppear {
            // Open at a fixed, roomy size every launch (enough for the parameter dump and log).
            DispatchQueue.main.async {
                guard let w = NSApp.windows.first(where: { $0.isVisible }) else { return }
                if w.styleMask.contains(.fullScreen) { return }
                w.setFrame(NSRect(origin: .zero, size: NSSize(width: 1180, height: 900)), display: true)
                w.center()
            }
        }
    }
}

func hexDump(_ d: Data) -> String {
    stride(from: 0, to: d.count, by: 16).map { o in
        String(format: "%04X  ", o) + d[o..<min(o + 16, d.count)].map { String(format: "%02X", $0) }.joined(separator: " ")
    }.joined(separator: "\n")
}

struct HDMacApp: App {
    init() { NSApplication.shared.setActivationPolicy(.regular) }
    var body: some Scene {
        WindowGroup { ContentView() }.windowResizability(.contentMinSize).defaultSize(width: 1180, height: 940)
    }
}

HDMacApp.main()

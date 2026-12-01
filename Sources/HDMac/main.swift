import SwiftUI
import AppKit
import UniformTypeIdentifiers
import HDKit

typealias AppModel = SessionModel

extension SessionModel {
    func saveSnapshot() {
        guard snapshot != nil else { return }
        let p = NSSavePanel(); p.allowedContentTypes = [.json]; p.nameFieldStringValue = snapshotFileName
        guard p.runModal() == .OK, let url = p.url else { return }
        do { try encodedSnapshot().write(to: url); note("Saved snapshot → \(url.lastPathComponent)") } catch { note("Save failed: \(error)") }
    }

    func openSnapshot() {
        let p = NSOpenPanel(); p.allowedContentTypes = [.json]
        guard p.runModal() == .OK, let url = p.url, let d = try? Data(contentsOf: url) else { return }
        loadSnapshot(d, name: url.lastPathComponent)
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
                            Button("Probe") { Task { await m.probe() } }
                            Button("Read device ID") { Task { await m.readID() } }
                            if let id = m.deviceID { Text(id).font(.body.monospaced()).textSelection(.enabled) }
                        }
                    }
                    Section("Brightness") {
                        HStack {
                            Slider(value: $m.brightness, in: 0...100, step: 1)
                            Text("\(Int(m.brightness))%").monospacedDigit().frame(width: 44, alignment: .trailing)
                        }
                        Toggle("Auto brightness", isOn: $m.autoBrightness)
                        Button("Apply brightness…") { m.confirmBrightness = true }
                    }
                    Section {
                        HStack {
                            Stepper("Net port \(m.port)", value: $m.port, in: 0...15)
                            Stepper("Card \(m.card)", value: $m.card, in: 0...254).disabled(m.allCards)
                            Toggle("All cards on port", isOn: $m.allCards)
                        }
                        HStack {
                            Button("Detect lamp boards") { Task { await m.blockRead(.lampBoards) } }
                            Button("Read card IDs") { Task { await m.blockRead(.cardIDs) } }
                            Button("Read params (legacy)") { Task { await m.readParams() } }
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
                    } header: { Text("Receiving-card parameters") } footer: {
                        Text("Sent as FPGA frames, normally over USB serial (serial:/dev/cu.…@115200). Lamp-board detect and card-ID read follow HDSet 4.0.39 exactly. Params read/write use legacy codes that 4.0.39 never sends, so current cards may not answer.")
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
        .confirmationDialog("Send brightness \(Int(m.brightness))%?", isPresented: $m.confirmBrightness) {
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

struct HDMacApp: App {
    init() { NSApplication.shared.setActivationPolicy(.regular) }
    var body: some Scene {
        WindowGroup { ContentView() }.windowResizability(.contentMinSize).defaultSize(width: 1180, height: 940)
    }
}

HDMacApp.main()

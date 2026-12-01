import SwiftUI
import UniformTypeIdentifiers
import HDKit

@main
struct HDMobileApp: App {
    var body: some Scene { WindowGroup { RootView() } }
}

/// A snapshot as a file for the Files picker.
struct SnapshotFile: FileDocument {
    static var readableContentTypes: [UTType] { [.json] }
    var data: Data
    init(data: Data) { self.data = data }
    init(configuration: ReadConfiguration) throws { data = configuration.file.regularFileContents ?? Data() }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: data) }
}

struct RootView: View {
    @StateObject var m = SessionModel()
    @StateObject var ui = UIState()

    var body: some View {
        TabView {
            NavigationStack { ControlView(m: m, ui: ui) }
                .tabItem { Label("Controller", systemImage: "display") }
            NavigationStack { LogView(m: m) }
                .tabItem { Label("Log", systemImage: "list.bullet.rectangle") }
                .badge(m.log.isEmpty ? 0 : m.log.count)
        }
        .task {
            // `-demo` launch argument: run search, device ID and a card read (used for screenshots/tests).
            guard ProcessInfo.processInfo.arguments.contains("-demo") else { return }
            await m.search(); await m.readID(); m.card = 1; await m.readParams()
        }
    }
}

/// iOS-only presentation flags (no @State: keeps the app buildable with the bare toolchain too).
final class UIState: ObservableObject {
    @Published var exporting = false
    @Published var importing = false
    @Published var exportDoc = SnapshotFile(data: Data())
}

struct ControlView: View {
    @ObservedObject var m: SessionModel
    @ObservedObject var ui: UIState

    var body: some View {
        Form {
            Section {
                TextField("udp:HOST or tcp:HOST:PORT", text: $m.connSpec)
                    .textInputAutocapitalization(.never).autocorrectionDisabled().font(.body.monospaced())
                Button { Task { await m.readID() } } label: {
                    LabeledContent("Read device ID") { Text(m.deviceID ?? "—").font(.body.monospaced()) }
                }
            } header: { Text("Connection") } footer: {
                Text("USB serial isn't available on iPhone. Connect to the controller over Wi-Fi or Ethernet.")
            }

            Section {
                Button { Task { await m.search() } } label: {
                    HStack { Label("Search the network", systemImage: "antenna.radiowaves.left.and.right"); Spacer(); if m.searching { ProgressView() } }
                }.disabled(m.searching)
                ForEach(m.devices) { d in
                    Button { m.connSpec = "udp:\(d.ip)" } label: {
                        VStack(alignment: .leading) {
                            Text(d.name.isEmpty ? d.ip : d.name).foregroundStyle(.primary)
                            Text("\(d.ip) · type 0x\(String(d.typeCode, radix: 16, uppercase: true))").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            } header: { Text("Controllers") } footer: {
                Text("On a real iPhone, broadcast search needs Apple's multicast entitlement. Without it, type the controller's IP above.")
            }

            Section("Brightness") {
                HStack { Slider(value: $m.brightness, in: 0...100, step: 1); Text("\(Int(m.brightness))%").monospacedDigit().frame(width: 48, alignment: .trailing) }
                Picker("Command", selection: $m.family) {
                    Text("VP 0xA9").tag(Controller.BrightnessFamily.a9)
                    Text("VP 0x90").tag(Controller.BrightnessFamily.b90)
                }.pickerStyle(.segmented)
                Toggle("Auto brightness (A9 only)", isOn: $m.autoBrightness).disabled(m.family != .a9)
                Button("Apply brightness…") { m.confirmBrightness = true }
            }

            Section("Receiving-card parameters") {
                Stepper("Net port \(m.port)", value: $m.port, in: 0...15)
                Toggle("All cards on port", isOn: $m.allCards)
                if !m.allCards { Stepper("Card \(m.card)", value: $m.card, in: 0...254) }
                Button("Read from card") { Task { await m.readParams() } }
                HStack {
                    Button("Open file…") { ui.importing = true }.buttonStyle(.borderless)
                    Spacer()
                    Button("Save file…") {
                        if let d = try? m.encodedSnapshot() { ui.exportDoc = SnapshotFile(data: d); ui.exporting = true }
                    }.buttonStyle(.borderless).disabled(m.snapshot == nil)
                }
                if let s = m.snapshot {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("\(s.bytes.count) bytes · port \(s.port), card \(s.index)").font(.caption).foregroundStyle(.secondary)
                        ScrollView([.horizontal, .vertical]) {
                            Text(hexDump(s.bytes)).font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
                        }.frame(height: 150)
                    }
                    Button("Write to RAM…") { m.confirmWrite = false }
                    Button("Write + save to flash…", role: .destructive) { m.confirmWrite = true }
                }
            }
        }
        .navigationTitle("HDMac")
        .disabled(m.busy)
        .overlay { if m.busy { ProgressView().padding().background(.regularMaterial, in: .rect(cornerRadius: 12)) } }
        .confirmationDialog("Send brightness \(Int(m.brightness))% with VP 0x\(m.family.rawValue)?", isPresented: $m.confirmBrightness, titleVisibility: .visible) {
            Button("Send") { Task { await m.applyBrightness() } }
        } message: { Text("Decoded from HDSet; not yet confirmed on your hardware.") }
        .confirmationDialog(m.confirmWrite == true ? "Write and save to the card's flash?" : "Write parameters to the card's RAM?",
                            isPresented: Binding(get: { m.confirmWrite != nil }, set: { if !$0 { m.confirmWrite = nil } }), titleVisibility: .visible) {
            Button(m.confirmWrite == true ? "Write and save" : "Write", role: m.confirmWrite == true ? .destructive : nil) {
                let save = m.confirmWrite == true; Task { await m.writeParams(save: save) }
            }
        } message: { Text("Target: \(m.address.description). Keep a saved snapshot of the original first.") }
        .fileExporter(isPresented: $ui.exporting, document: ui.exportDoc, contentType: .json, defaultFilename: m.snapshotFileName) { r in
            if case .success(let url) = r { m.note("Saved snapshot → \(url.lastPathComponent)") }
        }
        .fileImporter(isPresented: $ui.importing, allowedContentTypes: [.json]) { r in
            guard case .success(let url) = r else { return }
            let ok = url.startAccessingSecurityScopedResource(); defer { if ok { url.stopAccessingSecurityScopedResource() } }
            if let d = try? Data(contentsOf: url) { m.loadSnapshot(d, name: url.lastPathComponent) }
        }
    }
}

struct LogView: View {
    @ObservedObject var m: SessionModel
    var body: some View {
        List(Array(m.log.enumerated()), id: \.offset) { _, line in
            Text(line).font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
        }
        .listStyle(.plain)
        .overlay { if m.log.isEmpty { ContentUnavailableView("No activity yet", systemImage: "list.bullet.rectangle") } }
        .navigationTitle("Log")
        .toolbar { Button("Clear") { m.log.removeAll() }.disabled(m.log.isEmpty) }
    }
}

import Foundation

/// Request/response over one Transport. Every frame sent and received is recorded in `log`
/// so a session can be saved and decoded later with `hdctl decode`.
public actor Controller {
    public let transport: Transport
    public private(set) var log: [(Date, Bool, Data)] = []   // (time, outgoing?, bytes)
    private var pending = Data()
    /// HDSet uses 6000 ms per VP command.
    public var timeout: Duration = .milliseconds(6000)

    public init(transport: Transport) { self.transport = transport }
    public func setTimeout(_ t: Duration) { timeout = t }

    public enum Failure: Error, CustomStringConvertible {
        case timeout(String), status(UInt16), noData(String)
        public var description: String {
            switch self {
            case .timeout(let s): "No reply to \(s) (timed out)"
            case .status(let s): String(format: "Device returned status 0x%04X", s)
            case .noData(let s): "Reply to \(s) had no usable data"
            }
        }
    }

    func send(_ d: Data) async throws {
        log.append((.now, true, d))
        try await transport.send(d)
    }

    func read(until deadline: ContinuousClock.Instant) async throws -> Bool {
        let left = deadline - .now
        guard left > .zero, let chunk = try await transport.receive(timeout: left) else { return false }
        log.append((.now, false, chunk)); pending.append(chunk)
        return true
    }

    /// Sends a VP request and waits for the reply with the same command.
    public func vp(_ f: VPFrame) async throws -> VPFrame {
        try await send(f.encode())
        let deadline = ContinuousClock.now + timeout
        var parser = VPFrameParser()
        while true {
            for r in parser.feed(pending) {
                if case .success(let reply) = r, reply.isReply, reply.answers(f.command) {
                    pending = Data()
                    if let s = reply.status, s != 0 { throw Failure.status(s) }
                    return reply
                }
            }
            pending = Data()
            guard try await read(until: deadline) else { throw Failure.timeout(String(format: "VP 0x%04X", f.command)) }
        }
    }

    public func rpc(_ f: HDRPCFrame) async throws -> HDRPCFrame {
        try await send(f.encode())
        let deadline = ContinuousClock.now + timeout
        while true {
            if let i = pending.firstRange(of: Data(HDRPCFrame.magic))?.lowerBound,
               let (reply, used) = HDRPCFrame.decode(pending[i...]) {
                pending.removeSubrange(i..<(i + used))
                if reply.type == HDRPCFrame.response { return reply }
            }
            guard try await read(until: deadline) else { throw Failure.timeout("hdrpc") }
        }
    }

    /// Sends an FPGA frame and collects B0=3 feedback frames until `count` arrive or time runs out.
    /// NOTE: which link carries FPGA frames on real hardware is not yet confirmed (docs/PROTOCOL.md).
    public func fpga(_ f: FPGAFrame, expect count: Int = 1) async throws -> [FPGAFrame] {
        try await send(f.encode())
        let deadline = ContinuousClock.now + timeout
        var got: [FPGAFrame] = []
        while got.count < count {
            for s in FrameScanner.scan(pending) {
                if case .fpga(_, _, let r) = s, r.b0 == FPGAClass.feedback.rawValue { got.append(r) }
            }
            if !got.isEmpty || pending.count > 1 << 20 { pending = Data() }
            if got.count >= count { break }
            guard try await read(until: deadline) else { break }
        }
        if got.isEmpty { throw Failure.timeout(f.label) }
        return got
    }

    /// Gathers FPGA frames that arrive within `window`, returning early once `until` is satisfied.
    func collect(for window: Duration, until: ([FPGAFrame]) -> Bool = { _ in false }) async throws -> [FPGAFrame] {
        let deadline = ContinuousClock.now + window
        var got: [FPGAFrame] = []
        while true {
            for s in FrameScanner.scan(pending) { if case .fpga(_, _, let f) = s { got.append(f) } }
            pending = Data()
            if until(got) { return got }
            guard try await read(until: deadline) else { return got }
        }
    }

    // MARK: Features

    public func deviceID() async throws -> String {
        if let r = try? await vp(VPFrame(command: VPCommand.getDeviceID)) {
            let p = [UInt8](r.payload)
            if p.count >= 2 {
                let n = Int(UInt16(p[0]) << 8 | UInt16(p[1]))
                if p.count >= 2 + n, let s = String(bytes: p[2..<(2 + n)], encoding: .ascii), !s.isEmpty { return s }
            }
        }
        let r = try await rpc(.call("GetDeviceID"))
        guard let id = r.deviceID else { throw Failure.noData("GetDeviceID") }
        return id
    }

    /// VP 0xA9 brightness (VP-series sending boxes). Other models need command 0x13, not yet decoded.
    public func setBrightness(_ percent: Int, auto: Bool = false) async throws {
        _ = try await vp(VPCommand.brightnessA9(percent: percent, auto: auto))
    }

    /// VP 0x0000 probe: the device-info reply HDSet uses to identify serial-connected boxes.
    /// Payload layout is not decoded yet; returned raw.
    public func probe() async throws -> Data {
        try await vp(VPFrame(command: VPCommand.probe)).payload
    }

    /// Reads back receiving-card parameter blocks (control W1=2). Returns concatenated data blocks.
    /// CAUTION: W1=2/3 come from HDSet's frame-name table, but HDSet 4.0.39 never sends them; current cards
    /// likely use the 0x14xx/0x1Cxx codes instead. FPGA frames travel over the USB-serial port.
    public func readReceivingParams(_ a: CardAddress) async throws -> Data {
        let replies = try await fpga(.control(.readBackReceivingParams, a), expect: 1)
        return replies.reduce(Data()) { $0 + $1.data }
    }

    /// Writes a parameter block to RAM, then optionally saves it to the card's flash (W1=3).
    public func writeReceivingParams(_ a: CardAddress, block: FPGAParamBlock, data: Data, saveToFlash: Bool) async throws {
        _ = try await fpga(.params(block, a, data: data))
        if saveToFlash { _ = try await fpga(.control(.saveParamsToReceivingCard, a)) }
    }

    public func close() { transport.close() }

    /// Raw session bytes for `hdctl decode`.
    public func capture() -> Data { log.reduce(Data()) { $0 + $1.2 } }
}

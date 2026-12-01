import Foundation
import Network

/// UDP or TCP to one host:port via Network.framework.
public final class NetTransport: Transport, @unchecked Sendable {
    public enum Kind: String, Sendable { case udp, tcp }
    public let label: String
    private let kind: Kind
    private let conn: NWConnection
    private let inbox = Inbox()

    public init(host: String, port: UInt16, kind: Kind, connectTimeout: Duration = .seconds(3)) async throws {
        label = "\(kind.rawValue)://\(host):\(port)"
        self.kind = kind
        let params: NWParameters = kind == .udp ? .udp : .tcp
        params.allowLocalEndpointReuse = true
        conn = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!, using: params)
        let ready = ReadyFlag()
        conn.stateUpdateHandler = { st in
            switch st {
            case .ready: ready.set(nil)
            case .failed(let e): ready.set(e)
            default: break
            }
        }
        conn.start(queue: .global())
        guard await ready.wait(timeout: connectTimeout) else {
            conn.cancel(); throw TransportError.openFailed(label)
        }
        pump()
    }

    private func pump() {
        if kind == .udp {
            // Each datagram arrives "complete"; that is not end-of-connection for UDP.
            conn.receiveMessage { [weak self] data, _, _, err in
                guard let self else { return }
                if let data, !data.isEmpty { self.inbox.push(data) }
                if err != nil { self.inbox.close(); return }
                self.pump()
            }
            return
        }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, done, err in
            guard let self else { return }
            if let data, !data.isEmpty { self.inbox.push(data) }
            if done || err != nil { self.inbox.close(); return }
            self.pump()
        }
    }

    public func send(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            conn.send(content: data, completion: .contentProcessed { e in
                if let e { c.resume(throwing: TransportError.ioFailed("\(e)")) } else { c.resume() }
            })
        }
    }

    public func receive(timeout: Duration) async throws -> Data? { await inbox.next(timeout: timeout) }
    public func close() { conn.cancel(); inbox.close() }
}

private final class ReadyFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Bool?
    private var cont: CheckedContinuation<Bool, Never>?
    func set(_ err: Error?) {
        lock.lock(); defer { lock.unlock() }
        guard result == nil else { return }
        result = err == nil; cont?.resume(returning: err == nil); cont = nil
    }
    func wait(timeout: Duration) async -> Bool {
        Task { try? await Task.sleep(for: timeout); self.set(TransportError.closed) }
        return await withCheckedContinuation { c in
            lock.lock()
            if let r = result { lock.unlock(); c.resume(returning: r); return }
            cont = c; lock.unlock()
        }
    }
}

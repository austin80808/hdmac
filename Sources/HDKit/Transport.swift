import Foundation

/// A byte pipe to one controller. Framing lives in the protocol layer, not here.
public protocol Transport: AnyObject, Sendable {
    var label: String { get }
    func send(_ data: Data) async throws
    /// Waits up to `timeout` for the next chunk of bytes. Returns nil on timeout.
    func receive(timeout: Duration) async throws -> Data?
    func close()
}

public enum TransportError: Error, CustomStringConvertible {
    case openFailed(String)
    case ioFailed(String)
    case closed

    public var description: String {
        switch self {
        case .openFailed(let s): "Could not open: \(s)"
        case .ioFailed(let s): "I/O failed: \(s)"
        case .closed: "Connection closed"
        }
    }
}

/// Thread-safe FIFO of received chunks with an async wait.
final class Inbox: @unchecked Sendable {
    private let lock = NSLock()
    private var chunks: [Data] = []
    private var waiters: [CheckedContinuation<Data?, Never>] = []
    private var closed = false

    func push(_ d: Data) {
        lock.lock()
        if let w = waiters.first {
            waiters.removeFirst(); lock.unlock(); w.resume(returning: d); return
        }
        chunks.append(d); lock.unlock()
    }

    func close() {
        lock.lock(); closed = true
        let ws = waiters; waiters.removeAll(); lock.unlock()
        ws.forEach { $0.resume(returning: nil) }
    }

    /// (data, isClosed) without waiting.
    private func poll() -> (Data?, Bool) {
        lock.withLock {
            if !chunks.isEmpty { return (chunks.removeFirst(), false) }
            return (nil, closed)
        }
    }

    func next(timeout: Duration) async -> Data? {
        let (d, isClosed) = poll()
        if let d { return d }
        if isClosed { return nil }
        return await withTaskGroup(of: Data?.self) { group in
            group.addTask { await self.wait() }
            group.addTask { try? await Task.sleep(for: timeout); return nil }
            let first = await group.next() ?? nil
            group.cancelAll()
            if first == nil { self.cancelOneWaiter() }
            return first
        }
    }

    private func wait() async -> Data? {
        await withCheckedContinuation { c in
            lock.lock()
            if !chunks.isEmpty { let d = chunks.removeFirst(); lock.unlock(); c.resume(returning: d); return }
            if closed { lock.unlock(); c.resume(returning: nil); return }
            waiters.append(c); lock.unlock()
        }
    }

    private func cancelOneWaiter() {
        lock.lock()
        let w = waiters.isEmpty ? nil : waiters.removeFirst()
        lock.unlock()
        w?.resume(returning: nil)
    }
}

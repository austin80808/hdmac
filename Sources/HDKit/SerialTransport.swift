import Foundation
import Darwin

#if os(macOS)

/// USB-serial (CH34x / CP210x) via POSIX termios. Raw 8N1, no flow control.
public final class SerialTransport: Transport, @unchecked Sendable {
    public let label: String
    private var fd: Int32 = -1
    private let inbox = Inbox()
    private var source: DispatchSourceRead?
    private let queue = DispatchQueue(label: "hd.serial")

    public init(path: String, baud: Int) throws {
        label = path
        fd = open(path, O_RDWR | O_NOCTTY | O_NONBLOCK)
        guard fd >= 0 else { throw TransportError.openFailed("\(path): \(String(cString: strerror(errno)))") }
        var t = termios()
        tcgetattr(fd, &t)
        cfmakeraw(&t)
        t.c_cflag |= tcflag_t(CLOCAL | CREAD)
        t.c_cflag &= ~tcflag_t(CRTSCTS | CSTOPB | PARENB)
        t.c_cflag = (t.c_cflag & ~tcflag_t(CSIZE)) | tcflag_t(CS8)
        tcsetattr(fd, TCSANOW, &t)
        // IOSSIOSPEED allows non-standard rates (e.g. 921600) on macOS.
        var speed = speed_t(baud)
        if ioctl(fd, 0x80045402 /* IOSSIOSPEED */, &speed) != 0 {
            cfsetspeed(&t, speed); tcsetattr(fd, TCSANOW, &t)
        }
        tcflush(fd, TCIOFLUSH)
        let s = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        s.setEventHandler { [weak self] in
            guard let self else { return }
            var buf = [UInt8](repeating: 0, count: 4096)
            let n = read(self.fd, &buf, buf.count)
            if n > 0 { self.inbox.push(Data(buf[0..<n])) }
        }
        s.resume(); source = s
    }

    public func send(_ data: Data) async throws {
        guard fd >= 0 else { throw TransportError.closed }
        var off = 0
        while off < data.count {
            let n = data.withUnsafeBytes { write(fd, $0.baseAddress! + off, data.count - off) }
            if n < 0 {
                if errno == EAGAIN { try await Task.sleep(for: .milliseconds(2)); continue }
                throw TransportError.ioFailed(String(cString: strerror(errno)))
            }
            off += n
        }
    }

    public func receive(timeout: Duration) async throws -> Data? { await inbox.next(timeout: timeout) }

    public func close() {
        source?.cancel(); source = nil
        if fd >= 0 { Darwin.close(fd); fd = -1 }
        inbox.close()
    }

    /// USB-serial devices macOS exposes (skips Bluetooth and debug ports).
    public static func candidatePorts() -> [String] {
        let all = (try? FileManager.default.contentsOfDirectory(atPath: "/dev")) ?? []
        return all.filter { $0.hasPrefix("cu.") }
            .filter { n in ["usbserial", "wchusbserial", "SLAB_USBtoUART", "usbmodem"].contains { n.contains($0) } }
            .map { "/dev/" + $0 }.sorted()
    }
}
#endif

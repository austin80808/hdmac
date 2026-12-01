import Foundation

/// HDSet's "arm then read 8 blocks" FPGA sequences (docs/PROTOCOL.md "Current receiving-card codes").
///
///     arm:   B0=2, W1=0x14NN, W2=0, 512 zero bytes
///     read:  B0=1, W1=0x1CNN, W2=block 0...7
///     reply: B0=3, W1=0xE280, B1/B2 = port/card; block 0 holds N at [0], magic 5A A5 at [4..5],
///            16-byte records from 0x10 (31 in block 0, 32 per later block)
public enum BlockRead: Sendable, CaseIterable {
    /// Lamp-board ("FLASH") detect + read-back: 0x1405 / 0x1C05 (FUN 0x930340).
    case lampBoards
    /// Receiving-card ID / flash-ID read: 0x1407 / 0x1C07 with a barrier (FUN 0x945ea0).
    case cardIDs

    public var arm: UInt16 { self == .lampBoards ? 0x1405 : 0x1407 }
    public var read: UInt16 { self == .lampBoards ? 0x1C05 : 0x1C07 }
    /// Per-read timeout HDSet sets (msg+0x1c).
    public var readTimeout: Duration { self == .lampBoards ? .milliseconds(500) : .milliseconds(1000) }
    public var label: String { self == .lampBoards ? "lamp-board flash read" : "card ID read" }

    public static let replyCode: UInt16 = 0xE280
    public static let magic: [UInt8] = [0x5A, 0xA5]
    public static let maxBlocks = 8

    /// Frames HDSet sends before the reads.
    public func setupFrames(_ a: CardAddress) -> [FPGAFrame] {
        switch self {
        case .lampBoards:
            return [FPGAFrame(b0: 2, b1: a.port, b2: a.card, w1: arm, w2: 0, data: Data(count: 512))]
        case .cardIDs:
            // Arm is broadcast (port 0, all cards), then a B0=1 W1=0 barrier.
            return [FPGAFrame(b0: 2, b1: 0, b2: CardAddress.allCards, w1: arm, w2: 0, data: Data(count: 512)),
                    FPGAFrame(b0: 1)]
        }
    }

    public func readFrame(_ a: CardAddress, block: Int) -> FPGAFrame {
        FPGAFrame(b0: 1, b1: a.port, b2: a.card, w1: read, w2: UInt16(block))
    }

    /// Records parsed from the reply blocks (block index -> 512-byte data).
    public struct Result: Sendable, Equatable {
        public var count: Int
        public var records: [Data]
    }

    public enum ParseError: Error, CustomStringConvertible {
        case noBlockZero, badMagic
        public var description: String {
            switch self {
            case .noBlockZero: "No reply to block 0"
            case .badMagic: "Block 0 doesn't carry the 5A A5 marker"
            }
        }
    }

    /// Blocks needed for N records: 1 if N <= 31, else (N >> 5) + 1 (as HDSet computes it).
    public static func blocksNeeded(_ n: Int) -> Int { n <= 31 ? 1 : (n >> 5) + 1 }

    public static func parse(_ blocks: [Int: Data]) throws -> Result {
        guard let b0 = blocks[0], b0.count >= 0x10 else { throw ParseError.noBlockZero }
        let b = [UInt8](b0)
        guard b[4] == magic[0], b[5] == magic[1] else { throw ParseError.badMagic }
        let n = Int(b[0])
        var recs: [Data] = []
        var i = 0x10
        while recs.count < n && i + 16 <= b.count { recs.append(Data(b[i..<(i + 16)])); i += 16 }
        var blk = 1
        while recs.count < n, let d = blocks[blk] {
            let bb = [UInt8](d); var j = 0
            while recs.count < n && j + 16 <= bb.count { recs.append(Data(bb[j..<(j + 16)])); j += 16 }
            blk += 1
        }
        return Result(count: n, records: recs)
    }
}

public extension Controller {
    /// Runs one arm-then-read sequence against one receiving card.
    func blockRead(_ kind: BlockRead, _ a: CardAddress) async throws -> BlockRead.Result {
        for f in kind.setupFrames(a) {
            try await send(f.encode())
            // HDSet waits out a collect window after the arm (2000 ms lamp boards, 500 ms barrier);
            // drain whatever comes back without requiring a reply.
            _ = try await collect(for: .milliseconds(150))
        }
        var blocks: [Int: Data] = [:]
        var needed = BlockRead.maxBlocks
        var blk = 0
        while blk < needed {
            try await send(kind.readFrame(a, block: blk).encode())
            for r in try await collect(for: kind.readTimeout, until: { $0.contains { $0.w1 == BlockRead.replyCode } }) where
                r.b0 == FPGAClass.feedback.rawValue && r.w1 == BlockRead.replyCode && r.replyPort == a.port & 7 && r.b2 == a.card {
                blocks[blk] = r.data
            }
            if blk == 0 {
                guard let b0 = blocks[0], b0.count > 0 else { throw BlockRead.ParseError.noBlockZero }
                needed = BlockRead.blocksNeeded(Int(b0[0]))
            }
            blk += 1
        }
        return try BlockRead.parse(blocks)
    }
}

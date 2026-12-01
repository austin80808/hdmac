// Self-checks for HDKit. Run: swift run hdcheck   (exit code 1 on any failure)
import Foundation
import HDKit

nonisolated(unsafe) var failures = 0
nonisolated(unsafe) var passed = 0
func check(_ name: String, _ ok: @autoclosure () throws -> Bool) {
    let r = (try? ok()) ?? false
    if r { passed += 1 } else { failures += 1; print("FAIL  \(name)") }
}

// Worked example built by HDSet.exe FUN_00c91060 (docs/PROTOCOL.md).
let example = Data(hex: "56 50 00 08 00 07 00 03 02 00 01 00 BB AA")!

check("encodes known example",
      VPFrame(command: 7, payload: Data([2, 0, 1])).encode() == example)

do {
    var p = VPFrameParser()
    let r = p.feed(example)
    let first = try? r.first?.get()
    check("parses known example", r.count == 1 && first == VPFrame(command: 7, payload: Data([2, 0, 1])))
}

do {
    var p = VPFrameParser()
    let stream = Data([0xFF, 0x00, 0x56]) + example + VPFrame(command: 0x40).encode()
    var cmds: [UInt16] = []
    for b in stream { cmds += p.feed(Data([b])).compactMap { try? $0.get().command } }
    check("parses byte-by-byte with leading junk", cmds == [7, 0x40])
    check("counts dropped junk bytes", p.droppedBytes == 3)
}

do {
    var bad = example; bad[12] ^= 0x01
    var p = VPFrameParser()
    if case .failure(.badChecksum) = p.feed(bad).first { check("rejects bad checksum", true) }
    else { check("rejects bad checksum", false) }
}

do {
    let s = ParamSnapshot(source: "test", port: 1, index: 3, bytes: Data([0xDE, 0xAD, 0xBE, 0xEF]))
    let back = try JSONDecoder().decode(ParamSnapshot.self, from: JSONEncoder().encode(s))
    check("snapshot round-trips", back.bytes == Data([0xDE, 0xAD, 0xBE, 0xEF]))
}

// FPGA frames: expected CRCs cross-checked with Python zlib.crc32.
do {
    let f = FPGAFrame(b0: 1).encode()
    check("fpga 37-byte form length", f.count == 37)
    check("fpga 37-byte CRC = 0x5b1507fc", f.suffix(4) == Data([0xFC, 0x07, 0x15, 0x5B]))
    let g = FPGAFrame(b0: 2, w2: 1, data: Data([0xAA, 0xBB, 0xCC])).encode()
    check("fpga 533-byte form length", g.count == 533)
    check("fpga 533-byte CRC = 0x384d3256", g.suffix(4) == Data([0x56, 0x32, 0x4D, 0x38]))
    let back = try? FPGAFrame.decode(g)
    check("fpga decode round-trip", back?.b0 == 2 && back?.w2 == 1 && back?.data.prefix(3) == Data([0xAA, 0xBB, 0xCC]))
    var bad = g; bad[20] ^= 1
    check("fpga rejects bad CRC", (try? FPGAFrame.decode(bad)) == nil)
}

// Read-back / save examples from docs/PROTOCOL.md (CRCs from zlib.crc32).
do {
    let r = FPGAFrame.control(.readBackReceivingParams, .all(port: 0)).encode()
    check("read-back frame CRC 8d7c18c4", r.suffix(4) == Data([0x8D, 0x7C, 0x18, 0xC4]))
    let s = FPGAFrame.control(.saveParamsToReceivingCard, .all(port: 0)).encode()
    check("save frame CRC 13ffc25b", s.suffix(4) == Data([0x13, 0xFF, 0xC2, 0x5B]))
    let w = FPGAFrame.params(.basic, CardAddress(port: 0, card: 0), data: Data([0xAA, 0xBB, 0xCC])).encode()
    check("param write CRC e8dd87cf", w.suffix(4) == Data([0xE8, 0xDD, 0x87, 0xCF]))
    check("reply port 0xF9 -> 1", FPGAFrame(b0: 3, b1: 0xF9).replyPort == 1)
}

// Lamp-board read examples from docs/PROTOCOL.md (CRCs via zlib).
do {
    let arm = BlockRead.lampBoards.setupFrames(CardAddress(port: 1, card: 3))[0].encode()
    check("0x1405 arm CRC cb8d074f", arm.count == 533 && arm.suffix(4) == Data([0x4F, 0x07, 0x8D, 0xCB]))
    let rd = BlockRead.lampBoards.readFrame(CardAddress(port: 1, card: 3), block: 0).encode()
    check("0x1C05 read CRC 6de32382", rd.count == 37 && rd.suffix(4) == Data([0x82, 0x23, 0xE3, 0x6D]))
    check("blocks needed 31 -> 1, 32 -> 2, 255 -> 8", BlockRead.blocksNeeded(31) == 1 && BlockRead.blocksNeeded(32) == 2 && BlockRead.blocksNeeded(255) == 8)
    var b0 = Data(count: 512); b0[0] = 33; b0[4] = 0x5A; b0[5] = 0xA5
    let b1 = Data(repeating: 0xEE, count: 512)
    let r = try? BlockRead.parse([0: b0, 1: b1])
    check("parse 33 records across 2 blocks", r?.records.count == 33 && r?.records.last == Data(repeating: 0xEE, count: 16))
}

// Parameter path examples (docs/PROTOCOL.md "Receiving-card parameter path"; CRCs via zlib).
do {
    let t1 = FPGAFrame(b0: 2, b1: 1, b2: 0xFF, w1: 1, data: Data(count: 512)).encode()
    check("T1 basic port 1 CRC 9c756706", t1.suffix(4) == Data([0x06, 0x67, 0x75, 0x9C]))
    let sv = FPGAFrame.control(.saveParamsToReceivingCard, .all(port: 1)).encode()
    check("save port 1 CRC dae79a34", sv.suffix(4) == Data([0x34, 0x9A, 0xE7, 0xDA]))
    let rb = FPGAFrame.control(.readBackReceivingParams, CardAddress(port: 1, card: 0)).encode()
    check("read-back port 1 card 0 CRC 3ef463a6", rb.suffix(4) == Data([0xA6, 0x63, 0xF4, 0x3E]))
    let cfg = ReceivingConfig(tables: [1: Data(count: 512), 2: Data(count: 512), 3: Data(count: 512), 4: Data(count: 0x1200)])
    let fr = cfg.sendFrames(port: 1, save: true)
    check("send order T1 T2 T3 T4x8 save notify", fr.map(\.w1) == [1, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4, 3, 7] && fr.map(\.b0) == [2,2,2,2,2,2,2,2,2,2,2,1,1])
    check("trace chunks W2 0..7, capped at 0x1000", fr.filter { $0.w1 == 4 && $0.b0 == 2 }.map(\.w2) == Array(0...7))
    let back = ReceivingConfig.assemble(fr.filter { $0.b0 == 2 })
    check("assemble inverts send", back.tables[4]?.count == 0x1000 && back.tables[1]?.count == 512)
    let snap = ParamSnapshot(source: "t", port: 1, index: 0, config: cfg)
    check("v2 snapshot keeps all tables", snap.config.tables.count == 4 && snap.format == "hdmac-recv-params/2")
}

// Serial probe literal from 0xb23a60.
check("probe frame", VPFrame(command: VPCommand.probe).encode() == Data(hex: "56 50 00 08 00 00 00 00 00 ae aa"))
check("brightness A9 50% frame", VPCommand.brightnessA9(percent: 50, auto: false).encode() == Data(hex: "56 50 00 08 00 a9 00 03 03 32 00 01 8f aa"))
check("device ID literal", VPFrame(command: VPCommand.getDeviceID).encode() == Data(hex: "5650000800aa00000158aa"))

print("\(passed) passed, \(failures) failed")
exit(failures == 0 ? 0 : 1)

# HDSet V4.0.39.16 protocol notes (static analysis only)

> **Read the last section first (2026-12-01).** "Transport, read-back loop and remaining gaps" supersedes earlier claims. FPGA frames travel over a `QSerialPort` (115200 8N1), not the network. HDSet 4.0.39 never sends W1=2/3 (read back / save); real callers use 0x14xx/0x1Cxx. VP 0x90 brightness is unreachable; 0xA9 is used for VP-series models, otherwise command 0x13. The serial probe is VP 0x0000, tried at 115200 then 256000 baud.
>
> **Correction (2026-12-01):** earlier sections that place receiving-card and brightness logic in the CASDK2 DLLs are wrong. CASDK2* is Konica Minolta's colour-analyzer SDK (CA-310/410). Receiving-card traffic uses the FPGA frame (`55`x7 `D5`, CRC-32 LE) described in the last section; brightness BF is a field in configDLL6619's parameter blob.


Target: `HDSet.exe`, SHA-256 `eafa7d3a90fbcb47ffacdee50d3d83c28fecc6ae14f449465e48ec096ab2cab1`, PE x86, Qt 5.6.3, Ghidra 12.1.4 via REA.
No hardware and no runtime capture were used. Every claim is tagged **[observed]** (seen in code or shipped data), **[inferred]** or **[unknown]**.
Evidence IDs are the REA `ev_...` ids (abbreviated here to the first 12 hex digits after `ev_`; full ids are in the REA session ledger and can be re-fetched with `get_evidence_bundle`).

## 0. Headline: this report is INCOMPLETE and the main finding is where the real protocol lives

1. **[observed]** `HDSet.exe` contains two separate wire protocols, plus a third path that it does not implement itself:
   - **"VP" frame protocol** (`HVPProtocol`, `tyVPCommand`): 16-bit-sum checksum, `V P` magic, UDP/serial/USB transport. Fully decoded below (section 3). This is the protocol used for the sending-box / video-processor family (VP*, T9xx, KV*, and the HVpSetting brightness UI). Ev: `c3be80603696` (FUN_00c72210), `98b8c01bd888` (command builders).
   - **UDP "search device" listener** (`HSearchDevice`, UDP 9526): section 2. Partly decoded; the datagram that makes a device announce itself was **not** found.
   - **Receiving-card configuration is NOT implemented in HDSet.exe.** Names such as `SetBrightBF`, `GetBrightBF`, `Set9931AddBrightMode`, `?put_BrightnessUnit@CASDK2Ca@@QAEHH@Z` are strings in `HDSet.exe` used to resolve exports from `CASDK2.dll` / `CASDK2Comm.dll` / `CASDK2Socket.dll` (Ev `77b8a215a2c8`, strings at 0x14b6b74..0x14b7ef6). So the receiving-card read/write command codes, block sizes and flash-save steps live in those DLLs, which are **not loaded in the REA session**. Question 3 is therefore **unknown** from this binary alone. Next step: `open_binary` on `CASDK2Comm.dll` (584 KB) and `CASDK2Socket.dll` (98 KB, imports only WS2_32), plus `configDLL6619.dll`.
2. Raw Ethernet/pcap/NDIS: **not found.** Network search uses ordinary Qt `QUdpSocket` bound to each adapter's IPv4 (section 2). `CASDK2Socket.dll` imports WS2_32 only (no wpcap/NDIS strings seen, `strings` scan) **[observed]**, so it is also most likely plain Winsock **[inferred]**.

## 1. Transports

| Transport | Evidence | Detail |
|---|---|---|
| Network adapter search (UDP) | `FUN_00a02f30` (Ev `3fc4b448dfae`), `FUN_00b91d40` (Ev `55ad56655c21`), `FUN_00b19910` (Ev `afc4c2381fc8`) | Per adapter: skip if IP is `0.0.0.0` or `127.0.0.1`; create `HSearchDevice` object (ctor `FUN_00b90c90`); `QUdpSocket::bind(<adapter ip>, 9526, mode 5)`; start a 200 ms `QTimer` (slot `SearchTimer()`); socket `readyRead` -> slot `RecvUdpPacket()` (= `FUN_00b91470`). Stored second port 0x2537 = **9527**. **[observed]** Log text "Search started on"/"Failed to start search on". |
| Broadcast address | `FUN_00b91340` (Ev `129e3a057e93`) | Reply target = device's own IP if it is in the tracked list or same subnet as the adapter (mask test); otherwise string `"255.255.255.255"`. **[observed]** |
| VP broadcast on 10000 | `FUN_007dc6b0` (Ev `31865b6e3a08`), `FUN_007dbca0` | UDP socket bound to `QHostAddress(6)` = `AnyIPv4` (Qt enum 6), port **10000** (0x2710), 2000 ms timer. `FUN_007dbca0` walks `GetAdaptersInfo`, and for every adapter builds a VP frame (`FUN_00c72210`) and sends it as a UDP datagram to the **directed broadcast** of that adapter (`(mask & ip) \| ~mask`, computed in `FUN_007dcb70`) on port **7421 (0x1CFD)**. **[observed]**. The command id and payload used in that broadcast were not recovered (decompiler dropped the stack args) **[unknown]**. |
| Text probes to port 4001 | `FUN_007dc990` `"(ip)\r\n"` sent to `QHostAddress(1)` = Broadcast, port 4001 (0xFA1), from the port-10000 socket (also `FUN_007dc8e0` sends a VP frame to Broadcast:7421); `FUN_007e4b30` `"(info,dev)\n\r"` to port 4001 of a stored device IP, socket bound to UDP **10005 (0x2715)** in `FUN_007dfa80` (class `HDSynchronousTcpHandleNew`). **[observed]** What replies is **[unknown]**. |
| USB serial (COM) | `deviceinfo.xml` `ConnectType` attribute (shipped data) | `COM_115200`: T901, T901A, T902, T902M, VP210/210A/210B, VP410/410B, VP420/620/820, VP630/830/640/840, VP1220/1620, VP1240/1640, VP8000M. `COM_256000`: T901_Test, KV210, KV410, VP210S, VP410S, VP210H. Drivers shipped: CP210x, CH341, CH343. **[observed]** Data bits/parity/stop/flow: **[unknown]** (Qt5SerialPort imports are ordinal-only; not located). |
| USB bulk (libusb) | `deviceinfo.xml` `ConnectType="USB_BULK_V1.0"`; `HDVP-Config/HDVP-Config.inf` `VID_0462&PID_1A15` provider libusbK; exe contains `\\.\libusb0-%04u` | Models: VP410H, VP2060/2460/3060/4060, VP1240A, VP1640A, VP620A, VP820A, VP2060_1, T16, T08, T08F, FT08, VP2430. VID **0x0462**, PID **0x1A15** **[observed in inf only]**. Endpoints/transfer sizes: **[unknown]**. |
| USB HID (hidapi.dll) | import only | Usage and VID/PID **[unknown]**. |
| TCP (`HTcpClient`, `EasyTcpServer`, `HManuallyEstablishTcp`) | RTTI only | Ports **[unknown]**. |

### Model ids
`deviceinfo.xml` maps `FPGA_ID_0` (signed 8/16-bit id read from the device) or `DeviceID` to a model name, e.g. -16 T901, -39 KV210, -71 KV410, -38 VP210S, -112 VP2060, -255 VP8000M, -33 VP210, and positive ids for card families (5 C3i, 18 A3, 21 A6, 30 D15 ...). **[observed]** The command that returns this id is **[unknown]**.

## 2. UDP search listener (`HSearchDevice`, port 9526)

`FUN_00b91470` (`RecvUdpPacket`, Ev `8a98d686fa77`): drains datagrams into a 0x800 buffer. Datagram must be at least 6 bytes. **uint16 little-endian at offset 4 is the type.** Dispatch:

| type @ [4..6) LE | handler | Expected datagram length | What it does (observed) |
|---|---|---|---|
| 0x0002 | `FUN_00b91630` (Ev `f208f3ae87a3`) | exactly 0x15 (21) | Copies device id bytes [6..0x15), registers device (`FUN_00d5e6a0`), sends a reply with type 3 to the device (or broadcast) |
| 0x0004 | `FUN_00b91100` | >= 0x4F; variable tail with length byte at [0x4D] | Passes to `FUN_00d5e600` (device-info update, emits `UpdateDeviceInfo(char*, QString, QString, int)`) |
| 0x0005 | `FUN_00b91a80` | > 0x52, total = [0x51] + 0x52 + extra | Strips 4 bytes, calls `FUN_00d5e600`, replies with type 6 header `00 00 00 01 06 00` + echoed fields |
| 0x0009 | `FUN_00b91790` | exactly 0x15 | Builds a type 0x000A packet carrying the adapter's IPs (via `inet_addr`) and sends it to `QHostAddress(1)` = `Broadcast` (255.255.255.255) port **9527** (object field +0x24). Not localhost: Qt `SpecialAddress` 1 is Broadcast. |
| 0x0340 | `FUN_00b91c40` (asm in Ev `452388d86f2a`) | any | Replies with **25 bytes** (0x19): see worked example A |

Worked example A (type 0x0340 -> 0x0341 reply), built from the assembly at 0xb91c79..0xb91d00 **[observed]**:
```
off  0..3   04 00 00 01          (constant dword 0x01000004)
off  4..5   41 03                (0x0341 LE)
off  6..13  copy of request[6..14)  (8 bytes; device id)
off 14..17  copy of request[0x0E..0x12)
off 18..19  copy of request[0x12..0x14)
off 20      copy of request[0x14]
off 21..24  copy of request[0x15..0x19)
```
sent via `writeDatagram(buf, 0x19, destIP, destPort)` where destIP = `FUN_00b91340` choice and destPort = the sender's source port.

**Role [inferred]:** these are device -> PC announcements ("here I am") answered by PC -> device acks, with a type-0x0A broadcast to port 9527 so other HDSet instances/tools on the LAN learn the adapter addresses. HDSet does **not** appear to send an active "who is there" probe from `HSearchDevice` itself; the `SearchTimer()` slot body was not located (**[unknown]**), so if there is an active probe it is in that slot or in the CASDK2 DLLs. The reply field meanings (model, firmware, temperature, voltage, receiver count) are **[unknown]**; `recvmntrspt.xml` only says which receiver ids (ID_34, ID_37 ...) support TotalRunTime, ContinuousRunTime, Temperature, Voltage monitoring **[observed]**.

## 3. "VP" frame (fully decoded)

Builder: `FUN_00c72210` (Ev `c3be80603696`), called from ~100 command wrappers (list in Ev `c016c51f8610`).

```
off 0   'V' (0x56)
off 1   'P' (0x50)
off 2   0x00          constant, meaning unknown
off 3   0x08          constant, meaning unknown
off 4-5 command id, big-endian uint16
off 6-7 payload length N, big-endian uint16   (read from QByteArray size field)
off 8.. payload (N bytes)
end-3,-2  checksum = (sum of ALL preceding bytes incl. 'V','P') mod 65536, big-endian
end-1   0xAA trailer
```
Checksum: plain 16-bit additive sum, no polynomial/init/xorout **[observed]**. Total length = 8 + N + 3.

Send path: wrapper -> `FUN_00bd9460(frame, 6000, 0xFFFE)` (Ev `8b6983a42dcf`): `6000` is stored as a field of the active transport object (looks like a timeout in ms **[inferred]**), `0xFFFE` stored next to it (target/broadcast address **[inferred]**); then virtual `+0x74` of the transport (`HTransport` subclass: serial, USB bulk or UDP) sends the bytes. Reply arrives asynchronously as signal `CommandFeedback(tyVPCommand, tyVPStatus, QByteArray, int)` (strings at 0xfc5dc8/0xfc5e28) **[observed]**; reply frame format and status codes **[unknown]** (parser not located).

Command ids seen (id, payload built, caller; **semantics unknown unless stated**):

| id | payload | wrapper |
|---|---|---|
| 0x03 | `12 a b(2) c(2) d(2) e(2)` | FUN_00c919d0 |
| 0x04 | `02 x` | FUN_00c901d0 |
| 0x05 | `03 00 x` | FUN_00c91510 |
| 0x06 | `03 00 x` | FUN_00c90390 |
| 0x07 | `02 00 x` | FUN_00c91060 |
| 0x08 | `06 00 a b c d` | FUN_00c902a0 |
| 0x02 | `03 a b` | FUN_00c90630 |
| 0x12 | `15 idx ...` (copies a 0x14-byte config struct) | FUN_00c909e0 |
| 0x13 | `13 idx a ...` | FUN_00c90870 |
| 0x14 | `02 x` | FUN_00c916a0 |
| 0x15 | `<2B> x ... ` | FUN_00c90700 |
| 0x18 | `x` | FUN_00c915e0 |
| 0x19 | width/height pairs (QSize x2, 4 x 2 bytes) | FUN_00c913a0 |
| 0x1A / 0x1B / 0x29 | `02 x` (stores x in object +0x40/+0x41/+0x42) | FUN_00c91200 / FUN_00c912d0 / FUN_00c91130 |
| 0x22 | `05 <2B> <2B>` | FUN_00c91770 |
| 0x40 | large 0x4x-byte table (4 groups of 0x11 bytes) | FUN_00c90b90 |
| 0x62 | 7-byte-ish struct | FUN_00c904f0 / FUN_00c91880 |
| 0x64, 0x65, 0x66 | other family (`FUN_00af6c10/6c80` helpers) | FUN_005a6d10 / 5a6bd0 / 5a6b00 |

Worked example B (a frame built exactly as `FUN_00c91060` does with x = 0x01: cmd 0x07, payload `02 00 01`) **[observed construction, semantic unknown]**:
```
56 50 00 08 | 00 07 | 00 03 | 02 00 01 | 00 BB | AA
sum = 0x56+0x50+0x00+0x08+0x00+0x07+0x00+0x03+0x02+0x00+0x01 = 0xBB
```

## 4. Answers to the three questions

1. **Discovery/status.** Network: bind UDP 9526 on every non-loopback adapter IPv4 and listen (section 2); VP broadcast from UDP 10000 to the directed broadcast on 7421 (section 1); text probes `(ip)` / `(info,dev)` to UDP 4001. Serial: 115200 or 256000 baud by model (section 1). USB bulk: libusbK VID 0x0462 PID 0x1A15. The discovery request payload and the reply field layout (model, firmware, temperature, voltage, link, receiver count) are **unknown**.
2. **Brightness.** **Unknown.** `BrightnessSettingWidget` and `HVpSetting/brightness` exist (Ev `77b8a215a2c8`), and `Brightness set success/failed` strings at 0x1030b94/0x1030fcc, but the slot -> VP command mapping was not traced. For receiving cards it goes through `CASDK2` exports `SetBrightBF`/`GetBrightBF`/`put_BrightnessUnit` (not in this binary).
3. **Receiving-card parameters.** **Unknown** from this binary (delegated to CASDK2*.dll). Static hints only: `SendRecvParamList.ini` (per-send-card `netPort`, `recvNum`, `sendAll`), `recvcardsupportinfo.xml` (1.7 MB feature matrix), `HwConf.ini` (per-LED-driver-chip register presets such as `GCLKSmartMax`, `WRConfigCnt1`), `local/recvcard/*` (K08, R508, R512, ...). These give parameter *names*, not wire layout.

## 5. Biggest unknowns / next steps (in order of payoff)
1. Open `CASDK2Comm.dll` and `CASDK2Socket.dll` in REA; trace exports `SetBrightBF`, `GetBrightBF`, receiver read/write, and the framing there. This is where receiving-card parameters, flash save and the sending-card/receiver addressing almost certainly live.
2. Find the `SearchTimer()` body (HSearchDevice, slot at string 0x1019c04) and the `on_UdpReadyRead` consumer for the port-10000 socket; recover the cmd id/payload used by `FUN_007dbca0` (read the stack pushes in `procedure_assembly`, not the decompiler).
3. Locate the VP reply parser (emitter of `CommandFeedback`) to get reply framing/status codes; map `tyVPCommand` enum values to names (a name table may exist near the moc strings at 0x1327d4a).
4. Trace `BrightnessSettingWidget::on_pushButton_brightness_clicked` to its VP command id.
5. Serial parameters: find `HHDSerialPort` open routine (Qt5SerialPort calls are ordinal imports so name search fails; use xrefs on the IAT).
6. Beware: Ghidra mis-renders some immediates in these functions as addresses of wide strings (e.g. `L"spinBox_temp"+0xf`). Trust only the assembly for constants (as done for 0x0341 reply).

## CASDK2 (receiving cards)

Evidence ids are abbreviated to 12 hex digits after `ev_`. "PE-parse" means the PE export directory / bytes were read directly with a `python3 -I` script (not an REA call).

**Headline: the CASDK2*.dll files are NOT receiving-card code.** They are Konica Minolta's colour-analyzer SDK. The hypothesis in sections 0, 4 and 5 above ("receiving-card read/write, brightness and flash-save live in CASDK2*.dll") is **refuted**. Receiving-card traffic is built inside `HDSet.exe` itself (new finding, C4 below).

### C1. What the CASDK2 DLLs are (all **observed**)

| File | Evidence | What it is |
|---|---|---|
| `CASDK2.dll` (1.19 MB x86) | PE-parse of export directory (746 names); strings: PDB path `...Konica Minolta\SE\90_git\CaSoftware\sdk\lib\win\x86\Release\CASDK2.pdb`, `CA-310`, `CA-410 Series`, `CA-500`, `CA-527`, `USB\VID_132B&PID_210D/210E`, ASCII instrument commands `COM,1` `MES,1` `MES,2` `CAL,1` `IDO,1` `MCH,00` | SDK for Konica Minolta CA-series colour analyzers. Exports are classes `CASDK2Ca200`, `CASDK2Ca`, `CASDK2Cas`, `CASDK2Probe(s)`, `CASDK2OutputProbes`, `CASDK2Memory`, `CASDK2Discovery` (`SearchAllUSBDevices`). |
| `CASDK2Comm.dll` (584 KB) | Ev `c279dcfb0269` (REA overview, 5121 procs); Ev `4e625f6325d0` (`search_procedures "Bright"` = empty); PE-parse: 9 exports | Serial wrapper: `CommOpen(name,baud,parity,data,stop,?)`, `CommRead`, `CommReadBytes`, `CommWrite`, `CommClose`, `CommPurge`, `CommFlowCtrl`, `CommCancelRead`. Imports `CreateFileA/W`, `ReadFile`, `WriteFile`, `SetCommState`. No framing, checksum or command table. |
| `CASDK2Socket.dll` (98 KB) | PE-parse: `CASDK2Socket::SockOpen(const char*, __int64)`, `SockWrite(const char*)`, `SockRead`, `SockClose`, `SockCancelRead` | Raw TCP client (WS2_32) for the same instruments; `SockWrite` takes a C string. |
| `CASDK2Calc.dll` (7.2 MB) | PE-parse: 19 exports `CalcFunctions::CalculateColor/TcpDuv/Flicker/VRR/FilterWaveform...` | Colorimetry / flicker maths. |

HDSet.exe's strings reference `CASDK2Ca200::AutoConnect/SetConfiguration/get_Cas/get_SingleCa/AutoDisconnect/DisconnectAll`, `CASDK2Ca::get_Probes/get_Memory/get_DisplayProbe/...` and `CASDK2Ca::put_BrightnessUnit` / `CASDK2Cas::put_BrightnessUnit`. That is the *luminance unit* (cd/m2 vs fL) of the measuring instrument, nothing to do with LED brightness. The DLLs open their own COM port / TCP socket to the *instrument*; they take no bytes from HDSet's `HTransport` and carry no VP frame, receiving-card addressing, flash step or CRC. Answers to the brief for these DLLs: items 1-5 **not applicable** (instrument protocol, plain text).

### C2. Where `SetBrightBF` / `GetBrightBF` / `Set9931AddBrightMode` really live (**observed**)

A byte search of the whole install tree finds those names only in `HDSet.exe` and **`configDLL6619.dll`** (5.05 MB x86), not in any CASDK2 DLL. `configDLL6619.dll` (467 exports by PE-parse; imports only GDI32/KERNEL32/OLEACC/OLEAUT32/USER32/comctl32/comdlg32/ole32/shell32; no WS2_32, no serial calls) is an **LED driver-IC parameter model**, not a transport:
- Setters/getters of a config struct: `SetBrightBF 0x100bbd50`, `GetBrightBF 0x100bbee0`, `SetBrightBFNew 0x100bbcf0`, `GetBrightBFNew 0x100bbd20`, `Set9931AddBrightMode 0x10101180`, `Get9931AddBrightMode 0x10101ed0`, `Set/GetBrightness6619`, `SetCurrent6619`, `SetGammaStart6619`, `SetRefreshRate6619`, `SetShiftClock6619`, `SetScanNum6619`, `SetDutyRation`, ... plus a stdcall `_...990X@N` family.
- Serialisers to a byte buffer: `getConfigBuffer6619 0x100596a0`, `loadConfigBuffer6619 0x10059210`, `GetGenParamToBuf6619 0x100997c0`, `GetGenParamBufLen6619 0x100599f0`, `GetSimpleDriveParamToBuf6619 0x10109ce0`. It does no I/O (only local file reads: `SetTempFilePath`, `SetScanTxtPath`).
- So brightness-BF is a field in the per-chip parameter blob that HDSet later ships to the card. Its scale and the blob layout are **unknown** (not decompiled). This blob is the *payload* the card-side frames below carry **[inferred]**.

### C3. Checksums (item 4)
- CASDK2*: none known (text protocol to an instrument) **[observed]**.
- VP frame: 16-bit additive sum, section 3.
- **FPGA frame (C4): CRC-32/IEEE**: `FUN_0055de40` (Ev `a0ba7cbd4192`): init `0xFFFFFFFF`, reflected, table at `0xf908d0`, final `~crc`. I verified the 256-entry table equals the standard poly `0xEDB88320` table (PE-parse). Equals `zlib.crc32`. **[observed]**. Covers the body only (from the first header byte after the 8-byte preamble to the last data byte; excludes preamble and the CRC itself). Stored **little-endian** (raw bytes of the uint32).

### C4. NEW: the "FPGA" frame family in HDSet.exe (receiving-card path candidate)

RTTI in `HDSet.exe` shows a `communicate::Protocol` hierarchy of which `HVPProtocol` (section 3) is only one member. Others: `FPGAProtocol`, `FPGAProtocolX60`, `VPProtocol`, `CAProtocol`, `DSProtocol`. Receiving-card UI classes: `HRecvPramSend` (+`_IV`, `_V`), `HReceiverParameters`, `HReceivingCardParameterBackup`, `ReceivingMonitoringManage`, `CRecvModule`, `AssignRecvCard`, `HAsynchronousSendCard`, `HScanAsynchronousCard`.
Vtables (found by walking RTTI type descriptor -> COL -> vtable, PE-parse; Ev `a7191f72e49f` for the type-descriptor xrefs): `FPGAProtocol 0xf8fd14`, `FPGAProtocolX60 0xf8fd5c`, `VPProtocol 0xf907b8`, `CAProtocol 0xf8fc38`, `DSProtocol 0xf8fcbc`, `HRecvPramSend 0xfdc43c` (+ secondary `0xfdc508`), `HVPProtocol 0x1027f50`. `FPGAProtocol::vftable` has 65 construction sites (Ev `fa2ca9c65397`), so the command catalogue is large and was not walked.

**Builder `FUN_00554450` (= `FPGAProtocol` vtable slot 16; slot 13 `FUN_005543c0` is its thin wrapper, Ev `860fc08a9822`, decompile Ev `df2d089aedbe`) [observed]:**
```
off 0..6   55 55 55 55 55 55 55        7 x 0x55   (Ethernet-style preamble)
off 7      D5                          SFD
--- body (CRC-covered) ---
off 8      B0 = low byte of obj+0x28 (dword)   op/type; value 1 selects the 16-byte form
off 9      B1 = obj+0x2c (byte)        (setter 0x554420 also writes obj+0x0c)
off 10     B2 = obj+0x3d (byte)        (setter 0x554430 also writes obj+0x10)
off 11-12  W1 = obj+0x30 (u16) big-endian
off 13-14  W2 = obj+0x38 (u16) big-endian
off 15-16  LEN: 00 10  or  02 00      (big-endian 0x0010 / 0x0200)
off 17..   DATA:
   data empty                        -> 16 x 00                       (LEN=0x0010)
   B0 == 1 and data.size >= 16       -> first 16 bytes of data         (LEN=0x0010; mid(0,16) inferred from garbled call args)
   otherwise                         -> data, zero-padded to 512 bytes (LEN=0x0200); if data > 511 bytes it is appended unpadded and unchopped (quirk, LEN stays 0x0200)
--- end ---
last 4     CRC32(body) little-endian
```
Frame length = 8 + 7 + 2 + (16 or 512) + 4 = **37 or 533 bytes**. The member at obj+0x24 is a `QByteArray` (the data, getter slot at `0x553420`), obj+0x28/0x30/0x38 have getters at `0x553440/0x553430/0x553450`. Argument mapping derived from the caller assembly at `0x5543ce..0x5543ff` (Ev `860fc08a9822`): p1 out, p2 byte[+0x3c] (**unused** by this builder), p3 byte[+0x2c], p4 byte[+0x3d], p5 dword[+0x28], p6 word[+0x30], p7 QByteArray copy of +0x24, p8 word[+0x38].
**Semantics of B0, B1, B2, W1, W2 (net port, receiver index, register address, read/write flag, flash flag) are UNKNOWN.** The "256 = all receiving cards on this port" convention likely lives in W1/W2 (0x0100 fits a u16) but that is **inferred only**. Transport path (USB bulk / serial / UDP) for this class, timeout, and reply format are **unknown**. The 55..55 D5 + CRC32 shape suggests it mimics an Ethernet frame that the sending-card FPGA relays to the receiving cards **[inferred]**.

Worked examples (inputs are chosen test values; the *layout* is derived from `FUN_00554450`; **not captured from real hardware**):
```
A. B0=01 B1=00 B2=00 W1=0000 W2=0000, data empty   (37 bytes, CRC32=0x5b1507fc)
55 55 55 55 55 55 55 d5 | 01 00 00 00 00 00 00 | 00 10 | 00*16 | fc 07 15 5b

B. B0=02 B1=00 B2=00 W1=0000 W2=0001, data=AA BB CC   (533 bytes, CRC32=0x384d3256)
55 55 55 55 55 55 55 d5 | 02 00 00 00 00 00 01 | 02 00 | aa bb cc 00*509 | 56 32 4d 38
```

### C5. Status of items 1-5 (what is, and is not, known)

| # | Item | Status |
|---|---|---|
| 1 | Receiving-card read/write, addressing, block size, flash save | CASDK2*: n/a. Candidate carrier is `FPGAProtocol` (C4): 512-byte data block is **observed** (padding to 0x200), 16-byte short form **observed**. Command codes, addressing fields, RAM vs flash step: **unknown** |
| 2 | Get/SetBrightBF frame and range | Not frames: config-struct setters in `configDLL6619.dll` (C2). Frame/scale **unknown** |
| 3 | Receiver status (temp, voltage, firmware, count, link) | **unknown** (consumer is `ReceivingMonitoringManage`; not traced) |
| 4 | Checksum | VP: sum16; FPGA family: CRC-32/IEEE (C3). CASDK2: none |
| 5 | Wire path | CASDK2Comm/Socket go to the *instrument's* COM/TCP, not the LED link **[observed]**. FPGA/VP frames go through `HTransport` (section 3) **[inferred for FPGA]** |

Next steps (highest payoff): (a) decompile `HRecvPramSend` vtable `0xfdc43c` slots and the 65 `FPGAProtocol` construction sites (list in Ev `fa2ca9c65397`) to bind B0/B1/B2/W1/W2 to real operations (start with callers inside `HRecvPramSend`, `ReceivingMonitoringManage`); (b) decompile `FPGAProtocolX60` slot 16 `0x554690` and the FPGA reply parser (vtable slots 1-3/8-11 of `0xf8fd14`); (c) trace `configDLL6619!getConfigBuffer6619` output into the 512-byte data block to learn the brightness-BF byte offset.

## Receiving-card parameters (FPGA frame semantics)

Scope: field meanings of the FPGA frame (`55`x7 `D5` ... CRC32), RX parser, X60 variant, what is known about read/write/save. Evidence IDs are abbreviated to 12 hex digits after `ev_`. Tags: **[observed]** (seen in code/data), **[inferred]**, **[unknown]**. No hardware, no runtime capture. **This section is partial: the three end-to-end sequences (read-back, write, save) were NOT recovered with their real call-site constants; see "Remaining unknowns".**

### R1. Field names: HDSet's own protocol dump function (key finding)

`FUN_00553460` is `FPGAProtocol` vtable slot 14 (vtable bytes Ev `d5b1fe6ada28`). It is a debug pretty-printer that renders an `FPGAProtocol` object as text, so it gives HDSet's own names for the frame fields. Decompile Ev `6940eb8172c7`; strings read from the data section Ev `1da24528d90d` (0xf8fda0), `07a4aaac11fa` (0xf8fe08), `571d6cf455e4` (0xf90368), `c03d016f9ed9` (0xf905e0), `139b1cfef669` (0xf90770). Object layout (from the ctor `FUN_00552b40`, Ev `d91002c852d3`, and `FUN_00554e00` copy-ctor): `+0x28` dword B0, `+0x2c` dword B1 (port), `+0x3c` byte "serial" (**not sent**, see below), `+0x3d` byte B2, `+0x30` u16 W1, `+0x38` u16 W2, `+0x3a` u16 data length (filled by the RX parser), `+0x24` QByteArray data, `+0x20` QByteArray raw frame, `+0x34` dword CRC.

| Wire field | Object | HDSet text (dump format string) | Meaning | Tag |
|---|---|---|---|---|
| B0 (byte 8) | +0x28 | `Meaning: control segment:%d` (1) / `Meaning: Send parameter segment:%d` (2) / `Feedback parameter segment:%d` (3) | **frame class**: 1 = control/command, 2 = send parameter data (host -> device payload), 3 = feedback (device -> host) | observed (0xf8fda0.., asm 0x55351c..0x553569) |
| B1 (byte 9) | +0x2c | `Send card network port:%d` | **sending-card network port** (0..64 enforced on RX). In the printer the "Send card field" is `serial*8 \| port` (asm 0x55358b..0x553597) | observed |
| B2 (byte 10) | +0x3d | `Receiving card sequence:%2X` | **receiving-card sequence number within the port**, a single byte, printed as hex | observed |
| W1 (bytes 11-12 BE) | +0x30 | `Sub-function field: ...(0x....)` | **sub-function / command code**; its meaning depends on B0 (table R2) | observed |
| W2 (bytes 13-14 BE) | +0x38 | `Grouping:0x%2X` | **"grouping"**: second 16-bit parameter, e.g. segment/group index. Exact use per command unknown | observed name, unknown semantics |
| LEN (bytes 15-16 BE) | +0x3a on RX | `Effective length of data:%2X` | data length actually in the frame (0x10 or 0x200 on TX); then `valid data:` hex dump in 16-byte rows labelled A1..AT1 | observed |
| CRC | +0x34 | `CRC:` | CRC-32 (see section C3 above) | observed |

`+0x3c` ("sending card serial number", `Sending card serial number:%d`) is passed to the ctor but the TX builder `FUN_00554450` ignores it (its p2 is unused; Ev `e45fe24755a4`), and the RX parser forces it to 0 (R4). So the sending-card serial is **not on the wire** in the plain FPGA frame **[observed]**; it only affects how B1 is derived (R5). It is only encoded on the wire by the X60 variant (R6).

**Answer to "which field takes 256 (all receiving cards in this net port)":** B2 is one byte, so a literal 256 cannot be on the wire in B2. The UI tooltip text is at 0xfd5fe1 (Ev `5dec65b59f7b`). The only observed "all" value in a caller is `B2 = 0xFF` (`FUN_005bf090`, Ev `fce53cd89a86`; also `0xff` pushed at several sites in `FUN_00930340`, asm scan below). So `256 -> 0xFF` in B2 is **[inferred]**; the code that converts the UI value was not located **[unknown]**.

### R2. Sub-function codes (W1) named by HDSet's printer

Branches at asm 0x5535db.. of `FUN_00553460`, strings Ev `07a4aaac11fa`/`571d6cf455e4`; the 'read back the receiving card parameters(0x0002)' string is also in the search Ev `555d7886c13f`.

B0 = 1 (control), **[observed]** names:

| W1 | HDSet text |
|---|---|
| 0x0001 | Probe packet for detecting the receiving card |
| **0x0002** | **read back the receiving card parameters** |
| **0x0003** | **control packet to save parameters to the receiving card** |
| 0x0004 | Send card status feedback package |
| 0x0005 | read back the value of the temperature sensor stored in the FPGA |
| 0x0006 | Read back HDMI for input |
| 0x0007 | Notify single network port cascaded asynchronous card FPGA parameters |
| 0x0008 | probe packet for detecting the sending card |
| 0x0010 / 0x0011 | lock one frame / unlock one frame |
| 0x00FF | request to read back the status of the sending card |
| 0x01DD | Control Receive Card Erase epcs4 |
| 0x1D44 | Request to read back the epcs4 upgrade data of the receiving card |
| 0xCC23 | Controls the sending card erasure SPI FLASH |
| 0xD234 | request to read back the SPI FLASH upgrade of the sending card |

B0 = 2 (send parameter segment): text strings in this order in the data section are "send and receive card basic parameters (0x0001)", "scan table (0x0002)", "gamma table (0x0003)", "Trace table (0x0004)", "connection relationship (0x0005)"; the case-to-string mapping goes through a jump table (0x5541b8) that the decompiler dropped, so mapping **W1 1..5 to those five in order is [inferred]**. Also **[observed]**: 0x8967 = send SPI FLASH upgrade data to the sending card, 0xED1D = send EDID data to the sending card, anything else prints `command command(%2X)`.
B0 = 3 (feedback): 0x0008 = parameter feedback packet for detecting the sending card; 0x5476 = SPI FLASH upgrade packet feedback of the sending card.

The printer is not exhaustive: real call sites push W1 values it does not name: 0x1405 (B0=2) and 0x1C05 (B0=1) in the big dialog function `FUN_00930340` (asm scan of Ev `42e2559bf5e7`), 0x1420 / 0x1430 (B0=2) in `FUN_008ade90` (Ev `4a337e3f1332`), and 0x0440 / 0x0441 / 0x0460 (B0=1) in `FUN_008b51a0` / `FUN_008b4d80` / `FUN_008b55c0` (bytes Ev `fec640986aa9`, asm Ev `eb4df4bf1cad`). The latter three are **sending-card pre-stored-picture** tasks (UTF-8 captions at 0xfd89ec: save to hardware = 0x0460, view pre-stored picture = 0x0440, close pre-stored picture = 0x0441; Ev `ff2692f265a9`) and are not receiving-card parameter commands **[observed]**. What 0x1405/0x1C05/0x1420/0x1430 do is **[unknown]**.

### R3. TX path (how a frame object is built and queued)

All callers go through one helper chain **[observed]**:
- `FUN_005640b0` (thiscall getter on the manager object): sets `this+0x80 = this+0x38`, returns `this+0x5c` (the message-builder sub-object). Callers: 42 sites (Ev `a19cd209e60e`). The decompiler shows the pushed constants next to this call, but they are the stack args of the *next* call.
- `FUN_0055aad0` = builder for **B0 = 1**: `(this=builder; out, serial, port, idx, W1, W2)` -> `FUN_0055ad90(out, serial, port, idx, 1, W1, empty data, W2)` (decompile Ev `fce53cd89a86`). 19 callers (Ev `9452b967f3f9`).
- `FUN_0055b2f0` = builder for **B0 = 2**: `(out, serial, port, idx, W1, data QByteArray, W2)` -> `FUN_0055ad90(..., 2, W1, data, W2)`. 15 callers (Ev `8e78f803b481`).
- `FUN_0055ad90(out, serial, port, idx, B0, W1, data, W2)` (Ev `698a92bf12a6`): creates the message (`MsgMeta`, 0xE8 bytes), builds the `FPGAProtocol` with `std::make_shared` (`FUN_005587d0` -> `FUN_005573b0` -> ctor `FUN_00552b40`). Two cases, gated by `FUN_005612d0() == 1` (some global mode):
  - mode == 1 and **port == 0**: uses a property named `"BroadcastIndex"` (set to 1, then read back as uint) in place of serial (`FUN_005588d0`), and sets message timeout `+0x1c = 6000` (ms).
  - mode == 1 and **port != 0**: the incoming "port" byte is a *global* port number: `serial = floor((port-1)/N) + 1`, `port = ((port-1) mod N) + 1`, where `N = FUN_005612f0()` (falls back to 10 if < 1) (`FUN_00558850`).
  - otherwise plain `FUN_005587d0` with the args as given, and registers a receive callback (`bool(QByteArray&)` lambda, via `FUN_0055a610(builder+0x58)`) and a timeout callback (`FUN_0055b7a0`).
  - [observed] the code; what N and `FUN_005612d0` represent (ports per sending card; sending-card mode) is **[inferred]**.
- `FUN_0054dad0` appends the message to a `std::list` send queue (`FUN_0054ea80`; "list<T> too long" check) (Ev `cd7d41223562`). A worker later serialises it with the slot-16 builder (serialisation call site and transport: R7).
- Message default timeout/retry fields: `msg+0x1c = 6000` (broadcast case, `FUN_0055ad90`; also `FUN_005bf090`), `msg+0x20 = 0x1e (30)` set by the three pre-stored-picture senders, `msg+0x20 = 10000` in `FUN_005bf090`. Units and retry semantics are **[unknown]** (ms for 6000/10000 is inferred from VP's `6000` in section 3).

### R4. RX path: reply parser (observed)

`FUN_00552da0(this=buffer QByteArray, out FPGAProtocol, int* pos)` (Ev `39b4cebbe7a1`) returns a status code; `FUN_00554200` (Ev `47d791e66eaf`) is its stream wrapper; `FUN_0055bd60` (Ev `67646400091a`) loops it over a socket buffer and queues parsed frames (`FUN_00554b40` makes a shared FPGAProtocol, `FUN_005554d0` pushes into a vector; then sets a flag at `obj+0x26`). `FUN_005551c0` (Ev `d91002c852d3`) is a second consumer that accepts only **B0 == 3** frames, stamps a `QueryPerformanceCounter`-based ns time (`FUN_0054a630`) and routes them.

Reply frame layout **[observed]** (identical to TX but B1 is decoded differently):
```
off 0-6   55 x7  (searched with QByteArray::indexOf, so leading junk is skipped)
off 7     D5
off 8     B0   (stored sign-extended into +0x28; expected 3 for feedback)
off 9     B1   if (b & 0xF8) == 0xF8: port = b & 7 ; else port = b ; if port<0 or >0x40: port = 0
off 10    B2   receiving-card sequence
off 11-12 W1   big-endian
off 13-14 W2   big-endian
off 15-16 LEN  big-endian  (the parser trusts it; no upper bound check)
off 17..  DATA (LEN bytes)
off 17+LEN  CRC32 little-endian, over bytes [8 .. 17+LEN) i.e. LEN+9 bytes
```
Status codes returned by `FUN_00552da0` **[observed]**: `0` OK (CRC matches); `1` incomplete (buffer < 0x16 bytes, or header/data not fully received yet; keep buffering); `2` no `55 55 55 55 55 55 55 D5` found / empty buffer (wrapper clears the buffer); `3` CRC mismatch (wrapper drops `LEN+0x15` bytes: header 8 + 7 + 2 + LEN + 4 = LEN + 21). Success = status 0 only; there is no ack/NAK byte in the frame itself: **"success" of a write is therefore not signalled by a status field that was found; it is detected by the arrival of a matching B0=3 frame or by a timeout** **[inferred]**. UI strings seen on the result paths: "send ok", "send failure", "Read back is completed", "Read back timeout", "Splitting data is illegal", "haven't send connected relation.", "Sent Successfully,But backup port" (main window event handler `FUN_008a69b0`, message ids 0x119 (send ok/fail) and 0x11A/0x11B (read-back completed); Ev `798e23536df2`, strings Ev `555d7886c13f`). The exact per-request timeout values for read back and for send are **[unknown]** (the "Read back timeout" string at 0xfd75dc is referenced from 0xb52814, not inside any function Ghidra knows, so it was not decompiled).

### R5. Save ("solidify") observations

- UI: button `pushButton_SolidifyToMCU` "Solidify to MCU"; prompt "Receive card parameters have changed, Whether to solidify the parameters to hardware" (`FUN_008a5fa0`, Ev `73742a60e23f`); done message "The solidifying operation has been completed!" shown by `FUN_008b78b0` when a progress counter reaches **300** ticks (progress bar ticks once per timer fire, timer interval not recovered) (Ev `73742a60e23f`, strings Ev `b67a4d5dcc0b`). So the "completed" message is **timer-driven, not reply-driven** in that function **[observed]**; the interval is **[unknown]**.
- Protocol-level save: the printer names **B0=1, W1=0x0003** "control packet to save parameters to the receiving card" **[observed name]**. The call site that actually builds W1=3 was **not located** **[unknown]**.

### R6. `FPGAProtocolX60` builder (`FUN_00554690`, vtable 0xf8fd5c slot 16; Ev `c1f9539fb760`)

Same overall frame (`55`x7 `D5`, body, CRC32 LE over the body, zero-padded 512-byte data block with LEN `02 00`, or 16 zero bytes with LEN `00 10` when data is empty), with these differences **[observed]**:
1. **Byte 9 packs serial and port**: `B1 = (serial << 4) | (port & 0x0F)` (the 2nd and 3rd stack args). The plain FPGAProtocol sends only the port (serial is dropped), and the plain RX parser instead accepts `0xF8|port`. So X60 can address up to 16 sending cards x 16 ports.
2. Arg order: `(out, serial, port, B2, B0, W1, data, W2)` -> body `B0, packed(B1), B2, W1 BE, W2 BE, LEN, data` (B0 comes from the 5th arg, B2 from the 4th).
3. **No "B0 == 1 and data >= 16" shortcut**: any non-empty data is sent as LEN `02 00` plus 512-byte padded block. A B0=1 command with data therefore costs a 533-byte frame on X60 but 37 bytes on plain FPGA.
4. Same quirk: data of >= 512 bytes is appended unpadded and unchopped while LEN stays 0x0200.
The RX path of X60 (different parser?) was not examined **[unknown]**.

### R7. Transport **[unknown]**

The serialiser slot (vtable 0xf8fd14 slot 16, wrapper slot 13 `FUN_005543c0`) has **no direct callers** (virtual dispatch; callers lists Ev `06c9c89d4f0a` and `05ddbb8d6089` are empty). The queue is drained by a worker thread (`FUN_0054dad0` -> list; consumer not found). The frame has an Ethernet-like preamble and CRC32 but **no MAC addresses/EtherType**, so it is not an Ethernet frame by itself **[observed]**. Whether it travels in a UDP datagram, a serial/USB-bulk payload (via `HTransport`), or a raw socket is **not established**; the earlier VP path (`FUN_00bd9460`, section 3) is a different protocol on the same transports. `FUN_008a69b0` calls the VP builder `FUN_00c72210(.., 0x98)` + `FUN_00bd9460(.., 6000, 0xFFFE)` for some UI actions (VP command 0x98), so the main window can use both protocols on the same device link **[observed]**.

### R8. Worked frames (constructed with the layout above; B0/W1 are from R2, B1/B2/W2 are chosen values, NOT captured traffic)

CRC-32/IEEE over the body, little-endian, computed with `python3 -I` (`zlib.crc32`). Body = `B0 B1 B2 W1(2) W2(2) LEN(2) data`.

Read back receiving-card parameters, all receiving cards on port 0 (B0=1, B1=0, B2=0xFF, W1=0x0002, W2=0; 37 bytes, CRC32 0xc4187c8d):
```
55 55 55 55 55 55 55 d5 | 01 00 ff 00 02 00 00 00 10 | 00*16 | 8d 7c 18 c4
```
Save parameters to receiving card (B0=1, W1=0x0003; 37 bytes, CRC32 0x5bc2ff13):
```
55 55 55 55 55 55 55 d5 | 01 00 ff 00 03 00 00 00 10 | 00*16 | 13 ff c2 5b
```
Observed constants from `FUN_005bf090` (Ev `fce53cd89a86`): `FUN_0055ad90(out, 0, 0, 0xFF, 1, 4)` = serial 0, port 0, B2 0xFF, B0 1, W1 0x0004 (send-card status request in an "upgrade check" routine; timeouts `msg+0x1c = 6000`, `msg+0x20 = 10000`); frame (37 bytes, CRC32 0x3225794b):
```
55 55 55 55 55 55 55 d5 | 01 00 ff 00 04 00 00 00 10 | 00*16 | 4b 79 25 32
```
Write basic parameters (B0=2, W1=0x0001 assumed from R2, data = first bytes `aa bb cc` zero-padded to 512, B1=0, B2=0, W2=0; 533 bytes, CRC32 0xcf87dde8):
```
55 55 55 55 55 55 55 d5 | 02 00 00 00 01 00 00 02 00 | aa bb cc 00*509 | e8 dd 87 cf
```
Reply expected to a read (shape only, B0=3; B1 may be 0xF8|port): `55*7 d5 | 03 <F8|port> <seq> 00 02 <W2> <LEN=02 00> <512 data> <crc32 LE>`; the real W1 of a read-back reply was not found **[unknown]**.

### R9. Answers to the five questions and remaining unknowns

1. **b0/b1/b2/w1/w2:** B0 = frame class (1 command, 2 parameter data, 3 feedback); B1 = sending-card network port; B2 = receiving-card index in the port (single byte; "all" is probably 0xFF); W1 = sub-function (read back = B0 1 / W1 2; save = B0 1 / W1 3; params = B0 2 / W1 1..5); W2 = "grouping". Read vs write vs save is carried by **B0 and W1**, not by separate flags **[observed names, partial]**.
2. **Sequences:** only the code table (R2) and the building blocks (R3) are known. The per-step block count/size for a full receiving-card config (basic params, scan table, gamma, trace, connection relationship = W1 1..5, each as one or more 512-byte B0=2 frames, then a B0=1 W1=3 save) is **[inferred]** from the names, not from a traced loop. `FUN_00930340` (Ev `42e2559bf5e7`/`545f21b06acd`) contains alternating B0=2 / B0=1 sends (W1 0x1405 then 0x1C05) and the text "Designated receiving card mode", but its role was not established.
3. **Reply:** R4. Success/failure detection beyond CRC (matching B0=3 frame vs timeout) is inferred; retry counts **[unknown]**.
4. **X60:** R6.
5. **Transport:** **[unknown]** (R7).

Recommended next steps: (a) find the consumer of the `std::list` filled by `FUN_0054dad0` (worker thread; xrefs to `FUN_0054ea80`/list head) and the code that calls vtable slot 16 on queued messages - that gives the transport; (b) the "Read back timeout" site at 0xb52814 and its enclosing code (not in a Ghidra function; create/force the function there) for the real read-back timeout; (c) `FUN_00930340` / `FUN_00945310` / `FUN_00945ea0` / `FUN_0094ddc0` / `FUN_00a21f90` / `FUN_00aa57e0` (callers of both builders) for the full write-then-save sequence; scan their assembly for pushes before `CALL 0x5640b0` and take W1 as the 5th stack arg of the following `0x55aad0`/`0x55b2f0`.


## Discovery, status and brightness

Static analysis only (no hardware, no capture). Tags: **[observed]** read from code/data, **[inferred]** derived from observed code but a link is missing, **[unknown]**. Evidence IDs are `ev_` + first 12 hex digits. Where Ghidra rendered an immediate as a string address I used the assembly. Checksums below were computed with `python3 -I`. This section **supersedes** the "SearchTimer() body not located" and "VP reply format unknown" statements in sections 2-5.

### D1. Network discovery (UDP 9526 / 9527)

**Active probe (found).** `HSearchDevice` is a Qt moc class with 6 methods (3 signals, 3 slots; dispatcher `FUN_00d5e7b0`, Ev `c3e8754141dd`). Slot index 3 is `SearchTimer()` = `FUN_00b915f0` (Ev `0da79cc53f90`), slot 4 `RecvUdpPacket()` = `FUN_00b91470`, slot 5 `FUN_00b911b0` is an empty stub. The ctor `FUN_00b90c90` (Ev `3c83f5edfd2b`, asm 0xb90daa/0xb90dd1) connects `QTimer::timeout()` -> `SearchTimer()` and `QUdpSocket::readyRead()` -> `RecvUdpPacket()` **[observed]**. `FUN_00b19910` calls the socket setup `FUN_00b91d40(..., 0x2536, 0x2537, ...)` = ports **9526 / 9527** (Ev `e7694df5cddd`) **[observed]**.

`SearchTimer` = `FUN_00b915f0`: calls `FUN_00b91950` (the sender), increments a counter byte at obj+0x34; when it reaches 10 it does `QTimer::stop` then `QTimer::start(2000)` **[observed]**. So: **probe every 200 ms for the first 10 ticks (~2 s), then every 2000 ms forever** (the 200 ms start value is in the setup code from section 1; the 2000 is an observed immediate).

`FUN_00b91950` (asm, Ev `632af2fa99f5`): builds a 6-byte buffer on the stack (`dword 0x01000000`, then `word 0x0001`) and calls `QUdpSocket::writeDatagram(buf, 6, QHostAddress(Broadcast=1), port=[obj+0x24])`, then loops over the list at obj+0x38 (known/tracked device endpoints, each a {QString ip, u16 port at +4}) and sends the same 6 bytes unicast to each **[observed]**. obj+0x24 is the second port, 9527 **[inferred; set in FUN_00b91d40, earlier section 1 saw 0x2537 stored]**.

```
Discovery probe (PC -> 255.255.255.255:9527, and to each known device ip:port); source port 9526
00 00 00 01 | 01 00
 ^ header dword LE 0x01000000     ^ type u16 LE = 0x0001 ("search")
```
Nothing else is sent: no payload, no checksum, 6 bytes total **[observed]**.

**Datagram header convention [observed/inferred].** Every datagram starts with a 32-bit LE "version" word, then `type` u16 LE at [4]. PC-originated packets use `0x01000000` (bytes `00 00 00 01`); the 0x0341 reply uses `04 00 00 01`. The type-4 parser tests `version >= 0x01000002` (variable tail present, `FUN_00b91100` asm 0xb91134) and `version >= 0x01000009` (sets a flag, `FUN_00b1ab80` asm 0xb1ac62) **[observed]**. Byte 3 is always 0x01 in the examples seen, bytes 0-2 look like a minor version counter **[inferred]**.

**Device announcement, type 0x0004** (`FUN_00b91100`, Ev `77dbf6b890cd`; consumer slot `UpdateDeviceInfo(char*, QString const&, QString const&, int)` = `FUN_00b1ab80`, case 7 of dispatcher `FUN_00d5b2a0`, Ev `7f31215053f3` / `a2a255024a0d`):

| Offset | Size | Meaning | Tag |
|---|---|---|---|
| 0 | 4 | version dword LE (>= 0x01000002 enables tail, >= 0x01000009 flag) | observed |
| 4 | 2 | type = 0x0004 (LE) | observed |
| 6 | 15 | device identity block (`memcpy(dst, p+6, 15)`); in type 2 this is the whole body | observed (copy); meaning unknown (MAC/serial?) |
| 0x15 | 1 | device type code. Devices with 0x26, 0x27 or 100..199 are **not** added to the list (`cmp dl,0x26 / 0x27 / 0x64..0xC7`, asm 0xb1ac8f..0xb1aca1) | observed |
| 0x3C | 4 | dword stored to the device record | observed (meaning unknown) |
| 0x48 | 2 | u16 stored to the device record | observed (unknown) |
| 0x4A | 2 | u16 stored to the device record | observed (unknown) |
| 0x4D | 1 | name length `n` | observed |
| 0x4E | n | device name, Latin-1 (`QByteArray(p+0x4e, n)`) | observed |
| 0x4E+n | 2 | if version >= 0x01000002: tail length field. Required total = `0x4E + n + ext` where `ext = ((b[0x4E+n] << 8) + 2) \| b[0x4F+n]` as compiled (asm 0xb91147..0xb91160) | observed formula; ext semantics unknown |

Minimum datagram 0x4F bytes. The sender address (from `readDatagram`) supplies the **IP**; **IP is not in the payload** **[observed: slot args are QHostAddress strings]**. Where the MAC, firmware version and the `FPGA_ID_0` / `DeviceID` live in this packet is **[unknown]**: the slot copies 15 bytes at +6 and the byte at +0x15 into a record that the UI later maps through `deviceinfo.xml`; I could not trace that mapping. The only certain statement: `deviceinfo.xml` items carry `IdentityIDTag="FPGA_ID_0"` (signed 8-bit, e.g. -16 T901, -39 KV210, -112 VP2060) and the UDP packet byte at +0x15 is an unsigned type code; **whether byte 0x15 equals the FPGA_ID_0 byte is not proven** (0x26/0x27 = 38/39 match |FPGA_ID_0| of VP210S/KV210 numerically, which may be coincidence) **[inferred, weak]**.

**Type 0x0005** (`FUN_00b91a80`, Ev `30d9e311509b`): a type-4 packet with 4 extra bytes at [6..10). Length rule: `total == b[0x51] + 0x52 + ext`. The handler does `memmove(p+6, p+10, total-10+ext)` (strips those 4 bytes) and re-enters the type-4 path, then **acks** with a 25-byte packet `00 00 00 01 06 00 | p[10..18) | p[0x12..0x16) | p[0x16..0x18) | p[0x18] | p[6..10)` (type 6) sent to the sender via `FUN_00b91340` (unicast if the sender is in the tracked list or on the adapter's subnet, else 255.255.255.255) **[observed from decompile; argument order garbled, treat byte order of the ack as inferred]**.
**Type 0x0002** (21 bytes) -> reply type 3; **0x0009** (21 bytes) -> type 0x000A broadcast to 9527; **0x0340** -> 0x0341 (25 bytes): see section 2 **[observed]**.

### D2. The 7421 / 10000 VP broadcast and the 4001 text probes

Not re-traced; command id and payload still **[unknown]** (see section 1). Note the binary device-ID request below is a VP frame and is the best candidate for what the 7421 broadcast carries, but nothing ties them **[unknown]**.

### D3. VP "GetDeviceID" queries (new: `DeviceInfoReporter`, FUN_00b28d40)

`FUN_00b28d40` (Ev `881188f7409f`) is a 2-step state machine run on a timer (log prefix "DeviceInfoReporter:"). Two request styles:

**(a) Binary: VP command 0x00AA, empty payload** — `FUN_00b29940` (Ev `9d7766e1c6eb`) literally decodes the hex string `"5650000800aa00000158aa"` **[observed]**:
```
56 50 00 08 | 00 AA | 00 00 | 01 58 | AA     (sum16 of 56 50 00 08 00 AA 00 00 = 0x0158, verified)
```
Only used for devices whose model byte (device obj+0x748) is 0x26/0x27/0x46/0x47 and whose "TV version" string (obj+0x75B, 16 bytes) parses as three numeric components >= V1.1.59, else log "binary device ID query skipped" **[observed]**. Timeout window comes from `FUN_00b28bd0` (compares elapsed ms against thresholds at obj+0x18..0x24; values not resolved) **[unknown]**.

**(b) JSON-RPC over a different frame ("hdrpc")** — builder `FUN_00b299b0` (Ev `9d7766e1c6eb`), parser `FUN_00b27f40` (Ev `881188f7409f`), checksum `FUN_00b27980` (sum16 over bytes, Ev `7db3526a1218`). **[observed]**
```
Request  (all multi-byte fields little-endian)
 0   55 AA 55 AA            magic (fromHex "55aa55aa")
 4   u16  N = J + 12        J = JSON byte length
 6   01 20                  type 0x2001 = request
 8   u32  J
 12  u32  0
 16  JSON text (J bytes)    {"hdrpc":"1.0","id":"{uuid}","method":"GetDeviceID"}  (keys, no params)
 16+J u16 sum16 of ALL preceding bytes incl. magic (little-endian)
Total = J + 18
```
The `id` is `QUuid::createUuid().toString()` (with braces). Whether Qt `toJson` was called Compact or Indented is garbled in the decompile **[unknown]**; the parser accepts either. Worked example with id `{12345678-1234-1234-1234-123456789abc}`, compact JSON (84 bytes): header `55 aa 55 aa 60 00 01 20 54 00 00 00 00 00 00 00`, trailer sum `05 19`, 102 bytes total (computed, not captured).

```
Response parsed by FUN_00b27f40 (resync on 55 AA 55 AA)
 4   u16  N  (accept if 12 <= N < 0x1001, i.e. N-12 < 0xFF5)
 6   u16  must be 0x2002 (response)
 8   u32  must equal N-12
 12  u32  must be 0 (success; non-zero treated as a reject path)
 16  JSON: {"hdrpc":"1.0" (absent also ok), "id": <echo>, "method":"GetDeviceID", "result":{"id":"<1..256 printable ASCII 0x21..0x7E>"}}  ; must not contain "error"
 N+4 u16  checksum LE. Accepted if sum16(bytes[0..N+4)) OR sum16(bytes[4..N+4)) equals it
Total = N + 6
```
The resolved `result.id` string is the **device ID** (log "VP JSON device ID resolved", handed to `FUN_0058d740`). **[observed]** This JSON path is chosen when `FUN_00b2a560()` is true (device capability probe; semantics unknown). It tells us the newest firmware speaks a JSON-RPC dialect on this magic; other `method`s were not found in the binary (only one `hdrpc` string at 0x1010f68).

**(c) Binary reply parser (for 0x00AA)** — `FUN_00b27c20` (Ev `177928f05779`, accepted by `FUN_00b27a00` Ev `b52b2f4bc961`) **[observed unless noted]**. This is the first **VP reply layout** we have:
```
 0   'V' 'P'
 2   u16 BE = 0x000A      header length (request has 0x0008)
 4   u16 BE command: accepts 0x00AA or 0xFFAA
 6   u16 BE status, must be 0 (inferred: 0 = OK)
 8   u16 BE L  payload length (L <= 0x1000)
 10  payload (L bytes)
 10+L u16 BE sum16 over bytes[0 .. 10+L)
 12+L 0xAA
Total = L + 13
```
For this command the payload is `u16 BE n` followed by `n` printable-ASCII bytes (the device ID), `L == n + 6` (so 4 trailing bytes after the string) **[inferred: `FUN_00b278c0` reads a BE u16 and its index argument and the `mid()` length were dropped by the decompiler; Ev `ba6fd8ab84ee`]**. Worked reply (made-up id `ABCDEF0123456789`):
`56 50 00 0a 00 aa 00 00 00 16 00 10 41 42 43 44 45 46 30 31 32 33 34 35 36 37 38 39 00 00 00 00 05 22 aa` (checksum computed).

### D4. General VP command dispatch, reply timeout, status

Observed sender chain (Ev `048e8c66f290`, `19fc3dd1f30e`):
- UI code fills a small command struct `{u32 cmd, QByteArray payload, u8 mode, QString, ..., u32 timeoutMs=6000}` and calls `FUN_00cbbe80(&cmd, &arg, bcast)`.
- `mode 0`: `FUN_00c72210(&frame, cmd)` (builder from section 3) then `FUN_00bd9460(frame, timeout, 0xFFFE or 0x1FFFE, ...)`; the 3rd arg is `0x1FFFE` when the caller passes `bcast != 0`, else `0xFFFE`. The send is `transport->vfunc+0x74` then `vfunc+0x9c(0)`; if the transport reports a timeout `T > 0` a Qt timer is (re)started with `T` ms and stored at obj+0x74D0 **[observed]**. Default per-command timeout is **6000 ms** (observed in every command struct seen, and in `FUN_00c90870`).
- `mode 1`: stores `&payload` at device obj+0x6C and calls `FUN_00bd9350(cmd)` -> `FUN_00be3f90(cmd)` (Ev `ed13ab01dca2`), a ~2650-line per-command state machine. For `case 0xa9` it builds a VP frame with `FUN_00c72210` from the payload at +0x6C; for `case 0x13/0x15/0xb1..0xb4` it uses other builders (`FUN_00aa1c40`, 512-byte chunks `QByteArray::remove(0,0x200)`), i.e. the FPGA / sending-card path **[observed shape; contents unresolved]**.
- The retry counters live in this state machine (e.g. `0x74cc` incremented up to 8 then abort at case 0xb3/0xb4).

**Reply status codes and the `CommandFeedback(tyVPCommand, tyVPStatus, QByteArray, int)` emitter** were **not located**: `HVPProtocol`'s only moc method is the signal wrapper `FUN_00d62030` (called only from its metacall `FUN_00d61f70`); the signal is emitted elsewhere and no code searching for a leading `56 50` pair was found by byte search (no `56 50 00 08` or `66 xx 56 50` immediates). The only reply parser found is the 0xAA one above, which gives header `56 50 00 0A | cmd | status | len` and `sum16 BE + AA` trailer; whether all VP replies share it is **[inferred, not verified]**. Reply cmd is the request cmd for 0xAA (also 0xFFAA accepted) **[observed for 0xAA only]**.

### D5. USB serial discovery (`HSearchSerialPort`)

`FUN_00ae53c0` (Ev `09a223f4d58b`) is the per-baud open step ("Searching baud rate %1", "Error: Failed open Com port When Searching baud rate %1"): `QSerialPort::open` then `setBaudRate(<current baud from a QList<int>>)`, `setParity(0 = NoParity)`, `setDataBits(8)`, `setStopBits(1 = OneStop)`; flow control is left at the Qt default (NoFlowControl) **[observed]**. i.e. **8N1**. After opening it re-arms the per-port queue (`FUN_00b22260`, Ev `c068dd45bc35`: clears buffers and starts the `sendListMsg()` slot on a 1 ms timer, so the probe is whatever is in the message queue: the DeviceInfoReporter GetDeviceID messages from D3 are queue clients, but I did not decode which message the search enqueues **[unknown]**) and starts a **500 ms** `QTimer` (`QTimer::start(this+0x3548, 500)`) to time the reply **[observed]**. The baud list contents are not in code I read; `deviceinfo.xml` gives `COM_115200` or `COM_256000` per model (section 1) **[observed data]**. The other three `setBaudRate` call sites are `0x547d65`, `0xae629d`, `0xae7db0` (not examined). Probe frame bytes: **[unknown]**.

### D6. Status / monitoring (`ReceivingMonitoring*`, `recvmntrspt.xml`)

- `recvmntrspt.xml` (1068 bytes, shipped data, **observed**): only a capability table. Keys `ID_34, ID_37, ID_38, ID_45, ID_46` (receiver model ids, decimal in the tag name), each with `TotalRunTime`, `ContinuousRunTime`, `Temperature`, `Voltage` and `spt="0|1"` (ID_34: TotalRunTime unsupported, others supported; all other IDs: all four supported). `FUN_00567ac0` (Ev `9b13c38c4145`) reads this table: key parsed with `toUInt(hex? base 16)` — note `QString::toUInt(..., 0x10)`, so the `ID_xx` number in the XML is compared as **hex**, i.e. ID_34 = 0x34 = 52, ID_37 = 0x37 ... **[observed arg 0x10; interpretation inferred]**.
- `ReceivingMonitoringManage` (moc string table, Ev `b237bb0dd190`): signals `signal_recv_readback_done`, `signal_find_recv_card`; slots `on_msg_feedback(shared_ptr<MsgMeta>)`, `on_task_feedback(shared_ptr<MsgTaskObject>)`. It is built on the generic Msg/Task layer (the FPGA-frame path of the other agent), so monitoring data arrives as a **readback of receiving-card registers**, not a dedicated VP command **[inferred]**. Which register addresses/offsets hold temperature, voltage, runtime, firmware and link state: **[unknown]**.
- Display side `FUN_0057b8f0` (Ev `336cd086489a`): each receiving-card record (pointer at `card+0xC`) holds **float** temperature at +8 and **float** voltage at +0xC, with validity bytes at +0x10 / +0x11. Fixed UI thresholds (floats read at 0x14e6054.. = `-15.0`, `60.0`, `-10.0`, `10.0`, Ev `e500233d4d36`): temperature "Warning" if `T > 60.0` or `T < -15.0`; voltage "Warning" if `V > 10.0` or `V < -10.0`; strings "Temperature status:Normal/Warning", "Voltage status:Normal/Warning", "Total number of card:", "Total number of Errors:" **[observed]**. Temperature unit is therefore almost certainly degrees C (inferred); both are already **scaled floats** by the time the UI sees them, the raw-byte scaling is **[unknown]**. User-editable limits exist (`doubleSpinBox_miniTemperature`, `doubleSpinBox_maxTemperature`, `rdms_minTemperature/maxTemperature`, `bCheckTemperature` strings) **[observed names]**.
- Receiving-card count, firmware and link/port state commands: **[unknown]**.
- `DeviceMonitoringMainWidget`: not examined.

### D7. Brightness (`BrightnessSettingWidget`)

`BrightnessSettingWidget` vtable at 0x1032e3c, 7 moc methods (names from string table 0x13508a8): `setBrightnessImage`, `autoBrightness`, `brightness`, `on_check_timeout`, `on_horizontalSlider_brightness_valueChanged(value)`, `on_pushButton_brightness_clicked`, `..._sliderReleased/_sliderPressed/_sliderMoved(position)`. Dispatcher `FUN_00d65220` (Ev `2aadba2b1ba9`) **[observed]**:
- slot 3 (`on_pushButton_brightness_clicked`): toggles the **auto-brightness flag** (`dev->byte[+0x15] ^= 1`) and sends with the *current slider value*.
- slot 1 (`on_check_timeout`): debounce timer (200 ms, 1500 ms for one device family); when the slider value is stable it sends. Slider value = `QAbstractSlider::value()` used as a byte; I did not find the slider min/max (UI .ui data) so the **range is inferred as 0-100 (percent)** from `FUN_00cbc490` dividing by 100.0 **[inferred]**.
- The command depends on the device family via predicates `FUN_00bd8260 / FUN_00bd74a0 / FUN_00bd8220 / FUN_00bd7b80 / FUN_00bd3870` (what each family is: **[unknown]**).

Three send routines, all in Ev `8e11b819dfdc`:

| Routine | Command | Mode | Payload | Notes |
|---|---|---|---|---|
| `FUN_00cbe030(value, auto, 1)` | **VP 0x00A9** | 1 (VP frame via `FUN_00be3f90 case 0xa9`) | `03 <value> <auto>` (3 bytes; first byte = payload length incl. itself, same convention as the other wrappers) | caches value at obj+0x52, auto flag at obj+0x6E. Called when any of the first predicates is true |
| `FUN_00cbc490(value, 1)` | **VP 0x0090** | 0 (plain VP frame, `FUN_00c72210`, target 0xFFFE) | `02 <b>` with `b = min(100, (uint)(value/100.0*128.0))` | uses 128-step scale: `value=50 -> 0x40`, `value >= 79 -> 100`. Looks like a second brightness register; called only when `FUN_00bd8220()` is true, before 0x13 |
| `FUN_00cbdc60(value, auto, 1)` | **0x0013** | 1 (`FUN_00be3f90 case 0x13` -> `FUN_00aa1c40`, i.e. sending-card/FPGA path) | not a payload on the stack; the routine writes `auto` at dev+0x15 and fills a 60-byte table at dev+0x5C1 with `value` (15 dwords of `value*0x01010101`), then the builder serialises the device record | default path when no 0xA9 family applies |

Worked frames (computed, not captured):
```
VP 0xA9, 50 %, auto off : 56 50 00 08 00 a9 00 03 03 32 00 01 8f aa
VP 0xA9, 100 %, auto on : 56 50 00 08 00 a9 00 03 03 64 01 01 c2 aa
VP 0x90, slider 50      : 56 50 00 08 00 90 00 02 02 40 01 82 aa
```
Findings on the brief's questions:
- **Global brightness is a direct command, not `SetBrightBF` / `GetBrightBF`.** None of the three routines touch `configDLL6619`; `BF` stays a field in the driver-chip parameter blob (consistent with the correction at the top of this file) **[observed]**.
- Value scale for 0xA9: byte, slider value, inferred 0-100 %; for 0x90: 0-100 after x1.28 scaling; for 0x13: a byte replicated across a 60-byte table (so 0-255 capable in principle) **[inferred]**.
- **Flash save: unknown.** No separate "save" command follows these calls in the code read; `FUN_00cbdc60` calls `FUN_00ae38a0(0)` / `FUN_00d64390(0)` before sending (purpose unknown) **[unknown]**.
- **Get (read back) brightness: unknown.** The UI reads cached fields (dev+0x15, +0x52, +0x6E, +0x5C1 table) which are filled by a different read path I did not trace **[unknown]**.

### D8. Remaining unknowns (priority order)
1. Where in the type-4 datagram the FPGA_ID_0 / DeviceID, MAC, firmware version live (the record at `FUN_00d5b440` and its UI consumer).
2. Content of the serial probe (what `HSearchSerialPort` enqueues in `sendListMsg`) and the baud list order.
3. VP reply for commands other than 0xAA: confirm the 10-byte header applies, status codes, and the `CommandFeedback` emitter.
4. Receiving-card readback: register layout for temperature/voltage/runtime/firmware (Msg/Task layer, `ReceivingMonitoringManage::on_task_feedback`).
5. Brightness: slider range, flash persistence, read-back, which families use 0xA9 vs 0x90 vs 0x13, and the 0x13 payload as built by `FUN_00be3f90 case 0x13`.
6. Qt `toJson` format used for the hdrpc request (Compact vs Indented), and how the family choice `FUN_00b2a560()` is made.

## Transport, read-back loop and remaining gaps

Static analysis only; same `HDSet.exe` (SHA-256 `eafa7d3a...2cab1`). Tags: **[observed]**, **[inferred]**, **[unknown]**. Evidence: `ev_` + first 12 hex (REA, re-fetchable with `get_evidence_bundle`). Claims marked **[L]** come from a local `llvm-objdump -d --x86-asm-syntax=intel` of the same file (same virtual addresses, same bytes) plus PE parsing in `python3 -I`; there is no REA Evidence ID for those, but every address can be re-checked with `read_function_instructions`/`procedure_assembly`. Helper scripts: scratchpad `tools/` (`imp.py` resolves Qt import ordinals, `dis.sh`, `dissym.py`, `b0calls2.py`). This section **corrects** earlier statements in "Receiving-card parameters" R2/R7/R9 and "Discovery" D4/D5/D7 where noted.

### T1. FPGA frame transport (answer to item 1)

Result: **FPGA frames go out through a `QSerialPort` (COM port, USB-CDC), not UDP, not wrapped in a VP frame.** Chain, all **[observed]** unless marked:

| Step | Function | What it does | Evidence |
|---|---|---|---|
| build | `FUN_0055ad90` | only creator of `FPGAProtocol` (one `make_shared` site; wrappers `0x55aad0` B0=1, `0x55b2f0` B0=2; no other callers of ctors `0x5587d0`/`0x5573b0`/`0x552b40`) | [L] |
| queue | `FUN_0054dad0` | stores `shared_from_this` into `msg+0x4c/0x50`, appends msg to a `std::list` (cap 0xFFFFFFE) | ev_4fc8ffe6d2f1, ev_42d6567c5129 (`0x54ea80` = `weak_ptr::lock`), 38 callers ev_b62f12ccf5b5 |
| worker | `FUN_0054a810` = `MessageWorker::processMessages` (moc slot 3; moc names: signals `signal_msg_feedback(shared_ptr<MsgMeta>)`, `signal_send_bytes(QByteArray)`, `signal_send_bytes_no_wait`) | thread loop: waits on `QWaitCondition` 100 ms when queue empty; takes the front message; serialises it via `MsgMeta::getBytes` `0x5565d0` (calls `Protocol` vtable +0x34 = slot 13 -> slot 16 builder `0x554450`); emits `signal_send_bytes` (`0xd39b20`, `QMetaObject::activate` index 1) | ev_fd780b51cc69 (loop), ev_c5728eeb0f93 (`0x5565d0` callers = `0x54a810`, `0x5efe20` only) |
| sink | `CommunicateInterface::on_send_bytes` (moc idx 2; static metacall `0xd39800` -> vtable +0x40) -> **`ComInterface::on_send_bytes` `0x547f20`** (vtable `0xf90e78` slot 16) | `if (QIODevice::isOpen(this+0x30)) QIODevice::write(this+0x30, bytes)`; `this+0x30` is an embedded `QSerialPort` (ctor `QSerialPort::QSerialPort` called from the `ComInterface` ctors `0x562d00/0x563150/0x5634e0`) | ev_7a19cee55d5a |
| open | `ComInterface` slot 11 `0x547cf0` | reads a `ConnectConfigStruct` at `this+0xc` through virtuals (+0x24 port name, +0x2c baud, +0x30 data bits, +0x34 stop bits, +0x38 parity, +0x3c flow) into `QSerialPort::setPortName/BaudRate/DataBits/StopBits/Parity/FlowControl`, `open(ReadWrite=3)`, connects `readyRead` to lambda `0x547ec0` | [L] |
| RX | lambda `0x547ec0` | `QIODevice::readAll()` -> `CommunicateInterface::recvData(QByteArray)` `0x54b1c0` (moc idx 5) | [L] |

- Defaults (`ConnectConfigStrucCom` ctor `0x524410`, vtable `0xf8a700`): type=1, port name `"COM1"`, baud **115200** (`0x1c200`), 8 data bits, stop=1 (OneStop), parity=0 (None), flow=0 (None) **[observed, L]**. Whether another baud is set per model before `open` (e.g. 256000 for the `COM_256000` rows of `deviceinfo.xml`) was not traced; the only other baud list in the binary is `{115200, 256000}` (T4) **[unknown]**.
- The interface factory (`0x563e50` area) switches on `ConnectConfigStruct` virtual +0x18 (type): `1` -> `ComInterface`, `3` -> `VirtualPhysicLine` (vtable `0xf8f378`; its `on_send_bytes` `0x550d60` only builds log text with `QDateTime` and strings, so it is a simulator/loopback **[inferred]**); no type-2 branch exists, so **USB-bulk and TCP/UDP devices do not receive FPGA frames through this stack [inferred from absence]**. How VP410H/VP2060-class USB-bulk devices carry FPGA/card traffic is **[unknown]** (candidates: VP frames of cmds 0x13/0x15/0xb1..0xb4 via `FUN_00be3f90`).
- The signal->slot `connect(MessageWorker::signal_send_bytes, CommunicateInterface::on_send_bytes)` call itself was not located; the pairing rests on identical moc names `on_send_bytes` / `on_send_bytes_no_wait` **[inferred]**. Two other moc classes also have `on_send_bytes`: `ComInterface` (serial) and `VirtualPhysicLine`.
- **UDP is not used for FPGA frames.** All `QUdpSocket::writeDatagram` sites [L]: `0x7dc02e/0x7dc896/0x7dc954/0x7dca18/0x7e4bc5` (VP broadcast 7421 and text probes 4001, section 1), `0xb9174b..0xb91d00` (`HSearchDevice` 9527 replies), and `0xa9b312` (`FUN_00a9b2b0`: loopback `QHostAddress(2)` port 7755 = local IPC, ev_546deec1602a).

**Request/reply matching, timeouts, retries (all inside `MsgMeta`, size 0xE8; semantics of the fields are [inferred] from `0x54a810`, ev_fd780b51cc69, and the callers' `mov [msg+..]` stores [L])**

| Field | Use | Values seen |
|---|---|---|
| `msg+0x1c` | per-message response timeout in ms. Compared with elapsed time since send stamp `msg+0x10` (`0x54a0c0`, ns->ms). On expiry the worker calls the timeout `std::function` (`msg+0x80`; bound member `0x55b7a0`) and `QThread::msleep(10)` | default **6000** (`0x1770`, e.g. `0x55af24`, `0x5bf27d`), 3000 (`0xbb8`), 2000, 1000, **500** (`0x1f4`, all `0x930340`/`0xa21f90` flash-detect sends), 100 (`0xbe2d6e`) |
| `msg+0x20` | after the first reply (`msg+0xb8 = 1`) the worker keeps collecting until elapsed > this value, then flushes all replies (`msg+0xbc..0xc0` vector of `shared_ptr`, `0x54b140`) and runs the completion callback `0x54dc10` | 0 (none), 500, 1000, **2000** (`0x7d0`), 10000 (`0x5bf1f3`) |
| `msg+0x24/0x25/0x26/0x2c/0xb8/0xd4` | sent / cancelled / flagged / ... / has-reply / done | flag semantics inferred |
| `msg+0x28` | counter: while > 0 the worker decrements it and emits `signal_msg_feedback` (`0xd39a90`) instead of sending | meaning unknown (not a verified retry count) |

- Replies are matched by the receiver, not by a sequence number: `recvData` (`0x54b1c0`) appends bytes to an RX buffer (`this+0x2c`) and offers the buffer to each pending message's receive callback (`std::function` at `msg+0x7c`, bound member **`0x55c900`**, installed by `0x55ad90`). `0x55c900` runs the frame parser (`0x554200` plain / `0x5542c0` X60, chosen by global mode `0x5612d0`) and compares properties kept in a `QMap<QString,QVariant>` (e.g. `"BroadcastIndex"`) **[observed shape; the exact comparison keys are [unknown]]**.
- Automatic retransmission of the same frame was **not found** in the worker; callers wait for `signal_msg_feedback`/timeouts and re-issue themselves **[inferred]**.
- Hex example (exactly what `FPGAProtocol::slot16` would write to COM, port 0, B2=0xFF, W1=8 "probe sending card", used by `0x565a40`, `0x5660c0`, `0x574a90`, `0x944cf0`, `0xb32ef0`; CRC via `zlib.crc32`; constructed, not captured):
```
55 55 55 55 55 55 55 d5 | 01 00 ff 00 08 00 00 00 10 | 00*16 | 86 74 2e 05     (37 bytes)
```

### T2. Receiving-card "read-back": what the code really sends (item 2) - PARTIAL, with a correction

**Correction [observed, negative search]:** no call site anywhere sends B0=1 W1=2 ("read back the receiving card parameters") or W1=3 ("save"). All 79 call sites of the two builders (`0x55aad0` 38, `0x55b2f0` 41, enumerated with `tools/b0calls2.py`) pass the W1 values below as **immediates**. The printer `FUN_00553460` names (R2) therefore describe a legacy/other command set; this build's dialogs use the 0x14xx (B0=2) and 0x1cxx (B0=1) families. R2's "W1 1..5 = five parameter tables" and R9 "read = W1 2 / save = W1 3" are **not supported by any caller**; treat as unverified.

Arguments are (serial=0 always, B1 port, B2 index/0xFF=all, W1, data, W2). Task captions are UTF-8 strings referenced inside the same function.

| W1 | B0 | Callers | Task caption (translated) | Notes |
|---|---|---|---|---|
| `0x0008` | 1 | `0x565a40`, `0x5660c0`, `0x574a90`, `0x944cf0`, `0xb32ef0` | probe/detect sending card | port 0, B2 0xFF |
| `0x0001` | 1 | `0x574a90`, `0x577330`, `0x944cf0`, `0xaa57e0` | probe receiving card (port, index loop) | R2: "probe packet for detecting the receiving card" |
| `0x0004` | 1 | `0x5bf090` | send-card status request | R8 |
| `0x0022` | 1 | `0xb32ef0` | ? | unknown |
| `0x4643` | 1 | `0x5efe20`, `0x5f2700` | ? ("FC") | port 0, B2 0xFF |
| `0x0440/0x0441/0x0460` | 1 | `0x8b51a0/0x8b4d80/0x8b55c0` | pre-stored picture view/close/save | R2 |
| `0x1401` / `0x1402` | 2 | `0x92fd70` / `0x92f7a0` | **view** receiving-card / lamp-board correction coefficients | 512-byte data block |
| `0x1403` / `0x1404` | 2 | `0x92f1c0` / `0x92ebe0` | **save** correction coefficients to receiving card / lamp board | |
| `0x1405` (B0=2) then `0x1c05` (B0=1) | 2,1 | `0x930340` (16 sites), `0xa21f90` (16, clone), `0x945310` | FLASH detect: single card on one port / all cards on one port / all ports broadcast (B2 0xFF) / several ports / several cards; each task names "(last task)" for the final one | `0x1c05` carries W2; timeouts `+0x1c=500`, `+0x20=2000` |
| `0x1c06` (B0=1) | 1 | `0x945310`, `0xbe29a0` | request read-back of lamp-board layout (ID) params | |
| `0x1406`, `0x1408` (B0=2) | 2 | `0x94ddc0` | send lamp-board ID set data ("Sending the light panel ID") | data = `QByteArray(0x200,0)` or caller data |
| `0x1407` (B0=2) + `0x1c07` (B0=1) | 2,1 | `0x945ea0` | read back card ID / flash / flash-id (tasks: probe card, probe-flash, read-back flash, read-back id) | |
| `0x1420`, `0x1430` | 2 | `0x8ade90`, `0xa210e0`, `0xb5cd70` | set lamp-board layout (RecvSendModel) from the screen UI | |
| `0x1300` | 2 | `0xaa4fa0`, `0xaa57e0`, `0xaa5ff0` | receiver test pattern / cascade ("Activating target receiver card signal", "inter-card cascade connections are completed", exit test) | |
| `0x1d12` | 1 | `0xbe2fc0` | ? | unknown |

- `0x1cNN` = `0x14NN | 0x0800` for NN=05..07 **[observed pattern]**; the meaning of the flag (trigger/readback/commit) is **[unknown]**. A B0=1 frame with W1=0 and all-zero args is used as a pure **barrier message** with `+0x20=500` (`0x946081`, `0x94df86`) **[observed]**.
- The stack unit is one 512-byte block per B0=2 frame (data zero-padded to `0x200`, LEN `02 00`), one 16-byte block for B0=1 (R4). **How many blocks make a full receiving-card parameter set, and the data layout of a B0=3 reply, are [unknown]**: no loop with a block counter was found; the completion handler `0xb52300` (msg ids `0x4/0x5` send ok/fail; `0x7f..0x81` "Read back timeout" at `0xb52814`, "Construct box data erase/send timeout") is a UI window-message switch (index table `0xb528c8`, jump table `0xb52890`) and contains no protocol logic.
- Hex examples (constructed): `0x1c05`, port 1, B2 0xFF: `55*7 d5 | 01 01 ff 1c 05 00 00 00 10 | 00*16 | b3 60 cf 60` (CRC32 0x60cf60b3). `0x1407` data 512x00, port 1, B2 0xFF: `55*7 d5 | 02 01 ff 14 07 00 00 02 00 | 00*512 | 73 45 ec 7c` (533 bytes, CRC32 0x7cec4573).

### T3. Type-4 discovery datagram and the type-6 ack (item 3) - PARTIAL

- The UDP 9526 search stack serves **`HScanAsynchronousCard`** (moc class with `updateOldInformation(HDeviceInfo)`, `updateHDPlayInformation(HDplayDevice)`, `UpdateDeviceInfo(char*,localIP,remoteIP,remotePort)`; dispatcher `0xd5b2a0`, signal emitter `FUN_00d5b440` = `QMetaObject::activate` index 0 on metaobject `0x14e7c64`, ev ids n/a). I.e. these datagrams describe **asynchronous/standalone HD player cards**, not VP/T9xx sending boxes **[inferred from class name; no live data]**. Slot `0xb1ab80` (= `UpdateDeviceInfo`) builds an `HDeviceInfo` and calls `0xd5b440` only if byte `[0x15]` is not 0x26, 0x27 and not in 0x64..0xC7 **[observed, L]**.
- Type-4 field map built by `0xb1ab80` **[observed, L]** (offsets from datagram start): `[0..3]` version dword; `[4..5]` type; `[6..0x14]` 15-byte identity block (copied with `memcpy(dst,p+6,15)`); `[0x15]` device type byte; `[0x3C..0x3F]` dword; `[0x48..0x49]` u16; `[0x4A..0x4B]` u16; `[0x4D]` name length n; `[0x4E..)` name (Latin-1). Sender address gives the IP; `HDeviceInfo` also records local IP and remote port. The `HDeviceInfo` consumer slots (`updateOldInformation`, `updateInformation`) were not decompiled, so **MAC, firmware version and model id offsets inside `[6..0x15)` / the unnamed tail remain [unknown]**. `deviceinfo.xml` `FPGA_ID_0` is **not** this byte (see below).
- **Model id source (serial/VP devices) [observed + inferred]:** the device record (`HDeviceBased`-derived, size 0x8EC) stores a 3-byte FPGA version at `+0x748/+0x749/+0x74A`; `0xae59c0` prints it as `"FPGA Version:%X.%X.%X"` and in the same function tests the first byte against `0x46, 0x26, 0x27, 0x47` after `neg` (ev: [L]). `deviceinfo.xml` gives -70 VP410S, -38 VP210S, -39 KV210, -71 KV410, and `0xb20630` writes `+0x748 = 0x72` / `0x70` which are -114 VP3060 / -112 VP2060 in the same file. So **`FPGA_ID_0` = minus the first byte of the 3-byte FPGA version [strong inference]**. Other fields of that record: `+0x74B` MCU version string, `+0x75B` 16-byte TV version string (`ARM`, `hardware`, `device main` versions at `+0x780+...`), and at `+0x780` a sending-card parameter sub-struct (`+0x0F` sending mode 1 -> "60Hz" else "30Hz", `+0x10/+0x12` and `+0x18/+0x1A` u16 pairs printed `%dX%d` as "Resolution"/"Output", `+0x5C1` brightness table, R-HD receiver-card mode) **[observed labels; per-field wire offsets [unknown]]**. The 3 bytes are copied by `0xade1c0` from list entries (`+0x3438` list, `0xae51d0`), not directly from a traced reply offset.
- **Type-6 ack (25 bytes) [observed, L, `FUN_00b91a80` asm 0xb91b08..0xb91c00]**: sent with `writeDatagram(buf,0x19, dest, senderPort)` after `memmove(p+6, p+10, ...)` normalises the type-5 packet to type 4:
```
ack[0..3]   00 00 00 01
ack[4..5]   06 00                      (type 6)
ack[6..20]  req5[0x0A .. 0x19)         (15 bytes = the identity block that type 5 carries shifted by 4)
ack[21..24] req5[0x06 .. 0x0A)         (the 4 extra bytes of type 5, echoed last)
```
Worked example (made-up request: bytes `[6..10) = de ad be ef`, identity `11..1f`): `00 00 00 01 06 00 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f de ad be ef`. This replaces the "argument order garbled" caveat in D1 **[observed]**.

### T4. Serial discovery (item 4)

- **Probe = VP command 0x0000, empty payload [observed, L + ev_14bc03185c24]**: `FUN_00b23a60` builds the frame with `FUN_00c72210(&out, cmd=0, emptyPayload)` and sends it through the transport (vtable +0x74 send, then +0x9c). Frame: `56 50 00 08 00 00 00 00 00 ae aa` (sum16 0x00AE). Called from `FUN_00ae74d0` (`HSearchSerialPort` per-port step, after a `QString::startsWith` test on the port name) at `0xae78d4`; other callers `0x5cd594`, `0xb25011`. Open settings are 8N1 (D5).
- **Baud list [observed, L]**: static initializer `0x47c5a0` fills a global `QList<int>` at `0x1501dc0` with **{115200 (0x1c200), 256000 (0x3e800)}**, in that order; used by `0xae53c0`, `0xae61f0`, `0xae7290`, `0xae74d0`. Per-port timer 500 ms (D5).
- **Reply identification:** the reply is a VP frame (T5) that the dispatcher `0xbdf7f0` hands to the command-0 handler `0xbdfbfb` (jump-table index 0), which fills the device record: payload of >= 0x71 bytes is required for some models (`cmp size,0x71`, byte `[0x70]` read), models VP3060/VP4060 are special-cased via `0xbd7590/0xbd7680` and `0xb20630` (writes `+0x748 = 0x70/0x72`). The search UI then prints the record fields (T3). The model is identified by the first FPGA-version byte, not a separate field **[inferred]**. Exact payload offsets of the 3 FPGA bytes, MCU/TV strings: **[unknown]**.

### T5. General VP reply (item 5)

- **Yes: one generic reply parser.** `FUN_00c72360(out, QByteArray in, bool shortHdr)` (called with `shortHdr=0` from `0xa49b07`) and the stream framer `FUN_00c71bb0` share the rules **[observed, L]**: find `56 50`; `u16 BE @2` = header length H (must be >= 0x0A; requests use 8, replies 10); `u16 BE @4` cmd; with 10-byte header `u16 BE @6` = **status**, `u16 BE @8` = payload length L (8-byte header: `@6` is L, status absent); frame length = H + L + 3 and must fit **<= 0x2000** (8192) from the start offset; last byte `0xAA`; checksum = u16 BE of the byte sum of everything before it. Parsed object: `+0` header(8 B), `+4` payload, `+8` cmd, `+0xA` status, `+0xC` len, `+0xE` checksum, `+0x10` trailer.
- The framer returns 0 (no frame), 1 (frames delivered), 2 (oversize). For every checksum-valid frame it calls the **reply dispatcher `FUN_00bdf7f0(cmd, status, payload, ctx)`** on the device-manager singleton (`0xbd5970`); on a bad checksum it calls the same dispatcher with **status = -2 (0xFFFFFFFE)** and an empty payload **[observed]**. Callers of the framer: `0x7dd260` (UDP 7421/10000 path), `0xb1f4d0` (device read). The reply cmd is the request's cmd (dispatch table `0xbe12f0`/`0xbe1188` is indexed by cmd, 0..0xB7 plus 0x123), so there is **no |0x80 convention** (earlier hint from `0xa495a0` comparing 0x92/0x8e is just two other cmds).
- **Status values:** the dispatcher special-cases numeric statuses `0x0A, 0x0E, 0x16, 0x17, 0x18, 0x24..0x27, 0x28, 0x29, 0x31, 0x32` (and `0x02` in one path) in `0xbdf8a6..0xbdf9a6`; 0 is treated as OK in the 0xAA parser (D3). **Names/meanings of these codes are [unknown]** (the `tyVPStatus` enum is not registered with moc). **`CommandFeedback`**: no direct `emit` found (only the moc invoker `0xd61f9d` calls `0xd62030`); the de-facto sink is `0xbdf7f0` plus the per-device state machine (`dev+0x54` = pending cmd, e.g. `cmp [esi+0x54],0x4e`), i.e. replies are correlated with the **device's current pending command, not by an id echo [observed shape]**.
- Worked reply (constructed): cmd 0, status 0, payload `27 01 02`: `56 50 00 0a 00 00 00 00 00 03 27 01 02 00 dd aa`.

### T6. Brightness family selection (item 6)

The predicates test the singleton's signed model id (`FUN_00bd51b0`, same id space as `deviceinfo.xml`; each builds a `QList<int>` and `std::find`s). Decoded sets **[observed, L; ids mapped through `deviceinfo.xml`]**:

| Predicate | Model ids | deviceinfo.xml names |
|---|---|---|
| `FUN_00bd8260` | -1027, -1026, -1025, -1024 (`{0,1,2,3} + -1027`, constants at `0xf9a180` + `0x101e6f0`) | VP12, VP10, VP8, VP6 (`DeviceID`) |
| `FUN_00bd74a0(x)` | -1030, also true if arg x == -1030 (callers pass `0xfff0bdc1` = never) | VP2060_1 |
| `FUN_00bd7590` | -114 | VP3060 |
| `FUN_00bd7680` | -115 | VP4060 |
| `FUN_00bd8220` | OR of `bd7680`, `bd7590`, `bd74a0` = {-115, -114, -1030} | ev_5a29dded86ff |
| `FUN_00bd7b80` | -58, -59 | VP620A, VP820A |
| `FUN_00bd3870` | not a model test: returns the active sending-card device record or NULL (272 callers) | [inferred] |

Selection in the send dispatchers `FUN_00cdfa20` (value changed) and `FUN_00cdfdf0` (**[L]**, mirror image with `bd3870` tested first): if `bd8260 || bd74a0 || bd8220 || bd7b80` then **VP 0xA9** (`FUN_00cbe030`, payload `03 <value> <auto>`); else if `bd3870() != NULL` then **command 0x13** (`FUN_00cbdc60`, sending-card table path). **VP 0x90 (`FUN_00cbc490`) is guarded by `bd8220()` after `bd8220()` already routed to 0xA9, so it is unreachable from these two functions [observed from control flow]**; both of its callers (`0xcdfac9`, `0xcdfe94`) are here. Models for each family: A9 = {VP6, VP8, VP10, VP12, VP2060_1, VP3060, VP4060, VP620A, VP820A}; 0x13 = every other model that has a sending-card record (T901, KV210/410, VP210S/410S/210H, ...) **[observed predicates; "every other" inferred]**. Slider: `setRange(1, 100)` is set only when `bd8260 || bd74a0` (`0xcdf693`, `0xcdf721`: VP6/8/10/12 and VP2060_1); for all other models the range is whatever the .ui file defines (**[unknown]**, code shows `setMaximum(100)` at `0xcded09`/`0xce0ac2` for other sliders). Brightness read-back location: byte table `sendcard-struct+0x5C1` (see T3); the read path itself is still **[unknown]**.

### T7. Remaining gaps (priority order)

1. Wire layout of B0=3 replies and the block count of a full receiving-card parameter transfer (needs `0x55c900` match keys and the consumers `0x54b050/0x54b140`, `ReceivingMonitoringManage::on_task_feedback`).
2. How USB-bulk models carry FPGA/card traffic (no `ConnectConfig` type 2; check VP cmds 0x13/0x15/0xb1..0xb4 in `FUN_00be3f90` and `HUsbTrans`/`HBulkUsb` vtable slot 30).
3. Baud used for COM FPGA traffic per model; where `deviceinfo.xml` `ConnectType` is parsed into a `ConnectConfigStrucCom`.
4. Offsets of MAC / firmware / model inside the type-4 datagram (`HScanAsynchronousCard::updateOldInformation`) and of FPGA/MCU/TV version bytes inside the VP cmd-0 reply (`0xbdfbfb`..`0xade1c0`).
5. Meaning of `tyVPStatus` values and of W1 high-byte flags (`0x14xx` vs `0x1cxx`).

## Current receiving-card codes (0x14xx / 0x1Cxx)

Static analysis only (same `HDSet.exe`, SHA-256 `eafa7d3a...2cab1`; no hardware, no capture). Tags: **[observed]** read from code/data, **[inferred]**, **[unknown]**. Every address is a virtual address of this binary and every claim comes from a local `llvm-objdump` disassembly plus PE parsing in `python3 -I` (**[L]**, no REA Evidence ID; re-check any address with `read_function_instructions`). CRCs below are `zlib.crc32` over the body (`B0..data`), little-endian, computed with `python3 -I`; frames are constructed from the builder layout, not captured. This section supersedes the T2 table captions and T7 item 5 above where it says so.

### K0. Headline

1. **[observed] The 0x14xx / 0x1Cxx codes are not the receiving card's basic-parameter / scan / gamma upload.** They carry five things only: correction-coefficient view/save (0x1401..0x1404), lamp-board ("FLASH") detection and read-back (0x1405 + 0x1C05), lamp-board layout/ID read and write (0x1406, 0x1C06, 0x1408, 0x1420, 0x1430) and card ID / flash-ID read (0x1407 + 0x1C07). "FLASH" in the task captions means the per-module flash chips of the lamp boards ("FlashArrangement" dialog: flash control size, rows/columns, bus order, "Flash Check", "Solidify to MCU"), not the receiving card's own parameter flash.
2. **[observed] No FPGA-frame call site in this build carries a basic-parameter, scan-table or gamma blob.** All 79 call sites of the two builders were enumerated in T2; their W1 set is closed (0x1/0x4/0x8/0x22/0x4643/0x440/0x441/0x460/0x1300/0x1401..0x1408/0x1420/0x1430/0x1C05..0x1C07/0x1D12). The only FPGA traffic reachable from the receiving-card parameter window (`HParameterSettings`) is 0x1420/0x1430 (K5).
3. **[inferred] The main parameter send / read-back / save therefore goes through the device-manager path (`HDeviceDataControl`, VP frames and/or a device-object data stream), not through W1=2/3 and not through 0x14xx.** Its exact wire frames were **not recovered** (K6). Do not implement "read back / send / save the parameter set" from 0x14xx codes.

### K1. 0x14xx vs 0x1Cxx pairing (proof)

Rule **[observed + inferred]**: `0x14NN` = **B0=2 "send parameter segment"**, one 512-byte data block, an arm / write / trigger step. `0x1CNN` = **B0=1 "control" frame** (16-byte data field, all zero), W2 = **block number**, a read-back request of the result of `0x14NN`. `0x1CNN = 0x14NN | 0x0800` for NN = 05..07 **[observed pattern]**. Replies to every 0x1C0x request carry **W1 = 0xE280** (not 0x1C0x) **[observed]**.

| Evidence | Where [L] |
|---|---|
| `0x1405` sent once (B0=2, data `QByteArray(0x200, 0)`, W2=0) then **eight** `0x1C05` frames with W2 = loop counter 0..7 (`cmp [ebp+0x28], 8 ; jl`) | `0x930340`: `0x930a29` (0x1405), `0x930af4` (0x1C05), loop end `0x930c2b` |
| `0x1407` sent once (B0=2, 512 zero bytes, port 0, B2 0xFF), then a B0=1 barrier frame, then for each (port, card) **eight** `0x1C07` frames with W2 = 0..7 (`cmp eax, 8 ; jl` at `0x946487`) | `0x945ea0`: `0x94604a`, `0x946081`, `0x946367` |
| All three reply consumers compare the reply W1 with **0xE280** and match reply B1 == request port, reply B2 == request card index | `0x92df40` (`0x92e2d0`), `0x947e50` (`0x9480b9`), `0xbe15b0` (`0xbe16b9`: `QMap`-style fetch of replies for W1 0xE280) |
| `0x1406` / `0x1408` are B0=2 *writes* (lamp-board ID set, caller-supplied 512-byte block); `0x1C06` is the matching read-back request (no `0x1406` precedes it) | `0x94ddc0`, `0x945310` (`0x945684`), `0xbe29a0` (`0xbe2d56`) |

RAM vs flash: **[unknown]**. No frame field or call site separates them; the flag in the high byte (0x08) is not interpreted anywhere (only equality compares on the full W1). "Solidify to MCU" in the FlashArrangement dialog is slot `0xa210e0`, and it sends 0x1420 + 0x1430 (K5); whether those land in flash is **not proven**.

### K2. Request frames, per step

Frame (T1/C4): `55`x7 `D5` | `B0 B1 B2 W1(BE) W2(BE) LEN(BE)` | data | CRC32 LE. B1 = sending-card network port (0 = all ports / broadcast, with B2 0xFF), B2 = receiving-card index in the port (0xFF = all). B0=2 frames are 533 bytes (LEN 0x0200), B0=1 frames with empty data 37 bytes (LEN 0x0010). Builders: `0x55b2f0` (B0=2: `out, serial=0, port, idx, W1, data, W2`), `0x55aad0` (B0=1: `out, serial=0, port, idx, W1, W2`). Per-message fields (T1): `msg+0x1c` response timeout ms, `msg+0x20` collect window ms.

| Step | Fn / sites [L] | B0 | B1 / B2 | W1 | W2 | Data | Frames | `+0x1c` / `+0x20` |
|---|---|---|---|---|---|---|---|---|
| FLASH detect arm, single card | `0x930340` (`0x930a29`); clone `0xa21f90` (`0xa22684`) | 2 | port, card | 0x1405 | 0 | 512 x 00 | 1 | default / **2000** (`0x7d0`) |
| FLASH detect read | `0x930340` (`0x930af4`); `0xa21f90` | 1 | port, card | 0x1C05 | **0..7** | none (16 x 00) | 8 | **500** (`0x1f4`) / default |
| same, modes "all cards on one port", "several ports", "all ports broadcast" | the other 0x1405/0x1C05 pairs in `0x930340`/`0xa21f90`/`0x945310` | 2 / 1 | B2 = 0xFF for "all cards"; port 0 + B2 0xFF for broadcast | 0x1405 / 0x1C05 | 0 / 0..7 | as above | per port | as above; the last task of a run is flagged "(last task)" in its caption |
| Card ID / flash-ID arm | `0x945ea0` (`0x94604a`) | 2 | port 0 / 0xFF | 0x1407 | 0 | 512 x 00 | 1 | default / default |
| barrier | `0x945ea0` (`0x946081`), `0x94ddc0` (`0x94df86`) | 1 | 0 / 0 | 0 | 0 | none | 1 | flags `+0x2c=1 +0x24=0 +0x26=1 +0xb8=1`, `+0x20 = 500`; pure sequencing message |
| Card ID / flash-ID read | `0x945ea0` (`0x946367`) | 1 | port, card (list order) | 0x1C07 | **0..7** | none | 8 per card | **1000** (`0x3e8`) |
| Layout read-back | `0xbe29a0` (`0xbe2d56`), `0x945310` (`0x945684`) | 1 | port, card | 0x1C06 | loop counter [inferred, same shape as 0x1C05/0x1C07] | none | per block | **100** (`0x64`) in `0xbe29a0` |
| Layout / ID write | `0x94ddc0` (`0x94df00` 0x1406 with 512 x 00; `0x94eb3b`, `0x94ecb1` 0x1408 with caller data) | 2 | 0xFF (0x1406) / port, card (0x1408) | 0x1406 / 0x1408 | 0 / caller | 512 B | 1 per target | [unknown] |
| Set lamp-board layout | `0x8ade90` (`0x8ae223` 0x1420, `0x8ae46e`, `0x8ae5c9` 0x1430); clones `0xa210e0`, `0xb5cd70` | 2 | port, card, one frame per list entry of the screen model (`RecvSendModel`) | 0x1420 then 0x1430 | 0 (0x1420, observed `push 0`); 0x1430 not checked | 512 B per frame, built from the model; content layout [unknown] | N per entry | `+0x20` = **34** (`0x22`) for all but the last frame, **500** for the last |
| Correction view/save | `0x92fd70` (0x1401), `0x92f7a0` (0x1402), `0x92f1c0` (0x1403), `0x92ebe0` (0x1404) | 2 | per selected card from list `receiverCardInfo` | 0x1401..0x1404 | 0 | 512 x 00 (`QByteArray(0x200,0)`, `0x930150` pattern) | 1 per card | default; progress text "Instructions are being sent. Please wait...." |

Inter-frame pacing is not a fixed delay: the worker `0x54a810` sends one queued message, waits for replies up to `+0x1c`, then keeps collecting for `+0x20` after the first reply, and sleeps 10 ms while idle (T1) **[observed shape]**. The 0x1420 loop's 34 ms vs 500 ms is the only per-step value that looks like a pacing choice **[inferred]**.

Worked frames (constructed, not captured):

```
0x1405 arm, port 1, card 3 (533 B, CRC32 0xcb8d074f)
55 55 55 55 55 55 55 d5 | 02 01 03 14 05 00 00 02 00 | 00*512 | 4f 07 8d cb
0x1C05 read, port 1, card 3, block 0 (37 B, CRC32 0x6de32382)
55 55 55 55 55 55 55 d5 | 01 01 03 1c 05 00 00 00 10 | 00*16 | 82 23 e3 6d
0x1C05 same, block 7 (CRC32 0x27dda8c9)
55 55 55 55 55 55 55 d5 | 01 01 03 1c 05 00 07 00 10 | 00*16 | c9 a8 dd 27
0x1C05 broadcast, all ports, all cards, block 0 (CRC32 0xe1ea0594)
55 55 55 55 55 55 55 d5 | 01 00 ff 1c 05 00 00 00 10 | 00*16 | 94 05 ea e1
0x1407 arm, port 0, all cards (533 B, CRC32 0xd9b15067)
55 55 55 55 55 55 55 d5 | 02 00 ff 14 07 00 00 02 00 | 00*512 | 67 50 b1 d9
barrier (CRC32 0x5b1507fc)
55 55 55 55 55 55 55 d5 | 01 00 00 00 00 00 00 00 10 | 00*16 | fc 07 15 5b
0x1C07 read, port 1, card 0, block 0 (CRC32 0xffc21bc2) / block 7 (CRC32 0xb5fc9089)
55 55 55 55 55 55 55 d5 | 01 01 00 1c 07 00 00 00 10 | 00*16 | c2 1b c2 ff
55 55 55 55 55 55 55 d5 | 01 01 00 1c 07 00 07 00 10 | 00*16 | 89 90 fc b5
0x1C06 read, port 1, card 0, block 0 (CRC32 0x6018985c; W2 inferred)
55 55 55 55 55 55 55 d5 | 01 01 00 1c 06 00 00 00 10 | 00*16 | 5c 98 18 60
0x1420 set layout, port 1, card 0, data placeholder 512 x 00 (CRC32 0x47ed281e)
55 55 55 55 55 55 55 d5 | 02 01 00 14 20 00 00 02 00 | 00*512 | 1e 28 ed 47
0x1401 view receiving-card correction, port 1, card 0 (CRC32 0x462256ee)
55 55 55 55 55 55 55 d5 | 02 01 00 14 01 00 00 02 00 | 00*512 | ee 56 22 46
0x1403 save correction to receiving card, port 1, card 0 (CRC32 0x7c85be8a)
55 55 55 55 55 55 55 d5 | 02 01 00 14 03 00 00 02 00 | 00*512 | 8a be 85 7c
```

### K3. B0=3 reply layout and reassembly

**Reception [observed, L].** `0x55c900` is the per-message receive callback installed by `0x55ad90`. It runs the frame parser (`0x554200` plain, `0x5542c0` X60 when the global mode `0x5612d0 == 1`) over the RX buffer (R4: CRC OK = status 0), wraps each parsed frame in a `shared_ptr<FPGAProtocol>` (`0x554b40`) and stores it in the **message's map at `msg+0xa8`, keyed by the reply's W1** (key = object `+0x30`, `0x554fd0` = `operator[]`), as a vector of frames. It does not filter by W1; a second map at `msg+0xd0` is keyed by the string property `"BroadcastIndex"` for the broadcast / serial rewrite (T1). Completion handlers then fetch the frames for one W1 with `0x556460(out, W1, 0)`.

**Matching [observed].** The per-dialog callbacks (`0x92df40` flash detect, `0x947e50` card ID, `0xbe15b0` layout) accept a reply only if all hold: request B0 is not 2 (it is a `0x1C0x` control request), reply **W1 == 0xE280**, reply B1 == request port, reply B2 == request card index. Replies are not matched by a sequence number; the request W2 (block number) is not compared with the reply W2 in the code read **[unknown for the reply W2 meaning; the code only tests reply W2 != 0 at `0x92e396`]**.

**Data layout of an 0xE280 reply block [observed from `0x92e437..0x92e4b9`, `0x948276..0x9482a9`, `0xbe18d8..0xbe1977`, `0xbe19f8`].** 512-byte data per block (LEN 0x0200), request W2 selects the block:
```
block 0:  [0x00] N        = number of 16-byte records (u8, so N <= 255)
          [0x01..0x03]  header bytes, read by 0xbe15b0 (meaning unknown)
          [0x04] 0x5A, [0x05] 0xA5   magic; the callbacks reject the block otherwise
          [0x06..0x0F]  unknown
          [0x10..)      records 0..30   (16 bytes each, 31 records)
block k>=1: [0x00..)    records 31+32(k-1) .. 31+32k-1  (16 bytes each, 32 records)
blocks needed = 1 if N <= 31 else (N >> 5) + 1     (255 = 31 + 7*32 fits the 8 requests W2 = 0..7)
```
The callback computes the needed block count from block 0 and marks the already-queued surplus W2 requests dropped (`byte [msg+0x25] = 0` at `0x92e554`, `0x9482d9`). Record fields for the lamp-board layout (0x1C06, parsed by `0xbe26a0`) and the flash-ID record (0x1C07) are **[unknown]**.

**Success / failure [observed + inferred].** The frame has no status byte. Success = at least one valid 0xE280 frame with the expected port/card and the 0x5A 0xA5 magic before the message timeout (`+0x1c`) expires; failure = timeout callback (`0x55b7a0` -> dialog), CRC failure (R4 status 3, silently drops the frame) or a block without the magic. The window messages `0x4/0x5` ("send ok / failure", `0xb52300`) and "Read back timeout" (`0xb52814`) are UI wrappers.

Unrelated reply codes: W1 == 0x4 counts "send card status feedback" frames in the same callbacks (`0x92e3cc`, `0x9481b7`); W1 0xE290 is checked in `0x8ea280` (not examined).

### K4. Where the "Send / Save / Read back" buttons of the receiving-card window really go

The receiving-card parameter window is `HParameterSettings` (moc class, metaobject `0x14e7350`, static metacall `0xd4f260`); slot addresses below come from its jump table `0xd4f6dc` **[observed, L]**:

| UI action (slot) | Handler | What it reaches [L] |
|---|---|---|
| Send (`on_send_clicked`, idx 10) | `0x8ab0f0` -> `0x8b0880` -> `0x8ad9a0` (normal) / `0x8a0200` + timer `0x7c2c60` (1500 ms; "Sending construct box data...") | UI-model updates and device-manager (`0xbd5970`) calls; **no FPGA builder call** in the 3-level call tree. Scan-count check: "The Board scan count exceed limit,please readjust the basic parameters" (`0x8b0abc`) |
| Solidify (`on_btn_curing_clicked`, idx 27) | `0x8a9080` -> `0x8b0470` | first click (`[this+0xea48] == 0`, list non-empty): state := 2, then **`0x8ade90` = 0x1420 + 0x1430 frames** (K2); otherwise `0x89f750` ("Erasing network", "Erasing construct box data...") or `0x89e4f0`; prompt "Receive card parameters have changed, Whether to solidify the parameters to hardware" at `0x8a5fa0` / `0xb4d3c0` |
| Read back parameters (`on_Read_back_recvParamter`, idx 14) | `0x8a8de0` -> `0x89ada0` | UI-side only |
| Read back connection (`on_Read_back_connection`, idx 15) | `0x8a8c70` | **VP frame, command 0x96, payload `02 01`** (two `QByteArray::append` of 2 then 1; send with timeout 0x1770, target 0xFFFE via `0xbd9460`), then state `0xbd9350` for pending command 0x3A. Constructed: `56 50 00 08 00 96 00 02 02 01 01 49 aa` (sum16 0x0149) **[L; payload byte order inferred from the append order]** |
| Completion messages | `on_DeviceDataControlStatus` (idx 20) `0x8a69b0` | "send ok", "send failure", "Read back is completed", "Read back timeout", "Construct box data erase/send timeout": status values 0x119..0x11B (R4) |
| FlashArrangement "Solidify to MCU" (`on_pushButton_SolidifyToMCU_clicked`, class metaobject `0x14e7968`, idx 17) | `0xa210e0` | 0x1420 + 0x1430 ("任务:设置灯板排布参数") |
| FlashArrangement "Flash Check" (idx 14) | `0xa21f90` | 0x1405 + 0x1C05 (K2) |

The device-manager state machine `0xbe3f90` (jump tables `0xbea6c4`/`0xbea6f0`, pending VP commands 3..0xB4) is reachable from the Send path at call depth 2 and builds VP frames with these command ids (immediates before `0xc72210` calls, [L]): 0x0, 0x1, 0x45, 0x6a, 0x6b, 0xb7, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x10, 0x11, 0x1c, 0x1d, 0x70, 0x83, 0x30, 0x17, 0x75, 0x76, 0x41, 0x7f, 0x80, 0x8b, 0x8c, 0x19, 0x91, 0x93, 0x4e, 0xa1, 0xa3, 0xa4, 0xad, 0xb3, 0x90 (plus internal 0x201/0x202). Which of them carry the parameter blob, and the device-side data-stream signals `SendDataStep(qint64)` / `SendDataFinish()` it connects, were **not traced**. Strings in `0xb79720` ("BoxHwConfig", "OfflineCardParamData", "ConstructBoxData", "SaveToCard", "ParaReadback", "Action", "Value") show a keyed key/value layer on top of that machine **[observed names]**.

### K5. The save ("solidify") steps that are proven

1. **Lamp-board layout save**: `0x1420` then `0x1430` (B0=2, 512-byte frames, one per model entry), from FlashArrangement "Solidify to MCU" (`0xa210e0`), the screen interface (`0x8ade90`, also reached from HParameterSettings "curing") and the receiver-parameter interface (`0xb5cd70`) **[observed]**. Reply handling for these: not found; completion is timer / UI driven **[unknown]**.
2. **Correction coefficients**: 0x1403 (receiving card) and 0x1404 (lamp board) are the "save" tasks ("保存校正系数到接收卡 / 灯板"), 0x1401 / 0x1402 the "view" tasks **[observed captions, `0x92f1c0`, `0x92ebe0`, `0x92fd70`, `0x92f7a0`]**. The 512-byte data is all zero in the call sites read; where the coefficient values would be sent from is **[unknown]**.
3. B0=1 W1=3 ("control packet to save parameters") remains unused by any caller (T2).

### K6. Source of the parameter blob (configDLL6619)

**[observed, L + PE import table]** `HDSet.exe` imports from `configDLL6619.dll`: `loadConfigBuffer6619` (IAT `0xf7c3bc`, thunk `0xd68c18`), `GetGenParamBufLen6619` (`0xf7c3b8`, thunk `0xd68c1e`), `GetGenParamToBuf6619` (`0xf7c3b4`, thunk `0xd68c24`), `GetSimpleDriveParamBufLen6619` (`0xf7c548`) and `GetSimpleDriveParamToBuf6619` (`0xf7c54c`). **`getConfigBuffer6619` is not imported.** The callers are `0x853e30`, `0x8540b0`, `0x854420`, `0x86b130`, `0x86b550` (load), `0x84b300`, `0x84b800`, `0x84bcf0`, `0x865e10`, `0x866820`, `0x8679d0`, `0x86a9d0` (length/buffer) and `0x84b800`, `0x867390` (simple drive). Their string pools are `\public\pm1`, `\p_wsp.dat`, `pm.dat`, `\pm_16.dat`, `dm0.txt`, `bit.txt`, `%08X,\n`, `%02X,%02X,%02X\n` and (`0x86a9d0`) `HLS9929Settingon_Export_clicked`, "save file", i.e. they **write LED-driver-chip register images to files** (export). None of them reaches an FPGA or VP builder. The buffer length comes from `GetGenParamBufLen6619` at run time; the size is **[unknown]**. So a read-back blob cannot be shown to equal a configDLL6619 buffer, and no write-back-unchanged path exists in this binary.

### K7. What to implement, and remaining unknowns

Implementable now (all **[observed]** frame shapes): lamp-board / card-ID / flash-ID read (K2 rows 1-2, 6), correction view/save commands (0x1401..0x1404), lamp-board layout write (0x1420/0x1430), reply parse (K3), and the VP 0x96 "read back connection" request. Frame transport is the COM port of T1.

Unknown, in priority order: (1) the frames that carry the receiving card's basic parameters, scan table, gamma and their save: trace `0xbe3f90` cases for pending commands 0xa..0x11 and 0x19/0x93 and the device-object stream behind `SendDataStep`; (2) record layouts of the 0xE280 blocks (lamp-board layout, flash ID) and the 0x1420/0x1430/0x1408 request data; (3) the reply W2 meaning, W1 0xE290, and any reply to 0x1420/0x1430/0x1401..0x1404; (4) RAM vs flash for every code; (5) the data of the correction-coefficient frames (all-zero in the call sites read); (6) `ExProtoMsg` / `on_ExProtocolFeedBack` (a HParameterSettings slot) was not traced and may be the real extended parameter protocol.


## Receiving-card parameter path (VP)

Static analysis only (same `HDSet.exe`, SHA-256 `eafa7d3a...2cab1`; no hardware, no capture). Tags: **[observed]** read from code/data, **[inferred]**, **[unknown]**. Every claim is **[L]**: a local `llvm-objdump` disassembly of the same file (virtual addresses identical) plus PE parsing and `python3 -I` for tables and checksums; there is no REA Evidence ID, and any address can be re-checked with `read_function_instructions`. Frames below are constructed from the builder code, not captured. This section **supersedes** the K0/K4/K6, T2 and R9 statements that no FPGA frame carries the basic/scan/gamma tables, that W1=2/3 are never sent, and that the Send path "builds no FPGA frames".

### P0. Headline

1. **[observed] The receiving-card parameter set is not carried by VP commands.** It travels as FPGA frames (`55`x7 `D5` ... CRC-32 LE, section C4/R4) built by a second builder family that earlier passes missed: `FUN_00aa1c40` (+ wrappers `0xaa1bf0` B0=2, `0xaa2270` B0=1) has 199 call sites; the earlier "all 79 call sites" count covered only the `MessageWorker` builders `0x55aad0/0x55b2f0`. The wire codes are the ones HDSet's own printer `0x553460` names (R2): B0=2 W1=1..5 = parameter tables, B0=1 W1=3 = save, B0=1 W1=2 = read back.
2. **[observed] VP appears only around it**: VP `0x19` (sizes, plus `0x91`) before the send on VP-series sending boxes (P4c) and VP `0x96` for "Read back connection" (K4). The "pending command" ids `0xa..0x11`, `0x19`, `0x93` in `FUN_00be3f90` are **internal manager state ids** (`mgr+0x54`), not wire ids; they coincide with VP ids only in the states that really send VP.
3. **[observed] Transport = the device layer, not `MessageWorker`/`ComInterface`.** The frames are handed to `HDeviceBased::send` (vtable slot +0x74 = `0xb25890`, the same slot in the `HDeviceBased`, `HHDSerialPort`, `HBulkUsb` and `HDUsbPort` vtables; `bd9460` uses it for VP frames too), so FPGA and VP frames share one link and USB-bulk models are covered. The splitter in `0xb25890` tests `56 50` for VP at `0xb25986`/`0xb2599a`; other bytes are treated as an FPGA frame **[inferred]**. UDP/LAN device classes were not checked **[unknown]**.

### P1. Frame builder `FUN_00aa1c40` [observed]

Stdcall, `ecx = 0x1501d24`, 12 dword args (`ret 0x30`): `(out, serial, port, B2, B0, W1, data, W2, x28, sentinel 0xc4653601, flags, 0)`. Wire layout is exactly C4/R4: `55`x7 `D5 | B0 B1 B2 W1(BE) W2(BE) LEN(BE) | data | CRC32 LE`, CRC table `0x100cee8` = IEEE (verified identical to the standard table), init/xorout `0xFFFFFFFF`, body only (`0xaa1fb3..0xaa21d2`).
- **B1** = `0xa4bb80(&serial, &port, ..., model)`: default (model not in the `std::map` at `0x1501844`) returns the low byte of `port`; so **B1 = network-port number, 0 = all/none**. A per-model remap exists (`0xa4da30`); its contents were not extracted **[unknown]**. `serial` is not on the wire.
- **Data**: empty -> LEN `00 10` + 16 x `00` (37-byte frame). Non-empty -> LEN `02 00`, data zero-padded to 512, **truncated to 512 if longer** (`0xaa2106..0xaa2155`), so callers chunk; 533-byte frame. (A variable-length mode, `flags & 1`, exists at `0xaa203e`; the table senders never set it.)
- Wrappers: `0xaa1bf0(out, data, serial, port, B2, W1, W2, x)` forces B0=2; `0xaa2270(out, serial, port, B2, W1)` forces B0=1, empty data, W2=0.
- The 6 stack dwords that look like extra args in the call sequences are `{QByteArray data, W2, x, 0xc4653601, flags, 0}`; some callers (`0xbdb3a0`, `0xbe3f90`) fill `data` through `0xadc480`/`0xae20e0` first. Beware: a naive "last 12 pushes" reading mixes in those calls' own pushes.

### P2. Table codes (B0=2) and blob sources [observed unless noted]

| W1 | W2 | Data (512 B per frame) | Built by | HDSet caption (R2 order) |
|---|---|---|---|---|
| 1 | 0 | basic parameters, exactly 512 B | `0xab25d0(container)` | send and receive card basic parameters |
| 2 | 0 | `container+0x431c`, 512 B | `ab3b00` `0xab3c06` | scan table [name by order: inferred] |
| 3 | 0 | `container+0x411c`, 512 B | `ab3b00` `0xab3caf` | gamma table [inferred] |
| 4 | chunk 0..7 = `offset>>9` | `container+0x11c`, length `min([container+0x118], 0x1000)`, 512-B chunks (last one copies a full 512 B) | `ab3b00` `0xab3d3f..0xab3e19` | Trace table [inferred] |
| 5 | chunk | variable table, 8-byte records of 4 BE16 per card/area (source `container+0x4738`, stride 0x18, count `container+0x472c`) | `ab0f70`, `ab14d0` | connection relationship [inferred] |
| 0x15 | chunk | second 12-byte-record variant of the above, only when `flag` or `container+0x86 in {1,3}` | `ab0f70/ab14d0` | unknown |
| 0 | 0 | sender-side port layout block, first 0x200 B of a 0x360-B table (`0xadc480`; BE16 fields from a 60 x 0x14-B model) | `adc480` | not named |
| 0x22 | - | remainder of that table (`0xae20e0`), only when `0xbd72e0()` is true | `ae20e0` | not named |

**Basic blob (W1=1)** [observed, `0xab25d0`]: 512 zero-initialised bytes; `blob[0..0xff]` is `container[0..0xff]` copied byte-wise with the byte pairs of each 16-bit field swapped (e.g. `blob[0x12]=c[0x13]`, `blob[0x13]=c[0x12]`, `blob[0x24..0x25]`, `0x2c..0x2d`, ... through `0x108`), except: `blob[0x1c..0x1d] = BE16(c[0x18]*(c[3] or c[2]))` (also stored to `c[0x1c]`), `blob[0x1e..0x1f]` = BE16 derived from that (x3 or +c[0x1a]), `blob[0x84]=0`, `blob[0xd6]`/`blob[0xe1]` from `mgr+0x74ea`, and tail bytes `0x180`, `0x1c0..0x1c5`, `0x1d0..0x1d3`, `0x1ea..0x1eb` from `c[9]`, `c[0xfe..0x103]`, `c[0x104..0x107]`, `c[0x108..0x109]`. **No checksum or magic is written inside the blob** (no store near offset 0x1ff; protection is the frame CRC32). Field *meanings* (brightness BF, gamma flags, scan numbers) are **[unknown]**: `c[...]` offsets are known, names are not. The inverse `0xaac230` rejects any W1=1 payload whose size is not exactly 0x200 and copies `blob[0xfc..0xfd]` to `c[0xfa..0xfb]`, i.e. the blob is symmetric.

### P3. SEND sequences

**P3a. Full send, `mgr.SendParams(mode)` = `0xbdb330` -> `0xbdb3a0` (mode 1 or 2) [observed]**, called from the smart-setting/look-up-table pages (`0xac2650`, `0xacd420`); the `mode 0` form is P3b. Frames go out one at a time through `HDeviceBased::send`, each result checked (`al`), error notice `0xbc5250` on failure:
1. `F0`: B0=2, B1=0, B2=0, W1=0, W2=0, data = `adc480` block (sender port layout).
2. `0xbdc4b0` (clears the manager's per-run state), then for every network port p = 1..N (N = 8 for model word `0x84`, else the sending card's port count via `0xb23ff0`/`0xbd3c20`; single port only if `mgr+0x74eb`):
   - `ab3b00(container, dev, p, 0, B2=0xFF)`: T1, T2, T3, then T4 chunks (P2), each B0=2, B1=p, B2=0xFF (= all receiving cards on that port).
   - mode 1: `ab0f70` (T5 chunks; model-specific extra args from `mgr+0x74e8`, `+0xa2`, `+0xa3`); mode 2: `ab14d0` (`W1=5` / `0x15`).
   - **save**: B0=1, B1=p, B2=0xFF, W1=3, empty data (P4).
   - **notify**: B0=1, B1=p, B2=0xFF, W1=7, empty data (R2: "notify single network port cascaded asynchronous card FPGA parameters").
3. `dev->vtable+0x9c(0)` (flush). No timer is armed here; the caller waits.

**P3b. Quick apply, `mgr.SendParams(0)` = `0xbdb7f0` [observed]**: 29 callers (parameter pages). Sends **only T1** (basic blob, B0=2, W1=1, W2=0). If `dev+0x3428 != 1` or `0xbd5ab0()` is true: one frame to all ports (B1=0, B2=0xFF, `0xbdba34`). Otherwise: to port `mgr+0x18` with B2=0 if `mgr+0x74eb` (`0xbdb87f`), else one frame per port 1..N with B2=0xFF (`0xbdb973`). A flush `+0x9c(0)` follows; no save/notify frame.

**P3c. HParameterSettings "Send" button [observed chain; table step not found]**: slot `0x8ab0f0` -> `0x8b0880` -> `0x8ad9a0(0)`: validate and copy the UI model into the device record (`0x89e2a0`, `0xad9270`); on VP-series sending boxes (predicates `bd7140/bd7920/bd8260/bd7860/bd79e0/bd6780/bd8110`) and when the `SendWithoutConnect` property is 0, build `mgr+0x6c = [BE16(rec.u16@0x18), BE16(rec.u16@0x1a)] x 2` (+4 more bytes from `rec+0x10..0x13` on `bd8260` models) and run state `0x98` (`0x99` on `bd8110` models) -> **VP `0x19`** (handler `0xbe9c1c`; `0x99` first/also sends VP `0x91` payload `02 <rec+0x16>`); reply status 0 -> UI event `0xe5` (`0xbe07d2`). Then `0x8a63a0(1)` -> `0x89e5d0` selects state **`0x9`** (when `0xbd3b00(0)` not in {0,3}), **`0xc`** (arg 1) or **`0x3c`**. Handler `0xbe485d` (0x3c) sends: `F0` (`adc480`), `0x22` block if `0xbd72e0()`, then loops ports from `mgr+0x14 = 1` over `0xb203f0` (port present): **save** (W1=3) and **notify** (W1=7) per port, then arms `startTimer(0x1770)`; state `0x3d` (`0xbe4b80`) continues the loop. State `0xc` (`0xbe4fae`) sends `F0`/`0x22` only. These handlers **do not themselves re-send T1..T5**; I did not find what makes them redundant (earlier P3a/P3b sends are the candidate) **[unknown]**.

**P3d. File export of the same recipe [observed]**: `0x898920` (U-disk export, object `HUDiskExport`) and `0x89aeb0/0x89b900/0x89d210` build the identical frame list (`F0`; per port T1, T2, T3, T4 chunks, T5 list from `0xab09d0`; save W1=3 B2=0xFF; notify W1=7 B2=0) into one buffer. This is independent confirmation of the order and of the table sizes.

**Per-step timing [observed]**: no inter-frame delay between table frames; completion is timer driven. After the P3c frames: `startTimer(0x1770)` = 6000 ms (`0xbe4b5d`); state `0xc` uses 10000 ms (`0x2710`) when `0xbd8220()` (VP2060_1/VP3060/VP4060), else 6000 (`0xbe5129`). On expiry `0xbeadd0` (states `0x9/0xc/0xd/0x3c/0x3d` -> `0xbeb73e`) emits UI notification 5 ("send ok") and clears the state. There is **no per-frame ack check**: `send` only reports queueing success **[inferred]**. Probe states 3/4 retry up to 3 times (`mgr+0x10 < 2`); send and read-back have no retry.

### P4. SAVE / solidify [observed placement; effect unknown]

Frame: B0=1, B1=port, B2=0xFF (or card), **W1=3**, W2=0, no data (37 bytes). HDSet's printer names it "control packet to save parameters to the receiving card" (R2). It is always sent after the tables of its port and immediately followed by W1=7 (P3a, P3c, P3d). Whether it commits to the card's non-volatile flash or only latches the RAM copy is **not distinguishable from the frames [unknown]**; the "solidify to hardware" prompt text lives in the UI (`0x8a5fa0`) and its button path reaches `0x1420/0x1430` (K5), not W1=3. Note W1=3 is also the gamma table code, distinguished by B0 (2 vs 1).

### P5. READ-BACK

- **Request** [observed, `0xaa2270` at `0xbe46fe`/`0xbe476b`, states `5` and `6`]: B0=1, B1 = port (`mgr+0x18`), **B2 = card index (`mgr+0x98`, "recv number"-1, 0-based; set in `0x89ada0` via `0xbdbe10`)**, **W1=2**, W2=0, no data. These are the only two W1=2 sites in the binary. State prologue: `mgr+0x70 = dev+0x118` (expected table-4 length), `mgr+0x1b8 = 0`, `startTimer(0x1770)`. Plain probe is B0=1 W1=1 B2=0xFF (R2).
- **Reply** [observed, consumer `0xbddf00`; `FUN_00bddf00` is the manager slot for parsed FPGA frames]: B0=2 or 3 accepted (`0xab5b4c`); B1/B2/serial are **not compared with the request** in this branch **[inferred]**. Dispatch on reply W1:

| Reply W1 | Action (`0xab5a20(container, frame, 2)`) |
|---|---|
| 1 | requires exactly 512 B (`0xaac230`), unpacks to the container (inverse of P2 blob), then `0xaae9c0` |
| 2 | 512 B -> `container+0x431c` |
| 3 | 512 B -> `container+0x411c` |
| 4 | append to `container+0x11c`, `container+0x118 += size`, cap 0x4000 (read accepts 4x the write limit) |
| 5, 0x15, 0 / 0x22 | connection-table parse (`0xab5c80`, 0x4b0-byte guard) / sender-layout tables (when `mgr+0x7380` set) |
| 0xe801, 0xe802, 0xe830, 0xe211, 0xe276, 0xe27e, 0xe297, 0x1001/0x1003/0x1601 | other read-back/lamp-board replies (not decoded) |

- **Reassembly / completion** [observed]: state 5 -> 7 on the first reply and `startTimer(0x1f4)` = 500 ms is re-armed on every reply (`0xbde872..0xbde896`); in state 6 a W1=4 reply's W2 (`edi+0x18`) must equal a running counter `mgr+0x7540` (starts 0), mismatch sets `mgr+0x7548=1` (out-of-order). When the 500 ms window expires with no further reply, `0xbeadd0` (state 7, `0xbeb39d`) tests completeness (`0xab9220`) and moves to the next card or finishes with UI events `0x11a/0x11b` ("Read back is completed"); the first-reply timeout is 6000 ms ("Read back timeout"). No explicit end-of-set marker exists in the frames.
- **Write-back unchanged**: the read-back blobs are byte-compatible with the send blobs (same W1 table ids, same sizes: W1=1/2/3 exactly 512 B, W1=4 variable), because the parser is the inverse of the builder and `0xab5b20` accepts B0=2 as well as 3 **[inferred]**. Keep the 0x1000-byte cap on table 4 when sending.

### P6. Worked frames (python3 -I; B1/B2 chosen; data is an all-zero 512-B placeholder, not a real parameter set)

```
T1 basic params, port 1, all cards (533 B, CRC32 0x9c756706):
55 55 55 55 55 55 55 d5 | 02 01 ff 00 01 00 00 02 00 | 00*512 | 06 67 75 9c
F0 sender layout block, serial 0 (CRC32 0x515dad11):
55 55 55 55 55 55 55 d5 | 02 00 00 00 00 00 00 02 00 | 00*512 | 11 ad 5d 51
T4 chunk 1, port 1 (CRC32 0x1ef05870):
55 55 55 55 55 55 55 d5 | 02 01 ff 00 04 00 01 02 00 | 00*512 | 70 58 f0 1e
SAVE, port 1, all cards (37 B, CRC32 0xdae79a34):
55 55 55 55 55 55 55 d5 | 01 01 ff 00 03 00 00 00 10 | 00*16 | 34 9a e7 da
NOTIFY, port 1 (CRC32 0xc81e9e8f):
55 55 55 55 55 55 55 d5 | 01 01 ff 00 07 00 00 00 10 | 00*16 | 8f 9e 1e c8
READ-BACK request, port 1, card 0 (37 B, CRC32 0x3ef463a6) / card 2 (CRC32 0xd362b04f):
55 55 55 55 55 55 55 d5 | 01 01 00 00 02 00 00 00 10 | 00*16 | a6 63 f4 3e
55 55 55 55 55 55 55 d5 | 01 01 02 00 02 00 00 00 10 | 00*16 | 4f b0 62 d3
Expected reply shape (not captured): 55*7 d5 | 03 <port> <card> 00 01 00 00 02 00 | 512 B | crc32 LE   (also W1 2,3,4 with W2 = chunk)
VP 0x19 (VP-series, payload BE16 x4 = 256,128,256,128; sum16 0x01d1):
56 50 00 08 00 19 00 08 01 00 00 80 01 00 00 80 01 d1 aa
VP 0x91 (payload 02 00; sum16 0x0143):  56 50 00 08 00 91 00 02 02 00 01 43 aa
VP 0x96 "read back connection" (K4; sum16 0x0149): 56 50 00 08 00 96 00 02 02 01 01 49 aa
```

### P7. Remaining unknowns (priority order)

1. What makes P3c (Send button) sufficient without T1..T5 (or the hidden call that sends them); `0xbe3f90` states `0xd` (B0=1 W1=`0xcd45`), `0x13..0x15`, `0x93` were only skimmed.
2. RAM vs flash effect of W1=3 and of W1=7; any card-side reply to them (none consumed in `0xbddf00` for W1=3).
3. Field meanings of the 512-byte basic blob (container offsets are mapped in P2, names are not), the exact 0x200+0x160 split of the sender table (W1=0 / `0x22`), and the record layout of W1=5 / `0x15`.
4. The per-model B1 remap map (`0x1501844`), the `SendOptions` dwords handed to `send` (`{0xFFFD, -1, -1, -1}` default; `0xFF..` for chunked tables), and whether UDP/LAN device classes carry these frames.
5. Mode 2 of `SendParams` (`ab14d0`), the `0x15` table, `SendDataStep`/`SendDataFinish` (connected in `0xbd2270` and states 1/2, seen only as device progress signals, not traced to any parameter frame **[inferred]**), and the relation of `ExProtoMsg` / `on_ExProtocolFeedBack` to the parsed-frame objects in `0xbddf00` (fields `+4 data, +8 B0, +0x10 W1, +0x18 W2, +0x1d B2`).

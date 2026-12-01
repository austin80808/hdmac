<p align="center"><img src="docs/media/logo.png" width="160" alt="HDMac logo"></p>

# HDMac

A native macOS replacement for three jobs of Huidu's Windows-only **HDSet** (V4.0.39.16): finding controllers, setting brightness, and reading, saving and writing receiving-card parameters. The protocol was reverse-engineered from HDSet.exe by static analysis; see [docs/PROTOCOL.md](docs/PROTOCOL.md).

<p>
<img src="docs/media/hdmac-app.png" width="640" alt="HDMac on macOS, connected to the hdsim simulator: device found, device ID read, receiving-card parameters read back">
&nbsp;
<img src="docs/media/hdmac-ios.png" width="190" alt="HDMac on iPhone (iOS simulator): controller found by search, device ID read">
</p>

> **Status: untested on real hardware.** Every frame format and checksum was checked against bytes in HDSet's code. What's solid: network search, the serial probe, device ID, and VP 0xA9 brightness for VP-series boxes. Receiving-card read-back, send and save follow HDSet 4.0.39's full-send recipe: basic, scan, gamma and trace tables per port, then save (W1=3) and notify (W1=7). Those frames travel on the device link (USB serial or USB bulk). Two things are unknown: whether save commits to flash or only latches RAM, and what the fields inside each table mean. Writes ask for confirmation (`--yes` on the command line, a dialog in the app).

## Build

```bash
./scripts/bundle.sh        # → dist/HDMac.app, dist/hdctl, dist/hdsim
swift run hdcheck          # protocol self-checks
```

Needs only the Xcode Command Line Tools (Swift 6), on macOS 14 or later.

## iPhone / iPad

The same library runs on iOS 17 and later (`iOS/`, an XcodeGen project). It connects over the network only, because iOS doesn't let apps open USB-serial adapters. That rules out receiving-card frames, which HDSet sends over serial, so the iPhone app can only view snapshot files saved on the Mac. Search works in the simulator. On a real device, broadcast search needs Apple's [multicast entitlement](https://developer.apple.com/contact/request/networking-multicast); until Apple grants it, type the controller's IP.

```bash
cd iOS && xcodegen
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer xcodebuild -project HDMobile.xcodeproj \
  -scheme HDMobile -destination 'platform=iOS Simulator,name=iPhone 18 Pro' -derivedDataPath build build
```

To install on your own iPhone, open `iOS/HDMobile.xcodeproj` in Xcode, set your team under Signing, and run.

## Try it without hardware

```bash
dist/hdsim &               # fake controller on 127.0.0.1 (UDP 9527 discovery, UDP+TCP 7421 commands)
dist/hdctl discover --also 127.0.0.1
dist/hdctl id -c udp:127.0.0.1
dist/hdctl read -c udp:127.0.0.1 --port 0 --card 1 -o card1.json
open dist/HDMac.app
```

## hdctl

| Command | What it does |
|---|---|
| `ports` | USB-serial ports (CH34x works out of the box; CP210x needs the Silicon Labs driver) |
| `discover` | UDP search: probe `00 00 00 01 01 00` to :9527, answers on :9526 |
| `id -c CONN` | Device ID: VP `0xAA`, falling back to JSON `GetDeviceID` |
| `probe -c CONN` | VP `0x0000` device-info probe; on serial without `@BAUD` it tries 115200, then 256000 like HDSet |
| `brightness -c CONN --set PCT --yes` | VP `0xA9` brightness (VP6/8/10/12, VP2060/3060/4060, VP620A/820A). Other models use sending-card command 0x13, not yet decoded |
| `lamp-boards -c CONN --port P --card N` | Lamp-board flash detect and read-back, exactly as HDSet 4.0.39 does it (0x1405 arm, then 0x1C05 for blocks 0 to 7) |
| `card-ids -c CONN --port P --card N` | Receiving-card ID / flash-ID read (0x1407 arm, barrier, then 0x1C07 for blocks 0 to 7) |
| `read -c CONN --port P --card N -o F.json` | Read back every table (basic, scan, gamma, trace, …) into a snapshot |
| `write -c CONN --port P [--card N\|all] -i F.json [--basic-only] [--save] --yes` | Send the tables (all cards on the port by default, like HDSet); `--save` then sends save + notify |
| `diff A.json B.json` | Byte diff of two snapshots |
| `decode FILE` | Label every VP / FPGA / JSON frame in a byte dump or capture |

`CONN` is `udp:HOST[:PORT]` (default port 7421), `tcp:HOST[:PORT]` or `serial:/dev/cu.X[@BAUD]`. Any command takes `--capture FILE` to save the raw session for `decode`.

## Disclaimer

HDMac is an independent project for interoperability. It is not affiliated with or endorsed by Huidu; "Huidu" and "HDSet" are used only to name the hardware and software it works with. The repo contains no Huidu code, binaries or data files: the protocol notes describe behaviour and cite function addresses. Writing parameters to a controller can leave a screen misconfigured. Keep a snapshot of the original settings, and use this at your own risk.

## Improvements over HDSet

- Parameter snapshots are plain JSON with every table, so you can diff them table by table, keep them in git and restore them.
- Every session can be captured and decoded frame by frame.
- No unencrypted firmware-list downloads, and no bundled OpenSSL 1.0.2, Qt 5.6 or PHP.
- Writes are opt-in, with confirmation.

<p align="center"><img src="docs/media/logo.png" width="160" alt="HDMac logo"></p>

# HDMac

A native macOS replacement for three jobs of Huidu's Windows-only **HDSet** (V4.0.39.16): finding controllers, setting brightness, and reading, saving and writing receiving-card parameters. The protocol was reverse-engineered from HDSet.exe by static analysis; see [docs/PROTOCOL.md](docs/PROTOCOL.md).

<p>
<img src="docs/media/hdmac-app.png" width="640" alt="HDMac on macOS, connected to the hdsim simulator: device found, device ID read, receiving-card parameters read back">
&nbsp;
<img src="docs/media/hdmac-ios.png" width="190" alt="HDMac on iPhone (iOS simulator): controller found by search, device ID read">
</p>

> **Status: untested on real hardware.** Every frame format and checksum was checked against bytes in HDSet's code. The meaning of some commands is still inferred, and so is which link carries receiving-card frames. Writes ask for confirmation (`--yes` on the command line, a dialog in the app).

## Build

```bash
./scripts/bundle.sh        # → dist/HDMac.app, dist/hdctl, dist/hdsim
swift run hdcheck          # protocol self-checks
```

Needs only the Xcode Command Line Tools (Swift 6), on macOS 14 or later.

## iPhone / iPad

The same library runs on iOS 17 and later (`iOS/`, an XcodeGen project). It connects over the network only, because iOS doesn't let apps open USB-serial adapters. Search works in the simulator. On a real device, broadcast search needs Apple's [multicast entitlement](https://developer.apple.com/contact/request/networking-multicast); until Apple grants it, type the controller's IP.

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
| `brightness -c CONN --set PCT --family A9\|90 --yes` | Global brightness |
| `read -c CONN --port P --card N -o F.json` | Read receiving-card parameters into a snapshot |
| `write -c CONN --port P --card N\|all -i F.json [--save] --yes` | Write to RAM; `--save` also writes card flash |
| `diff A.json B.json` | Byte diff of two snapshots |
| `decode FILE` | Label every VP / FPGA / JSON frame in a byte dump or capture |

`CONN` is `udp:HOST[:PORT]` (default port 7421), `tcp:HOST[:PORT]` or `serial:/dev/cu.X[@BAUD]`. Any command takes `--capture FILE` to save the raw session for `decode`.

## Disclaimer

HDMac is an independent project for interoperability. It is not affiliated with or endorsed by Huidu; "Huidu" and "HDSet" are used only to name the hardware and software it works with. The repo contains no Huidu code, binaries or data files: the protocol notes describe behaviour and cite function addresses. Writing parameters to a controller can leave a screen misconfigured. Keep a snapshot of the original settings, and use this at your own risk.

## Improvements over HDSet

- Parameter snapshots are plain JSON, so you can diff them, keep them in git and restore them.
- Every session can be captured and decoded frame by frame.
- No unencrypted firmware-list downloads, and no bundled OpenSSL 1.0.2, Qt 5.6 or PHP.
- Writes are opt-in, with confirmation.

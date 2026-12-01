// Renders the HDMac logo: an LED-matrix tile whose lit pixels spell "HD" over a sunrise gradient.
// Usage: swift scripts/make-icon.swift OUT.png [SIZE] [--ios]   (--ios: full-bleed square, iOS masks the corners)
import Foundation
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers

let args = CommandLine.arguments
let out = args.count > 1 ? args[1] : "logo.png"
let S = CGFloat(args.count > 2 ? Double(args[2])! : 1024)
let ios = args.contains("--ios")
let cs = CGColorSpace(name: CGColorSpace.displayP3)!
let ctx = CGContext(data: nil, width: Int(S), height: Int(S), bitsPerComponent: 8, bytesPerRow: 0,
                    space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
func c(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> CGColor { CGColor(colorSpace: cs, components: [r, g, b, a])! }

// macOS icon grid: 824/1024 body, centred, continuous-ish corners.
let inset = ios ? 0 : S * 100 / 1024, body = CGRect(x: inset, y: inset, width: S - 2 * inset, height: S - 2 * inset)
let radius = ios ? 0 : body.width * 0.225
let tile = CGPath(roundedRect: body, cornerWidth: radius, cornerHeight: radius, transform: nil)

// Drop shadow + panel.
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -S * 0.012), blur: S * 0.03, color: c(0, 0, 0, 0.45))
ctx.addPath(tile); ctx.setFillColor(c(0.05, 0.06, 0.09)); ctx.fillPath()
ctx.restoreGState()

ctx.saveGState()
ctx.addPath(tile); ctx.clip()
let bg = CGGradient(colorsSpace: cs, colors: [c(0.10, 0.11, 0.17), c(0.03, 0.03, 0.06)] as CFArray, locations: [0, 1])!
ctx.drawLinearGradient(bg, start: CGPoint(x: 0, y: body.maxY), end: CGPoint(x: 0, y: body.minY), options: [])

// 11x11 LED matrix. Lit pattern spells "HD" (rows top→bottom).
let pattern = [
    "...........",
    ".X..X.XXX..",
    ".X..X.X..X.",
    ".X..X.X..X.",
    ".XXXX.X..X.",
    ".X..X.X..X.",
    ".X..X.X..X.",
    ".X..X.XXX..",
    "...........",
    "XXXXXXXXXXX",   // a lit "status bar" row, like a screen's bottom strip
    "...........",
]
let n = pattern.count
let pad = body.width * 0.11
let pitch = (body.width - 2 * pad) / CGFloat(n)
let dot = pitch * 0.74
// Sunrise palette by column: amber → coral → magenta → violet → cyan.
let stops: [(CGFloat, (CGFloat, CGFloat, CGFloat))] = [
    (0.0, (1.00, 0.72, 0.18)), (0.3, (1.00, 0.42, 0.32)), (0.55, (0.96, 0.25, 0.62)),
    (0.8, (0.58, 0.36, 1.00)), (1.0, (0.20, 0.82, 1.00)),
]
func ramp(_ t: CGFloat) -> (CGFloat, CGFloat, CGFloat) {
    for i in 1..<stops.count where t <= stops[i].0 {
        let (t0, a) = stops[i - 1], (t1, b) = stops[i]; let u = (t - t0) / (t1 - t0)
        return (a.0 + (b.0 - a.0) * u, a.1 + (b.1 - a.1) * u, a.2 + (b.2 - a.2) * u)
    }
    return stops.last!.1
}
for (row, line) in pattern.enumerated() {
    for (col, ch) in line.enumerated() {
        let cx = body.minX + pad + pitch * (CGFloat(col) + 0.5)
        let cy = body.maxY - pad - pitch * (CGFloat(row) + 0.5)
        let r = CGRect(x: cx - dot / 2, y: cy - dot / 2, width: dot, height: dot)
        if ch == "X" {
            let (R, G, B) = ramp((CGFloat(col) + CGFloat(row) * 0.35) / (CGFloat(n - 1) * 1.35))
            ctx.saveGState()
            ctx.setShadow(offset: .zero, blur: dot * 0.9, color: c(R, G, B, 0.85))
            ctx.setFillColor(c(R, G, B)); ctx.fillEllipse(in: r)
            ctx.restoreGState()
            // Specular hot spot.
            let hs = dot * 0.36
            ctx.setFillColor(c(1, 1, 1, 0.55))
            ctx.fillEllipse(in: CGRect(x: cx - hs / 2 - dot * 0.1, y: cy - hs / 2 + dot * 0.1, width: hs, height: hs))
        } else {
            ctx.setFillColor(c(1, 1, 1, 0.07)); ctx.fillEllipse(in: r)
        }
    }
}
// Glass sheen on the top half.
let sheen = CGGradient(colorsSpace: cs, colors: [c(1, 1, 1, 0.10), c(1, 1, 1, 0)] as CFArray, locations: [0, 1])!
ctx.drawLinearGradient(sheen, start: CGPoint(x: 0, y: body.maxY), end: CGPoint(x: 0, y: body.midY), options: [])
ctx.restoreGState()

// Hairline edge.
if !ios { ctx.addPath(tile); ctx.setStrokeColor(c(1, 1, 1, 0.12)); ctx.setLineWidth(S * 0.004); ctx.strokePath() }

let img = ctx.makeImage()!
let dest = CGImageDestinationCreateWithURL(URL(fileURLWithPath: out) as CFURL, UTType.png.identifier as CFString, 1, nil)!
CGImageDestinationAddImage(dest, img, nil)
CGImageDestinationFinalize(dest)
print("wrote \(out)")

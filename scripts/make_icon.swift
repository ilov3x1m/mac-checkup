// Draws the app icon: a heartbeat line on a dark tile. Usage: swift scripts/make_icon.swift <folder.iconset>
import AppKit

let folder = CommandLine.arguments[1]
try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
for points in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let size = points * scale, s = CGFloat(size)
        let image = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8, samplesPerPixel: 4,
                                     hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: image)
        let tile = NSRect(x: s * 0.1, y: s * 0.1, width: s * 0.8, height: s * 0.8)
        NSColor(srgbRed: 0x25 / 255, green: 0x2A / 255, blue: 0x31 / 255, alpha: 1).setFill()
        NSBezierPath(roundedRect: tile, xRadius: s * 0.18, yRadius: s * 0.18).fill()
        let line = NSBezierPath()
        let corners: [(CGFloat, CGFloat)] = [(0.20, 0.48), (0.35, 0.48), (0.43, 0.68), (0.54, 0.30), (0.62, 0.48), (0.80, 0.48)]
        for (number, point) in corners.enumerated() {
            let place = NSPoint(x: s * point.0, y: s * point.1)
            if number == 0 { line.move(to: place) } else { line.line(to: place) }
        }
        line.lineWidth = s * 0.06
        line.lineCapStyle = .round
        line.lineJoinStyle = .round
        NSColor(srgbRed: 0x4C / 255, green: 0x90 / 255, blue: 0xF0 / 255, alpha: 1).setStroke()
        line.stroke()
        NSGraphicsContext.current?.flushGraphics()
        let name = "icon_\(size / scale)x\(size / scale)\(scale == 2 ? "@2x" : "").png"
        try image.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: folder + "/" + name))
    }
}

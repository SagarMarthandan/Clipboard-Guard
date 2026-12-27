// Draws the app icon sizes from assets/icon.svg: swift packaging/render-icon.swift <folder.iconset>
import AppKit

let svg = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../assets/icon.svg")
let icon = NSImage(contentsOf: svg)!
let folder = URL(fileURLWithPath: CommandLine.arguments[1])
try! FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
for points in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let size = points * scale
        let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8,
            samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        // macOS icons leave a margin around their rounded square.
        let inset = Double(size) * 0.08
        icon.draw(in: NSRect(x: inset, y: inset, width: Double(size) - 2 * inset, height: Double(size) - 2 * inset))
        NSGraphicsContext.restoreGraphicsState()
        let name = "icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"
        try! rep.representation(using: .png, properties: [:])!.write(to: folder.appendingPathComponent(name))
    }
}

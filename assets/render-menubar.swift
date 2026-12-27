// Makes the menu bar images from icon.svg: swift assets/render-menubar.swift
// menubar.png (macOS template image) and menubar.alpha (48x48 alpha bytes, for the Linux tray)
// hold the logo's white lines as a glyph, slightly thickened so it reads at small sizes.
import AppKit

let folder = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let svg = try! String(contentsOf: folder.appendingPathComponent("icon.svg"), encoding: .utf8)
let paths = svg.components(separatedBy: "<path d=\"").dropFirst().map { $0.components(separatedBy: "\"")[0] }

// The first path is the black square, then the outline of the white shield (relative to the
// square's start). The other paths are the black shapes inside the shield.
let hole = paths[0][paths[0].index(after: paths[0].firstIndex(of: "z")!)...].drop { $0.isWhitespace }
let relative = "m5340 -3363"
precondition(hole.hasPrefix(relative), "icon.svg changed")
let shield = ["M10355 16380" + hole.dropFirst(relative.count)]
let islands = Array(paths.dropFirst())

func layer(_ shapes: [String], _ paint: String) -> NSImage {
    let body = shapes.map { "<path d=\"\($0)\"/>" }.joined()
    let source = """
        <svg xmlns="http://www.w3.org/2000/svg" width="1300" height="1300" viewBox="378 374 1300 1300">
        <g transform="translate(0,2048) scale(0.1,-0.1)" \(paint) stroke-width="300" stroke-linejoin="round">\(body)</g></svg>
        """
    return NSImage(data: Data(source.utf8))!
}

func bitmap(_ size: Int, _ draw: (NSRect) -> Void) -> NSBitmapImageRep {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8,
        samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    draw(NSRect(x: 0, y: 0, width: size, height: size))
    NSGraphicsContext.restoreGraphicsState()
    return rep
}

func glyph(_ size: Int) -> NSBitmapImageRep {
    // The black shapes, shrunk by their own outline, which thickens the lines between them.
    let cut = bitmap(size) { area in
        layer(islands, "fill=\"#000\" stroke=\"none\"").draw(in: area)
        layer(islands, "fill=\"none\" stroke=\"#000\"").draw(in: area, from: .zero, operation: .destinationOut, fraction: 1)
    }
    let holes = NSImage(size: NSSize(width: size, height: size))
    holes.addRepresentation(cut)
    return bitmap(size) { area in
        layer(shield, "fill=\"#000\" stroke=\"#000\"").draw(in: area)
        holes.draw(in: area, from: .zero, operation: .destinationOut, fraction: 1)
    }
}

let png = glyph(36).representation(using: .png, properties: [:])!
try! png.write(to: folder.appendingPathComponent("menubar.png"))
let small = glyph(48)
var alpha = [UInt8]()
for y in 0..<48 {
    for x in 0..<48 { alpha.append(UInt8((small.colorAt(x: x, y: y)!.alphaComponent * 255).rounded())) }
}
try! Data(alpha).write(to: folder.appendingPathComponent("menubar.alpha"))
if CommandLine.arguments.count > 1 {
    try! glyph(512).representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
}

// SPDX-License-Identifier: Apache-2.0
import AppKit

for points in [16, 32, 128, 256, 512] {
  for scale in 1...2 {
    let size = points * scale
    let pixels = NSBitmapImageRep(
      bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8,
      samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
      bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    let context = NSGraphicsContext(bitmapImageRep: pixels)!
    NSGraphicsContext.current = context
    let factor = CGFloat(size) / 1024
    context.cgContext.scaleBy(x: factor, y: factor)
    let tile = NSBezierPath(
      roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 190, yRadius: 190)
    NSGradient(colors: [
      NSColor(srgbRed: 0.12, green: 0.84, blue: 0.94, alpha: 1),
      NSColor(srgbRed: 0.03, green: 0.39, blue: 0.90, alpha: 1),
      NSColor(srgbRed: 0.07, green: 0.12, blue: 0.55, alpha: 1),
    ])!.draw(in: tile, angle: -64)
    NSColor.white.setStroke()
    let ring = NSBezierPath(ovalIn: NSRect(x: 469, y: 469, width: 290, height: 290))
    ring.lineWidth = 82
    ring.stroke()
    let key = NSBezierPath()
    key.move(to: NSPoint(x: 509, y: 509))
    key.line(to: NSPoint(x: 266, y: 266))
    key.move(to: NSPoint(x: 291, y: 291))
    key.line(to: NSPoint(x: 360, y: 222))
    key.move(to: NSPoint(x: 395, y: 395))
    key.line(to: NSPoint(x: 452, y: 338))
    key.lineCapStyle = .round
    key.lineWidth = 82
    key.stroke()
    context.flushGraphics()
    NSGraphicsContext.restoreGraphicsState()
    let suffix = scale == 1 ? "" : "@2x"
    try pixels.representation(using: .png, properties: [:])!.write(
      to: URL(fileURLWithPath: ".build/Keys.iconset/icon_\(points)x\(points)\(suffix).png"))
  }
}

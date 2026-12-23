// SPDX-License-Identifier: Apache-2.0
import AppKit

for scale in 1...2 {
  let bitmap = NSBitmapImageRep(
    bitmapDataPlanes: nil, pixelsWide: 640 * scale, pixelsHigh: 440 * scale,
    bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
    colorSpaceName: .deviceRGB,
    bytesPerRow: 0, bitsPerPixel: 0)!
  NSGraphicsContext.saveGraphicsState()
  let context = NSGraphicsContext(bitmapImageRep: bitmap)!
  NSGraphicsContext.current = context
  context.cgContext.scaleBy(x: CGFloat(scale), y: CGFloat(scale))
  NSGradient(starting: .white, ending: NSColor(srgbRed: 0.91, green: 0.93, blue: 0.94, alpha: 1))!
    .draw(in: NSRect(x: 0, y: 0, width: 640, height: 440), angle: 90)
  let slate = NSColor(srgbRed: 0.29, green: 0.39, blue: 0.45, alpha: 1)
  func centered(_ text: NSString, y: CGFloat, font: NSFont, color: NSColor) {
    let attributes: [NSAttributedString.Key: Any] = [.font: font, .foregroundColor: color]
    text.draw(
      at: NSPoint(x: (640 - text.size(withAttributes: attributes).width) / 2, y: y),
      withAttributes: attributes)
  }
  centered(
    "SecureKeyAgent", y: 371, font: .systemFont(ofSize: 28, weight: .semibold),
    color: NSColor(srgbRed: 0.06, green: 0.14, blue: 0.28, alpha: 1))
  centered(
    "拖入“应用程序”安装   ·   Drag to Applications", y: 339, font: .systemFont(ofSize: 15),
    color: NSColor(srgbRed: 0.22, green: 0.32, blue: 0.46, alpha: 1))
  slate.setStroke()
  let arrow = NSBezierPath()
  arrow.move(to: NSPoint(x: 291, y: 250))
  arrow.line(to: NSPoint(x: 349, y: 250))
  arrow.move(to: NSPoint(x: 333, y: 266))
  arrow.line(to: NSPoint(x: 349, y: 250))
  arrow.line(to: NSPoint(x: 333, y: 234))
  arrow.lineWidth = 5
  arrow.lineCapStyle = .round
  arrow.lineJoinStyle = .round
  arrow.stroke()
  slate.withAlphaComponent(0.18).setStroke()
  for x in [66, 400] {
    let rule = NSBezierPath()
    rule.move(to: NSPoint(x: x, y: 100))
    rule.line(to: NSPoint(x: x + 174, y: 100))
    rule.stroke()
  }
  context.flushGraphics()
  NSGraphicsContext.restoreGraphicsState()
  let suffix = scale == 1 ? "" : "@2x"
  try bitmap.representation(using: .png, properties: [:])!.write(
    to: URL(fileURLWithPath: ".build/dmg/background" + suffix + ".png"))
}

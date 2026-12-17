import AppKit
// Draw the running demo's own output, four frames a second, as PNGs on standard output.
// It samples one log file, never the desktop. Large type, so a phone can read it.
// Usage: swift live.swift <log file>   (stops when <log file>.done exists)
let file = CommandLine.arguments[1], start = Date()
let W = 1280, H = 720, size: CGFloat = 25, step = 34, columns = 74
let bg = NSColor(calibratedRed: 0.04, green: 0.09, blue: 0.13, alpha: 1)
let mint = NSColor(calibratedRed: 0.41, green: 0.95, blue: 0.79, alpha: 1)
let amber = NSColor(calibratedRed: 1.0, green: 0.68, blue: 0.26, alpha: 1)
let red = NSColor(calibratedRed: 1.0, green: 0.45, blue: 0.42, alpha: 1)
let sky = NSColor(calibratedRed: 0.55, green: 0.78, blue: 1.0, alpha: 1)
func wrap(_ s: String) -> [String] {
  var out: [String] = [], rest = Substring(s)
  let indent = String(s.prefix(while: { $0 == " " })) + "  "
  while rest.count > columns {
    // Break at the last space after the indent, or hard at the column; always make progress.
    let head = rest.prefix(columns)
    let body = head.dropFirst(indent.count)
    let cut = body.lastIndex(of: " ") ?? head.endIndex
    out.append(String(rest[..<cut]))
    let tail = rest[cut...].drop(while: { $0 == " " })
    rest = tail.isEmpty ? "" : Substring(indent) + tail
  }
  out.append(String(rest)); return out
}
func color(_ s: String) -> NSColor {
  if s.contains("PASS") { return mint }
  if s.contains("FAIL") { return red }
  if s.contains("openshell:") { return amber }
  if s.contains("colophon mcp:") { return sky }
  if s.hasPrefix("===") || s.hasPrefix("---") || s.hasPrefix("$ ") { return .white }
  return NSColor(calibratedWhite: 0.78, alpha: 1)
}
for tick in 0..<(4 * 600) {
  Thread.sleep(until: start.addingTimeInterval(Double(tick) / 4))
  let done = FileManager.default.fileExists(atPath: file + ".done")
  autoreleasepool {
    let text = (try? String(contentsOfFile: file, encoding: .utf8)) ?? ""
    let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
      .filter { !$0.contains("Its key:") && !$0.hasPrefix("\"demo-agent\"") && !$0.contains("Letting it in:") }
      .flatMap(wrap)
    let im = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: W, pixelsHigh: H, bitsPerSample: 8, samplesPerPixel: 4,
      hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: im)
    bg.setFill(); NSRect(x: 0, y: 0, width: W, height: H).fill()
    func draw(_ s: String, _ y: Int, _ c: NSColor, _ sz: CGFloat = size, _ weight: NSFont.Weight = .medium) {
      (s as NSString).draw(at: NSPoint(x: 34, y: y), withAttributes: [.foregroundColor: c,
        .font: NSFont.monospacedSystemFont(ofSize: sz, weight: weight)])
    }
    let phase = text.contains("=== control:") ? "CONTROL: owner widened the grant" :
      text.contains("=== protected:") ? "PROTECTED: grant = read testimony, write notes" : "SETUP"
    draw("OpenClaw  +  NVIDIA OpenShell  +  Colophon grant", H - 44, mint, 28, .bold)
    draw(String(format: "%@    %02d:%02d", phase, tick / 240, (tick / 4) % 60), H - 80, .white, 22)
    let rows = (H - 140) / step
    for (i, s) in lines.suffix(rows).enumerated() { draw(s, H - 124 - i * step, color(s)) }
    draw("live terminal output  /  synthetic library  /  staging home", 12, NSColor(calibratedWhite: 0.55, alpha: 1), 18)
    FileHandle.standardOutput.write(im.representation(using: .png, properties: [:])!)
  }
  if done { break }
}

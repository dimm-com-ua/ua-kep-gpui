// Draws the program icon. Run from this folder:
//   swift draw.swift icon.iconset && iconutil -c icns icon.iconset -o icon.icns && rm -r icon.iconset
import AppKit

func color(_ hex: UInt32) -> CGColor {
    let part = { (shift: UInt32) in CGFloat((hex >> shift) & 0xff) / 255 }
    return CGColor(srgbRed: part(16), green: part(8), blue: part(0), alpha: 1)
}

/// On a canvas of 1024 points with the origin at the bottom left.
func draw(_ c: CGContext, small: Bool) {
    let space = CGColorSpace(name: CGColorSpace.sRGB)!
    // The usual shape of macOS icons.
    let body = CGPath(
        roundedRect: CGRect(x: 100, y: 100, width: 824, height: 824), cornerWidth: 186, cornerHeight: 186, transform: nil)
    c.saveGState()
    c.addPath(body)
    c.clip()
    let blue = CGGradient(colorsSpace: space, colors: [color(0x3b82f6), color(0x1e3a8a)] as CFArray, locations: nil)!
    c.drawLinearGradient(blue, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])
    c.restoreGState()

    // A sheet with a folded corner.
    let (left, right, bottom, top, fold): (CGFloat, CGFloat, CGFloat, CGFloat, CGFloat) = (302, 690, 246, 790, 120)
    let sheet = CGMutablePath()
    sheet.move(to: CGPoint(x: (left + right) / 2, y: bottom))
    sheet.addArc(tangent1End: CGPoint(x: left, y: bottom), tangent2End: CGPoint(x: left, y: top), radius: 40)
    sheet.addArc(tangent1End: CGPoint(x: left, y: top), tangent2End: CGPoint(x: right, y: top), radius: 40)
    sheet.addLine(to: CGPoint(x: right - fold, y: top))
    sheet.addLine(to: CGPoint(x: right, y: top - fold))
    sheet.addArc(tangent1End: CGPoint(x: right, y: bottom), tangent2End: CGPoint(x: left, y: bottom), radius: 40)
    sheet.closeSubpath()
    c.saveGState()
    c.setShadow(offset: CGSize(width: 0, height: -14), blur: 36, color: CGColor(gray: 0, alpha: 0.3))
    c.addPath(sheet)
    c.setFillColor(color(0xffffff))
    c.fillPath()
    c.restoreGState()
    c.move(to: CGPoint(x: right - fold, y: top))
    c.addLine(to: CGPoint(x: right - fold, y: top - fold))
    c.addLine(to: CGPoint(x: right, y: top - fold))
    c.closePath()
    c.setFillColor(color(0xbfd3f5))
    c.fillPath()

    // Lines of text, fewer and thicker where they would blur.
    c.setLineCap(.round)
    c.setStrokeColor(color(0xa9bcdc))
    c.setLineWidth(small ? 48 : 30)
    let lines: [(CGFloat, CGFloat)] = small ? [(600, 590), (490, 500)] : [(650, 510), (574, 620), (498, 620), (422, 490)]
    for (y, end) in lines {
        c.move(to: CGPoint(x: 376, y: y))
        c.addLine(to: CGPoint(x: end, y: y))
    }
    c.strokePath()

    // The seal of a checked signature.
    let center = CGPoint(x: 676, y: 330)
    let radius: CGFloat = small ? 176 : 150
    let circle = { (r: CGFloat) in CGRect(x: center.x - r, y: center.y - r, width: r * 2, height: r * 2) }
    c.setFillColor(color(0x234aa5))
    c.fillEllipse(in: circle(radius + 24))
    c.setFillColor(color(0xfacc15))
    c.fillEllipse(in: circle(radius))
    c.setStrokeColor(color(0x1e3a8a))
    c.setLineWidth(small ? 58 : 42)
    c.setLineJoin(.round)
    let scale = radius / 150
    c.move(to: CGPoint(x: center.x - 66 * scale, y: center.y - 2 * scale))
    c.addLine(to: CGPoint(x: center.x - 18 * scale, y: center.y - 50 * scale))
    c.addLine(to: CGPoint(x: center.x + 68 * scale, y: center.y + 50 * scale))
    c.strokePath()
}

let folder = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
for points in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let size = points * scale
        let image = CGContext(
            data: nil, width: size, height: size, bitsPerComponent: 8, bytesPerRow: 0,
            space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
        image.scaleBy(x: CGFloat(size) / 1024, y: CGFloat(size) / 1024)
        draw(image, small: size <= 64)
        let png = NSBitmapImageRep(cgImage: image.makeImage()!).representation(using: .png, properties: [:])!
        try png.write(to: folder.appendingPathComponent("icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"))
    }
}

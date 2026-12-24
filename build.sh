#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="/Applications/ClaudeGuard.app"
CONTENTS="$APP_DIR/Contents"
MACOS="$CONTENTS/MacOS"
RES="$CONTENTS/Resources"

echo "[1/4] Preparing bundle structure..."
rm -rf "$APP_DIR"
mkdir -p "$MACOS" "$RES"

echo "[2/4] Compiling native arm64 Swift binary..."
swiftc -O \
  -framework Cocoa \
  -framework WebKit \
  "$ROOT/Sources/main.swift" "$ROOT/Sources/Monitor.swift" \
  -o "$MACOS/ClaudeGuard"

echo "[3/4] Copying HUD resources & generating sci-fi icon..."
cp "$ROOT/Resources/hud.html" "$RES/hud.html"
cp "$ROOT/Resources/probe.py" "$RES/probe.py"
cp "$ROOT/Resources/ip_check.py" "$RES/ip_check.py"
cp "$ROOT/Resources/cg_config.py" "$RES/cg_config.py"
cp "$ROOT/Resources/toolbox.py" "$RES/toolbox.py"
cp "$ROOT/Resources/env_audit.py" "$RES/env_audit.py"
cp "$ROOT/Resources/agent_bootstrap.py" "$RES/agent_bootstrap.py"
cp "$ROOT/templates/clash-verge-script.js" "$RES/clash-verge-script.js"
chmod +x "$RES/probe.py" "$RES/ip_check.py" "$RES/toolbox.py" "$RES/env_audit.py" "$RES/agent_bootstrap.py"

# Generate sleek sci-fi shield icon via Swift CoreGraphics + iconutil
ICONSET="$ROOT/AppIcon.iconset"
rm -rf "$ICONSET"
mkdir -p "$ICONSET"

swift - "$ICONSET" <<'SWIFT'
import Cocoa
let outDir = CommandLine.arguments[1]
let sizes: [(Int, String)] = [
    (16, "icon_16x16.png"), (32, "icon_16x16@2x.png"),
    (32, "icon_32x32.png"), (64, "icon_32x32@2x.png"),
    (128, "icon_128x128.png"), (256, "icon_128x128@2x.png"),
    (256, "icon_256x256.png"), (512, "icon_256x256@2x.png"),
    (512, "icon_512x512.png"), (1024, "icon_512x512@2x.png")
]
for (px, name) in sizes {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0
    )!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let rect = NSRect(x: 0, y: 0, width: px, height: px)
    let s = CGFloat(px)

    // Rounded warm obsidian tile (Claude Dark)
    let bgPath = NSBezierPath(roundedRect: rect.insetBy(dx: s*0.06, dy: s*0.06), xRadius: s*0.22, yRadius: s*0.22)
    let grad = NSGradient(colors: [
        NSColor(calibratedRed: 0.13, green: 0.11, blue: 0.10, alpha: 1.0),
        NSColor(calibratedRed: 0.07, green: 0.06, blue: 0.055, alpha: 1.0)
    ])!
    grad.draw(in: bgPath, angle: -90)

    // Warm terracotta outer border
    NSColor(calibratedRed: 0.87, green: 0.45, blue: 0.34, alpha: 0.72).setStroke()
    bgPath.lineWidth = max(1.0, s * 0.022)
    bgPath.stroke()

    // Subtle radar ring
    let ringRect = NSRect(x: s*0.18, y: s*0.18, width: s*0.64, height: s*0.64)
    let ring = NSBezierPath(ovalIn: ringRect)
    NSColor(calibratedRed: 0.87, green: 0.45, blue: 0.34, alpha: 0.25).setStroke()
    ring.lineWidth = max(1.0, s * 0.016)
    ring.stroke()

    // Claude terracotta shield
    let shield = NSBezierPath()
    shield.move(to: NSPoint(x: s*0.50, y: s*0.80))
    shield.line(to: NSPoint(x: s*0.75, y: s*0.68))
    shield.line(to: NSPoint(x: s*0.71, y: s*0.38))
    shield.line(to: NSPoint(x: s*0.50, y: s*0.20))
    shield.line(to: NSPoint(x: s*0.29, y: s*0.38))
    shield.line(to: NSPoint(x: s*0.25, y: s*0.68))
    shield.close()

    let sGrad = NSGradient(colors: [
        NSColor(calibratedRed: 0.93, green: 0.54, blue: 0.41, alpha: 0.95),
        NSColor(calibratedRed: 0.78, green: 0.38, blue: 0.26, alpha: 0.95)
    ])!
    sGrad.draw(in: shield, angle: -65)

    // Inner obsidian core
    let inner = NSBezierPath()
    inner.move(to: NSPoint(x: s*0.50, y: s*0.70))
    inner.line(to: NSPoint(x: s*0.65, y: s*0.61))
    inner.line(to: NSPoint(x: s*0.62, y: s*0.42))
    inner.line(to: NSPoint(x: s*0.50, y: s*0.30))
    inner.line(to: NSPoint(x: s*0.38, y: s*0.42))
    inner.line(to: NSPoint(x: s*0.35, y: s*0.61))
    inner.close()
    NSColor(calibratedRed: 0.09, green: 0.08, blue: 0.07, alpha: 0.94).setFill()
    inner.fill()

    // Claude 8-ray sparkle inside shield
    let cx = s * 0.50, cy = s * 0.51
    let rOuter = s * 0.145, rInner = s * 0.042
    let spark = NSBezierPath()
    for i in 0..<16 {
        let ang = CGFloat(i) * .pi / 8.0
        let r = (i % 2 == 0) ? rOuter : rInner
        let pt = NSPoint(x: cx + cos(ang) * r, y: cy + sin(ang) * r)
        if i == 0 { spark.move(to: pt) } else { spark.line(to: pt) }
    }
    spark.close()
    NSColor(calibratedRed: 0.97, green: 0.92, blue: 0.85, alpha: 1.0).setFill()
    spark.fill()

    NSGraphicsContext.restoreGraphicsState()
    let data = rep.representation(using: .png, properties: [:])!
    try! data.write(to: URL(fileURLWithPath: "\(outDir)/\(name)"))
}
SWIFT

iconutil -c icns "$ICONSET" -o "$RES/AppIcon.icns"
rm -rf "$ICONSET"

cat > "$CONTENTS/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>ClaudeGuard</string>
    <key>CFBundleIdentifier</key>
    <string>com.local.claudeguard</string>
    <key>CFBundleName</key>
    <string>ClaudeGuard</string>
    <key>CFBundleDisplayName</key>
    <string>Claude Guard</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

echo "[4/4] Ad-hoc signing ClaudeGuard.app..."
codesign --force --deep --sign - "$APP_DIR" >/dev/null 2>&1 || true

echo "DONE: $APP_DIR built successfully."

#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
VERSION_FILE="$ROOT/VERSION"
DEFAULT_VER="$(cat "$VERSION_FILE" 2>/dev/null | tr -d '[:space:]' || echo '1.0.0')"

VERSION="$DEFAULT_VER"
INSTALL_APP=false
SKIP_TESTS=false

for arg in "$@"; do
  case "$arg" in
    --install) INSTALL_APP=true ;;
    --skip-tests) SKIP_TESTS=true ;;
    --help|-h)
      echo "Usage: ./package.sh [version] [--install] [--skip-tests]"
      echo "Example: ./package.sh 1.0.0"
      exit 0
      ;;
    *)
      VERSION="${arg#v}"
      ;;
  esac
done

DIST="$ROOT/dist"
STAGE="$DIST/dmg-stage"
APP_DIR="$DIST/ClaudeGuard.app"
CONTENTS="$APP_DIR/Contents"
MACOS="$CONTENTS/MacOS"
RES="$CONTENTS/Resources"
SDK_PATH="$(xcrun --show-sdk-path)"

echo "=================================================="
echo "  ClaudeGuard One-Click Release Packager v$VERSION"
echo "=================================================="

if [ "$SKIP_TESTS" = false ]; then
  echo "[1/6] Running automated test & safety gates..."
  python3 -m unittest discover -s "$ROOT/Tests" -v
  swiftc "$ROOT/Sources/Monitor.swift" "$ROOT/Tests/MonitorTests.swift" -o /tmp/claudeguard-pkg-tests
  /tmp/claudeguard-pkg-tests
  rm -f /tmp/claudeguard-pkg-tests
  if command -v node >/dev/null 2>&1; then
    python3 - "$ROOT/Resources/hud.html" <<'PY'
import re, sys
html = open(sys.argv[1], encoding="utf-8").read()
scripts = re.findall(r"<script>([\s\S]*?)</script>", html)
open("/tmp/claudeguard-hud-check.js", "w", encoding="utf-8").write(scripts[-1])
PY
    node --check /tmp/claudeguard-hud-check.js
    rm -f /tmp/claudeguard-hud-check.js
    echo "  -> HUD JS syntax OK"
  fi
  if grep -rnE "shutil\.move|shutil\.rmtree|os\.unlink|os\.remove" "$ROOT/Resources" >/dev/null 2>&1; then
    echo "ERROR: Found destructive file deletion call inside Resources/!" >&2
    exit 1
  fi
  echo "  -> Zero-delete read-only audit OK"
else
  echo "[1/6] Skipping tests (--skip-tests)"
fi

echo "[2/6] Preparing dist/ and compiling Universal Binary (arm64 + x86_64)..."
rm -rf "$APP_DIR" "$STAGE"
mkdir -p "$MACOS" "$RES" "$DIST"

BIN_ARM64="$DIST/.ClaudeGuard-arm64"
BIN_X64="$DIST/.ClaudeGuard-x86_64"
rm -f "$BIN_ARM64" "$BIN_X64"

swiftc -O -sdk "$SDK_PATH" -target arm64-apple-macos13.0 \
  -framework Cocoa -framework WebKit \
  "$ROOT/Sources/main.swift" "$ROOT/Sources/Monitor.swift" \
  -o "$BIN_ARM64"

ARCH_TAG="arm64"
if swiftc -O -sdk "$SDK_PATH" -target x86_64-apple-macos13.0 \
  -framework Cocoa -framework WebKit \
  "$ROOT/Sources/main.swift" "$ROOT/Sources/Monitor.swift" \
  -o "$BIN_X64" 2>/dev/null; then
  lipo -create "$BIN_ARM64" "$BIN_X64" -output "$MACOS/ClaudeGuard"
  ARCH_TAG="universal"
else
  echo "  -> x86_64 cross-compile unavailable, falling back to arm64-only"
  cp "$BIN_ARM64" "$MACOS/ClaudeGuard"
fi
rm -f "$BIN_ARM64" "$BIN_X64"
file "$MACOS/ClaudeGuard"

echo "[3/6] Bundling resources, icon, and Info.plist..."
cp "$ROOT/Resources/hud.html" "$RES/hud.html"
cp "$ROOT/Resources/probe.py" "$RES/probe.py"
cp "$ROOT/Resources/ip_check.py" "$RES/ip_check.py"
cp "$ROOT/Resources/cg_config.py" "$RES/cg_config.py"
cp "$ROOT/Resources/toolbox.py" "$RES/toolbox.py"
cp "$ROOT/Resources/env_audit.py" "$RES/env_audit.py"
cp "$ROOT/Resources/agent_bootstrap.py" "$RES/agent_bootstrap.py"
cp "$ROOT/templates/clash-verge-script.js" "$RES/clash-verge-script.js"
chmod +x "$RES/probe.py" "$RES/ip_check.py" "$RES/toolbox.py" "$RES/env_audit.py" "$RES/agent_bootstrap.py"

ICONSET="$DIST/.AppIcon.iconset"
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

    let bgPath = NSBezierPath(roundedRect: rect.insetBy(dx: s*0.06, dy: s*0.06), xRadius: s*0.22, yRadius: s*0.22)
    let grad = NSGradient(colors: [
        NSColor(calibratedRed: 0.13, green: 0.11, blue: 0.10, alpha: 1.0),
        NSColor(calibratedRed: 0.07, green: 0.06, blue: 0.055, alpha: 1.0)
    ])!
    grad.draw(in: bgPath, angle: -90)

    NSColor(calibratedRed: 0.87, green: 0.45, blue: 0.34, alpha: 0.72).setStroke()
    bgPath.lineWidth = max(1.0, s * 0.022)
    bgPath.stroke()

    let ring = NSBezierPath(ovalIn: NSRect(x: s*0.18, y: s*0.18, width: s*0.64, height: s*0.64))
    NSColor(calibratedRed: 0.87, green: 0.45, blue: 0.34, alpha: 0.25).setStroke()
    ring.lineWidth = max(1.0, s * 0.016)
    ring.stroke()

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

cat > "$CONTENTS/Info.plist" <<PLIST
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
    <string>${VERSION}</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

echo "[4/6] Ad-hoc signing & verifying bundle..."
codesign --force --deep --sign - "$APP_DIR"
codesign --verify --deep --strict "$APP_DIR"

ZIP_NAME="ClaudeGuard-v${VERSION}-macos-${ARCH_TAG}.zip"
DMG_NAME="ClaudeGuard-v${VERSION}-macos-${ARCH_TAG}.dmg"
ZIP_PATH="$DIST/$ZIP_NAME"
DMG_PATH="$DIST/$DMG_NAME"
rm -f "$ZIP_PATH" "$DMG_PATH" "$DIST/SHA256SUMS.txt"

echo "[5/6] Packaging ZIP & drag-to-Applications DMG..."
ditto -c -k --sequesterRsrc --keepParent "$APP_DIR" "$ZIP_PATH"

mkdir -p "$STAGE"
cp -R "$APP_DIR" "$STAGE/ClaudeGuard.app"
ln -s /Applications "$STAGE/Applications"
cat > "$STAGE/首次打开说明.txt" <<'TXT'
ClaudeGuard 初次使用

1. 确认安装包来源，使用 macOS 13 或更高版本。检测脚本需要 /usr/bin/python3。
2. 如已安装旧版，请先退出并保留备份。将 ClaudeGuard.app 拖到右侧「应用程序」。
3. 打开应用，从屏幕右上角菜单栏进入，点「一键环境检测」。首次使用无需预先配置。
4. 先看顶部结论。发现本机记录时可直接保留。复制提示词不会执行清理。

应用会联网采样，IP 体检会向第三方服务查询目标地址。
若提示应用已损坏或包含恶意内容，请停止打开，重新核验文件和来源。
有关 macOS 安全提示，请参阅 https://support.apple.com/zh-cn/102445
TXT

hdiutil create -volname "ClaudeGuard v${VERSION}" \
  -srcfolder "$STAGE" -ov -format UDZO "$DMG_PATH" >/dev/null
rm -rf "$STAGE"

echo "[6/6] Computing SHA256SUMS.txt..."
(cd "$DIST" && shasum -a 256 "$DMG_NAME" "$ZIP_NAME" > SHA256SUMS.txt)

if [ "$INSTALL_APP" = true ]; then
  echo "Installing $APP_DIR -> /Applications/ClaudeGuard.app ..."
  pkill -x ClaudeGuard || true
  sleep 0.3
  rm -rf /Applications/ClaudeGuard.app
  cp -R "$APP_DIR" /Applications/ClaudeGuard.app
  open -a /Applications/ClaudeGuard.app
fi

echo ""
echo "=================================================="
echo "  DONE! Release artifacts ready in: $DIST"
echo "=================================================="
ls -lh "$DMG_PATH" "$ZIP_PATH" "$DIST/SHA256SUMS.txt"
cat "$DIST/SHA256SUMS.txt"

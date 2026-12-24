import Cocoa
import WebKit

final class HUDPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

final class AppDelegate: NSObject, NSApplicationDelegate, WKScriptMessageHandler, WKNavigationDelegate {
    private var statusItem: NSStatusItem!
    private var panel: HUDPanel!
    private var webView: WKWebView!
    private var clickOutsideMonitor: Any?

    private var isPinned: Bool = false
    private var isWebLoaded: Bool = false
    private var latestJSON: String?
    private var latestIPReportJSON: String?
    private var latestTelemetryDict: [String: Any]?
    private var schedule = ProbeSchedule()

    private let probeQueue = DispatchQueue(label: "com.local.claudeguard.probe", qos: .utility)
    private let ipQueue = DispatchQueue(label: "com.local.claudeguard.ip", qos: .utility)
    private let toolQueue = DispatchQueue(label: "com.local.claudeguard.tool", qos: .userInitiated)
    private lazy var monitor = Monitor()
    private var probeRunning = false
    private var runningFull = false
    private var queuedFull = false
    private var lastNetworkLabel: String?
    private var lastConfirmedOverall: String = "secure"
    private var lastAlertNotifyEpoch: TimeInterval = 0
    private var lastAlertNotifyTitle: String = ""
    private var lastAutoIPCheckEpoch: TimeInterval = 0
    private var lastAutoIPCheckedAddr: String = ""
    private var ipCheckRunning: Bool = false
    private var tickTimer: Timer?

    private var resourceDir: URL {
        Bundle.main.resourceURL ?? URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
            .appendingPathComponent("Resources")
    }

    private var appSupportDir: String {
        NSHomeDirectory() + "/Library/Application Support/ClaudeGuard"
    }

    private var eventsLogPath: String {
        appSupportDir + "/events.log"
    }

    private var launchAgentPath: String {
        NSHomeDirectory() + "/Library/LaunchAgents/com.local.claudeguard.plist"
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        setupStatusItem()
        setupPanel()
        setupTimer()
        appendEventLog("INFO: ClaudeGuard started")
        runProbe(full: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { [weak self] in
            self?.maybeAutoIPCheck(currentExitIP: nil, force: true)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { [weak self] in
            self?.showPanel()
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showPanel()
        return true
    }

    private func setupStatusItem() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            button.action = #selector(statusItemClicked(_:))
            button.target = self
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
            updateStatusBarTitle(text: "CLAUDE · ...", color: .systemCyan, symbolName: "shield.lefthalf.filled")
        }
    }

    private func updateStatusBarTitle(text: String, color: NSColor, symbolName: String) {
        guard let button = statusItem.button else { return }
        if let img = NSImage(systemSymbolName: symbolName, accessibilityDescription: "Claude Guard") {
            let cfg = NSImage.SymbolConfiguration(pointSize: 12.5, weight: .semibold)
                .applying(NSImage.SymbolConfiguration(paletteColors: [color]))
            button.image = img.withSymbolConfiguration(cfg)
            button.imagePosition = .imageLeading
        }
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.monospacedSystemFont(ofSize: 11.5, weight: .semibold),
            .foregroundColor: NSColor.labelColor
        ]
        button.attributedTitle = NSAttributedString(string: " " + text, attributes: attrs)
    }

    private func setupPanel() {
        let width: CGFloat = 360
        let height: CGFloat = 524

        panel = HUDPanel(
            contentRect: NSRect(x: 0, y: 0, width: width, height: height),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.level = .statusBar
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
        panel.isMovableByWindowBackground = false

        let contentController = WKUserContentController()
        contentController.add(self, name: "guard")

        let config = WKWebViewConfiguration()
        config.userContentController = contentController

        webView = WKWebView(frame: NSRect(x: 0, y: 0, width: width, height: height), configuration: config)
        webView.navigationDelegate = self
        webView.setValue(false, forKey: "drawsBackground")
        webView.wantsLayer = true
        webView.layer?.backgroundColor = NSColor.clear.cgColor
        webView.autoresizingMask = [.width, .height]

        panel.contentView = webView

        let htmlURL = resourceDir.appendingPathComponent("hud.html")
        webView.loadFileURL(htmlURL, allowingReadAccessTo: resourceDir)
    }

    private func setupTimer() {
        tickTimer = Timer.scheduledTimer(withTimeInterval: 10.0, repeats: true) { [weak self] _ in
            guard let self = self else { return }
            let now = Date().timeIntervalSince1970
            guard self.schedule.due(now, visible: self.panel.isVisible) else { return }
            self.runProbe(full: self.schedule.fullDue(now))
        }
        tickTimer?.tolerance = 0.4
        RunLoop.main.add(tickTimer!, forMode: .common)
    }

    @objc private func statusItemClicked(_ sender: Any?) {
        if panel.isVisible {
            hidePanel()
        } else {
            showPanel()
        }
    }

    private func showPanel() {
        if !isPinned, let button = statusItem.button, let btnWin = button.window {
            let btnFrame = btnWin.convertToScreen(button.convert(button.bounds, to: nil))
            let screenFrame = btnWin.screen?.visibleFrame ?? NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
            var x = btnFrame.midX - panel.frame.width / 2
            x = max(screenFrame.minX + 10, min(x, screenFrame.maxX - panel.frame.width - 10))
            let y = max(screenFrame.minY + 10, btnFrame.minY - panel.frame.height - 6)
            panel.setFrameOrigin(NSPoint(x: x, y: y))
        } else if panel.frame.origin == .zero {
            if let screenFrame = NSScreen.main?.visibleFrame {
                let x = screenFrame.maxX - panel.frame.width - 18
                let y = screenFrame.maxY - panel.frame.height - 14
                panel.setFrameOrigin(NSPoint(x: x, y: y))
            }
        }

        panel.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        installClickOutsideMonitor()

        if isWebLoaded, let json = latestJSON { pushJSONToWeb(json) }
        let now = Date().timeIntervalSince1970
        if schedule.fullDue(now) || now - schedule.lastStart >= 9 {
            runProbe(full: schedule.fullDue(now))
        }
    }

    private func hidePanel() {
        panel.orderOut(nil)
        removeClickOutsideMonitor()
    }

    private func installClickOutsideMonitor() {
        removeClickOutsideMonitor()
        guard !isPinned else { return }
        clickOutsideMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            guard let self = self, !self.isPinned, self.panel.isVisible else { return }
            let mouseLoc = NSEvent.mouseLocation
            if !self.panel.frame.contains(mouseLoc) {
                self.hidePanel()
            }
        }
    }

    private func removeClickOutsideMonitor() {
        if let m = clickOutsideMonitor {
            NSEvent.removeMonitor(m)
            clickOutsideMonitor = nil
        }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        isWebLoaded = true
        let savedTheme = UserDefaults.standard.string(forKey: "claudeGuardTheme") ?? "claude-dark"
        webView.evaluateJavaScript("window.applyTheme && window.applyTheme('\(savedTheme)');", completionHandler: nil)
        if let json = latestJSON { pushJSONToWeb(json) }
        if let ipJson = latestIPReportJSON { pushIPReportToWeb(ipJson) }
        runToolbox(command: "get-config", arg: "{}") { [weak self] raw in
            self?.evalJS("window.onConfigLoaded && window.onConfigLoaded(\(raw));")
        }
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let dict = message.body as? [String: Any],
              let action = dict["action"] as? String else { return }

        switch action {
        case "refresh":
            runProbe(full: true)
        case "checkIP":
            let target = (dict["target"] as? String) ?? ""
            runIPCheck(arg: target)
        case "openClash":
            openProxyApp()
            if !isPinned { hidePanel() }
        case "openLog":
            ensureEventsLogExists()
            runDetached(["/usr/bin/open", "-a", "Console", eventsLogPath])
        case "togglePin":
            let pinned = (dict["pinned"] as? Bool) ?? !isPinned
            isPinned = pinned
            panel.level = isPinned ? .floating : .statusBar
            if isPinned { removeClickOutsideMonitor() } else { installClickOutsideMonitor() }
        case "startDrag":
            if let event = NSApp.currentEvent { panel.performDrag(with: event) }
        case "setTheme":
            if let theme = dict["theme"] as? String {
                UserDefaults.standard.set(theme, forKey: "claudeGuardTheme")
            }
        case "toggleAutoStart":
            toggleAutoStart()
            runProbe(full: false)
        case "getConfig":
            runToolbox(command: "get-config", arg: "{}") { [weak self] raw in
                self?.evalJS("window.onConfigLoaded && window.onConfigLoaded(\(raw));")
            }
        case "saveConfig":
            if let payload = dict["config"] as? [String: Any],
               let data = try? JSONSerialization.data(withJSONObject: payload),
               let str = String(data: data, encoding: .utf8) {
                runToolbox(command: "set-config", arg: str) { [weak self] raw in
                    self?.evalJS("window.onConfigLoaded && window.onConfigLoaded(\(raw));")
                    self?.pushToast(ok: true, text: "配置已保存，正在重新校验...")
                    self?.runProbe(full: true)
                }
            }
        case "lockCurrentIP":
            pushToast(ok: true, text: "正在探测并锁定当前出口 IP...")
            runToolbox(command: "lock-current-ip", arg: "{}") { [weak self] raw in
                self?.evalJS("window.onConfigLoaded && window.onConfigLoaded(\(raw));")
                if let d = raw.data(using: .utf8),
                   let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
                   obj["ok"] as? Bool == true,
                   let ip = obj["ip"] as? String {
                    self?.appendEventLog("OK: Locked expected Claude exit IP to \(ip)")
                    self?.pushToast(ok: true, text: "已锁定出口 \(ip)")
                    self?.runProbe(full: true)
                } else {
                    self?.pushToast(ok: false, text: "锁定失败，请确认代理已连接")
                }
            }
        case "fixIPv6":
            fixSystemIPv6()
        case "fixTimezone":
            let tz = (dict["timezone"] as? String) ?? ""
            fixSystemTimezone(requested: tz)
        case "generateClashScript":
            if let payload = dict["params"] as? [String: Any],
               let data = try? JSONSerialization.data(withJSONObject: payload),
               let str = String(data: data, encoding: .utf8) {
                runToolbox(command: "generate-clash-script", arg: str) { [weak self] raw in
                    if let d = raw.data(using: .utf8),
                       let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
                       obj["ok"] as? Bool == true,
                       let script = obj["script"] as? String {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(script, forType: .string)
                        self?.pushToast(ok: true, text: "防漏脚本已复制到剪贴板，粘贴进 Clash Verge 即可")
                    } else if let d = raw.data(using: .utf8),
                              let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
                              let err = obj["error"] as? String {
                        self?.pushToast(ok: false, text: err)
                    } else {
                        self?.pushToast(ok: false, text: "脚本生成失败")
                    }
                }
            }
        case "copySanitizedReport":
            copySanitizedReport()
        case "copyText":
            if let text = dict["text"] as? String, !text.isEmpty {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
                let msg = (dict["toast"] as? String) ?? "已复制到剪贴板"
                pushToast(ok: true, text: msg)
            }
        case "openBrowserLeaks":
            let page = (dict["page"] as? String) == "webrtc" ? "webrtc" : "dns"
            let url = "https://browserleaks.com/\(page)"
            if FileManager.default.fileExists(atPath: "/Applications/Brave Browser.app") {
                runDetached(["/usr/bin/open", "-a", "Brave Browser", url])
            } else {
                runDetached(["/usr/bin/open", url])
            }
        case "scanEnvAudit":
            runEnvAudit(command: "scan", arg: "{}") { [weak self] raw in
                self?.evalJS("window.onEnvAuditResult && window.onEnvAuditResult(\(raw));")
            }
        case "copyCleanupPrompt":
            let review = dict["review"] as? String ?? "inspect"
            let counts = dict["counts"] as? [String: Int] ?? [:]
            let generic = (dict["generic"] as? Bool) ?? false
            let previewOnly = (dict["previewOnly"] as? Bool) ?? false
            let payload: [String: Any] = ["review": review, "counts": counts, "generic": generic]
            if let data = try? JSONSerialization.data(withJSONObject: payload),
               let argStr = String(data: data, encoding: .utf8) {
                runEnvAudit(command: "build-prompt", arg: argStr) { [weak self] raw in
                    if let d = raw.data(using: .utf8),
                       let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
                       obj["ok"] as? Bool == true,
                       let prompt = obj["prompt"] as? String {
                        if !previewOnly {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(prompt, forType: .string)
                            self?.pushToast(
                                ok: true,
                                text: generic ? "已复制通用提示词，不含本机摘要" : "提示词已复制，未执行任何操作"
                            )
                        }
                        self?.evalJS("window.onCleanupPromptReady && window.onCleanupPromptReady(\(raw), \(previewOnly ? "true" : "false"));")
                    } else {
                        self?.pushToast(ok: false, text: "提示词生成失败，请重试")
                    }
                }
            }
        case "quit":
            NSApp.terminate(nil)
        default:
            break
        }
    }

    private func openProxyApp() {
        let candidates = ["Clash Verge", "Mihomo Party", "Clash Party", "Surge"]
        for appName in candidates {
            let path = "/Applications/\(appName).app"
            if FileManager.default.fileExists(atPath: path) {
                runDetached(["/usr/bin/open", "-a", appName])
                return
            }
        }
        runDetached(["/usr/bin/open", "-a", "Clash Verge"])
    }

    private func fixSystemIPv6() {
        let svc = (latestTelemetryDict?["service_name"] as? String) ?? "Wi-Fi"
        let safeSvc = svc.replacingOccurrences(of: "\"", with: "")
            .replacingOccurrences(of: "\\", with: "")
            .replacingOccurrences(of: "`", with: "")
            .replacingOccurrences(of: "$", with: "")
        let cmd = "/usr/sbin/networksetup -setv6linklocal \"\(safeSvc)\""
        runAdminCommand(cmd, successMsg: "已将 \(safeSvc) IPv6 锁为仅本地链接")
    }

    private func fixSystemTimezone(requested: String) {
        var tz = requested.trimmingCharacters(in: .whitespacesAndNewlines)
        if tz.isEmpty {
            if let exp = latestTelemetryDict?["expected_timezone"] as? String, !exp.isEmpty {
                tz = exp
            } else if let net = latestTelemetryDict?["network"] as? [String: Any],
                      let tun = net["tun"] as? [String: Any],
                      let loc = tun["loc"] as? String {
                let map: [String: String] = [
                    "TW": "Asia/Taipei", "JP": "Asia/Tokyo", "SG": "Asia/Singapore",
                    "KR": "Asia/Seoul", "GB": "Europe/London", "DE": "Europe/Berlin",
                    "FR": "Europe/Paris", "US": "America/Los_Angeles", "CA": "America/Toronto",
                    "AU": "Australia/Sydney"
                ]
                tz = map[loc.uppercased()] ?? "Asia/Taipei"
            } else {
                tz = "Asia/Taipei"
            }
        }
        // Validate strict IANA timezone characters
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/_+-")
        guard !tz.isEmpty, tz.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            pushToast(ok: false, text: "无效时区格式")
            return
        }
        let cmd = "/usr/bin/defaults write /Library/Preferences/com.apple.timezone.auto Active -bool false && /usr/sbin/systemsetup -settimezone \(tz)"
        runAdminCommand(cmd, successMsg: "已关闭自动时区并锁定为 \(tz)")
    }

    private func runAdminCommand(_ shellCmd: String, successMsg: String) {
        let escaped = shellCmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(escaped)\" with administrator privileges"
        toolQueue.async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            proc.arguments = ["-e", script]
            let errPipe = Pipe()
            proc.standardError = errPipe
            proc.standardOutput = FileHandle.nullDevice
            do {
                try proc.run()
                proc.waitUntilExit()
                DispatchQueue.main.async {
                    if proc.terminationStatus == 0 {
                        self?.appendEventLog("OK: \(successMsg)")
                        self?.pushToast(ok: true, text: successMsg)
                        self?.runProbe(full: true)
                    } else {
                        self?.pushToast(ok: false, text: "已取消授权或执行失败")
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    self?.pushToast(ok: false, text: "无法拉起系统授权")
                }
            }
        }
    }

    private func copySanitizedReport() {
        var bundle: [String: Any] = [:]
        if let tel = latestTelemetryDict { bundle["telemetry"] = tel }
        if let ipStr = latestIPReportJSON,
           let d = ipStr.data(using: .utf8),
           let ipObj = try? JSONSerialization.jsonObject(with: d) {
            bundle["ip_report"] = ipObj
        }
        guard let data = try? JSONSerialization.data(withJSONObject: bundle),
              let rawArg = String(data: data, encoding: .utf8) else {
            pushToast(ok: false, text: "暂无可导出的体检数据")
            return
        }
        runToolbox(command: "sanitize-report", arg: rawArg) { [weak self] raw in
            if let d = raw.data(using: .utf8),
               let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any],
               obj["ok"] as? Bool == true,
               let md = obj["markdown"] as? String {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(md, forType: .string)
                self?.pushToast(ok: true, text: "脱敏体检报告已复制（已打码公网 IP）")
            } else {
                self?.pushToast(ok: false, text: "导出报告失败")
            }
        }
    }

    private func runEnvAudit(command: String, arg: String, completion: @escaping (String) -> Void) {
        toolQueue.async { [weak self] in
            guard let self = self else { return }
            let scriptURL = self.resourceDir.appendingPathComponent("env_audit.py")
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
            proc.arguments = [scriptURL.path, command, arg]
            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = FileHandle.nullDevice
            var outStr = #"{"ok":false,"error":"只读扫描模块执行失败"}"#
            do {
                try proc.run()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                proc.waitUntilExit()
                if proc.terminationStatus == 0,
                   let s = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !s.isEmpty {
                    outStr = s
                }
            } catch {}
            let finalStr = outStr
            DispatchQueue.main.async { completion(finalStr) }
        }
    }

    private func runToolbox(command: String, arg: String, completion: @escaping (String) -> Void) {
        toolQueue.async { [weak self] in
            guard let self = self else { return }
            let scriptURL = self.resourceDir.appendingPathComponent("toolbox.py")
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
            proc.arguments = [scriptURL.path, command, arg]
            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = FileHandle.nullDevice
            var outStr = #"{"ok":false,"error":"工具执行失败"}"#
            do {
                try proc.run()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                proc.waitUntilExit()
                if proc.terminationStatus == 0,
                   let s = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !s.isEmpty {
                    outStr = s
                }
            } catch {}
            let finalStr = outStr
            DispatchQueue.main.async { completion(finalStr) }
        }
    }

    private func handleBuiltInNotifications(result: [String: Any]) {
        let enabled = (result["notifications_enabled"] as? Bool) ?? true
        let overall = (result["overall"] as? String) ?? "secure"
        let headline = (result["headline"] as? String) ?? ""
        let now = Date().timeIntervalSince1970

        if overall == "alert" {
            let shouldNotify = (lastConfirmedOverall != "alert")
                || (headline != lastAlertNotifyTitle)
                || (now - lastAlertNotifyEpoch >= 600)
            if shouldNotify {
                appendEventLog("ALERT: \(headline)")
                if enabled {
                    sendSystemNotification(title: "⚠️ ClaudeGuard 告警", body: headline, sound: "Basso")
                }
                lastAlertNotifyEpoch = now
                lastAlertNotifyTitle = headline
            }
        } else if overall == "secure" && lastConfirmedOverall == "alert" {
            appendEventLog("RECOVERED: \(headline)")
            if enabled {
                sendSystemNotification(title: "✅ ClaudeGuard 已恢复", body: "防线与出口已恢复正常", sound: "Glass")
            }
        }
        if overall != "pending" {
            lastConfirmedOverall = overall
        }
    }

    private func sendSystemNotification(title: String, body: String, sound: String) {
        runDetached([
            "/usr/bin/osascript",
            "-e", "on run argv",
            "-e", "display notification (item 2 of argv) with title (item 1 of argv) sound name (item 3 of argv)",
            "-e", "end run",
            "--", title, body, sound
        ])
    }

    private func ensureEventsLogExists() {
        let fm = FileManager.default
        try? fm.createDirectory(atPath: appSupportDir, withIntermediateDirectories: true)
        if !fm.fileExists(atPath: eventsLogPath) {
            fm.createFile(atPath: eventsLogPath, contents: nil)
        }
    }

    private func appendEventLog(_ message: String) {
        ensureEventsLogExists()
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd HH:mm:ss"
        let line = "[\(df.string(from: Date()))] \(message)\n"
        if let data = line.data(using: .utf8),
           let fh = FileHandle(forWritingAtPath: eventsLogPath) {
            fh.seekToEndOfFile()
            fh.write(data)
            try? fh.close()
        }
    }

    private func pushToast(ok: Bool, text: String) {
        let obj: [String: Any] = ["ok": ok, "text": text]
        if let data = try? JSONSerialization.data(withJSONObject: obj),
           let json = String(data: data, encoding: .utf8) {
            evalJS("window.onToolToast && window.onToolToast(\(json));")
        }
    }

    private func evalJS(_ js: String) {
        guard isWebLoaded else { return }
        webView.evaluateJavaScript(js, completionHandler: nil)
    }

    private func runDetached(_ args: [String]) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: args[0])
        p.arguments = Array(args.dropFirst())
        try? p.run()
    }

    private func toggleAutoStart() {
        let fm = FileManager.default
        if fm.fileExists(atPath: launchAgentPath) {
            runDetached(["/bin/launchctl", "bootout", "gui/\(getuid())/com.local.claudeguard"])
            try? fm.removeItem(atPath: launchAgentPath)
        } else {
            let appBin = Bundle.main.executablePath ?? "/Applications/ClaudeGuard.app/Contents/MacOS/ClaudeGuard"
            let plist = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0">
            <dict>
                <key>Label</key>
                <string>com.local.claudeguard</string>
                <key>ProgramArguments</key>
                <array>
                    <string>\(appBin)</string>
                </array>
                <key>RunAtLoad</key>
                <true/>
                <key>KeepAlive</key>
                <false/>
            </dict>
            </plist>
            """
            try? fm.createDirectory(atPath: (launchAgentPath as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            try? plist.write(toFile: launchAgentPath, atomically: true, encoding: .utf8)
        }
    }

    private func runProbe(full: Bool) {
        if probeRunning {
            if full && !runningFull { queuedFull = true }
            return
        }
        schedule.lastStart = Date().timeIntervalSince1970
        probeRunning = true
        runningFull = full
        probeQueue.async { [weak self] in
            guard let self = self else { return }
            defer {
                DispatchQueue.main.async {
                    self.probeRunning = false
                    if self.queuedFull {
                        self.queuedFull = false
                        self.runProbe(full: true)
                    }
                }
            }
            let scriptURL = self.resourceDir.appendingPathComponent("probe.py")
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
            proc.arguments = [scriptURL.path, full ? "--full" : "--light"]

            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = FileHandle.nullDevice

            do {
                try proc.run()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                proc.waitUntilExit()
                guard proc.terminationStatus == 0,
                      let values = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                      values["shields"] is [[String: Any]] else { return }
                let now = Date().timeIntervalSince1970
                let result = self.monitor.process(values, now: Int(now))
                let processed = try JSONSerialization.data(withJSONObject: result)
                guard let raw = String(data: processed, encoding: .utf8) else { return }
                DispatchQueue.main.async {
                    if full { self.schedule.lastFull = now }
                    self.schedule.pending = result["pendingCheck"] as? Bool ?? false
                    self.schedule.retryNetwork = result["retryNetwork"] as? Bool ?? false
                    self.latestJSON = raw
                    self.latestTelemetryDict = result
                    self.handleBuiltInNotifications(result: result)
                    self.applyStatusBar(from: processed)
                    if let net = result["network"] as? [String: Any],
                       let tun = net["tun"] as? [String: Any],
                       let exitIP = tun["ip"] as? String, !exitIP.isEmpty {
                        self.maybeAutoIPCheck(currentExitIP: exitIP, force: false)
                    }
                    if self.isWebLoaded && self.panel.isVisible {
                        self.pushJSONToWeb(raw)
                    }
                }
            } catch {
                // Keep previous state on transient error
            }
        }
    }

    private func pushJSONToWeb(_ json: String) {
        evalJS("window.updateTelemetry && window.updateTelemetry(\(json));")
    }

    private func pushIPReportToWeb(_ json: String, current: Bool = true) {
        evalJS("window.updateIPReport && window.updateIPReport(\(json), \(current));")
    }

    private func maybeAutoIPCheck(currentExitIP: String?, force: Bool) {
        let now = Date().timeIntervalSince1970
        let ipChanged = (currentExitIP != nil && !currentExitIP!.isEmpty && currentExitIP != lastAutoIPCheckedAddr)
        let stale = (now - lastAutoIPCheckEpoch) >= 900.0 // refresh every 15 minutes in background
        if !force && !ipChanged && !stale { return }
        if ipCheckRunning { return }
        lastAutoIPCheckEpoch = now
        if let ip = currentExitIP, !ip.isEmpty { lastAutoIPCheckedAddr = ip }
        runIPCheck(arg: "")
    }

    private func runIPCheck(arg: String) {
        ipCheckRunning = true
        ipQueue.async { [weak self] in
            guard let self = self else { return }
            defer { DispatchQueue.main.async { self.ipCheckRunning = false } }
            let scriptURL = self.resourceDir.appendingPathComponent("ip_check.py")
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
            proc.arguments = arg.isEmpty ? [scriptURL.path] : [scriptURL.path, arg]

            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = FileHandle.nullDevice

            var response = #"{"ok":false,"error":"体检进程未返回有效报告，请重试"}"#
            do {
                try proc.run()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                proc.waitUntilExit()
                if proc.terminationStatus == 0,
                   let report = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                   report["ok"] is Bool, let raw = String(data: data, encoding: .utf8) {
                    response = raw
                    if arg.isEmpty, let checkedIP = report["ip"] as? String {
                        DispatchQueue.main.async {
                            self.lastAutoIPCheckedAddr = checkedIP
                            self.lastAutoIPCheckEpoch = Date().timeIntervalSince1970
                        }
                    }
                }
            } catch {
                response = #"{"ok":false,"error":"无法执行 IP 体检，请检查本机运行环境"}"#
            }
            let raw = response
            DispatchQueue.main.async {
                if arg.isEmpty { self.latestIPReportJSON = raw }
                if self.isWebLoaded { self.pushIPReportToWeb(raw, current: arg.isEmpty) }
            }
        }
    }

    private func applyStatusBar(from data: Data) {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
        let overall = obj["overall"] as? String ?? "secure"
        let expectedIP = obj["expected_ip"] as? String ?? ""
        let lastOctet = expectedIP.split(separator: ".").last.map(String.init) ?? "--"

        var label = expectedIP.isEmpty ? "GUARD" : "IP·\(lastOctet)"
        if let net = obj["network"] as? [String: Any],
           let tun = net["tun"] as? [String: Any] {
            let loc = tun["loc"] as? String ?? "??"
            if let ip = tun["ip"] as? String, let oct = ip.split(separator: ".").last {
                if let rtt = tun["rtt_ms"] as? Int, tun["ok"] as? Bool == true {
                    label = "\(loc)·\(oct) \(rtt)ms"
                } else {
                    label = "\(loc)·\(oct)"
                }
            } else {
                label = "离线!"
            }
            lastNetworkLabel = label
        } else if let cached = lastNetworkLabel {
            label = cached
        }

        statusItem.button?.toolTip = obj["headline"] as? String
        switch overall {
        case "pending":
            updateStatusBarTitle(text: "复查中", color: NSColor.secondaryLabelColor, symbolName: "clock")
        case "secure":
            updateStatusBarTitle(text: label, color: NSColor(calibratedRed: 0.87, green: 0.45, blue: 0.34, alpha: 1.0), symbolName: "sparkles")
        case "warn":
            updateStatusBarTitle(text: "\(label) !", color: NSColor.systemOrange, symbolName: "exclamationmark.shield.fill")
        default:
            updateStatusBarTitle(text: "网络告警", color: NSColor.systemRed, symbolName: "xmark.shield.fill")
        }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()

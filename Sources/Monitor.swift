import Foundation

// Only touched on the serial probe queue. Each check has an independent clock.
final class Monitor {
    typealias Payload = [String: Any]
    private struct Check {
        var name: String
        var confirmed = "ok"
        var pending: String?
        var since = 0

        mutating func observe(_ value: String, now: Int, gap: Int) {
            if value == confirmed {
                pending = nil
            } else if pending != value || now < since || now - since > gap {
                pending = value
                since = now
            } else if now - since >= 5 {
                confirmed = value
                pending = nil
            }
        }
    }
    private var advisoryCache: [Payload] = []
    private var networkCache: Payload?
    private var checks = [String: Check]()
    private let file: URL
    // Each point is [Unix seconds, elapsed milliseconds]. -1 means failed request.
    private var samples: [String: [[Int]]] = [:]
    private var storageWarning = false
    private let routes = ["tun", "proxy7890", "daily"]
    private let networkChecks = ["tun.down", "tun.changed", "proxy7890.down", "proxy7890.changed"]

    init(file: URL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/ClaudeGuard/trend-v1.json")) {
        self.file = file
        if let data = try? Data(contentsOf: file),
           let previous = try? JSONDecoder().decode([String: [[Int]]].self, from: data) {
            for key in routes {
                samples[key] = previous[key]?.filter { $0.count == 2 && $0[1] >= -1 }
            }
        }
    }

    private func observe(_ id: String, _ name: String, _ value: String, _ now: Int) {
        var check = checks[id] ?? Check(name: name)
        check.name = name
        check.observe(value, now: now, gap: networkChecks.contains(id) ? 420 : 45)
        checks[id] = check
    }

    private func save() {
        do {
            try FileManager.default.createDirectory(at: file.deletingLastPathComponent(),
                withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try JSONEncoder().encode(samples).write(to: file, options: .atomic)
            storageWarning = false
        } catch {
            storageWarning = true
        }
    }

    func process(_ raw: Payload, now: Int) -> Payload {
        var out = raw
        let shields = raw["shields"] as? [Payload] ?? []
        let advisory = shields.filter { $0["advisory"] as? Bool == true }
        if !advisory.isEmpty {
            advisoryCache = advisory
        } else if !advisoryCache.isEmpty {
            out["shields"] = shields + advisoryCache
        }
        for item in shields where item["advisory"] as? Bool != true {
            guard let id = item["id"] as? String, let name = item["name"] as? String,
                  let level = item["level"] as? String, ["ok","warn","alert"].contains(level) else { continue }
            observe(id, name, level, now)
        }
        if let chain = raw["chain"] as? Payload, let ok = chain["landing_ok"] as? Bool {
            observe("landing", "落地分组", ok ? "ok" : "alert", now)
        }
        let network = raw["network"] as? Payload
        // Carry the last snapshot to a reopened panel. Never score or record it as new.
        if let network = network { networkCache = network }
        else if let cached = networkCache { out["cachedNetwork"] = cached }
        var changed = false
        for key in routes {
            var series = samples[key] ?? []
            let priorCount = series.count
            series.removeAll { $0[0] <= now - 86400 || $0[0] > now }
            if series.count != priorCount { changed = true }
            if let path = network?[key] as? Payload, let ok = path["ok"] as? Bool {
                if key != "daily" {
                    let name = key == "tun" ? "TUN" : "7890"
                    observe(key + ".down", name + " 出口不可达", ok ? "ok" : "alert", now)
                    // An unreachable address cannot establish that a previous mismatch has cleared.
                    if ok, let matched = path["matched"] as? Bool {
                        observe(key + ".changed", name + " 出口变化", matched ? "ok" : "alert", now)
                    } else {
                        // Missing comparison breaks a pending streak without clearing confirmed alerts.
                        checks[key + ".changed"]?.pending = nil
                    }
                }
                if let ms = path["rtt_ms"] as? Int, ms >= 0, ok {
                    series.append([now, ms])
                    changed = true
                } else if !ok {
                    series.append([now, -1])
                    changed = true
                }
            }
            samples[key] = series
        }
        if changed { save() }
        out["history"] = samples
        out["historyWarning"] = storageWarning
        out["epoch"] = now
        out["retryNetwork"] = networkChecks.contains { checks[$0]?.pending != nil }
        let ordered = (networkChecks + ["landing"] + checks.keys.sorted().filter {
            !networkChecks.contains($0) && $0 != "landing"
        }).compactMap { checks[$0] }
        let active = ordered.filter { $0.confirmed != "ok" }
        let pending = ordered.filter { $0.pending != nil }
        out["pendingCheck"] = !pending.isEmpty
        let issue = active.first { $0.confirmed == "alert" } ?? active.first
        out["overall"] = issue?.confirmed ?? (pending.isEmpty ? "secure" : "pending")
        if let issue = issue {
            out["headline"] = (issue.pending == "ok" ? "恢复待确认 · " : "已确认 · ") + issue.name
        } else if let first = pending.first {
            out["headline"] = "复查中 · " + first.name
        } else {
            out["headline"] = "网络检查通过"
        }
        out["confirmation"] = (active + pending.filter { $0.confirmed == "ok" }).map {
            let status = $0.pending == "ok" ? "恢复复查 1/2" :
                ($0.pending != nil ? "异常复查 1/2" : "已确认 2/2")
            return $0.name + " · " + status
        }
        // Show the current checklist result; only confirmed alerts cap the score.
        if let total = raw["total"] as? Int, total > 0, let passed = raw["passed"] as? Int {
            let score = Int((100.0 * Double(passed) / Double(total)).rounded())
            out["score"] = issue?.confirmed == "alert" ? min(score, 45) : score
        }
        return out
    }
}

/// The shared 10-second timer can skip two ticks when the panel is closed.
struct ProbeSchedule {
    var lastStart: TimeInterval = 0
    var lastFull: TimeInterval = 0
    var pending = false
    var retryNetwork = false

    func fullDue(_ now: TimeInterval) -> Bool {
        lastFull == 0 || now < lastFull || now - lastFull >= (retryNetwork ? 5 : 300)
    }

    func due(_ now: TimeInterval, visible: Bool) -> Bool {
        visible || pending || fullDue(now) || now < lastStart || now - lastStart >= 29
    }
}

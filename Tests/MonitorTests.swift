// swiftc Sources/Monitor.swift Tests/MonitorTests.swift -o /tmp/guard-tests && /tmp/guard-tests
import Foundation

@main struct MonitorTests {
    static func main() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let url = dir.appendingPathComponent("history.json")
        defer { try? FileManager.default.removeItem(at: dir) }
        var monitor = Monitor(file: url)
        func payload(_ state: String, id: String = "test", hint: Bool = false) -> Monitor.Payload {
            ["shields": [["id":id,"name":id,"level":state,"advisory":hint]],"total":8,"passed":8]
        }
        func net(_ ok: Bool, matched: Bool = true) -> Monitor.Payload {
            ["network":["tun":["ok":ok,"matched":matched,"ip":"192.0.2.20","rtt_ms":23],
                "proxy7890":["ok":true,"matched":true,"rtt_ms":34],
                "daily":["ok":true,"rtt_ms":51]]]
        }
        func test(_ input: Monitor.Payload, _ time: Int, _ expected: String, retry: Bool = false) {
            let result = monitor.process(input, now: time)
            precondition(result["overall"] as? String == expected, "t=\(time) expected \(expected)")
            precondition(result["retryNetwork"] as? Bool == retry)
            precondition(JSONSerialization.isValidJSONObject(result))
        }
        test(payload("alert",hint:true),1,"secure")
        test(payload("alert",hint:true),10,"secure")
        test(payload("alert"),20,"pending")
        test(payload("ok"),30,"secure")
        test(payload("warn"),40,"pending")
        test(payload("warn"),42,"pending")
        test(payload("warn"),50,"warn")
        test(payload("ok"),60,"warn")
        test(payload("warn"),70,"warn")
        test(payload("ok"),80,"warn")
        test(payload("ok"),90,"secure")
        test(payload("alert"),100,"pending")
        test(payload("alert"),300,"pending")
        test(payload("ok"),310,"secure")
        test(net(false),320,"pending",retry:true)
        test(payload("ok"),330,"pending",retry:true)
        test(net(false),340,"alert")
        test(payload("ok"),350,"alert")
        test(net(true),360,"alert",retry:true)
        test(payload("ok"),370,"alert",retry:true)
        test(net(true),380,"secure")
        test(net(true,matched:false),390,"pending",retry:true)
        test(net(false),400,"pending",retry:true)
        test(net(true,matched:false),410,"pending",retry:true)
        test(net(true,matched:false),420,"alert")
        test(net(false),430,"alert",retry:true)
        test(net(false),440,"alert")
        test(net(true),450,"alert",retry:true)
        test(net(true),460,"secure")
        let disk = try String(contentsOf:url, encoding:.utf8)
        precondition(!disk.contains("192.0.2") && !disk.contains("shields"))
        monitor = Monitor(file:url)
        let loaded = monitor.process([:],now:470)["history"] as! [String:[[Int]]]
        precondition(loaded["tun"]?.first == [320,-1] && loaded["tun"]?.last == [460,23])
        precondition(loaded["daily"]?.last == [460,51])
        let trimmed = monitor.process([:], now:86400+460)["history"] as! [String:[[Int]]]
        precondition(trimmed.values.allSatisfy { $0.isEmpty })
        try Data("invalid".utf8).write(to:url)
        monitor = Monitor(file:url)
        test(net(true),90000,"secure")
        let blocked = Monitor(file:url.appendingPathComponent("invalid"))
        let result = blocked.process(net(true), now:90001)
        precondition(result["historyWarning"] as? Bool == true)
        var schedule = ProbeSchedule()
        schedule.lastStart = 1000
        schedule.lastFull = 1000
        precondition(!schedule.due(1010, visible: false))
        precondition(!schedule.due(1020, visible: false))
        precondition(schedule.due(1030, visible: false))
        precondition(schedule.due(1010, visible: true))
        precondition(!schedule.fullDue(1299) && schedule.fullDue(1300))
        schedule.pending = true
        precondition(schedule.due(1010, visible: false))
        schedule.retryNetwork = true
        precondition(schedule.fullDue(1010))
        var full = payload("alert", hint: true)
        full["network"] = net(true)["network"]
        _ = monitor.process(full, now: 90020)
        let light = monitor.process(payload("ok"), now: 90030)
        precondition((light["shields"] as? [Monitor.Payload])?.count == 2)
        precondition(light["cachedNetwork"] != nil && light["network"] == nil)
        let series = light["history"] as! [String:[[Int]]]
        precondition(series["tun"]?.last?.first == 90020)
        print("PASS: scheduling, advisory reuse, no duplicate network sample")
        print("PASS: confirmation, independent recovery, mixed cadence, missing samples, persistence, expiry, privacy, storage failure")
    }
}

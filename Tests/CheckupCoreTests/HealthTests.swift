import XCTest
@testable import CheckupCore

final class HealthTests: XCTestCase {
    // MARK: Heat and cooling

    func testHeatFollowsWhatMacOSSays() {
        XCTAssertEqual(HealthChecks.heat(state: .nominal, Temperatures(chip: 45)).status, .good)
        XCTAssertEqual(HealthChecks.heat(state: .fair, Temperatures(chip: 80)).status, .good)
        XCTAssertEqual(HealthChecks.heat(state: .serious, Temperatures(chip: 100)).status, .warning)
        XCTAssertEqual(HealthChecks.heat(state: .critical, Temperatures(chip: 108)).status, .problem)
        XCTAssertEqual(HealthChecks.heat(state: .nominal, Temperatures(chip: 44.6)).answer, "The processor is at 45 °C, which is normal.")
        XCTAssertFalse(HealthChecks.heat(state: .nominal, Temperatures()).answer.contains("°C"), "no sensor, no number")
    }

    func testSensorsThatAreNotConnectedAreIgnored() {
        let sensors = [("PMU tdie1", 41.0), ("PMU tdie2", 52.5), ("PMU tdie3", -22.0), ("PMU tdie4", 0.0), ("PMU tdie5", 400.0), ("gas gauge battery", 27.0), ("NAND CH0 temp", 33.0)]
        XCTAssertEqual(Temperatures.pick(from: sensors), Temperatures(chip: 52.5, battery: 27, drive: 33))
        XCTAssertEqual(Temperatures.pick(from: []), Temperatures())
    }

    func testFans() {
        XCTAssertEqual(HealthChecks.cooling(fans: 0, speeds: []).status, .good)
        XCTAssertEqual(HealthChecks.cooling(fans: -1, speeds: []).status, .unknown, "unreadable is not the same as fine")
        XCTAssertEqual(HealthChecks.cooling(fans: 1, speeds: [0]).status, .good, "a still fan is normal on a cool Mac")
        XCTAssertEqual(HealthChecks.cooling(fans: 2, speeds: [1800, 1790]).answer, "2 fans running.")
        XCTAssertEqual(HealthChecks.cooling(fans: 2, speeds: [1800, -1]).status, .warning)
    }

    func testCoolingTest() {
        func samples(_ speeds: [Double], _ state: ProcessInfo.ThermalState = .nominal) -> [CoolingTest.Sample] {
            speeds.enumerated().map { CoolingTest.Sample(second: $0.offset + 1, celsius: 60 + Double($0.offset), speed: $0.element, state: state) }
        }
        let steady = CoolingTest.judge(samples(Array(repeating: 100, count: 20)), hasFan: false)
        XCTAssertEqual(steady.status, .good)
        XCTAssertTrue(steady.answer.contains("100%"))
        let slowStart = CoolingTest.judge(samples([20, 30, 40, 50] + Array(repeating: 100, count: 16)), hasFan: false)
        XCTAssertTrue(slowStart.answer.contains("kept 100%"), slowStart.answer)
        let fading = CoolingTest.judge(samples((0..<20).map { 100 - Double($0) * 4.5 }), hasFan: true)
        XCTAssertEqual(fading.status, .warning)
        XCTAssertTrue(fading.advice!.contains("fan"))
        XCTAssertFalse(CoolingTest.judge(samples((0..<20).map { 100 - Double($0) * 4.5 }), hasFan: false).advice!.contains("fan"))
        XCTAssertEqual(CoolingTest.judge(samples(Array(repeating: 100, count: 20), .critical), hasFan: true).status, .warning)
        XCTAssertEqual(CoolingTest.judge(samples([100, 100, 100]), hasFan: true).status, .unknown, "stopped early")
        XCTAssertEqual(CoolingTest.judge([], hasFan: true).status, .unknown)
    }

    func testCoolingTestRunsAndStops() {
        var seen: [Int] = []
        let samples = CoolingTest().run(seconds: 2) { seen.append($0.second) }
        XCTAssertEqual(samples.map(\.second), [1, 2])
        XCTAssertEqual(seen, [1, 2])
        XCTAssertTrue(samples.allSatisfy { $0.speed > 0 })

        let test = CoolingTest()
        let start = Date()
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) { test.stop() }
        XCTAssertLessThan(test.run(seconds: 30) { _ in }.count, 3)
        XCTAssertLessThan(Date().timeIntervalSince(start), 5)
    }

    // MARK: Battery

    func testBattery() {
        func status(_ percent: Int?, _ condition: String, _ celsius: Double? = 28) -> Status {
            HealthChecks.battery(Battery(capacityPercent: percent, cycles: 200, condition: condition), celsius: celsius).status
        }
        XCTAssertEqual(status(89, "Good"), .good)
        XCTAssertEqual(status(80, "Normal"), .good)
        XCTAssertEqual(status(79, "Good"), .warning)
        XCTAssertEqual(status(95, "Good", 47), .warning)
        XCTAssertEqual(status(95, "Service Recommended"), .problem)
        XCTAssertEqual(status(nil, "Unknown"), .unknown)
    }

    func testReadingTheBatteryReport() {
        let json = #"{"SPPowerDataType":[{"_name":"spbattery_information","sppower_battery_health_info":{"sppower_battery_cycle_count":234,"sppower_battery_health":"Good","sppower_battery_health_maximum_capacity":"89%"}}]}"#
        XCTAssertEqual(Battery.parse(json), Battery(capacityPercent: 89, cycles: 234, condition: "Good"))
        XCTAssertNil(Battery.parse(#"{"SPPowerDataType":[{"_name":"sppower_information"}]}"#), "a desktop Mac has no battery")
        XCTAssertNil(Battery.parse("nonsense"))
    }

    // MARK: Drive, space, memory

    func testDrive() {
        XCTAssertEqual(HealthChecks.drive(Drive(wearPercent: 1)).status, .good)
        XCTAssertEqual(HealthChecks.drive(Drive(wearPercent: 85)).status, .warning)
        XCTAssertEqual(HealthChecks.drive(Drive(errors: 2)).status, .warning)
        XCTAssertEqual(HealthChecks.drive(Drive(criticalWarning: 1)).status, .problem)
        XCTAssertEqual(HealthChecks.drive(Drive(sparePercent: 5, spareThreshold: 10)).status, .problem)
        XCTAssertEqual(HealthChecks.drive(nil).status, .unknown)
    }

    func testFreeSpace() {
        XCTAssertEqual(HealthChecks.storage(Storage(free: 50, total: 100)).status, .good)
        XCTAssertEqual(HealthChecks.storage(Storage(free: 9, total: 100)).status, .warning)
        XCTAssertEqual(HealthChecks.storage(Storage(free: 4, total: 100)).status, .problem)
        XCTAssertEqual(HealthChecks.storage(nil).status, .unknown)
    }

    /// Whoever keeps files on another drive does not want to hear every day that the one inside the Mac is full.
    func testOtherDrivesCount() {
        func space(_ free: Int64, _ total: Int64) -> Storage { Storage(free: free * 1_000_000_000, total: total * 1_000_000_000) }
        let full = space(10, 245), big = ExtraDrive(id: "a", name: "Big", space: space(900, 1000)), small = ExtraDrive(id: "b", name: "Small", space: space(1, 1000))
        let alone = HealthChecks.storage(full, found: [big])
        XCTAssertEqual(alone.status, .problem, "found is not added")
        XCTAssertEqual(alone.answer, "10 GB free of 245 GB. Open this to count Big as well.")
        XCTAssertEqual(HealthChecks.storage(space(100, 245), found: [big]).answer, "100 GB free of 245 GB.", "nobody needs a hint while there is room")

        let added = HealthChecks.storage(full, added: [big], found: [big])
        XCTAssertEqual(added.status, .info)
        XCTAssertFalse(added.status.needsAttention)
        XCTAssertEqual(added.answer, "10 GB free on this Mac and 900 GB free on Big.")
        XCTAssertEqual(HealthChecks.storage(space(100, 245), added: [big]).status, .good)
        XCTAssertEqual(HealthChecks.storage(full, added: [small]).status, .problem, "a full drive is no help")
        XCTAssertTrue(HealthChecks.storage(full, added: [big, small]).answer.hasSuffix("901 GB free on 2 other drives."))
        XCTAssertEqual(HealthChecks.storage(space(2, 245), added: [big]).status, .problem, "macOS itself cannot use another drive")

        // Pulled out for an hour is no reason for an alarm either.
        let away = ExtraDrive.current([big], found: [small])
        XCTAssertEqual(away.map(\.isConnected), [false])
        XCTAssertEqual(HealthChecks.storage(full, added: away).status, .info)
        XCTAssertEqual(HealthChecks.storage(full, added: away).answer, "10 GB free on this Mac. Not plugged in: Big.")
        var fuller = big
        fuller.space = space(5, 1000)
        XCTAssertEqual(ExtraDrive.current(away, found: [fuller]), [fuller], "back again, with new numbers")
    }

    /// Reads the drives of this Mac, whatever they are. The one inside it must never count twice.
    func testDrivesOfThisMac() {
        let drives = ExtraDrive.connected()
        XCTAssertEqual(Set(drives.map(\.id)).count, drives.count)
        for drive in drives {
            XCTAssertTrue(drive.isConnected)
            XCTAssertGreaterThan(drive.space.total, 0)
            XCTAssertLessThanOrEqual(drive.space.free, drive.space.total)
            XCTAssertFalse(["Macintosh HD", "Data", "Preboot", "Recovery", "VM"].contains(drive.name), drive.name)
        }
    }

    func testMemory() {
        func status(_ pressure: Int) -> Status { HealthChecks.memory(Memory(pressure: pressure, total: 1 << 34, swapUsed: 0)).status }
        XCTAssertEqual([status(1), status(2), status(4)], [.good, .warning, .problem])
        XCTAssertEqual(HealthChecks.memory(nil).status, .unknown)
    }

    // MARK: Crashes

    func testWholeMacCrashes() {
        let one = CrashReport(name: "macOS", date: Date(), isHardwareLevel: true)
        XCTAssertEqual(HealthChecks.suddenRestarts([]).status, .good)
        XCTAssertEqual(HealthChecks.suddenRestarts([one]).answer, "The Mac crashed once in the last 30 days.")
        XCTAssertEqual(HealthChecks.suddenRestarts([one, one]).status, .problem)
        XCTAssertEqual(HealthChecks.suddenRestarts(nil).status, .unknown)
    }

    func testOnlyRepeatedCrashesCount() {
        func crashes(_ name: String, _ count: Int, daysAgo: Double = 1) -> [CrashReport] {
            (0..<count).map { _ in CrashReport(name: name, date: Date().addingTimeInterval(-daysAgo * 86400), isHardwareLevel: false) }
        }
        XCTAssertEqual(HealthChecks.crashingApps(crashes("A", 4)).status, .good)
        XCTAssertEqual(HealthChecks.crashingApps(crashes("A", 9, daysAgo: 8)).status, .good, "too long ago")
        let found = HealthChecks.crashingApps(crashes("A", 5) + crashes("B", 25) + crashes("C", 1))
        XCTAssertEqual(found.answer, "B crashed 25 times this week. 1 other app also crashed often.")
        XCTAssertTrue(found.details[0].value.hasPrefix("25 crashes, the last on "))
        XCTAssertEqual(HealthChecks.crashingApps(nil).status, .unknown)

        // Reports stay after a program was removed.
        func crashes(_ name: String, _ count: Int, at program: String?) -> [CrashReport] { crashes(name, count).map { var report = $0; report.program = program; return report } }
        let isGone = { (path: String) in path.hasPrefix("/gone/") }
        let solved = HealthChecks.crashingApps(crashes("Old", 25, at: "/gone/Old"), isGone: isGone)
        XCTAssertEqual(solved.status, .good)
        XCTAssertEqual(solved.answer, "None now. Old crashed 25 times this week, but it is no longer on this Mac.")
        XCTAssertTrue(solved.details[0].value.hasSuffix(". It is no longer on this Mac."))
        let both = HealthChecks.crashingApps(crashes("Old", 25, at: "/gone/Old") + crashes("New", 6, at: "/Applications/New"), isGone: isGone)
        XCTAssertEqual(both.answer, "New crashed 6 times this week.")
        XCTAssertEqual(both.details.map(\.label), ["Old", "New"])
        XCTAssertEqual(HealthChecks.crashingApps(crashes("X", 5, at: "/gone/X") + crashes("X", 1, at: "/here/X"), isGone: isGone).status, .warning, "a newer version is there")
        XCTAssertEqual(HealthChecks.crashingApps(crashes("X", 5, at: nil), isGone: { _ in true }).status, .warning, "nobody knows where it was")
        XCTAssertTrue(HealthChecks.crashingApps(crashes("x", 5, at: "/usr/libexec/x"), isGone: isGone).advice?.contains("part of macOS") == true)
        XCTAssertTrue(CrashReport.isGone("/does/not/exist") && CrashReport.isGone("/etc/hosts/x"))
        XCTAssertFalse(CrashReport.isGone("/etc/hosts") || CrashReport.isGone("/private/var/root/x"), "nobody may look there")
    }

    func testReadingCrashReports() throws {
        let folder = try TestFolder()
        try folder.write("App-1.ips", #"{"app_name":"App","bug_type":"309","timestamp":"x"}"# + "\n" + #"{ "procName" : "App", "procPath" : "\/Library\/My \"Tools\"\/App", "parentProc" : "launchd" }"#)
        try folder.write("Slow-1.ips", #"{"app_name":"Slow","bug_type":"288"}"# + "\n")
        try folder.write("ExcUserFault_text.ips", #"{"app_name":"Text","bug_type":"309"}"# + "\n")
        try folder.write("panic-full-2026-01-01.ips", #"{"bug_type":"210"}"# + "\n")
        try folder.write("broken.ips", "not json")
        try folder.write("notes.txt", "hello")
        let reports = try XCTUnwrap(CrashReport.recent(days: 30, folders: [folder.path]))
        XCTAssertEqual(Set(reports.map(\.name)), ["App", "macOS"])
        XCTAssertEqual(reports.filter(\.isHardwareLevel).count, 1)
        XCTAssertEqual(reports.first { $0.name == "App" }?.program, "/Library/My \"Tools\"/App")
        for hidden in ["\\/Users\\/USER\\/*\\/App", "\\/private\\/tmp\\/*\\/App", "App", ""] { XCTAssertNil(CrashReport.program(in: "{ \"procPath\" : \"\(hidden)\" }"), hidden) }
        XCTAssertNil(CrashReport.program(in: "{ more }"))
        XCTAssertNil(CrashReport.recent(days: 30, folders: ["/does/not/exist"]))
    }

    // MARK: Sleep

    func testSleepBlockers() {
        let text = """
           pid 1234(Music): [0x000] 26:03:04 PreventUserIdleSystemSleep named: "playing"
           pid 1234(Music): [0x000] 00:03:04 PreventUserIdleSystemSleep named: "again"
           pid 88(powerd): [0x000] 90:00:00 PreventUserIdleSystemSleep named: "on behalf"
           pid 77(Google Chrome): [0x000] -01:-3:04 NoDisplaySleepAssertion named: "video"
           pid 66(mds): [0x000] 90:00:00 BackgroundTask named: "index"
        """
        let blockers = SleepBlocker.parse(text)
        XCTAssertEqual(blockers.map(\.app), ["Music", "Google Chrome"])
        XCTAssertEqual(HealthChecks.sleep(blockers).status, .warning)
        XCTAssertEqual(HealthChecks.sleep([SleepBlocker(app: "Music", hours: 2)]).status, .info)
        XCTAssertEqual(HealthChecks.sleep([]).status, .good)
        XCTAssertEqual(HealthChecks.sleep(nil).status, .unknown)
    }
}

/// Checks files the way the window does.
func check(_ sweep: Sweep, _ paths: [String]) -> Finding { sweep.check(chosen: paths)! }

/// A folder that disappears after the test.
final class TestFolder {
    let path: String
    init() throws {
        // The temporary folder is reached through a link; use its real name so that paths can be compared.
        path = "/private" + NSTemporaryDirectory() + "mac-checkup-" + UUID().uuidString
        try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
    }
    deinit { try? FileManager.default.removeItem(atPath: path) }

    @discardableResult func write(_ name: String, _ text: String) throws -> String { try write(name, Data(text.utf8)) }
    @discardableResult func write(_ name: String, _ data: Data) throws -> String {
        let file = path + "/" + name
        try FileManager.default.createDirectory(atPath: (file as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        try data.write(to: URL(fileURLWithPath: file))
        return file
    }
}

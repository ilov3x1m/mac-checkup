import CSensors
import Foundation

/// Raw numbers from the hardware. Judging them happens in HealthChecks.swift.
public struct Temperatures: Equatable, Sendable {
    public var chip: Double?      // hottest spot on the processor
    public var battery: Double?
    public var drive: Double?

    public init(chip: Double? = nil, battery: Double? = nil, drive: Double? = nil) {
        self.chip = chip
        self.battery = battery
        self.drive = drive
    }

    public static func read() -> Temperatures {
        var buffer = [mc_temperature](repeating: mc_temperature(), count: 128)
        let count = Int(mc_read_temperatures(&buffer, 128))
        let sensors = buffer.prefix(count).map { sensor -> (name: String, celsius: Double) in
            var name = sensor.name
            let text = withUnsafePointer(to: &name) {
                $0.withMemoryRebound(to: CChar.self, capacity: 64) { String(cString: $0) }
            }
            return (text, sensor.celsius)
        }
        return pick(from: sensors)
    }

    /// Sorts sensors by name. Some sensors are not connected and report nonsense
    /// such as -22 degrees, so impossible values are ignored.
    static func pick(from sensors: [(name: String, celsius: Double)]) -> Temperatures {
        func hottest(_ matches: (String) -> Bool) -> Double? {
            sensors.filter { matches($0.name) && $0.celsius > 1 && $0.celsius < 130 }.map(\.celsius).max()
        }
        return Temperatures(chip: hottest { $0.contains("tdie") || $0.contains("SOC MTR") || $0.contains("ACC MTR") },
                            battery: hottest { $0.contains("battery") },
                            drive: hottest { $0.contains("NAND") })
    }
}

public struct Battery: Equatable, Sendable {
    public var capacityPercent: Int?   // what is left of the original capacity
    public var cycles: Int?
    public var condition: String       // Apple's own verdict

    public init(capacityPercent: Int?, cycles: Int?, condition: String) {
        self.capacityPercent = capacityPercent
        self.cycles = cycles
        self.condition = condition
    }

    /// nil on a Mac without a battery.
    public static func read() -> Battery? {
        Shell.run("/usr/sbin/system_profiler", ["SPPowerDataType", "-json"]).flatMap(parse)
    }

    static func parse(_ json: String) -> Battery? {
        guard let root = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any],
              let sections = root["SPPowerDataType"] as? [[String: Any]],
              let health = sections.lazy.compactMap({ $0["sppower_battery_health_info"] as? [String: Any] }).first
        else { return nil }
        let percent = (health["sppower_battery_health_maximum_capacity"] as? String).flatMap { Int($0.filter(\.isNumber)) }
        return Battery(capacityPercent: percent,
                       cycles: health["sppower_battery_cycle_count"] as? Int,
                       condition: health["sppower_battery_health"] as? String ?? "Unknown")
    }
}

public struct Drive: Equatable, Sendable {
    public var criticalWarning: Int
    public var wearPercent: Int
    public var sparePercent: Int
    public var spareThreshold: Int
    public var errors: Int
    public var bytesWritten: Int64
    public var hours: Int

    public init(criticalWarning: Int = 0, wearPercent: Int = 0, sparePercent: Int = 100, spareThreshold: Int = 10,
                errors: Int = 0, bytesWritten: Int64 = 0, hours: Int = 0) {
        self.criticalWarning = criticalWarning
        self.wearPercent = wearPercent
        self.sparePercent = sparePercent
        self.spareThreshold = spareThreshold
        self.errors = errors
        self.bytesWritten = bytesWritten
        self.hours = hours
    }

    public static func read() -> Drive? {
        var page = mc_ssd()
        guard mc_read_ssd(&page) else { return nil }
        return Drive(criticalWarning: Int(page.critical_warning), wearPercent: Int(page.percent_used),
                     sparePercent: Int(page.spare_percent), spareThreshold: Int(page.spare_threshold),
                     errors: Int(clamping: page.media_errors), bytesWritten: Int64(clamping: page.bytes_written),
                     hours: Int(clamping: page.power_on_hours))
    }
}

public struct Storage: Codable, Equatable, Sendable {
    public var free: Int64
    public var total: Int64

    public init(free: Int64, total: Int64) { self.free = free; self.total = total }

    public static func read() -> Storage? {
        let keys: Set<URLResourceKey> = [.volumeAvailableCapacityForImportantUsageKey, .volumeTotalCapacityKey]
        guard let values = try? URL(fileURLWithPath: NSHomeDirectory()).resourceValues(forKeys: keys),
              let free = values.volumeAvailableCapacityForImportantUsage, let total = values.volumeTotalCapacity, total > 0
        else { return nil }
        return Storage(free: free, total: Int64(total))
    }
}

public struct Memory: Equatable, Sendable {
    public var pressure: Int       // macOS: 1 normal, 2 tight, 4 critical
    public var total: Int64
    public var swapUsed: Int64

    public init(pressure: Int, total: Int64, swapUsed: Int64) {
        self.pressure = pressure
        self.total = total
        self.swapUsed = swapUsed
    }

    public static func read() -> Memory? {
        var pressure: Int32 = 0
        var size = MemoryLayout<Int32>.size
        guard sysctlbyname("kern.memorystatus_vm_pressure_level", &pressure, &size, nil, 0) == 0 else { return nil }
        var swap = xsw_usage()
        size = MemoryLayout<xsw_usage>.size
        _ = sysctlbyname("vm.swapusage", &swap, &size, nil, 0)
        return Memory(pressure: Int(pressure), total: Int64(ProcessInfo.processInfo.physicalMemory), swapUsed: Int64(swap.xsu_used))
    }
}

/// One crash report left behind by macOS.
public struct CrashReport: Equatable, Sendable {
    public var name: String
    public var date: Date
    public var isHardwareLevel: Bool   // the whole Mac went down, not just one app
    public var program: String?        // where the program was, if the report tells

    public init(name: String, date: Date, isHardwareLevel: Bool, program: String? = nil) {
        (self.name, self.date, self.isHardwareLevel, self.program) = (name, date, isHardwareLevel, program)
    }

    public static let folders = ["/Library/Logs/DiagnosticReports", NSHomeDirectory() + "/Library/Logs/DiagnosticReports"]

    /// nil if the shared folder cannot be opened, so "no crashes" is never claimed without looking.
    public static func recent(days: Int, folders: [String] = folders) -> [CrashReport]? {
        guard let shared = folders.first, (try? FileManager.default.contentsOfDirectory(atPath: shared)) != nil else { return nil }
        let oldest = Date().addingTimeInterval(-Double(days) * 86400)
        return folders.flatMap { folder -> [CrashReport] in
            let names = (try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []
            return names.compactMap { name in
                let path = folder + "/" + name
                guard let date = (try? FileManager.default.attributesOfItem(atPath: path))?[.modificationDate] as? Date,
                      date > oldest else { return nil }
                if isPanic(name) { return CrashReport(name: "macOS", date: date, isHardwareLevel: true) }
                // "ExcUserFault" files are notes macOS writes for its engineers; nothing crashed.
                guard name.hasSuffix(".ips"), !name.hasPrefix("ExcUserFault") else { return nil }
                let report = beginning(of: path)
                return crashedApp(report).map { CrashReport(name: $0, date: date, isHardwareLevel: false, program: program(in: report)) }
            }
        }
    }

    static func isPanic(_ fileName: String) -> Bool {
        let name = fileName.lowercased()
        return name.hasPrefix("panic") || name.hasPrefix("kernel_") || name.hasSuffix(".panic")
    }

    /// The first line of a report is a small summary. Type 309 is a real crash;
    /// other types are warnings that macOS writes for its own engineers.
    static func crashedApp(_ report: String) -> String? {
        guard let summary = try? JSONSerialization.jsonObject(with: Data(report.prefix { $0 != "\n" }.utf8)) as? [String: Any],
              summary["bug_type"] as? String == "309" else { return nil }
        return summary["app_name"] as? String ?? summary["name"] as? String
    }

    /// macOS writes a star or "USER" instead of names of yours. Such a place cannot be looked up.
    static func program(in report: String) -> String? {
        guard let match = report.firstMatch(of: #/"procPath" ?: ?("(?:[^"\\]|\\.)*")/#),
              let path = try? JSONSerialization.jsonObject(with: Data(match.1.utf8), options: .fragmentsAllowed) as? String,
              path.hasPrefix("/"), !path.contains("*"), !path.hasPrefix("/Users/USER/") else { return nil }
        return path
    }

    /// Only if macOS says so clearly. A folder that nobody may look into is no proof.
    static func isGone(_ path: String) -> Bool {
        var info = stat()
        return lstat(path, &info) != 0 && [ENOENT, ENOTDIR].contains(errno)
    }

    private static func beginning(of path: String) -> String {
        guard let file = FileMemory.handle(of: path) else { return "" }
        defer { try? file.close() }
        return String(decoding: (try? file.read(upToCount: 8192)) ?? Data(), as: UTF8.self)
    }
}

/// Something that asked macOS not to go to sleep.
public struct SleepBlocker: Equatable, Sendable {
    public var app: String
    public var hours: Double
    public init(app: String, hours: Double) { self.app = app; self.hours = hours }

    public static func read() -> [SleepBlocker]? { Shell.run("/usr/bin/pmset", ["-g", "assertions"]).map(parse) }

    static func parse(_ text: String) -> [SleepBlocker] {
        let line = #/pid \d+\((.+?)\): \[\w+\] (-?\d+):(-?\d+):(-?\d+) (\w+)/#
        let blocking: Set<Substring> = ["PreventUserIdleSystemSleep", "PreventSystemSleep", "NoIdleSleepAssertion",
                                        "PreventUserIdleDisplaySleep", "NoDisplaySleepAssertion"]
        var longest: [String: Double] = [:]
        for match in text.matches(of: line) where blocking.contains(match.5) {
            let app = String(match.1)
            // powerd only passes on what another app asked for.
            if app == "powerd" { continue }
            // macOS prints a negative time when the clock changed; that means "just now".
            let hours = max(0, (Double(match.2) ?? 0) + (Double(match.3) ?? 0) / 60)
            longest[app] = max(longest[app] ?? 0, hours)
        }
        return longest.map { SleepBlocker(app: $0.key, hours: $0.value) }.sorted { ($0.hours, $1.app) > ($1.hours, $0.app) }
    }
}

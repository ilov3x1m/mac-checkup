import CSensors
import Foundation

/// Is the hardware well? Each check has two halves: reading the Mac (`run`)
/// and judging the numbers (the functions below it, which the tests call directly).
public enum HealthChecks {
    public static func run(added: [ExtraDrive] = [], found: [ExtraDrive] = []) -> [Finding] {
        let reports = CrashReport.recent(days: 30)
        return [
            heat(state: ProcessInfo.processInfo.thermalState, Temperatures.read()),
            cooling(fans: Int(mc_fan_count()), speeds: (0..<max(0, mc_fan_count())).map { mc_fan_speed($0) }),
            Battery.read().map { battery($0, celsius: Temperatures.read().battery) },
            drive(Drive.read()),
            storage(Storage.read(), added: added, found: found),
            memory(Memory.read()),
            suddenRestarts(reports),
            crashingApps(reports),
            sleep(SleepBlocker.read()),
        ].compactMap { $0 }
    }

    public static var hasFan: Bool { mc_fan_count() > 0 }

    static func degrees(_ value: Double) -> String { "\(Int(value.rounded())) °C" }

    // MARK: Heat

    public static func heat(state: ProcessInfo.ThermalState, _ now: Temperatures) -> Finding {
        let temperature = now.chip.map { "The processor is at \(degrees($0))" }
        let status: Status, answer: String, advice: String?
        switch state {
        case .nominal:
            (status, answer, advice) = (.good, (temperature ?? "Temperature is normal") + (temperature == nil ? "." : ", which is normal."), nil)
        case .fair:
            (status, answer, advice) = (.good, (temperature ?? "The Mac is warm") + ". Warm, but not slowed down.", nil)
        case .serious:
            (status, answer) = (.warning, (temperature ?? "The Mac is hot") + ". macOS is slowing it down to cool off.")
            advice = "Close heavy apps, move it to a hard, cool surface and keep the vents clear."
        default:
            (status, answer) = (.problem, (temperature ?? "The Mac is too hot") + ". That is too hot.")
            advice = "Save your work, shut it down and let it cool. If this happens during light use, have it checked."
        }
        let details = [now.chip.map { Detail("Processor", degrees($0)) }, now.battery.map { Detail("Battery", degrees($0)) },
                       now.drive.map { Detail("Storage", degrees($0)) }].compactMap { $0 }
        return Finding("heat", .health, "Heat", status, answer,
                       meaning: "Processors run hot under load, and up to about 100 °C is within their design. What counts is whether macOS has to slow the Mac down to protect it.",
                       advice: advice, details: details)
    }

    // MARK: Cooling

    static func cooling(fans: Int, speeds: [Double]) -> Finding {
        let title = "Cooling"
        if fans == 0 {
            return Finding("cooling", .health, title, .good, "This Mac has no fan. It cools itself through its metal case.",
                           meaning: "Fanless Macs, such as the MacBook Air, slow down a little when they get hot. That is normal. Run the cooling test to see how well it copes.")
        }
        guard fans > 0 else {
            return Finding("cooling", .health, title, .unknown, "The fan could not be read.",
                           meaning: "This Mac did not answer when asked about its fans.")
        }
        let details = speeds.enumerated().map { Detail("Fan \($0.offset + 1)", $0.element < 0 ? "no answer" : "\(Int($0.element)) turns per minute") }
        if speeds.contains(where: { $0 < 0 }) {
            return Finding("cooling", .health, title, .warning, "A fan did not answer.",
                           meaning: "macOS knows about this fan but could not read its speed.",
                           advice: "Restart the Mac. If it still does not answer, run Apple Diagnostics.", details: details)
        }
        let spinning = speeds.contains { $0 > 0 }
        return Finding("cooling", .health, title, .good,
                       spinning ? "\(counted(fans, "fan")) running." : "The fan is off because the Mac is cool.",
                       meaning: "Many Macs stop their fans completely when they are cool, so a still fan is not a fault. Run the cooling test to see it start.",
                       details: details)
    }

    // MARK: Battery

    static func battery(_ battery: Battery, celsius: Double?) -> Finding {
        let condition = battery.condition.lowercased()
        let healthy = condition == "good" || condition == "normal"
        let capacity = battery.capacityPercent
        let status: Status, answer: String, advice: String?
        if !healthy && condition != "unknown" {
            (status, answer) = (.problem, "macOS says the battery needs service.")
            advice = "Have the battery checked. If the case bulges or the trackpad feels stiff, stop charging it straight away."
        } else if let capacity, capacity < 80 {
            (status, answer) = (.warning, "The battery holds \(capacity)% of what it held when new.")
            advice = "Below 80% a battery counts as worn. A new one brings back the original battery life."
        } else if let celsius, celsius >= 45 {
            (status, answer) = (.warning, "The battery is hot, at \(degrees(celsius)).")
            advice = "Unplug the charger and let it cool. Heat ages a battery faster than anything else."
        } else if let capacity {
            (status, answer, advice) = (.good, "The battery holds \(capacity)% of what it held when new.", nil)
        } else {
            (status, answer, advice) = (healthy ? .good : .unknown, healthy ? "macOS says the battery is fine." : "The battery did not report its health.", nil)
        }
        let details = [capacity.map { Detail("Capacity", "\($0)%") }, battery.cycles.map { Detail("Charge cycles", "\($0)") },
                       Detail("Apple's verdict", battery.condition), celsius.map { Detail("Temperature", degrees($0)) }].compactMap { $0 }
        return Finding("battery", .health, "Battery", status, answer,
                       meaning: "Every battery slowly loses capacity. Most Mac laptops are built to keep 80% after 1,000 charge cycles.",
                       advice: advice, details: details,
                       action: .openSettings("com.apple.Battery-Settings.extension"))
    }

    // MARK: Storage drive

    static func drive(_ drive: Drive?) -> Finding {
        let title = "Storage drive"
        let meaning = "The drive keeps its own health record. Drives wear out a little with every write and usually give warnings before they fail."
        guard let drive else {
            return Finding("drive", .health, title, .unknown, "The drive did not share its health record.", meaning: meaning)
        }
        let status: Status, answer: String, advice: String?
        if drive.criticalWarning != 0 || drive.sparePercent < drive.spareThreshold {
            (status, answer) = (.problem, "The drive reports that it is failing.")
            advice = "Back up your files now, then have the Mac checked."
        } else if drive.errors > 0 {
            (status, answer) = (.warning, "The drive had \(counted(drive.errors, "read error")).")
            advice = "Make sure you have a backup. Check again in a few days: if the number grows, have the Mac checked."
        } else if drive.wearPercent >= 80 {
            (status, answer) = (.warning, "The drive has used \(drive.wearPercent)% of its expected life.")
            advice = "It still works, but keep a backup and plan for a replacement."
        } else {
            (status, answer, advice) = (.good, "Healthy. It has used \(drive.wearPercent)% of its expected life.", nil)
        }
        return Finding("drive", .health, title, status, answer, meaning: meaning, advice: advice,
                       details: [Detail("Life used", "\(drive.wearPercent)%"), Detail("Errors", "\(drive.errors)"),
                                 Detail("Spare space left", "\(drive.sparePercent)%"),
                                 Detail("Written so far", readableSize(drive.bytesWritten)),
                                 Detail("Hours in use", drive.hours.formatted(.number.locale(Locale(identifier: "en_US"))))])
    }

    // MARK: Free space

    /// Below this, macOS itself runs into trouble, and no other drive can help with that.
    static let leastSpace: Int64 = 3_000_000_000

    /// "added" are the drives that count as storage too, "found" are those that could be added.
    public static func storage(_ storage: Storage?, added: [ExtraDrive] = [], found: [ExtraDrive] = []) -> Finding {
        let title = "Free space"
        var meaning = "macOS needs free space for updates and for swapping memory. A nearly full drive makes everything slow."
        guard let storage else {
            return Finding("storage", .health, title, .unknown, "Free space could not be read.", meaning: meaning)
        }
        func percent(_ all: [Storage]) -> Double { Double(all.map(\.free).reduce(0, +)) / Double(max(1, all.map(\.total).reduce(0, +))) * 100 }
        let own = percent([storage])
        var status: Status = own < 5 ? .problem : own < 10 ? .warning : .good
        var answer = "\(readableSize(storage.free)) free of \(readableSize(storage.total))."
        var advice: String? = "Empty the Trash and look through Downloads. Storage settings shows the largest files."

        if !added.isEmpty {
            let here = added.filter(\.isConnected), away = added.filter { !$0.isConnected }
            let names = added.count == 1 ? added[0].name : "your other drives"
            answer = "\(readableSize(storage.free)) free on this Mac"
            if !here.isEmpty { answer += " and \(readableSize(here.map(\.space.free).reduce(0, +))) free on \(here.count == 1 ? here[0].name : "\(here.count) other drives")" }
            answer += "." + (away.isEmpty ? "" : " Not plugged in: \(away.map(\.name).joined(separator: ", ")).")
            meaning += " Another drive has room for your files, but macOS itself can only use the one inside the Mac."
            if status != .good {
                if storage.free < leastSpace {
                    (status, advice) = (.problem, "The drive inside the Mac is about to run out, and macOS cannot use another one for itself. Move large files to \(names), or empty the Trash.")
                } else if percent([storage] + added.map(\.space)) >= 10 {
                    (status, advice) = (.info, "Nothing urgent. The drive inside the Mac is quite full, so keep large files on \(names).")
                }
            }
        } else if status != .good, let other = found.first {
            answer += " Open this to count \(found.count == 1 ? other.name : "your other drives") as well."
        }
        return Finding("storage", .health, title, status, answer, meaning: meaning, advice: status == .good ? nil : advice, action: .openSettings("com.apple.settings.Storage"))
    }

    // MARK: Memory

    static func memory(_ memory: Memory?) -> Finding {
        let title = "Memory"
        let meaning = "When memory runs short, macOS parks some of it on the much slower drive (swap). A little swap is normal."
        guard let memory else {
            return Finding("memory", .health, title, .unknown, "Memory use could not be read.", meaning: meaning)
        }
        let status: Status = memory.pressure >= 4 ? .problem : memory.pressure >= 2 ? .warning : .good
        let answer = status == .good ? "Enough memory for what is open." : status == .warning ? "Memory is getting tight." : "Memory has run out."
        return Finding("memory", .health, title, status, answer, meaning: meaning,
                       advice: status == .good ? nil : "Close apps or browser tabs you are not using, or restart.",
                       details: [Detail("Installed", ByteCountFormatter.string(fromByteCount: memory.total, countStyle: .memory)),
                                 Detail("Parked on the drive", memory.swapUsed == 0 ? "none" : readableSize(memory.swapUsed))])
    }

    // MARK: Crashes

    static func suddenRestarts(_ reports: [CrashReport]?) -> Finding {
        let title = "Sudden restarts"
        let meaning = "When the whole Mac crashes, macOS writes a \"panic\" report. Repeated panics are one of the clearest signs of faulty hardware or a bad driver."
        guard let reports else {
            return Finding("restarts", .health, title, .unknown, "Crash reports are only visible to administrators.", meaning: meaning)
        }
        let panics = reports.filter(\.isHardwareLevel).sorted { $0.date > $1.date }
        guard let latest = panics.first else {
            return Finding("restarts", .health, title, .good, "No whole-Mac crash in the last 30 days.", meaning: meaning)
        }
        return Finding("restarts", .health, title, panics.count > 1 ? .problem : .warning,
                       "The Mac crashed \(panics.count == 1 ? "once" : "\(panics.count) times") in the last 30 days.", meaning: meaning,
                       advice: "Unplug accessories and install updates. If it happens again, run Apple Diagnostics: shut down, hold the power button until options appear, then hold Command-D. On an Intel Mac, hold D while it starts.",
                       details: [Detail("Latest", latest.date.formatted(date: .abbreviated, time: .shortened))])
    }

    static func crashingApps(_ reports: [CrashReport]?, now: Date = Date(), isGone: (String) -> Bool = CrashReport.isGone) -> Finding {
        let title = "Crashing apps"
        let meaning = "One crash is nothing. The same app crashing again and again usually means it is broken, outdated or left behind by something you removed."
        guard let reports else {
            return Finding("crashes", .health, title, .unknown, "Crash reports are only visible to administrators.", meaning: meaning)
        }
        let week = reports.filter { !$0.isHardwareLevel && $0.date > now.addingTimeInterval(-7 * 86400) }
        let repeated = Dictionary(grouping: week, by: \.name).filter { $0.value.count >= 5 }
            .sorted { ($0.value.count, $1.key) > ($1.value.count, $0.key) }
        // A program that has been removed cannot crash again, but its reports stay for a while.
        func isOver(_ reports: [CrashReport]) -> Bool { reports.allSatisfy { $0.program.map(isGone) ?? false } }
        let details = repeated.map { app, reports in
            Detail(app, "\(reports.count) crashes, the last on \((reports.map(\.date).max() ?? now).formatted(date: .abbreviated, time: .shortened))" + (isOver(reports) ? ". It is no longer on this Mac." : ""))
        }
        let active = repeated.filter { !isOver($0.value) }
        guard let worst = active.first else {
            let answer = repeated.first.map { "None now. \($0.key) crashed \($0.value.count) times this week, but it is no longer on this Mac." }
            return Finding("crashes", .health, title, .good, answer ?? "No app keeps crashing.", meaning: meaning, details: details)
        }
        let others = active.count > 1 ? " \(counted(active.count - 1, "other app")) also crashed often." : ""
        let isApples = worst.value.contains { $0.program.map(Programs.isPartOfMacOS) ?? false }
        return Finding("crashes", .health, title, .warning, "\(worst.key) crashed \(worst.value.count) times this week.\(others)", meaning: meaning,
                       advice: isApples ? "This is a part of macOS itself. Install the newest macOS update, then restart the Mac."
                           : "Update or reinstall the app. If you already removed it, a helper was left behind: look for it in Login Items. If the last crash was a while ago, it may already be solved.",
                       details: details,
                       action: .openSettings(isApples ? "com.apple.Software-Update-Settings.extension" : "com.apple.LoginItems-Settings.extension"))
    }

    // MARK: Sleep

    static func sleep(_ blockers: [SleepBlocker]?) -> Finding {
        let title = "Sleep"
        let meaning = "Apps can ask macOS to stay awake, for example during a call or a download. If one forgets to stop asking, the battery drains while the lid is open."
        guard let blockers else {
            return Finding("sleep", .health, title, .unknown, "Could not see what keeps the Mac awake.", meaning: meaning)
        }
        guard let longest = blockers.first else {
            return Finding("sleep", .health, title, .good, "Nothing is keeping the Mac awake.", meaning: meaning)
        }
        let details = blockers.map { Detail($0.app, $0.hours < 1 ? "less than an hour" : "\(counted(Int($0.hours), "hour"))") }
        if longest.hours >= 24 {
            return Finding("sleep", .health, title, .warning, "\(longest.app) has kept the Mac awake for \(counted(Int(longest.hours), "hour")).",
                           meaning: meaning, advice: "Quit \(longest.app) and open it again.", details: details)
        }
        let names = Sweep.shortList(blockers.map(\.app))
        return Finding("sleep", .health, title, .info, "Kept awake right now by \(names).", meaning: meaning, details: details)
    }
}

import CheckupCore
import Combine
import SwiftUI

enum Page: Hashable {
    case overview, area(Area), vpn
    static let all: [Page] = [.overview] + Area.allCases.map(Page.area) + [.vpn]

    var title: String {
        switch self {
        case .overview: return "Overview"
        case .area(let area): return area.rawValue
        case .vpn: return "VPN"
        }
    }
    var symbol: String {
        switch self {
        case .overview: return "square.grid.2x2"
        case .area(.health): return "waveform.path.ecg"
        case .area(.security): return "lock"
        case .area(.connection): return "network"
        case .area(.sweep): return "shield"
        case .vpn: return "lock.shield"
        }
    }
}

/// The four numbers at the top of the overview.
struct Readings: Equatable {
    var temperatures = Temperatures()
    var battery: Battery?
    var storage: Storage?
    var drive: Drive?
}

/// What the window shows. The checks run in the background and report back here.
@MainActor
final class Model: ObservableObject {
    @Published var page = Page.overview
    @Published var opened: Set<String> = []
    @Published private(set) var checks: [Finding] = []
    @Published private(set) var sweep: [Finding] = []
    @Published private(set) var chosen: Finding?
    @Published private(set) var secondOpinion: Finding?
    @Published private(set) var isAskingForOpinion = false
    @Published private(set) var cooling: Finding?
    @Published private(set) var readings = Readings()
    @Published private(set) var addedDrives: [ExtraDrive]        // they count as storage
    @Published private(set) var foundDrives: [ExtraDrive] = []   // they are plugged in
    @Published private(set) var isChecking = false
    @Published private(set) var isCheckingChosen = false
    @Published private(set) var checkedAt: Date?
    @Published private(set) var sweepProgress: Sweep.Progress?
    @Published private(set) var isStoppingSweep = false
    @Published private(set) var coolingSamples: [CoolingTest.Sample] = []
    @Published private(set) var isCoolingTestRunning = false

    nonisolated static let coolingSeconds = 45
    private var runningSweep: Sweep?
    private var runningCheck: Sweep?
    private var chosenFiles: [String] = []
    private var runningTest: CoolingTest?
    private let run: Work, settings: UserDefaults?
    private var watching: [AnyCancellable] = []

    typealias Work = @Sendable (Sweep, _ everything: Bool, @escaping @Sendable (Sweep.Progress) -> Void) -> [Finding]?
    /// The tests bring a sweep of their own.
    init(settings: UserDefaults? = nil, run: @escaping Work = { $0.run(everything: $1, onProgress: $2) }) {
        (self.run, self.settings, addedDrives) = (run, settings, ExtraDrive.saved(in: settings))
    }

    var findings: [Finding] { checks + [cooling].compactMap { $0 } + (sweep + [chosen, secondOpinion].compactMap { $0 }).map { $0.settled() } }
    var attention: [Finding] { findings.filter(\.status.needsAttention).sorted { $0.status > $1.status } }

    func findings(in area: Area) -> [Finding] {
        checks.filter { $0.area == area } + (area == .sweep ? sweep.map { $0.settled() } : [])
    }

    func check() {
        guard !isChecking else { return }
        isChecking = true
        Task.detached(priority: .userInitiated) {
            let findings = HealthChecks.run() + SecurityChecks.run() + ConnectionChecks.run()
            let readings = Readings(temperatures: .read(), battery: .read(), storage: .read(), drive: .read()), drives = ExtraDrive.connected()
            await MainActor.run {
                self.checks = findings
                self.readings = readings
                self.show(drives: drives)
                self.checkedAt = Date()
                self.isChecking = false
            }
        }
    }

    // MARK: Drives

    /// All that somebody could switch on or off, in a steady order
    var allDrives: [ExtraDrive] { (addedDrives + foundDrives.filter { drive in !addedDrives.contains { $0.id == drive.id } }).sorted { ($0.name, $0.id) < ($1.name, $1.id) } }

    /// The drive inside the Mac together with the added ones that are plugged in
    var space: (all: Storage, drives: Int)? {
        guard let own = readings.storage else { return nil }
        let all = [own] + addedDrives.filter(\.isConnected).map(\.space)
        return (Storage(free: all.map(\.free).reduce(0, +), total: all.map(\.total).reduce(0, +)), all.count)
    }

    func counts(_ drive: ExtraDrive) -> Bool { addedDrives.contains { $0.id == drive.id } }

    func set(_ drive: ExtraDrive, counts: Bool) {
        addedDrives.removeAll { $0.id == drive.id }
        if counts { addedDrives.append(drive) }
        show(drives: foundDrives)
    }

    /// Looks again when a drive is plugged in, pulled out or renamed.
    func watchDrives() {
        let center = NSWorkspace.shared.notificationCenter
        Publishers.Merge3(center.publisher(for: NSWorkspace.didMountNotification), center.publisher(for: NSWorkspace.didUnmountNotification), center.publisher(for: NSWorkspace.didRenameVolumeNotification))
            .debounce(for: .seconds(1), scheduler: DispatchQueue.main)
            .sink { [weak self] _ in MainActor.assumeIsolated { self?.lookAtDrives() } }
            .store(in: &watching)
    }

    private func lookAtDrives() {
        Task.detached(priority: .utility) {
            let drives = ExtraDrive.connected(), own = Storage.read()
            await MainActor.run {
                if self.readings.storage != nil { self.readings.storage = own }
                self.show(drives: drives)
            }
        }
    }

    /// Everything that depends on the drives follows from here.
    func show(drives: [ExtraDrive]) {
        foundDrives = drives
        addedDrives = ExtraDrive.current(addedDrives, found: drives)
        ExtraDrive.save(addedDrives, in: settings)
        if let place = checks.firstIndex(where: { $0.id == "storage" }) { checks[place] = HealthChecks.storage(readings.storage, added: addedDrives, found: drives) }
    }

    /// Keeps the temperature current while somebody can see it. The Health page says the same as the overview.
    func watchTemperature(while isSeen: () -> Bool = { true }) async {
        while !Task.isCancelled {
            try? await Task.sleep(for: .seconds(3))
            guard isSeen() else { continue }
            let now = await Task.detached { Temperatures.read() }.value
            guard !Task.isCancelled else { return }
            readings.temperatures = now
            let heat = HealthChecks.heat(state: ProcessInfo.processInfo.thermalState, now)
            if let place = checks.firstIndex(where: { $0.id == heat.id }), checks[place] != heat { checks[place] = heat }
        }
    }

    func startSweep(everything: Bool = false) {
        guard runningSweep == nil else { return }
        let sweep = Sweep()
        runningSweep = sweep
        sweepProgress = .init(step: "Starting", fraction: 0)
        // "Utility" keeps the Mac pleasant to use while the sweep runs.
        DispatchQueue.global(qos: .utility).async { [run] in
            let findings = run(sweep, everything) { progress in
                Task { @MainActor in if self.runningSweep === sweep, !self.isStoppingSweep { self.sweepProgress = progress } }
            }
            Task { @MainActor in self.end(sweep, findings) }
        }
    }

    func stopSweep() {
        guard let runningSweep, !isStoppingSweep else { return }
        runningSweep.stop()
        isStoppingSweep = true
        sweepProgress?.step = "Stopping…"
        // While macOS asks whether the app may look into a folder, a sweep stands still. Nobody has to wait for that here.
        Task { try? await Task.sleep(for: .seconds(3)); end(runningSweep, nil) }
    }

    private func end(_ sweep: Sweep, _ findings: [Finding]?) {
        guard runningSweep === sweep else { return }
        if let findings { self.sweep = findings }
        (runningSweep, sweepProgress, isStoppingSweep) = (nil, nil, false)
    }

    func check(chosen files: [URL]) {
        guard !files.isEmpty, runningCheck == nil else { return }
        let sweep = Sweep(), paths = files.map(\.path)
        (runningCheck, isCheckingChosen, chosen, secondOpinion, chosenFiles) = (sweep, true, nil, nil, paths)
        let name = files.count == 1 ? files[0].lastPathComponent : "\(files.count) items"
        Task.detached(priority: .userInitiated) {
            let finding = sweep.check(chosen: paths)?.titled(name)
            await MainActor.run { self.endCheck(sweep, finding) }
        }
    }

    func stopChosen() {
        guard let runningCheck else { return }
        runningCheck.stop()
        Task { try? await Task.sleep(for: .seconds(3)); endCheck(runningCheck, nil) }
    }

    private func endCheck(_ sweep: Sweep, _ finding: Finding?) {
        guard runningCheck === sweep else { return }
        (chosen, isCheckingChosen, runningCheck) = (finding, false, nil)
    }

    var canAskForOpinion: Bool { chosen != nil && secondOpinion == nil && chosenFiles.count == 1 }

    /// Only on a click, because this sends something: the fingerprint of the file.
    func askForOpinion() {
        guard canAskForOpinion, !isAskingForOpinion else { return }
        isAskingForOpinion = true
        let file = chosenFiles[0]
        Task.detached(priority: .userInitiated) {
            let answer = SecondOpinion.about(file)
            await MainActor.run {
                self.isAskingForOpinion = false
                if self.chosenFiles == [file] { self.secondOpinion = answer }
            }
        }
    }

    func startCoolingTest() {
        guard runningTest == nil else { return }
        let test = CoolingTest()
        runningTest = test
        coolingSamples = []
        cooling = nil
        isCoolingTestRunning = true
        DispatchQueue.global(qos: .userInitiated).async {
            let samples = test.run(seconds: Self.coolingSeconds) { sample in Task { @MainActor in self.coolingSamples.append(sample) } }
            let result = CoolingTest.judge(samples, hasFan: HealthChecks.hasFan)
            Task { @MainActor in
                self.cooling = result
                self.runningTest = nil
                self.isCoolingTestRunning = false
            }
        }
    }

    func stopCoolingTest() { runningTest?.stop() }

    func copyReport() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(Report.text(findings), forType: .string)
    }

    func perform(_ action: Action) {
        switch action {
        case .openSettings(let page):
            if let url = URL(string: "x-apple.systempreferences:" + page) { NSWorkspace.shared.open(url) }
        case .openVPN:
            page = .vpn
        case .showInFinder(let path):
            NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
        case .quarantine(let files, let reason):
            Shared.protection.move(files, reason: reason)
        }
    }

    /// Fills the window with made-up results, for pictures.
    func show(checks: [Finding], sweep: [Finding], cooling: Finding?, samples: [CoolingTest.Sample], readings: Readings) {
        (self.checks, self.sweep, self.cooling, self.coolingSamples, self.readings, checkedAt) = (checks, sweep, cooling, samples, readings, Date())
    }
    func show(progress: Sweep.Progress) { sweepProgress = progress }
}

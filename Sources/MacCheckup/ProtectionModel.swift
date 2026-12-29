import CheckupCore
import SwiftUI

/// Live protection and quarantine, as the window shows them.
@MainActor
final class ProtectionModel: ObservableObject {
    /// One suspicious file that has just arrived, or a script that is running.
    struct Alert: Identifiable, Equatable {
        let id = UUID()
        let hits: [Hit]
        var item: Quarantine.Item?           // set once it is in quarantine
        var isStopped = false
        var startedBy: String? { hits[0].startedBy }
        var path: String { hits[0].path }
        var isVirus: Bool { hits.contains(where: \.isVirus) }
        var reason: String { (hits.first(where: \.isVirus) ?? hits[0]).reason }
    }

    @Published private(set) var isOn = false
    @Published private(set) var report = LiveProtection.Report()
    @Published private(set) var alerts: [Alert] = []
    @Published private(set) var items: [Quarantine.Item] = []
    @Published private(set) var problem: String?
    @Published private(set) var isWorking = false
    @Published var actsAlone: Bool { didSet { settings?.set(actsAlone, forKey: "MovesVirusesRightAway") } }

    private let quarantine: Quarantine, settings: UserDefaults?
    private var protection: LiveProtection?
    private let alertWindow: AlertWindow?

    /// Without settings it remembers nothing and opens no window, which is what pictures and tests need.
    init(quarantine: Quarantine = Quarantine(), settings: UserDefaults? = .standard) {
        (self.quarantine, self.settings, alertWindow) = (quarantine, settings, settings == nil ? nil : AlertWindow())
        actsAlone = settings?.bool(forKey: "MovesVirusesRightAway") ?? false
        items = quarantine.items()
    }

    // MARK: Live protection

    /// Switches it on again if it was on when the app was closed.
    func startAgain() { if settings?.bool(forKey: "LiveProtection") == true { set(on: true) } }

    func set(on wanted: Bool) {
        guard wanted != isOn else { return }
        (isOn, report) = (wanted, .init())
        settings?.set(wanted, forKey: "LiveProtection")
        let old = protection
        protection = wanted ? LiveProtection(
            onFound: { [weak self] hits in DispatchQueue.main.async { MainActor.assumeIsolated { self?.found(hits) } } },
            onLook: { [weak self] report in DispatchQueue.main.async { MainActor.assumeIsolated { self?.report = report } } }) : nil
        // Starting can take a moment, because macOS may ask the user first.
        let new = protection
        DispatchQueue.global(qos: .utility).async { old?.stop(); new?.start() }
    }

    func found(_ hits: [Hit]) {
        for (path, hits) in Dictionary(grouping: hits, by: \.path).sorted(by: { $0.key < $1.key }) where !isShown(path, hits) {
            let alert = Alert(hits: hits)
            alerts.append(alert)
            if actsAlone, alert.isVirus { alert.startedBy == nil ? move(alert) : stop(alert) }
        }
        guard let alertWindow else { return }
        alertWindow.show(self)
        NSApp.requestUserAttention(alerts.contains(where: \.isVirus) ? .criticalRequest : .informationalRequest)
    }

    /// Different scripts can have the same reader, for example osascript.
    private func isShown(_ path: String, _ hits: [Hit]) -> Bool {
        alerts.contains { $0.path == path && $0.item == nil && !$0.isStopped && ($0.startedBy == nil || $0.hits == hits) }
    }

    func move(_ alert: Alert) {
        move([alert.path], reason: alert.reason) { moved in
            if let number = self.alerts.firstIndex(where: { $0.id == alert.id }) { self.alerts[number].item = moved.first }
        }
    }

    /// Ends a running script.
    func stop(_ alert: Alert) {
        work { _ in
            let sweep = Sweep()
            alert.hits.forEach(sweep.stop)
            return ((), [])
        } then: { _ in
            if let number = self.alerts.firstIndex(where: { $0.id == alert.id }) { self.alerts[number].isStopped = true }
        }
    }

    /// The answer was "Keep", "Let it run" or "OK".
    func close(_ alert: Alert) {
        if alert.startedBy != nil, !alert.isStopped { protection?.allow(alert.hits) }
        alerts.removeAll { $0.id == alert.id }
        if alerts.isEmpty { alertWindow?.close() }
    }

    func closeAll() { alerts.forEach(close) }

    // MARK: Quarantine

    /// Moving can take a moment, because running programs are ended first.
    func move(_ files: [String], reason: String, then: @escaping ([Quarantine.Item]) -> Void = { _ in }) {
        work { quarantine in
            var moved: [Quarantine.Item] = [], problems: [String] = []
            for file in files {
                // Two files of the same app: the first one has already taken the whole app along.
                if moved.contains(where: { file.hasPrefix($0.path + "/") }) { continue }
                do { moved.append(try quarantine.add(file, reason: reason)) } catch { problems.append(error.localizedDescription) }
            }
            return (moved, problems)
        } then: { then($0) }
    }

    func restore(_ item: Quarantine.Item) {
        work { quarantine in do { try quarantine.restore(item); return ((), []) } catch { return ((), [error.localizedDescription]) } } then: { _ in
            for number in self.alerts.indices where self.alerts[number].item == item { self.alerts[number].item = nil }
        }
    }

    func delete(_ item: Quarantine.Item) {
        work { quarantine in do { try quarantine.delete(item); return ((), []) } catch { return ((), [error.localizedDescription]) } } then: { _ in }
    }

    private func work<Result: Sendable>(_ job: @escaping @Sendable (Quarantine) -> (Result, [String]), then: @escaping (Result) -> Void) {
        (isWorking, problem) = (true, nil)
        let quarantine = quarantine
        Task.detached(priority: .userInitiated) {
            let (result, problems) = job(quarantine), items = quarantine.items()
            await MainActor.run {
                (self.items, self.isWorking, self.problem) = (items, false, problems.isEmpty ? nil : problems.joined(separator: "\n"))
                then(result)
            }
        }
    }

    /// Fills the page with made-up values, for pictures.
    func show(isOn: Bool, report: LiveProtection.Report, items: [Quarantine.Item], alerts: [Alert] = []) {
        (self.isOn, self.report, self.items, self.alerts) = (isOn, report, items, alerts)
    }
}

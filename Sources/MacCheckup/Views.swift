import CheckupCore
import SwiftUI

struct MainView: View {
    @EnvironmentObject private var model: Model
    @Environment(\.accessibilityReduceMotion) private var reducesMotion

    var body: some View {
        HStack(spacing: 0) {
            Sidebar()
            Rectangle().fill(Theme.line).frame(width: 1)
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    switch model.page {
                    case .overview: Overview()
                    case .area(.sweep): ProtectionPage()
                    case .vpn: VPNPage()
                    case .area(let area): AreaPage(area: area)
                    }
                }
                .tint(Theme.accent)
                .padding(24)
                .frame(maxWidth: 760, alignment: .leading)
                .frame(maxWidth: .infinity)
            }
            .id(model.page)          // a new page starts at the top
            .transition(reducesMotion ? .identity : .asymmetric(insertion: .opacity.combined(with: .offset(y: 10)), removal: .identity))
            .animation(.easeOut(duration: 0.22), value: model.page)
        }
        .frame(minWidth: 760, minHeight: 500)
        .background(Theme.background)
        .foregroundStyle(Theme.text)
        .font(.system(size: 13)).fontDesign(.rounded)
    }
}

struct Sidebar: View {
    @EnvironmentObject private var model: Model
    @EnvironmentObject private var vpn: VPNModel
    @EnvironmentObject private var protection: ProtectionModel       // the numbers change when a file goes into quarantine
    @EnvironmentObject private var companion: Companion

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Mascot(mood: .content, size: 40, isLively: false).accessibilityHidden(true)
                Text("Mac Checkup").font(.system(size: 16, weight: .bold))
            }
            .padding(.horizontal, 6).padding(.bottom, 12)
            ForEach(Page.all, id: \.self) { page in item(page) }
            Spacer()
            VStack(alignment: .leading, spacing: 8) {
                Button(model.isChecking ? "Checking…" : "Check again") { model.check() }.buttonStyle(QuietButton()).disabled(model.isChecking)
                Button("Copy report") { model.copyReport() }.buttonStyle(QuietButton()).disabled(model.checks.isEmpty)
                HStack {
                    Text("\(Mascot.name) on the desktop").font(.system(size: 12)).accessibilityHidden(true)
                    Spacer(minLength: 0)
                    Toggle("\(Mascot.name) on the desktop", isOn: Binding(get: { companion.isShown }, set: { companion.set(shown: $0) })).toggleStyle(CozySwitch()).labelsHidden()
                }
                .padding(.vertical, 4)
                if let date = model.checkedAt {
                    Text("Checked at \(date.formatted(date: .omitted, time: .shortened))").font(.system(size: 11)).foregroundStyle(Theme.quiet)
                }
            }
            .padding(.horizontal, 10)
        }
        .padding(.vertical, 20).padding(.horizontal, 10)
        .frame(width: 212, alignment: .leading)
        .frame(maxHeight: .infinity)
        .background(Theme.sidebar)
    }

    private func item(_ page: Page) -> some View {
        let isHere = model.page == page
        var alerts = 0
        if case .area(let area) = page { alerts = model.attention.filter { $0.area == area }.count }
        return Button { model.page = page } label: {
            HStack(spacing: 8) {
                Image(systemName: page.symbol).frame(width: 18).foregroundStyle(isHere ? Theme.onButton : Theme.quiet)
                Text(page.title).fontWeight(isHere ? .semibold : .medium).foregroundStyle(isHere ? Theme.onButton : Theme.text).lineLimit(1)
                Spacer()
                if alerts > 0 { Text("\(alerts)").font(.system(size: 11, weight: .bold)).foregroundStyle(isHere ? Theme.onButton : Theme.orange) }
                if page == .vpn, vpn.state.isOn { Text("On").font(.system(size: 11, weight: .bold)).foregroundStyle(isHere ? Theme.onButton : Theme.green) }
            }
            .padding(.horizontal, 10).frame(height: 34)
            .background(isHere ? Theme.button : .clear, in: RoundedRectangle(cornerRadius: Theme.smallCorner))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(alerts > 0 ? "\(page.title), \(alerts) to look at" : page.title)
        .accessibilityAddTraits(isHere ? .isSelected : [])
    }
}

// MARK: Pages

struct Overview: View {
    @EnvironmentObject private var model: Model
    @EnvironmentObject private var vpn: VPNModel
    @EnvironmentObject private var protection: ProtectionModel

    var body: some View {
        let worst = model.attention.first?.status ?? .good, now = Situation(model, vpn, protection)
        if vpn.isBlocked, !vpn.state.isBusy { RepairCard() }
        HStack(spacing: 18) {
            Mascot(mood: model.checks.isEmpty ? .busy : now.mood, isVPNOn: now.isVPNOn, size: 104)
            VStack(alignment: .leading, spacing: 4) {
                if model.checks.isEmpty { Text("Checking your Mac…").font(.system(size: 22, weight: .bold)) } else {
                    HStack(spacing: 8) {
                        Image(systemName: worst.symbol).foregroundStyle(worst.color)
                        Text(Report.summary(model.findings))
                    }
                    .font(.system(size: 22, weight: .bold))
                    Text("\(model.findings.count) checks done" + (model.sweep.isEmpty ? ". The virus sweep has not run yet." : ", including the virus sweep.")).foregroundStyle(Theme.quiet)
                }
            }
            .accessibilityElement(children: .combine)
        }
        tiles
        switches
        if !model.attention.isEmpty {
            Text("Take a look").font(.system(size: 14, weight: .semibold))
            FindingList(findings: model.attention)
        }
        if model.sweep.isEmpty { SweepCard() }
    }

    private var tiles: some View {
        let now = model.readings
        return HStack(spacing: 12) {
            tile("Processor", now.temperatures.chip.map { "\(Int($0.rounded())) °C" }, "right now")
            if let battery = now.battery { tile("Battery", battery.capacityPercent.map { "\($0)%" }, "of its original capacity") }
            tile("Free space", model.space.map { readableSize($0.all.free) }, model.space.map { "of \(readableSize($0.all.total))" + ($0.drives > 1 ? " on \($0.drives) drives" : "") } ?? "")
            tile("Storage drive", now.drive.map { "\(100 - min(100, $0.wearPercent))%" }, "of its life left")
        }
    }

    private var switches: some View {
        HStack(spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Live protection").fontWeight(.semibold)
                    let closed = protection.report.refused, asking = protection.report.asking
                    Text(!protection.isOn ? "Off" : !asking.isEmpty ? "Waiting for your answer to macOS" : !closed.isEmpty ? "Cannot look into \(closed.inWords)" : "Checks new files and programs")
                        .foregroundStyle(protection.isOn && !(closed + asking).isEmpty ? Theme.orange : Theme.quiet).lineLimit(1)
                }
                Spacer()
                Toggle("Live protection", isOn: Binding(get: { protection.isOn }, set: { protection.set(on: $0) })).toggleStyle(CozySwitch()).labelsHidden()
            }
            .padding(14).card()
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("VPN").fontWeight(.semibold)
                    Text(vpn.state.isOn ? "On" : vpn.state.isBusy ? "Changing…" : "Off").foregroundStyle(Theme.quiet)
                }
                Spacer()
                Button("Open") { model.page = .vpn }.buttonStyle(QuietButton()).accessibilityLabel("Open the VPN page")
            }
            .padding(14).card()
        }
    }

    private func tile(_ title: String, _ value: String?, _ note: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).foregroundStyle(Theme.quiet)
            Text(value ?? "–").font(.system(size: 21, weight: .bold)).monospacedDigit().lineLimit(1).minimumScaleFactor(0.7)
            Text(value == nil ? "not available" : note).font(.system(size: 11)).foregroundStyle(Theme.quiet).lineLimit(1).minimumScaleFactor(0.8)
        }
        .padding(14).card().accessibilityElement(children: .combine)
    }
}

struct AreaPage: View {
    @EnvironmentObject private var model: Model
    let area: Area

    private var intro: String {
        switch area {
        case .health: return "Heat, cooling, battery, storage and signs of failing hardware."
        case .security: return "The protections that come with macOS, and whether they are on."
        case .connection: return "Your network, and whether anything stands between you and the internet."
        case .sweep: return ""
        }
    }

    var body: some View {
        PageTitle(area.rawValue, intro)
        if model.checks.isEmpty { ProgressView().controlSize(.small) }
        else { FindingList(findings: model.findings(in: area).sorted { ($0.status.needsAttention ? 0 : 1) < ($1.status.needsAttention ? 0 : 1) }) }
        if area == .health { CoolingCard() }
    }
}

struct PageTitle: View {
    let title: String, note: String
    init(_ title: String, _ note: String) { self.title = title; self.note = note }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.system(size: 22, weight: .bold)).accessibilityAddTraits(.isHeader)
            Text(note).foregroundStyle(Theme.quiet)
        }
    }
}

// MARK: Cards with a button

struct CoolingCard: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Cooling test").fontWeight(.semibold)
                    Text("Works the processor hard for \(Model.coolingSeconds) seconds and watches whether heat slows it down. The Mac will get warm.")
                        .foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
                if model.isCoolingTestRunning { Button("Stop") { model.stopCoolingTest() }.buttonStyle(QuietButton()) }
                else { Button("Start test") { model.startCoolingTest() }.buttonStyle(MainButton()) }
            }
            if !model.coolingSamples.isEmpty { TemperatureLine(samples: model.coolingSamples) }
            if let result = model.cooling {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Image(systemName: result.status.symbol).foregroundStyle(result.status.color)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(result.answer)
                        if let advice = result.advice { Text(advice).foregroundStyle(Theme.quiet) }
                    }
                }
            }
        }
        .padding(16).card()
    }
}

/// The processor temperature during the cooling test.
struct TemperatureLine: View {
    let samples: [CoolingTest.Sample]

    var body: some View {
        let points = samples.compactMap { sample in sample.celsius.map { (sample.second, $0) } }
        let top = max(100, points.map(\.1).max() ?? 100), bottom = 20.0
        if let last = points.last {
            VStack(alignment: .leading, spacing: 6) {
                GeometryReader { area in
                    Path { path in
                        for (number, point) in points.enumerated() {
                            let place = CGPoint(x: area.size.width * Double(point.0 - 1) / Double(max(1, Model.coolingSeconds - 1)),
                                                y: area.size.height * (1 - (point.1 - bottom) / (top - bottom)))
                            if number == 0 { path.move(to: place) } else { path.addLine(to: place) }
                        }
                    }
                    .stroke(Theme.accent, style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                }
                .frame(height: 64)
                .overlay(alignment: .bottom) { Rectangle().fill(Theme.line).frame(height: 1) }
                Text("\(Int(last.1.rounded())) °C after \(last.0) seconds. Hottest: \(Int((points.map(\.1).max() ?? 0).rounded())) °C.")
                    .font(.system(size: 11)).monospacedDigit().foregroundStyle(Theme.quiet)
            }
            .accessibilityElement(children: .combine)
        }
    }
}

// MARK: Results

struct FindingList: View {
    let findings: [Finding]

    var body: some View {
        VStack(spacing: 0) {
            ForEach(Array(findings.enumerated()), id: \.element.id) { number, finding in
                if number > 0 { Rectangle().fill(Theme.line).frame(height: 1) }
                FindingRow(finding: finding)
            }
        }
        .card()
    }
}

struct FindingRow: View {
    @EnvironmentObject private var model: Model
    @Environment(\.accessibilityReduceMotion) private var reducesMotion
    let finding: Finding

    var body: some View {
        let isOpen = model.opened.contains(finding.id)
        VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(reducesMotion ? nil : .spring(duration: 0.32, bounce: 0.15)) {
                    if isOpen { model.opened.remove(finding.id) } else { model.opened.insert(finding.id) }
                }
            } label: {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Image(systemName: finding.status.symbol).foregroundStyle(finding.status.color).frame(width: 16)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(finding.title).fontWeight(.semibold)
                        Text(finding.answer).foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 8)
                    Image(systemName: "chevron.right").font(.system(size: 10, weight: .semibold)).foregroundStyle(Theme.quiet)
                        .rotationEffect(.degrees(isOpen ? 90 : 0))
                }
                .multilineTextAlignment(.leading)
                .padding(.horizontal, 14).padding(.vertical, 11)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("\(finding.title). \(finding.status.word). \(finding.answer)")
            .accessibilityHint(isOpen ? "Hides the details" : "Shows the details")
            if isOpen { more.padding(.leading, 40).padding(.trailing, 14).padding(.bottom, 14).transition(.opacity) }
        }
    }

    private var more: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(finding.meaning).foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
            if let advice = finding.advice {
                (Text("What to do: ").fontWeight(.semibold) + Text(advice)).fixedSize(horizontal: false, vertical: true)
            }
            if finding.id == "storage" { DriveSwitches() }
            if !finding.details.isEmpty {
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 16, verticalSpacing: 5) {
                    ForEach(Array(finding.details.enumerated()), id: \.offset) { _, detail in
                        GridRow {
                            Text(detail.label).foregroundStyle(Theme.quiet)
                            Text(detail.value).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                            if let file = detail.file, finding.files.count > 1 { FileMenu(file: file, reason: detail.value) }
                        }
                    }
                }
                .font(.system(size: 12))
            }
            if !finding.actions.isEmpty {
                HStack(spacing: 8) {
                    ForEach(finding.actions, id: \.self) { action in
                        if case .quarantine = action { Button(action.label) { model.perform(action) }.buttonStyle(MainButton()) }
                        else { Button(action.label) { model.perform(action) }.buttonStyle(QuietButton()) }
                    }
                }
            }
        }
    }
}

/// Other drives can count as storage too.
struct DriveSwitches: View {
    @EnvironmentObject private var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Drives that count as your storage").fontWeight(.semibold)
            if let own = model.readings.storage { row("internaldrive", "This Mac", own) { EmptyView() } }
            ForEach(model.allDrives) { drive in
                row("externaldrive", drive.name, drive.isConnected ? drive.space : nil) {
                    Toggle("Count \(drive.name) as storage", isOn: Binding(get: { model.counts(drive) }, set: { model.set(drive, counts: $0) })).toggleStyle(CozySwitch()).labelsHidden()
                }
            }
            if model.allDrives.isEmpty { Text("Plug in a drive, and it shows up here.").foregroundStyle(Theme.quiet) }
        }
        .padding(12).frame(maxWidth: 420, alignment: .leading)
        .background(Theme.background, in: RoundedRectangle(cornerRadius: Theme.smallCorner))
    }

    private func row(_ symbol: String, _ name: String, _ space: Storage?, @ViewBuilder _ control: () -> some View) -> some View {
        HStack(spacing: 10) {
            Image(systemName: symbol).foregroundStyle(Theme.quiet).frame(width: 20)
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(name).fontWeight(.medium).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 8)
                    Text(space.map { "\(readableSize($0.free)) free of \(readableSize($0.total))" } ?? "Not plugged in").font(.system(size: 11)).foregroundStyle(Theme.quiet).lineLimit(1)
                }
                if let space {
                    Capsule().fill(Theme.line).frame(height: 6).overlay(alignment: .leading) {
                        GeometryReader { area in Capsule().fill(Theme.button).frame(width: max(6, area.size.width * (1 - Double(space.free) / Double(max(1, space.total))))) }
                    }
                }
            }
            .accessibilityElement(children: .combine)
            control().frame(width: 44)
        }
        .frame(minHeight: 30)
    }
}

/// What can be done with one of several suspicious files
struct FileMenu: View {
    @EnvironmentObject private var model: Model
    let file: String, reason: String

    var body: some View {
        if FileManager.default.fileExists(atPath: file) {
            Menu {
                Button("Show in Finder") { model.perform(.showInFinder(file)) }
                Button("Move to quarantine") { model.perform(.quarantine([file], reason: reason)) }
            } label: { Image(systemName: "ellipsis.circle") }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().accessibilityLabel("Actions for \(file.lastPart)")
        } else { Text("moved").foregroundStyle(Theme.quiet) }
    }
}

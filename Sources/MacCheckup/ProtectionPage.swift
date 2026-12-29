import CheckupCore
import SwiftUI
import UniformTypeIdentifiers

struct ProtectionPage: View {
    @EnvironmentObject private var model: Model
    @EnvironmentObject private var protection: ProtectionModel

    var body: some View {
        PageTitle("Virus protection", "Finds known viruses, and files that behave like one.")
        LiveCard()
        SweepCard()
        if !model.sweep.isEmpty { FindingList(findings: model.findings(in: .sweep)) }
        FileCheck()
        if !protection.items.isEmpty { QuarantineList() }
        if let problem = protection.problem { ProblemText(problem) }
    }
}

struct LiveCard: View {
    @EnvironmentObject private var model: Model
    @EnvironmentObject private var protection: ProtectionModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SwitchRow("Live protection", text, isOn: Binding(get: { protection.isOn }, set: { protection.set(on: $0) }))
            if protection.isOn {
                if !protection.report.refused.isEmpty {
                    HStack(spacing: 12) {
                        ProblemText("macOS does not let Mac Checkup look into \(protection.report.refused.inWords). New files there are not checked.", isFramed: false)
                        Spacer(minLength: 0)
                        Button("Open Settings") { model.perform(.openSettings("com.apple.settings.PrivacySecurity.extension?Privacy_FilesAndFolders")) }.buttonStyle(QuietButton())
                    }
                }
                Rectangle().fill(Theme.line).frame(height: 1)
                SwitchRow("Move known viruses to quarantine right away", "Otherwise Mac Checkup asks you first.", isOn: $protection.actsAlone)
                HStack(spacing: 12) {
                    Text("It works while Mac Checkup is open, also without its window. To have it always, add Mac Checkup to the login items.")
                        .foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                    Button("Login items…") { model.perform(.openSettings("com.apple.LoginItems-Settings.extension")) }.buttonStyle(QuietButton())
                }
            }
        }
        .padding(16).card()
    }

    private var text: String {
        guard protection.isOn else { return "Checks new files in Downloads, Desktop and Applications as soon as they arrive, and every program that starts." }
        let report = protection.report
        guard report.asking.isEmpty else { return "On. macOS is asking whether Mac Checkup may look into \(report.asking.inWords). Choose Allow, or new files there cannot be checked." }
        guard report.looked > 0 else { return "On. Waiting for new files and programs." }
        return "On. \(counted(report.looked, "file or program", "files and programs")) checked" + (report.latest.map { ", the last one was \($0.visible)." } ?? ".")
    }
}

struct SweepCard: View {
    @EnvironmentObject private var model: Model
    @State private var everything = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Virus sweep").fontWeight(.semibold)
                    if let progress = model.sweepProgress {
                        Text(progress.step).foregroundStyle(Theme.quiet).lineLimit(1).truncationMode(.middle)
                        SweepBar(fraction: progress.fraction)
                    } else {
                        Text("Looks at startup items, apps, running programs, Downloads, Desktop and the usual hiding places. It only reads, and sends nothing anywhere.")
                            .foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 0)
                if model.sweepProgress != nil { Button("Stop") { model.stopSweep() }.buttonStyle(QuietButton()).disabled(model.isStoppingSweep) }
                else { Button(model.sweep.isEmpty ? "Start sweep" : "Sweep again") { model.startSweep(everything: everything) }.buttonStyle(MainButton()) }
            }
            if model.sweepProgress == nil {
                Toggle(isOn: $everything) { Text("Look at every file that can run. This takes several minutes.") }.toggleStyle(.checkbox)
                if everything, !WholeMac.hasFullAccess {
                    HStack(spacing: 12) {
                        Text("macOS guards some private folders, such as Mail and the data of other apps. They are left out unless you allow Full Disk Access.")
                            .foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 0)
                        Button("Open Settings") { model.perform(.openSettings("com.apple.settings.PrivacySecurity.extension?Privacy_AllFiles")) }.buttonStyle(QuietButton())
                    }
                }
            }
        }
        .padding(16).card()
    }
}

/// Drop a file here to check it.
struct FileCheck: View {
    @EnvironmentObject private var model: Model
    @State private var isPicking = false
    @State private var isOver = false

    var body: some View {
        VStack(spacing: 10) {
            Text(model.isCheckingChosen ? "Checking…" : "Not sure about a file? Drop it here.")
            if model.isCheckingChosen { Button("Stop") { model.stopChosen() }.buttonStyle(QuietButton()) }
            else { Button("Choose a file…") { isPicking = true }.buttonStyle(QuietButton()) }
        }
        .frame(maxWidth: .infinity).padding(.vertical, 20)
        .background(isOver ? Theme.accent.opacity(0.1) : .clear, in: RoundedRectangle(cornerRadius: Theme.corner))
        .overlay(RoundedRectangle(cornerRadius: Theme.corner).stroke(isOver ? Theme.accent : Theme.off, style: StrokeStyle(lineWidth: 1.5, dash: [5, 4])))
        .dropDestination(for: URL.self) { files, _ in model.check(chosen: files); return true } isTargeted: { isOver = $0 }
        .fileImporter(isPresented: $isPicking, allowedContentTypes: [.item, .folder, .applicationBundle], allowsMultipleSelection: true) { result in
            if let files = try? result.get() { model.check(chosen: files) }
        }
        CommandCheck()
        if let chosen = model.chosen {
            FindingList(findings: [chosen] + [model.secondOpinion].compactMap { $0 })
            if model.canAskForOpinion {
                HStack(spacing: 12) {
                    Text("A public list knows what many antivirus programs think of a file. Asking sends the file's fingerprint to Team Cymru, but not the file or its name.")
                        .foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                    Button(model.isAskingForOpinion ? "Asking…" : "Ask for a second opinion") { model.askForOpinion() }.buttonStyle(QuietButton()).disabled(model.isAskingForOpinion)
                }
            }
        }
    }
}

/// Paste a command here to see what it does.
struct CommandCheck: View {
    @State var command = ""
    @State private var finding: Finding?

    var body: some View {
        TextField("", text: $command, prompt: Text("Or paste a command that a website wants you to run").font(.system(size: 13)), axis: .vertical).lineLimit(1...4)
            .textFieldStyle(.plain).font(.system(size: 12, design: .monospaced)).autocorrectionDisabled()
            .padding(10).background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.corner))
            .overlay(RoundedRectangle(cornerRadius: Theme.corner).stroke(Theme.line))
            .accessibilityLabel("Command to check")
            .task(id: command) {
                let text = command
                finding = await Task.detached { Command.judge(text) }.value
            }
        if let finding { FindingList(findings: [finding]) }
    }
}

struct QuarantineList: View {
    @EnvironmentObject private var protection: ProtectionModel
    @State private var toDelete: Quarantine.Item?
    @State private var toRestore: Quarantine.Item?

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Quarantine").font(.system(size: 14, weight: .semibold)).accessibilityAddTraits(.isHeader)
            Text("These files are locked away and can do no harm.").foregroundStyle(Theme.quiet)
        }
        VStack(spacing: 0) {
            ForEach(protection.items) { item in
                if item != protection.items.first { Rectangle().fill(Theme.line).frame(height: 1) }
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.name.visible).fontWeight(.semibold).lineLimit(1).truncationMode(.middle)
                        Text("\(item.reason). From \((item.path as NSString).deletingLastPathComponent.tilde), \(item.date.formatted(date: .abbreviated, time: .shortened))")
                            .foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 8)
                    Button("Put back…") { toRestore = item }.buttonStyle(QuietButton()).accessibilityLabel("Put \(item.name.visible) back")
                    Button("Delete…") { toDelete = item }.buttonStyle(QuietButton()).accessibilityLabel("Delete \(item.name.visible)")
                }
                .padding(.horizontal, 14).padding(.vertical, 11)
            }
        }
        .card().disabled(protection.isWorking)
        .confirmationDialog("Delete “\(toDelete?.name ?? "")” for good?", isPresented: present($toDelete), presenting: toDelete) { item in
            Button("Delete", role: .destructive) { protection.delete(item) }
        } message: { _ in Text("This cannot be undone.") }
        .confirmationDialog("Put “\(toRestore?.name ?? "")” back?", isPresented: present($toRestore), presenting: toRestore) { item in
            Button("Put back") { protection.restore(item) }
        } message: { item in Text("It was moved here for this reason: \(item.reason). Put it back only if you are sure that it is harmless.") }
    }

    private func present(_ item: Binding<Quarantine.Item?>) -> Binding<Bool> { Binding(get: { item.wrappedValue != nil }, set: { if !$0 { item.wrappedValue = nil } }) }
}

// MARK: Small parts

struct SwitchRow: View {
    let title: String, note: String
    @Binding var isOn: Bool
    init(_ title: String, _ note: String, isOn: Binding<Bool>) { (self.title, self.note, _isOn) = (title, note, isOn) }

    var body: some View {
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 4) {
                Text(title).fontWeight(.semibold)
                Text(note).foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityHidden(true)
            Spacer(minLength: 0)
            Toggle(title, isOn: $isOn).toggleStyle(CozySwitch()).labelsHidden().accessibilityHint(note)
        }
    }
}

extension [String] {
    /// "Desktop, Documents and Downloads"
    var inWords: String { count > 1 ? dropLast().joined(separator: ", ") + " and " + self[count - 1] : first ?? "" }
}

struct ProblemText: View {
    let text: String, isFramed: Bool
    init(_ text: String, isFramed: Bool = true) { (self.text, self.isFramed) = (text, isFramed) }

    var body: some View {
        if isFramed { content.padding(14).card() } else { content }
    }

    private var content: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: Status.warning.symbol).foregroundStyle(Theme.orange)
            Text(text).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
}

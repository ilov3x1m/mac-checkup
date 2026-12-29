import AppKit
import CheckupCore
import SwiftUI

/// A small window in the corner that stays in front until it is answered. It never takes the keyboard,
/// so nobody can answer it by accident while typing somewhere else.
@MainActor
final class AlertWindow {
    private var panel: NSPanel?

    func show(_ model: ProtectionModel) {
        let panel = panel ?? make(model)
        self.panel = panel
        place(panel)
        panel.orderFrontRegardless()
    }

    func close() {
        panel?.orderOut(nil)
        panel = nil
    }

    func make(_ model: ProtectionModel) -> NSPanel {
        let panel = NSPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: true)
        (panel.level, panel.isFloatingPanel, panel.hidesOnDeactivate, panel.hasShadow, panel.backgroundColor, panel.isOpaque) = (.floating, true, false, true, .clear, false)
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.isReleasedWhenClosed = false
        panel.setAccessibilityLabel("Mac Checkup found something")
        let view = NSHostingView(rootView: AlertList(onResize: { [weak self] in if let panel = self?.panel { self?.place(panel) } }).environmentObject(model))
        view.sizingOptions = [.intrinsicContentSize]        // without it, the size is zero and nobody sees the window
        panel.contentView = view
        return panel
    }

    /// The top right corner of the screen in use
    func place(_ panel: NSPanel) {
        guard let view = panel.contentView, let screen = (NSScreen.main ?? NSScreen.screens.first)?.visibleFrame else { return }
        view.layoutSubtreeIfNeeded()
        let size = view.fittingSize
        panel.setFrame(NSRect(x: screen.maxX - size.width - 16, y: screen.maxY - size.height - 16, width: size.width, height: size.height), display: true)
    }
}

struct AlertList: View {
    @EnvironmentObject private var model: ProtectionModel
    var onResize: () -> Void = {}
    static let most = 3

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(model.alerts.prefix(Self.most).enumerated()), id: \.element.id) { number, alert in
                if number > 0 { Rectangle().fill(Theme.line).frame(height: 1) }
                AlertRow(alert: alert).padding(16)
            }
            if model.alerts.count > Self.most {
                Rectangle().fill(Theme.line).frame(height: 1)
                HStack {
                    Text("and \(model.alerts.count - Self.most) more").foregroundStyle(Theme.quiet)
                    Spacer()
                    Button("Keep all") { model.closeAll() }.buttonStyle(QuietButton())
                }
                .padding(.horizontal, 16).padding(.vertical, 10)
            }
            if let problem = model.problem {
                Text(problem).foregroundStyle(Theme.red).fixedSize(horizontal: false, vertical: true).padding([.horizontal, .bottom], 16)
            }
        }
        .frame(width: 400, alignment: .leading)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.corner))
        .overlay(RoundedRectangle(cornerRadius: Theme.corner).stroke(Theme.line, lineWidth: 1.5))
        .foregroundStyle(Theme.text).font(.system(size: 13)).fontDesign(.rounded)
        .onChange(of: model.alerts) { DispatchQueue.main.async(execute: onResize) }
        .onChange(of: model.problem) { DispatchQueue.main.async(execute: onResize) }
    }
}

struct AlertRow: View {
    @EnvironmentObject private var model: ProtectionModel
    let alert: ProtectionModel.Alert

    var body: some View {
        let status: Status = alert.item != nil || alert.isStopped ? .good : alert.isVirus ? .problem : .warning
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: status.symbol).foregroundStyle(status.color).font(.system(size: 16))
            VStack(alignment: .leading, spacing: 6) {
                Text(title).font(.system(size: 14, weight: .semibold))
                Text(alert.hits[0].path.lastPart).fontWeight(.medium).lineLimit(2)
                Text(text).foregroundStyle(Theme.quiet).fixedSize(horizontal: false, vertical: true)
                HStack(spacing: 8) {
                    if let item = alert.item {
                        Button("OK") { model.close(alert) }.buttonStyle(MainButton())
                        Button("Put back") { model.restore(item) }.buttonStyle(QuietButton())
                    } else if alert.isStopped {
                        Button("OK") { model.close(alert) }.buttonStyle(MainButton())
                    } else if alert.startedBy != nil {
                        Button("Stop it") { model.stop(alert) }.buttonStyle(MainButton())
                        Button("Let it run") { model.close(alert) }.buttonStyle(QuietButton())
                    } else {
                        Button("Move to quarantine") { model.move(alert) }.buttonStyle(MainButton())
                        Button("Show") { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: alert.path)]) }.buttonStyle(QuietButton())
                        Button("Keep") { model.close(alert) }.buttonStyle(QuietButton())
                    }
                }
                .disabled(model.isWorking).padding(.top, 4)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .contain)
    }

    private var title: String {
        if alert.item != nil { return "Moved to quarantine" }
        if alert.isStopped { return "Script stopped" }
        return alert.startedBy == nil ? (alert.isVirus ? "Virus found" : "Suspicious file") : alert.isVirus ? "Virus started" : "Suspicious script started"
    }

    private var text: String {
        if alert.item != nil { return "It is locked away and can do no harm. You can delete it or put it back in Mac Checkup." }
        if alert.isStopped { return "If you typed your password into its box, change it now." }
        if let origin = alert.hits[0].origin { return "\(origin). \(alert.reason). If a box asks for your password, do not type it." }
        let place = "In \((alert.path as NSString).deletingLastPathComponent.tilde)" + (alert.hits[0].inside.map { ", inside it: \($0.visible)" } ?? "") + ". "
        guard alert.isVirus else { return place + alert.reason + ". Do not run it unless you understand it, especially if a website told you to." }
        // Apple's rules have names like XProtect_MACOS_ABC. Other reasons are sentences.
        return place + (alert.reason.contains(" ") ? alert.reason : "It matches a known virus: \(alert.reason)") + ". Do not open it."
    }
}

extension String {
    var lastPart: String { (self as NSString).lastPathComponent.visible }
    /// Your own folder is shown as "~".
    var tilde: String { (self as NSString).abbreviatingWithTildeInPath.visible }
}

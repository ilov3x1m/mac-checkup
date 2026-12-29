import AppKit
import CheckupCore
import Combine
import ServiceManagement
import SwiftUI

/// Everything the jet needs to know, at one moment.
struct Situation: Equatable {
    var mood = Mood.busy
    var summary: String?            // nil until the first checks are done
    var isChecking = false
    var isSweeping = false
    var isStoppingSweep = false
    var isProtected = false
    var isVPNOn = false
    var isVPNBusy = false
    var hasVPNProblem = false

    @MainActor init(_ model: Model, _ vpn: VPNModel, _ protection: ProtectionModel) {
        let findings = model.findings
        summary = model.checks.isEmpty ? nil : Report.summary(findings)
        (isChecking, isSweeping, isStoppingSweep) = (model.isChecking, model.sweepProgress != nil, model.isStoppingSweep)
        (isProtected, isVPNOn, isVPNBusy, hasVPNProblem) = (protection.isOn, vpn.state.isOn, vpn.state.isBusy, vpn.problem != nil)
        mood = .of(hasAlerts: protection.alerts.contains { $0.item == nil && !$0.isStopped },
                   isBusy: model.isChecking || isSweeping || model.isCheckingChosen || model.isCoolingTestRunning,
                   worst: vpn.isBlocked ? .problem : findings.map(\.status).max(), isProtected: protection.isOn)
    }
    init() {}

    /// What the jet says when something has changed. Most changes deserve no words.
    static func remark(from old: Situation, to new: Situation) -> String? {
        if old.isVPNOn != new.isVPNOn {
            if new.isVPNOn { return "The VPN is on. Under the radar!" }
            return new.hasVPNProblem ? "The VPN stopped. Click me to see why." : "The VPN is off."
        }
        if old.isVPNBusy, !new.isVPNBusy, new.hasVPNProblem { return "The VPN did not start. Click me to see why." }
        if old.isSweeping, !new.isSweeping {
            if old.isStoppingSweep { return "I stopped the sweep." }
            return "The sweep is done. " + (new.summary.map { $0 + "." } ?? "")
        }
        if old.isProtected != new.isProtected { return new.isProtected ? "I'm awake! I check every new file now." : "Live protection is off, so I take a nap." }
        if old.isChecking, !new.isChecking, let summary = new.summary, summary != old.summary { return summary + "." }
        return nil
    }
}

/// The jet in the corner of the desktop. A click opens a small card with the most important switches.
@MainActor
final class Companion: NSObject, ObservableObject {
    enum Corner: String, CaseIterable {
        case bottomRight, bottomLeft, topRight, topLeft
        var isRight: Bool { self == .bottomRight || self == .topRight }
        var isTop: Bool { self == .topRight || self == .topLeft }
        var alignment: Alignment { isTop ? (isRight ? .topTrailing : .topLeading) : (isRight ? .bottomTrailing : .bottomLeading) }
        var anchor: UnitPoint { isTop ? (isRight ? .topTrailing : .topLeading) : (isRight ? .bottomTrailing : .bottomLeading) }

        /// The corner of the screen that is closest to a point
        static func nearest(to point: NSPoint, in screen: NSRect) -> Corner {
            point.y > screen.midY ? (point.x > screen.midX ? .topRight : .topLeft) : (point.x > screen.midX ? .bottomRight : .bottomLeft)
        }
        func origin(of size: NSSize, in screen: NSRect, margin: CGFloat) -> NSPoint {
            NSPoint(x: isRight ? screen.maxX - size.width - margin : screen.minX + margin, y: isTop ? screen.maxY - size.height - margin : screen.minY + margin)
        }
    }

    @Published private(set) var situation = Situation()
    @Published private(set) var isShown = false
    @Published private(set) var isOpen = false
    @Published private(set) var message: String?
    @Published private(set) var isWaving = false
    @Published private(set) var corner: Corner
    private(set) var staysInFront: Bool
    private(set) var isDark: Bool

    static let size: CGFloat = 112
    private let model: Model, vpn: VPNModel, protection: ProtectionModel, settings: UserDefaults?
    private var body: NSPanel?, bubble: NSPanel?
    private var watching: [AnyCancellable] = []
    private var clicksElsewhere: Any?
    private var silence: Task<Void, Never>?

    init(_ model: Model, _ vpn: VPNModel, _ protection: ProtectionModel, settings: UserDefaults? = .standard) {
        (self.model, self.vpn, self.protection, self.settings) = (model, vpn, protection, settings)
        corner = settings?.string(forKey: "CompanionCorner").flatMap(Corner.init) ?? .bottomRight
        staysInFront = settings?.object(forKey: "CompanionStaysInFront") as? Bool ?? true
        isDark = settings?.bool(forKey: "DarkColors") ?? false
        super.init()
        Publishers.Merge3(model.objectWillChange, vpn.objectWillChange, protection.objectWillChange)
            .receive(on: DispatchQueue.main)            // it says "will change", so look a moment later
            .sink { [weak self] in MainActor.assumeIsolated { self?.look() } }
            .store(in: &watching)
        NotificationCenter.default.publisher(for: NSApplication.didChangeScreenParametersNotification)
            .sink { [weak self] _ in MainActor.assumeIsolated { self?.place() } }
            .store(in: &watching)
    }

    /// The app is beige, also on a Mac in dark mode, unless somebody prefers it dark.
    var appearance: NSAppearance? { NSAppearance(named: isDark ? .darkAqua : .aqua) }

    /// When the app opens. The jet is there unless somebody has hidden it.
    func start() { if settings?.object(forKey: "CompanionIsShown") as? Bool ?? true { show() } }

    func set(shown: Bool) {
        settings?.set(shown, forKey: "CompanionIsShown")
        shown ? show() : hide()
    }

    func look() {
        let now = Situation(model, vpn, protection)
        guard now != situation else { return }
        let words = Situation.remark(from: situation, to: now)
        situation = now
        if let words { say(words) }
    }

    func say(_ words: String) {
        guard isShown, !isOpen else { return }
        message = words
        silence?.cancel()
        silence = Task { [weak self] in
            try? await Task.sleep(for: .seconds(6))
            if !Task.isCancelled { self?.message = nil }
            try? await Task.sleep(for: .seconds(0.4))
            if !Task.isCancelled { self?.tidyUp() }
        }
        showBubble()
    }

    func toggle() { isOpen ? close() : open() }

    private func open() {
        silence?.cancel()
        (isOpen, message) = (true, nil)
        // Old results would make the jet look calmer or more worried than it should.
        if let date = model.checkedAt, date.timeIntervalSinceNow < -3600 { model.check() }
        showBubble()
        clicksElsewhere = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown]) { [weak self] _ in MainActor.assumeIsolated { self?.close() } }
    }

    func close() {
        guard isOpen else { return }
        isOpen = false
        clicksElsewhere.map(NSEvent.removeMonitor)
        clicksElsewhere = nil
        Task { try? await Task.sleep(for: .seconds(0.4)); tidyUp() }
    }

    // MARK: Windows

    private func show() {
        guard body == nil else { return }
        let panel = Self.panel(name: Mascot.name), host = BodyHost(rootView: CompanionBody(companion: self))
        host.onClick = { [weak self] in self?.toggle() }
        host.onHover = { [weak self] in self?.isWaving = $0 }
        host.onMove = { [weak self] in self?.placeBubble() }
        host.onDrop = { [weak self] in self?.drop() }
        host.makeMenu = { [weak self] in self?.menu() }
        panel.contentView = host
        body = panel
        (isShown, situation) = (true, Situation(model, vpn, protection))
        place()
        panel.orderFrontRegardless()
    }

    func hide() {
        close()
        silence?.cancel()
        for panel in [body, bubble] { panel?.orderOut(nil) }
        (body, bubble, message, isShown, isWaving) = (nil, nil, nil, false, false)
    }

    private func showBubble() {
        guard let body else { return }
        if bubble == nil {
            let panel = Self.panel(name: "\(Mascot.name)'s card")
            let content = CompanionBubble(companion: self) { [weak self] in self?.placeBubble($0) }
            panel.contentView = EagerHost(rootView: AnyView(content.environmentObject(model).environmentObject(vpn).environmentObject(protection)))
            bubble = panel
        }
        bubble?.level = body.level
        placeBubble()
        bubble?.orderFrontRegardless()
    }

    private func tidyUp() { if !isOpen, message == nil { bubble?.orderOut(nil) } }

    /// Never takes the keyboard, so it cannot disturb anybody who is typing.
    private static func panel(name: String) -> NSPanel {
        let panel = NSPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: true)
        (panel.hidesOnDeactivate, panel.hasShadow, panel.backgroundColor, panel.isOpaque, panel.isReleasedWhenClosed) = (false, false, .clear, false, false)
        panel.collectionBehavior = [.canJoinAllSpaces, .stationary, .ignoresCycle]       // on every desktop, but not over films in full screen
        panel.setAccessibilityLabel(name)
        return panel
    }

    private var screen: NSRect? { (body?.screen ?? NSScreen.main ?? NSScreen.screens.first)?.visibleFrame }

    /// Where the jet and its card are, for the tests
    var frames: (body: NSRect?, bubble: NSRect?) { (body?.frame, bubble?.isVisible == true ? bubble?.frame : nil) }

    private func place(isAnimated: Bool = false) {
        guard let body, let screen else { return }
        body.level = staysInFront ? .floating : NSWindow.Level(rawValue: Int(CGWindowLevelForKey(.desktopIconWindow)) + 1)
        let size = NSSize(width: Self.size, height: Self.size)
        body.setFrame(NSRect(origin: corner.origin(of: size, in: screen, margin: 10), size: size), display: true, animate: isAnimated && !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion)
        placeBubble()
    }

    /// The card is above the jet, or below its computer.
    private func placeBubble(_ size: NSSize? = nil) {
        guard let bubble, let body else { return }
        let size = size ?? bubble.frame.size
        bubble.setFrame(NSRect(x: corner.isRight ? body.frame.maxX - size.width : body.frame.minX, y: corner.isTop ? body.frame.minY - size.height + 4 : body.frame.maxY - 4,
                               width: size.width, height: size.height), display: true)
    }

    /// After it was dragged somewhere, the jet flies into the nearest corner.
    private func drop() {
        guard let body, let screen else { return }
        corner = .nearest(to: NSPoint(x: body.frame.midX, y: body.frame.midY), in: screen)
        settings?.set(corner.rawValue, forKey: "CompanionCorner")
        place(isAnimated: true)
    }

    // MARK: Menu

    func menu() -> NSMenu {
        let menu = NSMenu()
        func add(_ title: String, _ action: Selector, isOn: Bool = false) {
            let item = menu.addItem(withTitle: title, action: action, keyEquivalent: "")
            (item.target, item.state) = (self, isOn ? .on : .off)
        }
        add("Open Mac Checkup", #selector(openWindow))
        menu.addItem(.separator())
        add("Stay in Front of Windows", #selector(switchFront), isOn: staysInFront)
        add("Dark Colors", #selector(switchColors), isOn: isDark)
        add("Open When I Log In", #selector(switchLogin), isOn: SMAppService.mainApp.status == .enabled)
        add("Hide \(Mascot.name)", #selector(hideForNow))
        menu.addItem(.separator())
        add("Quit Mac Checkup", #selector(quit))
        return menu
    }

    @objc private func openWindow() { Shared.openWindow() }
    @objc private func hideForNow() { set(shown: false) }
    @objc private func quit() { NSApp.terminate(nil) }
    @objc private func switchFront() {
        staysInFront.toggle()
        settings?.set(staysInFront, forKey: "CompanionStaysInFront")
        place()
    }
    @objc private func switchColors() {
        isDark.toggle()
        settings?.set(isDark, forKey: "DarkColors")
        NSApp.appearance = appearance
    }
    /// Only ever happens on a click, because it changes a setting of macOS.
    @objc private func switchLogin() {
        do {
            if SMAppService.mainApp.status == .enabled { try SMAppService.mainApp.unregister(); say("I no longer open when you log in.") }
            else { try SMAppService.mainApp.register(); say("See you at the next login!") }
        } catch {
            say("macOS wants you to allow this in its settings.")
            SMAppService.openSystemSettingsLoginItems()
        }
    }

    /// Shows made-up values, for pictures and tests.
    func show(_ situation: Situation, isOpen: Bool = false, message: String? = nil) { (self.situation, self.isOpen, self.message, isShown) = (situation, isOpen, message, true) }
}

/// Takes the first click even if another app is in front.
final class EagerHost: NSHostingView<AnyView> {
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
}

/// Tells a click from a drag, which SwiftUI cannot do while the window itself is moving.
final class BodyHost: NSHostingView<CompanionBody> {
    var onClick: () -> Void = {}, onMove: () -> Void = {}, onDrop: () -> Void = {}, onHover: (Bool) -> Void = { _ in }, makeMenu: () -> NSMenu? = { nil }
    var mouse: () -> NSPoint = { NSEvent.mouseLocation }          // the tests bring a mouse of their own
    private var start: (mouse: NSPoint, window: NSPoint)?
    private var isDragging = false

    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    override func hitTest(_ point: NSPoint) -> NSView? { super.hitTest(point) == nil ? nil : self }
    override func menu(for event: NSEvent) -> NSMenu? { makeMenu() }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        for area in trackingAreas where area.owner === self && area.userInfo?["hover"] != nil { removeTrackingArea(area) }
        addTrackingArea(NSTrackingArea(rect: .zero, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect], owner: self, userInfo: ["hover": true]))
    }
    override func mouseEntered(with event: NSEvent) { onHover(true) }
    override func mouseExited(with event: NSEvent) { onHover(false) }

    override func mouseDown(with event: NSEvent) {
        if event.modifierFlags.contains(.control) { super.mouseDown(with: event); return }
        (start, isDragging) = (window.map { (mouse(), $0.frame.origin) }, false)
    }
    override func mouseDragged(with event: NSEvent) {
        guard let start, let window else { return }
        let now = mouse(), x = now.x - start.mouse.x, y = now.y - start.mouse.y
        if hypot(x, y) > 4 { isDragging = true }
        guard isDragging else { return }
        window.setFrameOrigin(NSPoint(x: start.window.x + x, y: start.window.y + y))
        onMove()
    }
    override func mouseUp(with event: NSEvent) {
        guard start != nil else { return }
        isDragging ? onDrop() : onClick()
        (start, isDragging) = (nil, false)
    }
}

// MARK: Views

struct CompanionBody: View {
    @ObservedObject var companion: Companion

    var body: some View {
        let now = companion.situation
        Mascot(mood: now.mood, isVPNOn: now.isVPNOn, isWaving: companion.isWaving || companion.message != nil, size: Companion.size - 12)        // room to climb
            .frame(width: Companion.size, height: Companion.size)
            .contentShape(Rectangle())
            .accessibilityAddTraits(.isButton)
            .accessibilityHint("Opens a card with the most important switches")
            .accessibilityAction { companion.toggle() }
            .accessibilityAction(named: "Open Mac Checkup") { Shared.openWindow() }
    }
}

/// Either the card, or a few words that go away by themselves
struct CompanionBubble: View {
    @ObservedObject var companion: Companion
    let onResize: (NSSize) -> Void
    @Environment(\.accessibilityReduceMotion) private var reducesMotion

    var body: some View {
        let appear = reducesMotion ? AnyTransition.opacity : .scale(scale: 0.8, anchor: companion.corner.anchor).combined(with: .opacity)
        ZStack(alignment: companion.corner.alignment) {
            if companion.isOpen { CompanionCard(companion: companion).transition(appear) }
            else if let message = companion.message {
                Button { companion.toggle() } label: {
                    Text(message).font(.system(size: 13, weight: .medium)).fixedSize(horizontal: false, vertical: true).multilineTextAlignment(.leading)
                        .frame(maxWidth: 210, alignment: .leading).fixedSize(horizontal: true, vertical: false)
                        .padding(.horizontal, 14).padding(.vertical, 10).modifier(Paper())
                }
                .buttonStyle(.plain).transition(appear)
            }
        }
        .padding(12)                                    // room for the shadow
        .frame(minWidth: 40, minHeight: 40, alignment: companion.corner.alignment)
        .fixedSize()
        .onGeometryChange(for: CGSize.self) { $0.size } action: { onResize($0) }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: companion.corner.alignment)
        .animation(reducesMotion ? .easeOut(duration: 0.15) : .spring(duration: 0.35, bounce: 0.35), value: companion.isOpen)
        .animation(reducesMotion ? .easeOut(duration: 0.15) : .spring(duration: 0.35, bounce: 0.35), value: companion.message)
        .foregroundStyle(Theme.text).font(.system(size: 13)).fontDesign(.rounded)
    }
}

/// The background of everything that floats
struct Paper: ViewModifier {
    func body(content: Content) -> some View {
        content.background { RoundedRectangle(cornerRadius: Theme.corner).fill(Theme.card).shadow(color: .black.opacity(0.2), radius: 6, y: 3) }
            .overlay(RoundedRectangle(cornerRadius: Theme.corner).stroke(Theme.line, lineWidth: 1.5))
    }
}

struct CompanionCard: View {
    @ObservedObject var companion: Companion
    @EnvironmentObject private var model: Model
    @EnvironmentObject private var vpn: VPNModel
    @EnvironmentObject private var protection: ProtectionModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headline
            numbers
            Rectangle().fill(Theme.line).frame(height: 1)
            row("Live protection", protection.isOn ? "Checks new files and programs" : "Off") {
                Toggle("Live protection", isOn: Binding(get: { protection.isOn }, set: { protection.set(on: $0) })).toggleStyle(CozySwitch()).labelsHidden()
            }
            row("VPN", vpnText) {
                if vpn.saved?.config == nil, !vpn.state.isBusy { Button("Set up") { show(.vpn) }.buttonStyle(QuietButton()) }
                else {
                    Toggle("VPN", isOn: Binding(get: { vpn.state.isBusy && vpn.state != .stopping }, set: { $0 ? vpn.switchOn() : vpn.switchOff() }))
                        .toggleStyle(CozySwitch()).labelsHidden().disabled(vpn.state == .stopping)
                }
            }
            if let problem = vpn.problem { ProblemText(problem, isFramed: false).font(.system(size: 12)) }
            if let progress = model.sweepProgress {
                row("Virus sweep", progress.step) { Button("Stop") { model.stopSweep() }.buttonStyle(QuietButton()).disabled(model.isStoppingSweep) }
                SweepBar(fraction: progress.fraction)
            } else {
                row("Virus sweep", model.sweep.isEmpty ? "Not done yet" : "Done") { Button("Sweep") { model.startSweep() }.buttonStyle(QuietButton()).accessibilityLabel("Start the virus sweep") }
            }
            Button { show(.overview) } label: { Text("Open Mac Checkup").frame(maxWidth: .infinity) }.buttonStyle(MainButton())
        }
        .padding(16).frame(width: 292).modifier(Paper())
        .task { await model.watchTemperature() }
    }

    private var headline: some View {
        HStack(alignment: .top, spacing: 8) {
            let worst = model.attention.first?.status ?? .good
            if !model.checks.isEmpty { Image(systemName: worst.symbol).foregroundStyle(worst.color).font(.system(size: 15, weight: .semibold)) }
            VStack(alignment: .leading, spacing: 2) {
                Text(companion.situation.summary ?? "Checking your Mac…").font(.system(size: 15, weight: .bold)).fixedSize(horizontal: false, vertical: true)
                Text(model.isChecking ? "Checking…" : model.checkedAt.map { "Checked at \($0.formatted(date: .omitted, time: .shortened))" } ?? "").font(.system(size: 11)).foregroundStyle(Theme.quiet)
            }
            Spacer(minLength: 0)
            Button { model.check() } label: { Image(systemName: "arrow.clockwise").font(.system(size: 12, weight: .bold)).foregroundStyle(Theme.quiet).frame(width: 24, height: 24).contentShape(Rectangle()) }
                .buttonStyle(.plain).disabled(model.isChecking).accessibilityLabel("Check again").help("Check again")
        }
    }

    private var numbers: some View {
        HStack(spacing: 8) {
            number(model.readings.temperatures.chip.map { "\(Int($0.rounded())) °C" }, "Processor")
            if let battery = model.readings.battery?.capacityPercent { number("\(battery)%", "Battery") }
            number(model.space.map { readableSize($0.all.free) }, "Free")
        }
    }

    private func number(_ value: String?, _ title: String) -> some View {
        VStack(spacing: 1) {
            Text(value ?? "–").font(.system(size: 14, weight: .bold)).monospacedDigit().lineLimit(1).minimumScaleFactor(0.7)
            Text(title).font(.system(size: 11)).foregroundStyle(Theme.quiet)
        }
        .frame(maxWidth: .infinity).padding(.vertical, 7).background(Theme.background, in: RoundedRectangle(cornerRadius: Theme.smallCorner))
        .accessibilityElement(children: .combine)
    }

    private func row(_ title: String, _ note: String, @ViewBuilder _ control: () -> some View) -> some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 1) {
                Text(title).fontWeight(.semibold)
                Text(note).font(.system(size: 11)).foregroundStyle(Theme.quiet).lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength: 0)
            control()
        }
    }

    private var vpnText: String {
        switch vpn.state {
        case .off, .failed: return vpn.saved?.config == nil ? "No VPN yet" : "Off"
        case .lookingForServer: return "Looking for the server…"
        case .waitingForPassword: return "Waiting for your password…"
        case .on: return "On"
        case .stopping: return "Switching off…"
        }
    }

    private func show(_ page: Page) {
        model.page = page
        companion.close()
        Shared.openWindow()
    }
}

/// The jet flies along with the sweep.
struct SweepBar: View {
    let fraction: Double
    @Environment(\.accessibilityReduceMotion) private var reducesMotion

    var body: some View {
        let part = min(1, max(0, fraction))
        GeometryReader { area in
            let end = 12 + (area.size.width - 24) * part
            ZStack(alignment: .leading) {
                Capsule().fill(Theme.line).frame(height: 8)
                Capsule().fill(Theme.button).frame(width: end, height: 8)
                Jet(dot: 1).rotationEffect(.degrees(90)).position(x: end, y: 12)
            }
            .frame(height: 24)
            .animation(reducesMotion ? nil : .spring(duration: 0.6), value: part)
        }
        .frame(height: 24)
        .accessibilityRepresentation { ProgressView(value: part) }
    }
}

import CheckupCore
import SwiftUI
import Tunnel

/// Everything the windows share.
@MainActor
enum Shared {
    static let model = Model(settings: .standard), vpn = VPNModel(), protection = ProtectionModel()
    static let companion = Companion(model, vpn, protection)
    /// Opens the main window from places that SwiftUI does not know, such as the jet's card.
    static var openWindow: () -> Void = {}
    static var mainWindow: NSWindow? { NSApp.windows.first { !($0 is NSPanel) && $0.styleMask.contains(.titled) && $0.title == "Mac Checkup" } }
}

struct MacCheckupApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @ObservedObject private var model = Shared.model
    @ObservedObject private var vpn = Shared.vpn
    @ObservedObject private var protection = Shared.protection
    @ObservedObject private var companion = Shared.companion

    var body: some Scene {
        Window("Mac Checkup", id: "main") {
            MainView().environmentObject(model).environmentObject(vpn).environmentObject(protection).environmentObject(companion)
                .modifier(RemembersHowToOpen())
                // macOS keeps a closed window, so the task alone would go on for ever.
                .task { model.check(); await model.watchTemperature { Shared.mainWindow?.occlusionState.contains(.visible) == true } }
        }
        .defaultSize(width: 900, height: 700)
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(replacing: .help) {}
            CommandGroup(after: .appInfo) { Button("Check Again") { model.check() }.keyboardShortcut("r") }
        }
        // Without the window, this is the only sign that something is still running.
        MenuBarExtra(isInserted: Binding(get: { vpn.state.isBusy || protection.isOn || companion.isShown }, set: { _ in })) {
            MenuItems().environmentObject(model).environmentObject(vpn).environmentObject(protection).environmentObject(companion)
        } label: {
            Image(systemName: vpn.state.isOn ? "lock.shield.fill" : "shield").accessibilityLabel(vpn.state.isOn ? "Mac Checkup, VPN on" : "Mac Checkup")
        }
    }
}

private struct RemembersHowToOpen: ViewModifier {
    @Environment(\.openWindow) private var openWindow
    func body(content: Content) -> some View { content.onAppear { Shared.openWindow = { openWindow(id: "main"); NSApp.activate() } } }
}

struct MenuItems: View {
    @EnvironmentObject private var model: Model
    @EnvironmentObject private var vpn: VPNModel
    @EnvironmentObject private var protection: ProtectionModel
    @EnvironmentObject private var companion: Companion
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        if vpn.saved?.config != nil || vpn.state.isBusy {
            Text(vpn.state.isOn ? "VPN: on" : vpn.state.isBusy ? "VPN: changing…" : "VPN: off")
            if vpn.state.isBusy { Button("Switch VPN Off") { vpn.switchOff() }.disabled(vpn.state == .stopping) }
            else { Button("Switch VPN On") { vpn.switchOn() } }
            Divider()
        }
        Toggle("Live Protection", isOn: Binding(get: { protection.isOn }, set: { protection.set(on: $0) }))
        Toggle("\(Mascot.name) on the Desktop", isOn: Binding(get: { companion.isShown }, set: { companion.set(shown: $0) }))
        Divider()
        Button("Open Mac Checkup") { openWindow(id: "main"); NSApp.activate() }
        Button("Quit Mac Checkup") { NSApp.terminate(nil) }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        Task.detached(priority: .utility) { Sweep.tidyUp() }
        Shared.vpn.onSwitched = {
            // Give macOS a moment to settle, then look at the connection again.
            Task { try? await Task.sleep(for: .seconds(1)); Shared.model.check() }
        }
        Shared.model.watchDrives()
        Shared.vpn.prepare()
        Shared.protection.startAgain()
        NSApp.appearance = Shared.companion.appearance
        Shared.companion.start()
        // At login the jet is enough. Nobody has asked for the big window yet.
        if Self.isLogin(NSAppleEventManager.shared().currentAppleEvent) {
            DispatchQueue.main.async { Shared.mainWindow?.close() }
        }
    }

    /// macOS says in its first message whether it opened the app because somebody logged in.
    static func isLogin(_ event: NSAppleEventDescriptor?) -> Bool {
        event?.eventID == kAEOpenApplication && event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem
    }

    /// A click in the Dock. The jet is a window too, so macOS would think that nothing has to be opened.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool { Shared.openWindow(); return false }

    /// Closing the window ends the app, unless it is still protecting something or the jet is in the corner.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { !Shared.vpn.state.isBusy && !Shared.protection.isOn && !Shared.companion.isShown }

    /// The normal connection comes back before the app goes.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard Shared.vpn.state.isBusy, let vpn = Shared.vpn.current else { return .terminateNow }
        vpn.stop()
        DispatchQueue.global().async {
            vpn.waitUntilOff(seconds: 20)
            DispatchQueue.main.async { sender.reply(toApplicationShouldTerminate: true) }
        }
        return .terminateLater
    }
}

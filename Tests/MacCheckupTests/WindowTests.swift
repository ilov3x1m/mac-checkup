import AppKit
import SwiftUI
import XCTest
@testable import CheckupCore
@testable import MacCheckup
@testable import Tunnel

/// The part that people see. Only the jet shows up on the screen, for a second or two, and only files in a temporary folder are moved.
@MainActor
final class WindowTests: XCTestCase {
    nonisolated(unsafe) private var folder = ""

    override func setUpWithError() throws {
        folder = "/private" + NSTemporaryDirectory() + "mac-checkup-window-" + UUID().uuidString
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
    }
    override func tearDown() { try? FileManager.default.removeItem(atPath: folder) }

    private func write(_ name: String) throws -> String {
        try Data("harmless".utf8).write(to: URL(fileURLWithPath: folder + "/" + name))
        return folder + "/" + name
    }
    private func isThere(_ path: String) -> Bool { FileManager.default.fileExists(atPath: path) }
    private func wait(for condition: () -> Bool) async throws {
        for _ in 0..<200 where !condition() { try await Task.sleep(for: .milliseconds(50)) }
        XCTAssertTrue(condition())
    }

    // MARK: Alerts

    /// Its size was once zero, so nobody saw it.
    func testTheAlertWindowHasASize() throws {
        let model = ProtectionModel(quarantine: Quarantine(folder: folder + "/quarantine"), settings: nil), window = AlertWindow()
        var heights: [CGFloat] = []
        for count in [1, 2, 3, 7] {
            model.show(isOn: true, report: .init(), items: [], alerts: (0..<count).map { .init(hits: [Example.arrivals[$0 % 3]]) })
            let panel = window.make(model)
            window.place(panel)
            XCTAssertEqual(panel.frame.width, 400)
            XCTAssertGreaterThan(panel.frame.height, 100)
            heights.append(panel.frame.height)
            if let screen = NSScreen.main?.visibleFrame { XCTAssertTrue(screen.contains(panel.frame), "\(panel.frame) is on the screen \(screen)") }
        }
        XCTAssertEqual(heights, heights.sorted())
        XCTAssertEqual(Set(heights).count, 4, "more alerts need more room")
    }

    func testTheAlertWindowGrows() throws {
        let model = ProtectionModel(quarantine: Quarantine(folder: folder + "/quarantine"), settings: nil), window = AlertWindow()
        model.found([Example.arrivals[0]])
        let panel = window.make(model)
        window.place(panel)
        let before = panel.frame
        model.found([Example.arrivals[1]])
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        window.place(panel)
        XCTAssertGreaterThan(panel.frame.height, before.height + 50)
        XCTAssertEqual(panel.frame.maxY, before.maxY, accuracy: 1, "it hangs from the top of the screen")
    }

    func testAlertsAreNotRepeated() {
        let model = ProtectionModel(quarantine: Quarantine(folder: folder + "/quarantine"), settings: nil)
        let file = Hit("/d/a.dmg", "V", isVirus: true), hidden = Hit("/d/a.dmg", inside: "x", "Hides", isVirus: false)
        model.found([file, hidden])
        XCTAssertEqual(model.alerts.count, 1, "one file, one alert")
        XCTAssertEqual(model.alerts[0].reason, "V", "a virus matters most")
        model.found([file])
        XCTAssertEqual(model.alerts.count, 1)
        // Two scripts can have the same reader.
        let one = Hit("/bin/sh", "A", isVirus: false, startedBy: "Terminal", script: Data("1".utf8)), two = Hit("/bin/sh", "A", isVirus: false, startedBy: "Terminal", script: Data("2".utf8))
        for hits in [[one], [one], [two]] { model.found(hits) }
        XCTAssertEqual(model.alerts.count, 3)
        model.close(model.alerts[0])
        XCTAssertEqual(model.alerts.map(\.path), ["/bin/sh", "/bin/sh"])
        model.closeAll()
        XCTAssertEqual(model.alerts, [])
    }

    func testAFileGoesToQuarantineAndBack() async throws {
        let model = ProtectionModel(quarantine: Quarantine(folder: folder + "/quarantine"), settings: nil), file = try write("a.command")
        model.found([Hit(file, "Runs something", isVirus: false)])
        XCTAssertTrue(isThere(file), "nothing happens without a click")
        model.move(model.alerts[0])
        try await wait { model.alerts.first?.item != nil }
        XCTAssertFalse(isThere(file))
        XCTAssertEqual(model.items.map(\.path), [file])
        XCTAssertEqual(model.items[0].reason, "Runs something")

        model.restore(try XCTUnwrap(model.alerts[0].item))
        try await wait { !model.isWorking }
        XCTAssertTrue(isThere(file))
        XCTAssertEqual(model.items, [])
        XCTAssertNil(model.alerts[0].item, "the buttons are back")

        model.move(model.alerts[0])
        try await wait { model.items.count == 1 && !model.isWorking }
        model.delete(model.items[0])
        try await wait { model.items.isEmpty && !model.isWorking }
        XCTAssertFalse(isThere(file))
        XCTAssertNil(model.problem)
    }

    func testOnlyVirusesMoveByThemselves() async throws {
        let model = ProtectionModel(quarantine: Quarantine(folder: folder + "/quarantine"), settings: nil), bad = try write("bad"), odd = try write("odd")
        model.actsAlone = true
        model.found([Hit(bad, "V", isVirus: true), Hit(odd, "Looks odd", isVirus: false)])
        try await wait { model.items.count == 1 && !model.isWorking }
        XCTAssertFalse(isThere(bad))
        XCTAssertTrue(isThere(odd))
    }

    func testProblemsAreShown() async throws {
        let model = ProtectionModel(quarantine: Quarantine(folder: folder + "/quarantine"), settings: nil)
        model.found([Hit(folder + "/gone", "V", isVirus: true)])
        model.move(model.alerts[0])
        try await wait { model.problem != nil }
        XCTAssertNil(model.alerts[0].item)
    }

    /// Closing the window must not end the protection without a word. "show" only pretends that something is on.
    func testClosingTheWindow() {
        let delegate = AppDelegate()
        func endsApp() -> Bool { delegate.applicationShouldTerminateAfterLastWindowClosed(.shared) }
        defer { Shared.protection.show(isOn: false, report: .init(), items: []); Shared.vpn.show(nil) }
        XCTAssertTrue(endsApp())
        Shared.protection.show(isOn: true, report: .init(), items: [])
        XCTAssertFalse(endsApp())
        Shared.protection.show(isOn: false, report: .init(), items: [])
        for state in [VPN.State.lookingForServer, .waitingForPassword, .on(device: "utun9"), .stopping] {
            Shared.vpn.show(nil, state)
            XCTAssertFalse(endsApp(), "\(state)")
        }
        Shared.vpn.show(nil)
        Shared.companion.show(Situation())
        XCTAssertFalse(endsApp(), "the jet stays in the corner")
        Shared.companion.hide()
        XCTAssertTrue(endsApp())
    }

    // MARK: The jet

    /// The jet must never look calm while something is wrong.
    func testTheMostUrgentMoodWins() {
        func mood(_ hasAlerts: Bool, _ isBusy: Bool, _ worst: Status?, _ isProtected: Bool) -> Mood { .of(hasAlerts: hasAlerts, isBusy: isBusy, worst: worst, isProtected: isProtected) }
        for isProtected in [true, false] {
            for isBusy in [true, false] { XCTAssertEqual(mood(true, isBusy, .good, isProtected), .alarmed) }
            XCTAssertEqual(mood(false, true, .problem, isProtected), .busy)
            XCTAssertEqual(mood(false, false, .problem, isProtected), .alarmed)
            XCTAssertEqual(mood(false, false, .warning, isProtected), .curious)
        }
        for calm in [Status.good, .info, .unknown] {
            XCTAssertEqual(mood(false, false, calm, true), .content)
            XCTAssertEqual(mood(false, false, calm, false), .asleep)
        }
    }

    func testTheJetKnowsTheModels() {
        let model = Model(), vpn = VPNModel(vault: nil), protection = ProtectionModel(quarantine: Quarantine(folder: folder + "/quarantine"), settings: nil)
        XCTAssertNil(Situation(model, vpn, protection).summary, "nothing is checked yet, so nothing is fine yet")
        model.show(checks: Example.checks, sweep: [], cooling: nil, samples: [], readings: Readings())
        XCTAssertEqual(Situation(model, vpn, protection).mood, .curious)
        vpn.show(nil, .on(device: "utun9"))
        XCTAssertTrue(Situation(model, vpn, protection).isVPNOn)
        protection.show(isOn: true, report: .init(), items: [], alerts: [.init(hits: [Example.arrivals[0]])])
        XCTAssertEqual(Situation(model, vpn, protection).mood, .alarmed)
        protection.close(protection.alerts[0])
        XCTAssertEqual(Situation(model, vpn, protection).mood, .curious)
    }

    func testWhatTheJetSays() {
        func words(_ before: (inout Situation) -> Void, _ after: (inout Situation) -> Void) -> String? {
            var old = Situation(), new = Situation()
            before(&old)
            after(&new)
            return Situation.remark(from: old, to: new)
        }
        XCTAssertNil(words({ _ in }, { _ in }))
        XCTAssertNil(words({ _ in }, { $0.mood = .curious }))
        XCTAssertTrue(words({ $0.isVPNBusy = true }, { ($0.isVPNBusy, $0.isVPNOn) = (true, true) })!.contains("VPN is on"))
        XCTAssertEqual(words({ ($0.isVPNBusy, $0.isVPNOn) = (true, true) }, { $0.isVPNBusy = true }), "The VPN is off.")
        XCTAssertTrue(words({ ($0.isVPNBusy, $0.isVPNOn) = (true, true) }, { $0.hasVPNProblem = true })!.contains("stopped"))
        XCTAssertTrue(words({ $0.isVPNBusy = true }, { $0.hasVPNProblem = true })!.contains("did not start"))
        XCTAssertNil(words({ $0.isVPNBusy = true }, { _ in }), "somebody changed their mind")
        XCTAssertEqual(words({ $0.isSweeping = true }, { $0.summary = "1 problem found" }), "The sweep is done. 1 problem found.")
        XCTAssertEqual(words({ ($0.isSweeping, $0.isStoppingSweep) = (true, true) }, { $0.summary = "Everything looks fine" }), "I stopped the sweep.", "a stopped sweep has found out nothing")
        XCTAssertEqual(words({ $0.isChecking = true }, { $0.summary = "Everything looks fine" }), "Everything looks fine.")
        XCTAssertNil(words({ ($0.isChecking, $0.summary) = (true, "Everything looks fine") }, { $0.summary = "Everything looks fine" }), "nothing new")
    }

    /// The signs have to stay tiny.
    func testTheDrawingsFit() {
        XCTAssertEqual([Drawing.jet.width, Drawing.jet.height], [21, 14])
        for drawing in [Drawing.check, .pulse, .question, .warning, .padlock] + Drawing.sleep {
            XCTAssertLessThanOrEqual(drawing.width, 7)
            XCTAssertLessThanOrEqual(drawing.height, 5)
        }
        for drawing in Drawing.flames { XCTAssertEqual(drawing.width, 5, "as wide as the two engines") }
    }

    func testCorners() {
        let screen = NSRect(x: 100, y: 50, width: 1000, height: 800), size = NSSize(width: Companion.size, height: Companion.size)
        for corner in Companion.Corner.allCases {
            let frame = NSRect(origin: corner.origin(of: size, in: screen, margin: 10), size: size)
            XCTAssertTrue(screen.contains(frame), "\(corner)")
            XCTAssertEqual(Companion.Corner.nearest(to: NSPoint(x: frame.midX, y: frame.midY), in: screen), corner)
        }
    }

    func testTheJetStaysInItsCorner() async throws {
        let name = "mac-checkup-tests", settings = try XCTUnwrap(UserDefaults(suiteName: name)), screen = try XCTUnwrap(NSScreen.main?.visibleFrame)
        settings.removePersistentDomain(forName: name)
        defer { settings.removePersistentDomain(forName: name) }
        settings.set("topLeft", forKey: "CompanionCorner")
        let model = Model(), companion = Companion(model, VPNModel(vault: nil), ProtectionModel(quarantine: Quarantine(folder: folder + "/quarantine"), settings: nil), settings: settings)
        XCTAssertFalse(companion.isShown)
        companion.start()
        defer { companion.set(shown: false) }
        XCTAssertTrue(companion.isShown, "it is there unless somebody has hidden it")
        XCTAssertEqual(companion.appearance?.name, .aqua, "beige is the usual look")
        XCTAssertEqual(companion.menu().items.filter { $0.state == .on }.map(\.title), ["Stay in Front of Windows"])
        XCTAssertTrue(companion.menu().items.allSatisfy { $0.isSeparatorItem || ($0.target === companion && companion.responds(to: $0.action)) }, "every menu item does something")
        let body = try XCTUnwrap(companion.frames.body)
        XCTAssertTrue(screen.contains(body))
        XCTAssertEqual(body.minX - screen.minX, 10, accuracy: 1)
        XCTAssertEqual(screen.maxY - body.maxY, 10, accuracy: 1)

        model.show(checks: Example.checks, sweep: Example.sweep, cooling: nil, samples: [], readings: Readings())
        companion.toggle()
        try await wait { (companion.frames.bubble?.height ?? 0) > 200 }
        let card = try XCTUnwrap(companion.frames.bubble)
        XCTAssertTrue(screen.contains(card), "\(card) is on the screen \(screen)")
        XCTAssertLessThan(card.maxY, body.midY, "it hangs below the jet and does not hide it")
        XCTAssertEqual(companion.frames.body, body, "the jet does not move")
        companion.toggle()
        try await wait { companion.frames.bubble == nil }

        companion.say("Hello")
        try await wait { (companion.frames.bubble?.height ?? 999) < 90 }
        companion.set(shown: false)
        XCTAssertNil(companion.frames.body)
        XCTAssertNil(companion.frames.bubble)
        let later = Companion(model, VPNModel(vault: nil), ProtectionModel(quarantine: Quarantine(folder: folder + "/quarantine"), settings: nil), settings: settings)
        later.start()
        XCTAssertFalse(later.isShown, "hidden stays hidden")
    }

    /// A small movement of the hand is still a click. A real drag must not open the card.
    func testAClickIsNotADrag() throws {
        let companion = Companion(Model(), VPNModel(vault: nil), ProtectionModel(quarantine: Quarantine(folder: folder + "/quarantine"), settings: nil), settings: nil)
        let host = BodyHost(rootView: CompanionBody(companion: companion)), window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: Companion.size, height: Companion.size), styleMask: [.borderless], backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        window.contentView = host
        var events: [String] = [], mouse = NSPoint(x: 500, y: 500)
        (host.onClick, host.onMove, host.onDrop, host.mouse) = ({ events.append("click") }, { events.append("move") }, { events.append("drop") }, { mouse })
        func send(_ type: NSEvent.EventType) throws {
            let event = try XCTUnwrap(NSEvent.mouseEvent(with: type, location: NSPoint(x: 50, y: 50), modifierFlags: [], timestamp: 0, windowNumber: window.windowNumber, context: nil, eventNumber: 0, clickCount: 1, pressure: 1))
            type == .leftMouseDown ? host.mouseDown(with: event) : type == .leftMouseDragged ? host.mouseDragged(with: event) : host.mouseUp(with: event)
        }
        try send(.leftMouseDown)
        mouse.x += 2
        try send(.leftMouseDragged)
        try send(.leftMouseUp)
        XCTAssertEqual(events, ["click"])
        XCTAssertEqual(window.frame.origin, .zero)
        events = []
        try send(.leftMouseDown)
        mouse.x -= 200
        mouse.y += 80
        try send(.leftMouseDragged)
        XCTAssertEqual(window.frame.origin, NSPoint(x: -200, y: 80))
        try send(.leftMouseUp)
        XCTAssertEqual(events, ["move", "drop"])
        XCTAssertTrue(host.acceptsFirstMouse(for: nil), "one click is enough, also when another app is in front")
    }

    /// macOS counts the jet as a window, and would therefore open nothing.
    func testAClickInTheDockOpensTheWindow() {
        var opened = 0
        let old = Shared.openWindow
        defer { Shared.openWindow = old }
        Shared.openWindow = { opened += 1 }
        XCTAssertFalse(AppDelegate().applicationShouldHandleReopen(.shared, hasVisibleWindows: true))
        XCTAssertEqual(opened, 1)
    }

    func testOnlyALoginIsALogin() {
        func opened(_ reason: OSType?) -> NSAppleEventDescriptor {
            let event = NSAppleEventDescriptor(eventClass: kCoreEventClass, eventID: kAEOpenApplication, targetDescriptor: nil, returnID: AEReturnID(kAutoGenerateReturnID), transactionID: AETransactionID(kAnyTransactionID))
            if let reason { event.setParam(NSAppleEventDescriptor(enumCode: reason), forKeyword: keyAEPropData) }
            return event
        }
        XCTAssertTrue(AppDelegate.isLogin(opened(keyAELaunchedAsLogInItem)))
        XCTAssertFalse(AppDelegate.isLogin(opened(nil)))
        XCTAssertFalse(AppDelegate.isLogin(nil))
    }

    /// Beige is beautiful, but only if everybody can read what stands on it. 4.5 is the usual limit for text.
    func testEveryColourCanBeRead() throws {
        for look in [NSAppearance.Name.aqua, .darkAqua] {
            func light(_ colour: Color) throws -> Double {
                var found: NSColor?
                try XCTUnwrap(NSAppearance(named: look)).performAsCurrentDrawingAppearance { found = NSColor(cgColor: NSColor(colour).cgColor)?.usingColorSpace(.sRGB) }
                let parts = try XCTUnwrap(found), linear = [parts.redComponent, parts.greenComponent, parts.blueComponent].map { $0 <= 0.04045 ? $0 / 12.92 : pow(($0 + 0.055) / 1.055, 2.4) }
                return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]
            }
            func contrast(_ a: Color, _ b: Color) throws -> Double { let both = try [light(a), light(b)].sorted(); return (both[1] + 0.05) / (both[0] + 0.05) }
            for (name, text) in [("text", Theme.text), ("quiet", Theme.quiet), ("accent", Theme.accent), ("green", Theme.green), ("orange", Theme.orange), ("red", Theme.red)] {
                for (place, background) in [("background", Theme.background), ("sidebar", Theme.sidebar), ("card", Theme.card)] {
                    XCTAssertGreaterThanOrEqual(try contrast(text, background), 4.5, "\(name) on \(place), \(look.rawValue)")
                }
            }
            XCTAssertGreaterThanOrEqual(try contrast(Theme.onButton, Theme.button), 4.5)
        }
    }

    // MARK: Drives

    func testAddedDrivesAreRemembered() throws {
        let name = "mac-checkup-drives", settings = try XCTUnwrap(UserDefaults(suiteName: name)), drive = Example.extraDrives[0]
        settings.removePersistentDomain(forName: name)
        defer { settings.removePersistentDomain(forName: name) }
        func open() -> Model {
            let model = Model(settings: settings)
            model.show(checks: [HealthChecks.storage(Example.fullStorage)], sweep: [], cooling: nil, samples: [], readings: Readings(storage: Example.fullStorage))
            return model
        }
        let model = open()
        model.show(drives: Example.extraDrives)
        XCTAssertEqual(model.attention.map(\.id), ["storage"])
        XCTAssertEqual(model.space?.drives, 1)
        model.set(drive, counts: true)
        XCTAssertEqual(model.attention, [], "no longer flagged, without a new check")
        XCTAssertEqual(model.space?.all, Storage(free: 922_400_000_000, total: 1_245_000_000_000))
        XCTAssertEqual(model.allDrives.map(\.id), ["1", "2"], "nothing is listed twice")

        let later = open()                          // the app starts again, and the drive is not plugged in
        later.show(drives: [])
        XCTAssertEqual(later.addedDrives.map(\.isConnected), [false])
        XCTAssertEqual(later.attention, [])
        XCTAssertEqual(later.space?.all, Example.fullStorage, "space that is not there is not counted")
        later.set(drive, counts: false)
        XCTAssertEqual(later.attention.map(\.id), ["storage"])
        XCTAssertEqual(ExtraDrive.saved(in: settings), [])
    }

    // MARK: Sweeps

    private func finding(_ answer: String) -> Finding { Finding("viruses", .sweep, "Known viruses", .good, answer, meaning: "") }

    func testASweepShowsItsProgressAndItsResult() async throws {
        let model = Model { _, everything, onProgress in
            onProgress(.init(step: "Half", fraction: 0.5))
            usleep(400_000)
            return [Finding("viruses", .sweep, "Known viruses", .good, everything ? "All" : "Usual", meaning: "")]
        }
        model.startSweep(everything: true)
        model.startSweep()                      // a second click changes nothing
        try await wait { model.sweepProgress?.step == "Half" }
        try await wait { model.sweepProgress == nil }
        XCTAssertEqual(model.sweep.map(\.answer), ["All"])
    }

    /// While macOS asks whether the app may look into Downloads, a sweep stands still, and so once did "Stopping…".
    func testStoppingASweepThatStandsStill() async throws {
        let answer = DispatchSemaphore(value: 0), late = finding("Too late")
        let model = Model { _, _, _ in answer.wait(); return [late] }
        model.startSweep()
        try await Task.sleep(for: .milliseconds(200))
        model.stopSweep()
        XCTAssertEqual(model.sweepProgress?.step, "Stopping…")
        XCTAssertTrue(model.isStoppingSweep)
        try await wait { model.sweepProgress == nil && !model.isStoppingSweep }
        // A new one can start, and the old one does not disturb it when it wakes up.
        model.startSweep()
        XCTAssertNotNil(model.sweepProgress)
        answer.signal()
        try await wait { model.sweepProgress == nil || model.sweep.isEmpty }
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertEqual(model.sweep, [], "the result of a stopped sweep does not count")
        XCTAssertNotNil(model.sweepProgress, "the new one is still running")
        answer.signal()
        try await wait { model.sweepProgress == nil }
        XCTAssertEqual(model.sweep.map(\.answer), ["Too late"])
    }

    func testCheckingAChosenFile() async throws {
        let model = Model(), file = try write("notes.txt")
        model.check(chosen: [URL(fileURLWithPath: file)])
        XCTAssertTrue(model.isCheckingChosen)
        try await wait { !model.isCheckingChosen }
        XCTAssertEqual(model.chosen?.title, "notes.txt")
        XCTAssertEqual(model.chosen?.status, .good)
        XCTAssertTrue(model.canAskForOpinion)
        model.stopChosen()                      // nothing to stop
        XCTAssertNotNil(model.chosen)
    }

    // MARK: VPN

    private let settings = """
    [Interface]
    PrivateKey = \(Data(repeating: 1, count: 32).base64EncodedString())
    Address = 10.2.0.2/32
    DNS = 10.2.0.1
    [Peer]
    PublicKey = \(Data(repeating: 2, count: 32).base64EncodedString())
    AllowedIPs = 0.0.0.0/0, ::/0
    Endpoint = 203.0.113.7:51820
    """

    func testAddingAndRemovingAVPN() throws {
        let model = VPNModel(vault: nil)
        model.add(pasted: "hello")
        XCTAssertNil(model.saved)
        XCTAssertTrue(try XCTUnwrap(model.problem).hasPrefix("The clipboard holds no VPN settings."))
        model.switchOn()
        XCTAssertEqual(model.state, .off, "nothing to switch on")

        model.add(pasted: settings)
        XCTAssertNil(model.problem)
        XCTAssertEqual(model.saved?.config?.dns.count, 1)
        XCTAssertTrue(model.notes.last?.contains("Keychain") == true)
        XCTAssertTrue(model.blocksLeaks, "the safe choice comes first")
        model.blocksLeaks = false
        XCTAssertFalse(model.blocksLeaks)
        model.remove()
        XCTAssertNil(model.saved)

        let file = folder + "/home.conf"
        try settings.write(toFile: file, atomically: true, encoding: .utf8)
        model.add(file: URL(fileURLWithPath: file))
        XCTAssertNotNil(model.saved?.config)
        model.add(file: URL(fileURLWithPath: folder + "/none.conf"))
        XCTAssertNotNil(model.problem)
        XCTAssertNotNil(model.saved, "the old one stays")
    }

    func testAnOwnServerNeedsAnAddress() {
        let model = VPNModel(vault: nil)
        model.makeOwnServer()
        XCTAssertNotNil(model.saved?.own)
        XCTAssertNil(model.saved?.config, "not complete yet")
        for wrong in ["", "a b", "203.0.113", "http://x"] { XCTAssertFalse(model.set(address: wrong), wrong) }
        XCTAssertTrue(model.set(address: " 203.0.113.7\n"))
        XCTAssertNotNil(model.saved?.config)
        model.editAddress()
        XCTAssertNil(model.saved?.config)
    }

    /// A phone has to read exactly what the server expects.
    func testTheCodeForAnotherDevice() throws {
        var server = OwnServer()
        server.host = "2001:db8::7"
        for device in server.devices {
            let code = try XCTUnwrap(DeviceSheet.code(device.text)), size = NSSize(width: 520, height: 520)
            // As on the screen: enlarged, with a white border
            let picture = NSImage(size: size, flipped: false) { all in
                NSColor.white.setFill()
                all.fill()
                NSGraphicsContext.current?.imageInterpolation = .none
                code.draw(in: all.insetBy(dx: 20, dy: 20))
                return true
            }
            let image = try XCTUnwrap(picture.cgImage(forProposedRect: nil, context: nil, hints: nil))
            let found = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: nil)?.features(in: CIImage(cgImage: image)) as? [CIQRCodeFeature]
            XCTAssertEqual(found?.map(\.messageString), [device.text])
            XCTAssertNoThrow(try TunnelConfig.read(device.text))
        }
        XCTAssertEqual(Set(server.devices.map(\.text)).count, server.devices.count, "each device has keys of its own")
    }

    func testWhatWebsitesSee() {
        XCTAssertEqual(VPNModel.address(in: "fl=1\nip=203.0.113.7\nloc=NL\n"), "203.0.113.7 (Netherlands)")
        XCTAssertEqual(VPNModel.address(in: "ip=2001:db8::1\n"), "2001:db8::1")
        for wrong in ["", "ip=", "ip=<b>1</b>", "<html>"] { XCTAssertNil(VPNModel.address(in: wrong), wrong) }
    }

    // MARK: Pages

    /// Draws every page in light and dark. A page that cannot be drawn would end the app.
    func testEveryPageCanBeDrawn() throws {
        Pictures.save(to: folder + "/pictures")
        let names = try FileManager.default.contentsOfDirectory(atPath: folder + "/pictures")
        XCTAssertEqual(names.filter { $0.contains("-light") }.count, names.filter { $0.contains("-dark") }.count)
        XCTAssertGreaterThanOrEqual(names.count, 20)
        for name in names {
            let picture = try XCTUnwrap(NSImage(contentsOfFile: folder + "/pictures/" + name), name)
            XCTAssertGreaterThan(picture.size.width * picture.size.height, 100_000, name)
        }
    }

    func testListsOfNames() {
        XCTAssertEqual([].inWords + ["A"].inWords, "A")
        XCTAssertEqual(["A", "B"].inWords, "A and B")
        XCTAssertEqual(["A", "B", "C"].inWords, "A, B and C")
    }
}

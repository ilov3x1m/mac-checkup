import AppKit
import CheckupCore
import SwiftUI
import Tunnel

/// Saves pictures of the window for the README and for checking the design.
/// The results are made up, so no picture shows anything about a real Mac.
@MainActor
enum Pictures {
    /// One made-up situation
    @MainActor private struct Scene {
        let model = Model(), vpn = VPNModel(vault: nil), protection = ProtectionModel(quarantine: Quarantine(folder: "/does/not/exist"), settings: nil)
        let companion: Companion
        init() { companion = Companion(model, vpn, protection, settings: nil); companion.show(Situation()) }
    }

    static func save(to folder: String) {
        NSApplication.shared.setActivationPolicy(.prohibited)
        try? FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        var server = OwnServer()
        let setUp = SavedVPN(.own(server))
        server.host = "203.0.113.7"
        let own = SavedVPN(.own(server)), everythingTrue = VPNProof(isUsed: true, namesWork: true, namesStayInside: true, isTight: true)
        var traffic = TunnelLoop.Status()
        (traffic.isAnswering, traffic.bytesIn, traffic.bytesOut) = (true, 184_300_000, 9_700_000)

        for (look, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            page("overview-\(look)", appearance, folder) { $0.model.opened = ["restarts"]; $0.protection.show(isOn: true, report: .init(looked: 12), items: []) }
            page("health-\(look)", appearance, folder) { $0.model.page = .area(.health) }
            for (name, isAdded) in [("drives-asking", false), ("drives", true)] {
                page("\(name)-\(look)", appearance, folder, height: 860) {
                    $0.model.page = .area(.health)
                    $0.model.opened = ["storage"]
                    $0.model.show(checks: Example.checks, sweep: [], cooling: nil, samples: [], readings: Readings(storage: Example.fullStorage))
                    $0.model.show(drives: Example.extraDrives)
                    if isAdded { $0.model.set(Example.extraDrives[0], counts: true) }
                }
            }
            page("security-\(look)", appearance, folder) { $0.model.page = .area(.security) }
            page("protection-\(look)", appearance, folder, height: 1330) {
                $0.model.page = .area(.sweep)
                $0.model.opened = ["startup"]
                $0.protection.show(isOn: true, report: .init(looked: 214, latest: "holiday-photos.zip"), items: Example.quarantine)
            }
            page("protection-closed-\(look)", appearance, folder) {
                $0.model.page = .area(.sweep)
                $0.protection.show(isOn: true, report: .init(looked: 31, latest: "notes.txt", refused: ["Desktop", "Downloads"]), items: [])
            }
            page("overview-asking-\(look)", appearance, folder) { $0.protection.show(isOn: true, report: .init(asking: ["Desktop", "Downloads"]), items: []) }
            page("sweeping-\(look)", appearance, folder) { $0.model.page = .area(.sweep); $0.model.show(progress: .init(step: "Looking at Downloads", fraction: 0.6)) }
            page("vpn-new-\(look)", appearance, folder) { $0.model.page = .vpn; $0.vpn.show(nil) }
            page("vpn-server-\(look)", appearance, folder) { $0.model.page = .vpn; $0.vpn.show(setUp) }
            page("vpn-on-\(look)", appearance, folder, height: 820) {
                $0.model.page = .vpn
                $0.vpn.show(own, .on(device: "utun7"), traffic: traffic, proof: everythingTrue, onSince: Date().addingTimeInterval(-4325))
            }
            // Its keys were made a moment ago and belong to no server.
            save(DeviceSheet(number: 1, config: server.devices[1]) {}, "vpn-device-\(look)", appearance, folder, width: 380, height: nil)
            let found = ProtectionModel(quarantine: Quarantine(folder: "/does/not/exist"), settings: nil)
            found.show(isOn: true, report: .init(), items: [], alerts: Example.arrivals.map { .init(hits: [$0]) })
            save(AlertList().environmentObject(found), "alert-\(look)", appearance, folder, width: 400, height: nil)
            let moods = HStack(spacing: 14) {
                ForEach(Mood.allCases, id: \.self) { mood in Mascot(mood: mood, isWaving: mood == .content, size: 150, isLively: false) }
                Mascot(mood: .content, isVPNOn: true, size: 150, isLively: false)
            }
            save(moods.padding(20).background(Theme.background), "jet-\(look)", appearance, folder, width: 1010, height: 190)
            corner("corner-\(look)", appearance, folder, server: own, isOpen: true)
            corner("corner-words-\(look)", appearance, folder, server: own, isOpen: false)
            let model = Model(), command = VStack(alignment: .leading, spacing: 12) { CommandCheck(command: Example.command) }.padding(20)
            model.opened = ["command"]
            save(command.frame(width: 640, height: 420, alignment: .top).background(Theme.background).environmentObject(model), "command-\(look)", appearance, folder, width: 640, height: 420)
        }
    }

    private static func page(_ name: String, _ appearance: NSAppearance.Name, _ folder: String, height: CGFloat = 740, prepare: (Scene) -> Void) {
        let scene = Scene()
        fill(scene.model)
        prepare(scene)
        save(MainView().environmentObject(scene.model).environmentObject(scene.vpn).environmentObject(scene.protection).environmentObject(scene.companion), name, appearance, folder, width: 900, height: height)
    }

    private static func fill(_ model: Model) {
        model.show(checks: Example.checks, sweep: Example.sweep, cooling: Example.cooling, samples: Example.samples, readings: Readings(temperatures: Example.temperatures, battery: Battery(capacityPercent: 91, cycles: 212, condition: "Good"), storage: Example.storage, drive: Example.drive))
    }

    /// The corner of the desktop, with the VPN on
    private static func corner(_ name: String, _ appearance: NSAppearance.Name, _ folder: String, server: SavedVPN, isOpen: Bool) {
        let scene = Scene()
        fill(scene.model)
        scene.protection.show(isOn: true, report: .init(looked: 12), items: [])
        scene.vpn.show(server, .on(device: "utun7"))
        scene.companion.show(Situation(scene.model, scene.vpn, scene.protection), isOpen: isOpen, message: isOpen ? nil : "The VPN is on. Under the radar!")
        let content = VStack(alignment: .trailing, spacing: 0) {
            Spacer(minLength: 0)
            CompanionBubble(companion: scene.companion) { _ in }.fixedSize()
            CompanionBody(companion: scene.companion)
        }
        .frame(width: 360, height: 540, alignment: .bottomTrailing).padding(10).background(Theme.sidebar)
        save(content.environmentObject(scene.model).environmentObject(scene.vpn).environmentObject(scene.protection), name, appearance, folder, width: 380, height: 560)
    }

    /// The app icon: the jet on a beige tile, in all the sizes that macOS wants. The smallest ones have no room for the trail.
    static func saveIcon(to folder: String) throws {
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        for points in [16, 32, 128, 256, 512] {
            for scale in [1, 2] {
                let side = CGFloat(points * scale)
                let tile = RoundedRectangle(cornerRadius: side * 0.18, style: .continuous)
                    .fill(Paint.paper)
                    .frame(width: side * 0.8, height: side * 0.8)
                    .overlay { if side > 64 { Mascot(mood: .content, size: side * 0.7, isLively: false) } else { Jet(dot: side / 30).rotationEffect(.degrees(Mascot.climbing)).offset(x: side / 30 * 3.5, y: side / -30 * 3.5) } }
                    .frame(width: side, height: side)
                guard let image = ImageRenderer(content: tile).cgImage, let data = NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:]) else { throw CocoaError(.fileWriteUnknown) }
                try data.write(to: URL(fileURLWithPath: "\(folder)/icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"))
            }
        }
    }

    private static func save(_ content: some View, _ name: String, _ appearance: NSAppearance.Name, _ folder: String, width: CGFloat, height: CGFloat?) {
        let view = NSHostingView(rootView: content)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: width, height: height ?? view.fittingSize.height), styleMask: [.borderless], backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: appearance)
        window.contentView = view
        view.layoutSubtreeIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.3))
        guard let picture = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        view.cacheDisplay(in: view.bounds, to: picture)
        try? picture.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: "\(folder)/\(name).png"))
    }
}

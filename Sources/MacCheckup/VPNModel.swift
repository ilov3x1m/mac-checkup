import SwiftUI
import Tunnel

/// The VPN as the window shows it. The real work happens in the "Tunnel" folder.
@MainActor
final class VPNModel: ObservableObject {
    @Published private(set) var saved: SavedVPN?
    @Published private(set) var isLoaded = false
    @Published private(set) var state = VPN.State.off
    @Published private(set) var traffic = TunnelLoop.Status()
    @Published private(set) var onSince: Date?
    @Published private(set) var proof: VPNProof?
    @Published private(set) var notes: [String] = []        // about the file that was just added
    @Published private(set) var problem: String?
    @Published private(set) var isBlocked = false           // an earlier VPN did not clean up
    @Published private(set) var isRepairing = false
    @Published private(set) var seenAs: String?             // what websites see
    @Published private(set) var isAskingWebsite = false

    private let vault: Vault?
    private var vpn: VPN?
    /// Called when the way to the internet has changed.
    var onSwitched: () -> Void = {}

    /// Only remembers that there is a VPN. Everything secret is in the Keychain.
    private static let hasVPN = "hasVPN"

    init(vault: Vault? = Vault()) { self.vault = vault }

    /// When the app opens: is the internet still blocked by an earlier VPN, and is there a VPN for the menu bar?
    func prepare() {
        if UserDefaults.standard.bool(forKey: Self.hasVPN) { load() }
        Task.detached {
            let isBlocked = LeakGuard.isLeftOver
            await MainActor.run { if !self.state.isBusy { self.isBlocked = isBlocked } }
        }
    }

    /// Reads the keys from the Keychain. After an update of the app, macOS may ask whether that is all right.
    func load() {
        guard !isLoaded, let vault else { return }
        Task.detached {
            let saved = vault.load()
            await MainActor.run { if !self.isLoaded { (self.saved, self.isLoaded) = (saved, true) } }
        }
    }

    // MARK: Settings

    func add(file: URL) {
        do { try add(text: String(contentsOf: file, encoding: .utf8), name: file.deletingPathExtension().lastPathComponent) } catch {
            problem = error is CocoaError ? "This file could not be read. Mac Checkup needs a WireGuard file, which ends in .conf." : error.localizedDescription
        }
    }

    func add(pasted text: String) {
        do { try add(text: text, name: "Pasted settings") } catch { problem = "The clipboard holds no VPN settings. \(error.localizedDescription)" }
    }

    private func add(text: String, name: String) throws {
        let (config, notes) = try TunnelConfig.read(text)
        guard keep(SavedVPN(.file(config, name: name))) else { return }
        self.notes = notes + ["Mac Checkup keeps its own copy in your Keychain. The original contains your secret key, so delete it if you no longer need it."]
    }

    func makeOwnServer() { keep(SavedVPN(.own(OwnServer()))) }

    /// Returns false if this cannot be an address.
    func set(address: String) -> Bool {
        let address = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var settings = saved, var server = settings.own, TunnelConfig.isHost(address) else { return false }
        server.host = address
        settings.kind = .own(server)
        return keep(settings)
    }

    func editAddress() {
        guard var settings = saved, var server = settings.own, !state.isBusy else { return }
        server.host = ""
        settings.kind = .own(server)
        keep(settings)
    }

    var blocksLeaks: Bool {
        get { saved?.blocksLeaks ?? true }
        set { if var settings = saved { settings.blocksLeaks = newValue; keep(settings) } }
    }

    func remove() {
        guard !state.isBusy else { return }
        if vault?.save(nil) == false { problem = "macOS did not let Mac Checkup remove the keys from your Keychain."; return }
        if vault != nil { UserDefaults.standard.removeObject(forKey: Self.hasVPN) }
        (saved, notes, problem, proof, seenAs) = (nil, [], nil, nil, nil)
    }

    @discardableResult
    private func keep(_ settings: SavedVPN) -> Bool {
        if vault?.save(settings) == false { problem = "macOS did not let Mac Checkup save the keys in your Keychain."; return false }
        if vault != nil { UserDefaults.standard.set(true, forKey: Self.hasVPN) }
        (saved, problem, notes) = (settings, nil, [])
        return true
    }

    // MARK: On and off

    func switchOn() {
        guard !state.isBusy, let saved, let config = saved.config else { return }
        (problem, notes, proof, seenAs, traffic, state) = (nil, [], nil, nil, .init(), .lookingForServer)
        let vpn = VPN(config, blocksLeaks: saved.blocksLeaks, startHelper: { PasswordWindow(["--start-helper", $0]) }) { [weak self] state in
            DispatchQueue.main.async { MainActor.assumeIsolated { self?.changed(state) } }
        }
        self.vpn = vpn
        vpn.start()
    }

    func switchOff() { vpn?.stop() }

    /// Needed when the app quits.
    var current: VPN? { vpn }

    private func changed(_ new: VPN.State) {
        let wasOn = state.isOn
        state = new
        switch new {
        case .on(let device):
            onSince = Date()
            // The server works, so nobody needs its secret any more. What is not kept cannot be stolen.
            if var settings = saved, var server = settings.own, server.secret != nil {
                server.secret = nil
                settings.kind = .own(server)
                keep(settings)
            }
            Task { await watch(device) }
            onSwitched()
        case .off, .failed:
            (vpn, onSince, proof, seenAs) = (nil, nil, nil, nil)
            if case .failed(let why) = new { problem = why }
            isBlocked = LeakGuard.isLeftOver
            if wasOn { onSwitched() }
        case .stopping: if wasOn { onSwitched() }
        case .lookingForServer, .waitingForPassword: break
        }
    }

    /// Counts the traffic, and checks once a minute that nothing gets around the VPN.
    private func watch(_ device: String) async {
        var second = 0
        while state == .on(device: device), let vpn {
            traffic = vpn.status
            if second % 60 == 0 { Task { await prove(device) } }
            second += 1
            try? await Task.sleep(for: .seconds(1))
        }
    }

    private func prove(_ device: String) async {
        let dns = saved?.config?.dns ?? []
        let proof = await Task.detached { VPNProof.collect(device: device, dns: dns) }.value
        if state == .on(device: device) { self.proof = proof }
    }

    // MARK: Extras

    func repair() {
        guard !isRepairing else { return }
        isRepairing = true
        Task.detached {
            let window = PasswordWindow(["--clean-up-vpn"])
            while window.isRunning { usleep(100_000) }
            let problem = window.problem
            await MainActor.run { (self.isRepairing, self.isBlocked, self.problem) = (false, LeakGuard.isLeftOver, problem) }
        }
    }

    /// Asks one website which address it sees. Only happens when the button is pressed.
    func askWebsite() {
        guard !isAskingWebsite, let page = URL(string: "https://www.cloudflare.com/cdn-cgi/trace") else { return }
        isAskingWebsite = true
        Task {
            let request = URLRequest(url: page, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
            let answer = try? await URLSession(configuration: .ephemeral).data(for: request).0
            seenAs = answer.flatMap { Self.address(in: String(decoding: $0, as: UTF8.self)) } ?? "The website did not answer."
            isAskingWebsite = false
        }
    }

    /// The answer has lines like "ip=203.0.113.7" and "loc=NL".
    nonisolated static func address(in answer: String) -> String? {
        func value(_ key: String) -> String? { answer.split(separator: "\n").first { $0.hasPrefix(key + "=") }.map { String($0.dropFirst(key.count + 1)) } }
        guard let address = value("ip"), Address(address) != nil else { return nil }
        let country = value("loc").flatMap { Locale(identifier: "en_US").localizedString(forRegionCode: $0) }
        return address + (country.map { " (\($0))" } ?? "")
    }

    /// Fills the page with made-up values, for pictures.
    func show(_ saved: SavedVPN?, _ state: VPN.State = .off, traffic: TunnelLoop.Status = .init(), proof: VPNProof? = nil, onSince: Date? = nil) {
        (self.saved, self.state, self.traffic, self.proof, self.onSince, isLoaded) = (saved, state, traffic, proof, onSince, true)
    }
}

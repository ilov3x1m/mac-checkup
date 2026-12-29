import CTunnel
import Darwin
import Foundation
import SystemConfiguration
import Tunnel

// The only part of Mac Checkup that runs with administrator rights, so it does as little as possible:
// it creates the VPN device, points this Mac's traffic at it and blocks everything else.
//
// The app starts it with macOS's password window. It works in two halves. The first does nothing but wait
// for the second, and then removes the firewall rules. So they are removed even if the second half crashes.
// Everything else (device, routes, name servers) disappears by itself when the program ends.

func stop(_ text: String) -> Never { FileHandle.standardError.write(Data((text + "\n").utf8)); exit(1) }

setuid(0)
guard geteuid() == 0 else { stop("This helper only works when Mac Checkup starts it as an administrator.") }
let arguments = Array(CommandLine.arguments.dropFirst())

switch arguments.first {
case "--clean-up":
    LeakGuard.switchOff()
case "--worker" where arguments.count == 3:
    Darwin.signal(SIGTERM, SIG_DFL)
    guard let user = uid_t(arguments[2]) else { stop("Wrong user") }
    Worker(path: arguments[1], user: user)?.run()
    if getppid() == 1 { LeakGuard.switchOff() }         // the first half is gone, so nobody else would do it
default:
    guard arguments.count == 2, let program = Bundle.main.executablePath else { stop("Mac Checkup starts this by itself.") }
    for signal in [SIGHUP, SIGINT, SIGTERM] { Darwin.signal(signal, SIG_IGN) }
    LeakGuard.switchOff()               // in case the Mac lost power or an earlier VPN was killed
    let worker = Process()
    worker.executableURL = URL(fileURLWithPath: program)
    worker.arguments = ["--worker"] + arguments
    worker.standardInput = FileHandle.nullDevice
    if (try? worker.run()) != nil { worker.waitUntilExit() }
    LeakGuard.switchOff()
}

struct Worker {
    let line: HelperLine, request: CheckedRequest

    init?(path: String, user: uid_t) {
        // Only the app of the user who typed the password may give orders.
        guard let line = HelperLine.connect(to: path), line.otherUser == user else { return nil }
        guard let asked = line.receive(TunnelRequest.self, within: 10), let request = CheckedRequest(asked.message) else {
            line.send(TunnelReply(problem: "The VPN settings could not be read."))
            return nil
        }
        (self.line, self.request) = (line, request)
    }

    func run() {
        var letters = [CChar](repeating: 0, count: 32)
        let file = ct_open_device(&letters, Int32(letters.count))
        guard file >= 0 else { return refuse("macOS did not create the VPN device.") }
        let device = String(cString: letters)

        // The same steps as WireGuard's own wg-quick for the Mac
        for address in request.addresses {
            let done = address.isIPv6 ? Tool.run("/sbin/ifconfig", [device, "inet6", "\(address)/128", "alias"])
                : Tool.run("/sbin/ifconfig", [device, "inet", "\(address)/32", "\(address)", "alias"])
            guard done.worked || address.isIPv6 else { return refuse("macOS did not accept the address \(address).") }
        }
        guard Tool.run("/sbin/ifconfig", [device, "mtu", "\(request.mtu)"]).worked, Tool.run("/sbin/ifconfig", [device, "up"]).worked else { return refuse("macOS did not start the VPN device.") }

        // First close every other way out, then change the direction.
        if let problem = LeakGuard.switchOn(device: device, request) { return refuse(problem) }
        var routes = Routes(device: device, request: request)
        defer { routes.giveBack() }
        guard routes.takeOver() else { return refuse("macOS did not send its traffic through the VPN.") }
        guard line.send(TunnelReply(device: device), device: file) else { return }
        close(file)                         // the app has it now, and a silent end of the app must end the device too

        // Stay until the app hangs up. That also happens if it crashes.
        while !line.isOver(within: 1) { routes.follow() }
    }

    private func refuse(_ problem: String) { line.send(TunnelReply(problem: problem)) }
}

/// Decides where this Mac's traffic goes.
struct Routes {
    let device: String, request: CheckedRequest
    private let store: SCDynamicStore?
    private var detour: RealNetwork?            // only for plan B: the way to the server itself
    private static let place = "State:/Network/Service/MacCheckupVPN/"

    init(device: String, request: CheckedRequest) {
        (self.device, self.request) = (device, request)
        // Everything written with these "session keys" is forgotten by macOS as soon as this program ends.
        store = SCDynamicStoreCreateWithOptions(nil, "Mac Checkup VPN" as CFString, [kSCDynamicStoreUseSessionKeys as String: true] as CFDictionary, nil, nil)
    }

    mutating func takeOver() -> Bool {
        // Plan A: introduce the VPN to macOS as a network of its own that goes before all others.
        // macOS then sets the routes and name servers and also keeps them right when the Wi-Fi changes.
        if !request.usesPlanB { publish(asOnlyNameServer: false) }
        if request.usesPlanB || !isInCharge(within: 3) {
            // Plan B: two routes that together cover everything, as wg-quick does it.
            for half in ["0.0.0.0/1", "128.0.0.0/1"] { route(["add", "-inet", half, "-interface", device]) }
            follow(isPlanB: true)
            publish(asOnlyNameServer: true)
            guard isInCharge(within: 1) else { return false }
        }
        if request.carriesIPv6 { for half in ["::/1", "8000::/1"] { route(["add", "-inet6", half, "-interface", device]) } }
        // Some networks at home use the same addresses as the VPN's name server.
        for server in nameServers { route(["add", server.isIPv6 ? "-inet6" : "-inet", "-host", "\(server)", "-interface", device]) }
        return true
    }

    /// Plan B needs a separate way to the VPN server, which changes together with the Wi-Fi.
    mutating func follow(isPlanB: Bool = false) {
        guard isPlanB || detour != nil, !request.server.isLocal, let now = RealNetwork.current(isIPv6: request.server.isIPv6), now != detour else { return }
        endDetour()
        route(["add", request.server.isIPv6 ? "-inet6" : "-inet", "-host", "\(request.server)", "-gateway", now.router])
        detour = now
    }

    private func endDetour() {
        if detour != nil { route(["delete", request.server.isIPv6 ? "-inet6" : "-inet", "-host", "\(request.server)"]) }
    }

    /// The routes into the VPN disappear together with the device.
    func giveBack() {
        endDetour()
        if let store { for key in ["IPv4", "DNS"] { SCDynamicStoreRemoveValue(store, Self.place + key as CFString) } }
    }

    private var nameServers: [Address] {
        let usable = request.dns.filter { !$0.isIPv6 || request.carriesIPv6 }
        return usable.isEmpty ? TunnelConfig.usualDNS : usable
    }

    private func publish(asOnlyNameServer: Bool) {
        guard let store, let own = request.addresses.first(where: { !$0.isIPv6 }) else { return }
        var names: [String: Any] = ["ServerAddresses": nameServers.map(\.description)]
        if asOnlyNameServer { names["SupplementalMatchDomains"] = [""] }       // "" stands for every name
        let network: [String: Any] = ["Addresses": ["\(own)"], "DestAddresses": ["\(own)"], "SubnetMasks": ["255.255.255.255"],
                                      "Router": "\(own)", "InterfaceName": device, "OverridePrimary": 1]
        SCDynamicStoreSetMultiple(store, [Self.place + "IPv4": network, Self.place + "DNS": names] as CFDictionary, nil, nil)
    }

    /// Asks macOS which way it would go now, instead of believing that it worked.
    private func isInCharge(within seconds: Double) -> Bool {
        let end = moment() + seconds
        repeat {
            if Tool.run("/sbin/route", ["-n", "get", "-inet", "1.1.1.1"]).output.contains("interface: \(device)\n") { return true }
            usleep(100_000)
        } while moment() < end
        return false
    }

    private func route(_ arguments: [String]) { Tool.run("/sbin/route", ["-q", "-n"] + arguments) }
}

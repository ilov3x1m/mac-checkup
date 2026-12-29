import Foundation

/// Makes sure that nothing leaves this Mac outside the tunnel, using pf, the firewall built into macOS.
///
/// Routes alone are not enough: a hostile Wi-Fi can announce routes of its own that pull traffic out of a VPN
/// ("TunnelVision"), apps can ask for a certain network, and new-style (IPv6) traffic often goes around a VPN.
public enum LeakGuard {
    /// macOS reads all rules below "com.apple/", in alphabetical order. The zeros make ours the first,
    /// and the file with Apple's own rules stays as it is. A restart of the Mac removes everything.
    static let place = "com.apple/000.mac-checkup"
    private static let firewall = "/sbin/pfctl"
    private static let receipt = "/var/run/mac-checkup-vpn"        // proves that we asked for the firewall, so we can say when we no longer need it

    static let localIPv4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255"]
    static let localIPv6 = ["fe80::/10", "fc00::/7", "ff00::/8"]

    /// The first rule that fits a packet decides. "no state" matters: without it, connections inside this Mac
    /// and to devices at home that were already open before the VPN started would be cut.
    public static func rules(device: String, _ request: CheckedRequest) -> String {
        let family = request.server.isIPv6 ? "inet6" : "inet"
        var rules = ["pass quick on lo0 all no state"]
        // Through the tunnel: we may contact everybody, but nobody may contact us.
        rules += request.addresses.map { "pass out quick on \(device) from \($0) to any keep state" }
        rules += [
            // Connections from before the VPN still use the old address. Refusing them makes apps connect again, now through the VPN.
            "block return out quick on \(device) all",
            "block drop in quick on \(device) all",
        ]
        // Nobody nearby may pretend to be the other end of the tunnel.
        rules += request.addresses.map { "block drop in quick on ! \(device) from any to \($0)" }
        guard request.blocksLeaks else { return rules.joined(separator: "\n") + "\n" }
        rules += [
            "pass out quick \(family) proto udp from any to \(request.server) port = \(request.port) no state",
            // Getting an address from the Wi-Fi, and finding the router
            "pass out quick inet proto udp from any port = 68 to any port = 67 no state",
            "pass out quick inet6 proto udp from any port = 546 to any port = 547 no state",
            "pass out quick inet6 proto icmp6 all icmp6-type { routersol, routeradv, neighbrsol, neighbradv } no state",
            // Nobody outside learns which sites are looked up, not even the Wi-Fi's own router.
            "block return out quick proto { tcp, udp } from any to any port { 53, 853 }",
            // Printers, speakers and other devices at home keep working.
            "pass out quick inet from any to { \(localIPv4.joined(separator: ", ")) } no state allow-opts",
            "pass out quick inet6 from any to { \(localIPv6.joined(separator: ", ")) } no state allow-opts",
            // Everything else is refused at once, so that apps do not wait for an answer that never comes.
            "block return out quick all",
        ]
        return rules.joined(separator: "\n") + "\n"
    }

    /// Returns what went wrong, or nil if everything is guarded.
    public static func switchOn(device: String, _ request: CheckedRequest) -> String? {
        func readsOurPlace() -> Bool { Tool.run(firewall, ["-s", "rules"]).output.contains("anchor \"com.apple/*\"") }
        // Normally macOS loads its standard rules at every start. If there are no rules at all, load them now.
        if !readsOurPlace(), !Tool.run(firewall, ["-s", "rules"]).output.contains(#/(?m)^(pass|block|anchor|scrub)/#) { Tool.run(firewall, ["-f", "/etc/pf.conf"]) }
        guard readsOurPlace() else { return "macOS's firewall is set up in an unusual way, so leaks cannot be blocked." }
        let loaded = Tool.run(firewall, ["-a", place, "-f", "-"], input: rules(device: device, request))
        guard loaded.worked else { return "macOS's firewall did not accept the rules against leaks." }
        let enabled = Tool.run(firewall, ["-E"]).output
        if let token = enabled.firstMatch(of: #/Token : (\d+)/#)?.output.1 {
            FileManager.default.createFile(atPath: receipt, contents: Data(token.utf8), attributes: [.posixPermissions: 0o600])
        }
        // Asked for is not the same as done.
        let active = Tool.run(firewall, ["-a", place, "-s", "rules"]).output
        guard Tool.run(firewall, ["-s", "info"]).output.contains("Status: Enabled"), active.contains("block drop in quick on \(device) all"),
              active.contains("block return out quick all") || !request.blocksLeaks else { return "macOS's firewall did not start." }
        return nil
    }

    /// Removes every trace. Does no harm if there is nothing to remove.
    public static func switchOff() {
        Tool.run(firewall, ["-a", place, "-F", "all"])
        if let token = try? String(contentsOfFile: receipt, encoding: .utf8), !token.isEmpty, token.allSatisfy(\.isNumber) { Tool.run(firewall, ["-X", token]) }
        unlink(receipt)
    }

    /// True if an earlier VPN did not clean up, so the internet may still be blocked.
    public static var isLeftOver: Bool { FileManager.default.fileExists(atPath: receipt) && !Tool.run("/usr/bin/pgrep", ["-x", "TunnelHelper"]).worked }
}

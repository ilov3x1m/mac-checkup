import Darwin
import Foundation

/// Is everything really protected? This asks macOS and tries to get around the VPN, instead of believing that it worked.
public struct VPNProof: Equatable, Sendable {
    /// New connections go into the VPN.
    public var isUsed: Bool
    /// The names of websites can be looked up, and only by servers behind the VPN.
    public var namesWork: Bool, namesStayInside: Bool
    /// Every attempt to get around the VPN failed.
    public var isTight: Bool

    public init(isUsed: Bool, namesWork: Bool, namesStayInside: Bool, isTight: Bool) {
        (self.isUsed, self.namesWork, self.namesStayInside, self.isTight) = (isUsed, namesWork, namesStayInside, isTight)
    }

    /// Takes up to a few seconds. If the VPN is tight, none of these attempts leaves this Mac.
    public static func collect(device: String, dns: [Address]) -> VPNProof {
        // Four places far apart, because routes can differ between them. One belongs to a range that is only for examples.
        let places = ["1.1.1.1", "9.9.9.9", "130.89.148.77", "203.0.113.77"]
        let isUsed = places.allSatisfy { way(to: $0) == device }
        let servers = RealNetwork.nameServers
        let isTight = !canGetAround()
        let namesStayInside = !servers.isEmpty && servers.allSatisfy { way(to: $0) == device } || isTight
        return VPNProof(isUsed: isUsed, namesWork: RealNetwork.lookUp("www.apple.com") != nil, namesStayInside: namesStayInside, isTight: isTight)
    }

    /// The device macOS would use to reach an address.
    static func way(to address: String) -> String? {
        let family = address.contains(":") ? "-inet6" : "-inet"
        return (Tool.run("/sbin/route", ["-n", "get", family, address]).output.firstMatch(of: #/interface: (\S+)/#)?.output.1).map(String.init)
    }

    /// Uses the Wi-Fi or cable directly, as a badly behaved app could.
    static func canGetAround() -> Bool {
        if let network = RealNetwork.current() {
            if network.canConnectDirectly(to: Address("1.1.1.1")!) { return true }
            if network.getsAnswer(from: Address("9.9.9.9")!) { return true }
            if let router = Address(network.router), network.getsAnswer(from: router) { return true }
        }
        if let network = RealNetwork.current(isIPv6: true), network.canConnectDirectly(to: Address("2606:4700:4700::1111")!) { return true }
        return false
    }
}

extension RealNetwork {
    /// Asks a name server for "example.com", straight through the real network.
    func getsAnswer(from server: Address, within seconds: Double = 1.5) -> Bool {
        guard let file = open(server, SOCK_DGRAM) else { return false }
        defer { close(file) }
        let question: [UInt8] = [0x4d, 0x43, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7] + Array("example".utf8) + [3] + Array("com".utf8) + [0, 0, 1, 0, 1]
        guard server.withSocketAddress(port: 53, { connect(file, $0, $1) }) == 0, write(file, question, question.count) == question.count else { return false }
        var wait = pollfd(fd: file, events: Int16(POLLIN), revents: 0), buffer = [UInt8](repeating: 0, count: 512)
        return poll(&wait, 1, Int32(seconds * 1000)) > 0 && read(file, &buffer, buffer.count) > 0
    }

    /// A socket that may only use this network.
    func open(_ target: Address, _ kind: Int32) -> Int32? {
        let file = socket(target.isIPv6 ? AF_INET6 : AF_INET, kind, 0)
        guard file >= 0 else { return nil }
        var number = Int32(bitPattern: self.number)
        guard setsockopt(file, target.isIPv6 ? IPPROTO_IPV6 : IPPROTO_IP, target.isIPv6 ? IPV6_BOUND_IF : IP_BOUND_IF, &number, 4) == 0 else { close(file); return nil }
        return file
    }
}

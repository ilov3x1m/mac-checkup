import Darwin
import Foundation
import SystemConfiguration

/// The real network below the VPN: Wi-Fi, a cable or a phone.
public struct RealNetwork: Equatable, Sendable {
    public let interface: String        // "en0"
    public let router: String           // "192.168.1.1"
    public let address: String          // this Mac's own address there
    public var number: UInt32 { if_nametoindex(interface) }

    /// The first usable network in the order chosen in System Settings.
    public static func current(isIPv6: Bool = false) -> RealNetwork? {
        guard let store = SCDynamicStoreCreate(nil, "Mac Checkup" as CFString, nil, nil) else { return nil }
        let kind = isIPv6 ? "IPv6" : "IPv4"
        let found = SCDynamicStoreCopyMultiple(store, nil, ["State:/Network/Service/[^/]+/\(kind)"] as CFArray) as? [String: Any] ?? [:]
        let order = (SCDynamicStoreCopyValue(store, "Setup:/Network/Global/IPv4" as CFString) as? [String: Any])?["ServiceOrder"] as? [String] ?? []
        return choose(from: found, order: order)
    }

    static func choose(from found: [String: Any], order: [String]) -> RealNetwork? {
        let services = found.compactMap { path, value -> (place: Int, id: String, network: RealNetwork)? in
            let parts = path.split(separator: "/")
            guard parts.count == 5, let values = value as? [String: Any], let interface = values["InterfaceName"] as? String, !isTunnel(interface),
                  let router = values["Router"] as? String, !router.isEmpty else { return nil }
            let id = String(parts[3])
            let address = (values["Addresses"] as? [String])?.first ?? ""
            return (order.firstIndex(of: id) ?? .max, id, RealNetwork(interface: interface, router: router, address: address))
        }
        return services.min { ($0.place, $0.id) < ($1.place, $1.id) }?.network
    }

    static func isTunnel(_ interface: String) -> Bool { ["utun", "ipsec", "ppp", "tun", "tap", "wg", "gif", "stf"].contains { interface.hasPrefix($0) } }

    /// Where new connections go right now: "en0", or "utun5" while a VPN is on.
    public static var main: String? {
        SCDynamicStoreCreate(nil, "Mac Checkup" as CFString, nil, nil).flatMap { SCDynamicStoreCopyValue($0, "State:/Network/Global/IPv4" as CFString) as? [String: Any] }?["PrimaryInterface"] as? String
    }

    /// The servers this Mac asks for the addresses of websites.
    public static var nameServers: [String] {
        SCDynamicStoreCreate(nil, "Mac Checkup" as CFString, nil, nil).flatMap { SCDynamicStoreCopyValue($0, "State:/Network/Global/DNS" as CFString) as? [String: Any] }?["ServerAddresses"] as? [String] ?? []
    }

    /// Finds the address behind a name. IPv4 is preferred, because every network can do that.
    public static func lookUp(_ host: String) -> Address? {
        if let address = Address(host) { return address }
        var hints = addrinfo(), list: UnsafeMutablePointer<addrinfo>?
        hints.ai_socktype = SOCK_DGRAM
        guard getaddrinfo(host, nil, &hints, &list) == 0 else { return nil }
        defer { freeaddrinfo(list) }
        var found: [Address] = [], next = list
        while let entry = next {
            let info = entry.pointee
            next = info.ai_next
            if info.ai_family == AF_INET { found += [info.ai_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { Address(bytes: withUnsafeBytes(of: $0.pointee.sin_addr) { Array($0) }) }].compactMap { $0 } }
            if info.ai_family == AF_INET6 { found += [info.ai_addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { Address(bytes: withUnsafeBytes(of: $0.pointee.sin6_addr) { Array($0) }) }].compactMap { $0 } }
        }
        return found.first { !$0.isIPv6 } ?? found.first
    }

    /// Tries to go around the VPN: connects straight through the real network. While leaks are blocked, this has to fail.
    public func canConnectDirectly(to address: Address, port: UInt16 = 443, within seconds: Double = 3) -> Bool {
        guard let file = open(address, SOCK_STREAM) else { return false }
        defer { close(file) }
        _ = fcntl(file, F_SETFL, O_NONBLOCK)
        let result = address.withSocketAddress(port: port) { connect(file, $0, $1) }
        if result == 0 { return true }
        guard errno == EINPROGRESS else { return false }
        var wait = pollfd(fd: file, events: Int16(POLLOUT), revents: 0)
        guard poll(&wait, 1, Int32(seconds * 1000)) > 0 else { return false }
        var problem: Int32 = 0, size = socklen_t(4)
        getsockopt(file, SOL_SOCKET, SO_ERROR, &problem, &size)
        return problem == 0
    }
}

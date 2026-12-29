import Foundation

/// Everything needed to connect to one VPN server. It is what a WireGuard file (.conf) contains,
/// so files from any provider or server work.
public struct TunnelConfig: Equatable, Codable, Sendable {
    public var privateKey: Key
    public var addresses: [AddressRange]       // what this Mac is called inside the tunnel
    public var dns: [Address]
    public var mtu: Int                        // the largest packet that fits through
    public var serverKey: Key
    public var sharedKey: Key?
    public var allowed: [AddressRange]
    public var host: String                    // empty until the address of an own server is known
    public var port: UInt16
    public var keepAlive: Int

    public static let usualMTU = 1420, usualPort: UInt16 = 51820, usualKeepAlive = 25
    /// Quad9 also refuses to look up addresses that are known to spread viruses.
    public static let usualDNS = ["9.9.9.9", "149.112.112.112"].map { Address($0)! }

    public init(privateKey: Key, addresses: [AddressRange], dns: [Address] = usualDNS, mtu: Int = usualMTU, serverKey: Key, sharedKey: Key? = nil,
                allowed: [AddressRange] = ["0.0.0.0/0", "::/0"].map { AddressRange($0)! }, host: String, port: UInt16 = usualPort, keepAlive: Int = usualKeepAlive) {
        (self.privateKey, self.addresses, self.dns, self.mtu, self.serverKey) = (privateKey, addresses, dns, mtu, serverKey)
        (self.sharedKey, self.allowed, self.host, self.port, self.keepAlive) = (sharedKey, allowed, host, port, keepAlive)
    }

    public struct Problem: Error, Equatable, LocalizedError {
        public let errorDescription: String?
        init(_ text: String) { errorDescription = text }
    }

    /// Reads a WireGuard file. `notes` says what was left out on purpose.
    public static func read(_ text: String) throws -> (config: TunnelConfig, notes: [String]) {
        guard text.utf8.count < 100_000 else { throw Problem("This file is too large to be a VPN file.") }
        var section = "", servers = 0, values: [String: String] = [:], notes: [String] = []
        for line in text.replacingOccurrences(of: "\u{FEFF}", with: "").split(whereSeparator: \.isNewline) {
            let line = line.split(separator: "#", omittingEmptySubsequences: false)[0].trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            if line.hasPrefix("[") {
                section = line.lowercased()
                if section == "[peer]" { servers += 1 }
                else if section != "[interface]" { throw Problem("This is not a WireGuard file. It has a part called \(line.prefix(40)).") }
                continue
            }
            let parts = line.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard !section.isEmpty, parts.count == 2 else { throw Problem("This is not a WireGuard file. They start with [Interface] and [Peer].") }
            let name = parts[0].lowercased(), key = section + name
            // Lists may be spread over several lines.
            if ["address", "dns", "allowedips"].contains(name), let earlier = values[key] { values[key] = earlier + "," + parts[1] } else { values[key] = parts[1] }
        }
        guard servers > 0 else { throw Problem("This is not a WireGuard file. They start with [Interface] and [Peer].") }
        guard servers == 1 else { throw Problem("This file describes \(servers) servers. Mac Checkup needs a file with one.") }
        func value(_ key: String) -> String? { values[key].flatMap { $0.isEmpty ? nil : $0 } }
        func list(_ key: String) -> [String] { (value(key) ?? "").split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty } }
        func need<T>(_ what: String, _ key: String, _ make: (String) -> T?) throws -> T {
            guard let text = value(key) else { throw Problem("The \(what) is missing from this file.") }
            guard let result = make(text) else { throw Problem("The \(what) in this file is not valid.") }
            return result
        }

        let privateKey = try need("private key", "[interface]privatekey") { Key($0) }
        let serverKey = try need("server's public key", "[peer]publickey") { Key($0) }
        let sharedKey = try value("[peer]presharedkey").map { _ in try need("shared key", "[peer]presharedkey") { Key($0) } }
        let addresses = try list("[interface]address").map { text in
            guard let range = AddressRange(text) else { throw Problem("The address “\(text.prefix(60))” in this file is not valid.") }
            return range
        }
        guard addresses.contains(where: { !$0.address.isIPv6 }) else { throw Problem("This file gives this Mac no IPv4 address, which Mac Checkup needs.") }
        let allowed = try list("[peer]allowedips").map { text in
            guard let range = AddressRange(text) else { throw Problem("The address range “\(text.prefix(60))” in this file is not valid.") }
            return range
        }
        let (host, port) = try need("server's address", "[peer]endpoint") { split($0) }

        // Names in this list are search domains, which this app does not need.
        var dns = list("[interface]dns").compactMap { Address($0) }
        if dns.isEmpty { dns = usualDNS; notes.append("It names no DNS server, so Quad9 (9.9.9.9) is used.") }
        let mtu = value("[interface]mtu").flatMap { Int($0) }.map { min(max($0, 1280), 1500) } ?? usualMTU
        var keepAlive = value("[peer]persistentkeepalive").flatMap { Int($0) } ?? usualKeepAlive
        if !(1...65535).contains(keepAlive) { keepAlive = usualKeepAlive }

        let commands = ["preup", "postup", "predown", "postdown"].filter { value("[interface]" + $0) != nil }
        if !commands.isEmpty { notes.append("It also contains commands to run on this Mac. They were left out: a VPN does not need them, and a bad file could do harm with them.") }
        // Some providers use a changed WireGuard that hides itself. An ordinary one cannot talk to it.
        if ["jc", "jmin", "s1", "s2", "h1", "h2"].contains(where: { value("[interface]" + $0) != nil }) { throw Problem("This file is for AmneziaWG, a changed version of WireGuard that Mac Checkup does not speak.") }

        let config = TunnelConfig(privateKey: privateKey, addresses: addresses, dns: dns, mtu: mtu, serverKey: serverKey, sharedKey: sharedKey,
                                  allowed: allowed, host: host, port: port, keepAlive: keepAlive)
        guard config.carriesEverything else { throw Problem("This file sends only part of your traffic through the VPN. Mac Checkup needs one for all traffic (AllowedIPs = 0.0.0.0/0).") }
        guard privateKey.publicKey != serverKey else { throw Problem("The two keys in this file belong together, so it cannot work.") }
        return (config, notes)
    }

    /// "example.com:51820" or "[2001:db8::1]:51820"
    static func split(_ text: String) -> (String, UInt16)? {
        guard let colon = text.lastIndex(of: ":"), let port = UInt16(text[text.index(after: colon)...]), port > 0 else { return nil }
        var host = String(text[..<colon])
        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()); guard Address(host)?.isIPv6 == true else { return nil } }
        return isHost(host) ? (host, port) : nil
    }

    /// An address or an ordinary name, and nothing else.
    public static func isHost(_ text: String) -> Bool {
        if Address(text) != nil { return true }
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard (1...253).contains(text.utf8.count), !parts.allSatisfy({ $0.allSatisfy(\.isNumber) }) else { return false }
        return parts.allSatisfy { part in
            (1...63).contains(part.utf8.count) && part.first != "-" && part.last != "-" && part.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
        }
    }

    /// Does all old-style internet traffic go through the tunnel? (Some files write it as two halves.)
    var carriesEverything: Bool {
        let four = allowed.filter { !$0.address.isIPv6 }
        return four.contains { $0.length == 0 } || Set(["0.0.0.0/1", "128.0.0.0/1"]).isSubset(of: four.map(\.description))
    }

    /// New-style traffic is only carried if the server gave us an address for it. Otherwise it is blocked, not leaked.
    public var carriesIPv6: Bool { addresses.contains { $0.address.isIPv6 } && allowed.contains { $0.address.isIPv6 && $0.length <= 1 } }

    /// The same settings as a file, for the WireGuard app on a phone for example.
    public var text: String {
        """
        [Interface]
        PrivateKey = \(privateKey.text)
        Address = \(addresses.map(\.description).joined(separator: ", "))
        DNS = \(dns.map(\.description).joined(separator: ", "))
        MTU = \(mtu)

        [Peer]
        PublicKey = \(serverKey.text)
        \(sharedKey.map { "PresharedKey = \($0.text)\n" } ?? "")AllowedIPs = \(allowed.map(\.description).joined(separator: ", "))
        Endpoint = \(host.contains(":") ? "[\(host)]" : host):\(port)
        PersistentKeepalive = \(keepAlive)

        """
    }
}

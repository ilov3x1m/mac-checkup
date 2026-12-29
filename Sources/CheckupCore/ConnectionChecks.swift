import CoreWLAN
import Foundation
import SystemConfiguration

/// Is the way to the internet safe, and is anything standing in the middle?
public enum ConnectionChecks {
    public static func run() -> [Finding] {
        let network = Network.read()
        return [
            readWifi(),
            vpn(interface: network.interface),
            proxy(network.proxies),
            hosts((try? String(contentsOfFile: "/etc/hosts", encoding: .utf8))),
            dns(byHand: network.manualDNS, inUse: network.dns),
            listeners(Shell.run("/usr/sbin/lsof", ["+c0", "-nP", "-iTCP", "-sTCP:LISTEN"])),
        ]
    }

    private static func readWifi() -> Finding {
        let radio = CWWiFiClient.shared().interface()
        let link = radio?.interfaceName.flatMap { SCDynamicStoreCopyValue(nil, "State:/Network/Interface/\($0)/Link" as CFString) as? [String: Any] }
        return wifi(isOn: radio?.powerOn() ?? false, isConnected: link?["Active"] as? Bool ?? false, security: radio?.security())
    }

    /// What macOS is using at this moment.
    struct Network {
        var interface: String?
        var dns: [String] = []
        var manualDNS: [String] = []
        var proxies: [String: Any] = [:]

        static func read() -> Network {
            var network = Network()
            guard let store = SCDynamicStoreCreate(nil, "MacCheckup" as CFString, nil, nil) else { return network }
            func value(_ key: String) -> [String: Any]? { SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any] }
            let route = value("State:/Network/Global/IPv4") ?? value("State:/Network/Global/IPv6")
            network.interface = route?["PrimaryInterface"] as? String
            network.dns = value("State:/Network/Global/DNS")?["ServerAddresses"] as? [String] ?? []
            if let service = route?["PrimaryService"] as? String {
                network.manualDNS = value("Setup:/Network/Service/\(service)/DNS")?["ServerAddresses"] as? [String] ?? []
            }
            network.proxies = SCDynamicStoreCopyProxies(store) as? [String: Any] ?? [:]
            return network
        }
    }

    static func wifi(isOn: Bool, isConnected: Bool, security: CWSecurity?) -> Finding {
        let title = "Wi-Fi"
        let action = Action.openSettings("com.apple.wifi-settings-extension")
        let meaning = "Encrypted Wi-Fi stops people nearby from listening in. WPA2 and WPA3 are safe; open networks and WEP are not."
        let advice = "Use a VPN or your phone's hotspot for anything private, and avoid signing in to important accounts here."
        guard isOn, let security else {
            return Finding("wifi", .connection, title, .info, "Wi-Fi is off.", meaning: meaning, action: action)
        }
        // Without a network the radio can report "no encryption", which would be a false alarm.
        guard isConnected else {
            return Finding("wifi", .connection, title, .info, "Not connected to a Wi-Fi network.", meaning: meaning, action: action)
        }
        switch security {
        case .wpa3Personal, .wpa3Enterprise, .wpa3Transition:
            return Finding("wifi", .connection, title, .good, "Encrypted with WPA3, the strongest kind.", meaning: meaning, action: action)
        case .wpa2Personal, .wpa2Enterprise, .personal, .enterprise, .wpaPersonalMixed, .wpaEnterpriseMixed, .OWE, .oweTransition:
            return Finding("wifi", .connection, title, .good, "Encrypted.", meaning: meaning, action: action)
        case .none:
            return Finding("wifi", .connection, title, .warning, "This network is open. People nearby could listen in.", meaning: meaning, advice: advice, action: action)
        case .WEP, .dynamicWEP, .wpaPersonal, .wpaEnterprise:
            return Finding("wifi", .connection, title, .warning, "This network uses old encryption that is easy to break.", meaning: meaning,
                           advice: "If it is your router, switch it to WPA2 or WPA3. Otherwise: " + advice.prefix(1).lowercased() + advice.dropFirst(), action: action)
        default:
            return Finding("wifi", .connection, title, .unknown, "The kind of encryption could not be read.", meaning: meaning, action: action)
        }
    }

    static func vpn(interface: String?) -> Finding {
        let title = "VPN"
        let meaning = "A VPN hides your traffic from the network you are on. The company or server at the other end sees it instead. It is useful on public Wi-Fi, but it does not stop viruses."
        guard let interface else {
            return Finding("vpn", .connection, title, .info, "This Mac is not connected to a network.", meaning: meaning)
        }
        let isOn = ["utun", "ipsec", "ppp", "tun", "wg"].contains { interface.hasPrefix($0) }
        return Finding("vpn", .connection, title, isOn ? .good : .info,
                       isOn ? "On. Your traffic goes through the VPN." : "Off. That is fine on a network you trust.", meaning: meaning,
                       advice: isOn ? nil : "On public Wi-Fi, switch on a VPN. Mac Checkup has one of its own.",
                       details: [Detail("Connection", interface)], action: .openVPN)
    }

    static func proxy(_ settings: [String: Any]) -> Finding {
        func isOn(_ key: String) -> Bool { settings[key] as? Int == 1 }
        var found: [Detail] = []
        for (key, name) in [("HTTP", "Web"), ("HTTPS", "Secure web"), ("SOCKS", "All traffic")] where isOn(key + "Enable") {
            let port = (settings[key + "Port"] as? Int).map { ":\($0)" } ?? ""
            found.append(Detail(name, "\(settings[key + "Proxy"] as? String ?? "unknown")\(port)"))
        }
        if isOn("ProxyAutoConfigEnable") {
            found.append(Detail("Automatic", settings["ProxyAutoConfigURLString"] as? String ?? "unknown address"))
        }
        return Finding("proxy", .connection, "Proxy", found.isEmpty ? .good : .warning,
                       found.isEmpty ? "None. Your traffic is not being redirected." : "Your web traffic passes through another computer or program.",
                       meaning: "A proxy sits between you and the internet and can see or change what passes. Some viruses set one up in secret.",
                       advice: found.isEmpty ? nil : "If your school, employer or ad blocker did not set this up, remove it: Network, your connection, Details, Proxies.",
                       details: found, action: found.isEmpty ? nil : .openSettings("com.apple.Network-Settings.extension"))
    }

    static func hosts(_ text: String?) -> Finding {
        let title = "Address book for websites"
        let meaning = "The hosts file can send a website name to a different computer. Viruses use it to block security sites or to show fake ones."
        guard let text else {
            return Finding("hosts", .connection, title, .unknown, "The hosts file could not be read.", meaning: meaning)
        }
        let blocked: Set<Substring> = ["127.0.0.1", "0.0.0.0", "::1", "::", "fe80::1%lo0", "255.255.255.255"]
        let normal: Set<Substring> = ["localhost", "broadcasthost"]
        var redirected: [Detail] = [], blockedNames = 0
        for line in text.split(whereSeparator: \.isNewline) {
            let words = line.prefix { $0 != "#" }.split(whereSeparator: \.isWhitespace)
            guard let address = words.first else { continue }
            for name in words.dropFirst() where !normal.contains(name) {
                if blocked.contains(address) { blockedNames += 1 } else { redirected.append(Detail(String(name), String(address))) }
            }
        }
        if !redirected.isEmpty {
            return Finding("hosts", .connection, title, .warning, "\(counted(redirected.count, "website name")) redirected to another address.", meaning: meaning,
                           advice: "If you did not add these for your own work, delete them from /etc/hosts.", details: Array(redirected.prefix(20)))
        }
        return Finding("hosts", .connection, title, blockedNames > 0 ? .info : .good,
                       blockedNames > 0 ? "\(counted(blockedNames, "website name")) blocked. Ad blockers do this." : "Nothing is redirected.", meaning: meaning)
    }

    static func dns(byHand: [String], inUse: [String]) -> Finding {
        let known = ["1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google", "9.9.9.9": "Quad9",
                     "149.112.112.112": "Quad9", "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS"]
        let strangers = byHand.filter { known[$0] == nil && !isPrivate($0) }
        let companies = Set(byHand.compactMap { known[$0] }).sorted()
        let answer = !strangers.isEmpty ? "Names are looked up at an address that was set by hand."
            : !companies.isEmpty ? "Set by hand to \(companies.joined(separator: " and "))." : "Your router or VPN chooses it, which is normal."
        return Finding("dns", .connection, "Name lookup (DNS)", strangers.isEmpty ? .good : .info, answer,
                       meaning: "DNS turns website names into addresses. Whoever runs it could send you to a fake site.",
                       advice: strangers.isEmpty ? nil : "If you do not recognise the address, remove it: Network, your connection, Details, DNS.",
                       details: inUse.map { Detail(known[$0] ?? "Server", $0) }, action: .openSettings("com.apple.Network-Settings.extension"))
    }

    static func isPrivate(_ address: String) -> Bool {
        let parts = address.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 4 else {
            return ["fe80", "fd", "fc", "::1"].contains { address.lowercased().hasPrefix($0) }
        }
        return parts[0] == 10 || parts[0] == 127 || (parts[0] == 192 && parts[1] == 168) || (parts[0] == 172 && (16...31).contains(parts[1]))
            || (parts[0] == 100 && (64...127).contains(parts[1]))
    }

    static func listeners(_ text: String?, isApple: (pid_t) -> Bool = { Programs.path(of: $0).map(Programs.isPartOfMacOS) ?? false }) -> Finding {
        let title = "Apps open to the network"
        let meaning = "These apps accept connections from other devices. The firewall decides who gets through. Only programs that run under your account are visible here."
        guard let text else {
            return Finding("listeners", .connection, title, .unknown, "Open connections could not be listed.", meaning: meaning)
        }
        var ports: [String: Set<String>] = [:], others = Set<String>()
        for line in text.split(separator: "\n").dropFirst() {
            let columns = line.split(separator: " ", omittingEmptySubsequences: true)
            guard columns.count >= 9 else { continue }
            let address = columns[8]
            if address.hasPrefix("127.") || address.hasPrefix("[::1]") || address.hasPrefix("localhost") { continue }
            var app = columns[0].replacingOccurrences(of: "\\x20", with: " ")
            // A name proves nothing, so look at where the program really is.
            if pid_t(columns[1]).map(isApple) ?? false { app += " (Apple)" } else { others.insert(app) }
            ports[app, default: []].insert(String(address.split(separator: ":").last ?? "?"))
        }
        let details = ports.sorted { $0.key.lowercased() < $1.key.lowercased() }
            .map { Detail($0.key, "port " + $0.value.sorted().joined(separator: ", ")) }
        return Finding("listeners", .connection, title, others.isEmpty ? .good : .info,
                       others.isEmpty ? "Only Apple's own services." : "\(counted(others.count, "app")) besides Apple's: \(Sweep.shortList(others.sorted())).",
                       meaning: meaning, advice: others.isEmpty ? nil : "Quit anything you do not recognise.", details: details)
    }
}

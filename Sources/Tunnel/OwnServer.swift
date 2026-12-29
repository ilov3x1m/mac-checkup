import Foundation

/// A VPN server of your own. This makes all keys, the settings for up to five devices, and a script
/// that turns a new Linux server into the other end of the tunnel without any typing.
public struct OwnServer: Codable, Equatable, Sendable {
    /// Settings per device. The first one is for this Mac.
    public var devices: [TunnelConfig]
    /// The server's own secret. Only kept until the server has answered for the first time.
    public var secret: Key?
    var network: String             // "10.87.12."

    public static let mostDevices = 5

    public init() {
        let secret = Key.newPrivate()
        // Rarely used addresses, so that they do not clash with the ones at home.
        let network = "10.\(Int.random(in: 64...191)).\(Int.random(in: 0...255))."
        devices = (0..<Self.mostDevices).map { number in
            TunnelConfig(privateKey: .newPrivate(), addresses: [AddressRange("\(network)\(number + 2)/32")!], serverKey: secret.publicKey, sharedKey: .newShared(), host: "")
        }
        (self.secret, self.network) = (secret, network)
    }

    public var host: String {
        get { devices[0].host }
        set { for number in devices.indices { devices[number].host = newValue } }
    }

    /// nil once the secret has been forgotten.
    public var script: String? {
        guard let secret else { return nil }
        let port = devices[0].port
        let firewall = [
            "INPUT -p udp --dport \(port) -j ACCEPT",
            "FORWARD -i %i -j ACCEPT",
            "FORWARD -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            "FORWARD -i %i -d 169.254.0.0/16 -j DROP",          // comes last, so it ends up first
        ]
        let nat = "POSTROUTING -s \(network)0/24 ! -o %i -j MASQUERADE"
        let up = firewall.map { "PostUp = iptables -I \($0)" } + ["PostUp = iptables -t nat -A \(nat)"]
        let down = firewall.map { "PostDown = iptables -D \($0)" } + ["PostDown = iptables -t nat -D \(nat)"]
        let peers = devices.enumerated().map { number, device in
            """
            [Peer]
            # \(number == 0 ? "This Mac" : "Device \(number + 1)")
            PublicKey = \(device.privateKey.publicKey.text)
            PresharedKey = \(device.sharedKey?.text ?? "")
            AllowedIPs = \(device.addresses[0])
            """
        }
        return """
        #!/bin/bash
        # Turns a new Ubuntu (22.04 or newer) or Debian (12 or newer) server into your own VPN server.
        #
        # When you create the server, paste all of this into the box called "user data" or "cloud-init".
        # It runs by itself on the first start and needs about three minutes.
        # On a server that is already running, save it as a file and start it with: sudo bash FILE
        #
        # It contains the server's secret key, so do not share it.
        set -euo pipefail
        exec >> /var/log/mac-checkup-vpn.log 2>&1
        export DEBIAN_FRONTEND=noninteractive

        # Right after the first start, the server is often busy with updates. So try again for a while.
        for try in $(seq 30); do
            echo "Installing, try $try"
            apt-get update && apt-get -o DPkg::Lock::Timeout=60 install -y wireguard iptables unattended-upgrades && break
            sleep 10
        done
        command -v wg-quick
        command -v iptables

        # Security updates install themselves from now on.
        cat > /etc/apt/apt.conf.d/20auto-upgrades <<'END'
        APT::Periodic::Update-Package-Lists "1";
        APT::Periodic::Unattended-Upgrade "1";
        END

        # The server passes traffic on instead of keeping it.
        echo "net.ipv4.ip_forward = 1" > /etc/sysctl.d/99-mac-checkup-vpn.conf
        sysctl -p /etc/sysctl.d/99-mac-checkup-vpn.conf

        umask 077
        mkdir -p /etc/wireguard
        cat > /etc/wireguard/wg0.conf <<'END'
        [Interface]
        Address = \(network)1/24
        ListenPort = \(port)
        PrivateKey = \(secret.text)
        MTU = \(devices[0].mtu)
        # Opens the server's own firewall for the VPN and sends its traffic to the internet under the server's address.
        # 169.254.x.x is where cloud companies keep the server's own secrets, so the VPN may not go there.
        \((up + down).joined(separator: "\n"))

        \(peers.joined(separator: "\n\n"))
        END

        systemctl enable wg-quick@wg0
        systemctl restart wg-quick@wg0
        wg show wg0 listen-port
        echo "Ready. The VPN server is running."

        """
    }
}

/// What the app remembers about the VPN between two starts.
public struct SavedVPN: Codable, Equatable, Sendable {
    public enum Kind: Codable, Equatable, Sendable { case file(TunnelConfig, name: String), own(OwnServer) }
    public var kind: Kind
    public var blocksLeaks = true

    public init(_ kind: Kind) { self.kind = kind }

    /// nil while the address of an own server is still missing.
    public var config: TunnelConfig? {
        switch kind {
        case .file(let config, _): return config
        case .own(let server): return server.host.isEmpty ? nil : server.devices[0]
        }
    }
    public var own: OwnServer? { if case .own(let server) = kind { return server } else { return nil } }
}

// Keys and addresses are stored as ordinary text.
extension Key: Codable {
    public init(from decoder: Decoder) throws {
        guard let key = Key(try decoder.singleValueContainer().decode(String.self)) else { throw TunnelConfig.Problem("The saved key is damaged.") }
        self = key
    }
    public func encode(to encoder: Encoder) throws { var place = encoder.singleValueContainer(); try place.encode(text) }
}

extension Address: Codable {
    public init(from decoder: Decoder) throws {
        guard let address = Address(try decoder.singleValueContainer().decode(String.self)) else { throw TunnelConfig.Problem("The saved address is damaged.") }
        self = address
    }
    public func encode(to encoder: Encoder) throws { var place = encoder.singleValueContainer(); try place.encode(description) }
}

extension AddressRange: Codable {
    public init(from decoder: Decoder) throws {
        guard let range = AddressRange(try decoder.singleValueContainer().decode(String.self)) else { throw TunnelConfig.Problem("The saved address is damaged.") }
        self = range
    }
    public func encode(to encoder: Encoder) throws { var place = encoder.singleValueContainer(); try place.encode(description) }
}

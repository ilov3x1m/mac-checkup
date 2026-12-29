import Darwin
import Foundation

/// An internet address, old style (192.168.1.1, 4 bytes) or new style (fe80::1, 16 bytes).
public struct Address: Equatable, Hashable, Sendable, CustomStringConvertible {
    public let bytes: [UInt8]
    public var isIPv6: Bool { bytes.count == 16 }

    public init?(bytes: [UInt8]) {
        guard bytes.count == 4 || bytes.count == 16 else { return nil }
        self.bytes = bytes
    }

    /// Only accepts complete, plain addresses. Names, "10.1" and "01.2.3.4" are refused, and so is "fe80::1%en0",
    /// which macOS would quietly turn into a different address.
    public init?(_ text: String) {
        guard text.utf8.allSatisfy({ $0.isAddressLetter }) else { return nil }
        var four = in_addr(), sixteen = in6_addr()
        if inet_pton(AF_INET, text, &four) == 1 { bytes = withUnsafeBytes(of: &four) { Array($0) } }
        else if inet_pton(AF_INET6, text, &sixteen) == 1 { bytes = withUnsafeBytes(of: &sixteen) { Array($0) } }
        else { return nil }
        if !isIPv6, description != text { return nil }
    }

    public var description: String {
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(isIPv6 ? AF_INET6 : AF_INET, bytes, &text, socklen_t(text.count))
        return String(cString: text)
    }

    /// Addresses that only mean something inside a home or office network, or on this Mac itself.
    public var isLocal: Bool {
        if isIPv6 { return bytes[0] == 0xff || bytes[0] & 0xfe == 0xfc || (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80) || bytes.dropLast().allSatisfy { $0 == 0 } }
        switch (bytes[0], bytes[1]) {
        case (0, _), (10, _), (127, _), (192, 168), (169, 254), (172, 16...31), (224..., _): return true
        default: return false
        }
    }

    /// The real length of an IP packet, without the filling at the end.
    /// nil if it is damaged or not addressed to this Mac: a server has no business sending anything else.
    static func lengthOfPacket(_ packet: Data, to addresses: [Address]) -> Int? {
        packet.withUnsafeBytes { packet in
            func isOurs(_ place: Int, _ size: Int) -> Bool { addresses.isEmpty || addresses.contains { $0.bytes.count == size && $0.bytes.elementsEqual(packet[place..<place + size]) } }
            guard let first = packet.first else { return nil }
            switch first >> 4 {
            case 4:
                guard packet.count >= 20, first & 15 >= 5 else { return nil }
                let length = Int(packet[2]) << 8 | Int(packet[3])
                return length >= Int(first & 15) * 4 && length <= packet.count && isOurs(16, 4) ? length : nil
            case 6:
                guard packet.count >= 40 else { return nil }
                let length = 40 + (Int(packet[4]) << 8 | Int(packet[5]))
                return length <= packet.count && isOurs(24, 16) ? length : nil
            default: return nil
            }
        }
    }
}

/// A range of addresses such as 10.0.0.0/8.
public struct AddressRange: Equatable, Hashable, Sendable, CustomStringConvertible {
    public let address: Address, length: Int

    /// "10.0.0.2/32", or just "10.0.0.2" for a single address.
    public init?(_ text: String) {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count <= 2, let address = Address(String(parts[0])) else { return nil }
        let full = address.bytes.count * 8
        guard parts.count == 2 else { (self.address, length) = (address, full); return }
        guard parts[1].count <= 3, parts[1].allSatisfy(\.isASCII), let length = Int(parts[1]), (0...full).contains(length), parts[1].first != "+" else { return nil }
        (self.address, self.length) = (address, length)
    }

    public var description: String { "\(address)/\(length)" }

    public func contains(_ other: Address) -> Bool {
        guard other.bytes.count == address.bytes.count else { return false }
        for bit in 0..<length {
            let difference: UInt8 = address.bytes[bit / 8] ^ other.bytes[bit / 8]
            let mask: UInt8 = 0x80 >> UInt8(bit % 8)
            if difference & mask != 0 { return false }
        }
        return true
    }
}

private extension UInt8 {
    /// 0-9, a-f, a dot or a colon
    var isAddressLetter: Bool { (0x30...0x3a).contains(self) || (0x41...0x46).contains(self) || (0x61...0x66).contains(self) || self == 0x2e }
}

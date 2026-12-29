import CTunnel
import Darwin
import Foundation

// Only an administrator may create a VPN device and decide where traffic goes. A small separate program,
// TunnelHelper, does just that. It never sees a key and never touches a packet: all encryption happens in
// the app, without special rights. This file holds what the two say to each other.

/// What the app asks for. Everything arrives as text and is checked again on the other side.
public struct TunnelRequest: Codable, Equatable, Sendable {
    public var server: String, port: UInt16
    public var addresses: [String], dns: [String]
    public var mtu: Int
    public var carriesIPv6: Bool
    public var blocksLeaks: Bool
    public var usesPlanB = false        // only for tests, see Routes in the helper

    public init(_ config: TunnelConfig, server: Address, blocksLeaks: Bool) {
        (self.server, port, mtu) = (server.description, config.port, config.mtu)
        addresses = config.addresses.map(\.address.description)
        dns = config.dns.map(\.description)
        (carriesIPv6, self.blocksLeaks) = (config.carriesIPv6, blocksLeaks)
    }
}

/// The same, checked: only real addresses are left, so nothing else can slip into a command or a firewall rule.
public struct CheckedRequest: Equatable, Sendable {
    public let server: Address, port: UInt16, addresses: [Address], dns: [Address], mtu: Int, carriesIPv6: Bool, blocksLeaks: Bool, usesPlanB: Bool

    public init?(_ request: TunnelRequest) {
        let addresses = request.addresses.compactMap { Address($0) }, dns = request.dns.compactMap { Address($0) }
        guard let server = Address(request.server), request.port > 0, addresses.count == request.addresses.count, dns.count == request.dns.count,
              addresses.contains(where: { !$0.isIPv6 }), (1...8).contains(addresses.count), (1...8).contains(dns.count), (1280...1500).contains(request.mtu) else { return nil }
        carriesIPv6 = request.carriesIPv6 && addresses.contains(where: \.isIPv6)
        self.addresses = addresses.filter { [carriesIPv6] in !$0.isIPv6 || carriesIPv6 }
        (self.server, port, self.dns, mtu, blocksLeaks, usesPlanB) = (server, request.port, dns, request.mtu, request.blocksLeaks, request.usesPlanB)
    }
}

/// What the helper answers. The device itself travels along with it.
public struct TunnelReply: Codable, Equatable, Sendable {
    public var device: String?          // "utun5"
    public var problem: String?
    public init(device: String? = nil, problem: String? = nil) { (self.device, self.problem) = (device, problem) }
}

/// One end of the private line between the app and the helper. Each message is one line of JSON.
public final class HelperLine: @unchecked Sendable {
    public let socket: Int32
    private var rest = Data()

    public init(socket: Int32) {
        self.socket = socket
        var yes: Int32 = 1
        setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &yes, 4)       // an error instead of a crash if the other side is gone
    }
    deinit { close(socket) }

    @discardableResult
    public func send(_ message: some Encodable, device: Int32 = -1) -> Bool {
        guard var data = try? JSONEncoder().encode(message) else { return false }
        data.append(10)
        return data.withUnsafeBytes { ct_send(socket, $0.baseAddress, $0.count, device) } == 0
    }

    /// Waits for the next message. nil if the other side is gone, too slow, or talks nonsense.
    public func receive<Message: Decodable>(_ type: Message.Type, within seconds: Double) -> (message: Message, device: Int32)? {
        let end = moment() + seconds
        var device: Int32 = -1
        while true {
            if let line = rest.firstIndex(of: 10) {
                let text = rest[rest.startIndex..<line]
                rest = Data(rest[(line + 1)...])
                if let message = try? JSONDecoder().decode(type, from: text) { return (message, device) }
                break
            }
            var wait = pollfd(fd: socket, events: Int16(POLLIN), revents: 0)
            let left = end - moment()
            guard rest.count < 65_536, left > 0, poll(&wait, 1, Int32(left * 1000) + 1) > 0 else { break }
            var buffer = [UInt8](repeating: 0, count: 4096), file: Int32 = -1
            let count = ct_receive(socket, &buffer, buffer.count, &file)
            if file >= 0 { if device >= 0 { close(device) }; device = file }
            guard count > 0 else { break }
            rest.append(contentsOf: buffer[0..<count])
        }
        if device >= 0 { close(device) }
        return nil
    }

    /// true as soon as the other side has hung up or said anything at all.
    public func isOver(within seconds: Double) -> Bool {
        var wait = pollfd(fd: socket, events: Int16(POLLIN), revents: 0)
        return poll(&wait, 1, Int32(seconds * 1000)) > 0
    }

    /// Who is on the other end? macOS answers this, so it cannot be faked.
    public var otherUser: uid_t? {
        var user = uid_t(), group = gid_t()
        return getpeereid(socket, &user, &group) == 0 ? user : nil
    }

    // MARK: Meeting each other

    /// The app waits at a place in its private folder...
    public static func listen(at path: String) -> Int32? {
        unlink(path)
        let waiting = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard waiting >= 0, let done = withAddress(path, { Darwin.bind(waiting, $0, $1) }), done == 0, chmod(path, 0o600) == 0, Darwin.listen(waiting, 1) == 0 else {
            if waiting >= 0 { close(waiting) }
            return nil
        }
        return waiting
    }

    /// ...until somebody who runs as `user` comes. Anybody else is sent away.
    public static func accept(_ waiting: Int32, from user: uid_t, while isWanted: () -> Bool) -> HelperLine? {
        while isWanted() {
            var wait = pollfd(fd: waiting, events: Int16(POLLIN), revents: 0)
            guard poll(&wait, 1, 100) > 0 else { continue }
            let socket = Darwin.accept(waiting, nil, nil)
            guard socket >= 0 else { continue }
            let line = HelperLine(socket: socket)
            if line.otherUser == user { return line }
        }
        return nil
    }

    public static func connect(to path: String) -> HelperLine? {
        let socket = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard socket >= 0 else { return nil }
        guard withAddress(path, { Darwin.connect(socket, $0, $1) }) == 0 else { close(socket); return nil }
        return HelperLine(socket: socket)
    }

    private static func withAddress<Result>(_ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) -> Result) -> Result? {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let letters = Array(path.utf8)
        guard letters.count < MemoryLayout.size(ofValue: address.sun_path) else { return nil }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: letters) }
        return withUnsafePointer(to: address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
    }
}

/// Runs one of the tools that come with macOS. The arguments are passed one by one, never as a command line,
/// so there is nothing to misunderstand.
public enum Tool {
    public struct Result { public let worked: Bool, output: String }

    @discardableResult
    public static func run(_ path: String, _ arguments: [String], input: String? = nil, timeout: TimeInterval = 10) -> Result {
        let process = Process(), output = Pipe(), feed = Pipe()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        (process.standardOutput, process.standardError) = (output, output)
        process.standardInput = input == nil ? FileHandle.nullDevice : feed
        do { try process.run() } catch { return Result(worked: false, output: error.localizedDescription) }
        let timer = DispatchWorkItem { process.terminate() }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: timer)
        if let input {
            try? feed.fileHandleForWriting.write(contentsOf: Data(input.utf8))
            try? feed.fileHandleForWriting.close()
        }
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        timer.cancel()
        return Result(worked: process.terminationReason == .exit && process.terminationStatus == 0, output: String(decoding: data, as: UTF8.self))
    }
}

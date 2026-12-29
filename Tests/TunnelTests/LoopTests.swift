import Darwin
import XCTest
@testable import Tunnel

/// Runs the real loop over real network sockets on this Mac. A pair of connected sockets stands in for
/// the VPN device, which only an administrator may create.
final class LoopTests: XCTestCase {
    struct Mac {
        let loop: TunnelLoop, end: Int32
        func send(_ packet: Data) { let framed = Data([0, 0, 0, packet[0] >> 4 == 6 ? 30 : 2]) + packet; _ = framed.withUnsafeBytes { write(end, $0.baseAddress, $0.count) } }
        /// The next packet that arrives, or nil after the time is up.
        func next(within seconds: Double = 5) -> Data? {
            var wait = pollfd(fd: end, events: Int16(POLLIN), revents: 0)
            guard poll(&wait, 1, Int32(seconds * 1000)) > 0 else { return nil }
            var buffer = [UInt8](repeating: 0, count: 70_000)
            let count = read(end, &buffer, buffer.count)
            return count > 4 ? Data(buffer[4..<count]) : nil
        }
    }

    static func start(_ config: TunnelConfig, server: String = "127.0.0.1", interface: UInt32? = nil) throws -> Mac {
        var ends: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_DGRAM, 0, &ends), 0)
        for end in ends { for option in [SO_SNDBUF, SO_RCVBUF] { var size: Int32 = 4 << 20; setsockopt(end, SOL_SOCKET, option, &size, 4) } }
        let loop = try TunnelLoop(config, server: Address(server)!)
        loop.start(interface: interface)
        loop.use(device: ends[0])
        return Mac(loop: loop, end: ends[1])
    }

    static func wait(_ seconds: Double = 10, until isTrue: () -> Bool) -> Bool {
        let end = moment() + seconds
        while !isTrue() { if moment() > end { return false }; usleep(10_000) }
        return true
    }

    /// A UDP socket on this Mac with a port of its own.
    static func openPort() -> (socket: Int32, port: UInt16) {
        let file = socket(AF_INET, SOCK_DGRAM, 0)
        _ = Address("127.0.0.1")!.withSocketAddress(port: 0) { Darwin.bind(file, $0, $1) }
        var address = sockaddr_in(), size = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(file, $0, &size) } }
        return (file, UInt16(bigEndian: address.sin_port))
    }

    /// Our own code on both ends: the server side is a Peer behind a plain socket.
    func testTrafficBothWaysOverRealSockets() throws {
        let macKey = Key.newPrivate(), serverKey = Key.newPrivate(), shared = Key.newShared()
        let (socket, port) = Self.openPort()
        defer { close(socket) }
        var from = sockaddr_storage(), arrived: [Data] = []
        let server = Peer(try Identity(own: serverKey, other: macKey.publicKey, shared: shared), addresses: [Address("10.7.0.1")!], mtu: 1420, keepAliveEvery: nil, transmit: { data in
            _ = data.withUnsafeBytes { bytes in withUnsafePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(socket, bytes.baseAddress, bytes.count, 0, $0, socklen_t($0.pointee.sa_len)) } } }
        }, deliver: { arrived.append($0) })
        func serve(until isDone: () -> Bool) {
            let end = moment() + 10
            while !isDone(), moment() < end {
                var wait = pollfd(fd: socket, events: Int16(POLLIN), revents: 0)
                guard poll(&wait, 1, 50) > 0 else { continue }
                var buffer = [UInt8](repeating: 0, count: 70_000), size = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let count = withUnsafeMutablePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(socket, &buffer, buffer.count, 0, $0, &size) } }
                server.receive(Data(buffer[0..<max(0, count)]), at: moment())
            }
        }

        let config = TunnelConfig(privateKey: macKey, addresses: [AddressRange("10.7.0.2/32")!], serverKey: serverKey.publicKey, sharedKey: shared, host: "127.0.0.1", port: port)
        let mac = try Self.start(config)
        defer { mac.loop.stop(); close(mac.end) }
        let packets = (0..<500).map { number in ipPacket((0..<Int.random(in: 1...1400)).map { _ in UInt8(number & 255) }, from: Address("10.7.0.2")!, to: Address("10.7.0.1")!) }
        for packet in packets.prefix(100) { mac.send(packet) }
        serve { arrived.count == 100 }
        for packet in packets.dropFirst(100) { mac.send(packet); if arrived.count % 50 == 0 { usleep(200) } }
        serve { arrived.count == 500 }
        XCTAssertEqual(arrived, packets)
        XCTAssertTrue(Self.wait { mac.loop.status.isAnswering && mac.loop.status.bytesOut >= packets.reduce(0) { $0 + Int64($1.count) } })

        let answer = ipPacket(Array("hello".utf8), from: Address("10.7.0.1")!, to: Address("10.7.0.2")!)
        server.send(answer, at: moment())
        XCTAssertEqual(mac.next(), answer)
    }

    func testRefusedAndSilentServersAreToldApart() throws {
        let (socket, port) = Self.openPort()
        let config = TunnelConfig(privateKey: .newPrivate(), addresses: [AddressRange("10.7.0.2/32")!], serverKey: Key.newPrivate().publicKey, host: "127.0.0.1", port: port)
        let silent = try Self.start(config)                 // somebody listens, but never answers
        usleep(700_000)
        XCTAssertFalse(silent.loop.status.isAnswering)
        XCTAssertFalse(silent.loop.status.isRefused)
        silent.loop.stop()
        close(silent.end); close(socket)

        let refused = try Self.start(config)                // nobody listens any more
        XCTAssertTrue(Self.wait { refused.loop.status.isRefused })
        refused.loop.stop()
        close(refused.end)
    }

    func testStoppingIsQuickAndCanBeRepeated() throws {
        let config = TunnelConfig(privateKey: .newPrivate(), addresses: [AddressRange("10.7.0.2/32")!], serverKey: Key.newPrivate().publicKey, host: "127.0.0.1", port: 9)
        for _ in 0..<20 {
            let mac = try Self.start(config), started = moment()
            mac.loop.use(interface: nil)
            mac.loop.stop()
            mac.loop.stop()
            XCTAssertLessThan(moment() - started, 0.5)
            var byte: UInt8 = 0
            XCTAssertLessThanOrEqual(recv(mac.end, &byte, 1, MSG_DONTWAIT), 0, "the device is closed")
            close(mac.end)
        }
        let never = try TunnelLoop(config, server: Address("127.0.0.1")!)
        never.stop()
    }
}

/// The same loop against somebody else's WireGuard: BoringTun, which Cloudflare wrote for its own VPN.
/// scripts/compare_with_boringtun.py starts it and sets the variables. Without them these tests are skipped.
final class BoringTunTests: XCTestCase {
    private func config() throws -> TunnelConfig {
        let values = ProcessInfo.processInfo.environment
        guard let port = values["BORINGTUN_PORT"].flatMap(UInt16.init), let server = values["BORINGTUN_KEY"].flatMap(Key.init), let own = values["OWN_KEY"].flatMap(Key.init) else {
            throw XCTSkip("Run scripts/compare_with_boringtun.py for this test.")
        }
        return TunnelConfig(privateKey: own, addresses: [AddressRange("10.0.0.2/32")!], serverKey: server, host: "127.0.0.1", port: port)
    }

    /// A UDP packet inside an IP packet, with both checksums, as macOS would write it.
    private func udp(_ content: [UInt8], from source: UInt16, to port: UInt16) -> Data {
        let mine = Address("10.0.0.2")!.bytes, theirs = Address("10.9.9.9")!.bytes, length = 8 + content.count
        func pair(_ number: Int) -> [UInt8] { [UInt8(number >> 8 & 255), UInt8(number & 255)] }
        func sum(_ bytes: [UInt8]) -> [UInt8] {
            var total = stride(from: 0, to: bytes.count, by: 2).reduce(0) { $0 + (Int(bytes[$1]) << 8 | ($1 + 1 < bytes.count ? Int(bytes[$1 + 1]) : 0)) }
            while total > 0xffff { total = total & 0xffff + total >> 16 }
            return pair(~total & 0xffff)
        }
        var datagram = join([pair(Int(source)), pair(Int(port)), pair(length), [0, 0], content])
        datagram.replaceSubrange(6..<8, with: sum(join([mine, theirs, [0, 17], pair(length), datagram])))
        var header = join([[0x45, 0], pair(20 + length), [0, 0, 0, 0, 64, 17, 0, 0], mine, theirs])
        header.replaceSubrange(10..<12, with: sum(header))
        return Data(header + datagram)
    }

    /// The server sends every text back, turned around.
    func testAnswersComeBack() throws {
        let mac = try LoopTests.start(try config())
        defer { mac.loop.stop(); close(mac.end) }
        for number in 0..<200 {
            let text = (0..<Int.random(in: 1...1200)).map { _ in UInt8.random(in: 0...255) }
            mac.send(udp(text, from: 40_000 + UInt16(number), to: 7))
            guard let answer = mac.next() else { return XCTFail("no answer to number \(number)") }
            XCTAssertEqual(Array(answer.dropFirst(28)), text.reversed())
        }
        XCTAssertTrue(LoopTests.wait { mac.loop.status.isAnswering })
    }

    func testReconnectingAndNewNetworks() throws {
        for _ in 0..<5 {
            let mac = try LoopTests.start(try config())
            for step in 0..<4 {
                if step > 0 { mac.loop.use(interface: nil) }        // a new socket with a new port: the server has to follow
                mac.send(udp([1, 2, 3], from: 41_000, to: 7))
                XCTAssertEqual(mac.next().map { Array($0.dropFirst(28)) }, [3, 2, 1])
            }
            mac.loop.stop()
            close(mac.end)
        }
    }

    /// Two and a half minutes of traffic, so that the keys are renewed on the way.
    func testKeysAreRenewedWithoutLosingAnything() throws {
        guard ProcessInfo.processInfo.environment["LONG"] != nil else { throw XCTSkip("Only with --long") }
        let mac = try LoopTests.start(try config()), start = moment()
        defer { mac.loop.stop(); close(mac.end) }
        var sent = 0, answered = 0
        while moment() - start < 150 {
            mac.send(udp([UInt8(sent & 255), UInt8(sent >> 8 & 255)], from: 42_000, to: 7))
            sent += 1
            if mac.next(within: 2) != nil { answered += 1 }
            usleep(100_000)
        }
        print("sent \(sent), answered \(answered)")
        XCTAssertEqual(sent, answered)
    }
}

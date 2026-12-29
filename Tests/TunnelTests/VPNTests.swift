import CTunnel
import Darwin
import XCTest
@testable import Tunnel

/// A small VPN server on this Mac. Normally it sends every packet back to where it came from.
final class EchoServer: @unchecked Sendable {
    let key: Key, port: UInt16
    /// The packets it returns for each packet that arrives
    var answer: (Data) -> [Data]
    private let socket: Int32
    private let lock = NSLock()
    private var isStopping = false
    private var peer: Peer!

    init(client: Key, address: Address, key: Key = .newPrivate()) throws {
        self.key = key
        (socket, port) = LoopTests.openPort()
        for option in [SO_SNDBUF, SO_RCVBUF] { var size: Int32 = 4 << 20; setsockopt(socket, SOL_SOCKET, option, &size, 4) }
        answer = { [ipPacket(Array($0.dropFirst(20)), from: Address("10.7.0.1")!, to: address)] }
        var from = sockaddr_storage()
        // No addresses: this end takes packets for the whole internet.
        peer = Peer(try Identity(own: key, other: client.publicKey, shared: nil), addresses: [], mtu: 1420, keepAliveEvery: nil, transmit: { [socket] data in
            _ = data.withUnsafeBytes { bytes in withUnsafePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(socket, bytes.baseAddress, bytes.count, 0, $0, socklen_t($0.pointee.sa_len)) } } }
        }, deliver: { [unowned self] packet in for reply in answer(packet) { peer.send(reply, at: moment()) } })
        Thread.detachNewThread { [self] in
            var buffer = [UInt8](repeating: 0, count: 70_000)
            while !lock.withLock({ isStopping }) {
                var wait = pollfd(fd: socket, events: Int16(POLLIN), revents: 0)
                if poll(&wait, 1, 50) > 0 {
                    var size = socklen_t(MemoryLayout<sockaddr_storage>.size)
                    let count = withUnsafeMutablePointer(to: &from) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(socket, &buffer, buffer.count, 0, $0, &size) } }
                    if count > 0 { peer.receive(Data(buffer[0..<count]), at: moment()) }
                }
                peer.tick(at: moment())
            }
            close(socket)
        }
    }
    func stop() { lock.withLock { isStopping = true } }
}

/// Plays the helper without administrator rights: the "device" is one end of a pair of sockets.
final class PretendHelper: HelperProcess, @unchecked Sendable {
    enum Behaviour { case works, refuses(String), isCancelled, ignoresUs, crashesAfter(Double) }
    private let lock = NSLock()
    private var running = true, wasCancelled = false
    private(set) var request: TunnelRequest?, end: Int32 = -1
    var problem: String?
    var isRunning: Bool { lock.withLock { running } }
    var isCancelled: Bool { lock.withLock { wasCancelled } }
    func cancel() { lock.withLock { (running, wasCancelled) = (false, true) } }

    init(_ behaviour: Behaviour, at place: String) {
        Thread.detachNewThread { [self] in
            defer { lock.withLock { running = false } }
            if case .isCancelled = behaviour { usleep(50_000); return }
            if case .ignoresUs = behaviour { while !isCancelled { usleep(10_000) }; return }
            guard let line = HelperLine.connect(to: place), let asked = line.receive(TunnelRequest.self, within: 5) else { return }
            request = asked.message
            if case .refuses(let why) = behaviour { line.send(TunnelReply(problem: why)); _ = line.isOver(within: 5); return }
            var ends: [Int32] = [0, 0]
            socketpair(AF_UNIX, SOCK_DGRAM, 0, &ends)
            end = ends[1]
            line.send(TunnelReply(device: "utun99"), device: ends[0])
            close(ends[0])
            if case .crashesAfter(let seconds) = behaviour { usleep(UInt32(seconds * 1e6)); return }
            _ = line.isOver(within: 60)
        }
    }
}

final class VPNTests: XCTestCase {
    private final class Log: @unchecked Sendable {
        private let lock = NSLock()
        private var states: [VPN.State] = []
        func add(_ state: VPN.State) { lock.withLock { states.append(state) } }
        var all: [VPN.State] { lock.withLock { states } }
    }
    private let own = Key.newPrivate(), address = Address("10.7.0.2")!

    private func make(_ server: EchoServer?, port: UInt16? = nil, key: Key? = nil, host: String = "127.0.0.1", patience: Double = 1, _ behaviour: PretendHelper.Behaviour) -> (vpn: VPN, log: Log, helper: () -> PretendHelper?) {
        let config = TunnelConfig(privateKey: own, addresses: [AddressRange("10.7.0.2/32")!], serverKey: (key ?? server?.key ?? .newPrivate()).publicKey, host: host, port: port ?? server?.port ?? 9)
        let log = Log(), box = Box()
        let vpn = VPN(config, blocksLeaks: true, helperUser: getuid(), patience: patience, startHelper: { place in box.helper = PretendHelper(behaviour, at: place); return box.helper }, onChange: { log.add($0) })
        return (vpn, log, { box.helper })
    }
    private final class Box: @unchecked Sendable { var helper: PretendHelper? }

    func testOnAndOff() throws {
        let server = try EchoServer(client: own, address: address)
        defer { server.stop() }
        let (vpn, log, helper) = make(server, .works)
        vpn.start()
        XCTAssertTrue(LoopTests.wait { log.all.last?.isOn == true })
        XCTAssertEqual(log.all, [.lookingForServer, .waitingForPassword, .on(device: "utun99")])
        XCTAssertEqual(helper()?.request, TunnelRequest(TunnelConfig(privateKey: own, addresses: [AddressRange("10.7.0.2/32")!], serverKey: server.key.publicKey, host: "127.0.0.1", port: server.port),
                                                        server: Address("127.0.0.1")!, blocksLeaks: true))
        // Traffic really flows, through the device that the helper handed over.
        let mac = LoopTests.Mac(loop: try TunnelLoop(TunnelConfig(privateKey: own, addresses: [], serverKey: server.key.publicKey, host: ""), server: address), end: helper()!.end)
        mac.send(ipPacket(Array("ping".utf8), from: address, to: Address("10.7.0.1")!))
        XCTAssertEqual(mac.next(), ipPacket(Array("ping".utf8), from: Address("10.7.0.1")!, to: address))
        XCTAssertTrue(vpn.status.isAnswering)

        vpn.stop()
        vpn.waitUntilOff(seconds: 5)
        XCTAssertEqual(log.all.suffix(2), [.stopping, .off])
        XCTAssertFalse(helper()!.isRunning)
        XCTAssertEqual(vpn.status, TunnelLoop.Status())
        close(mac.end)
    }

    func testNoPasswordIsAskedIfTheServerIsSilent() throws {
        let (socket, port) = LoopTests.openPort()
        let (vpn, log, helper) = make(nil, port: port, .works)
        vpn.start()
        vpn.waitUntilOff(seconds: 5)
        XCTAssertNil(helper())
        XCTAssertEqual(log.all, [.lookingForServer, .failed(VPN.whyNoAnswer(isRefused: false, port: port))])
        close(socket)

        let (refused, refusedLog, _) = make(nil, port: port, .works)        // now nobody listens there
        refused.start()
        refused.waitUntilOff(seconds: 5)
        XCTAssertEqual(refusedLog.all.last, .failed(VPN.whyNoAnswer(isRefused: true, port: port)))
    }

    func testWrongKeyLooksLikeSilence() throws {
        let server = try EchoServer(client: own, address: address)
        defer { server.stop() }
        let (vpn, log, helper) = make(server, key: .newPrivate(), .works)
        vpn.start()
        vpn.waitUntilOff(seconds: 5)
        XCTAssertNil(helper())
        XCTAssertEqual(log.all.last, .failed(VPN.whyNoAnswer(isRefused: false, port: server.port)))
    }

    func testUnknownNameIsExplained() {
        let (vpn, log, _) = make(nil, host: "does-not-exist.invalid", .works)
        vpn.start()
        vpn.waitUntilOff(seconds: 45)       // macOS itself may look for a name for 30 seconds
        guard case .failed(let why) = log.all.last else { return XCTFail("\(log.all)") }
        XCTAssertTrue(why.contains("does-not-exist.invalid") && why.contains("not found"), why)
    }

    func testCancelledPasswordIsNotAnError() throws {
        let server = try EchoServer(client: own, address: address)
        defer { server.stop() }
        let (vpn, log, _) = make(server, .isCancelled)
        vpn.start()
        vpn.waitUntilOff(seconds: 5)
        XCTAssertEqual(log.all, [.lookingForServer, .waitingForPassword, .off])
    }

    func testStoppingWhileThePasswordWindowIsOpen() throws {
        let server = try EchoServer(client: own, address: address)
        defer { server.stop() }
        let (vpn, log, helper) = make(server, .ignoresUs)
        vpn.start()
        XCTAssertTrue(LoopTests.wait { log.all.last == .waitingForPassword })
        vpn.stop()
        vpn.waitUntilOff(seconds: 5)
        XCTAssertEqual(log.all.last, .off)
        XCTAssertTrue(helper()!.isCancelled, "the password window is closed")
    }

    func testProblemsOfTheHelperAreShown() throws {
        let server = try EchoServer(client: own, address: address)
        defer { server.stop() }
        let (vpn, log, _) = make(server, .refuses("macOS did not create the VPN device."))
        vpn.start()
        vpn.waitUntilOff(seconds: 8)
        XCTAssertEqual(log.all.last, .failed("macOS did not create the VPN device."))
    }

    func testUnexpectedEndIsReported() throws {
        let server = try EchoServer(client: own, address: address)
        defer { server.stop() }
        let (vpn, log, _) = make(server, .crashesAfter(0.3))
        vpn.start()
        vpn.waitUntilOff(seconds: 8)
        guard case .failed(let why) = log.all.last else { return XCTFail("\(log.all)") }
        XCTAssertTrue(why.contains("stopped by itself"), why)
    }

    // MARK: The private line

    func testOnlyTheRightUserMayConnect() throws {
        let place = NSTemporaryDirectory() + "line-\(UInt32.random(in: 0 ... .max)).sock"
        let waiting = try XCTUnwrap(HelperLine.listen(at: place))
        defer { close(waiting); unlink(place) }
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: place)[.posixPermissions] as? Int, 0o600)
        let visitor = try XCTUnwrap(HelperLine.connect(to: place))
        let end = moment() + 0.5
        XCTAssertNil(HelperLine.accept(waiting, from: 0, while: { moment() < end }), "we are not the administrator")
        XCTAssertTrue(visitor.isOver(within: 1), "and were sent away")
        XCTAssertNil(HelperLine.listen(at: "/tmp/" + String(repeating: "x", count: 200)), "too long for macOS")
        XCTAssertNil(HelperLine.connect(to: "/nowhere.sock"))
    }

    func testMessagesInPiecesAndNonsense() throws {
        func pair() -> (HelperLine, HelperLine) { var ends: [Int32] = [0, 0]; socketpair(AF_UNIX, SOCK_STREAM, 0, &ends); return (HelperLine(socket: ends[0]), HelperLine(socket: ends[1])) }
        let (a, b) = pair()
        a.send(TunnelReply(device: "utun1"))
        a.send(TunnelReply(problem: String(repeating: "x", count: 6000)))
        XCTAssertEqual(b.receive(TunnelReply.self, within: 1)?.message, TunnelReply(device: "utun1"))
        XCTAssertEqual(b.receive(TunnelReply.self, within: 1)?.message.problem?.count, 6000)
        XCTAssertNil(b.receive(TunnelReply.self, within: 0.05), "nothing there")
        _ = "not json\n".withCString { write(a.socket, $0, 9) }
        XCTAssertNil(b.receive(TunnelReply.self, within: 1))
        shutdown(a.socket, SHUT_RDWR)
        XCTAssertNil(b.receive(TunnelReply.self, within: 1))
        let lonely = pair().1           // its other end is closed already
        XCTAssertFalse(lonely.send(TunnelReply()), "writing to nobody is an error, not a crash")
    }

    /// The device travels as an open file. Check with an ordinary file that it arrives and works.
    func testOpenFilesCanBeHandedOver() throws {
        var ends: [Int32] = [0, 0], tube: [Int32] = [0, 0]
        socketpair(AF_UNIX, SOCK_STREAM, 0, &ends)
        pipe(&tube)
        let a = HelperLine(socket: ends[0]), b = HelperLine(socket: ends[1])
        a.send(TunnelReply(device: "utun1"), device: tube[1])
        close(tube[1])
        let got = try XCTUnwrap(b.receive(TunnelReply.self, within: 1))
        XCTAssertGreaterThanOrEqual(got.device, 0)
        XCTAssertEqual(write(got.device, "hi", 2), 2)
        close(got.device)
        var text = [UInt8](repeating: 0, count: 8)
        XCTAssertEqual(read(tube[0], &text, 8), 2)
        XCTAssertEqual(read(tube[0], &text, 8), 0, "no copy of it is left open anywhere")
        close(tube[0])
    }

    func testTheRealHelperRefusesToWorkWithoutRights() throws {
        let helper = Bundle(for: Self.self).bundleURL.deletingLastPathComponent().appendingPathComponent("TunnelHelper").path
        guard FileManager.default.isExecutableFile(atPath: helper) else { throw XCTSkip("not built") }
        for arguments in [[], ["/tmp/x.sock", "501"], ["--worker", "/tmp/x.sock", "501"], ["--clean-up"]] {
            let result = Tool.run(helper, arguments)
            XCTAssertFalse(result.worked)
            XCTAssertTrue(result.output.contains("as an administrator"), result.output)
        }
        var name = [CChar](repeating: 0, count: 32)
        XCTAssertEqual(ct_open_device(&name, 32), -1, "macOS itself refuses too")
    }

    func testTools() {
        XCTAssertEqual(Tool.run("/bin/cat", [], input: "hello").output, "hello")
        XCTAssertFalse(Tool.run("/usr/bin/false", []).worked)
        XCTAssertFalse(Tool.run("/no/such/tool", []).worked)
        XCTAssertEqual(Tool.run("/bin/echo", ["a; ls", "$(id)"]).output, "a; ls $(id)\n")
        let start = moment()
        XCTAssertFalse(Tool.run("/bin/sleep", ["20"], timeout: 0.2).worked)
        XCTAssertLessThan(moment() - start, 3)
    }
}

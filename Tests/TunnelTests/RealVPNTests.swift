import CTunnel
import Darwin
import XCTest
@testable import Tunnel

/// Tries the whole VPN on this Mac for real: the device, the routes, the name servers and the firewall.
/// It needs an administrator and interrupts the internet for about a minute, so it only runs through
/// scripts/test_vpn_for_real.sh. The server is a pretend one inside this test, so nothing goes out.
final class RealVPNTests: XCTestCase {
    /// Asks for no password: the script has already done that in the Terminal.
    final class SudoHelper: HelperProcess {
        private let process = Process()
        let problem: String? = "sudo did not work"
        var isRunning: Bool { process.isRunning }
        init(_ place: String) {
            process.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            process.arguments = ["-n", RealVPNTests.helper, place, "\(getuid())"]
            process.standardInput = FileHandle.nullDevice
            try? process.run()
        }
        func cancel() { process.terminate() }
    }

    static let helper = Bundle(for: RealVPNTests.self).bundleURL.deletingLastPathComponent().appendingPathComponent("TunnelHelper").path
    private let own = Key.newPrivate(), address = Address("10.87.12.2")!, dns = Address("10.87.12.1")!
    private var server: PretendInternet!
    private var before = (main: "", names: [String](), network: RealNetwork?.none)

    override func setUpWithError() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["REAL_VPN"] == "1", "run scripts/test_vpn_for_real.sh")
        continueAfterFailure = true
        server = try PretendInternet(client: own, address: address, dns: dns)
        before = (RealNetwork.main ?? "", RealNetwork.nameServers, RealNetwork.current())
        try XCTSkipIf(RealNetwork.isTunnel(before.main), "Switch off the other VPN first.")
        XCTAssertNotNil(before.network, "This Mac has to be online.")
        XCTAssertTrue(VPNProof.canGetAround(), "without a VPN there is nothing to get around")
    }
    override func tearDown() { server?.stop() }

    private var config: TunnelConfig {
        TunnelConfig(privateKey: own, addresses: [AddressRange("10.87.12.2/32")!], dns: [dns], serverKey: server.key.publicKey, host: "127.0.0.1", port: server.port)
    }
    private final class Box: @unchecked Sendable { let lock = NSLock(); var state = VPN.State.off; var now: VPN.State { lock.withLock { state } } }

    private func start(blocksLeaks: Bool = true, planB: Bool = false) throws -> (vpn: VPN, state: Box, device: String) {
        let box = Box()
        let vpn = VPN(config, blocksLeaks: blocksLeaks, startHelper: { SudoHelper($0) }, onChange: { state in box.lock.withLock { box.state = state } })
        vpn.usesPlanB = planB
        vpn.start()
        XCTAssertTrue(LoopTests.wait(20) { box.now.isOn || !box.now.isBusy })
        guard case .on(let device) = box.now else { throw TunnelConfig.Problem("The VPN did not start: \(box.now)") }
        return (vpn, box, device)
    }

    private func sudo(_ arguments: String...) -> String { Tool.run("/usr/bin/sudo", ["-n"] + arguments).output }
    private var isFirewallClean: Bool { !sudo("/sbin/pfctl", "-a", LeakGuard.place, "-s", "rules").contains("block") && !LeakGuard.isLeftOver }

    private func checkEverythingIsBack(_ device: String, line: UInt = #line) {
        XCTAssertTrue(LoopTests.wait(10) { RealNetwork.main == before.main && RealNetwork.nameServers == before.names }, "routes and name servers are back: \(RealNetwork.main ?? "-") \(RealNetwork.nameServers)", line: line)
        XCTAssertTrue(LoopTests.wait(5) { isFirewallClean }, "the firewall is as before", line: line)
        XCTAssertFalse(Tool.run("/sbin/ifconfig", [device]).worked, "the device is gone", line: line)
        XCTAssertEqual(VPNProof.way(to: "1.1.1.1"), before.main, line: line)
        XCTAssertTrue(LoopTests.wait(10) { VPNProof.canGetAround() }, "the normal connection works", line: line)
    }

    private func checkTraffic(_ device: String, line: UInt = #line) {
        let ping = Tool.run("/sbin/ping", ["-c", "3", "-i", "0.2", "-t", "5", "1.1.1.1"]).output
        XCTAssertTrue(ping.contains("ttl=77"), "answered by our pretend server: \(ping)", line: line)
        let page = Tool.run("/usr/bin/curl", ["-s", "-m", "10", "http://a-site-that-does-not-exist.example/"]).output
        XCTAssertEqual(page, PretendInternet.page, "name lookup and web page through the VPN", line: line)
        let large = Tool.run("/usr/bin/curl", ["-s", "-m", "20", "-o", "/dev/null", "-w", "%{size_download} %{http_code}", "http://93.184.215.14/large"]).output
        XCTAssertEqual(large, "\(PretendInternet.largeSize) 200", "a large download arrives complete", line: line)
        for place in ["1.1.1.1", "9.9.9.9", "130.89.148.77", "203.0.113.77", dns.description] { XCTAssertEqual(VPNProof.way(to: place), device, place, line: line) }
    }

    /// Counts packets to the outside on the real network while programs try to get out.
    private func packetsAroundTheVPN() -> String {
        let network = before.network!, file = NSTemporaryDirectory() + "leaks-\(UUID().uuidString).txt"
        defer { try? FileManager.default.removeItem(atPath: file) }
        let outside = "src host \(network.address) and not dst net 10.0.0.0/8 and not dst net 172.16.0.0/12 and not dst net 192.168.0.0/16 and not dst net 169.254.0.0/16 and not dst net 224.0.0.0/4 and not dst host 255.255.255.255"
        let names = "dst host \(network.router) and port 53"
        let watch = Process()
        watch.executableURL = URL(fileURLWithPath: "/bin/sh")
        watch.arguments = ["-c", "sudo -n /usr/sbin/tcpdump -i \(network.interface) -n -l '(\(outside)) or (\(names))' > \(file) 2>/dev/null & sleep 6; sudo -n /usr/bin/pkill -x tcpdump; wait"]
        try? watch.run()
        sleep(2)
        for _ in 0..<2 {
            _ = VPNProof.canGetAround()
            Tool.run("/usr/bin/curl", ["-s", "-m", "1", "--interface", network.interface, "http://1.1.1.1/"])
            Tool.run("/sbin/ping", ["-c", "1", "-t", "1", "-S", network.address, "8.8.8.8"])
        }
        watch.waitUntilExit()
        return (try? String(contentsOfFile: file, encoding: .utf8)) ?? "tcpdump did not work"
    }

    func test1EverythingGoesThroughAndNothingAround() throws {
        // A connection from before the VPN has to be cut, not kept outside.
        let old = try XCTUnwrap(before.network!.open(Address("1.1.1.1")!, SOCK_STREAM))
        defer { close(old) }
        XCTAssertEqual(Address("1.1.1.1")!.withSocketAddress(port: 443) { connect(old, $0, $1) }, 0)

        let (vpn, _, device) = try start()
        checkTraffic(device)
        XCTAssertEqual(RealNetwork.nameServers, [dns.description])
        XCTAssertEqual(VPNProof.collect(device: device, dns: [dns]), VPNProof(isUsed: true, namesWork: true, namesStayInside: true, isTight: true))
        XCTAssertEqual(packetsAroundTheVPN(), "", "packets that left this Mac outside the VPN")

        _ = write(old, "GET / HTTP/1.0\r\n\r\n", 18)
        var wait = pollfd(fd: old, events: Int16(POLLIN), revents: 0), byte: UInt8 = 0
        XCTAssertGreaterThan(poll(&wait, 1, 5000), 0)
        XCTAssertLessThanOrEqual(read(old, &byte, 1), 0, "the old connection is refused")

        vpn.stop()
        vpn.waitUntilOff(seconds: 20)
        checkEverythingIsBack(device)
    }

    func test2PlanB() throws {
        let (vpn, _, device) = try start(planB: true)
        checkTraffic(device)
        XCTAssertFalse(VPNProof.canGetAround())
        XCTAssertEqual(packetsAroundTheVPN(), "")
        vpn.stop()
        vpn.waitUntilOff(seconds: 20)
        checkEverythingIsBack(device)
    }

    func test3WithoutLeakProtection() throws {
        let (vpn, _, device) = try start(blocksLeaks: false)
        checkTraffic(device)
        XCTAssertTrue(VPNProof.canGetAround(), "the protection is off, so this is possible")
        vpn.stop()
        vpn.waitUntilOff(seconds: 20)
        checkEverythingIsBack(device)
    }

    func test4ServerGoesSilent() throws {
        let (vpn, state, device) = try start()
        server.isSilent = true
        XCTAssertFalse(Tool.run("/sbin/ping", ["-c", "1", "-t", "2", "1.1.1.1"]).worked)
        XCTAssertFalse(VPNProof.canGetAround(), "still nothing gets around")
        XCTAssertTrue(state.now.isOn)
        server.isSilent = false
        XCTAssertTrue(LoopTests.wait(20) { Tool.run("/sbin/ping", ["-c", "1", "-t", "1", "1.1.1.1"]).worked }, "it comes back by itself")
        vpn.stop()
        vpn.waitUntilOff(seconds: 20)
        checkEverythingIsBack(device)
    }

    /// Whatever part is killed, the normal connection has to come back.
    func test5Crashes() throws {
        for victim in ["--worker", ""] {
            let (vpn, state, device) = try start()
            let lines = Tool.run("/bin/ps", ["-axo", "pid=,user=,command="]).output.split(separator: "\n").filter { $0.contains("TunnelHelper") && $0.contains(" root ") && !$0.contains("sudo") }
            let chosen = lines.filter { $0.contains("--worker") == (victim == "--worker") }.compactMap { $0.split(separator: " ").first.map(String.init) }
            XCTAssertEqual(chosen.count, 1, "\(lines)")
            for number in chosen { _ = sudo("/bin/kill", "-9", number) }
            if victim == "--worker" { XCTAssertTrue(LoopTests.wait(20) { !state.now.isBusy }, "\(state.now)") } else { usleep(500_000); vpn.stop() }
            vpn.waitUntilOff(seconds: 20)
            checkEverythingIsBack(device)
        }
    }

    /// The app itself crashes: here a second program that is stopped without a chance to clean up.
    func test6AppCrashes() throws {
        let app = Bundle(for: Self.self).bundleURL.deletingLastPathComponent().appendingPathComponent("MacCheckup")
        let file = NSTemporaryDirectory() + "real-\(UUID().uuidString).conf"
        try config.text.write(toFile: file, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(atPath: file) }
        let process = Process()
        (process.executableURL, process.arguments) = (app, ["--vpn", file])
        try process.run()
        XCTAssertTrue(LoopTests.wait(20) { RealNetwork.main.map(RealNetwork.isTunnel) == true })
        let device = RealNetwork.main ?? ""
        checkTraffic(device)
        kill(process.processIdentifier, SIGKILL)
        checkEverythingIsBack(device)
    }
}

/// A VPN server with a tiny internet behind it: it answers pings, name lookups and web pages itself.
final class PretendInternet {
    static let page = "Hello from inside the VPN\n", largeSize = 3_000_000
    let key = Key.newPrivate(), port: UInt16
    private let server: EchoServer
    private let lock = NSLock()
    private var silent = false
    var isSilent: Bool { get { lock.withLock { silent } } set { lock.withLock { silent = newValue } } }

    init(client: Key, address: Address, dns: Address) throws {
        var connections: [Data: WebAnswer] = [:]
        server = try EchoServer(client: client, address: address, key: key)
        port = server.port
        server.answer = { [unowned self] packet in
            guard !isSilent, packet.count > 28, packet[0] == 0x45 else { return [] }
            let from = Data(packet[12..<16]), to = Data(packet[16..<20]), content = Array(packet[20...])
            func reply(_ content: [UInt8], _ kind: UInt8) -> Data { Self.packet(content, kind: kind, from: to, to: from) }
            switch packet[9] {
            case 1 where content[0] == 8:       // ping
                return [reply(Self.withSum([0, 0, 0, 0] + content[4...], at: 2, start: []), 1)]
            case 17 where content[2] == 0 && content[3] == 53:
                guard to == Data(dns.bytes), let answer = Self.lookUp(Array(content[8...])) else { return [] }
                return [reply(join([[content[2], content[3], content[0], content[1]], Self.two(answer.count + 8), [0, 0], answer]), 17)]
            case 6:
                let name = from + content[0..<2] + to + content[2..<4]
                let web = connections[name] ?? WebAnswer()
                connections[name] = web
                return web.next(content).map { segment in
                    let start = Array(to + from) + [0, 6] + Self.two(segment.count)
                    return reply(Self.withSum(segment, at: 16, start: start), 6)
                }
            default: return []
            }
        }
    }
    func stop() { server.stop() }

    static func two(_ number: Int) -> [UInt8] { [UInt8(number >> 8 & 255), UInt8(number & 255)] }
    static func four(_ number: UInt32) -> [UInt8] { (0..<4).map { UInt8(truncatingIfNeeded: number >> (24 - 8 * $0)) } }
    static func number(_ bytes: ArraySlice<UInt8>) -> UInt32 { bytes.reduce(0) { $0 << 8 | UInt32($1) } }

    /// The checksum used everywhere on the internet
    static func withSum(_ bytes: [UInt8], at place: Int, start: [UInt8]) -> [UInt8] {
        var bytes = bytes, sum: UInt32 = 0
        (bytes[place], bytes[place + 1]) = (0, 0)
        for part in [start, bytes] { for (number, byte) in part.enumerated() { sum += UInt32(byte) << (number % 2 == 0 ? 8 : 0) } }
        while sum > 0xffff { sum = sum & 0xffff + sum >> 16 }
        bytes.replaceSubrange(place..<place + 2, with: two(Int(~sum & 0xffff)))
        return bytes
    }

    static func packet(_ content: [UInt8], kind: UInt8, from: Data, to: Data) -> Data {
        let head = join([[0x45, 0], two(20 + content.count), [0, 0, 0x40, 0, 77, kind, 0, 0], Array(from), Array(to)])
        return Data(withSum(head, at: 10, start: []) + content)
    }

    /// Every name has the address 93.184.215.14 here.
    static func lookUp(_ question: [UInt8]) -> [UInt8]? {
        guard question.count > 17, let end = question[12...].firstIndex(of: 0), question.count >= end + 5 else { return nil }
        let wantsIPv4 = question[end + 2] == 1, asked = Array(question[12..<end + 5])
        let answer: [UInt8] = wantsIPv4 ? [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 93, 184, 215, 14] : []
        return Array(question[0..<2]) + [0x81, 0x80, 0, 1, 0, wantsIPv4 ? 1 : 0, 0, 0, 0, 0] + asked + answer
    }
}

/// Just enough of TCP to serve one web page over a connection that loses nothing.
private final class WebAnswer {
    private var content: [UInt8] = [], request: [UInt8] = []
    private var sent = 0, acknowledged = 0, theirs: UInt32 = 0, hasEnded = false
    private let start: UInt32 = 1000

    func next(_ segment: [UInt8]) -> [[UInt8]] {
        let flags = segment[13], number = PretendInternet.number(segment[4..<8]), head = Int(segment[12] >> 4) * 4
        let data = Array(segment[head...]), window = Int(segment[14]) << 8 | Int(segment[15])
        func make(_ data: ArraySlice<UInt8>, _ flags: UInt8, at place: UInt32) -> [UInt8] {
            let options: [UInt8] = flags & 2 != 0 ? [2, 4] + PretendInternet.two(1380) : []
            let length = UInt8((20 + options.count) / 4) << 4
            var answer: [UInt8] = Array(segment[2..<4])
            answer += segment[0..<2]
            answer += PretendInternet.four(place)
            answer += PretendInternet.four(theirs)
            answer += [length, flags, 0xff, 0xff, 0, 0, 0, 0]
            answer += options
            answer += data
            return answer
        }
        if flags & 4 != 0 { return [] }
        if flags & 2 != 0 { theirs = number &+ 1; return [make([], 0x12, at: start)] }
        var answers: [[UInt8]] = []
        if number == theirs, !data.isEmpty {
            theirs = theirs &+ UInt32(data.count)
            request += data
            if content.isEmpty, String(decoding: request, as: UTF8.self).contains("\r\n\r\n") {
                let isLarge = String(decoding: request, as: UTF8.self).hasPrefix("GET /large")
                let body = isLarge ? [UInt8](repeating: 120, count: PretendInternet.largeSize) : Array(PretendInternet.page.utf8)
                content = Array("HTTP/1.1 200 OK\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n".utf8) + body
            }
            answers.append(make([], 0x10, at: start &+ 1 &+ UInt32(sent)))
        }
        let isGoodbye = flags & 1 != 0 && number &+ UInt32(data.count) == theirs
        if isGoodbye { theirs = theirs &+ 1; answers.append(make([], 0x10, at: start &+ 1 &+ UInt32(sent) &+ (hasEnded ? 1 : 0))) }
        acknowledged = max(acknowledged, min(content.count, Int(PretendInternet.number(segment[8..<12]) &- start &- 1)))
        while sent < content.count, sent - acknowledged < min(window, 60_000) {
            let end = min(content.count, sent + 1380)
            answers.append(make(content[sent..<end], 0x18, at: start &+ 1 &+ UInt32(sent)))
            sent = end
        }
        if !content.isEmpty, sent == content.count, !hasEnded { hasEnded = true; answers.append(make([], 0x11, at: start &+ 1 &+ UInt32(sent))) }
        return answers
    }
}

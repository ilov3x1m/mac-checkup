import XCTest
@testable import Tunnel

/// A made-up network with this Mac on one side and a server on the other. Time only passes when the test says so.
final class World {
    enum Side { case mac, server }
    private struct Flying { var to: Side; var data: Data; var at: Moment }

    let macKey = Key.newPrivate(), serverKey = Key.newPrivate(), shared: Key?
    let macAddress = Address("10.7.0.2")!, serverAddress = Address("10.7.0.1")!
    private(set) var mac: Peer!, server: Peer!
    private(set) var now: Moment = 1000
    private var flying: [Flying] = []

    var atMac: [Data] = [], atServer: [Data] = []           // packets that arrived in the clear
    var sent: [(from: Side, data: Data, at: Moment)] = []   // everything that went over the network
    var lose: (Side, Data) -> Bool = { _, _ in false }      // from whom, what
    var delay: () -> Double = { 0.01 }

    init(shared: Key? = nil, serverShared: Key?? = nil, keepAlive: Double? = nil, mtu: Int = 1420) throws {
        self.shared = shared
        mac = Peer(try Identity(own: macKey, other: serverKey.publicKey, shared: shared), addresses: [macAddress], mtu: mtu, keepAliveEvery: keepAlive, chance: chance,
                   transmit: { [unowned self] in fly(.mac, $0) }, deliver: { [unowned self] in atMac.append($0) })
        try startServer(shared: serverShared ?? shared, mtu: mtu)
    }

    /// A new server knows nothing about earlier connections.
    func startServer(shared: Key?, mtu: Int = 1420) throws {
        server = Peer(try Identity(own: serverKey, other: macKey.publicKey, shared: shared), addresses: [serverAddress], mtu: mtu, keepAliveEvery: nil, chance: chance,
                      transmit: { [unowned self] in fly(.server, $0) }, deliver: { [unowned self] in atServer.append($0) })
    }
    private var chance: Peer.Chance { Peer.Chance(date: { [unowned self] in Date(timeIntervalSince1970: 1_800_000_000 + now) }) }

    private func fly(_ from: Side, _ data: Data) {
        sent.append((from, data, now))
        if !lose(from, data) { flying.append(Flying(to: from == .mac ? .server : .mac, data: data, at: now + delay())) }
    }

    /// Lets time pass, delivering messages and ringing alarms in the right order.
    func wait(_ seconds: Double) {
        let end = now + seconds
        while true {
            let nextMessage = flying.indices.min { flying[$0].at < flying[$1].at }
            let alarm = [mac.nextAlarm, server.nextAlarm].compactMap { $0 }.min() ?? .infinity
            let message = nextMessage.map { flying[$0].at } ?? .infinity
            guard min(alarm, message) <= end else { break }
            now = max(now, min(alarm, message))
            if message <= alarm, let nextMessage {
                let item = flying.remove(at: nextMessage)
                (item.to == .mac ? mac : server).receive(item.data, at: now)
            } else { mac.tick(at: now); server.tick(at: now) }
        }
        now = end
    }

    func packet(_ text: String, from side: Side) -> Data {
        let (source, destination) = side == .mac ? (macAddress, serverAddress) : (serverAddress, macAddress)
        return ipPacket(Array(text.utf8), from: source, to: destination)
    }
    func send(_ text: String, from side: Side) { (side == .mac ? mac : server).send(packet(text, from: side), at: now) }
    func starts(_ from: Side? = nil) -> Int { sent.filter { $0.data[0] == 1 && (from == nil || $0.from == from) }.count }
}

/// The smallest valid packet that carries some bytes.
func ipPacket(_ content: [UInt8], from source: Address, to destination: Address) -> Data {
    if source.isIPv6 {
        return Data([0x60, 0, 0, 0, UInt8(content.count >> 8), UInt8(content.count & 255), 59, 64] + source.bytes + destination.bytes + content)
    }
    let length = 20 + content.count
    return Data([0x45, 0, UInt8(length >> 8), UInt8(length & 255), 0, 0, 0, 0, 64, 253, 0, 0] + source.bytes + destination.bytes + content)
}

final class PeerTests: XCTestCase {
    func testFirstPacketStartsTheConnection() throws {
        for shared in [nil, Key.newShared()] {
            let world = try World(shared: shared)
            world.send("hello", from: .mac)
            XCTAssertNil(world.mac.lastHandshake)
            world.wait(1)
            XCTAssertEqual(world.atServer, [world.packet("hello", from: .mac)])
            world.send("hi there", from: .server)
            world.wait(1)
            XCTAssertEqual(world.atMac, [world.packet("hi there", from: .server)])
            XCTAssertEqual(world.starts(), 1)
            XCTAssertNotNil(world.mac.lastHandshake)
            XCTAssertNil(world.mac.tryingSince)
            XCTAssertEqual(world.sent.map { $0.data[0] }.prefix(3), [1, 2, 4])
            XCTAssertEqual(world.sent[0].data.count, 148)
            XCTAssertEqual(world.sent[1].data.count, 92)
        }
    }

    func testNothingReadableLeavesTheMac() throws {
        let world = try World()
        let secret = String(repeating: "my password ", count: 20)
        for _ in 0..<5 { world.send(secret, from: .mac); world.wait(1) }
        XCTAssertEqual(world.atServer.count, 5)
        for message in world.sent { XCTAssertNil(message.data.range(of: Data("password".utf8))) }
        XCTAssertEqual(Set(world.sent.map(\.data)).count, world.sent.count, "the same packet never looks the same twice")
    }

    func testExactLengthIsHidden() throws {
        let world = try World()
        world.send("a", from: .mac)
        world.wait(1)
        world.sent = []
        for length in 1...12 { world.send(String(repeating: "x", count: length), from: .mac) }
        XCTAssertEqual(Set(world.sent.map(\.data.count)), [32 + 32])
        // A full-size packet is not made any larger, or it would no longer fit.
        world.mac.send(Data(count: 1420), at: world.now)
        XCTAssertEqual(world.sent.last?.data.count, 1420 + 32)
    }

    func testKeysAreRenewedEveryTwoMinutes() throws {
        let world = try World()
        for second in 0..<3600 { world.send("\(second)", from: .mac); world.send("\(second)", from: .server); world.wait(1) }
        XCTAssertEqual(world.atServer.count, 3600)
        XCTAssertEqual(world.atMac.count, 3600)
        XCTAssertEqual(Double(world.starts()), 3600 / 120, accuracy: 2)
        // Nothing may be locked with keys older than three minutes.
        XCTAssertLessThan(world.now - world.mac.lastHandshake!, 122)
    }

    func testReceivingAloneAlsoRenewsTheKeys() throws {
        let world = try World()
        world.send("start", from: .mac)
        world.wait(1)
        for second in 0..<1000 { world.send("\(second)", from: .server); world.wait(1) }
        XCTAssertEqual(world.atMac.count, 1000)
    }

    func testIdleConnectionGoesQuietAndComesBack() throws {
        let world = try World()
        world.send("a", from: .mac)
        world.wait(30)
        let before = world.sent.count
        world.wait(3600)
        XCTAssertEqual(world.sent.count, before, "without anything to say, nothing is sent")
        XCTAssertNil(world.mac.current, "old keys are thrown away")
        world.send("b", from: .mac)
        world.wait(1)
        XCTAssertEqual(world.atServer.count, 2)
    }

    func testKeepAliveHoldsTheLineOpen() throws {
        let world = try World(keepAlive: 25)
        world.mac.networkChanged(at: world.now)
        world.wait(3600)
        XCTAssertNil(world.mac.tryingSince)
        XCTAssertLessThan(world.now - world.mac.lastHandshake!, 200)
        let gaps = zip(world.sent, world.sent.dropFirst()).map { $1.at - $0.at }
        XCTAssertLessThanOrEqual(gaps.max()!, 25.1)
        world.send("from outside", from: .server)
        world.wait(1)
        XCTAssertEqual(world.atMac.count, 1)
    }

    func testServerThatDoesNotAnswer() throws {
        let world = try World()
        world.lose = { _, _ in true }
        world.send("anyone?", from: .mac)
        world.wait(12)
        XCTAssertEqual(world.now - world.mac.tryingSince!, 12, accuracy: 0.1)
        XCTAssertEqual(world.starts(), 3)
        world.wait(600)
        XCTAssertEqual(Double(world.starts()), 18, accuracy: 2)
        XCTAssertNotNil(world.mac.tryingSince, "it must still count as unanswered")
        // It works again as soon as the server is back and there is something to send.
        world.lose = { _, _ in false }
        world.send("now?", from: .mac)
        world.wait(1)
        XCTAssertEqual(world.atServer, [world.packet("now?", from: .mac)])
        XCTAssertNil(world.mac.tryingSince)
    }

    func testPacketsWaitForTheHandshakeButNotForEver() throws {
        let world = try World()
        for number in 0..<200 { world.send("\(number)", from: .mac) }
        world.wait(1)
        XCTAssertEqual(world.atServer, (72..<200).map { world.packet("\($0)", from: .mac) }, "the newest 128 are kept, in order")
    }

    func testServerThatRestartedIsNoticed() throws {
        let world = try World()
        world.send("a", from: .mac)
        world.wait(1)
        let first = world.mac.lastHandshake!
        try world.startServer(shared: nil)
        world.send("b", from: .mac)
        world.wait(20)
        XCTAssertEqual(world.mac.lastHandshake! - first, 15.2, accuracy: 0.25, "15 seconds after the first packet that got no answer")
        world.send("c", from: .mac)
        world.wait(1)
        XCTAssertEqual(world.atServer.last, world.packet("c", from: .mac))
    }

    func testTerribleNetwork() throws {
        for _ in 0..<10 {
            let world = try World(shared: .newShared(), keepAlive: 25)
            // One in four messages is lost, the rest arrive late and in any order.
            world.lose = { _, _ in Int.random(in: 0..<4) == 0 }
            world.delay = { .random(in: 0.01...0.8) }
            for second in 0..<900 { world.send("m\(second)", from: .mac); world.send("s\(second)", from: .server); world.wait(1) }
            world.wait(5)
            XCTAssertGreaterThan(world.atServer.count, 580)
            XCTAssertGreaterThan(world.atMac.count, 580)
            XCTAssertEqual(Set(world.atServer).count, world.atServer.count, "nothing arrives twice")
            XCTAssertEqual(Set(world.atMac).count, world.atMac.count)
        }
    }

    // MARK: Attacks

    func testPlayedBackMessagesAreIgnored() throws {
        let world = try World()
        for number in 0..<20 { world.send("\(number)", from: .mac); world.send("\(number)", from: .server); world.wait(1) }
        let recorded = world.sent, handshake = world.server.lastHandshake, session = world.server.current?.index
        let (atMac, atServer) = (world.atMac, world.atServer)
        for message in recorded { (message.from == .mac ? world.server : world.mac)!.receive(message.data, at: world.now) }
        world.wait(3)
        XCTAssertEqual(world.atMac, atMac)
        XCTAssertEqual(world.atServer, atServer)
        XCTAssertEqual(world.server.lastHandshake, handshake)
        XCTAssertEqual(world.server.current?.index, session)
    }

    func testChangedMessagesAreIgnored() throws {
        let world = try World()
        world.send("first", from: .mac)
        world.wait(1)
        // Every message from now on has one bit changed on its way.
        world.lose = { from, data in
            var data = data
            let place = Int.random(in: 0..<data.count)
            data[place] ^= 1 << UInt8.random(in: 0...7)
            (from == .mac ? world.server : world.mac)!.receive(data, at: world.now)
            return true
        }
        for number in 0..<300 { world.send("\(number)", from: .mac); world.send("\(number)", from: .server); world.wait(1) }
        XCTAssertEqual(world.atServer.count, 1)
        XCTAssertEqual(world.atMac.count, 0)
    }

    func testRubbishIsIgnored() throws {
        let world = try World()
        world.send("a", from: .mac)
        world.wait(1)
        for _ in 0..<20_000 {
            var junk = Data((0..<Int.random(in: 0...200)).map { _ in UInt8.random(in: 0...255) })
            if junk.count >= 4, Bool.random() { junk.replaceSubrange(0..<4, with: [UInt8.random(in: 0...5), 0, 0, 0]) }
            world.mac.receive(junk, at: world.now)
        }
        // Real messages cut off at every length
        for message in world.sent { for length in 0..<message.data.count { world.mac.receive(message.data.prefix(length), at: world.now); world.server.receive(message.data.prefix(length), at: world.now) } }
        XCTAssertEqual(world.atMac.count, 0)
        world.send("still fine", from: .mac)
        world.wait(1)
        XCTAssertEqual(world.atServer.count, 2)
    }

    func testStrangersAreIgnored() throws {
        let world = try World(), stranger = Key.newPrivate()
        // Knows the server's public key, but is not on its list.
        let start = try Handshake.begin(Identity(own: stranger, other: world.serverKey.publicKey, shared: nil), index: 7, time: Handshake.time(Date()), cookie: nil)
        world.server.receive(Data(start.message), at: world.now)
        XCTAssertTrue(world.sent.isEmpty, "the server does not even answer")
    }

    func testWrongSharedKeyDoesNotConnect() throws {
        let world = try World(shared: .newShared(), serverShared: .some(.newShared()))
        world.send("a", from: .mac)
        world.wait(30)
        XCTAssertNil(world.mac.lastHandshake)
        XCTAssertTrue(world.atServer.isEmpty)
    }

    func testServerCannotReachOtherAddresses() throws {
        let world = try World()
        world.send("a", from: .mac)
        world.wait(1)
        for target in ["10.7.0.3", "192.168.1.5", "127.0.0.1", "255.255.255.255"] {
            world.server.send(ipPacket([1], from: world.serverAddress, to: Address(target)!), at: world.now)
        }
        world.server.send(ipPacket([1], from: Address("fd00::1")!, to: Address("fd00::2")!), at: world.now)
        world.server.send(Data([0x45, 0, 0xff, 0xff] + [UInt8](repeating: 0, count: 40)), at: world.now)      // claims to be longer than it is
        world.server.send(Data([1, 2, 3]), at: world.now)
        world.wait(1)
        XCTAssertTrue(world.atMac.isEmpty)
    }

    func testBusyServerAsksForACookie() throws {
        let world = try World()
        let cookie = [UInt8](repeating: 9, count: 16)
        var shown: [[UInt8]] = []
        world.lose = { from, data in
            guard from == .mac, data[0] == 1 else { return false }
            shown.append(Array(data.suffix(16)))
            guard shown.count == 1 else { return false }
            // What a busy server does: no answer, only a cookie that is locked with the proof from our message.
            let nonce = (0..<24).map { _ in UInt8.random(in: 0...255) }
            let locked = Cipher.lock(cookie, key: Handshake.cookieKey(world.serverKey.publicKey), randomNonce: nonce, proof: Array(data.dropLast(16).suffix(16)))
            world.mac.receive(Data([3, 0, 0, 0] + data[4..<8] + nonce + locked), at: world.now)
            return true
        }
        world.send("a", from: .mac)
        world.wait(4)
        XCTAssertEqual(shown.count, 1, "a cookie is not a reason to try again at once")
        world.wait(3)
        XCTAssertEqual(shown.count, 2)
        XCTAssertEqual(shown[0], [UInt8](repeating: 0, count: 16))
        let second = Array(world.sent.last { $0.data[0] == 1 }!.data)
        XCTAssertEqual(shown[1], Blake2s.hash(Array(second.dropLast(16)), key: cookie, length: 16))
        XCTAssertEqual(world.atServer.count, 1)
    }

    func testNewNetworkIsUsedAtOnce() throws {
        let world = try World()
        world.send("a", from: .mac)
        world.wait(5)
        let before = world.sent.count
        world.mac.networkChanged(at: world.now)
        XCTAssertEqual(world.sent.count, before + 1, "one sign of life tells the server where we are now")
        // After a long sleep the old keys are useless, so a handshake comes first.
        world.lose = { _, _ in true }
        world.mac.send(world.packet("lost", from: .mac), at: world.now + 1000)
        world.lose = { _, _ in false }
        world.wait(1000)
        world.mac.networkChanged(at: world.now)
        world.wait(1)
        XCTAssertLessThan(world.now - world.mac.lastHandshake!, 1.1)
    }

    func testTimeIsWrittenLikeEverybodyElseDoes() {
        // 1 January 2026, 00:00:00.5 UTC. The fraction is rounded down to about a sixtieth of a second.
        XCTAssertEqual(Handshake.time(Date(timeIntervalSince1970: 1_767_225_600.5)), bytes("400000006955b90a 1d000000"))
        XCTAssertTrue(Handshake.time(Date(timeIntervalSince1970: 1)).lexicographicallyPrecedes(Handshake.time(Date(timeIntervalSince1970: 1.1))))
        // A server ignores a handshake that is not newer than the last one, however quickly they follow each other.
        let times = (0..<200).map { _ in Handshake.time(Handshake.nextDate()) }
        for (one, next) in zip(times, times.dropFirst()) { XCTAssertTrue(one.lexicographicallyPrecedes(next)) }
    }
}

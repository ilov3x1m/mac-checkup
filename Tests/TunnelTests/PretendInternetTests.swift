import XCTest
@testable import Tunnel

/// The real-life test relies on the pretend internet, so check that it is right, without needing an administrator.
final class PretendInternetTests: XCTestCase {
    private let client = Address("10.87.12.2")!, dns = Address("10.87.12.1")!

    private func isSumRight(_ packet: Data) -> Bool {
        let bytes = Array(packet), content = Array(bytes[20...])
        func sum(_ parts: [[UInt8]]) -> UInt32 {
            var total: UInt32 = 0
            for part in parts { for (number, byte) in part.enumerated() { total += UInt32(byte) << (number % 2 == 0 ? 8 : 0) } }
            while total > 0xffff { total = total & 0xffff + total >> 16 }
            return total
        }
        guard sum([Array(bytes[0..<20])]) == 0xffff else { return false }
        if bytes[9] == 6 { return sum([Array(bytes[12..<20]) + [0, 6] + PretendInternet.two(content.count), content]) == 0xffff }
        return bytes[9] != 1 || sum([content]) == 0xffff
    }

    func testPingNamesAndPages() throws {
        let own = Key.newPrivate(), internet = try PretendInternet(client: own, address: client, dns: dns)
        defer { internet.stop() }
        let mac = try LoopTests.start(TunnelConfig(privateKey: own, addresses: [AddressRange("10.87.12.2/32")!], serverKey: internet.key.publicKey, host: "127.0.0.1", port: internet.port))
        defer { mac.loop.stop() }
        func send(_ content: [UInt8], kind: UInt8, to: Address) { mac.send(PretendInternet.packet(content, kind: kind, from: Data(client.bytes), to: Data(to.bytes))) }

        send(PretendInternet.withSum([8, 0, 0, 0, 1, 2, 0, 1, 42], at: 2, start: []), kind: 1, to: Address("1.1.1.1")!)
        let pong = try XCTUnwrap(mac.next())
        XCTAssertTrue(isSumRight(pong))
        XCTAssertEqual([pong[8], pong[9], pong[20]], [77, 1, 0])
        XCTAssertEqual(Array(pong[24...]), [1, 2, 0, 1, 42])

        let question: [UInt8] = [7, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 97, 2, 98, 99, 0, 0, 1, 0, 1]
        send(join([[0xc0, 0, 0, 53], PretendInternet.two(question.count + 8), [0, 0], question]), kind: 17, to: dns)
        let answer = try XCTUnwrap(mac.next())
        XCTAssertTrue(isSumRight(answer))
        XCTAssertEqual(Array(answer.suffix(4)), [93, 184, 215, 14])

        // A web page: hello, question, answer, goodbye
        let site = Address("93.184.215.14")!
        func segment(_ number: UInt32, _ got: UInt32, _ flags: UInt8, _ data: String = "") {
            send(join([[0xc0, 1, 0, 80], PretendInternet.four(number), PretendInternet.four(got), [0x50, flags, 0xff, 0xff, 0, 0, 0, 0], Array(data.utf8)]), kind: 6, to: site)
        }
        segment(500, 0, 2)
        let hello = try XCTUnwrap(mac.next())
        XCTAssertTrue(isSumRight(hello))
        XCTAssertEqual(hello[33], 0x12)
        segment(501, 1001, 0x18, "GET /large HTTP/1.1\r\n\r\n")
        var page = Data(), got: UInt32 = 1001, hasEnded = false
        while !hasEnded, let next = mac.next(within: 2) {
            XCTAssertTrue(isSumRight(next))
            XCTAssertEqual(PretendInternet.number(Array(next)[24..<28]), got, "nothing is missing")
            let data = next[(20 + Int(next[32] >> 4) * 4)...]
            page += data
            got += UInt32(data.count)
            hasEnded = next[33] & 1 != 0
            if !data.isEmpty { segment(524, got, 0x10) }
        }
        XCTAssertTrue(hasEnded)
        let text = String(decoding: page, as: UTF8.self)
        XCTAssertTrue(text.hasPrefix("HTTP/1.1 200 OK\r\nContent-Length: \(PretendInternet.largeSize)\r\n"))
        XCTAssertEqual(text.components(separatedBy: "\r\n\r\n")[1].count, PretendInternet.largeSize)

        internet.isSilent = true
        segment(524, got, 0x10)
        XCTAssertNil(mac.next(within: 0.3))
    }
}

/// Puts lists of bytes one behind the other. Older versions of Swift need too long for many "+" in one line.
func join(_ parts: [[UInt8]]) -> [UInt8] { Array(parts.joined()) }

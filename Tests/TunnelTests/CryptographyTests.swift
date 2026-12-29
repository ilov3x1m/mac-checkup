import CryptoKit
import XCTest
@testable import Tunnel

func bytes(_ hex: String) -> [UInt8] {
    let digits = Array(hex.filter { !$0.isWhitespace })
    return stride(from: 0, to: digits.count, by: 2).map { UInt8(String(digits[$0...$0 + 1]), radix: 16)! }
}

/// Every value here comes from an official document or from somebody else's code.
final class CryptographyTests: XCTestCase {
    func testHashMatchesTheStandard() {
        // RFC 7693, appendix B
        XCTAssertEqual(Blake2s.hash(Array("abc".utf8)), bytes("508C5E8C327C14E2E1A72BA34EEB452F37458B209ED63A294D999B4C86675982"))
    }

    /// The self-test printed in RFC 7693, appendix E: a hash over 48 hashes of all kinds.
    func testHashPassesTheOfficialSelfTest() {
        func sequence(_ length: Int, _ seed: UInt32) -> [UInt8] {
            var a = 0xDEAD4BAD &* seed, b: UInt32 = 1
            return (0..<length).map { _ in let t = a &+ b; a = b; b = t; return UInt8(t >> 24) }
        }
        var all: [UInt8] = []
        for size in [16, 20, 28, 32] {
            for length in [0, 3, 64, 65, 255, 1024] {
                let data = sequence(length, UInt32(length))
                all += Blake2s.hash(data, length: size)
                all += Blake2s.hash(data, key: sequence(size, UInt32(size)), length: size)
            }
        }
        XCTAssertEqual(Blake2s.hash(all), bytes("6A411F08CE25ADCDFB02ABA641451CEC53C598B24F4FC787FBDC88797F4C1DFE"))
    }

    func testHashAgreesWithPython() {
        let expected = [
            0: "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9", 1: "fc87f4f1d721942d282aa61989c069b290d1447d20d4b811430f47ea0edf9991",
            63: "5c9eb3e5acf93799a68777f27cdde8e90cb16d511b7983a875ac5dbfa8aca778", 64: "85de17b4e2581889b98b948346a970b5291b5d2a2a8ee75b1aa2bbb02b98b211",
            65: "1c1a9619a26d7cd550199567e5c316eb3db33d96c29790a6c68ba7f1ee8a8803", 128: "46bf7abf397f8c8f86566279cba2505c9d255be7409760dc327ae520faaf356a",
            200: "6b7b1be88a9b638f2cc3333bd6c6e70e138b8e62e308dbea4e761b12f76b758b",
        ]
        for (length, hex) in expected { XCTAssertEqual(Blake2s.hash((0..<length).map { UInt8(($0 * 7 + length) & 255) }), bytes(hex), "\(length) bytes") }
        let keyed = [0: "9536f9b267655743dee97b8a670f9f53", 64: "a98bd19ee44f86595e699274b7c20141", 117: "503ed110104a2e19493556e6da120002"]
        for (length, hex) in keyed { XCTAssertEqual(Blake2s.hash((0..<length).map { UInt8(($0 * 7 + length) & 255) }, key: Array(0..<32), length: 16), bytes(hex), "\(length) bytes with a key") }
    }

    func testKeyMixingMatchesTheStandard() {
        // draft-irtf-cfrg-xchacha-03, section 2.2.1
        XCTAssertEqual(Cipher.hChaCha20(key: Array(0..<32), bytes("000000090000004a0000000031415927")),
                       bytes("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"))
    }

    func testLongNoncesMatchTheStandardAndLibsodium() throws {
        // draft-irtf-cfrg-xchacha-03, appendix A.3.1
        let text = Array("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".utf8)
        let key = Array(UInt8(0x80)...0x9f), nonce = Array(UInt8(0x40)...0x57), proof = bytes("50515253c0c1c2c3c4c5c6c7")
        let locked = Cipher.lock(text, key: key, randomNonce: nonce, proof: proof)
        XCTAssertEqual(Array(locked.prefix(16)), bytes("bd6d179d3e83d43b9576579493c0e939"))
        XCTAssertEqual(Array(locked.suffix(16)), bytes("c0875924c1c7987947deafd8780acf49"))
        XCTAssertEqual(try Cipher.unlock(locked, key: key, randomNonce: nonce, proof: proof), text)

        XCTAssertEqual(Cipher.lock(Array("sixteen byte msg".utf8), key: Array(0..<32), randomNonce: Array(100..<124), proof: Array("proof".utf8)),
                       bytes("0f1a81c49a4be7a2e549e95a8602ceae450239cae1ba71e368d842bf3eac46a8"))
    }

    func testChangedMessagesAreRefused() {
        let key = Array(UInt8(0)..<32), locked = Cipher.lock(Array("hello".utf8), key: key, counter: 5, proof: [1])
        XCTAssertEqual(try Cipher.unlock(locked, key: key, counter: 5, proof: [1]), Array("hello".utf8))
        for place in locked.indices {
            var changed = locked
            changed[place] ^= 1
            XCTAssertThrowsError(try Cipher.unlock(changed, key: key, counter: 5, proof: [1]))
        }
        XCTAssertThrowsError(try Cipher.unlock(locked, key: key, counter: 6, proof: [1]))
        XCTAssertThrowsError(try Cipher.unlock(locked, key: key, counter: 5, proof: [2]))
        XCTAssertThrowsError(try Cipher.unlock([1, 2, 3], key: key, counter: 5, proof: [1]))
    }

    func testPublicKeysMatchLibsodium() {
        XCTAssertEqual(Key(bytes: [UInt8](repeating: 0x77, count: 32))!.publicKey.text, "HPV5q6RaELodHvBtkfyiqp7QoRUFFWUxVUBdCxjLmmc=")
        XCTAssertEqual(Key(bytes: Array(0..<32))!.publicKey.text, "j0DFrbaPJWJK5bIU6nZ6bslNgp09e14a0bpvPiE4KF8=")
    }

    /// RFC 7748, section 6.1
    func testSharedSecretMatchesTheStandard() throws {
        let alice = Key(bytes: bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))!
        let bob = Key(bytes: bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"))!
        let secret = bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        XCTAssertEqual(try alice.secret(with: bob.publicKey), secret)
        XCTAssertEqual(try bob.secret(with: alice.publicKey), secret)
    }

    func testWeakPublicKeysAreRefused() {
        // Keys that lead to the same secret for everybody (cr.yp.to/ecdh.html).
        for weak in ["0000000000000000000000000000000000000000000000000000000000000000", "0100000000000000000000000000000000000000000000000000000000000000",
                     "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"] {
            XCTAssertThrowsError(try Key.newPrivate().secret(with: Key(bytes: bytes(weak))!), weak)
        }
    }

    func testKeysAsText() {
        let key = Key.newPrivate()
        XCTAssertEqual(Key(key.text), key)
        for wrong in ["", "abc", key.text + "=", String(key.text.dropLast()), String(repeating: "A", count: 44), " " + key.text.dropLast()] { XCTAssertNil(Key(wrong), wrong) }
        XCTAssertNotEqual(Key.newPrivate(), Key.newPrivate())
        XCTAssertNotEqual(Key.newShared(), Key.newShared())
    }

    func testReplayWindow() {
        var window = ReplayWindow()
        XCTAssertTrue(window.isNew(0))
        XCTAssertFalse(window.isNew(0))
        XCTAssertTrue(window.isNew(5))
        XCTAssertTrue(window.isNew(3), "a little late is fine")
        XCTAssertFalse(window.isNew(3))
        XCTAssertTrue(window.isNew(10_000))
        XCTAssertFalse(window.isNew(5), "far too old")
        XCTAssertTrue(window.isNew(10_000 - 8128))
        XCTAssertFalse(window.isNew(10_000 - 8129))
        XCTAssertTrue(window.isNew(UInt64.max - 9000), "a huge jump must not take for ever")
        XCTAssertFalse(window.isNew(10_000))
    }

    /// Compares the window with the simplest possible version, which remembers everything.
    func testReplayWindowAgainstASimpleOne() {
        var random = SystemRandomNumberGenerator()
        for _ in 0..<20 {
            var window = ReplayWindow(), seen: Set<UInt64> = [], newest: UInt64 = 0
            for _ in 0..<4000 {
                let counter = UInt64.random(in: 0...3, using: &random) == 0 ? newest + .random(in: 0...3000) : newest - min(newest, .random(in: 0...9000))
                let expected = !seen.contains(counter) && (counter > newest || newest - counter <= 8128)
                XCTAssertEqual(window.isNew(counter), expected, "\(counter) after \(newest)")
                seen.insert(counter)
                newest = max(newest, counter)
            }
        }
    }
}

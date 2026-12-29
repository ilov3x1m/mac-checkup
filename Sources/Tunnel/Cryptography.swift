import CryptoKit
import Foundation

// The building blocks of the VPN's encryption. Apple's CryptoKit provides the difficult parts
// (Curve25519 and ChaCha20-Poly1305). BLAKE2s and HChaCha20 are missing there, so they are
// written out here and checked against the official test values in the tests.

/// BLAKE2s, a fast hash (RFC 7693). A hash turns any data into a short fingerprint.
enum Blake2s {
    private static let start: [UInt32] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]
    private static let order: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ]

    /// With a key, the result also proves who made it: only somebody with the same key gets the same answer.
    static func hash(_ data: [UInt8], key: [UInt8] = [], length: Int = 32) -> [UInt8] {
        precondition(key.count <= 32 && (1...32).contains(length))
        var state = start
        state[0] ^= 0x0101_0000 ^ UInt32(key.count) << 8 ^ UInt32(length)
        // A key goes in front as a block of its own.
        let input = key.isEmpty ? data : key + [UInt8](repeating: 0, count: 64 - key.count) + data
        var done = 0
        repeat {
            let end = min(done + 64, input.count)
            var block = Array(input[done..<end])
            block += [UInt8](repeating: 0, count: 64 - block.count)
            done = end
            mix(&state, block, counted: UInt64(done), isLast: done == input.count)
        } while done < input.count
        return Array(bytes(state).prefix(length))
    }

    private static func mix(_ state: inout [UInt32], _ block: [UInt8], counted: UInt64, isLast: Bool) {
        let words = numbers(block)
        var v = state + start
        v[12] ^= UInt32(truncatingIfNeeded: counted)
        v[13] ^= UInt32(truncatingIfNeeded: counted >> 32)
        if isLast { v[14] = ~v[14] }
        func turn(_ value: UInt32, _ bits: UInt32) -> UInt32 { value >> bits | value << (32 - bits) }
        func quarter(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt32, _ y: UInt32) {
            v[a] = v[a] &+ v[b] &+ x; v[d] = turn(v[d] ^ v[a], 16)
            v[c] = v[c] &+ v[d]; v[b] = turn(v[b] ^ v[c], 12)
            v[a] = v[a] &+ v[b] &+ y; v[d] = turn(v[d] ^ v[a], 8)
            v[c] = v[c] &+ v[d]; v[b] = turn(v[b] ^ v[c], 7)
        }
        for s in order {
            quarter(0, 4, 8, 12, words[s[0]], words[s[1]])
            quarter(1, 5, 9, 13, words[s[2]], words[s[3]])
            quarter(2, 6, 10, 14, words[s[4]], words[s[5]])
            quarter(3, 7, 11, 15, words[s[6]], words[s[7]])
            quarter(0, 5, 10, 15, words[s[8]], words[s[9]])
            quarter(1, 6, 11, 12, words[s[10]], words[s[11]])
            quarter(2, 7, 8, 13, words[s[12]], words[s[13]])
            quarter(3, 4, 9, 14, words[s[14]], words[s[15]])
        }
        for number in 0..<8 { state[number] ^= v[number] ^ v[number + 8] }
    }

    /// HMAC (RFC 2104) with BLAKE2s inside. Every key used here is 32 bytes long.
    static func hmac(key: [UInt8], _ data: [UInt8]) -> [UInt8] {
        precondition(key.count <= 64)
        let padded = key + [UInt8](repeating: 0, count: 64 - key.count)
        return hash(padded.map { $0 ^ 0x5c } + hash(padded.map { $0 ^ 0x36 } + data))
    }

    /// HKDF (RFC 5869): makes several independent keys out of one secret.
    static func keys(_ count: Int, from secret: [UInt8], chain: [UInt8]) -> [[UInt8]] {
        let root = hmac(key: chain, secret)
        var keys: [[UInt8]] = []
        for number in 1...count { keys.append(hmac(key: root, (keys.last ?? []) + [UInt8(number)])) }
        return keys
    }
}

/// ChaCha20-Poly1305 as WireGuard uses it: locks data so that nobody can read it or change it unnoticed.
enum Cipher {
    struct Broken: Error {}

    /// The number of the message, so that no two messages are ever locked the same way.
    static func nonce(_ counter: UInt64) -> ChaChaPoly.Nonce {
        try! ChaChaPoly.Nonce(data: [0, 0, 0, 0] + (0..<8).map { UInt8(truncatingIfNeeded: counter >> (8 * UInt64($0))) })   // always 12 bytes
    }

    static func lock(_ data: [UInt8], key: [UInt8], counter: UInt64 = 0, proof: [UInt8]) -> [UInt8] {
        let box = try! ChaChaPoly.seal(data, using: SymmetricKey(data: key), nonce: nonce(counter), authenticating: proof)  // fails only for wrong sizes
        return Array(box.ciphertext + box.tag)
    }

    static func unlock(_ data: [UInt8], key: [UInt8], counter: UInt64 = 0, proof: [UInt8]) throws -> [UInt8] {
        guard data.count >= 16 else { throw Broken() }
        let box = try ChaChaPoly.SealedBox(nonce: nonce(counter), ciphertext: data.dropLast(16), tag: data.suffix(16))
        return Array(try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: proof))
    }

    /// The same with a long random number instead of a counter (XChaCha20-Poly1305). Only used for "cookies".
    static func unlock(_ data: [UInt8], key: [UInt8], randomNonce: [UInt8], proof: [UInt8]) throws -> [UInt8] {
        try unlock(data, key: hChaCha20(key: key, Array(randomNonce.prefix(16))), counter: number(randomNonce.suffix(8)), proof: proof)
    }

    static func lock(_ data: [UInt8], key: [UInt8], randomNonce: [UInt8], proof: [UInt8]) -> [UInt8] {
        lock(data, key: hChaCha20(key: key, Array(randomNonce.prefix(16))), counter: number(randomNonce.suffix(8)), proof: proof)
    }

    private static func number(_ bytes: ArraySlice<UInt8>) -> UInt64 { bytes.reversed().reduce(0) { $0 << 8 | UInt64($1) } }

    /// Mixes a key with a random number into a new key (draft-irtf-cfrg-xchacha, section 2.2).
    static func hChaCha20(key: [UInt8], _ random: [UInt8]) -> [UInt8] {
        precondition(key.count == 32 && random.count == 16)
        let input = Array("expand 32-byte k".utf8) + key + random
        var v = numbers(input)
        func turn(_ value: UInt32, _ bits: UInt32) -> UInt32 { value << bits | value >> (32 - bits) }
        func quarter(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            v[a] = v[a] &+ v[b]; v[d] = turn(v[d] ^ v[a], 16)
            v[c] = v[c] &+ v[d]; v[b] = turn(v[b] ^ v[c], 12)
            v[a] = v[a] &+ v[b]; v[d] = turn(v[d] ^ v[a], 8)
            v[c] = v[c] &+ v[d]; v[b] = turn(v[b] ^ v[c], 7)
        }
        for _ in 0..<10 {
            quarter(0, 4, 8, 12); quarter(1, 5, 9, 13); quarter(2, 6, 10, 14); quarter(3, 7, 11, 15)
            quarter(0, 5, 10, 15); quarter(1, 6, 11, 12); quarter(2, 7, 8, 13); quarter(3, 4, 9, 14)
        }
        return bytes(Array(v[0..<4])) + bytes(Array(v[12..<16]))
    }
}

/// A 32-byte key. Written as text it looks like "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=".
public struct Key: Equatable, Hashable, Sendable {
    public let bytes: [UInt8]

    public init?(bytes: [UInt8]) {
        guard bytes.count == 32 else { return nil }
        self.bytes = bytes
    }

    public init?(_ text: String) {
        guard text.utf8.count == 44, let data = Data(base64Encoded: text) else { return nil }
        self.init(bytes: Array(data))
    }

    /// New random keys come from macOS's own generator.
    public static func newPrivate() -> Key { Key(bytes: Array(Curve25519.KeyAgreement.PrivateKey().rawRepresentation))! }
    public static func newShared() -> Key { Key(bytes: SymmetricKey(size: .bits256).withUnsafeBytes { Array($0) })! }

    public var text: String { Data(bytes).base64EncodedString() }

    /// The public half may be known to everyone.
    public var publicKey: Key {
        Key(bytes: Array(try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bytes).publicKey.rawRepresentation))!   // any 32 bytes work
    }

    /// Two people who know each other's public key arrive at the same secret, and nobody else does.
    func secret(with other: Key) throws -> [UInt8] {
        let mine = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bytes)
        let theirs = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: other.bytes)
        let secret = try mine.sharedSecretFromKeyAgreement(with: theirs).withUnsafeBytes { Array($0) }
        guard secret.contains(where: { $0 != 0 }) else { throw Cipher.Broken() }     // a trick key that always gives the same secret
        return secret
    }
}

// Both ciphers read four bytes as one number, the smallest byte first. Written out step by step,
// because older versions of Swift need too long for a shorter form.

private func numbers(_ bytes: [UInt8]) -> [UInt32] {
    var result: [UInt32] = []
    result.reserveCapacity(bytes.count / 4)
    for place in stride(from: 0, to: bytes.count - 3, by: 4) {
        var number = UInt32(bytes[place])
        number |= UInt32(bytes[place + 1]) << 8
        number |= UInt32(bytes[place + 2]) << 16
        number |= UInt32(bytes[place + 3]) << 24
        result.append(number)
    }
    return result
}

private func bytes(_ numbers: [UInt32]) -> [UInt8] {
    var result: [UInt8] = []
    result.reserveCapacity(numbers.count * 4)
    for number in numbers {
        for shift: UInt32 in [0, 8, 16, 24] { result.append(UInt8(truncatingIfNeeded: number >> shift)) }
    }
    return result
}

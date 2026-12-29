import CryptoKit
import Foundation

// How the two sides agree on fresh keys. This follows the published WireGuard protocol step by step
// (https://www.wireguard.com/protocol/), so that this app works with any WireGuard server and can be
// tested against other people's code. "WireGuard" is a registered trademark of Jason A. Donenfeld.

/// Our own key, the other side's public key, and the optional extra secret both sides know.
struct Identity {
    let own: Key, ownPublic: Key, other: Key, shared: Key?
    /// Used so often that it is worth remembering.
    let secret: [UInt8]

    init(own: Key, other: Key, shared: Key?) throws {
        (self.own, ownPublic, self.other, self.shared) = (own, own.publicKey, other, shared)
        secret = try own.secret(with: other)
    }
}

enum MessageType: UInt8 { case initiation = 1, response = 2, cookie = 3, data = 4 }

struct Handshake {
    static let initiationLength = 148, responseLength = 92, cookieLength = 64

    /// The keys for one session, and the number the other side knows it by.
    struct Result { var sending: [UInt8]; var receiving: [UInt8]; var remoteIndex: UInt32 }

    private static let firstChain = Blake2s.hash(Array("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8))
    private static let firstHash = Blake2s.hash(firstChain + Array("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8))

    // Both sides build up the same two values. If anything differs, nothing can be unlocked any more.
    private var chain: [UInt8]
    private var hash: [UInt8]
    private let ephemeral: Key              // a key that is thrown away after this handshake
    let index: UInt32                       // our name for the session
    /// The proof attached to our last message. The other side's "cookie" answers refer to it.
    private(set) var lastProof: [UInt8] = []

    private init(responder: Key, ephemeral: Key, index: UInt32) {
        chain = Self.firstChain
        hash = Blake2s.hash(Self.firstHash + responder.bytes)
        (self.ephemeral, self.index) = (ephemeral, index)
    }

    // MARK: Starting a handshake

    /// The first message. `cookie` is only set when a busy server asked for it.
    static func begin(_ me: Identity, index: UInt32, time: [UInt8], cookie: [UInt8]?, ephemeral: Key = .newPrivate()) throws -> (state: Handshake, message: [UInt8]) {
        var state = Handshake(responder: me.other, ephemeral: ephemeral, index: index)
        var message: [UInt8] = [MessageType.initiation.rawValue, 0, 0, 0] + bytes(index)
        message += state.addEphemeral(ephemeral.publicKey)
        message += state.lock(me.ownPublic.bytes, with: try ephemeral.secret(with: me.other))
        message += state.lock(time, with: me.secret)
        state.sign(&message, for: me.other, cookie: cookie)
        return (state, message)
    }

    /// Reads the answer to our first message.
    func finish(_ message: [UInt8], _ me: Identity) throws -> Result {
        guard message.count == Self.responseLength, Self.isSigned(message, for: me.ownPublic), Self.number(message, at: 8) == index,
              let theirs = Key(bytes: Array(message[12..<44])) else { throw Cipher.Broken() }
        var state = self
        _ = state.addEphemeral(theirs)
        state.addSecret(try ephemeral.secret(with: theirs))
        state.addSecret(try me.own.secret(with: theirs))
        guard try state.unlockShared(me.shared, Array(message[44..<60])).isEmpty else { throw Cipher.Broken() }
        let keys = Blake2s.keys(2, from: [], chain: state.chain)
        return Result(sending: keys[0], receiving: keys[1], remoteIndex: Self.number(message, at: 4))
    }

    // MARK: Answering a handshake

    /// Reads a first message from the other side and writes the answer. `isNew` refuses old messages that are played back.
    static func answer(_ message: [UInt8], _ me: Identity, index: UInt32, ephemeral: Key = .newPrivate(), cookie: [UInt8]? = nil,
                       isNew: ([UInt8]) -> Bool) throws -> (message: [UInt8], proof: [UInt8], result: Result) {
        guard message.count == initiationLength, isSigned(message, for: me.ownPublic), let theirs = Key(bytes: Array(message[8..<40])) else { throw Cipher.Broken() }
        var state = Handshake(responder: me.ownPublic, ephemeral: ephemeral, index: index)
        _ = state.addEphemeral(theirs)
        guard try state.unlock(Array(message[40..<88]), with: try me.own.secret(with: theirs)) == me.other.bytes else { throw Cipher.Broken() }
        guard isNew(try state.unlock(Array(message[88..<116]), with: me.secret)) else { throw Cipher.Broken() }

        let remote = number(message, at: 4)
        var answer: [UInt8] = [MessageType.response.rawValue, 0, 0, 0] + bytes(index) + bytes(remote)
        answer += state.addEphemeral(ephemeral.publicKey)
        state.addSecret(try ephemeral.secret(with: theirs))
        state.addSecret(try ephemeral.secret(with: me.other))
        answer += state.lockShared(me.shared)
        state.sign(&answer, for: me.other, cookie: cookie)
        let keys = Blake2s.keys(2, from: [], chain: state.chain)
        return (answer, state.lastProof, Result(sending: keys[1], receiving: keys[0], remoteIndex: remote))
    }

    // MARK: Steps shared by both sides

    private mutating func addEphemeral(_ key: Key) -> [UInt8] {
        hash = Blake2s.hash(hash + key.bytes)
        chain = Blake2s.keys(1, from: key.bytes, chain: chain)[0]
        return key.bytes
    }

    private mutating func addSecret(_ secret: [UInt8]) { chain = Blake2s.keys(1, from: secret, chain: chain)[0] }

    private mutating func lock(_ data: [UInt8], with secret: [UInt8]) -> [UInt8] {
        let keys = Blake2s.keys(2, from: secret, chain: chain)
        let locked = Cipher.lock(data, key: keys[1], proof: hash)
        (chain, hash) = (keys[0], Blake2s.hash(hash + locked))
        return locked
    }

    private mutating func unlock(_ data: [UInt8], with secret: [UInt8]) throws -> [UInt8] {
        let keys = Blake2s.keys(2, from: secret, chain: chain)
        let open = try Cipher.unlock(data, key: keys[1], proof: hash)
        (chain, hash) = (keys[0], Blake2s.hash(hash + data))
        return open
    }

    private mutating func addShared(_ key: Key?) -> [UInt8] {
        let keys = Blake2s.keys(3, from: key?.bytes ?? [UInt8](repeating: 0, count: 32), chain: chain)
        (chain, hash) = (keys[0], Blake2s.hash(hash + keys[1]))
        return keys[2]
    }

    private mutating func lockShared(_ key: Key?) -> [UInt8] { Cipher.lock([], key: addShared(key), proof: hash) }
    private mutating func unlockShared(_ key: Key?, _ data: [UInt8]) throws -> [UInt8] { try Cipher.unlock(data, key: addShared(key), proof: hash) }

    // MARK: Proofs that a message is meant for the receiver

    static func proofKey(_ receiver: Key) -> [UInt8] { Blake2s.hash(Array("mac1----".utf8) + receiver.bytes) }
    static func cookieKey(_ receiver: Key) -> [UInt8] { Blake2s.hash(Array("cookie--".utf8) + receiver.bytes) }

    private mutating func sign(_ message: inout [UInt8], for receiver: Key, cookie: [UInt8]?) {
        lastProof = Blake2s.hash(message, key: Self.proofKey(receiver), length: 16)
        message += lastProof
        message += cookie.map { Blake2s.hash(message, key: $0, length: 16) } ?? [UInt8](repeating: 0, count: 16)
    }

    static func isSigned(_ message: [UInt8], for receiver: Key) -> Bool {
        let proof = Blake2s.hash(Array(message.dropLast(32)), key: proofKey(receiver), length: 16)
        // Compares every byte, so that the time it takes gives nothing away.
        return zip(proof, message.dropLast(16).suffix(16)).reduce(0) { $0 | $1.0 ^ $1.1 } == 0
    }

    /// A busy server answers with a "cookie" that we have to show next time.
    static func cookie(in message: [UInt8], from server: Key, lastProof: [UInt8]) throws -> [UInt8] {
        guard message.count == cookieLength else { throw Cipher.Broken() }
        return try Cipher.unlock(Array(message[32..<64]), key: cookieKey(server), randomNonce: Array(message[8..<32]), proof: lastProof)
    }

    // MARK: Numbers and times

    static func bytes(_ number: UInt32) -> [UInt8] { (0..<4).map { UInt8(truncatingIfNeeded: number >> (8 * UInt32($0))) } }
    static func number(_ message: [UInt8], at place: Int) -> UInt32 { (0..<4).reduce(0) { $0 | UInt32(message[place + $1]) << (8 * UInt32($1)) } }

    /// The time now, but later than every time given out before: a server ignores a handshake that is not newer than the last one.
    static func nextDate() -> Date {
        lastDateLock.withLock {
            lastDate = max(Date(), lastDate.addingTimeInterval(0.02))
            return lastDate
        }
    }
    private static let lastDateLock = NSLock()
    nonisolated(unsafe) private static var lastDate = Date.distantPast

    /// The time as WireGuard writes it (TAI64N). It is rounded so that it does not reveal how exact our clock is.
    static func time(_ date: Date) -> [UInt8] {
        let whole = date.timeIntervalSince1970.rounded(.down)
        let seconds = UInt64(0x4000_0000_0000_000a) &+ UInt64(max(0, whole))
        let nanoseconds = UInt32((date.timeIntervalSince1970 - whole) * 1e9) & ~0xff_ffff
        // Both numbers with the largest byte first
        return withUnsafeBytes(of: seconds.bigEndian) { Array($0) } + withUnsafeBytes(of: nanoseconds.bigEndian) { Array($0) }
    }
}

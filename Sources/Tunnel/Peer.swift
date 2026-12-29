import CryptoKit
import Darwin
import Foundation

/// Seconds on a clock that never jumps and keeps running while the Mac sleeps.
public typealias Moment = Double
public func moment() -> Moment { Double(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1e9 }

/// Remembers which numbered messages have arrived, so that an old one played back by somebody is ignored.
/// Messages may arrive a little out of order, up to about 8,000 places (the method of RFC 6479).
struct ReplayWindow {
    private static let words = 128, size = UInt64((words - 1) * 64)
    private var seen = [UInt64](repeating: 0, count: words)
    private var newest: UInt64 = 0

    mutating func isNew(_ counter: UInt64) -> Bool {
        let word = counter >> 6
        if counter > newest {
            let old = newest >> 6
            for step in 0..<min(word - old, UInt64(Self.words)) { seen[Int((old + 1 + step) % UInt64(Self.words))] = 0 }
            newest = counter
        } else if newest - counter > Self.size { return false }
        let slot = Int(word % UInt64(Self.words)), bit = UInt64(1) << (counter & 63)
        defer { seen[slot] |= bit }
        return seen[slot] & bit == 0
    }
}

/// Keys for about two minutes of traffic.
final class Session {
    let sending: SymmetricKey, receiving: SymmetricKey
    let index: UInt32, remoteIndex: UInt32
    let weStarted: Bool, born: Moment
    var counter: UInt64 = 0
    var window = ReplayWindow()

    init(_ keys: Handshake.Result, index: UInt32, weStarted: Bool, born: Moment) {
        (sending, receiving) = (SymmetricKey(data: keys.sending), SymmetricKey(data: keys.receiving))
        (self.index, remoteIndex, self.weStarted, self.born) = (index, keys.remoteIndex, weStarted, born)
    }

    func isUsable(at now: Moment) -> Bool { now - born < Peer.rejectAfter && counter < Peer.rejectAfterMessages }
}

/// One connection to one server: which keys are in use, when to renew them, and what to do with every packet.
///
/// It touches neither the network nor the clock itself. It is told what time it is and hands over what to send,
/// so hours of operation can be tested in a moment. The rules and times come from the WireGuard paper.
final class Peer {
    static let rekeyAfter = 120.0, rejectAfter = 180.0, retryAfter = 5.0, answerWithin = 10.0, giveUpAfter = 90.0
    static let rekeyAfterMessages: UInt64 = 1 << 60, rejectAfterMessages = UInt64.max - (1 << 13)
    static let mostWaiting = 128

    /// Things the tests replace to make the outcome predictable.
    struct Chance {
        var index: () -> UInt32 = { .random(in: 1 ... .max) }
        var delay: () -> Double = { .random(in: 0...0.333) }        // keeps two sides from always speaking at once
        var date: () -> Date = Handshake.nextDate
    }

    private let me: Identity, addresses: [Address], mtu: Int, keepAliveEvery: Double?
    private let chance: Chance
    private let transmit: (Data) -> Void        // to the server
    private let deliver: (Data) -> Void         // to this Mac

    // `next` is only used when the other side started the handshake: it waits there until the other side has proved it knows the keys.
    private(set) var current: Session?
    private var previous: Session?, next: Session?
    private var handshake: Handshake?
    private var lastProof: [UInt8] = []
    private var cookie: (value: [UInt8], at: Moment)?
    private var newestTime = [UInt8](repeating: 0, count: 12)
    private var lastSentHandshake: Moment?, lastReceivedStart: Moment?
    private var askedForEarlyRenewal = false
    private var waiting: [Data] = []

    // Alarms. nil means the alarm is off.
    private var retryAt: Moment?, answerAt: Moment?, silenceAt: Moment?, steadyAt: Moment?, eraseAt: Moment?
    private var needsAnotherAnswer = false

    private(set) var lastHandshake: Moment?
    /// Since when the server has been owing us an answer to a handshake.
    private(set) var tryingSince: Moment?
    private(set) var bytesIn: Int64 = 0, bytesOut: Int64 = 0

    init(_ me: Identity, addresses: [Address], mtu: Int, keepAliveEvery: Double?, chance: Chance = Chance(),
         transmit: @escaping (Data) -> Void, deliver: @escaping (Data) -> Void) {
        (self.me, self.addresses, self.mtu, self.keepAliveEvery, self.chance) = (me, addresses, mtu, keepAliveEvery, chance)
        (self.transmit, self.deliver) = (transmit, deliver)
    }

    // MARK: From this Mac to the server

    /// Locks a packet and sends it. Without valid keys it waits until the handshake is done.
    func send(_ packet: Data, at now: Moment) {
        waiting.append(packet)
        if waiting.count > Self.mostWaiting { waiting.removeFirst() }
        sendWaiting(at: now)
    }

    private func sendWaiting(at now: Moment) {
        while let packet = waiting.first {
            guard let session = current, session.isUsable(at: now) else { return startHandshake(at: now) }
            waiting.removeFirst()
            transmit(lock(packet, session))
            bytesOut += Int64(packet.count)
            sentSomething(at: now)
            if !packet.isEmpty, silenceAt == nil { silenceAt = now + Self.answerWithin + Self.retryAfter + chance.delay() }
            let isOld = session.weStarted && now - session.born >= Self.rekeyAfter
            if isOld || session.counter > Self.rekeyAfterMessages { startHandshake(at: now) }
        }
    }

    private func lock(_ packet: Data, _ session: Session) -> Data {
        // Filling up to a multiple of 16 hides the exact length. It must not make the packet too large to send.
        var filled = packet
        filled.append(Data(count: max(0, min((packet.count + 15) / 16 * 16, max(mtu, packet.count)) - packet.count)))
        let box = try! ChaChaPoly.seal(filled, using: session.sending, nonce: Cipher.nonce(session.counter))    // fails only for wrong sizes
        session.counter += 1
        // CryptoKit's own layout is 4 zeros, the counter, the locked data and the seal. The other side's session number belongs where the zeros are.
        var message = Data([MessageType.data.rawValue, 0, 0, 0])
        message.append(box.combined)
        message.replaceSubrange(4..<8, with: Handshake.bytes(session.remoteIndex))
        return message
    }

    /// An empty packet that says "I am still here".
    private func sendSignOfLife(at now: Moment) {
        if waiting.isEmpty { waiting.append(Data()) }
        sendWaiting(at: now)
    }

    /// Starts using a new network at once instead of waiting until the silence is noticed.
    func networkChanged(at now: Moment) {
        lastSentHandshake = nil
        sendSignOfLife(at: now)
    }

    // MARK: From the server to this Mac

    func receive(_ message: Data, at now: Moment) {
        let message = message.startIndex == 0 ? message : Data(message)
        guard message.count >= 4, message[1] == 0, message[2] == 0, message[3] == 0 else { return }
        switch MessageType(rawValue: message[0]) {
        case .initiation: receiveStart(Array(message), at: now)
        case .response: receiveAnswer(Array(message), at: now)
        case .cookie: receiveCookie(Array(message), at: now)
        case .data: receiveData(message, at: now)
        case nil: return
        }
    }

    private func receiveStart(_ message: [UInt8], at now: Moment) {
        // Handshakes cost the most work, so the server does not get to ask for hundreds of them.
        if let last = lastReceivedStart, now - last < 0.02 { return }
        let index = newIndex()
        var newest = newestTime
        guard let answer = try? Handshake.answer(message, me, index: index, cookie: freshCookie(at: now), isNew: { time in
            let isNew = self.newestTime.lexicographicallyPrecedes(time)
            if isNew { newest = time }
            return isNew
        }) else { return }
        (newestTime, lastReceivedStart) = (newest, now)
        handshake = nil                 // theirs replaces ours
        lastProof = answer.proof
        lastSentHandshake = now
        next = Session(answer.result, index: index, weStarted: false, born: now)
        previous = nil
        eraseAt = now + 3 * Self.rejectAfter
        heardSomething(at: now)
        transmit(Data(answer.message))
        sentSomething(at: now)
    }

    private func receiveAnswer(_ message: [UInt8], at now: Moment) {
        guard let started = handshake, let keys = try? started.finish(message, me) else { return }
        handshake = nil
        previous = next ?? current
        next = nil
        current = Session(keys, index: started.index, weStarted: true, born: now)
        eraseAt = now + 3 * Self.rejectAfter
        heardSomething(at: now)
        handshakeDone(at: now)
        sendSignOfLife(at: now)         // the server may only use the new keys after it has heard from us
    }

    private func receiveCookie(_ message: [UInt8], at now: Moment) {
        guard message.count == Handshake.cookieLength, !lastProof.isEmpty,
              let value = try? Handshake.cookie(in: message, from: me.other, lastProof: lastProof) else { return }
        cookie = (value, now)           // shown with the next try, which comes by itself
    }

    private func receiveData(_ message: Data, at now: Moment) {
        guard message.count >= 32 else { return }
        let index = message.withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(fromByteOffset: 4, as: UInt32.self)) }
        let counter = message.withUnsafeBytes { UInt64(littleEndian: $0.loadUnaligned(fromByteOffset: 8, as: UInt64.self)) }
        guard let session = current?.index == index ? current : previous?.index == index ? previous : next?.index == index ? next : nil,
              now - session.born < Self.rejectAfter, counter < Self.rejectAfterMessages else { return }
        var box = message.dropFirst(4)
        box.replaceSubrange(box.startIndex..<box.startIndex + 4, with: [0, 0, 0, 0])
        guard let sealed = try? ChaChaPoly.SealedBox(combined: box), let packet = try? ChaChaPoly.open(sealed, using: session.receiving),
              session.window.isNew(counter) else { return }

        if session === next {
            (previous, current, next) = (current, next, nil)
            handshakeDone(at: now)
            sendWaiting(at: now)
        }
        heardSomething(at: now)
        bytesIn += Int64(packet.count)
        // Renew in good time, so that the keys do not run out while we are only receiving.
        if session.weStarted, !askedForEarlyRenewal, now - session.born >= Self.rejectAfter - Self.answerWithin - Self.retryAfter {
            askedForEarlyRenewal = true
            startHandshake(at: now)
        }
        guard !packet.isEmpty else { return }
        if answerAt == nil { answerAt = now + Self.answerWithin } else { needsAnotherAnswer = true }
        guard let length = Address.lengthOfPacket(packet, to: addresses) else { return }
        deliver(length == packet.count ? packet : packet.prefix(length))
    }

    // MARK: Handshakes

    private func startHandshake(at now: Moment, isRetry: Bool = false) {
        if !isRetry { tryingSince = tryingSince ?? now; keepTryingUntil = now + Self.giveUpAfter }
        if let last = lastSentHandshake, now - last < Self.retryAfter { return }
        lastSentHandshake = now
        guard let started = try? Handshake.begin(me, index: newIndex(), time: Handshake.time(chance.date()), cookie: freshCookie(at: now)) else { return }
        handshake = started.state
        lastProof = started.state.lastProof
        transmit(Data(started.message))
        sentSomething(at: now)
        retryAt = now + Self.retryAfter + chance.delay()
    }
    private var keepTryingUntil: Moment = 0

    private func handshakeDone(at now: Moment) {
        (retryAt, tryingSince, lastHandshake, askedForEarlyRenewal) = (nil, nil, now, false)
    }

    private func freshCookie(at now: Moment) -> [UInt8]? { cookie.flatMap { now - $0.at < Self.rekeyAfter ? $0.value : nil } }

    private func newIndex() -> UInt32 {
        let used = [current, previous, next].compactMap { $0?.index } + [handshake?.index].compactMap { $0 }
        while true { let index = chance.index(); if !used.contains(index) { return index } }
    }

    // MARK: Alarms

    private func sentSomething(at now: Moment) {
        answerAt = nil
        steadyAt = keepAliveEvery.map { now + $0 }
    }

    private func heardSomething(at now: Moment) {
        silenceAt = nil
        steadyAt = keepAliveEvery.map { now + $0 }
    }

    /// When `tick` has to be called next.
    var nextAlarm: Moment? { [retryAt, answerAt, silenceAt, steadyAt, eraseAt].compactMap { $0 }.min() }

    func tick(at now: Moment) {
        func isDue(_ alarm: inout Moment?) -> Bool {
            guard let time = alarm, time <= now else { return false }
            alarm = nil
            return true
        }
        if isDue(&retryAt) {
            if now >= keepTryingUntil {
                // Nobody has asked for anything in a while. The next packet starts it all again.
                handshake = nil
                waiting = []
                answerAt = nil
                if eraseAt == nil { eraseAt = now + 3 * Self.rejectAfter }
            } else { startHandshake(at: now, isRetry: true) }
        }
        if isDue(&answerAt) {
            sendSignOfLife(at: now)
            if needsAnotherAnswer { needsAnotherAnswer = false; answerAt = now + Self.answerWithin }
        }
        if isDue(&silenceAt) { startHandshake(at: now) }
        if isDue(&steadyAt) { sendSignOfLife(at: now) }
        if isDue(&eraseAt) { (current, previous, next, handshake) = (nil, nil, nil, nil) }
    }
}

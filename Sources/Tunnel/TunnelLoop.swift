import Darwin
import Foundation

/// Moves packets between this Mac and the VPN server. One thread does everything, one thing after the other,
/// which rules out a whole family of mistakes and is still much faster than a home connection.
public final class TunnelLoop: @unchecked Sendable {
    public struct Status: Equatable, Sendable {
        public var isAnswering = false              // the server has answered, and not too long ago
        public var isRefused = false                // something answered that there is no VPN at this address
        public var secondsWithoutAnswer = 0.0
        public var bytesIn: Int64 = 0, bytesOut: Int64 = 0
        public init() {}
    }

    private let server: Address, port: UInt16
    private var peer: Peer!
    private var socket: Int32 = -1, device: Int32 = -1
    private let wakeUp: (read: Int32, write: Int32)
    private let finished = DispatchSemaphore(value: 0)

    // Shared with other threads, so only touched while holding the lock.
    private let lock = NSLock()
    private var newInterface: UInt32??                 // the network to use from now on
    private var newDevice: Int32?
    private var isStopping = false, isRunning = false
    private var known = Status()

    /// `server` is the address that `config.host` stands for.
    public init(_ config: TunnelConfig, server: Address) throws {
        (self.server, port) = (server, config.port)
        var ends: [Int32] = [-1, -1]
        guard pipe(&ends) == 0 else { throw TunnelConfig.Problem("macOS could not start the VPN.") }
        wakeUp = (ends[0], ends[1])
        for end in ends { Self.neverWait(end) }
        let identity = try Identity(own: config.privateKey, other: config.serverKey, shared: config.sharedKey)
        peer = Peer(identity, addresses: config.addresses.map(\.address), mtu: config.mtu, keepAliveEvery: Double(config.keepAlive),
                    transmit: { [unowned self] in transmit($0) }, deliver: { [unowned self] in deliver($0) })
    }

    deinit { close(wakeUp.read); close(wakeUp.write) }

    /// Starts talking to the server. `interface` is the number of the real network to go through (nil: macOS decides).
    public func start(interface: UInt32?) {
        lock.withLock { newInterface = .some(interface); isRunning = true }
        let thread = Thread { [self] in run(); finished.signal() }
        thread.name = "VPN"
        thread.qualityOfService = .userInteractive
        thread.start()
    }

    /// Ends the thread and closes the device.
    public func stop() {
        let wasRunning = lock.withLock { let was = isRunning; (isStopping, isRunning) = (true, false); return was }
        guard wasRunning else { return }
        wake()
        finished.wait()
    }

    /// The device that carries this Mac's traffic. Before it is set, the loop only talks to the server.
    public func use(device: Int32) { lock.withLock { newDevice = device }; wake() }

    /// The Mac moved to another network, or woke up.
    public func use(interface: UInt32?) { lock.withLock { newInterface = .some(interface) }; wake() }

    public var status: Status { lock.withLock { known } }

    // MARK: The thread

    private func run() {
        var retrySocketAt: Moment?, interface: UInt32?, refused = false
        peer.networkChanged(at: moment())           // nothing is open yet, but this sets the alarms
        while true {
            let (stopping, changed, device) = lock.withLock { () -> (Bool, UInt32??, Int32?) in
                defer { (newInterface, newDevice) = (nil, nil) }
                return (isStopping, newInterface, newDevice)
            }
            if stopping { break }
            if let device { if self.device >= 0 { close(self.device) }; Self.neverWait(device); self.device = device }
            let now = moment()
            if let changed { interface = changed; retrySocketAt = now }
            if let time = retrySocketAt, time <= now {
                openSocket(interface)
                retrySocketAt = socket < 0 ? now + 1 : nil
                if socket >= 0 { peer.networkChanged(at: now) }
            }
            peer.tick(at: moment())
            publish(refused: refused)

            var waits = [pollfd(fd: wakeUp.read, events: Int16(POLLIN), revents: 0), pollfd(fd: socket, events: Int16(POLLIN), revents: 0),
                         pollfd(fd: self.device, events: Int16(POLLIN), revents: 0)]
            let pause = min(max(0, (peer.nextAlarm ?? .infinity) - moment()), 0.5)
            guard poll(&waits, 3, Int32((pause * 1000).rounded(.up))) > 0 else { continue }

            if waits[0].revents != 0 { var rest = [UInt8](repeating: 0, count: 64); while read(wakeUp.read, &rest, rest.count) > 0 {} }
            if waits[1].revents != 0 {
                switch readSocket() {
                case .some(true): refused = false
                case .some(false): refused = true
                case nil: break
                }
            }
            if waits[2].revents != 0, !readDevice() {
                close(self.device)
                self.device = -1            // the device is gone; whoever opened it will notice too
            }
        }
        if socket >= 0 { close(socket) }
        if device >= 0 { close(device) }
        (socket, device) = (-1, -1)
        lock.withLock { known = Status() }
    }

    private func publish(refused: Bool) {
        let trying = peer.tryingSince.map { moment() - $0 } ?? 0
        lock.withLock {
            known.isAnswering = peer.lastHandshake != nil && trying < 12
            known.secondsWithoutAnswer = trying
            known.isRefused = refused && trying > 0
            (known.bytesIn, known.bytesOut) = (peer.bytesIn, peer.bytesOut)
        }
    }

    private func wake() { var one: UInt8 = 1; _ = write(wakeUp.write, &one, 1) }

    private static func neverWait(_ file: Int32) { _ = fcntl(file, F_SETFL, fcntl(file, F_GETFL) | O_NONBLOCK) }

    // MARK: The server's side

    private func openSocket(_ interface: UInt32?) {
        if socket >= 0 { close(socket); socket = -1 }
        let new = Darwin.socket(server.isIPv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0)
        guard new >= 0 else { return }
        func set(_ level: Int32, _ option: Int32, _ value: Int32) { var value = value; setsockopt(new, level, option, &value, socklen_t(MemoryLayout<Int32>.size)) }
        set(SOL_SOCKET, SO_RCVBUF, 4 << 20)
        set(SOL_SOCKET, SO_SNDBUF, 4 << 20)
        // Goes straight to the real network. Otherwise the VPN would be sent through itself.
        if let interface { set(server.isIPv6 ? IPPROTO_IPV6 : IPPROTO_IP, server.isIPv6 ? IPV6_BOUND_IF : IP_BOUND_IF, Int32(bitPattern: interface)) }
        Self.neverWait(new)
        // "Connected" means that macOS drops everything that does not come from the server's address.
        guard server.withSocketAddress(port: port, { connect(new, $0, $1) }) == 0 else { close(new); return }
        socket = new
    }

    private func transmit(_ message: Data) {
        guard socket >= 0 else { return }
        // If the network cannot take it, it is lost, as on any network. The programs above send it again.
        _ = message.withUnsafeBytes { Darwin.send(socket, $0.baseAddress, $0.count, 0) }
    }

    private var buffer = [UInt8](repeating: 0, count: 65_536)

    /// true: something arrived, false: the other computer refused, nil: nothing.
    private func readSocket() -> Bool? {
        var result: Bool?
        for _ in 0..<64 {
            let count = recv(socket, &buffer, buffer.count, 0)
            if count >= 0 { result = true; peer.receive(Data(buffer[0..<count]), at: moment()); continue }
            if errno == ECONNREFUSED { result = false; continue }
            break
        }
        return result
    }

    // MARK: This Mac's side. In front of each packet, macOS puts four bytes that say which kind it is.

    private func deliver(_ packet: Data) {
        guard device >= 0 else { return }
        var framed = Data([0, 0, 0, UInt8(packet.first! >> 4 == 6 ? AF_INET6 : AF_INET)])
        framed.append(packet)
        _ = framed.withUnsafeBytes { write(device, $0.baseAddress, $0.count) }
    }

    private func readDevice() -> Bool {
        for _ in 0..<64 {
            let count = read(device, &buffer, buffer.count)
            if count > 4 { peer.send(Data(buffer[4..<count]), at: moment()); continue }
            if count < 0 { return errno == EAGAIN || errno == EINTR || errno == ENOBUFS }
            return count != 0
        }
        return true
    }
}

extension Address {
    /// Hands over the address in the form that macOS's network functions want.
    func withSocketAddress<Result>(port: UInt16, _ body: (UnsafePointer<sockaddr>, socklen_t) -> Result) -> Result {
        func pass<T>(_ value: T) -> Result {
            withUnsafePointer(to: value) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<T>.size)) } }
        }
        if isIPv6 {
            var address = sockaddr_in6()
            address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            address.sin6_family = sa_family_t(AF_INET6)
            address.sin6_port = port.bigEndian
            withUnsafeMutableBytes(of: &address.sin6_addr) { $0.copyBytes(from: bytes) }
            return pass(address)
        }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        withUnsafeMutableBytes(of: &address.sin_addr) { $0.copyBytes(from: bytes) }
        return pass(address)
    }
}

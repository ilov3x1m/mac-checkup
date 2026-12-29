import Darwin
import Foundation

/// The program that asks for the password and then runs the helper. The tests use a pretend one.
public protocol HelperProcess: AnyObject {
    var isRunning: Bool { get }
    /// What went wrong, if it ended by itself. nil if the person pressed Cancel.
    var problem: String? { get }
    func cancel()
}

/// Switches the VPN on and off, step by step, on a thread of its own.
public final class VPN: @unchecked Sendable {
    public enum State: Equatable, Sendable {
        case off
        case failed(String)
        case lookingForServer
        case waitingForPassword
        case on(device: String)
        case stopping

        public var isBusy: Bool { switch self { case .off, .failed: return false; default: return true } }
        public var isOn: Bool { if case .on = self { return true } else { return false } }
    }

    private let config: TunnelConfig, blocksLeaks: Bool
    private let helperUser: uid_t, patience: Double
    private let startHelper: (String) -> HelperProcess?
    private let onChange: @Sendable (State) -> Void

    private let lock = NSLock()
    private var loop: TunnelLoop?
    private var wantsToStop = false
    private let ended = DispatchGroup()

    /// `startHelper` receives the place where the app waits for the helper. `onChange` is called from a background thread.
    public init(_ config: TunnelConfig, blocksLeaks: Bool, helperUser: uid_t = 0, patience: Double = 11,
                startHelper: @escaping (String) -> HelperProcess?, onChange: @escaping @Sendable (State) -> Void) {
        (self.config, self.blocksLeaks, self.helperUser, self.patience) = (config, blocksLeaks, helperUser, patience)
        (self.startHelper, self.onChange) = (startHelper, onChange)
    }

    public var status: TunnelLoop.Status { lock.withLock { loop }?.status ?? .init() }

    public func start() {
        ended.enter()
        let thread = Thread { [self] in
            let result = run()
            lock.withLock { loop }?.stop()
            lock.withLock { loop = nil }
            onChange(result.map(State.failed) ?? .off)
            ended.leave()
        }
        thread.name = "VPN control"
        thread.start()
    }

    public func stop() { lock.withLock { wantsToStop = true } }

    /// Waits until the normal connection is back.
    public func waitUntilOff(seconds: Double) { _ = ended.wait(timeout: .now() + seconds) }

    /// Only for tests: the second way to direct traffic, which is normally used if macOS does not accept the first.
    var usesPlanB = false

    private var isStopping: Bool { lock.withLock { wantsToStop } }

    /// Returns when the VPN is off again: nil if that was wanted, otherwise the reason.
    private func run() -> String? {
        onChange(.lookingForServer)
        if let main = RealNetwork.main, RealNetwork.isTunnel(main) { return "Another VPN is already on. Switch it off first." }
        guard let server = RealNetwork.lookUp(config.host) else { return "The address “\(config.host)” was not found. Is this Mac online?" }
        let isThisMac = server.bytes.first == 127
        var network = RealNetwork.current(isIPv6: server.isIPv6)
        guard isThisMac || network != nil else { return "This Mac is not connected to a network." }

        // First make sure that the server answers. That needs no password and changes nothing.
        guard let loop = try? TunnelLoop(config, server: server) else { return "The keys in these settings do not work." }
        lock.withLock { self.loop = loop }
        loop.start(interface: isThisMac ? nil : network?.number)
        let deadline = moment() + patience
        while !loop.status.isAnswering {
            if isStopping { return nil }
            if moment() > deadline { return Self.whyNoAnswer(isRefused: loop.status.isRefused, port: config.port) }
            usleep(50_000)
        }

        onChange(.waitingForPassword)
        let place = NSTemporaryDirectory() + "mac-checkup-\(UInt32.random(in: 0 ... .max)).sock"
        guard let waiting = HelperLine.listen(at: place) else { return "macOS could not start the VPN." }
        let helper = startHelper(place)
        let line = HelperLine.accept(waiting, from: helperUser, while: { helper?.isRunning == true && !self.isStopping })
        close(waiting)
        unlink(place)
        guard let helper, let line else {
            helper?.cancel()
            return isStopping ? nil : helper?.problem
        }

        var request = TunnelRequest(config, server: server, blocksLeaks: blocksLeaks)
        request.usesPlanB = usesPlanB
        line.send(request)
        guard let reply = line.receive(TunnelReply.self, within: 30) else {
            end(line, helper)
            return "The VPN could not be started. Your normal connection is still in use."
        }
        guard let device = reply.message.device, reply.device >= 0 else {
            if reply.device >= 0 { close(reply.device) }
            end(line, helper)
            return reply.message.problem ?? "The VPN could not be started. Your normal connection is still in use."
        }
        loop.use(device: reply.device)
        onChange(.on(device: device))

        var hungUp = false
        while !isStopping, !hungUp {
            hungUp = line.isOver(within: 0.5)
            // Follow the Mac to another Wi-Fi.
            let now = RealNetwork.current(isIPv6: server.isIPv6)
            if !isThisMac, let now, now != network { network = now; loop.use(interface: now.number) }
        }
        if !hungUp { onChange(.stopping) }
        end(line, helper)
        return hungUp ? "The VPN stopped by itself. This Mac uses its normal connection again, without protection." : nil
    }

    /// Hangs up and waits until the helper has put everything back.
    private func end(_ line: HelperLine, _ helper: HelperProcess) {
        shutdown(line.socket, SHUT_RDWR)
        let deadline = moment() + 15
        while helper.isRunning, moment() < deadline { usleep(50_000) }
    }

    static func whyNoAnswer(isRefused: Bool, port: UInt16) -> String {
        isRefused ? "Something answers at this address, but no VPN is running there on port \(port). A new server needs about three minutes to set itself up."
            : "The server does not answer. Check its address, and whether its provider lets UDP port \(port) through. A new server needs about three minutes to set itself up. Some school and work networks do not allow VPNs."
    }
}

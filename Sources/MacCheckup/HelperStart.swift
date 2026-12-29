import Foundation
import Tunnel

/// Starts the helper through macOS's own password window. Mac Checkup never sees the password.
///
/// AppleScript is the only tool of macOS that can do this without a paid developer account. It would freeze
/// our window for as long as the VPN is on, so a second copy of this program does it.
final class PasswordWindow: HelperProcess {
    private let process = Process(), output = Pipe()

    /// The options are for the second copy, see main.swift.
    init(_ options: [String]) {
        process.executableURL = Bundle.main.executableURL
        process.arguments = options
        process.standardOutput = output
        process.standardInput = FileHandle.nullDevice
        try? process.run()
    }

    var isRunning: Bool { process.isRunning }
    func cancel() { process.terminate() }

    var problem: String? {
        guard !process.isRunning, process.terminationStatus != Self.cancelled else { return nil }
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        return "macOS did not start the VPN" + (text.isEmpty ? "." : ": \(text)")
    }

    // MARK: In the second copy

    private static let cancelled: Int32 = 2

    /// Runs the helper with administrator rights and waits until it ends.
    static func show(_ options: [String]) -> Never {
        var error: NSDictionary?
        NSAppleScript(source: script([Self.helper] + options))?.executeAndReturnError(&error)
        guard let error else { exit(0) }
        if error[NSAppleScript.errorNumber] as? Int == -128 { exit(cancelled) }     // the person pressed Cancel
        print(error[NSAppleScript.errorMessage] as? String ?? "")
        exit(1)
    }

    static var helper: String { (Bundle.main.executableURL ?? URL(fileURLWithPath: CommandLine.arguments[0])).deletingLastPathComponent().appendingPathComponent("TunnelHelper").path }

    static func script(_ command: [String]) -> String {
        // Two languages, two ways to say "this is only text": first for the shell, then for AppleScript.
        let shell = command.map { "'" + $0.replacingOccurrences(of: "'", with: "'\\''") + "'" }.joined(separator: " ")
        let text = shell.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        return "do shell script \"\(text)\" with prompt \"The VPN changes where this Mac's internet traffic goes.\" with administrator privileges"
    }
}

/// The VPN without a window: "Mac Checkup --vpn FILE". Here the Terminal asks for the password.
enum TerminalVPN {
    private final class Sudo: HelperProcess {
        private let process = Process()
        let problem: String? = "The password was not accepted."
        var isRunning: Bool { process.isRunning }
        func cancel() { process.terminate() }
        init(place: String) {
            process.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            process.arguments = [PasswordWindow.helper, place, "\(getuid())"]
            try? process.run()
        }
    }

    static func run(file: String) -> Never {
        setvbuf(stdout, nil, _IOLBF, 0)
        let config: TunnelConfig
        do {
            let (settings, notes) = try TunnelConfig.read(String(contentsOfFile: file, encoding: .utf8))
            notes.forEach { print("Note: \($0)") }
            config = settings
        } catch { print(error.localizedDescription); exit(1) }

        let vpn = VPN(config, blocksLeaks: true, startHelper: { Sudo(place: $0) }, onChange: { state in
            switch state {
            case .lookingForServer: print("Looking for the server…")
            case .waitingForPassword: print("The server answers.")
            case .stopping: print("Switching off…")
            case .off: print("The VPN is off."); exit(0)
            case .failed(let why): print(why); exit(1)
            case .on(let device):
                let proof = VPNProof.collect(device: device, dns: config.dns)
                for (isTrue, text) in [(proof.isUsed, "All traffic goes through the VPN"), (proof.namesWork, "Websites can be found"), (proof.namesStayInside, "Nobody outside sees which sites you look up"),
                                       (proof.isTight, "Nothing gets around the VPN")] { print(isTrue ? "  yes  " : "  NO   ", text) }
                print("The VPN is on. Press Control-C to switch it off.")
            }
        })
        let signals = [SIGINT, SIGTERM, SIGHUP].map { number in
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: .global())
            source.setEventHandler { vpn.stop() }
            source.resume()
            return source
        }
        vpn.start()
        withExtendedLifetime(signals) { dispatchMain() }
    }
}

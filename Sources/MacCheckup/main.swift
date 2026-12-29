import CheckupCore
import Foundation

/// Prints each step of a sweep once.
final class StepPrinter: @unchecked Sendable {
    private let lock = NSLock()
    private var last = ""
    func show(_ progress: Sweep.Progress) {
        lock.withLock {
            if progress.step != last { print("\(Int(progress.fraction * 100))%  \(progress.step)") }
            last = progress.step
        }
    }
}

// Without arguments the window opens. The options are for the Terminal and for testing.
let arguments = Array(CommandLine.arguments.dropFirst())
switch arguments.first {
case "--report":
    let drives = ExtraDrive.connected()
    var findings = HealthChecks.run(added: ExtraDrive.current(ExtraDrive.saved(in: .standard), found: drives), found: drives) + SecurityChecks.run() + ConnectionChecks.run()
    if arguments.contains("--sweep") { findings += Sweep().run { _ in } ?? [] }
    print(Report.text(findings))
case "--sweep":
    let steps = StepPrinter()
    print(Report.text(Sweep().run(everything: arguments.contains("--everything"), onProgress: steps.show) ?? []))
case "--check" where arguments.count > 1:
    let paths = arguments.dropFirst().map { URL(fileURLWithPath: $0).path }
    print(Report.text([Sweep().check(chosen: paths)].compactMap { $0 }))
case "--second-opinion" where arguments.count == 2:
    print(Report.text([SecondOpinion.about(URL(fileURLWithPath: arguments[1]).path)]))
case "--cooling-test":
    print("Working the processor hard for \(Model.coolingSeconds) seconds…")
    let samples = CoolingTest().run(seconds: Model.coolingSeconds) { sample in
        if sample.second % 5 == 0 { print("  \(sample.second) s: \(sample.celsius.map { "\(Int($0)) °C" } ?? "no sensor"), speed \(Int(sample.speed))") }
    }
    print(Report.text([CoolingTest.judge(samples, hasFan: HealthChecks.hasFan)]))
case "--matches" where arguments.count == 2:
    for (file, rules) in Sweep().matches(inFolder: arguments[1]) { print(([file] + rules).joined(separator: "\t")) }
    print("\(VirusRules.apple.reduce(0) { $0 + $1.count }) rules used, \(VirusRules.apple.reduce(0) { $0 + $1.skipped.count }) not understood")
case "--vpn" where arguments.count == 2:
    TerminalVPN.run(file: arguments[1])
case "--start-helper" where arguments.count == 2:       // used by the app itself, see HelperStart.swift
    PasswordWindow.show([arguments[1], "\(getuid())"])
case "--clean-up-vpn":
    PasswordWindow.show(["--clean-up"])
case "--pictures" where arguments.count == 2:
    MainActor.assumeIsolated { Pictures.save(to: arguments[1]) }
case "--icon" where arguments.count == 2:                // used by scripts/build_app.sh
    try MainActor.assumeIsolated { try Pictures.saveIcon(to: arguments[1]) }
case "--help":
    print("""
    Mac Checkup
      (no option)          open the window
      --report             print the health, security and connection checks
      --report --sweep     the same, and run the virus sweep
      --sweep              run only the virus sweep
      --sweep --everything look at every file that can run, not only at the usual places
      --check FILE…        check files, folders or apps
      --second-opinion FILE   ask Team Cymru's public list. Sends the file's fingerprint, not the file
      --cooling-test       run the cooling test
      --vpn FILE           switch on the VPN from a WireGuard file, until you press Control-C
      --matches FOLDER     list the virus rules that match each file in a folder
      --pictures FOLDER    save pictures of the window with made-up results
    """)
default:
    MacCheckupApp.main()
}

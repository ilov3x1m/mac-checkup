import Darwin
import Foundation

/// A program that macOS starts by itself. Viruses need this to survive a restart,
/// which makes the list one of the best places to look for them.
public struct StartupItem: Equatable, Sendable {
    public var label: String
    public var file: String            // the settings file that starts it
    public var program: String         // what is really started
    public var command: String         // the full command line
    public var signer: Signer
    public var slipsCodeIn = false     // makes another program load extra code

    public init(label: String, file: String, program: String, command: String, signer: Signer, slipsCodeIn: Bool = false) {
        self.label = label
        self.file = file
        self.program = program
        self.command = command
        self.signer = signer
        self.slipsCodeIn = slipsCodeIn
    }

    static let folders = ["/Library/LaunchAgents", "/Library/LaunchDaemons", NSHomeDirectory() + "/Library/LaunchAgents"]

    public static func read() -> [StartupItem] {
        folders.flatMap { folder in
            ((try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []).sorted().filter { $0.hasSuffix(".plist") }.compactMap { name in
                let file = folder + "/" + name
                guard let settings = NSDictionary(contentsOfFile: file) as? [String: Any] else { return nil }
                return parse(settings, file: file)
            }
        }
    }

    static func parse(_ settings: [String: Any], file: String, signer: (String) -> Signer = Signer.of) -> StartupItem? {
        let arguments = settings["ProgramArguments"] as? [String] ?? []
        guard let started = settings["Program"] as? String ?? arguments.first else { return nil }
        let command = ([started] + arguments.dropFirst()).joined(separator: " ")
        let program = realProgram(started, Array(arguments.dropFirst()))
        let environment = settings["EnvironmentVariables"] as? [String: Any] ?? [:]
        return StartupItem(label: (settings["Label"] as? String)?.visible ?? file.fileName, file: file,
                           program: program, command: command, signer: signer(program), slipsCodeIn: environment.keys.contains { $0.hasPrefix("DYLD_") })
    }

    /// `/bin/sh /tmp/x.sh` is signed by Apple, but what matters is x.sh.
    static func realProgram(_ started: String, _ arguments: [String], exists: (String) -> Bool = FileManager.default.fileExists) -> String {
        guard isHelper(started) else { return started }
        guard let target = arguments.first(where: { $0.hasPrefix("/") && !isHelper($0) }) else { return started }
        // `sh -c "/tmp/x.sh --quiet"` puts the options in the same argument.
        if !exists(target), let first = target.split(separator: " ").first { return String(first) }
        return target
    }

    /// Programs whose only job is to run something else.
    static func isHelper(_ path: String) -> Bool {
        let name = (path as NSString).lastPathComponent
        return ["sh", "bash", "zsh", "dash", "env", "osascript", "perl", "ruby", "node", "open", "curl"].contains(name) || name.hasPrefix("python")
    }

    /// Reasons to distrust this item. Empty means nothing stands out.
    public var concerns: [String] {
        var reasons: [String] = []
        switch signer {
        case .revoked: reasons.append("Apple has blocked its maker")
        case .damaged: reasons.append("the program was changed after it was signed")
        case .unknownMaker: reasons.append("it has no known maker")
        default: break
        }
        if slipsCodeIn { reasons.append("it slips extra code into another program") }
        if StartupItem.isHelper(program) { reasons.append("it runs a typed-in command instead of a program") }
        if label.hasPrefix("com.apple."), signer != .apple, signer != .missing { reasons.append("it calls itself Apple, but is not") }
        if signer != .missing, StartupItem.isOddPlace(program), signer == .unknownMaker { reasons.append("it runs from an unusual place") }
        reasons += VirusRules.tricks.matches(in: Script.commands(in: Data(command.utf8))).compactMap { VirusRules.tricks.note("why", of: $0)?.lowercasedFirst }
        return reasons
    }

    /// Temporary, shared, hidden and download folders are where unwanted programs like to live.
    static func isOddPlace(_ path: String) -> Bool {
        ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/"].contains { path.hasPrefix($0) }
            || path.contains("/Downloads/") || path.split(separator: "/").contains { $0.hasPrefix(".") }
    }
}

/// Where programs live.
enum Programs {
    static func path(of process: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        return proc_pidpath(process, &buffer, UInt32(buffer.count)) > 0 ? String(cString: buffer) : nil
    }

    /// Apple seals these folders, so nothing else can hide there. /usr/local is the exception: any app may write to it.
    static func isPartOfMacOS(_ path: String) -> Bool {
        ["/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/"].contains { path.hasPrefix($0) }
            && !["/usr/local/", "/System/Volumes/"].contains { path.hasPrefix($0) } && !path.contains("/../")
    }
}

extension String {
    var lowercasedFirst: String { prefix(1).lowercased() + dropFirst() }
    /// "/Users/me/Downloads/x" becomes "~/Downloads/x", which is shorter and keeps your name out of reports.
    var shortPath: String { (hasPrefix(NSHomeDirectory()) ? "~" + dropFirst(NSHomeDirectory().count) : self).visible }
    var fileName: String { (self as NSString).lastPathComponent.visible }
    /// "/tmp/x" is only another name for "/private/tmp/x".
    var realPath: String {
        guard let real = realpath(self, nil) else { return self }
        defer { free(real) }
        return String(cString: real)
    }

    /// The name of a file may contain line breaks and letters that turn the text around. Somebody could use them to write
    /// "nothing found" into our results.
    public var visible: String {
        func isHarmless(_ letter: Unicode.Scalar) -> Bool {
            ![.control, .lineSeparator, .paragraphSeparator].contains(letter.properties.generalCategory) && !(0x202A...0x202E).contains(letter.value) && !(0x2066...0x2069).contains(letter.value)
        }
        return unicodeScalars.allSatisfy(isHarmless) ? self : String(String.UnicodeScalarView(unicodeScalars.map { isHarmless($0) ? $0 : "\u{FFFD}" }))
    }
}

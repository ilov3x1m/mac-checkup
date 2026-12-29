import CoreGraphics
import Darwin
import Foundation

/// A script that is running right now.
///
/// The password thieves that are most common on Macs today often save no program at all. They let macOS's own "osascript"
/// show a box that looks like a question from macOS. As long as the box is open, one can read what it was told to do.
struct RunningScript: Hashable, Sendable {
    let process: pid_t
    let reader: String              // the program that reads the script: "/usr/bin/osascript"
    let words: [String]             // what it was started with

    private static let shells: Set = ["osascript", "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh"]
    private static let readers = shells.union(["python", "perl", "ruby", "node", "php"])

    static func all() -> [RunningScript] {
        Programs.running().filter { readers.contains(name(of: $0.path)) }.compactMap { program in
            startWords(of: program.id).map { RunningScript(process: program.id, reader: program.path, words: $0) }
        }
    }

    /// "/usr/bin/python3.14" becomes "python".
    private static func name(of path: String) -> String {
        (path as NSString).lastPathComponent.lowercased().trimmingCharacters(in: .decimalDigits.union(["."]))
    }

    // MARK: What does it do?

    /// The script is one of the words, or one of the words is the name of its file, or the file is its input: "sh < file".
    var content: Data { Data(words.dropFirst().joined(separator: "\n").utf8) + (file.flatMap(FileMemory.contents).map { [10] + $0 } ?? Data()) }
    var file: String? {
        for word in words.dropFirst() {
            if announcesText(word) { return nil }
            if word.hasPrefix("-") { continue }
            let path = word.hasPrefix("/") ? word : (Self.folder(of: process) ?? "") + "/" + word
            if Self.isScript(path) { return path }
        }
        // Python and others often get data this way, not a script.
        guard Self.shells.contains(Self.name(of: reader)) || words.dropFirst().allSatisfy({ $0 == "-" }) else { return nil }
        return Self.input(of: process).flatMap { Self.isScript($0) ? $0 : nil }
    }

    private static func isScript(_ path: String) -> Bool {
        var info = stat()
        return stat(path, &info) == 0 && info.st_mode & S_IFMT == S_IFREG && info.st_size < 16 << 20 && Sweep.isHere(path)
    }

    /// After "-c" or "-e", the next word is the script itself.
    private func announcesText(_ word: String) -> Bool {
        let sign: Character = ["osascript", "perl", "ruby", "node"].contains(Self.name(of: reader)) ? "e" : Self.name(of: reader) == "php" ? "r" : "c"
        return word.hasPrefix("-") && !word.hasPrefix("--") && word.contains(sign)
    }

    /// It reads its commands from another program, so nobody can see them.
    var hidesItsText: Bool { Self.name(of: reader) == "osascript" && file == nil && !words.contains(where: announcesText) }

    /// Is one of its boxes on the screen? Scripts can also ask "System Events" to show it.
    var showsBox: Bool {
        let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] ?? []
        return windows.contains { $0[kCGWindowOwnerPID as String] as? pid_t == process || $0[kCGWindowOwnerName as String] as? String == "System Events" }
    }

    /// The app behind it, for example "Terminal"
    var starter: String {
        var program = process
        for _ in 0..<30 {
            guard let parent = Self.parent(of: program), parent > 1 else { return Hit.background }
            program = parent
            guard let path = Programs.path(of: program), !Self.readers.contains(Self.name(of: path)), path != "/usr/bin/login" else { continue }
            return ((Sweep.app(around: path) ?? path) as NSString).lastPathComponent.replacingOccurrences(of: ".app", with: "")
        }
        return Hit.background
    }

    // MARK: Ending it

    /// Ends the script, everything it has started, and the scripts that started it, because they would only start it again.
    /// A Terminal window in which somebody types stays open.
    static func stop(_ process: pid_t) {
        let all = Programs.running().map(\.id)
        let parents = Dictionary(all.map { ($0, parent(of: $0) ?? 0) }, uniquingKeysWith: { first, _ in first })
        var top = process
        for _ in 0..<30 {
            guard let parent = parents[top], parent > 1, let path = Programs.path(of: parent), shells.contains(name(of: path)), !isTypedInto(parent) else { break }
            top = parent
        }
        var family: Set = [top], size = 0
        while family.count > size {
            size = family.count
            family.formUnion(all.filter { family.contains(parents[$0] ?? 0) })
        }
        for member in family where member != getpid() { kill(member, SIGKILL) }
    }

    /// A shell in a Terminal window that waits for commands. A shell that got its commands from "curl … | sh" is none.
    static func isTypedInto(_ process: pid_t) -> Bool {
        guard let words = startWords(of: process) else { return true }          // belongs to somebody else
        let shell = RunningScript(process: process, reader: words.first ?? "", words: words)
        var rest = words.dropFirst()
        while let word = rest.popFirst() {
            guard word.hasPrefix("-") || word.hasPrefix("+"), !shell.announcesText(word) else { return false }
            if ["-o", "+o", "-O", "+O", "--rcfile", "--init-file"].contains(word) { rest = rest.dropFirst() }
        }
        return input(of: process)?.hasPrefix("/dev/tty") ?? false
    }

    // MARK: Asking macOS

    /// nil for programs of other people and of macOS itself.
    static func startWords(of process: pid_t) -> [String]? {
        var request = [CTL_KERN, KERN_PROCARGS2, process], size = 0
        guard sysctl(&request, 3, nil, &size, nil, 0) == 0 else { return nil }
        size += 4096
        var memory = [UInt8](repeating: 0, count: size)
        guard sysctl(&request, 3, &memory, &size, nil, 0) == 0, size > 4 else { return nil }
        // First the number of words, then the place of the program and some zeros, then the words. Settings follow, which are private.
        let count = memory.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }
        var rest = memory[4..<size].drop { $0 != 0 }.drop { $0 == 0 }, words: [String] = []
        while words.count < count, let end = rest.firstIndex(of: 0) {
            words.append(String(decoding: rest[..<end], as: UTF8.self))
            rest = rest[(end + 1)...]
        }
        return words
    }

    /// The program that started it
    static func parent(of process: pid_t) -> pid_t? {
        var info = proc_bsdshortinfo()
        return proc_pidinfo(process, PROC_PIDT_SHORTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdshortinfo>.size)) > 0 ? pid_t(info.pbsi_ppid) : nil
    }

    private static func folder(of process: pid_t) -> String? {
        var info = proc_vnodepathinfo()
        guard proc_pidinfo(process, PROC_PIDVNODEPATHINFO, 0, &info, Int32(MemoryLayout<proc_vnodepathinfo>.size)) > 0 else { return nil }
        return withUnsafeBytes(of: &info.pvi_cdir.vip_path) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }

    /// Where it reads from: "/dev/ttys001" for a Terminal window, nil for the output of another program
    private static func input(of process: pid_t) -> String? {
        var info = vnode_fdinfowithpath()
        guard proc_pidfdinfo(process, 0, PROC_PIDFDVNODEPATHINFO, &info, Int32(MemoryLayout<vnode_fdinfowithpath>.size)) > 0 else { return nil }
        return withUnsafeBytes(of: &info.pvip.vip_path) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }
}

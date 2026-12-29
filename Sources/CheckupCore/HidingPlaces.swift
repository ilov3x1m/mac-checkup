import Foundation

/// Places where a virus can hide to start again or to stay unnoticed, besides the startup items.
/// All of them were used by real viruses for the Mac.
struct HidingPlaces {
    struct Result {
        var hits: [Hit] = []
        var looked: [Detail] = []       // what was looked at
        var programs: [String] = []     // to be compared with the known viruses as well
    }

    var home = NSHomeDirectory()
    var root = ""                       // the tests use folders of their own
    var temporary = NSTemporaryDirectory()
    var timetable: () -> String? = { Shell.run("/usr/bin/crontab", ["-l"]) }
    var signer: (String) -> Signer = Signer.of

    func look() -> Result {
        var result = Result()
        lookAtTerminalFiles(&result)
        lookAtTimetable(&result)
        lookAtSignInCommands(&result)
        lookForHiddenPrograms(&result)
        lookAtAdministratorTools(&result)
        lookAtAddOns(&result)
        lookInSharedFolders(&result)
        return result
    }

    private func list(_ folder: String) -> [String] { ((try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []).sorted() }

    /// These files run each time a Terminal window opens.
    private func lookAtTerminalFiles(_ result: inout Result) {
        let files = [".zshenv", ".zprofile", ".zshrc", ".zlogin", ".bash_profile", ".bash_login", ".bashrc", ".profile", ".config/fish/config.fish"].map { home + "/" + $0 }
            + ["zshenv", "zprofile", "zshrc", "zlogin", "profile", "bashrc"].map { root + "/etc/" + $0 }
        var count = 0
        for file in files {
            guard let text = FileMemory.contents(of: file), !text.isEmpty else { continue }
            count += 1
            result.hits += concerns(text).map { Hit(file, "Runs with every Terminal window: \($0)", isVirus: false) }
        }
        result.looked.append(Detail("Files that run with the Terminal", count == 0 ? "none" : "\(count)"))
    }

    /// "cron" starts commands at fixed times. Hardly any honest Mac program uses it any more.
    private func lookAtTimetable(_ result: inout Result) {
        let lines = (timetable() ?? "").split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") && $0.contains(" ") && !$0.contains("no crontab for") }
        for line in lines {
            result.hits += concerns(Data(line.utf8)).map { Hit("crontab", "Runs at fixed times: \($0)", isVirus: false) }
        }
        result.looked.append(Detail("Commands at fixed times", lines.isEmpty ? "none" : lines.prefix(5).joined(separator: "\n")))
    }

    /// An old way to run something at each sign-in. macOS still obeys it, but shows it nowhere.
    private func lookAtSignInCommands(_ result: inout Result) {
        var count = 0
        for file in [home, root].map({ $0 + "/Library/Preferences/com.apple.loginwindow.plist" }) {
            guard let settings = NSDictionary(contentsOfFile: file) else { continue }
            for key in ["LoginHook", "LogoutHook"] {
                guard let command = settings[key] as? String, !command.isEmpty else { continue }
                count += 1
                result.hits.append(Hit(command, "Runs hidden at each sign-in or sign-out", isVirus: false))
                result.programs.append(command)
            }
        }
        result.looked.append(Detail("Hidden sign-in commands", count == 0 ? "none" : "\(count)"))
    }

    /// Files whose name begins with a dot are invisible in Finder. Settings are often stored like that, programs are not.
    private func lookForHiddenPrograms(_ result: inout Result) {
        var found: [String] = []
        for name in list(home) where name.hasPrefix(".") && isProgram(home + "/" + name) { found.append(home + "/" + name) }
        for folder in [home + "/Library", home + "/Library/Application Support", root + "/Library/Application Support", root + "/Users/Shared"] {
            for name in list(folder) where name.hasPrefix(".") {
                let place = folder + "/" + name
                found += isProgram(place) ? [place] : Sweep.files(in: [place], wholeApps: true, most: 300).files.filter(isProgram)
            }
        }
        for program in found where signer(program) == .unknownMaker || signer(program) == .revoked { result.hits.append(Hit(program, "A hidden program without a known maker", isVirus: false)) }
        result.programs += found
        result.looked.append(Detail("Hidden programs", found.isEmpty ? "none" : "\(found.count)"))
    }

    /// Helpers that run with all rights.
    private func lookAtAdministratorTools(_ result: inout Result) {
        let folder = root + "/Library/PrivilegedHelperTools"
        let tools = list(folder).filter { !$0.hasPrefix(".") }.map { folder + "/" + $0 }
        for tool in tools {
            let maker = signer(tool)
            if [.unknownMaker, .revoked, .damaged].contains(maker) { result.hits.append(Hit(tool, "Runs with administrator rights: \(maker.text.lowercasedFirst)", isVirus: false)) }
        }
        result.programs += tools
        result.looked.append(Detail("Helpers with administrator rights", tools.isEmpty ? "none" : tools.map(\.fileName).joined(separator: "\n")))
    }

    /// macOS or its apps load these by themselves: sign-in helpers, keyboards, sound drivers, screen savers and so on.
    private func lookAtAddOns(_ result: inout Result) {
        let kinds = ["Security/SecurityAgentPlugins", "Audio/Plug-Ins/HAL", "Input Methods", "Screen Savers", "QuickLook", "Spotlight", "ScriptingAdditions", "Internet Plug-Ins", "ColorPickers", "Extensions", "StartupItems"]
        let addOns = [home, root].flatMap { place in kinds.map { place + "/Library/" + $0 } }.flatMap { folder in list(folder).filter { !$0.hasPrefix(".") }.map { folder + "/" + $0 } }
        var found: [String] = []
        for addOn in addOns {
            let program = Sweep.mainProgram(of: addOn) ?? (isProgram(addOn) ? addOn : nil)
            guard let program else { continue }
            found.append(addOn)
            result.programs.append(program)
            let maker = signer(addOn)
            if [.unknownMaker, .revoked, .damaged].contains(maker) { result.hits.append(Hit(addOn, "An add-on that macOS loads by itself: \(maker.text.lowercasedFirst)", isVirus: false)) }
        }
        result.looked.append(Detail("Add-ons that macOS loads", found.isEmpty ? "none" : found.map(\.fileName).joined(separator: "\n")))
    }

    /// Any program may save files here, so this is where viruses unpack themselves. Developers' tools do the same,
    /// so the place alone means nothing.
    private func lookInSharedFolders(_ result: inout Result) {
        let folders = ["/private/tmp", "/private/var/tmp", "/Users/Shared"].map { root + $0 } + [temporary]
        let programs = folders.flatMap { folder in
            list(folder).flatMap { name -> [String] in
                let place = folder + "/" + name
                return isProgram(place) ? [place] : Sweep.files(in: [place], wholeApps: true, most: 2000).files.filter(isProgram)
            }
        }
        result.programs += programs
        result.looked.append(Detail("Programs in temporary and shared folders", programs.isEmpty ? "none" : "\(programs.count), compared with the known viruses"))
    }

    /// Mac programs and scripts, whatever their name is
    private func isProgram(_ path: String) -> Bool {
        var info = stat()
        guard lstat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size > 2, info.st_flags & UInt32(SF_DATALESS) == 0, let file = FileMemory.handle(of: path) else { return false }
        defer { try? file.close() }
        let start = (try? file.read(upToCount: 8192)) ?? Data()
        return start.starts(with: Array("#!".utf8)) || Program.isProgram(start)
    }

    private func concerns(_ text: Data) -> [String] {
        let commands = Script.commands(in: text)
        var reasons = VirusRules.tricks.matches(in: commands).compactMap { VirusRules.tricks.note("why", of: $0)?.lowercasedFirst }
        let lines = String(decoding: commands, as: UTF8.self).split(separator: "\n")
        if lines.contains(where: { $0.contains(#/(^|[\s"'=;&|(])(/private)?/(tmp|var/tmp|Users/Shared)/[^\s"']*/#) }) { reasons.append("uses something in a temporary or shared folder") }
        return reasons
    }
}

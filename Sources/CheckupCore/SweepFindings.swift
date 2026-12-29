import Foundation

/// Turns what a sweep saw into sentences.
extension Sweep {
    static func viruses(_ total: Total, rules: (used: Int, skipped: Int), list: FolderList, cannotRun: Int = 0, leftOut: [String] = []) -> Finding {
        let title = "Known viruses"
        let meaning = "Compares files with the same list of known viruses that macOS itself uses, also inside zip files, installers and disk images. It cannot recognise a brand-new virus."
        guard rules.used > 0 else {
            return Finding("viruses", .sweep, title, .unknown, "Apple's virus list was not found, so nothing was compared.", meaning: meaning)
        }
        func number(_ value: Int) -> String { value.formatted(.number.locale(Locale(identifier: "en_US"))) }
        var details = [Detail("Files checked", number(total.checked))]
        if total.inside > 0 { details.append(Detail("Files inside packed files", number(total.inside))) }
        details.append(Detail("Virus rules used", "\(rules.used)"))
        if rules.skipped > 0 { details.append(Detail("Rules not understood", "\(rules.skipped)")) }
        if cannotRun > 0 { details.append(Detail("Skipped: pictures, films, music", number(cannotRun))) }
        if list.cloudOnly > 0 { details.append(Detail("Skipped: only in iCloud", number(list.cloudOnly))) }
        if list.tooBig > 0 { details.append(Detail("Skipped: larger than 200 MB", number(list.tooBig))) }
        if list.unreadable > 0 { details.append(Detail("Skipped: could not be read", number(list.unreadable))) }
        for gap in total.gaps.prefix(8) { details.append(Detail("Not looked at completely", "\(gap.path.shortPath) (\(gap.why.map(\.rawValue).joined(separator: ", ")))")) }
        if total.gaps.count > 8 { details.append(Detail("", "and \(total.gaps.count - 8) more")) }
        if !list.refused.isEmpty { details.append(Detail("Not allowed to open", list.refused.map(\.shortPath).joined(separator: ", "))) }
        if !leftOut.isEmpty { details.append(Detail("Left out, because macOS guards them", leftOut.map(\.shortPath).joined(separator: ", ") + ". Allow Full Disk Access for Mac Checkup to include them.")) }

        let viruses = total.viruses
        guard let first = viruses.first else {
            if total.checked == 0 {
                let reason = list.cloudOnly > 0 ? "Only in iCloud, so it was not checked." : list.tooBig > 0 ? "Larger than 200 MB, so it was not checked."
                    : list.unreadable > 0 || !list.refused.isEmpty ? "macOS did not allow a look inside." : "There was nothing to check."
                return Finding("viruses", .sweep, title, .unknown, reason, meaning: meaning,
                               advice: list.cloudOnly > 0 ? "Download it in Finder first, then check it again." : nil, details: details)
            }
            let inside = total.inside > 0 ? ", and in \(number(total.inside)) more inside them" : ""
            return Finding("viruses", .sweep, title, .good, "None found in \(list.isCut ? "the first " : "")\(counted(total.checked, "file"))\(inside).", meaning: meaning, details: details)
        }
        let files = Array(Set(viruses.map(\.path))).sorted()
        let answer = viruses.allSatisfy { $0.reason == Hit.blockedMaker } ? "Apple has blocked the maker of \(first.name)." : "\(counted(files.count, "file matches", "files match")) a known virus."
        return Finding("viruses", .sweep, title, .problem, answer, meaning: meaning,
                       advice: "Do not open it. Move it to quarantine, where it can do no harm, then restart. If the virus has already run, change your important passwords from another device.",
                       details: viruses.prefix(40).map { Detail($0.reason, $0.place, file: $0.path) } + (viruses.count > 40 ? [Detail("", "and \(viruses.count - 40) more")] : []) + details,
                       actions: [.quarantine(files, reason: first.reason), .showInFinder(first.path)], files: files)
    }

    /// The answer for a file the user picked. Known viruses matter most, then tricks, then what could not be seen.
    static func chosen(_ viruses: Finding, tricks: [Hit], gaps: [Unpacker.Gap], maker: Signer?, apps: [(name: String, signer: Signer)] = []) -> Finding {
        var (status, answer, advice, actions, files) = (viruses.status, viruses.answer, viruses.advice, viruses.actions, viruses.files)
        let signers = apps.map(\.signer) + [maker].compactMap { $0 }
        if status == .good {
            if signers.contains(.revoked) {
                (status, answer, advice) = (.problem, "Apple has blocked its maker.", "Do not open it. Move it to the Trash.")
            } else if let first = tricks.first {
                (status, answer) = (.warning, "No known virus, but something suspicious: \(first.reason.lowercasedFirst).")
                advice = "Do not run it unless you understand it, especially if a website told you to."
                files = Array(Set(tricks.map(\.path))).sorted()
                actions = [.showInFinder(first.path), .quarantine(files, reason: first.reason)]
            } else if signers.contains(.damaged) {
                (status, answer, advice) = (.warning, "It was changed after it was made.", "Delete it and download it again from its official website.")
            } else if gaps.contains(.locked) {
                (status, answer) = (.unknown, "It is locked with a password, so nobody can check what is inside.")
                advice = "Be careful if the password came in the same message. Viruses are often sent like this, because no scanner can look inside."
            } else if signers.contains(.unknownMaker) {
                (status, answer) = (.info, "No known virus, but nobody knows who made it.")
                advice = "Open it only if you know where it came from. Known developers sign their apps."
            } else if let gap = gaps.sorted().first {
                (status, answer) = (.unknown, "Nothing found, but it could not be checked completely: \(gap.rawValue).")
            }
        }
        let makers = (maker.map { [Detail("Made by", $0.text)] } ?? []) + apps.map { Detail("\($0.name.visible) made by", $0.signer.text) }
        let suspicious = tricks.prefix(20).map { Detail($0.name, $0.reason, file: $0.path) }
        let details = viruses.status == .problem ? viruses.details + suspicious + makers : suspicious + makers + viruses.details
        return Finding("chosen", .sweep, "Your file", status, answer, meaning: viruses.meaning, advice: advice, details: details, actions: actions, files: files)
    }

    static func hiding(_ result: HidingPlaces.Result) -> Finding {
        let title = "Hiding places"
        let meaning = "Viruses like to hide where nobody looks: in files that run with the Terminal, in commands at fixed times, or in files that Finder does not show."
        guard let first = result.hits.first else { return Finding("hiding", .sweep, title, .good, "Nothing hides in the usual places.", meaning: meaning, details: result.looked) }
        return Finding("hiding", .sweep, title, .warning, result.hits.count == 1 ? "\(first.reason) (\(first.place))." : "\(result.hits.count) things worth a look.", meaning: meaning,
                       advice: "If you did not set this up yourself, look up its name before you remove it.",
                       details: result.hits.prefix(20).map { Detail($0.place, $0.reason) } + result.looked, action: first.path.hasPrefix("/") ? .showInFinder(first.path) : nil)
    }

    /// "A, B, C and 4 more"
    static func shortList(_ names: [String]) -> String {
        names.count <= 4 ? names.joined(separator: ", ") : names.prefix(3).joined(separator: ", ") + " and \(names.count - 3) more"
    }

    static func startup(_ items: [StartupItem]) -> Finding {
        let title = "Startup items"
        let meaning = "These programs start by themselves. Many viruses add themselves here to survive a restart, so anything without a known maker deserves a look. Login items inside apps are listed in Settings only."
        let action = Action.openSettings("com.apple.LoginItems-Settings.extension")
        let judged = items.map { (item: $0, concerns: $0.concerns) }
        let suspects = judged.filter { !$0.concerns.isEmpty }
        let left = items.filter { $0.signer == .missing }
        let details = suspects.map { Detail($0.item.label, $0.concerns.joined(separator: "; ") + " (\($0.item.program.shortPath))") }
            + judged.filter { $0.concerns.isEmpty }.map { Detail($0.item.label, $0.item.signer.text) }
        if let worst = suspects.first {
            let blocked = suspects.contains { $0.item.signer == .revoked }
            return Finding("startup", .sweep, title, blocked ? .problem : .warning,
                           suspects.count == 1 ? "\(worst.item.label) needs a look: \(worst.concerns[0])." : "\(suspects.count) of \(items.count) startup items need a look.",
                           meaning: meaning, advice: "If you do not recognise it, switch it off in Login Items and look up its name.",
                           details: details, action: .showInFinder(worst.item.file))
        }
        let leftover = left.isEmpty ? "" : " \(counted(left.count, "is", "are")) left over from apps you removed."
        return Finding("startup", .sweep, title, left.isEmpty ? .good : .info,
                       allKnown(items.count - left.count) + leftover, meaning: meaning, details: details, action: action)
    }

    private static func allKnown(_ number: Int) -> String {
        number == 0 ? "None." : number == 1 ? "The only one comes from a known maker." : "All \(number) come from known makers."
    }

    static func apps(_ apps: [(path: String, signer: Signer)]) -> Finding {
        let title = "Apps"
        let meaning = "Known developers sign their apps, and Apple can block a maker who spreads viruses. An app without a known maker is not always bad: it may be one you or a small developer built."
        func name(_ path: String) -> String { (path.fileName as NSString).deletingPathExtension }
        // macOS refuses to open a changed app that was only downloaded, so that is less urgent than an installed one.
        func isInstalled(_ path: String) -> Bool { !personalFolders.contains { path.hasPrefix($0 + "/") } }
        let blocked = apps.filter { $0.signer == .revoked }, damaged = apps.filter { $0.signer == .damaged && isInstalled($0.path) }
        let unknown = apps.filter { $0.signer == .unknownMaker || $0.signer == .damaged && !isInstalled($0.path) }
        let unchecked = apps.filter { if case .developer(_, false) = $0.signer { return true } else { return false } }
        let interesting = blocked + damaged + unknown + unchecked
        let details = interesting.map { Detail(name($0.path), $0.signer.text + (isInstalled($0.path) ? "" : " (\(($0.path as NSString).deletingLastPathComponent.shortPath))")) }
        if let first = (blocked + damaged).first {
            return Finding("apps", .sweep, title, blocked.isEmpty ? .warning : .problem,
                           blocked.isEmpty ? "\(name(first.path)) was changed after it was made." : "Apple has blocked the maker of \(name(first.path)).", meaning: meaning,
                           advice: "Delete it and download it again from its official website.", details: details, action: .showInFinder(first.path))
        }
        if let first = unknown.first {
            return Finding("apps", .sweep, title, .info,
                           "\(apps.count - unknown.count) of \(apps.count) come from known makers. Unknown: \(shortList(unknown.map { name($0.path) })).",
                           meaning: meaning, advice: "Keep these only if you know where they came from.", details: details, action: .showInFinder(first.path))
        }
        return Finding("apps", .sweep, title, .good, allKnown(apps.count), meaning: meaning, details: details)
    }

    static func running(_ programs: [(path: String, signer: Signer)], scripts: [Hit] = []) -> Finding {
        let title = "Running programs"
        let meaning = "Everything running right now, apart from macOS itself."
        let blocked = programs.filter { $0.signer == .revoked }
        let odd = programs.filter { $0.signer == .damaged || ($0.signer == .unknownMaker && StartupItem.isOddPlace($0.path)) }
        let unknown = programs.filter { $0.signer == .unknownMaker && !StartupItem.isOddPlace($0.path) }
        let details = scripts.map { Detail($0.name, "\($0.reason)" + ($0.origin.map { ". " + $0 } ?? "")) }
            + (blocked + odd + unknown).map { Detail($0.path.fileName, "\($0.signer.text) (\($0.path.shortPath))") }
        if let first = scripts.first {
            let quit = first.startedBy.map { $0 == Hit.background ? "" : "Quit \($0) or " } ?? ""
            return Finding("running", .sweep, title, first.isVirus ? .problem : .warning, "A script that is running now needs a look: \(first.reason.lowercasedFirst).", meaning: meaning,
                           advice: "If a box asks for your password, do not type it. \(quit.isEmpty ? "Restart" : quit + "restart") the Mac.", details: details)
        }
        if let first = (blocked + odd).first {
            let name = first.path.fileName
            return Finding("running", .sweep, title, blocked.isEmpty ? .warning : .problem,
                           blocked.isEmpty ? "\(name) has no known maker and runs from an unusual place." : "\(name) is running, but Apple has blocked its maker.", meaning: meaning,
                           advice: "If you do not recognise it, quit it in Activity Monitor and look up its name.", details: details, action: .showInFinder(first.path))
        }
        return Finding("running", .sweep, title, unknown.isEmpty ? .good : .info,
                       unknown.isEmpty ? allKnown(programs.count) : "\(counted(unknown.count, "program")) of \(programs.count) without a known maker.",
                       meaning: meaning, details: details)
    }

    static func suspicious(_ hits: [Hit], refused: [String]) -> Finding {
        let title = "Suspicious files"
        let meaning = "Looks for tricks that password-stealing programs use, such as fake password boxes and scrambled commands, in scripts and in programs without a known maker. Honest ones sometimes do these things too."
        if !refused.isEmpty, hits.isEmpty {
            let names = refused.map(\.fileName).joined(separator: " and ")
            return Finding("scripts", .sweep, title, .unknown, "macOS did not allow a look inside \(names).", meaning: meaning,
                           advice: "Allow Mac Checkup under Files & Folders, then sweep again.",
                           action: .openSettings("com.apple.settings.PrivacySecurity.extension?Privacy_FilesAndFolders"))
        }
        guard let first = hits.first else {
            return Finding("scripts", .sweep, title, .good, "No script or unknown program does anything suspicious.", meaning: meaning)
        }
        let files = Array(Set(hits.map(\.path))).sorted()
        return Finding("scripts", .sweep, title, .warning, files.count == 1 ? "\(first.name): \(first.reason.lowercasedFirst)." : "\(files.count) files worth a look before you open them.", meaning: meaning,
                       advice: "Do not run a file you do not understand, especially if a website told you to.",
                       details: hits.prefix(40).map { Detail($0.place, $0.reason, file: $0.path) } + (hits.count > 40 ? [Detail("", "and \(hits.count - 40) more")] : []),
                       actions: [.showInFinder(first.path)] + (files.count == 1 ? [.quarantine(files, reason: first.reason)] : []), files: files)
    }
}

import Foundation

/// Judges a command that a website or a message wants you to paste into the Terminal.
///
/// Many thieves come in this way today: a fake robot check or a fake repair asks for it. No file is downloaded that
/// macOS could check first, so the only protection is to know what the command does.
public enum Command {
    /// nil if there is nothing to judge.
    public static func judge(_ text: String) -> Finding? { judge(text, books: VirusRules.apple + VirusRules.own()) }

    static func judge(_ text: String, books: [RuleBook]) -> Finding? {
        let text = Data(text.prefix(200_000).utf8)
        guard text.contains(where: { $0 > 32 }) else { return nil }
        let layers = Script.layers(of: text), commands = layers.reduce(Data(), +), rules = VirusRules.tricks.matches(in: commands)
        let hidden = String(decoding: layers.dropFirst().reduce(Data(), +), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        let reasons = rules.map { VirusRules.tricks.note("why", of: $0) ?? $0 }
        let websites = websites(in: String(decoding: commands, as: UTF8.self))
        let viruses = Set(books.flatMap { $0.matches(in: text) + $0.matches(in: commands) }).subtracting([RuleBook.tooSlow]).sorted()

        var details = viruses.map { Detail("Known virus", $0) } + reasons.map { Detail("What it does", $0) }
        if !websites.isEmpty { details.append(Detail("Loads from", websites.prefix(8).joined(separator: "\n"))) }
        if !hidden.isEmpty { details.append(Detail("Hidden in it", String(hidden.prefix(600)))) }
        func finding(_ status: Status, _ answer: String, _ advice: String) -> Finding {
            Finding("command", .sweep, "Your command", status, answer, meaning: "A command can do everything that you can do on this Mac, and macOS does not check it first. Fake robot checks and fake repairs use this to steal passwords.",
                    advice: advice, details: details)
        }
        guard viruses.isEmpty else { return finding(.problem, "Do not run this: it matches a known virus.", "If you have already run it, start a sweep and change your passwords from another device.") }
        guard let first = reasons.first else {
            return finding(.info, "No known trick found. That does not prove that it is safe.", "Only run it if you know what it does.")
        }
        // Honest tools such as Homebrew are installed with one of these. Nobody honest does several, or hides what the command does.
        let isOpen = VirusRules.tricks.matches(in: Script.tidy(text)) == rules
        let isOftenHonest = isOpen && (rules == ["downloads_and_runs"] || rules == ["removes_download_warning"])
        return finding(isOftenHonest ? .warning : .problem, "\(isOftenHonest ? "Careful" : "Do not run this"): it \(first.lowercasedFirst)\(reasons.count > 1 ? ", and more" : "").",
                       "No honest website asks for a command to prove that you are human or to repair your Mac. Only go on if you were looking for this tool yourself and trust its maker.")
    }

    /// "https://x.example/a", but also "curl x.example/a"
    static func websites(in text: String) -> [String] {
        var all: [String] = []
        for match in text.matches(of: #/https?://(?:[^@/\s"']{1,100}@)?([A-Za-z0-9.-]{3,200})/#) { all.append(String(match.output.1)) }
        for match in text.matches(of: #/\b(?:curl|wget)\s+(?:-\S+\s+){0,8}["']?([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8})/#) { all.append(String(match.output.1)) }
        var seen: Set<String> = []
        return all.filter { seen.insert($0.lowercased()).inserted }
    }
}

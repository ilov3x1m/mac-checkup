import CryptoKit
import Foundation

/// Asks a public list that collects the answers of many antivirus programs: the Malware Hash Registry of Team Cymru.
///
/// Only a file's fingerprint is sent, and only when the user asks for it. Nobody can turn a fingerprint back into
/// the file. The file itself, its name and its place never leave this Mac.
public enum SecondOpinion {
    enum Answer: Equatable { case known(percent: Int), notKnown, noAnswer }

    /// Blocks until the answers are here, so call it away from the main thread.
    public static func about(_ path: String) -> Finding {
        let program = Sweep.mainProgram(of: path) ?? path
        return judge(Sweep.inParallel(fingerprints(of: program)) { ($0.name, ask($0.fingerprint)) })
    }

    /// The file itself and the programs inside it, because a virus is better known than the zip file around it.
    static func fingerprints(of path: String, most: Int = 12) -> [(name: String, fingerprint: String)] {
        guard let own = fingerprint(ofFile: path) else { return [] }
        var all = [(name: (path as NSString).lastPathComponent, fingerprint: own)]
        let unpacker = Unpacker { place, data, mayRun in
            let name = (place as NSString).lastPathComponent
            if all.count < most, Program.isProgram(data) || Script.isScript(name, data, mayRun: mayRun) { all.append((name, text(Insecure.SHA1.hash(data: data)))) }
        }
        _ = unpacker.open(path)
        return all
    }

    private static func fingerprint(ofFile path: String) -> String? {
        guard Sweep.isHere(path), let file = FileMemory.handle(of: path) else { return nil }
        defer { try? file.close() }
        var hash = Insecure.SHA1()
        while let part = try? file.read(upToCount: 1 << 20), !part.isEmpty { hash.update(data: part) }
        return text(hash.finalize())
    }
    private static func text(_ hash: Insecure.SHA1Digest) -> String { hash.map { String(format: "%02x", $0) }.joined() }

    /// The question travels like the question for the address of a website.
    static func ask(_ fingerprint: String) -> Answer {
        read(Shell.run("/usr/bin/dig", ["+time=4", "+tries=2", "+noall", "+comments", "+answer", fingerprint + ".malware.hash.cymru.com", "TXT"], timeout: 12))
    }

    /// A known file gets an answer like "1615032801 57": when it was seen, and how many of a hundred programs noticed it.
    static func read(_ answer: String?) -> Answer {
        guard let answer else { return .noAnswer }
        if let percent = answer.firstMatch(of: #/TXT\s+"\d+ (\d{1,3})"/#).flatMap({ Int($0.output.1) }) { return .known(percent: percent) }
        // "No such name" is how the list says that it does not know the file.
        return answer.contains("status: NXDOMAIN") || answer.contains("status: NOERROR") ? .notKnown : .noAnswer
    }

    static func judge(_ answers: [(name: String, answer: Answer)]) -> Finding {
        let meaning = "Asks a public list that gathers the answers of many antivirus programs, run by Team Cymru. Only the file's fingerprint was sent, not the file or its name."
        var known: [(name: String, percent: Int)] = []
        for case let (name, .known(percent)) in answers { known.append((name, percent)) }
        known.sort { $0.percent > $1.percent }
        let details = known.map { Detail($0.name, "noticed by \($0.percent)% of antivirus programs") } + [Detail("Fingerprints compared", "\(answers.filter { $0.answer != .noAnswer }.count)")]
        func finding(_ status: Status, _ answer: String, _ advice: String? = nil) -> Finding {
            Finding("second", .sweep, "Second opinion", status, answer, meaning: meaning, advice: advice, details: details)
        }
        if let first = known.first {
            let isClear = first.percent >= 10
            return finding(isClear ? .problem : .warning, "\(first.name) is on the list: \(first.percent)% of antivirus programs noticed it.",
                           isClear ? "Do not open it. Move it to quarantine or to the Trash." : "So few programs noticed it that this can be a mistake. Do not open it unless you trust where it came from.")
        }
        if answers.isEmpty { return finding(.unknown, "The file could not be read.") }
        if answers.contains(where: { $0.answer == .noAnswer }) { return finding(.unknown, "The list could not be reached.", "Check your internet connection and try again.") }
        return finding(.info, "Nobody has reported it. That does not prove that it is safe: new viruses are not on the list yet.")
    }
}

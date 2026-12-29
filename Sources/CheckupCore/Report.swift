import Foundation

/// The results as plain text, for a repair shop or a helpful friend.
/// It leaves out your name and the Mac's serial number.
public enum Report {
    public static func text(_ findings: [Finding], date: Date = Date()) -> String {
        var lines = ["Mac Checkup, \(date.formatted(date: .abbreviated, time: .shortened))", ""]
        for area in Area.allCases {
            let part = findings.filter { $0.area == area }
            if part.isEmpty { continue }
            lines.append(area.rawValue.uppercased())
            for finding in part.sorted(by: { $0.status > $1.status }) {
                lines.append("  [\(finding.status.word)] \(finding.title): \(finding.answer)")
                if finding.status.needsAttention {
                    lines += finding.details.map { "      \($0.label): \($0.value.replacingOccurrences(of: "\n", with: "\n        "))" }
                    if let advice = finding.advice { lines.append("      What to do: \(advice)") }
                }
            }
            lines.append("")
        }
        return lines.joined(separator: "\n").replacingOccurrences(of: NSHomeDirectory(), with: "~")
    }

    /// One sentence for the top of the window.
    public static func summary(_ findings: [Finding]) -> String {
        let problems = findings.filter { $0.status == .problem }.count
        let warnings = findings.filter { $0.status == .warning }.count
        if problems > 0 { return "\(counted(problems, "problem")) found" + (warnings > 0 ? ", and \(counted(warnings, "thing")) to look at" : "") }
        if warnings > 0 { return "\(counted(warnings, "thing")) to look at" }
        return "Everything looks fine"
    }
}

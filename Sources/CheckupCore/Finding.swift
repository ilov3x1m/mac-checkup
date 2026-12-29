import Foundation

/// How one check turned out. Ordered from "fine" to "act now".
public enum Status: Int, Comparable, Sendable {
    case good, info, unknown, warning, problem

    public static func < (a: Status, b: Status) -> Bool { a.rawValue < b.rawValue }
    public var needsAttention: Bool { self >= .warning }

    public var word: String {
        switch self {
        case .good: return "OK"
        case .info: return "Note"
        case .unknown: return "Could not check"
        case .warning: return "Take a look"
        case .problem: return "Problem"
        }
    }
}

public enum Area: String, CaseIterable, Identifiable, Sendable {
    case health = "Health"
    case security = "Security"
    case connection = "Connection"
    case sweep = "Virus protection"
    public var id: String { rawValue }
}

/// A button that a finding may offer. The app never changes anything by itself.
public enum Action: Equatable, Hashable, Sendable {
    case openSettings(String)
    case openVPN                                // our own page
    case showInFinder(String)
    case quarantine([String], reason: String)

    public var label: String {
        switch self {
        case .openSettings: return "Open Settings"
        case .openVPN: return "Open the VPN page"
        case .showInFinder: return "Show in Finder"
        case .quarantine(let files, _): return files.count == 1 ? "Move to quarantine" : "Move all \(files.count) to quarantine"
        }
    }
}

public struct Detail: Equatable, Sendable {
    public let label: String
    public let value: String
    public let file: String?         // a suspicious file that this line is about
    public init(_ label: String, _ value: String, file: String? = nil) { (self.label, self.value, self.file) = (label, value, file) }
}

/// The result of one check, written so that anybody can read it.
public struct Finding: Identifiable, Equatable, Sendable {
    public let id: String
    public let area: Area
    public let title: String
    public let status: Status
    public let answer: String        // one sentence, always visible
    public let meaning: String       // why it matters, shown when opened
    public let advice: String?       // what to do about it
    public let details: [Detail]
    public let actions: [Action]
    public var action: Action? { actions.first }
    public let files: [String]       // the suspicious files behind a warning

    public init(_ id: String, _ area: Area, _ title: String, _ status: Status, _ answer: String,
                meaning: String, advice: String? = nil, details: [Detail] = [], action: Action? = nil, actions: [Action] = [], files: [String] = []) {
        self.id = id
        self.area = area
        self.title = title.visible
        self.status = status
        self.answer = answer
        self.meaning = meaning
        self.advice = advice
        self.details = details
        self.actions = actions + (action.map { [$0] } ?? [])
        self.files = files
    }

    /// The same result under another name.
    public func titled(_ title: String) -> Finding {
        Finding(id, area, title, status, answer, meaning: meaning, advice: advice, details: details, actions: actions, files: files)
    }

    /// A warning about files is settled once they are gone, for example into quarantine.
    public func settled(isThere: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) }) -> Finding {
        guard status.needsAttention, !files.isEmpty, !files.contains(where: isThere) else { return self }
        return Finding(id, area, title, .info, files.count == 1 ? "Settled: the file is not there any more." : "Settled: the \(files.count) files are not there any more.",
                       meaning: meaning, details: details.map { Detail($0.label, $0.value) })
    }
}

/// "1 app", "3 apps"
public func counted(_ number: Int, _ one: String, _ many: String? = nil) -> String {
    "\(number.formatted(.number.locale(Locale(identifier: "en_US")))) \(number == 1 ? one : many ?? one + "s")"
}

/// "245 GB", with the same units as Finder.
public func readableSize(_ bytes: Int64) -> String {
    ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
}

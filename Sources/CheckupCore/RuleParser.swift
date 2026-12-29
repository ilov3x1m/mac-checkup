import Foundation

// Virus rules are written in a small language called YARA. A rule lists pieces of text or
// bytes to look for, and a condition that says which of them must be present:
//
//     rule example {
//         strings:   $a = "steal"   $b = { 6d 61 ?? 77 }
//         condition: filesize < 100KB and all of them
//     }
//
// This file turns such text into Swift values. RuleMatcher.swift applies them to a file.
// It covers the parts of YARA that Apple's own rules use. Rules with anything else are
// skipped and counted, so the app never pretends to have used them.

/// One step in a byte pattern.
indirect enum Piece: Hashable, Sendable {
    case byte(UInt8, mask: UInt8)          // mask 0xff = exactly this byte, 0x00 = any byte
    case gap(Int, Int?)                    // this many bytes of anything; nil = no upper limit
    case choice([[Piece]])                 // one of these
}

struct Pattern: Equatable, Sendable {
    enum Kind: Hashable, Sendable {
        case bytes([Piece])
        case text([UInt8], ascii: Bool, wide: Bool, anyCase: Bool, wholeWord: Bool)
        case regex(String, anyCase: Bool, dotMatchesNewline: Bool)
    }
    let id: String
    let kind: Kind
}

indirect enum Condition: Equatable, Sendable {
    case bool(Bool), number(Int64), text(String), fileSize
    case name(String)                                             // another rule, or a loop counter
    case found(String), foundAt(String, Condition), foundIn(String, Condition, Condition)   // "" = the current string of a loop
    case count(String), position(String, Condition)
    case read(bytes: Int, signed: Bool, bigEndian: Bool, at: Condition)
    case hash(String, Condition, Condition)
    case not(Condition), and(Condition, Condition), or(Condition, Condition)
    case calculate(String, Condition, Condition)                  // + - * < == and so on
    case of(Quantity, [String])
    case forStrings(Quantity, [String], Condition)
    case forNumbers(Quantity, String, Condition, Condition, Condition)
}

indirect enum Quantity: Equatable, Sendable { case all, any, none, atLeast(Condition) }

struct Rule: Equatable, Sendable {
    let name: String
    let isPrivate: Bool                    // a building block for other rules, never reported itself
    let notes: [String: String]
    let patterns: [Pattern]
    let condition: Condition
}

struct RuleError: Error, Equatable { let message: String }

enum RuleParser {
    /// `skipped` holds the first words of every rule that was not understood. It does not spoil the others.
    static func parse(_ text: String) -> (rules: [Rule], skipped: [String]) {
        var reader = RuleReader(text), rules: [Rule] = [], skipped: [String] = []
        while let start = reader.start() {
            do { if try !reader.isImport() { rules.append(try reader.rule()) } }
            catch {
                skipped.append(reader.line(at: start))
                reader.goToRule(after: start)
            }
        }
        return (rules, skipped)
    }
}

/// Reads rules from left to right.
struct RuleReader {
    private let bytes: [UInt8]
    private var position = 0
    private var patternNames: [String] = []
    private var depth = 0

    init(_ text: String) { bytes = Array(text.utf8) }

    // MARK: From rule to rule

    /// Where the next rule begins, or nil at the end of the text.
    mutating func start() -> Int? {
        skipSpace()
        return next == nil ? nil : position
    }

    /// Lines such as: import "hash". What they offer is built in.
    mutating func isImport() throws -> Bool {
        guard takeWord("import") else { return false }
        skipSpace()
        _ = try quoted()
        return true
    }

    func line(at place: Int) -> String { String(decoding: bytes[place...].prefix(80).prefix { $0 != 0x0a }, as: UTF8.self) }

    /// After something that was not understood: goes on at the next line that begins with a rule.
    mutating func goToRule(after place: Int) {
        position = place
        repeat {
            while let byte = next, byte != 0x0a { position += 1 }
            position += 1
        } while next != nil && !["rule", "private", "global"].contains(upcomingWord())
    }

    // MARK: Small steps

    private var next: UInt8? { position < bytes.count ? bytes[position] : nil }
    private func peek(_ ahead: Int) -> UInt8? { position + ahead < bytes.count ? bytes[position + ahead] : nil }

    private mutating func skipSpace() {
        while let byte = next {
            if byte == 0x20 || (0x09...0x0d).contains(byte) { position += 1 }
            else if byte == UInt8(ascii: "/"), peek(1) == UInt8(ascii: "/") {
                while let byte = next, byte != 0x0a { position += 1; _ = byte }
            } else if byte == UInt8(ascii: "/"), peek(1) == UInt8(ascii: "*") {
                position += 2
                while next != nil, !(next == UInt8(ascii: "*") && peek(1) == UInt8(ascii: "/")) { position += 1 }
                position += 2
            } else { return }
        }
    }

    private static func isWordByte(_ byte: UInt8) -> Bool {
        (0x30...0x39).contains(byte) || (0x41...0x5a).contains(byte) || (0x61...0x7a).contains(byte) || byte == 0x5f
    }

    private mutating func rawWord() -> String {
        let start = position
        while let byte = next, Self.isWordByte(byte) { position += 1 }
        return String(decoding: bytes[start..<position], as: UTF8.self)
    }

    /// Looks at the next word without moving on.
    private mutating func upcomingWord() -> String {
        skipSpace()
        let start = position
        defer { position = start }
        return rawWord()
    }

    private mutating func word() throws -> String {
        skipSpace()
        let text = rawWord()
        if text.isEmpty { throw RuleError(message: "expected a word at \(position)") }
        return text
    }

    private mutating func take(_ symbol: String) -> Bool {
        skipSpace()
        let wanted = Array(symbol.utf8)
        guard position + wanted.count <= bytes.count, Array(bytes[position..<position + wanted.count]) == wanted else { return false }
        position += wanted.count
        return true
    }

    private mutating func takeWord(_ text: String) -> Bool {
        guard upcomingWord() == text else { return false }
        skipSpace()
        position += text.utf8.count
        return true
    }

    private mutating func expect(_ symbol: String) throws {
        if !take(symbol) { throw RuleError(message: "expected \(symbol) at \(position)") }
    }

    // MARK: The rule

    mutating func rule() throws -> Rule {
        var isPrivate = false
        var start = try word()
        while start != "rule" {
            guard start == "private" else { throw RuleError(message: "\(start) rules are not supported") }
            isPrivate = true
            start = try word()
        }
        let name = try word()
        if take(":") { while !upcomingWord().isEmpty { _ = try word() } }   // tags
        try expect("{")

        var notes: [String: String] = [:], patterns: [Pattern] = []
        if takeWord("meta") {
            try expect(":")
            while !["strings", "condition"].contains(upcomingWord()) {
                let key = try word()
                try expect("=")
                skipSpace()
                if next == UInt8(ascii: "\"") { notes[key] = String(decoding: try quoted(), as: UTF8.self) }
                else { _ = take("-"); notes[key] = try word() }
            }
        }
        if takeWord("strings") {
            try expect(":")
            while take("$") {
                var id = rawWord()
                // Several strings may have no name. Each gets one with a space in it, which no rule can write.
                if id.isEmpty { id = " \(patterns.count)" }
                try expect("=")
                patterns.append(Pattern(id: id, kind: try patternKind()))
            }
        }
        guard Set(patterns.map(\.id)).count == patterns.count else { throw RuleError(message: "two strings share a name") }
        patternNames = patterns.map(\.id)
        if !takeWord("condition") { throw RuleError(message: "no condition") }
        try expect(":")
        let condition = try either()
        try expect("}")
        return Rule(name: name, isPrivate: isPrivate, notes: notes, patterns: patterns, condition: condition)
    }

    // MARK: Strings

    private mutating func patternKind() throws -> Pattern.Kind {
        skipSpace()
        switch next {
        case UInt8(ascii: "\""):
            let text = try quoted()
            let extras = modifiers()
            guard extras.isSubset(of: ["ascii", "wide", "nocase", "fullword", "private"]), !text.isEmpty else { throw RuleError(message: "unsupported text option") }
            return .text(text, ascii: extras.contains("ascii") || !extras.contains("wide"), wide: extras.contains("wide"),
                         anyCase: extras.contains("nocase"), wholeWord: extras.contains("fullword"))
        case UInt8(ascii: "{"):
            position += 1
            let pieces = try bytePieces(until: UInt8(ascii: "}"))
            guard modifiers().isSubset(of: ["private"]), !pieces.isEmpty else { throw RuleError(message: "unsupported byte pattern") }
            guard Self.forks(pieces) <= 100 else { throw RuleError(message: "too many gaps and choices") }
            return .bytes(pieces)
        case UInt8(ascii: "/"):
            return try regex()
        default:
            throw RuleError(message: "unknown kind of string")
        }
    }

    private mutating func modifiers() -> Set<String> {
        let known: Set<String> = ["ascii", "wide", "nocase", "fullword", "private", "xor", "base64", "base64wide"]
        var found: Set<String> = []
        while known.contains(upcomingWord()) { skipSpace(); found.insert(rawWord()) }
        return found
    }

    private mutating func quoted() throws -> [UInt8] {
        try expect("\"")
        var text: [UInt8] = []
        while let byte = next, byte != UInt8(ascii: "\"") {
            position += 1
            guard byte == UInt8(ascii: "\\") else { text.append(byte); continue }
            guard let escaped = next else { break }
            position += 1
            switch escaped {
            case UInt8(ascii: "n"): text.append(0x0a)
            case UInt8(ascii: "t"): text.append(0x09)
            case UInt8(ascii: "r"): text.append(0x0d)
            case UInt8(ascii: "x"):
                guard let high = next.flatMap(Self.hexValue), let low = peek(1).flatMap(Self.hexValue) else { throw RuleError(message: "bad \\x") }
                text.append(high << 4 | low)
                position += 2
            case UInt8(ascii: "\""), UInt8(ascii: "\\"): text.append(escaped)
            default: throw RuleError(message: "unknown escape")
            }
        }
        try expect("\"")
        return text
    }

    private mutating func regex() throws -> Pattern.Kind {
        try expect("/")
        let start = position
        while let byte = next, byte != UInt8(ascii: "/") {
            if byte == 0x0a { throw RuleError(message: "unfinished regular expression") }
            position += byte == UInt8(ascii: "\\") ? 2 : 1
        }
        guard next != nil else { throw RuleError(message: "unfinished regular expression") }
        let source = String(decoding: bytes[start..<position], as: UTF8.self)
        position += 1
        let flags = rawWord()
        let extras = modifiers()
        guard Set(flags).isSubset(of: ["i", "s"]), extras.isSubset(of: ["ascii", "nocase", "private"]) else { throw RuleError(message: "unsupported regular expression option") }
        guard (try? NSRegularExpression(pattern: source)) != nil else { throw RuleError(message: "unsupported regular expression") }
        return .regex(source, anyCase: flags.contains("i") || extras.contains("nocase"), dotMatchesNewline: flags.contains("s"))
    }

    private static func hexValue(_ byte: UInt8) -> UInt8? {
        switch byte {
        case 0x30...0x39: return byte - 0x30
        case 0x41...0x46: return byte - 0x37
        case 0x61...0x66: return byte - 0x57
        default: return nil
        }
    }

    private mutating func bytePieces(until end: UInt8) throws -> [Piece] {
        var pieces: [Piece] = []
        while true {
            skipSpace()
            guard let first = next else { throw RuleError(message: "unfinished byte pattern") }
            position += 1
            if first == end { return pieces }
            switch first {
            case UInt8(ascii: "["):
                skipSpace()
                let low = next == UInt8(ascii: "-") ? 0 : try smallNumber()       // "[-]" is any distance
                var high: Int? = low
                if take("-") { skipSpace(); high = next == UInt8(ascii: "]") ? nil : try smallNumber() }
                try expect("]")
                if let high, high < low { throw RuleError(message: "bad gap") }
                pieces.append(.gap(low, high))
            case UInt8(ascii: "("):
                pieces.append(.choice(try deeper { try $0.alternatives() }))
            default:
                guard let second = next else { throw RuleError(message: "unfinished byte") }
                position += 1
                let any = UInt8(ascii: "?")
                guard let high = first == any ? 0 : Self.hexValue(first), let low = second == any ? 0 : Self.hexValue(second) else { throw RuleError(message: "bad byte") }
                pieces.append(.byte(high << 4 | low, mask: (first == any ? 0 : 0xf0) | (second == any ? 0 : 0x0f)))
            }
        }
    }

    /// The places where a pattern can go on in different ways. Each needs memory during the search. Apple's rules have 13 at most.
    private static func forks(_ pieces: [Piece]) -> Int {
        pieces.reduce(0) { total, piece in
            switch piece {
            case .byte: return total
            case .gap: return total + 1
            case .choice(let options): return total + 1 + (options.map(forks).max() ?? 0)
            }
        }
    }

    private mutating func alternatives() throws -> [[Piece]] {
        var all: [[Piece]] = []
        while true {
            // Find where this alternative ends, at "|" or ")" on the same level.
            var depth = 0, end = position
            while end < bytes.count {
                if bytes[end] == UInt8(ascii: "(") { depth += 1 }
                if bytes[end] == UInt8(ascii: ")") { if depth == 0 { break }; depth -= 1 }
                if bytes[end] == UInt8(ascii: "|"), depth == 0 { break }
                end += 1
            }
            guard end < bytes.count else { throw RuleError(message: "unfinished choice") }
            let stop = bytes[end]
            all.append(try bytePieces(until: stop))
            if stop == UInt8(ascii: ")") { return all }
        }
    }

    private mutating func smallNumber() throws -> Int {
        guard let value = Int(try word()) else { throw RuleError(message: "expected a number") }
        return value
    }

    // MARK: Conditions, from the loosest to the tightest binding

    private mutating func either() throws -> Condition {
        var parts = [try both()]
        while takeWord("or") { parts.append(try both()) }
        return Self.join(parts[...], Condition.or)
    }

    private mutating func both() throws -> Condition {
        var parts = [try negated()]
        while takeWord("and") { parts.append(try negated()) }
        return Self.join(parts[...], Condition.and)
    }

    /// Joins the parts of "a or b or c" like players in a tournament. A thousand of them are only ten levels deep.
    private static func join(_ parts: ArraySlice<Condition>, _ pair: (Condition, Condition) -> Condition) -> Condition {
        guard parts.count > 1 else { return parts[parts.startIndex] }
        let middle = parts.startIndex + (parts.count + 1) / 2
        return pair(join(parts[..<middle], pair), join(parts[middle...], pair))
    }

    private mutating func negated() throws -> Condition {
        takeWord("not") ? .not(try deeper { try $0.negated() }) : try comparison()
    }

    /// Every level needs memory, and background threads have little of it. A thousand brackets inside each other would end the app.
    private mutating func deeper<Result>(_ read: (inout Self) throws -> Result) throws -> Result {
        depth += 1
        defer { depth -= 1 }
        guard depth <= Self.mostLevels else { throw RuleError(message: "nested too deeply") }
        return try read(&self)
    }
    private static let mostLevels = 30

    private mutating func comparison() throws -> Condition {
        let left = try sum()
        if takeWord("of") { return .of(.atLeast(left), try stringSet()) }
        for sign in ["==", "!=", "<=", ">=", "<", ">"] where take(sign) { return .calculate(sign, left, try sum()) }
        return left
    }

    private mutating func sum() throws -> Condition {
        var left = try product()
        for _ in 0..<Self.mostLevels {
            if take("+") { left = .calculate("+", left, try product()) }
            else if take("-") { left = .calculate("-", left, try product()) }
            else { return left }
        }
        throw RuleError(message: "too many numbers")
    }

    private mutating func product() throws -> Condition {
        var left = try single()
        for _ in 0..<Self.mostLevels {
            if take("*") { left = .calculate("*", left, try single()) }
            else if take("\\") { left = .calculate("/", left, try single()) }
            else if take("%") { left = .calculate("%", left, try single()) }
            else { return left }
        }
        throw RuleError(message: "too many numbers")
    }

    private mutating func single() throws -> Condition { try deeper { try $0.innermost() } }

    private mutating func innermost() throws -> Condition {
        skipSpace()
        switch next {
        case UInt8(ascii: "("):
            position += 1
            let inside = try either()
            try expect(")")
            return inside
        case UInt8(ascii: "-"):
            position += 1
            return .calculate("-", .number(0), try single())
        case UInt8(ascii: "\""):
            return .text(String(decoding: try quoted(), as: UTF8.self))
        case UInt8(ascii: "$"):
            position += 1
            let id = try patternName()
            if takeWord("at") { return .foundAt(id, try sum()) }
            if takeWord("in") { let range = try range(); return .foundIn(id, range.0, range.1) }
            return .found(id)
        case UInt8(ascii: "#"):
            position += 1
            return .count(try patternName())
        case UInt8(ascii: "@"):
            position += 1
            let id = try patternName()
            guard take("[") else { return .position(id, .number(1)) }
            let which = try sum()
            try expect("]")
            return .position(id, which)
        case .some(0x30...0x39):
            return .number(try number())
        default:
            return try named()
        }
    }

    private mutating func named() throws -> Condition {
        let name = try word()
        switch name {
        case "true": return .bool(true)
        case "false": return .bool(false)
        case "filesize": return .fileSize
        case "all", "any", "none":
            guard takeWord("of") else { throw RuleError(message: "expected of") }
            return .of(name == "all" ? .all : name == "any" ? .any : .none, try stringSet())
        case "for": return try loop()
        case "hash":
            try expect(".")
            let kind = try word()
            guard ["md5", "sha1", "sha256"].contains(kind) else { throw RuleError(message: "unsupported hash") }
            try expect("(")
            let start = try sum()
            try expect(",")
            let length = try sum()
            try expect(")")
            return .hash(kind, start, length)
        default:
            if let match = name.wholeMatch(of: #/(u?)int(8|16|32)(be)?/#) {
                try expect("(")
                let offset = try sum()
                try expect(")")
                return .read(bytes: Int(match.2)! / 8, signed: match.1.isEmpty, bigEndian: match.3 != nil, at: offset)
            }
            let reserved = ["entrypoint", "defined", "contains", "icontains", "startswith", "endswith", "matches", "import", "include"]
            if reserved.contains(name) || take(".") { throw RuleError(message: "\(name) is not supported") }
            return .name(name)
        }
    }

    private mutating func loop() throws -> Condition {
        let quantity: Quantity
        switch upcomingWord() {
        case "all": _ = try word(); quantity = .all
        case "any": _ = try word(); quantity = .any
        case "none": _ = try word(); quantity = .none
        default: quantity = .atLeast(try single())
        }
        if takeWord("of") {
            let set = try stringSet()
            try expect(":"); try expect("(")
            let body = try either()
            try expect(")")
            return .forStrings(quantity, set, body)
        }
        let counter = try word()
        guard takeWord("in") else { throw RuleError(message: "expected in") }
        let range = try range()
        try expect(":"); try expect("(")
        let body = try either()
        try expect(")")
        return .forNumbers(quantity, counter, range.0, range.1, body)
    }

    private mutating func range() throws -> (Condition, Condition) {
        try expect("(")
        let low = try sum()
        try expect("..")
        let high = try sum()
        try expect(")")
        return (low, high)
    }

    private mutating func stringSet() throws -> [String] {
        if takeWord("them") { return patternNames }
        try expect("(")
        var names: [String] = []
        repeat {
            try expect("$")
            let id = rawWord()
            if next == UInt8(ascii: "*") {
                position += 1
                names += patternNames.filter { $0.hasPrefix(id) }
            } else if patternNames.contains(id) { names.append(id) }
            else { throw RuleError(message: "unknown string \(id)") }
        } while take(",")
        try expect(")")
        return names
    }

    private mutating func patternName() throws -> String {
        let id = rawWord()
        if !id.isEmpty && !patternNames.contains(id) { throw RuleError(message: "unknown string \(id)") }
        return id
    }

    private mutating func number() throws -> Int64 {
        let text = try word().lowercased()
        if text.hasPrefix("0x") {
            guard let value = Int64(text.dropFirst(2), radix: 16) else { throw RuleError(message: "bad number") }
            return value
        }
        for (ending, size) in [("kb", Int64(1024)), ("mb", 1024 * 1024)] where text.hasSuffix(ending) {
            guard let value = Int64(text.dropLast(2)) else { throw RuleError(message: "bad number") }
            return value * size
        }
        guard let value = Int64(text) else { throw RuleError(message: "bad number") }
        return value
    }
}

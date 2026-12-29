import CryptoKit
import Foundation

/// A set of rules, ready to be applied to files.
public struct RuleBook: Sendable {
    let rules: [Rule]
    private let index: [String: Int]
    private let searches: SearchIndex
    public let skipped: [String]

    /// Number of rules that can report something.
    public var count: Int { rules.lazy.filter { !$0.isPrivate }.count }

    public init(_ text: String) {
        let (all, notRead) = RuleParser.parse(text)
        var rules: [Rule] = [], skipped = notRead, levels: [String: Int] = [:]
        for rule in all {
            // As in YARA, a rule can only lean on rules above it. If one of them was skipped, this one cannot be trusted either.
            let below = rule.condition.ruleNames.map { levels[$0] ?? .max / 2 }.max() ?? 0
            guard below + rule.condition.levels <= Self.mostLevels else { skipped.append(rule.name); continue }
            rules.append(rule)
            if levels[rule.name] == nil { levels[rule.name] = below + rule.condition.levels }
        }
        self.rules = rules
        self.skipped = skipped
        index = Dictionary(rules.enumerated().map { ($0.element.name, $0.offset) }, uniquingKeysWith: { first, _ in first })
        searches = SearchIndex(rules)
    }

    /// Every level needs memory while a file is checked, and background threads have little of it. Apple's rules need 14.
    static let mostLevels = 100

    /// Names of all rules that match. `patience` is the most time for one pattern, in seconds.
    public func matches(in data: Data, patience: Double = 30) -> [String] {
        data.withUnsafeBytes { buffer in
            let scan = FileScan(rules: rules, index: index, searches: searches, file: buffer, patience: patience)
            return rules.indices.filter { !rules[$0].isPrivate && scan.applies($0) }.map { rules[$0].name } + (scan.isTooSlow ? [Self.tooSlow] : [])
        }
    }
    /// Is added to the names if a pattern was given up, so that nobody believes everything was checked.
    public static let tooSlow = "Takes far too long to check, as if somebody wanted that"

    public func note(_ key: String, of name: String) -> String? { index[name].flatMap { rules[$0].notes[key] } }
}

extension Condition {
    /// The conditions directly inside this one.
    private var parts: [Condition] {
        func number(_ quantity: Quantity) -> [Condition] { if case .atLeast(let number) = quantity { return [number] } else { return [] } }
        switch self {
        case .bool, .number, .text, .fileSize, .name, .found, .count: return []
        case .foundAt(_, let a), .position(_, let a), .read(_, _, _, let a), .not(let a): return [a]
        case .foundIn(_, let a, let b), .hash(_, let a, let b), .and(let a, let b), .or(let a, let b), .calculate(_, let a, let b): return [a, b]
        case .of(let quantity, _): return number(quantity)
        case .forStrings(let quantity, _, let body): return number(quantity) + [body]
        case .forNumbers(let quantity, _, let low, let high, let body): return number(quantity) + [low, high, body]
        }
    }

    /// Names of other rules this condition refers to.
    var ruleNames: Set<String> {
        var names: Set<String> = [], rest: [(Condition, counters: Set<String>)] = [(self, [])]
        while let (condition, counters) = rest.popLast() {
            if case .name(let name) = condition, !counters.contains(name) { names.insert(name) }
            rest += condition.parts.map { ($0, counters) }
            if case .forNumbers(_, let counter, _, _, _) = condition { rest[rest.count - 1].counters.insert(counter) }      // the body comes last
        }
        return names
    }

    /// How deeply its parts lie inside each other.
    var levels: Int {
        var level = [self], count = 0
        while !level.isEmpty { (level, count) = (level.flatMap(\.parts), count + 1) }
        return count
    }
}

/// A pattern prepared for fast searching: a solid run of bytes to jump to ("anchor"),
/// and the full pattern to compare once there.
struct Search: Sendable {
    let kind: Pattern.Kind
    var anchor: [UInt8] = []
    var anchorOffset = 0
    let regex: NSRegularExpression?

    init(_ kind: Pattern.Kind) {
        self.kind = kind
        if case .regex(let source, let anyCase, let dot) = kind {
            var options: NSRegularExpression.Options = []
            if anyCase { options.insert(.caseInsensitive) }
            if dot { options.insert(.dotMatchesLineSeparators) }
            regex = try? NSRegularExpression(pattern: source, options: options)
        } else { regex = nil }
        guard case .bytes(let pieces) = kind else { return }

        // The longest solid run whose distance from the start of the pattern never changes.
        var run: [UInt8] = [], offset = 0
        func close(_ end: Int) {
            func worth(_ bytes: [UInt8]) -> Int { bytes.count + Set(bytes).count }   // runs of one repeated byte are poor landmarks
            if worth(run) > worth(anchor) { anchor = run; anchorOffset = end - run.count }
            run = []
        }
        walk: for piece in pieces {
            switch piece {
            case .byte(let value, 0xff): run.append(value); offset += 1
            case .byte: close(offset); offset += 1
            case .gap(let low, let high):
                close(offset)
                guard high == low else { break walk }
                offset += low
            case .choice(let options):
                close(offset)
                guard let width = Self.width(options) else { break walk }
                offset += width
            }
        }
        close(offset)
    }

    private static func width(_ options: [[Piece]]) -> Int? {
        let widths = Set(options.map { option in
            option.reduce(Int?(0)) { total, piece in
                guard let total else { return nil }
                switch piece {
                case .byte: return total + 1
                case .gap(let low, let high): return low == high ? total + low : nil
                case .choice(let inner): return width(inner).map { total + $0 }
                }
            }
        })
        return widths.count == 1 ? widths.first! : nil
    }
}

/// Finds thousands of patterns in one walk through a file.
///
/// Every pattern gets one four-byte landmark. While walking, each group of four bytes is looked
/// up in a table; only when it is some pattern's landmark is the whole pattern compared.
/// Upper and lower case count as equal at this stage, so one walk serves both kinds of text.
final class SearchIndex: @unchecked Sendable {      // never changes after init
    struct Landmark { var bytes: UInt32; var search: Int32; var offset: Int32; var wide: Bool; var next: Int32 }

    private(set) var searches: [Search] = []
    private(set) var numbers: [[Int]] = []          // rule, pattern -> position in `searches`
    private(set) var hasLandmark: [Bool] = []
    private var landmarks: [Landmark] = []
    private var table = [Int32](repeating: -1, count: 1 << 18)
    private var filter = [UInt64](repeating: 0, count: 1 << 12)      // small enough for the processor's fastest memory

    init(_ rules: [Rule]) {
        var known: [Pattern.Kind: Int] = [:]
        for rule in rules {
            numbers.append(rule.patterns.map { pattern in
                if let number = known[pattern.kind] { return number }
                let number = searches.count
                known[pattern.kind] = number
                searches.append(Search(pattern.kind))
                hasLandmark.append(addLandmarks(number))
                return number
            })
        }
    }

    @inline(__always) static func fold(_ byte: UInt8) -> UInt8 { byte &- 0x41 < 26 ? byte | 0x20 : byte }
    @inline(__always) private static func slot(_ bytes: UInt32) -> Int { Int((bytes &* 0x9E37_79B1) >> 14) }

    private func addLandmarks(_ number: Int) -> Bool {
        switch searches[number].kind {
        case .bytes: return add(searches[number].anchor, number, offset: searches[number].anchorOffset, wide: false)
        case .text(let text, let ascii, let wide, _, _):
            let spaced: [UInt8] = text.flatMap { [$0, 0] as [UInt8] }
            guard !ascii || text.count >= 4, !wide || spaced.count >= 4 else { return false }
            return (!ascii || add(text, number, offset: 0, wide: false)) && (!wide || add(spaced, number, offset: 0, wide: true))
        case .regex: return false
        }
    }

    private func add(_ run: [UInt8], _ number: Int, offset: Int, wide: Bool) -> Bool {
        guard run.count >= 4 else { return false }
        // Prefer four different bytes, and avoid the ones that fill every program.
        let common: Set<UInt8> = [0x00, 0xff, 0x20, 0x48, 0x89, 0x8b, 0x90, 0xe8, 0x0f]
        func worth(_ start: Int) -> Int { let part = run[start..<start + 4]; return Set(part).count * 2 - part.filter(common.contains).count }
        let best = (0...run.count - 4).max { worth($0) < worth($1) }!
        let bytes = (0..<4).reduce(UInt32(0)) { $0 | UInt32(Self.fold(run[best + $1])) << (8 * UInt32($1)) }
        let slot = Self.slot(bytes)
        landmarks.append(Landmark(bytes: bytes, search: Int32(number), offset: Int32(offset + best), wide: wide, next: table[slot]))
        table[slot] = Int32(landmarks.count - 1)
        filter[slot >> 6] |= 1 << UInt64(slot & 63)
        return true
    }

    /// Calls `visit` with the pattern's number and the place where it would have to start.
    func walk(_ file: UnsafeRawBufferPointer, visit: (Int, Int, Bool) -> Void) {
        guard file.count >= 4 else { return }
        table.withUnsafeBufferPointer { table in
            filter.withUnsafeBufferPointer { filter in
                landmarks.withUnsafeBufferPointer { landmarks in
                    var window = UInt32(Self.fold(file[0])) << 8 | UInt32(Self.fold(file[1])) << 16 | UInt32(Self.fold(file[2])) << 24
                    for end in 3..<file.count {
                        window = window >> 8 | UInt32(Self.fold(file[end])) << 24
                        let slot = Self.slot(window)
                        if filter[slot >> 6] & (1 << UInt64(slot & 63)) == 0 { continue }
                        var next = table[slot]
                        while next >= 0 {
                            let mark = landmarks[Int(next)]
                            if mark.bytes == window { visit(Int(mark.search), end - 3 - Int(mark.offset), mark.wide) }
                            next = mark.next
                        }
                    }
                }
            }
        }
    }
}

/// Applies rules to one file. Results are remembered, because many rules ask the same things.
final class FileScan {
    private enum Value { case unknown, bool(Bool), number(Int64), text(String) }

    private let rules: [Rule], index: [String: Int], searches: SearchIndex
    private let file: UnsafeRawBufferPointer
    private var answers: [Bool?]
    private var present: [Bool] = []            // which patterns the walk through the file found
    private var all: [Int: [Int]] = [:]         // every place a pattern was found
    private var hashes: [String: String] = [:]
    private lazy var lowercased: [UInt8] = file.map(SearchIndex.fold)
    private lazy var latin: String = String(bytes: file, encoding: .isoLatin1) ?? ""

    // What the rule being checked right now can see.
    private var rule = 0
    private var counters: [String: Int64] = [:]
    private var currentString = ""

    private let patience: Double
    private(set) var isTooSlow = false

    init(rules: [Rule], index: [String: Int], searches: SearchIndex, file: UnsafeRawBufferPointer, patience: Double) {
        self.patience = patience
        self.rules = rules
        self.index = index
        self.searches = searches
        self.file = file
        answers = Array(repeating: nil, count: rules.count)
    }

    func applies(_ number: Int) -> Bool {
        if let known = answers[number] { return known }
        answers[number] = false             // stops two rules that refer to each other from looping
        let outer = (rule, counters, currentString)
        (rule, counters, currentString) = (number, [:], "")
        let result = isTrue(rules[number].condition)
        (rule, counters, currentString) = outer
        answers[number] = result
        return result
    }

    // MARK: Conditions

    private func isTrue(_ condition: Condition) -> Bool {
        switch evaluate(condition) {
        case .unknown: return false
        case .bool(let value): return value
        case .number(let value): return value != 0
        case .text(let value): return !value.isEmpty
        }
    }

    private func number(_ condition: Condition) -> Int64? {
        if case .number(let value) = evaluate(condition) { return value }
        return nil
    }

    private func evaluate(_ condition: Condition) -> Value {
        switch condition {
        case .bool(let value): return .bool(value)
        case .number(let value): return .number(value)
        case .text(let value): return .text(value)
        case .fileSize: return .number(Int64(file.count))
        case .name(let name):
            if let value = counters[name] { return .number(value) }
            return index[name].map { .bool(applies($0)) } ?? .unknown
        case .found(let id): return .bool(isPresent(id))
        case .foundAt(let id, let place):
            guard let place = number(place) else { return .bool(false) }
            return .bool(isFound(id, from: place, to: place))
        case .foundIn(let id, let low, let high):
            guard let low = number(low), let high = number(high) else { return .bool(false) }
            return .bool(isFound(id, from: low, to: high))
        case .count(let id): return .number(Int64(places(id).count))
        case .position(let id, let which):
            let list = places(id)
            guard let which = number(which), which >= 1, which <= list.count else { return .unknown }
            return .number(Int64(list[Int(which) - 1]))
        case .read(let size, let signed, let bigEndian, let place):
            return number(place).flatMap { read(size, signed, bigEndian, at: $0) }.map { .number($0) } ?? .unknown
        case .hash(let kind, let start, let length):
            guard let start = number(start), let length = number(length) else { return .unknown }
            return hash(kind, start, length).map { .text($0) } ?? .unknown
        case .not(let inner): return .bool(!isTrue(inner))
        case .and(let a, let b): return .bool(isTrue(a) && isTrue(b))
        case .or(let a, let b): return .bool(isTrue(a) || isTrue(b))
        case .calculate(let sign, let a, let b): return calculate(sign, evaluate(a), evaluate(b))
        case .of(let quantity, let ids):
            return .bool(enough(quantity, of: ids.count) { isPresent(ids[$0]) })
        case .forStrings(let quantity, let ids, let body):
            let outer = currentString
            defer { currentString = outer }
            return .bool(enough(quantity, of: ids.count) { currentString = ids[$0]; return isTrue(body) })
        case .forNumbers(let quantity, let counter, let low, let high, let body):
            guard let low = number(low), let high = number(high), low <= high, high - low < 10_000_000 else { return .bool(false) }
            let outer = counters[counter]
            defer { counters[counter] = outer }
            return .bool(enough(quantity, of: Int(high - low) + 1) { counters[counter] = low + Int64($0); return isTrue(body) })
        }
    }

    /// Stops asking as soon as the answer is certain.
    private func enough(_ quantity: Quantity, of total: Int, _ test: (Int) -> Bool) -> Bool {
        switch quantity {
        case .all: return total > 0 && (0..<total).allSatisfy(test)
        case .any: return (0..<total).contains(where: test)
        case .none: return !(0..<total).contains(where: test)
        case .atLeast(let condition):
            guard let wanted = number(condition) else { return false }
            if wanted <= 0 { return !(0..<total).contains(where: test) }
            var hits = 0
            for item in 0..<total {
                if Int64(hits + total - item) < wanted { return false }
                if test(item) { hits += 1 }
                if Int64(hits) >= wanted { return true }
            }
            return false
        }
    }

    private func calculate(_ sign: String, _ left: Value, _ right: Value) -> Value {
        if case .text(let a) = left, case .text(let b) = right {
            return sign == "==" ? .bool(a == b) : sign == "!=" ? .bool(a != b) : .unknown
        }
        guard case .number(let a) = left, case .number(let b) = right else { return .unknown }
        switch sign {
        case "==": return .bool(a == b)
        case "!=": return .bool(a != b)
        case "<": return .bool(a < b)
        case ">": return .bool(a > b)
        case "<=": return .bool(a <= b)
        case ">=": return .bool(a >= b)
        case "+": return .number(a &+ b)
        case "-": return .number(a &- b)
        case "*": return .number(a &* b)
        case "/": return b == 0 ? .unknown : .number(a / b)
        case "%": return b == 0 ? .unknown : .number(a % b)
        default: return .unknown
        }
    }

    private func read(_ size: Int, _ signed: Bool, _ bigEndian: Bool, at place: Int64) -> Int64? {
        guard place >= 0, place <= Int64(file.count - size) else { return nil }
        var value: UInt32 = 0
        for step in 0..<size {
            value = value << 8 | UInt32(file[Int(place) + (bigEndian ? step : size - 1 - step)])
        }
        guard signed else { return Int64(value) }
        return size == 1 ? Int64(Int8(truncatingIfNeeded: value)) : size == 2 ? Int64(Int16(truncatingIfNeeded: value)) : Int64(Int32(bitPattern: value))
    }

    private func hash(_ kind: String, _ start: Int64, _ length: Int64) -> String? {
        guard start >= 0, length > 0, start < file.count else { return nil }
        let key = "\(kind) \(start) \(length)"
        if let known = hashes[key] { return known }
        let part = Data(file[Int(start)..<Int(min(Int64(file.count), start + length))])
        let digest: [UInt8]
        switch kind {
        case "md5": digest = Array(Insecure.MD5.hash(data: part))
        case "sha1": digest = Array(Insecure.SHA1.hash(data: part))
        default: digest = Array(SHA256.hash(data: part))
        }
        let text = digest.map { String(format: "%02x", $0) }.joined()
        hashes[key] = text
        return text
    }

    // MARK: Finding patterns

    /// The pattern's position in the shared list.
    private func number(of id: String) -> Int? {
        let name = id.isEmpty ? currentString : id
        return rules[rule].patterns.firstIndex { $0.id == name }.map { searches.numbers[rule][$0] }
    }

    private func isPresent(_ id: String) -> Bool {
        guard let number = number(of: id) else { return false }
        guard searches.hasLandmark[number] else { return !places(number).isEmpty }
        if present.isEmpty {
            // First question about this file: walk through it once and answer all of them.
            present = Array(repeating: false, count: searches.searches.count)
            searches.walk(file) { number, start, wide in
                if !present[number], fits(searches.searches[number], at: start, wide: wide) { present[number] = true }
            }
        }
        return present[number]
    }

    private func places(_ id: String) -> [Int] {
        guard let number = number(of: id) else { return [] }
        if searches.hasLandmark[number], !isPresent(id) { return [] }
        return places(number)
    }

    private func places(_ number: Int) -> [Int] {
        if let known = all[number] { return known }
        let list = search(searches.searches[number])
        all[number] = list
        return list
    }

    private func isFound(_ id: String, from low: Int64, to high: Int64) -> Bool {
        guard let number = number(of: id), low <= high else { return false }
        let search = searches.searches[number]
        // For a fixed spot or a short stretch there is no need to search the whole file.
        if case .regex = search.kind {} else if high - low < 8192 {
            return (max(0, low)...max(0, high)).contains { place in
                place >= low && place < file.count && (fits(search, at: Int(place), wide: false) || fits(search, at: Int(place), wide: true))
            }
        }
        return places(number).contains { Int64($0) >= low && Int64($0) <= high }
    }

    /// Does the whole pattern fit at this place? `wide` text has an empty byte after every letter.
    private func fits(_ search: Search, at start: Int, wide: Bool) -> Bool {
        guard start >= 0 else { return false }
        switch search.kind {
        case .bytes(let pieces): return !wide && fits(pieces, 0, start) { _ in true }
        case .text(let text, let ascii, let wideToo, let anyCase, let wholeWord):
            guard wide ? wideToo : ascii else { return false }
            let step = wide ? 2 : 1, length = text.count * step
            guard start + length <= file.count else { return false }
            for (number, letter) in text.enumerated() {
                let byte = file[start + number * step]
                guard byte == letter || (anyCase && SearchIndex.fold(byte) == SearchIndex.fold(letter)) else { return false }
                if wide, file[start + number * 2 + 1] != 0 { return false }
            }
            return !wholeWord || standsAlone(start, length, step: step)
        case .regex: return false
        }
    }

    private static let mostPlaces = 1_000_000

    /// Every place where the pattern is found.
    private func search(_ search: Search) -> [Int] {
        switch search.kind {
        case .bytes(let pieces):
            if search.anchor.isEmpty {
                return Array((0..<file.count).lazy.filter { self.fits(pieces, 0, $0) { _ in true } }.prefix(Self.mostPlaces))
            }
            return each(search.anchor, in: file) { place in
                let start = place - search.anchorOffset
                return self.fits(search, at: start, wide: false) ? start : nil
            }
        case .text(let text, let ascii, let wide, let anyCase, _):
            let wanted = anyCase ? text.map(SearchIndex.fold) : text
            func run(_ haystack: UnsafeRawBufferPointer) -> [Int] {
                let plain = ascii ? each(wanted, in: haystack) { self.fits(search, at: $0, wide: false) ? $0 : nil } : []
                guard wide else { return plain }
                let spaced: [UInt8] = wanted.flatMap { [$0, 0] as [UInt8] }
                return (plain + each(spaced, in: haystack) { self.fits(search, at: $0, wide: true) ? $0 : nil }).sorted()
            }
            return anyCase ? lowercased.withUnsafeBytes(run) : run(file)
        case .regex:
            guard let regex = search.regex else { return [] }
            let end = Date() + patience
            if let places = find(regex, NSRange(location: 0, length: file.count), [], until: end) { return places }
            // Somebody has put in a line that is so long and odd that macOS gave up the search. In small steps it does not.
            let step = 8192, starts = stride(from: 0, to: file.count, by: step)
            let options: NSRegularExpression.MatchingOptions = [.withTransparentBounds, .withoutAnchoringBounds]
            return Set(starts.flatMap { find(regex, NSRange(location: $0, length: min(2 * step, file.count - $0)), options, until: end) ?? [] }).sorted()
        }
    }

    /// nil if macOS gave up the search.
    private func find(_ regex: NSRegularExpression, _ range: NSRange, _ options: NSRegularExpression.MatchingOptions, until end: Date) -> [Int]? {
        if Date() > end { isTooSlow = true; return [] }
        var places: [Int] = [], gaveUp = false
        regex.enumerateMatches(in: latin, options: options.union([.reportCompletion, .reportProgress]), range: range) { match, flags, stop in
            if let match { places.append(match.range.location) }
            if flags.contains(.internalError) { gaveUp = true }
            if flags.contains(.progress), Date() > end { (isTooSlow, stop.pointee) = (true, true) }
        }
        return gaveUp ? nil : places
    }

    /// Visits every place where `needle` appears and keeps what `accept` returns.
    private func each(_ needle: [UInt8], in haystack: UnsafeRawBufferPointer, accept: (Int) -> Int?) -> [Int] {
        guard let base = haystack.baseAddress, needle.count <= haystack.count else { return [] }
        var found: [Int] = [], position = 0
        while position + needle.count <= haystack.count,
              let hit = memmem(base + position, haystack.count - position, needle, needle.count) {
            let place = UnsafeRawPointer(hit) - base
            if let start = accept(place) {
                found.append(start)
                if found.count >= Self.mostPlaces { break }
            }
            position = place + 1
        }
        return found
    }

    /// Does the pattern fit at `position`? `then` checks whatever has to follow it.
    private func fits(_ pieces: [Piece], _ step: Int, _ position: Int, then: (Int) -> Bool) -> Bool {
        var step = step, position = position
        while step < pieces.count {
            switch pieces[step] {
            case .byte(let value, let mask):
                guard position < file.count, file[position] & mask == value else { return false }
                position += 1
                step += 1
            case .gap(let low, let high):
                let longest = min(high ?? .max, file.count - position)
                guard low <= longest else { return false }
                return (low...longest).contains { fits(pieces, step + 1, position + $0, then: then) }
            case .choice(let options):
                return options.contains { option in fits(option, 0, position) { fits(pieces, step + 1, $0, then: then) } }
            }
        }
        return then(position)
    }

    /// True if no letter or digit touches the text on either side.
    private func standsAlone(_ place: Int, _ length: Int, step: Int) -> Bool {
        func isLetter(_ position: Int) -> Bool {
            guard position >= 0, position + step <= file.count, step == 1 || file[position + 1] == 0 else { return false }
            let byte = file[position]
            return (0x30...0x39).contains(byte) || (0x41...0x5a).contains(byte) || (0x61...0x7a).contains(byte)
        }
        return !isLetter(place - step) && !isLetter(place + length)
    }

}

import Foundation

/// Reads scripts: small programs that are stored as text.
enum Script {
    private static let endings: Set = ["sh", "bash", "zsh", "ksh", "csh", "tcsh", "fish", "command", "tool", "terminal", "wflow", "scpt", "applescript", "jxa", "py", "pl", "rb"]
    private static let documents: Set = ["txt", "md", "html", "htm", "json", "yml", "yaml", "xml", "css", "js", "ts", "csv", "svg", "pdf", "c", "h", "cpp", "java", "swift", "go", "rs"]

    /// `mayRun`: the file is marked as a program. The Terminal runs every text with this mark.
    static func isScript(_ name: String, _ data: Data, mayRun: Bool = false) -> Bool {
        let ending = (name as NSString).pathExtension.lowercased()
        return data.starts(with: Array("#!".utf8)) || isCompiled(data) || endings.contains(ending)
            || name == "Distribution"                               // the plan of an installer, which can run commands too
            || mayRun && !documents.contains(ending) && data.prefix(1024).allSatisfy { $0 >= 32 || (9...13).contains($0) }
    }

    private static func isCompiled(_ data: Data) -> Bool { data.starts(with: Array("FasdUAS".utf8)) }       // an AppleScript

    /// What a script really does, in plain letters, together with everything that was hidden in it.
    static func commands(in script: Data) -> Data { layers(of: script).reduce(Data(), +) }

    /// First the script itself, then what was hidden in it, then what was hidden in that...
    static func layers(of script: Data) -> [Data] {
        var layers: [Data] = [], text = letters(of: script)
        while layers.count < 5, text.contains(where: { $0 > 32 }) {
            text = tidy(text)
            text += undisguised(text)
            layers.append(text)
            text = letters(of: hidden(in: text))
        }
        return layers
    }

    /// The text without the lines for people.
    private static func letters(of script: Data) -> Data {
        var text = ends(of: script)
        // Compiled scripts and some settings files store each letter as two bytes, one of which is zero.
        text = text.contains(0) ? text.filter { $0 != 0 } : withoutComments(text)
        // Terminal and Automator files are XML, where some signs are written as words.
        if text.starts(with: Array("<?xml".utf8)) {
            var words = String(decoding: text, as: UTF8.self)
            for (word, sign) in [("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&apos;", "'"), ("&amp;", "&")] { words = words.replacingOccurrences(of: word, with: sign) }
            text = Data(words.utf8)
        }
        return text
    }

    /// No honest script is this long. The beginning and the end are enough, however much is put in between.
    static func ends(of script: Data, most: Int = 512 * 1024) -> Data {
        script.count <= most ? script : Data(script.prefix(most / 2)) + [10] + script.suffix(most / 2)
    }

    /// Lines that begin with # are for people. They often explain what one should not do.
    static func withoutComments(_ text: Data) -> Data {
        var result = Data(capacity: text.count)
        for line in text.split(separator: 10, omittingEmptySubsequences: false) where line.first(where: { $0 != 32 && $0 != 9 }) != 35 {
            result += line
            result.append(10)
        }
        return result
    }

    // MARK: Different ways to write the same

    /// To the Terminal, many spaces are like one, and a line that ends with \ or | goes on in the next one.
    static func tidy(_ text: Data) -> Data {
        var result: [UInt8] = []
        result.reserveCapacity(text.count)
        for sign in text {
            switch sign {
            case 9, 32:
                if result.last != 32 { result.append(32) }
            case 10, 13:
                if result.last == 32 { result.removeLast() }
                if result.last == 92 { result.removeLast() }                                                    // \
                else if result.last == 124 { result.append(32) }                                                // |
                else if result.last == 0xac, result.dropLast().last == 0xc2 { result.removeLast(2) }            // ¬ in an AppleScript
                else if result.last != 10 { result.append(10) }
            default: result.append(sign)
            }
        }
        return Data(result)
    }

    /// c''url, c\url and $'\x63url' all mean curl. In an AppleScript, "cu" & "rl" does.
    /// Returns the lines that were written like this, in plain letters.
    static func undisguised(_ text: Data) -> Data {
        var result: [UInt8] = []
        for line in text.split(separator: 10) where line.contains(where: { $0 == 92 || $0 == 36 || isQuote($0) }) {
            let old = Array(line)
            var new: [UInt8] = [], place = 0, isDisguised = false
            while place < old.count {
                if let (letter, length) = numbered(old[place...]) {
                    new.append(letter)
                    place += length
                    isDisguised = true
                } else if let length = meaningless(old[place...]) {
                    place += length
                    if place < old.count, isWord(old[place]), let last = new.last, isWord(last) { isDisguised = true }
                } else {
                    new.append(old[place])
                    place += 1
                }
            }
            if isDisguised { result += [10] + new }
        }
        return Data(result)
    }

    /// A letter that is written as its number, such as \x63, \143 or \u0063. Or a space that is written as ${IFS}.
    private static func numbered(_ text: ArraySlice<UInt8>) -> (letter: UInt8, length: Int)? {
        if text.first == 36 { return text.starts(with: space) ? (32, space.count) : nil }
        guard text.first == 92 else { return nil }
        let code = text.dropFirst()
        let (start, length, base) = code.first == 120 ? (1, 2, 16) : code.starts(with: Array("u00".utf8)) ? (3, 2, 16) : (code.first == 48 ? 1 : 0, 3, 8)
        let digits = code.dropFirst(start).prefix(length)
        guard digits.count == length, let number = Int(String(decoding: digits, as: UTF8.self), radix: base), (32...126).contains(number) else { return nil }
        return (UInt8(number), 1 + start + length)
    }
    private static let space = Array("${IFS}".utf8)

    /// The length of something that means nothing between two letters.
    private static func meaningless(_ text: ArraySlice<UInt8>) -> Int? {
        let next = text.dropFirst().first
        switch text.first {
        case 92: return next.map(isWord) == true ? 1 : nil                                                      // \ before a letter
        case 36:                                                                                                // $'...' or $@ or $1
            guard let next else { return nil }
            return isQuote(next) ? 1 : next == 64 || next == 42 || (49...57).contains(next) ? 2 : nil
        case 34, 39:
            var rest = text.drop(while: isQuote)
            // In an AppleScript or in Python, the text may go on after & or +.
            let sign = rest.first == 32 ? rest.dropFirst() : rest
            if sign.first == 38 || sign.first == 43 {
                let more = sign.dropFirst().first == 32 ? sign.dropFirst(2) : sign.dropFirst()
                if more.first.map(isQuote) == true { rest = more.drop(while: isQuote) }
            }
            return text.count - rest.count
        default: return nil
        }
    }

    private static func isQuote(_ sign: UInt8) -> Bool { sign == 34 || sign == 39 }
    private static func isWord(_ sign: UInt8) -> Bool { (48...57).contains(sign) || (65...90).contains(sign) || (97...122).contains(sign) }

    // MARK: Hidden texts

    /// Stands for a whole program that was hidden in a script.
    static let hiddenProgram = "[a hidden program]"

    /// Thieves write their commands in base64 or in hexadecimal numbers, so that nobody can read them. This turns them back into text.
    static func hidden(in text: Data) -> Data {
        var found = Data(), packed = 0
        for word in withoutCuts(text).split(whereSeparator: { !isPartOfBase64[Int($0)] }) where word.count >= 16 && found.count < 512 * 1024 {
            guard var plain = fromHexadecimal(word) ?? fromBase64(word), !plain.isEmpty else { continue }
            if packed < 32, let unpacked = Unpacker.unpackSmall(plain, most: 4 << 20) { (plain, packed) = (unpacked, packed + 1) }
            if Program.isProgram(plain) { found += Data("\n\(hiddenProgram)\n".utf8); continue }
            // Anything else in base64 is a picture, a key, or was no base64 at all.
            let text = isCompiled(plain) ? plain : readable(plain)
            if text.count == plain.count || text.count >= 40 { found += [10] + ends(of: text) }
        }
        return found
    }

    /// The beginning, as far as it is text.
    private static func readable(_ data: Data) -> Data {
        var bytes = data.makeIterator(), decoder = UTF8(), count = 0
        while case .scalarValue(let sign) = decoder.decode(&bytes), sign.value >= 32 && sign.value != 127 || [9, 10, 13].contains(sign.value) { count += UTF8.width(sign) }
        return data.prefix(count)
    }

    /// Long base64 text is usually cut into lines, sometimes with quotes around each.
    private static func withoutCuts(_ text: Data) -> Data {
        var result: [UInt8] = [], length = 0, isCut = false
        for sign in text {
            if length >= 40, sign == 10 || sign == 32 || sign == 92 || isQuote(sign) { isCut = true; continue }
            if isCut { (length, isCut) = (0, false) }
            length = isPartOfBase64[Int(sign)] ? length + 1 : 0
            result.append(sign)
        }
        return Data(result)
    }

    private static let isPartOfBase64: [Bool] = {
        let signs = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8)
        return (0...255).map { signs.contains(UInt8($0)) }
    }()

    /// Four signs stand for three letters. The = signs at the end may be missing.
    private static func fromBase64(_ word: Data) -> Data? {
        Data(base64Encoded: Data(word) + Data(repeating: 61, count: (4 - word.count % 4) % 4)) ?? Data(base64Encoded: Data(word.prefix(word.count / 4 * 4)))
    }

    private static func fromHexadecimal(_ word: Data) -> Data? {
        guard word.count % 2 == 0 else { return nil }
        var result = Data(capacity: word.count / 2), first: UInt8?
        for sign in word {
            let value: UInt8
            switch sign {
            case 48...57: value = sign - 48
            case 65...70: value = sign - 55
            case 97...102: value = sign - 87
            default: return nil
            }
            if let half = first { result.append(half << 4 | value); first = nil } else { first = value }
        }
        return result
    }
}

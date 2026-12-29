import Foundation

/// Reads the list of files that macOS's own tar prints. The contents come from strangers, so nothing in it is trusted.
struct TarStream {
    struct Entry: Equatable { var name: String; var size: Int64; var isFile: Bool; var mayRun = false }
    struct Nonsense: Error {}

    private let source: (UnsafeMutableRawPointer, Int) -> Int
    private(set) var left: Int64 = 0            // bytes of the current file that were not read yet
    private var filling = 0                     // every file is filled up to a multiple of 512 bytes

    /// `source` works like read(): it returns fewer bytes than asked for only at the end.
    init(source: @escaping (UnsafeMutableRawPointer, Int) -> Int) { self.source = source }

    /// Reads the next bytes of the current file.
    mutating func read(into place: UnsafeMutableRawPointer, _ count: Int) -> Int {
        let wanted = Int(min(Int64(count), left))
        guard wanted > 0 else { return 0 }
        let got = max(0, source(place, wanted))
        left -= Int64(got)
        return got
    }

    /// Goes to the next file. nil at the end.
    mutating func next() throws -> Entry? {
        var longName: String?, longSize: Int64?
        while true {
            try skip(left + Int64(filling))
            guard let head = try block() else { return nil }
            if head.allSatisfy({ $0 == 0 }) { return nil }
            guard Self.isSumRight(head), let size = Self.number(head[124..<136]), size >= 0 else { throw Nonsense() }
            (left, filling) = (size, Int((512 - size % 512) % 512))
            switch head[156] {
            case UInt8(ascii: "x"):              // names and sizes that do not fit into the block below
                guard size <= 1 << 20 else { throw Nonsense() }
                var text = Data(count: Int(size))
                let got = text.withUnsafeMutableBytes { self.read(into: $0.baseAddress!, Int(size)) }
                guard got == Int(size) else { throw Nonsense() }
                let notes = Self.notes(text)
                (longName, longSize) = (notes["path"] ?? longName, notes["size"].flatMap { Int64($0) } ?? longSize)
            case UInt8(ascii: "g"): continue
            default:
                if let longSize {
                    guard longSize >= 0, longSize < 1 << 50 else { throw Nonsense() }
                    (left, filling) = (longSize, Int((512 - longSize % 512) % 512))
                }
                let folder = Self.text(head[345..<500]), name = Self.text(head[0..<100])
                let isFile = head[156] == UInt8(ascii: "0") || head[156] == 0
                if !isFile, longSize == nil, head[156] != UInt8(ascii: "7") { (left, filling) = (size, filling) }
                return Entry(name: longName ?? (folder.isEmpty ? name : folder + "/" + name), size: left, isFile: isFile, mayRun: (Self.number(head[100..<108]) ?? 0) & 0o111 != 0)
            }
        }
    }

    private mutating func skip(_ count: Int64) throws {
        var count = count
        var buffer = [UInt8](repeating: 0, count: count > 65_536 ? 1 << 20 : 65_536)
        while count > 0 {
            let got = source(&buffer, Int(min(count, Int64(buffer.count))))
            guard got > 0 else { throw Nonsense() }
            count -= Int64(got)
        }
        (left, filling) = (0, 0)
    }

    private func block() throws -> [UInt8]? {
        var block = [UInt8](repeating: 0, count: 512)
        let got = source(&block, 512)
        if got == 0 { return nil }
        guard got == 512 else { throw Nonsense() }
        return block
    }

    private static func isSumRight(_ head: [UInt8]) -> Bool {
        let sum = head.enumerated().reduce(Int64(0)) { $0 + Int64((148..<156).contains($1.offset) ? 32 : $1.element) }
        return number(head[148..<156]) == sum
    }

    /// Numbers are written in base 8, or in base 256 if they are large.
    static func number(_ bytes: ArraySlice<UInt8>) -> Int64? {
        if let first = bytes.first, first & 0x80 != 0 {
            var value: Int64 = Int64(first & 0x7f)
            for byte in bytes.dropFirst() {
                guard value < 1 << 50 else { return nil }
                value = value << 8 | Int64(byte)
            }
            return value
        }
        let digits = bytes.drop { $0 == 32 }.prefix { $0 != 0 && $0 != 32 }
        guard digits.count <= 16 else { return nil }
        var value: Int64 = 0
        for digit in digits {
            guard (48...55).contains(digit) else { return nil }
            value = value << 3 | Int64(digit - 48)
        }
        return value
    }

    private static func text(_ bytes: ArraySlice<UInt8>) -> String { String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self) }

    /// Lines such as "27 path=folder/file.txt", where 27 is the length of the line.
    static func notes(_ data: Data) -> [String: String] {
        var notes: [String: String] = [:], rest = Array(data)[...]
        while let space = rest.firstIndex(of: 32), let length = Int(String(decoding: rest[rest.startIndex..<space], as: UTF8.self)),
              length > space - rest.startIndex + 1, length <= rest.count {
            let end = rest.startIndex + length
            let line = rest[(space + 1)..<(end - 1)]
            if let equals = line.firstIndex(of: 61) { notes[String(decoding: line[line.startIndex..<equals], as: UTF8.self)] = String(decoding: line[(equals + 1)...], as: UTF8.self) }
            rest = rest[end...]
        }
        return notes
    }
}

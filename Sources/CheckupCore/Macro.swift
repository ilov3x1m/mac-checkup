import Foundation

/// Reads macros: small programs inside Word, Excel and PowerPoint files.
///
/// Office stores the text of a macro packed in a way of its own, which Microsoft describes in the document "MS-OVBA".
enum Macro {
    /// Files from before 2007 are kept in this format, and so are the macros inside newer files.
    static func mayHaveMacros(_ data: Data) -> Bool { data.starts(with: [0xd0, 0xcf, 0x11, 0xe0]) }

    /// The text of every macro starts with "Attribute VB_Name", and its first letters are always readable. The zeros
    /// say that the next eight letters are not packed.
    private static let beginning = Data([0]) + Data("Attribut".utf8) + Data([0]) + Data("e VB_Nam".utf8)

    /// The text of all macros, or nothing if there are none.
    static func text(in data: Data, most: Int = 1 << 20) -> Data {
        var text: [UInt8] = [], place = data.startIndex
        while text.count < most, let found = data.range(of: beginning, in: place..<data.endIndex) {
            place = found.upperBound
            guard found.lowerBound >= data.startIndex + 3 else { continue }
            data.withUnsafeBytes { unpack($0, from: found.lowerBound - data.startIndex - 3, to: &text, most: most) }
            text.append(10)
        }
        return Data(text)
    }

    /// The text comes in blocks. In each of them, a piece that appeared before is replaced by its place and length.
    static func unpack(_ data: UnsafeRawBufferPointer, from start: Int = 0, to text: inout [UInt8], most: Int = 1 << 20) {
        func number(_ place: Int) -> Int { Int(data[place]) | (Int(data[place + 1]) << 8) }
        guard start < data.count, data[start] == 1 else { return }
        var place = start + 1
        while place + 2 <= data.count, text.count < most {
            let header = number(place), end = min(place + (header & 0xfff) + 3, data.count), blockStart = text.count
            guard header & 0x7000 == 0x3000 else { return }
            place += 2
            if header & 0x8000 == 0 {                               // this block is not packed
                text += data[place..<max(place, end)]
                place = max(place, end)
                continue
            }
            while place < end {
                let kinds = data[place]                             // one bit for each of the next eight: a letter or a piece
                place += 1
                for bit in 0..<8 where place < end {
                    if (kinds >> bit) & 1 == 0 { text.append(data[place]); place += 1; continue }
                    let done = text.count - blockStart
                    guard place + 2 <= end, (1...4096).contains(done) else { return }
                    var bits = 4                                    // the more text there is, the more bits the place needs
                    while 1 << bits < done { bits += 1 }
                    let piece = number(place), length = (piece & (0xffff >> bits)) + 3, back = (piece >> (16 - bits)) + 1
                    guard back <= done else { return }
                    for _ in 0..<length { text.append(text[text.count - back]) }
                    place += 2
                }
            }
        }
    }
}

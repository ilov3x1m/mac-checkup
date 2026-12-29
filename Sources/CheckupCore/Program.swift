import Foundation

/// A first look at a program file without starting it.
enum Program {
    /// Mac programs begin with one of a few fixed numbers. The first bytes of a file are enough to tell.
    static func isProgram(_ data: Data) -> Bool {
        data.count > 4096 && data.withUnsafeBytes { isSingle($0, 0) || numberOfParts($0) > 0 }
    }

    /// Does it carry the signature of a known developer? This only sees whether there is one, which is all that can
    /// be done inside a zip file. Whether it is genuine shows when macOS checks the unpacked file.
    static func hasMaker(_ data: Data) -> Bool {
        data.withUnsafeBytes { file in
            let parts = parts(of: file)
            return !parts.isEmpty && parts.allSatisfy { hasMaker(file, $0) }
        }
    }

    private static func hasMaker(_ file: UnsafeRawBufferPointer, _ start: Int) -> Bool {
        guard let kind = number(file, start), let commands = number(file, start + 16), commands < 10_000 else { return false }
        var place = start + (kind == 0xfeed_facf ? 32 : 28)
        for _ in 0..<commands {
            guard let kind = number(file, place), let size = number(file, place + 4), size >= 8 else { return false }
            if kind == 0x1d {                                                           // LC_CODE_SIGNATURE
                guard let offset = number(file, place + 8) else { return false }
                return holdsCertificates(file, start + Int(offset))
            }
            place += Int(size)
        }
        return false
    }

    private static func isSingle(_ file: UnsafeRawBufferPointer, _ place: Int) -> Bool { [0xfeed_facf, 0xfeed_face].contains(number(file, place)) }

    /// A "universal" file holds one program for each kind of processor. Java files begin alike, but with a larger number.
    private static func numberOfParts(_ file: UnsafeRawBufferPointer) -> Int {
        guard let first = number(file, 0, swapped: true), first == 0xcafe_babe || first == 0xcafe_babf, let count = number(file, 4, swapped: true), count <= 20 else { return 0 }
        return Int(count)
    }

    /// Where the programs in this file begin.
    private static func parts(of file: UnsafeRawBufferPointer) -> [Int] {
        if isSingle(file, 0) { return [0] }
        let isLarge = number(file, 0, swapped: true) == 0xcafe_babf
        return (0..<numberOfParts(file)).compactMap { number(file, 8 + (isLarge ? $0 * 32 + 12 : $0 * 20 + 8), swapped: true).map(Int.init) }.filter { isSingle(file, $0) }
    }

    private static func holdsCertificates(_ file: UnsafeRawBufferPointer, _ start: Int) -> Bool {
        guard number(file, start, swapped: true) == 0xfade_0cc0, let count = number(file, start + 8, swapped: true), count < 100 else { return false }
        for entry in 0..<Int(count) {
            guard let kind = number(file, start + 12 + entry * 8, swapped: true), let offset = number(file, start + 16 + entry * 8, swapped: true) else { return false }
            if kind == 0x10000, let size = number(file, start + Int(offset) + 4, swapped: true) { return size > 8 }
        }
        return false
    }

    private static func number(_ file: UnsafeRawBufferPointer, _ place: Int, swapped: Bool = false) -> UInt32? {
        guard place >= 0, place + 4 <= file.count else { return nil }
        let value = file.loadUnaligned(fromByteOffset: place, as: UInt32.self)
        return swapped ? value.byteSwapped : value
    }

    /// Pictures, films, music, fonts and databases. They cannot run, so a sweep of everything skips them.
    static func cannotRun(_ start: Data) -> Bool {
        // A script may begin like a picture and still run. But all real ones of these contain zeros, and a script does not.
        guard start.contains(0) else { return false }
        let starts: [[UInt8]] = [[0xff, 0xd8, 0xff], [0x89, 0x50, 0x4e, 0x47], Array("GIF8".utf8), Array("RIFF".utf8), Array("ID3".utf8), Array("OggS".utf8), Array("fLaC".utf8), Array("8BPS".utf8),
                                 Array("SQLite format 3".utf8), Array("OTTO".utf8), Array("ttcf".utf8), [0, 1, 0, 0, 0], Array("wOF".utf8), [0x49, 0x49, 0x2a, 0], [0x4d, 0x4d, 0, 0x2a]]
        return starts.contains { start.starts(with: $0) } || start.dropFirst(4).starts(with: Array("ftyp".utf8))
    }
}

import Compression
import Darwin
import Foundation
import zlib

/// Looks inside zip files, installers, disk images and other packed files, also when they are packed several times.
///
/// Packed files can be built to trick the program that opens them. So macOS's own tar does the opening, locked
/// into a sandbox where it can neither see your files nor save any. Nothing that comes out is ever started.
final class Unpacker {
    struct Limits {
        var bytes: Int64 = 4 << 30              // of one packed file, once unpacked
        var files = 50_000
        var depth = 5                           // a zip in a zip in a zip...
        var seconds = 120.0
        var largestFile = Int(Sweep.largestFile)
    }

    /// Why something could not be looked at completely.
    enum Gap: String, CaseIterable, Comparable {
        case locked = "locked with a password"
        case licence = "opens only after you accept a licence"
        case tooLarge = "too large or too nested to look at completely"
        case damaged = "damaged, or packed in an unknown way"
        static func < (a: Gap, b: Gap) -> Bool { allCases.firstIndex(of: a)! < allCases.firstIndex(of: b)! }
    }

    private(set) var gaps: Set<Gap> = []
    private(set) var files = 0
    /// Apps on a disk image together with their makers.
    private(set) var apps: [(name: String, signer: Signer)] = []
    /// Called while a disk image is still open, with its folder and its place: "" or "outer.zip/image.dmg/".
    var beforeClosing: (String, String) -> Void = { _, _ in }

    private let limits: Limits
    private let visit: (String, Data, Bool) -> Void
    private let isStopped: () -> Bool
    private let deadline: Date
    private var bytes: Int64 = 0

    /// `visit` receives every file that is found: its place inside, its contents, and whether it is marked as a program.
    init(limits: Limits = Limits(), isStopped: @escaping () -> Bool = { false }, visit: @escaping (String, Data, Bool) -> Void) {
        (self.limits, self.isStopped, self.visit) = (limits, isStopped, visit)
        deadline = Date().addingTimeInterval(limits.seconds)
    }

    // MARK: What is packed?

    enum Kind: Equatable { case files, oneFile, installerPart, diskImage }

    /// Decides by the contents, because a name can lie. `end` holds the last 512 bytes.
    static func kind(start: Data, end: Data) -> Kind? {
        func begins(_ bytes: [UInt8], at place: Int = 0) -> Bool { start.count >= place + bytes.count && start.dropFirst(place).prefix(bytes.count).elementsEqual(bytes) }
        if end.count == 512, end.prefix(4).elementsEqual("koly".utf8) || begins(Array("encrcdsa".utf8)) { return .diskImage }
        if begins(Array("pbzx".utf8)) { return .installerPart }
        // gzip, bzip2, xz and the old Unix "compress" may hold one file or many
        if begins([0x1f, 0x8b]) || begins(Array("BZh".utf8)) || begins([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0]) || begins([0x1f, 0x9d]) { return .oneFile }
        let many: [[UInt8]] = [[0x50, 0x4b, 3, 4], [0x50, 0x4b, 5, 6], [0x50, 0x4b, 7, 8],                                 // zip
                               [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], Array("Rar!".utf8), Array("xar!".utf8), Array("MSCF".utf8),
                               Array("!<arch>\n".utf8), Array("070701".utf8), Array("070702".utf8), Array("070707".utf8)]
        if many.contains(where: { begins($0) }) || begins(Array("ustar".utf8), at: 257) || begins(Array("CD001".utf8), at: 32_769) { return .files }
        // Disk images that are not packed at all: with a list of parts (GPT or Apple's older kind), a bare APFS or HFS+ drive, or a growing one
        if begins(Array("EFI PART".utf8), at: 512) || begins(Array("ER".utf8)) && begins(Array("PM".utf8), at: 512) || begins(Array("NXSB".utf8), at: 32)
            || begins([0x48, 0x2b, 0, 4], at: 1024) || begins([0x48, 0x58, 0, 5], at: 1024) || begins(Array("sprs".utf8)) { return .diskImage }
        return nil
    }

    /// One kind of disk image is a folder, although Finder shows it as a file.
    static func isImageFolder(_ path: String) -> Bool { path.lowercased().hasSuffix(".sparsebundle") }

    static func kind(of data: Data) -> Kind? { kind(start: data.prefix(33_000), end: data.suffix(512)) }

    static func kind(ofFile path: String) -> Kind? {
        let file = Darwin.open(path, O_RDONLY | O_NONBLOCK)
        guard file >= 0 else { return nil }
        defer { close(file) }
        return kind(of: file)
    }

    private static func kind(of file: Int32) -> Kind? {
        var info = stat()
        guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size > 20 else { return nil }
        var start = [UInt8](repeating: 0, count: 33_000), end = [UInt8](repeating: 0, count: 512)
        let got = pread(file, &start, start.count, 0), last = pread(file, &end, 512, max(0, info.st_size - 512))
        guard got > 0, last > 0 else { return nil }
        return kind(start: Data(start[0..<got]), end: Data(end[0..<last]))
    }

    // MARK: Opening

    /// Returns false if this is not a packed file.
    @discardableResult
    func open(_ path: String) -> Bool {
        if Self.isImageFolder(path) { openDiskImage(-1, path, "", 1); return true }
        let file = Darwin.open(path, O_RDONLY | O_NONBLOCK)
        guard file >= 0 else { return false }
        defer { close(file) }
        guard let kind = Self.kind(of: file) else { return false }
        open(file, kind, path: path, place: "", name: (path as NSString).lastPathComponent, depth: 1)
        return true
    }

    private var isOver: Bool {
        if isStopped() { return true }
        if files >= limits.files || bytes >= limits.bytes || Date() > deadline { gaps.insert(.tooLarge); return true }
        return false
    }

    /// `place` is where we are inside the outermost file: "" or "folder/inner.zip".
    private func open(_ file: Int32, _ kind: Kind, path: String?, place: String, name: String, depth: Int) {
        guard !isOver else { return }
        guard depth <= limits.depth else { gaps.insert(.tooLarge); return }
        switch kind {
        case .files: listFiles(file, place, depth)
        case .oneFile:
            // Starting a tool takes a hundredth of a second, which adds up to minutes if there are thousands of small files.
            guard let plain = Self.unpackSmall(file) else {
                if !listFiles(file, place, depth, mayBeOneFile: true) { unpackOne(file, place, name, depth) }
                return
            }
            bytes += Int64(plain.count)
            if plain.count > 262, plain[257..<262].elementsEqual("ustar".utf8) {
                guard let files = FileMemory.namelessFile() else { gaps.insert(.tooLarge); return }
                defer { close(files) }
                guard plain.withUnsafeBytes({ FileMemory.write($0.baseAddress!, $0.count, to: files) }) else { gaps.insert(.tooLarge); return }
                listFiles(files, place, depth)
            } else if !plain.isEmpty { found(plain, Self.join(place, Self.plainName(name)), depth) }
        case .installerPart: unpackInstallerPart(file, place, name, depth)
        case .diskImage: openDiskImage(file, path, place, depth)
        }
    }

    /// Something was found inside. It may be packed again.
    private func found(_ data: Data, _ place: String, _ depth: Int, mayRun: Bool = false) {
        files += 1
        visit(place, data, mayRun)
        guard let kind = Self.kind(of: data) else { return }
        guard let file = FileMemory.namelessFile() else { gaps.insert(.tooLarge); return }
        defer { close(file) }
        guard data.withUnsafeBytes({ FileMemory.write($0.baseAddress!, $0.count, to: file) }) else { gaps.insert(.tooLarge); return }
        open(file, kind, path: nil, place: place, name: (place as NSString).lastPathComponent, depth: depth + 1)
    }

    private static func join(_ place: String, _ name: String) -> String {
        let name = name.hasPrefix("./") ? String(name.dropFirst(2)) : name
        return place.isEmpty ? name : place + "/" + name
    }

    /// Zip, tar, 7z, rar, xar, cpio, iso... Returns false if it holds a single file without a name, which is only possible for .gz and the like.
    @discardableResult
    private func listFiles(_ file: Int32, _ place: String, _ depth: Int, mayBeOneFile: Bool = false) -> Bool {
        guard let source = SandboxedTool("/usr/bin/tar", ["-cf", "-", "--format", "pax", "@-"], input: file, deadline: deadline, isStopped: isStopped) else { gaps.insert(.damaged); return true }
        var tar = TarStream { source.read($0, $1) }
        var isEmpty = true
        do {
            while let entry = try tar.next() {
                isEmpty = false
                if isOver { source.stop(); return true }
                guard entry.isFile, entry.size > 0 else { continue }
                take(entry, &tar, Self.join(place, entry.name), depth)
            }
        } catch { if !isStopped(), Date() <= deadline { gaps.insert(.damaged) } }
        let worked = source.finish()
        if isEmpty, mayBeOneFile, !source.isLocked { return false }
        if source.isLocked { gaps.insert(.locked) }
        else if !worked, !isStopped() { gaps.insert(Date() > deadline ? .tooLarge : .damaged) }
        return true
    }

    private func take(_ entry: TarStream.Entry, _ tar: inout TarStream, _ place: String, _ depth: Int) {
        bytes += entry.size
        if entry.size <= limits.largestFile {
            let data = FileMemory.data(size: Int(entry.size)) { memory in Self.fill(memory, Int(entry.size), &tar) }
            if let data { found(data, place, depth, mayRun: entry.mayRun) } else { gaps.insert(.tooLarge) }
            return
        }
        // Too large for the rules, but a large packed file still has to be opened.
        var start = [UInt8](repeating: 0, count: 33_000)
        let got = Self.fill(&start, start.count, &tar)
        let isPacked = Self.kind(start: Data(start[0..<got]), end: Data()) != nil || entry.name.lowercased().hasSuffix(".dmg")
        guard isPacked, bytes <= limits.bytes, let file = FileMemory.namelessFile() else { gaps.insert(.tooLarge); return }
        defer { close(file) }
        var buffer = [UInt8](repeating: 0, count: 1 << 20), count = got
        guard FileMemory.write(start, got, to: file) else { gaps.insert(.tooLarge); return }
        while count > 0 {
            count = tar.read(into: &buffer, buffer.count)
            guard count == 0 || FileMemory.write(buffer, count, to: file), !isOver else { gaps.insert(.tooLarge); return }
        }
        guard let kind = Self.kind(of: file) else { gaps.insert(.tooLarge); return }
        open(file, kind, path: nil, place: place, name: (place as NSString).lastPathComponent, depth: depth + 1)
    }

    private static func fill(_ memory: UnsafeMutableRawPointer, _ size: Int, _ tar: inout TarStream) -> Int {
        var done = 0
        while done < size {
            let got = tar.read(into: memory + done, size - done)
            if got == 0 { break }
            done += got
        }
        return done
    }

    /// "script.sh.gz"
    private func unpackOne(_ file: Int32, _ place: String, _ name: String, _ depth: Int) {
        guard let source = SandboxedTool("/usr/bin/gzip", ["-dc"], input: file, deadline: deadline, isStopped: isStopped) else { gaps.insert(.damaged); return }
        let most = Int(min(Int64(limits.largestFile), max(0, limits.bytes - bytes))) + 1
        let data = FileMemory.data(size: most) { source.read($0, most) }
        guard let data, data.count < most else { source.stop(); gaps.insert(.tooLarge); return }
        bytes += Int64(data.count)
        if !source.finish(), !isStopped() { gaps.insert(.damaged) }
        if !data.isEmpty { found(data, Self.join(place, Self.plainName(name)), depth) }
    }

    private static func plainName(_ name: String) -> String {
        ["gz", "bz2", "xz", "z"].contains((name as NSString).pathExtension.lowercased()) ? (name as NSString).deletingPathExtension : name
    }

    /// Unpacks a small .gz file without a tool. nil if it is not small or in any way unusual; then the tool takes over.
    private static func unpackSmall(_ file: Int32) -> Data? {
        var info = stat()
        guard fstat(file, &info) == 0, info.st_size <= smallFile, let data = FileMemory.data(size: Int(info.st_size), fill: { pread(file, $0, Int(info.st_size), 0) }) else { return nil }
        return unpackSmall(data)
    }
    private static let smallFile = 4 << 20

    static func unpackSmall(_ data: Data, most: Int = 16 << 20) -> Data? {
        guard data.starts(with: [0x1f, 0x8b]), data.count <= smallFile else { return nil }
        var stream = z_stream()
        guard inflateInit2_(&stream, 15 + 16, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else { return nil }        // 16: with the header of a .gz file
        defer { inflateEnd(&stream) }
        return data.withUnsafeBytes { packed -> Data? in
            stream.next_in = UnsafeMutablePointer(mutating: packed.bindMemory(to: UInt8.self).baseAddress)
            stream.avail_in = UInt32(packed.count)
            var result = Data(), piece = [UInt8](repeating: 0, count: 256 << 10)
            while true {
                let status = piece.withUnsafeMutableBufferPointer { room -> Int32 in
                    (stream.next_out, stream.avail_out) = (room.baseAddress, UInt32(room.count))
                    return inflate(&stream, Z_NO_FLUSH)
                }
                result.append(contentsOf: piece[0..<(piece.count - Int(stream.avail_out))])
                guard result.count <= most else { return nil }
                // Something behind the end is a second file, or a trick.
                if status == Z_STREAM_END { return stream.avail_in == 0 ? result : nil }
                if status != Z_OK { return nil }
            }
        }
    }

    /// Newer installers from Apple's tools cut their contents into pieces and pack each one separately.
    private func unpackInstallerPart(_ file: Int32, _ place: String, _ name: String, _ depth: Int) {
        guard let result = FileMemory.namelessFile() else { gaps.insert(.tooLarge); return }
        defer { close(result) }
        var offset: off_t = 12
        func number() -> Int? {
            var bytes = [UInt8](repeating: 0, count: 8)
            guard pread(file, &bytes, 8, offset) == 8 else { return nil }
            offset += 8
            let value = bytes.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
            return value > 0 && value <= 64 << 20 ? Int(value) : nil
        }
        while let size = number(), let packed = number() {
            guard !isOver else { return }
            let piece = FileMemory.data(size: packed) { let got = pread(file, $0, packed, offset); return got == packed ? got : nil }
            offset += off_t(packed)
            guard let piece else { gaps.insert(.damaged); break }
            var plain: Data? = piece
            if piece.starts(with: [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0]) {
                plain = FileMemory.data(size: size) { memory in
                    let got = piece.withUnsafeBytes { compression_decode_buffer(memory.assumingMemoryBound(to: UInt8.self), size, $0.bindMemory(to: UInt8.self).baseAddress!, packed, nil, COMPRESSION_LZMA) }
                    return got == size ? got : nil
                }
            }
            guard let plain, plain.withUnsafeBytes({ FileMemory.write($0.baseAddress!, $0.count, to: result) }) else { gaps.insert(.damaged); break }
            bytes += Int64(plain.count)
        }
        guard let kind = Self.kind(of: result) else { gaps.insert(.damaged); return }
        open(result, kind, path: nil, place: place, name: name, depth: depth + 1)
    }

    // MARK: Disk images

    static let folderName = "mac-checkup-image-"
    /// Without links in it, because macOS lists the files under their real names.
    private static let temporaryFolder: String = {
        guard let real = realpath(NSTemporaryDirectory(), nil) else { return NSTemporaryDirectory() }
        defer { free(real) }
        return String(cString: real) + "/"
    }()

    /// macOS opens the image, invisibly and read-only. Nothing on it is started.
    private func openDiskImage(_ file: Int32, _ path: String?, _ place: String, _ depth: Int) {
        let folder = Self.temporaryFolder + Self.folderName + "\(getpid())-" + UUID().uuidString
        guard (try? FileManager.default.createDirectory(atPath: folder + "/disk", withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])) != nil else { gaps.insert(.damaged); return }
        defer { try? FileManager.default.removeItem(atPath: folder) }
        var image = folder + "/image." + (path.map { ($0 as NSString).pathExtension } ?? "dmg")
        if let path {
            // macOS cannot open the same image twice, and you may want to open it right now. So a copy is opened. On the
            // same drive, a copy takes neither time nor space.
            if clonefile(path, image, 0) == 0 { chflags(image, 0) } else { image = path }
        } else {                        // it was inside another file, and macOS can only open images that have a name
            guard Self.copy(file, to: image) else { gaps.insert(.tooLarge); return }
        }
        let tool = "/usr/bin/hdiutil"
        // Ask first: opening a locked image would show a password window.
        let answer = Shell.run(tool, ["isencrypted", image], timeout: 20) ?? ""
        guard answer.contains("encrypted: NO") else { gaps.insert(answer.contains("encrypted: YES") ? .locked : .damaged); return }
        if Shell.run(tool, ["imageinfo", "-plist", image], timeout: 20)?.contains(#/<key>Software License Agreement</key>\s*<true/>/#) == true { gaps.insert(.licence); return }
        let disk = folder + "/disk"
        defer { Self.eject(disk) }
        _ = Shell.run(tool, ["attach", "-readonly", "-nobrowse", "-noautoopen", "-noverify", "-noautofsck", "-mountpoint", disk, image], timeout: min(60, max(5, deadline.timeIntervalSinceNow)))
        guard Self.isOpen(disk) else { gaps.insert(.damaged); return }

        let list = Sweep.files(in: [disk], wholeApps: true, most: limits.files, isStopped: { self.isOver })
        if list.isCut || list.tooBig > 0 { gaps.insert(.tooLarge) }
        if !list.refused.isEmpty || list.unreadable > 0 { gaps.insert(.damaged) }
        for item in list.files where !isOver {
            autoreleasepool {
                guard let data = FileMemory.contents(of: item) else { gaps.insert(.damaged); return }
                bytes += Int64(data.count)
                found(data, Self.join(place, String(item.dropFirst(disk.count + 1))), depth, mayRun: FileManager.default.isExecutableFile(atPath: item))
            }
        }
        apps += Self.apps(on: disk).map { ($0, Signer.of(disk + "/" + $0)) }
        beforeClosing(disk, place.isEmpty ? "" : place + "/")
    }

    /// Hardly any image holds more than one. The limit keeps a hostile one from taking hours.
    static func apps(on disk: String) -> [String] { Array(((try? FileManager.default.contentsOfDirectory(atPath: disk)) ?? []).filter(Sweep.isApp).sorted().prefix(20)) }

    /// An opened image is a drive of its own.
    private static func isOpen(_ folder: String) -> Bool {
        var inside = stat(), outside = stat()
        return stat(folder, &inside) == 0 && stat((folder as NSString).deletingLastPathComponent, &outside) == 0 && inside.st_dev != outside.st_dev
    }

    private static func eject(_ disk: String) {
        for wait in [0.2, 0.5, 1, 2] where isOpen(disk) {
            _ = Shell.run("/usr/bin/hdiutil", ["detach", disk, "-force"], timeout: 20)
            if isOpen(disk) { Thread.sleep(forTimeInterval: wait) }
        }
    }

    /// If the app was ended in the middle of a disk image, it is still open. Called when the app starts.
    static func closeLeftovers() {
        let folder = temporaryFolder
        for name in (try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? [] where name.hasPrefix(folderName) {
            // Another copy of this program may be using it right now.
            if let owner = name.dropFirst(folderName.count).split(separator: "-").first.flatMap({ pid_t($0) }), owner != getpid(), kill(owner, 0) == 0 { continue }
            eject(folder + name + "/disk")
            try? FileManager.default.removeItem(atPath: folder + name)
        }
    }

    private static func copy(_ file: Int32, to path: String) -> Bool {
        let target = Darwin.open(path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        guard target >= 0 else { return false }
        defer { Darwin.close(target) }
        var buffer = [UInt8](repeating: 0, count: 1 << 20), offset: off_t = 0
        while true {
            let count = pread(file, &buffer, buffer.count, offset)
            if count <= 0 { return count == 0 }
            guard FileMemory.write(buffer, count, to: target) else { return false }
            offset += off_t(count)
        }
    }
}

/// tar or gzip, locked in: it gets one open file, may print the result, and can do nothing else.
final class SandboxedTool {
    private(set) var errors = ""
    private(set) var isLocked = false
    private let process = Process(), output = Pipe(), problems = Pipe()
    private let deadline: Date, isStopped: () -> Bool

    private static let rules = """
    (version 1)
    (deny default)
    (allow process-exec (literal "/usr/bin/tar") (literal "/usr/bin/bsdtar") (literal "/usr/bin/gzip"))
    (allow file-read* (literal "/") (subpath "/usr/lib") (subpath "/usr/share/locale") (subpath "/System") (literal "/usr/bin/tar")
        (literal "/usr/bin/bsdtar") (literal "/usr/bin/gzip") (literal "/dev/null") (literal "/dev/random") (literal "/dev/urandom"))
    (allow file-read-metadata)
    (allow sysctl-read)
    (allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo"))
    """

    init?(_ tool: String, _ arguments: [String], input: Int32, deadline: Date, isStopped: @escaping () -> Bool) {
        (self.deadline, self.isStopped) = (deadline, isStopped)
        lseek(input, 0, SEEK_SET)
        process.executableURL = URL(fileURLWithPath: "/usr/bin/sandbox-exec")
        process.arguments = ["-p", Self.rules, tool] + arguments
        process.environment = ["LC_ALL": "en_US.UTF-8"]
        process.currentDirectoryURL = URL(fileURLWithPath: "/")
        process.standardInput = FileHandle(fileDescriptor: input, closeOnDealloc: false)
        (process.standardOutput, process.standardError) = (output, problems)
        do { try process.run() } catch { return nil }
    }

    /// Fills the place completely, unless the end comes first.
    func read(_ place: UnsafeMutableRawPointer, _ count: Int) -> Int {
        let out = output.fileHandleForReading.fileDescriptor, bad = problems.fileHandleForReading.fileDescriptor
        var done = 0, hasProblems = true
        while done < count {
            if isLocked || isStopped() || Date() > deadline { stop(); break }
            var waits = [pollfd(fd: out, events: Int16(POLLIN), revents: 0), pollfd(fd: hasProblems ? bad : -1, events: Int16(POLLIN), revents: 0)]
            guard poll(&waits, 2, 200) > 0 else { continue }
            if waits[1].revents != 0 { hasProblems = readProblems() }
            if waits[0].revents != 0 {
                let got = Darwin.read(out, place + done, count - done)
                if got <= 0 { break }
                done += got
            }
        }
        return done
    }

    /// tar asks for a password again and again instead of giving up, so this has to be noticed.
    private func readProblems() -> Bool {
        var buffer = [UInt8](repeating: 0, count: 4096)
        let got = Darwin.read(problems.fileHandleForReading.fileDescriptor, &buffer, buffer.count)
        guard got > 0 else { return false }
        if errors.count < 20_000 { errors += String(decoding: buffer[0..<got], as: UTF8.self) }
        if errors.contains(#/(?i)passphrase|encrypt|crypto/#) { isLocked = true }
        return true
    }

    func stop() { if process.isRunning { kill(process.processIdentifier, SIGKILL) } }

    /// Waits for the end. True if the tool was content.
    func finish() -> Bool {
        if isLocked { stop() }
        // Anything still in the way would keep the tool from ending.
        var rest = [UInt8](repeating: 0, count: 65_536)
        while !isLocked, read(&rest, rest.count) > 0 {}
        // By now it has nothing left to do. If a broken file has confused it, it may still not end by itself.
        let end = DispatchWorkItem(block: stop)
        DispatchQueue.global().asyncAfter(deadline: .now() + 10, execute: end)
        while readProblems() {}
        process.waitUntilExit()
        end.cancel()
        return !isLocked && process.terminationReason == .exit && process.terminationStatus == 0
    }

    deinit { stop() }
}

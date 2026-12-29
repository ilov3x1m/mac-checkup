import Darwin
import Foundation

/// Memory of its own for each file, which goes back to macOS as soon as the file is done.
/// (Ordinary memory would stay reserved for the app: hundreds of megabytes after a sweep.)
enum FileMemory {
    /// `fill` puts up to `size` bytes at the given place and returns how many, or nil if that failed.
    static func data(size: Int, fill: (UnsafeMutableRawPointer) -> Int?) -> Data? {
        guard size > 0 else { return Data() }
        guard let memory = mmap(nil, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0), memory != MAP_FAILED else { return nil }
        guard let count = fill(memory), count >= 0 else { munmap(memory, size); return nil }
        return Data(bytesNoCopy: memory, count: min(count, size), deallocator: .custom { start, _ in munmap(start, size) })
    }

    /// Reads a whole file. nil if macOS refuses. (Mapping the file instead of reading it would crash
    /// if another app shortened it meanwhile.)
    static func contents(of path: String) -> Data? {
        let file = open(path, O_RDONLY | O_NONBLOCK)        // "nonblock": never wait for something that is not a real file
        guard file >= 0 else { return nil }
        defer { close(file) }
        var info = stat()
        guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return nil }
        return data(size: Int(info.st_size)) { memory in
            var done = 0
            while done < Int(info.st_size) {
                let count = read(file, memory + done, Int(info.st_size) - done)
                if count < 0 { return nil }
                if count == 0 { break }          // the file became shorter while we were reading
                done += count
            }
            return done
        }
    }

    /// Opens a real file. Nothing else: reading a "named pipe", which looks like a file, could take for ever.
    static func handle(of path: String) -> FileHandle? {
        let file = open(path, O_RDONLY | O_NONBLOCK)
        guard file >= 0 else { return nil }
        var info = stat()
        guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { close(file); return nil }
        return FileHandle(fileDescriptor: file, closeOnDealloc: true)
    }

    /// A temporary file that nobody else can find: its name is removed at once, and it vanishes when it is closed.
    static func namelessFile() -> Int32? {
        var name = Array((NSTemporaryDirectory() + "mac-checkup-XXXXXX").utf8CString)
        let file = mkstemp(&name)
        guard file >= 0 else { return nil }
        unlink(name)
        _ = fcntl(file, F_SETFD, FD_CLOEXEC)
        return file
    }

    /// Writes everything, however many steps that takes. False if the drive is full.
    static func write(_ start: UnsafeRawPointer, _ count: Int, to file: Int32) -> Bool {
        var done = 0
        while done < count {
            let step = Darwin.write(file, start + done, count - done)
            if step <= 0 { return false }
            done += step
        }
        return true
    }
}

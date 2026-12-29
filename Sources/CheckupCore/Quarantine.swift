import Darwin
import Foundation

/// Locks suspicious files away so that they can do no harm, and brings them back if that was a mistake.
public struct Quarantine: Sendable {
    public struct Item: Codable, Identifiable, Equatable, Sendable {
        public let id: String
        public let path: String             // where it was
        public let reason: String
        public let date: Date
        let permissions: Int
        var flags: UInt32?                  // for example "locked", which Finder can do as well
        public var name: String { (path as NSString).lastPathComponent }        // may contain odd letters, see "visible"
    }

    public struct Problem: LocalizedError, Equatable {
        public let errorDescription: String?
        init(_ text: String) { errorDescription = text }
    }

    let folder: String
    public init(folder: String = NSHomeDirectory() + "/Library/Application Support/Mac Checkup/Quarantine") { self.folder = folder }

    private func place(_ id: String) -> String { folder + "/" + id }
    private func file(_ id: String) -> String { place(id) + "/file" }

    /// Newest first
    public func items() -> [Item] {
        ((try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []).compactMap { id in
            guard let data = FileManager.default.contents(atPath: place(id) + "/info.json"), let item = try? JSONDecoder().decode(Item.self, from: data), item.id == id, exists(file(id)) else { return nil }
            return item
        }.sorted { $0.date > $1.date }
    }

    /// Moves a file here. A file inside an app takes the whole app with it, because the rest would not work any more.
    @discardableResult
    public func add(_ path: String, reason: String) throws -> Item {
        let target = Sweep.app(around: path) ?? path, name = target.fileName
        var info = stat()
        guard lstat(target, &info) == 0 else { throw Problem("\(name) is not there any more.") }
        let isFile = info.st_mode & S_IFMT == S_IFREG, isApp = info.st_mode & S_IFMT == S_IFDIR && target.hasSuffix(".app")
        guard isFile || isApp, Self.mayMove(target, ownApp: Bundle.main.bundlePath, folder: folder) else { throw Problem("\(name) cannot be moved to quarantine.") }

        Programs.stop(target)
        if target.hasPrefix(NSHomeDirectory() + "/Library/LaunchAgents/") { _ = Shell.run("/bin/launchctl", ["bootout", "gui/\(getuid())", target]) }
        // Some viruses mark their files as unchangeable.
        let locks = info.st_flags & UInt32(UF_IMMUTABLE | UF_APPEND)
        if locks != 0 { lchflags(target, info.st_flags & ~locks) }

        let item = Item(id: UUID().uuidString, path: target, reason: reason, date: Date(), permissions: Int(info.st_mode & 0o7777), flags: locks == 0 ? nil : info.st_flags)
        do {
            try FileManager.default.createDirectory(atPath: place(item.id), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try JSONEncoder().encode(item).write(to: URL(fileURLWithPath: place(item.id) + "/info.json"))
            // An app without write permission cannot be moved, because its folder has to change.
            if isApp { chmod(target, 0o700) }
            try FileManager.default.moveItem(atPath: target, toPath: file(item.id))
        } catch {
            if isApp { chmod(target, info.st_mode & 0o7777) }
            if locks != 0 { lchflags(target, info.st_flags) }
            try? FileManager.default.removeItem(atPath: place(item.id))
            throw Problem("macOS did not let Mac Checkup move \(name). It probably belongs to an administrator: move it to the Trash in Finder, which will ask for your password.")
        }
        chmod(file(item.id), 0)             // nobody can open or start it now
        return item
    }

    /// Never anything that belongs to macOS or to Mac Checkup itself.
    static func mayMove(_ path: String, ownApp: String, folder: String) -> Bool {
        path.hasPrefix("/") && !Programs.isPartOfMacOS(path) && path != ownApp && !path.hasPrefix(ownApp + "/") && !path.hasPrefix(folder + "/") && path != folder
    }

    /// Puts a file back and returns where it is now.
    @discardableResult
    public func restore(_ item: Item) throws -> String {
        let name = (item.name as NSString).deletingPathExtension, ending = (item.name as NSString).pathExtension
        let home = (item.path as NSString).deletingLastPathComponent
        var target = item.path, number = 1
        while exists(target) {
            number += 1
            target = home + "/" + name + " \(number)" + (ending.isEmpty ? "" : "." + ending)
        }
        chmod(file(item.id), 0o700)
        do {
            try FileManager.default.createDirectory(atPath: home, withIntermediateDirectories: true)
            try FileManager.default.moveItem(atPath: file(item.id), toPath: target)
        } catch {
            chmod(file(item.id), 0)
            throw Problem("\(item.name.visible) could not be put back into \(home.shortPath).")
        }
        chmod(target, mode_t(item.permissions))
        if let flags = item.flags { lchflags(target, flags) }
        try? FileManager.default.removeItem(atPath: place(item.id))
        return target
    }

    public func delete(_ item: Item) throws {
        chmod(file(item.id), 0o700)
        // Inside an app, single files and folders may be locked as well.
        if let parts = FileManager.default.enumerator(atPath: file(item.id)) {
            for case let part as String in parts {
                lchflags(file(item.id) + "/" + part, 0)
                if parts.fileAttributes?[.type] as? FileAttributeType == .typeDirectory { chmod(file(item.id) + "/" + part, 0o700) }
            }
        }
        do { try FileManager.default.removeItem(atPath: place(item.id)) } catch { throw Problem("\(item.name.visible) could not be deleted.") }
    }

    private func exists(_ path: String) -> Bool { var info = stat(); return lstat(path, &info) == 0 }
}

extension Programs {
    /// Every program that is running, with its number.
    static func running() -> [(id: pid_t, path: String)] {
        var ids = [pid_t](repeating: 0, count: 8192)
        let count = Int(proc_listallpids(&ids, Int32(ids.count * MemoryLayout<pid_t>.size)))
        return ids.prefix(max(0, count)).compactMap { id in path(of: id).map { (id, $0) } }
    }

    /// Ends everything that runs from this file or app, also scripts.
    static func stop(_ target: String) {
        var info = stat()
        let isFolder = stat(target, &info) == 0 && info.st_mode & S_IFMT == S_IFDIR, target = target.realPath
        func belongs(_ path: String) -> Bool { path == target || isFolder && path.hasPrefix(target + "/") }
        for program in running() where belongs(program.path) { kill(program.id, SIGKILL) }
        for script in RunningScript.all() where script.file.map({ belongs($0.realPath) }) == true { RunningScript.stop(script.process) }
    }
}

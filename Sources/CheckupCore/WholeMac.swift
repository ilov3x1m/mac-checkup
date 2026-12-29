import Foundation

/// Which folders a sweep of everything goes through.
public enum WholeMac {
    struct Areas {
        var folders: [String]
        var leftOut: [String]                   // private places that macOS guards, which would each show a question
        func isLeftOut(_ path: String) -> Bool { leftOut.contains(path) || WholeMac.pointless.contains { path.hasSuffix($0) } }
    }

    /// Copies of other files, and Time Machine
    static let pointless = ["/.Trashes", "/.Spotlight-V100", "/.fseventsd", "/.MobileBackups", "/Library/Developer/CoreSimulator"]

    /// macOS asks for each of these separately, unless "Full Disk Access" is on.
    static let guarded = ["Library/Containers", "Library/Group Containers", "Library/Mobile Documents", "Library/CloudStorage", "Library/Mail", "Library/Messages", "Library/Safari", "Library/Calendars",
                          "Library/Photos", "Library/Application Support/AddressBook", "Library/Application Support/CallHistoryDB", "Library/Application Support/com.apple.TCC", "Pictures/Photos Library.photoslibrary",
                          "Music/Music", "Movies/TV", ".Trash"]

    /// Only an app with Full Disk Access can open these files. Trying shows no question.
    public static var hasFullAccess: Bool {
        ["", NSHomeDirectory()].contains { place in
            let file = open(place + "/Library/Application Support/com.apple.TCC/TCC.db", O_RDONLY)
            if file >= 0 { close(file) }
            return file >= 0
        }
    }

    static func areas(home: String = NSHomeDirectory(), hasFullAccess: Bool = hasFullAccess) -> Areas {
        let leftOut = hasFullAccess ? [] : guarded.map { home + "/" + $0 }
        // Many small steps instead of one big one: that keeps the memory small and the progress honest.
        func parts(_ folder: String) -> [String] {
            ((try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []).sorted().map { folder + "/" + $0 }
        }
        let personal = parts(home).flatMap { $0 == home + "/Library" ? parts($0) : [$0] }.flatMap { $0 == home + "/Library/Application Support" ? parts($0) : [$0] }
        let apple = ["/Library/Apple", "/Library/Developer", "/Library/Updates", "/Library/Caches"]
        let library = parts("/Library").filter { !apple.contains($0) }
        let others = ["/Library/Developer/PrivateFrameworks", "/usr/local", "/opt", "/Users/Shared", "/private/tmp", "/private/var/tmp"]
            .filter { FileManager.default.fileExists(atPath: $0) }
        let all: [String] = parts("/Applications") + library + others + personal
        return Areas(folders: all.filter { folder in !leftOut.contains(folder) && !pointless.contains { folder.hasSuffix($0) } }, leftOut: leftOut.filter { FileManager.default.fileExists(atPath: $0) })
    }
}

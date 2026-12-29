import Darwin
import Foundation

/// One suspicious file and the reason.
public struct Hit: Equatable, Sendable {
    public var path: String             // on the drive
    public var inside: String?          // the place inside that file, if it is a packed one
    public var reason: String
    public var isVirus: Bool            // on a list of known viruses, not just suspicious
    public var startedBy: String?       // only for a script that is running right now: "Terminal"
    public var script: Data?            // and its text

    public init(_ path: String, inside: String? = nil, _ reason: String, isVirus: Bool, startedBy: String? = nil, script: Data? = nil) {
        (self.path, self.inside, self.reason, self.isVirus, self.startedBy, self.script) = (path, inside, reason, isVirus, startedBy, script)
    }
    static let blockedMaker = "Apple has blocked its maker"
    public var place: String { path.shortPath + (inside.map { " → " + $0.visible } ?? "") }
    public var name: String { (inside ?? path).fileName }

    /// Where a running script comes from. "macOS started it" would sound as if Apple had made it, but it only means that no app belongs to it.
    public var origin: String? { startedBy.map { $0 == Self.background ? "It runs in the background" : "\($0) started it" } }
    static let background = "macOS"
}

/// Looks at everything that runs or could run on this Mac and compares it with Apple's list of known viruses,
/// also inside zip files, installers and disk images. The sweep only reads. It never deletes, moves or uploads a file.
public final class Sweep: @unchecked Sendable {
    public struct Progress: Sendable {
        public var step: String
        public var fraction: Double
        public init(step: String, fraction: Double) { self.step = step; self.fraction = fraction }
    }

    /// What is known about one file.
    struct Look {
        var hits: [Hit] = []
        var gaps: Set<Unpacker.Gap> = []                        // why a packed file could not be opened completely
        var inside = 0                                          // files found inside it
        var apps: [(name: String, signer: Signer)] = []         // on a disk image
    }

    struct FolderList: Equatable {
        var files: [String] = []
        var apps: [String] = []
        var refused: [String] = []       // folders macOS did not let us open
        var cloudOnly = 0                // files that are in iCloud but not on this Mac
        var tooBig = 0
        var unreadable = 0
        var isCut = false                // there were more files than the limit
    }

    /// Everything the files of a sweep told us, added up.
    struct Total {
        var hits: [Hit] = []
        var checked = 0, inside = 0
        var gaps: [(path: String, why: [Unpacker.Gap])] = []

        var viruses: [Hit] { hits.filter(\.isVirus) }
        var tricks: [Hit] { hits.filter { !$0.isVirus } }

        mutating func add(_ looks: [Look?], of paths: [String], to list: inout FolderList) {
            for (path, look) in zip(paths, looks) {
                guard let look else { list.unreadable += 1; continue }
                (checked, inside) = (checked + 1, inside + look.inside)
                hits += look.hits
                if !look.gaps.isEmpty { gaps.append((path, look.gaps.sorted())) }
            }
        }
    }

    static let largestFile: Int64 = 200 * 1024 * 1024
    static let mostFiles = 20_000

    private let books: [RuleBook]
    private let lock = NSLock()
    private var stopped = false
    /// Is this app exactly what a known maker made?
    var vouches: (String) -> Bool = Signer.vouches
    private let bigFiles = DispatchSemaphore(value: 1)       // one at a time keeps memory use low
    private let packedFiles = DispatchSemaphore(value: 3)

    public init() { books = VirusRules.apple + VirusRules.own() }
    init(books: [RuleBook]) { self.books = books }
    public func stop() { lock.withLock { stopped = true } }

    /// Closes what an earlier run left open, for example a disk image after a crash. Called when the app starts.
    public static func tidyUp() { Unpacker.closeLeftovers() }
    private var isStopped: Bool { lock.withLock { stopped } }
    private var rules: (used: Int, skipped: Int) { (books.reduce(0) { $0 + $1.count }, books.reduce(0) { $0 + $1.skipped.count }) }

    static let personalFolders = ["Downloads", "Desktop"].map { NSHomeDirectory() + "/" + $0 }

    /// Sweeps this Mac. Blocks until done, so call it away from the main thread. Returns nil if it was stopped.
    public func run(everything: Bool = false, onProgress: @escaping (Progress) -> Void) -> [Finding]? {
        run(items: StartupItem.read, apps: { Self.installedApps() }, running: Self.runningPrograms, scripts: RunningScript.all, hiding: { HidingPlaces().look() }, folders: Self.personalFolders,
            more: everything ? WholeMac.areas() : nil, onProgress: onProgress)
    }

    func run(items: () -> [StartupItem], apps: () -> [String], running: () -> [String], scripts: () -> [RunningScript] = { [] }, hiding: () -> HidingPlaces.Result, folders: [String],
             more: WholeMac.Areas? = nil, onProgress: @escaping (Progress) -> Void) -> [Finding]? {
        onProgress(Progress(step: "Looking at startup items and hiding places", fraction: 0))
        let items = items(), hiding = hiding()
        onProgress(Progress(step: "Listing your files. macOS may ask you to allow this.", fraction: 0.02))
        var list = Self.files(in: folders, isStopped: { self.isStopped })
        if isStopped { return nil }
        onProgress(Progress(step: "Checking who made your apps", fraction: 0.05))
        let installed = apps(), apps = installed + list.apps
        let appSigners = Self.inParallel(apps) { Signer.of($0) }
        let running = running(), scripts = scripts().flatMap(look)
        let runningSigners = Self.inParallel(running) { Signer.of($0) }
        if isStopped { return nil }

        // The same program can be an app, a startup item and running, so remove doubles.
        let programs = items.map(\.program) + zip(apps, appSigners).flatMap(Self.files) + running + hiding.programs
        let first = Set(programs.filter(Self.isWorthReading) + list.files).sorted()
        var total = Total()
        let share = more == nil ? 0.95 : 0.1            // of the progress bar
        guard look(at: first, into: &total, &list, onProgress: { onProgress(Progress(step: "Comparing files with known viruses", fraction: 0.05 + share * $0)) }) else { return nil }

        var skipped = 0
        if let more {
            let known = Set(first)
            for (number, area) in more.folders.enumerated() {
                let start = 0.15 + 0.85 * Double(number) / Double(more.folders.count)
                onProgress(Progress(step: "Everything else: \(area.shortPath)", fraction: start))
                var part = Self.files(in: [area], wholeApps: true, most: 2_000_000, isWanted: { !more.isLeftOut($0) }, isStopped: { self.isStopped })
                if isStopped { return nil }
                let files = part.files.filter { !known.contains($0) }, runnable = Self.inParallel(files) { !Self.cannotRun($0) }
                let wanted = zip(files, runnable).filter(\.1).map(\.0)
                skipped += files.count - wanted.count
                guard look(at: wanted, into: &total, &part, onProgress: { onProgress(Progress(step: "Everything else: \(area.shortPath)", fraction: start + 0.85 / Double(more.folders.count) * $0)) }) else { return nil }
                list.cloudOnly += part.cloudOnly
                list.tooBig += part.tooBig
                list.unreadable += part.unreadable
            }
        }
        total.hits = withoutHonestFiles(total.hits)
        return [
            Self.viruses(total, rules: rules, list: list, cannotRun: skipped, leftOut: more?.leftOut ?? []),
            Self.startup(items),
            Self.hiding(hiding),
            Self.apps(Array(zip(apps, appSigners))),
            Self.running(Array(zip(running, runningSigners)), scripts: scripts),
            Self.suspicious(total.tricks, refused: list.refused),
        ]
    }

    /// Looks at many files at once. False if it was stopped.
    private func look(at paths: [String], into total: inout Total, _ list: inout FolderList, onProgress: @escaping (Double) -> Void) -> Bool {
        var done = 0
        let looks = Self.inParallel(paths) { path -> Look? in
            if self.isStopped { return nil }
            let look = self.look(at: path)
            let count = self.lock.withLock { done += 1; return done }
            if count % 20 == 0 { onProgress(Double(count) / Double(paths.count)) }
            return look
        }
        total.add(looks, of: paths, to: &list)
        return !isStopped
    }

    /// Checks files the user picked. Folders and apps are searched completely. Returns nil if it was stopped.
    public func check(chosen paths: [String]) -> Finding? {
        var list = Self.files(in: paths, wholeApps: true, most: 1_000_000, isStopped: { self.isStopped }), total = Total()
        let looks = Self.inParallel(list.files) { self.isStopped ? nil : self.look(at: $0) }
        if isStopped { return nil }
        total.add(looks, of: list.files, to: &list)
        total.hits = withoutHonestFiles(total.hits)
        let viruses = Self.viruses(total, rules: rules, list: list)
        let hasMaker = paths.count == 1 && (["app", "pkg", "mpkg"].contains((paths[0] as NSString).pathExtension.lowercased()) || FileManager.default.isExecutableFile(atPath: paths[0]) && list.files == paths)
        return Self.chosen(viruses, tricks: total.tricks, gaps: total.gaps.flatMap(\.why), maker: hasMaker ? Signer.of(paths[0]) : nil, apps: looks.compactMap { $0 }.flatMap(\.apps))
    }

    /// Every matching rule for every file in a folder. Used by scripts/compare_with_yara.py.
    public func matches(inFolder folder: String) -> [(file: String, rules: [String])] {
        Self.inParallel(Self.files(in: [folder]).files) { path in
            (path, (FileMemory.contents(of: path).map { data in self.books.flatMap { $0.matches(in: data) } } ?? []).sorted())
        }
    }

    /// Honest apps contain scripts and macros that look like tricks. If the maker is known and nothing was changed, they
    /// are not suspicious. Known viruses always count, whoever made them.
    func withoutHonestFiles(_ hits: [Hit]) -> [Hit] {
        func whole(_ path: String) -> String { Self.app(around: path) ?? path }
        let suspects = Array(Set(hits.filter { !$0.isVirus }.map { whole($0.path) }))
        let honest = Set(zip(suspects, Self.inParallel(suspects, vouches)).filter(\.1).map(\.0))
        return hits.filter { $0.isVirus || !honest.contains(whole($0.path)) }
    }

    // MARK: Looking at one file

    /// nil if the file could not be read, so that it is never counted as clean.
    func look(at path: String) -> Look? {
        let size = (try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? Int64 ?? 0
        let isBig = size > 16 << 20
        if isBig { bigFiles.wait() }
        let own = size > Self.largestFile || Unpacker.isImageFolder(path) ? [] : FileMemory.contents(of: path).map { judge((path as NSString).lastPathComponent, $0, path) }
        if isBig { bigFiles.signal() }
        guard let own else { return nil }
        var look = Look(hits: own.map { Hit(path, $0.reason, isVirus: $0.isVirus) })
        if Self.isDisguised(path) { look.hits.append(Hit(path, Self.disguise, isVirus: false)) }
        guard Unpacker.isImageFolder(path) || Unpacker.kind(ofFile: path) != nil else {
            if size > Self.largestFile { look.gaps.insert(.tooLarge) }
            return look
        }

        packedFiles.wait()
        defer { packedFiles.signal() }
        let unpacker = Unpacker(isStopped: { self.isStopped }) { place, data, mayRun in
            look.hits += self.judge((place as NSString).lastPathComponent, data, mayRun: mayRun).map { Hit(path, inside: place, $0.reason, isVirus: $0.isVirus) }
            if Self.isDisguised(place) { look.hits.append(Hit(path, inside: place, Self.disguise, isVirus: false)) }
        }
        unpacker.beforeClosing = { disk, place in
            // The same for apps on a disk image, as long as it is open.
            for app in Unpacker.apps(on: disk) {
                func isInside(_ hit: Hit) -> Bool { !hit.isVirus && hit.inside?.hasPrefix(place + app + "/") == true }
                if look.hits.contains(where: isInside), self.vouches(disk + "/" + app) { look.hits.removeAll(where: isInside) }
            }
        }
        unpacker.open(path)
        (look.gaps, look.inside, look.apps) = (unpacker.gaps, unpacker.files, unpacker.apps)
        look.hits += look.apps.filter { $0.signer == .revoked }.map { Hit(path, inside: $0.name, Hit.blockedMaker, isVirus: true) }
        if Self.isInstaller(path), Signer.of(path) == .revoked { look.hits.append(Hit(path, Hit.blockedMaker, isVirus: true)) }
        look.hits = Self.exactPlaces(look.hits)
        return look
    }

    static let disguise = "Is a program, but its name looks like a document"

    /// Finder shows "Invoice.pdf.app" as "Invoice.pdf". Some invisible letters even turn the end of a name around.
    static func isDisguised(_ path: String) -> Bool {
        var name = (path as NSString).lastPathComponent
        // Of an app, one file is enough: the program itself.
        if let app = app(around: path) {
            guard path.dropFirst(app.count).hasPrefix("/Contents/MacOS/") else { return false }
            name = (app as NSString).lastPathComponent
        }
        let ending = (name as NSString).pathExtension.lowercased()
        guard ["app", "command", "tool", "terminal", "scpt", "applescript", "pkg", "mpkg", "sh", "jar"].contains(ending) else { return false }
        if name.unicodeScalars.contains(where: { (0x202A...0x202E).contains($0.value) || (0x2066...0x2069).contains($0.value) }) { return true }
        let shown = (name as NSString).deletingPathExtension.trimmingCharacters(in: .whitespaces)
        return ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "jpg", "jpeg", "png", "gif", "heic", "mp3", "mp4", "mov", "avi"].contains((shown as NSString).pathExtension.lowercased())
    }

    /// Small files are stored in a zip file as they are, so the same words are found in the zip file and in the file
    /// inside it. Only the exact place is worth telling.
    static func exactPlaces(_ hits: [Hit]) -> [Hit] {
        var outer: Set<[String]> = []           // everything around a hit
        for hit in hits {
            guard let place = hit.inside else { continue }
            outer.insert([hit.reason, ""])
            for end in place.indices.filter({ place[$0] == "/" }).prefix(50) { outer.insert([hit.reason, String(place[..<end])]) }
        }
        return hits.filter { !outer.contains([$0.reason, $0.inside ?? ""]) }
    }

    /// Compares one file with all rules. `path` is nil if it lies inside another file.
    private func judge(_ name: String, _ data: Data, _ path: String? = nil, mayRun: Bool = false) -> [(reason: String, isVirus: Bool)] {
        func viruses(_ data: Data) -> [(reason: String, isVirus: Bool)] { books.flatMap { $0.matches(in: data) }.map { ($0, $0 != RuleBook.tooSlow) } }
        func tricks(_ book: RuleBook, _ data: Data) -> [(reason: String, isVirus: Bool)] { book.matches(in: data).map { (book.note("why", of: $0) ?? $0, false) } }
        let known = viruses(data)
        if Script.isScript(name, data, mayRun: path.map(FileManager.default.isExecutableFile) ?? mayRun) {
            let commands = Script.commands(in: data)
            return (known.isEmpty ? viruses(commands) : known) + tricks(VirusRules.tricks, commands)
        }
        if Macro.mayHaveMacros(data) { return known + tricks(VirusRules.macroTricks, Macro.text(in: data)) }
        guard Program.isProgram(data) else { return known }
        // Honest browsers and password managers contain some of the same words, so programs with a known maker are left
        // alone. Inside a zip file one can only see that there is a signature. On the drive, macOS knows whether it is genuine.
        let odd = tricks(VirusRules.programTricks, data)
        return odd.isEmpty || (path.map { Signer.of($0).isKnown } ?? Program.hasMaker(data)) ? known : known + odd
    }

    /// Reads what a running script was told to do.
    func look(at script: RunningScript) -> [Hit] {
        let content = script.content, commands = Script.commands(in: content)
        // Installing something from the internet is what these two are for, and it was the wish of the person at the keyboard.
        let tricks = VirusRules.tricks.matches(in: commands).filter { !["downloads_and_runs", "removes_download_warning"].contains($0) }
        var reasons = books.flatMap { $0.matches(in: commands) }.map { ($0, $0 != RuleBook.tooSlow) } + tricks.map { (VirusRules.tricks.note("why", of: $0) ?? $0, false) }
        if reasons.isEmpty, script.hidesItsText, script.showsBox { reasons = [(Self.secretBox, false)] }
        guard !reasons.isEmpty else { return [] }
        let place = script.file ?? script.reader, starter = script.starter
        return reasons.map { Hit(place, $0.0, isVirus: $0.1, startedBy: starter, script: content) }
    }
    static let secretBox = "Shows a box, and nobody can see what happens with the answer"

    /// Ends this script, also if it runs several times.
    public func stop(_ hit: Hit) {
        for script in RunningScript.all() where look(at: script).contains(hit) { RunningScript.stop(script.process) }
    }

    private static func cannotRun(_ path: String) -> Bool {
        guard let file = FileMemory.handle(of: path) else { return false }
        defer { try? file.close() }
        return (try? file.read(upToCount: 4096)).map(Program.cannotRun) ?? false
    }

    // MARK: What to look at

    /// Some apps lie one or two folders deeper, for example "/Applications/Python 3.14/IDLE.app".
    static func installedApps(in folders: [String] = ["/Applications", NSHomeDirectory() + "/Applications"], levels: Int = 2) -> [String] {
        folders.flatMap { folder in
            ((try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []).sorted().map { folder + "/" + $0 }.flatMap { place -> [String] in
                if isApp(place) { return [place] }
                var info = stat()
                guard levels > 0, lstat(place, &info) == 0, info.st_mode & S_IFMT == S_IFDIR else { return [] }        // no links
                return installedApps(in: [place], levels: levels - 1)
            }
        }
    }

    static func isApp(_ path: String) -> Bool { path.lowercased().hasSuffix(".app") }
    static func isInstaller(_ path: String) -> Bool { [".pkg", ".mpkg"].contains { path.lowercased().hasSuffix($0) } }
    static func mainProgram(of app: String) -> String? { Bundle(path: app)?.executablePath }

    /// Of an app that Apple has checked, the main program is enough. In all others every file is looked at: a script that
    /// was saved as an app, for example, has an honest main program.
    static func files(ofApp app: String, _ signer: Signer) -> [String] {
        switch signer {
        case .apple, .appStore, .developer(_, checkedByApple: true): return [mainProgram(of: app)].compactMap { $0 }
        default: return files(in: [app], wholeApps: true, most: 5000).files
        }
    }

    /// Every program running now, except those that belong to macOS. That part of the drive is sealed by Apple.
    static func runningPrograms() -> [String] {
        let paths = Set(Programs.running().map(\.path))
        let ownPath = Programs.path(of: getpid())        // no need to report this app itself
        return paths.filter { !Programs.isPartOfMacOS($0) && $0 != ownPath }.sorted()
    }

    static func files(in folders: [String], wholeApps: Bool = false, most: Int = mostFiles, isWanted: (String) -> Bool = { _ in true }, isStopped: () -> Bool = { false }) -> FolderList {
        var list = FolderList()
        let keys: [URLResourceKey] = [.isRegularFileKey, .isPackageKey, .fileSizeKey]
        for folder in folders {
            let url = URL(fileURLWithPath: folder)
            let isFolder = (try? url.resourceValues(forKeys: [.isDirectoryKey]))?.isDirectory ?? false
            if !isFolder || Unpacker.isImageFolder(folder) { add(url, to: &list); continue }
            // Opening a folder without permission gives an error; walking it would just look empty.
            do { _ = try FileManager.default.contentsOfDirectory(atPath: folder) } catch { list.refused.append(folder); continue }
            guard let walker = FileManager.default.enumerator(at: url, includingPropertiesForKeys: keys) else { continue }
            var goesOn = true
            while goesOn {
                autoreleasepool {                     // otherwise the memory for a million names is only freed at the end
                    guard let item = walker.nextObject() as? URL, !isStopped() else { goesOn = false; return }
                    if list.files.count >= most { (list.isCut, goesOn) = (true, false); return }
                    let values = try? item.resourceValues(forKeys: Set(keys))
                    if values?.isRegularFile == true { return add(item, to: &list) }
                    if !isWanted(item.path) { return walker.skipDescendants() }
                    if Unpacker.isImageFolder(item.path) { add(item, to: &list); return walker.skipDescendants() }
                    guard values?.isPackage == true, isApp(item.path) else { return }
                    list.apps.append(item.path)
                    if !wholeApps { walker.skipDescendants() }
                }
            }
        }
        return list
    }

    private static func add(_ url: URL, to list: inout FolderList) {
        var info = stat()
        guard lstat(url.path, &info) == 0, info.st_size > 0 else { return }
        // Reading a file that only exists in iCloud would download it.
        if info.st_flags & UInt32(SF_DATALESS) != 0 { list.cloudOnly += 1 }
        // Large installers and disk images are opened, and their contents are looked at one by one.
        else if info.st_size > largestFile, Unpacker.kind(ofFile: url.path) == nil { list.tooBig += 1 }
        else { list.files.append(url.path) }
    }

    /// False if the file is only in iCloud. Reading it would download it.
    static func isHere(_ path: String) -> Bool {
        var info = stat()
        return stat(path, &info) == 0 && info.st_flags & UInt32(SF_DATALESS) == 0
    }

    private static func isWorthReading(_ path: String) -> Bool {
        var info = stat()
        return stat(path, &info) == 0 && info.st_size > 0 && info.st_size <= largestFile && isHere(path)
    }

    /// macOS shows one of these files as a single thing, so that is how it is listed and moved.
    static func app(around path: String) -> String? {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        return parts.firstIndex { isApp(String($0)) }.map { parts[...$0].joined(separator: "/") }
    }

    static func inParallel<Item, Result>(_ items: [Item], _ work: @escaping (Item) -> Result) -> [Result] {
        var results = [Result?](repeating: nil, count: items.count)
        results.withUnsafeMutableBufferPointer { buffer in
            nonisolated(unsafe) let slots = buffer      // every step writes to its own slot
            DispatchQueue.concurrentPerform(iterations: items.count) { number in
                autoreleasepool { slots[number] = work(items[number]) }
            }
        }
        return results.map { $0! }
    }
}

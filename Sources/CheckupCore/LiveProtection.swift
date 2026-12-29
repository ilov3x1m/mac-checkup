import CoreServices
import Foundation

/// Looks at new files as they arrive, and at new programs and scripts as they start. Works as long as the app is open.
///
/// Antivirus companies get a special permission from Apple that lets them stop a program before it starts.
/// Without it, the next best thing is to be quick: a new file is checked about two seconds after it is complete,
/// which is normally before anybody opens it.
///
/// Reading a file can take long: macOS first asks the user whether an app may look into Downloads, and a large disk
/// image takes a minute to open. So `queue` only keeps order and never reads. All reading happens in the background.
public final class LiveProtection: @unchecked Sendable {
    public struct Report: Equatable, Sendable {
        public var looked = 0                   // new files and programs so far
        public var latest: String?
        public var asking: [String] = []        // macOS is asking the user whether we may look into these folders
        public var refused: [String] = []       // here the answer was no
        public init(looked: Int = 0, latest: String? = nil, asking: [String] = [], refused: [String] = []) {
            (self.looked, self.latest, self.asking, self.refused) = (looked, latest, asking, refused)
        }
    }

    static let startupFolders = StartupItem.folders
    static let folders = Sweep.personalFolders + ["/Applications", NSHomeDirectory() + "/Applications", "/Users/Shared"] + startupFolders

    private let folders: [String], startupFolders: [String], guarded: [String]
    private let makeSweep: () -> Sweep, running: () -> [String], scripts: () -> [RunningScript], mayOpen: (String) -> Bool
    private let onFound: ([Hit]) -> Void, onLook: (Report) -> Void
    let queue = DispatchQueue(label: "Live protection", qos: .utility)
    private let workers = LiveProtection.makeWorkers(4, .utility), scriptWorkers = LiveProtection.makeWorkers(8, .userInitiated)
    private let packedWorkers = LiveProtection.makeWorkers(2, .utility)        // large packed files take long, and nothing else should wait for them
    private var sweep: Sweep?
    private var started = Date()
    private var stream: FSEventStreamRef?, timer: DispatchSourceTimer?
    private var waiting: [String: (since: Date, size: Int64)] = [:]
    private var waitingApps: [String: (first: Date, last: Date)] = [:]
    private var waitingFolders: [String: Bool] = [:]    // true: only what has changed since the start
    private var access: [String: Access] = [:]
    private var known: [String: String] = [:]           // what was checked, with its size and date
    private var knownScripts: Set<RunningScript> = []
    private var allowedScripts: Set<Data> = []
    private var report = Report()
    private var rounds = 0

    /// The two functions are called from a background thread.
    public convenience init(onFound: @escaping ([Hit]) -> Void, onLook: @escaping (Report) -> Void) {
        self.init(folders: Self.folders, startupFolders: Self.startupFolders, makeSweep: { Sweep() }, running: Sweep.runningPrograms, scripts: RunningScript.all, onFound: onFound, onLook: onLook)
    }

    init(folders: [String], startupFolders: [String], makeSweep: @escaping () -> Sweep, running: @escaping () -> [String], scripts: @escaping () -> [RunningScript] = { [] },
         guarded: [String] = guardedFolders, mayOpen: @escaping (String) -> Bool = LiveProtection.mayOpen, onFound: @escaping ([Hit]) -> Void, onLook: @escaping (Report) -> Void) {
        (self.folders, self.startupFolders, self.guarded) = (folders.map(\.realPath), startupFolders.map(\.realPath), guarded.map(\.realPath))
        (self.makeSweep, self.running, self.scripts, self.mayOpen) = (makeSweep, running, scripts, mayOpen)
        (self.onFound, self.onLook) = (onFound, onLook)
    }

    private static func makeWorkers(_ most: Int, _ quality: QualityOfService) -> OperationQueue {
        let workers = OperationQueue()
        (workers.maxConcurrentOperationCount, workers.qualityOfService) = (most, quality)
        return workers
    }

    public func start() {
        queue.sync {
            guard timer == nil else { return }
            (report, rounds, started) = (Report(), 0, Date())
            var context = FSEventStreamContext(version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
            let flags = kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagUseCFTypes | kFSEventStreamCreateFlagNoDefer
            stream = FSEventStreamCreate(nil, { _, info, count, paths, flags, _ in
                let paths = unsafeBitCast(paths, to: CFArray.self) as? [String] ?? []
                Unmanaged<LiveProtection>.fromOpaque(info!).takeUnretainedValue().changed(paths, Array(UnsafeBufferPointer(start: flags, count: count)))
            }, &context, folders.filter { FileManager.default.fileExists(atPath: $0) } as CFArray, FSEventStreamEventId(kFSEventStreamEventIdSinceNow), 0.3, FSEventStreamCreateFlags(flags))
            if let stream {
                FSEventStreamSetDispatchQueue(stream, queue)
                FSEventStreamStart(stream)
            }
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + 0.5, repeating: 1, leeway: .milliseconds(200))
            timer.setEventHandler { [weak self] in self?.round() }
            timer.resume()
            self.timer = timer
            // If macOS has to ask, then now, and not in the moment when the first download arrives.
            for folder in folders { _ = mayRead(folder) }
        }
    }

    public func stop() { queue.sync(execute: end) }
    deinit { end() }

    private func end() {
        timer?.cancel()
        timer = nil
        sweep?.stop()
        for each in [workers, packedWorkers, scriptWorkers] { each.cancelAllOperations() }
        (waiting, waitingApps, waitingFolders, access, known, knownScripts) = ([:], [:], [:], [:], [:], [])
        guard let stream else { return }
        FSEventStreamStop(stream)
        FSEventStreamInvalidate(stream)
        FSEventStreamRelease(stream)
        self.stream = nil
    }

    /// `then` runs on the queue again, unless live protection was switched off meanwhile.
    private func inBackground<Result>(_ workers: OperationQueue, _ job: @escaping () -> Result, then: @escaping (Result) -> Void) {
        workers.addOperation {
            let result = job()
            self.queue.async { if self.timer != nil { then(result) } }
        }
    }

    // MARK: Permission

    private enum Access { case asking, open, refused }

    /// macOS asks the user before an app may read these for the first time.
    static let guardedFolders = ["Downloads", "Desktop", "Documents"].map { NSHomeDirectory() + "/" + $0 }

    /// nil as long as there is no answer
    private func mayRead(_ path: String) -> Bool? {
        guard let place = guardedPlace(path) else { return true }
        if access[place] == nil {
            access[place] = .asking
            ask(place)
        }
        return access[place] == .asking ? nil : access[place] == .open
    }

    private func guardedPlace(_ path: String) -> String? {
        if let folder = guarded.first(where: { path == $0 || path.hasPrefix($0 + "/") }) { return folder }
        // USB sticks and network drives
        let parts = path.split(separator: "/")
        return parts.count > 1 && parts[0] == "Volumes" ? "/Volumes/\(parts[1])" : nil
    }

    private func ask(_ place: String) {
        DispatchQueue.global(qos: .utility).async {
            let isOpen = self.mayOpen(place)
            self.queue.async { if self.timer != nil { self.access[place] = isOpen ? .open : .refused } }
        }
    }

    /// If macOS has to ask, this waits for the answer.
    static func mayOpen(_ folder: String) -> Bool {
        guard let list = opendir(folder) else { return errno == ENOENT }
        defer { closedir(list) }
        errno = 0
        return readdir(list) != nil || errno == 0
    }

    private func tellAboutFolders() {
        func names(_ wanted: Access) -> [String] { access.filter { $0.value == wanted }.map { ($0.key as NSString).lastPathComponent }.sorted() }
        let (asking, refused) = (names(.asking), names(.refused))
        guard (asking, refused) != (report.asking, report.refused) else { return }
        (report.asking, report.refused) = (asking, refused)
        onLook(report)
    }

    // MARK: New files

    /// Browsers give a file its real name when the download is complete.
    static func isUnfinished(_ path: String) -> Bool {
        let name = (path as NSString).lastPathComponent
        return name == ".DS_Store" || path.contains(".download/") || path.contains(".sb-") || ["download", "crdownload", "part", "partial", "opdownload", "tmp"].contains((name as NSString).pathExtension.lowercased())
    }

    func changed(_ paths: [String], _ flags: [FSEventStreamEventFlags]) {
        for (path, flag) in zip(paths, flags) where !Self.isUnfinished(path) && FileManager.default.fileExists(atPath: path) {
            if flag & UInt32(kFSEventStreamEventFlagMustScanSubDirs) != 0 {
                // There were too many changes at once, so macOS only tells the folder, or one further up.
                let inside = folders.filter { $0.hasPrefix(path == "/" ? path : path + "/") }
                for folder in inside.isEmpty ? [path] : inside { waitingFolders[folder] = true }
            } else if flag & UInt32(kFSEventStreamEventFlagItemIsFile) != 0 || Sweep.app(around: path) != nil { add(path) }
            // An unpacked or moved folder arrives as one event, without one for each file.
            else if flag & UInt32(kFSEventStreamEventFlagItemIsDir) != 0, flag & UInt32(kFSEventStreamEventFlagItemRenamed | kFSEventStreamEventFlagItemCreated) != 0 {
                waitingFolders[path] = false
            }
        }
    }

    /// An app consists of many files, but it is one thing. While it is being copied, nobody can say who made it.
    private func add(_ path: String) {
        if let app = Sweep.app(around: path) { waitingApps[app] = (waitingApps[app]?.first ?? Date(), Date()) } else { waiting[path] = (Date(), -1) }
    }

    private func round() {
        // A new one every hour, because Apple may have sent new rules.
        if rounds % 3600 == 0 { sweep = makeSweep() }
        if known.count > 100_000 { known = [:] }
        if let sweep { lookAtScripts(sweep) }
        // Perhaps the user has changed the setting.
        if rounds % 10 == 0 { for (place, answer) in access where answer == .refused { ask(place) } }

        for (folder, onlyNew) in waitingFolders {
            guard let mayRead = mayRead(folder) else { continue }
            waitingFolders[folder] = nil
            guard mayRead else { continue }
            inBackground(workers) { [started] in
                Sweep.files(in: [folder], wholeApps: true, most: onlyNew ? 200_000 : 5000).files.filter { !Self.isUnfinished($0) && (!onlyNew || Self.changedAt($0) >= started) }
            } then: { $0.forEach(self.add) }
        }
        var ready: [String] = []
        for (path, wait) in waiting {
            guard let size = Self.size(path) else { waiting[path] = nil; continue }
            // Still growing? Then wait for the end.
            if size != wait.size { waiting[path] = (Date(), size) }
            else if Date().timeIntervalSince(wait.since) >= 0.9, let mayRead = mayRead(path) {
                waiting[path] = nil
                if mayRead { ready.append(path) }
            }
        }
        for (app, change) in waitingApps where Date().timeIntervalSince(change.last) >= 2 || Date().timeIntervalSince(change.first) >= 60 {
            guard let mayRead = mayRead(app) else { continue }
            waitingApps[app] = nil
            if mayRead { inBackground(workers) { Sweep.files(ofApp: app, Signer.of(app)) } then: { self.check($0) } }
        }
        if rounds % 3 == 0 { ready += running().filter { mayRead($0) == true } }
        rounds += 1
        check(ready)
        tellAboutFolders()
    }

    private func check(_ files: [String]) {
        let new = Set(files).sorted().filter { path in
            guard let mark = Self.mark(path), known[path] != mark else { return false }
            known[path] = mark
            return true
        }
        guard !new.isEmpty, let sweep else { return }
        inBackground(workers) { Dictionary(grouping: new) { Unpacker.isImageFolder($0) || Unpacker.kind(ofFile: $0) != nil } } then: { isPacked in
            if let plain = isPacked[false] { self.look(at: plain, self.workers, sweep) }
            for file in isPacked[true] ?? [] { self.look(at: [file], self.packedWorkers, sweep) }
        }
    }

    private func look(at files: [String], _ workers: OperationQueue, _ sweep: Sweep) {
        inBackground(workers) {
            let looks = Sweep.inParallel(files) { self.look(at: $0, sweep) }.compactMap { $0 }
            return (looks.count, sweep.withoutHonestFiles(looks.flatMap { $0 }))
        } then: { (count: Int, hits: [Hit]) in
            self.report.looked += count
            if count > 0, let latest = files.last(where: { !Programs.isPartOfMacOS($0) }) { self.report.latest = (latest as NSString).lastPathComponent }
            self.onLook(self.report)
            if !hits.isEmpty { self.onFound(hits) }
        }
    }

    /// The user wants this script to run, and will not be asked about it again. If nobody can see what a script does, there
    /// is no way to recognise it the next time.
    public func allow(_ hits: [Hit]) {
        queue.async { self.allowedScripts.formUnion(hits.filter { $0.reason != Sweep.secretBox }.compactMap(\.script)) }
    }

    /// Each second, because a password is typed quickly.
    private func lookAtScripts(_ sweep: Sweep) {
        let running = Set(scripts())
        for script in running.subtracting(knownScripts) {
            inBackground(scriptWorkers) { sweep.look(at: script) } then: { found in
                let hits = found.filter { !self.allowedScripts.contains($0.script ?? Data()) }
                if !hits.isEmpty { self.onFound(hits) }
                // Its box may open a little later, so look again.
                else if script.hidesItsText { self.knownScripts.remove(script) }
            }
        }
        knownScripts = running
    }

    /// nil if the file could not be read, so that it is never counted.
    private func look(at path: String, _ sweep: Sweep) -> [Hit]? {
        guard var hits = sweep.look(at: path)?.hits else { return nil }
        if path.hasSuffix(".plist"), startupFolders.contains((path as NSString).deletingLastPathComponent), let settings = NSDictionary(contentsOfFile: path) as? [String: Any],
           let item = StartupItem.parse(settings, file: path) {
            hits += item.concerns.prefix(1).map { Hit(path, "Wants to start by itself, and \($0)", isVirus: item.signer == .revoked) }
        }
        if let app = Sweep.app(around: path), path == Sweep.mainProgram(of: app), Signer.of(app) == .revoked { hits.append(Hit(path, Hit.blockedMaker, isVirus: true)) }
        return hits
    }

    private static func size(_ path: String) -> Int64? {
        var info = stat()
        return lstat(path, &info) == 0 && info.st_mode & S_IFMT == S_IFREG && info.st_size > 0 && info.st_flags & UInt32(SF_DATALESS) == 0 ? info.st_size : nil
    }

    /// When its contents, its name or its place changed. Unlike the date in Finder, no program can set this one.
    private static func changedAt(_ path: String) -> Date {
        var info = stat()
        return lstat(path, &info) == 0 ? Date(timeIntervalSince1970: Double(info.st_ctimespec.tv_sec) + 1) : .distantPast
    }

    private static func mark(_ path: String) -> String? {
        var info = stat()
        return stat(path, &info) == 0 ? "\(info.st_ino) \(info.st_size) \(info.st_mtimespec.tv_sec) \(info.st_mtimespec.tv_nsec)" : nil
    }
}

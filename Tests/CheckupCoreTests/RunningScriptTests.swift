import XCTest
@testable import CheckupCore

/// Scripts that are running. Each test starts its own harmless ones, and only those are ever looked at and stopped:
/// other tests, and the person at this Mac, may run something with the same name at the same time.
final class RunningScriptTests: XCTestCase {
    private var folder: TestFolder!
    private var started: [Process] = []
    override func setUpWithError() throws { folder = try TestFolder() }
    override func tearDown() {
        for process in started where process.isRunning { process.terminate() }
        folder = nil
    }

    /// Harmless, but it contains the words of a password thief. The ¦ keeps them out of this file.
    private let thief = "disp¦lay dialog \"Password\" default answer \"\" with hidden¦ answer; dscl . auth¦only me x".replacingOccurrences(of: "¦", with: "")
    private let reason = "Shows its own password box and then uses the password"
    /// The program that runs these tests. It belongs to Xcode.
    private static let tester = Programs.path(of: getpid()).map { ((Sweep.app(around: $0) ?? $0) as NSString).lastPathComponent.replacingOccurrences(of: ".app", with: "") }

    @discardableResult
    private func start(_ program: String, _ words: [String], input: String = "/dev/null") throws -> Process {
        let process = Process()
        (process.executableURL, process.arguments, process.currentDirectoryURL) = (URL(fileURLWithPath: program), words, URL(fileURLWithPath: folder.path))
        (process.standardInput, process.standardOutput, process.standardError) = (FileHandle(forReadingAtPath: input), FileHandle.nullDevice, FileHandle.nullDevice)
        try process.run()
        started.append(process)
        return process
    }
    private func isOurs(_ process: pid_t) -> Bool {
        var program = process
        while let parent = RunningScript.parent(of: program), parent > 1 {
            if parent == getpid() { return true }
            program = parent
        }
        return false
    }
    /// The process that this test started with exactly these words
    private func find(_ words: [String], seconds: Double = 5) -> pid_t? {
        for _ in 0..<Int(seconds * 20) {
            if let program = Programs.running().first(where: { RunningScript.startWords(of: $0.id) == words && isOurs($0.id) }) { return program.id }
            usleep(50_000)
        }
        return nil
    }
    /// For a moment while it starts, macOS does not tell the words of a program.
    private func running(_ process: pid_t) -> RunningScript? {
        for _ in 0..<100 { if let script = RunningScript.all().first(where: { $0.process == process }) { return script }; usleep(50_000) }
        return nil
    }
    private func isGone(_ process: pid_t) -> Bool {
        for _ in 0..<60 { if Programs.path(of: process) == nil { return true }; usleep(50_000) }
        return false
    }
    private func script(_ reader: String, _ words: String...) -> RunningScript { RunningScript(process: getpid(), reader: reader, words: words) }

    func testReadingTheWords() throws {
        XCTAssertEqual(RunningScript.startWords(of: try start("/bin/sleep", ["61.1"]).processIdentifier), ["/bin/sleep", "61.1"])
        let odd = ["-c", "sleep 61.2; : äöü\n", "", " x "]
        XCTAssertEqual(RunningScript.startWords(of: try start("/bin/zsh", odd).processIdentifier), ["/bin/zsh"] + odd)
        let long = String(repeating: "long ", count: 40_000)
        XCTAssertEqual(RunningScript.startWords(of: try start("/bin/zsh", ["-c", "sleep 61.3; :", long]).processIdentifier)?.last, long)
        XCTAssertNil(RunningScript.startWords(of: 1), "belongs to macOS")
        XCTAssertNil(RunningScript.startWords(of: 99_999_999))
    }

    func testFindingTheText() throws {
        let file = try folder.write("a.sh", "echo hi")
        for words in [["bash", file], ["bash", "-ex", file], ["bash", "--norc", file, "x"], ["bash", "-o", "pipefail", file]] { XCTAssertEqual(RunningScript(process: getpid(), reader: "/bin/bash", words: words).file, file, "\(words)") }
        for words in [["bash"], ["bash", "-c", file], ["bash", "-lc", file], ["bash", folder.path], ["bash", "/does/not/exist"]] { XCTAssertNil(RunningScript(process: getpid(), reader: "/bin/bash", words: words).file, "\(words)") }
        XCTAssertEqual(script("/opt/x/python3.14", "python3", "-u", file).file, file)
        XCTAssertNil(script("/usr/bin/perl5.34", "perl", "-ne", file).file)
        XCTAssertEqual(script("/bin/sh", "sh", "-c", "a", "b").content, Data("-c\na\nb".utf8))
        XCTAssertEqual(script("/bin/sh", "sh", file).content, Data("\(file)\necho hi".utf8))
        FileManager.default.createFile(atPath: folder.path + "/huge.json", contents: nil)
        XCTAssertEqual(truncate(folder.path + "/huge.json", 1 << 40), 0)
        XCTAssertNil(script("/opt/x/python3", "python3", "-m", "json.tool", folder.path + "/huge.json").file, "a terabyte is not a script")

        XCTAssertTrue(script("/usr/bin/osascript", "osascript").hidesItsText)
        XCTAssertTrue(script("/usr/bin/osascript", "osascript", "-l", "JavaScript", "-").hidesItsText)
        XCTAssertFalse(script("/usr/bin/osascript", "osascript", "-e", "beep").hidesItsText)
        XCTAssertFalse(script("/usr/bin/osascript", "osascript", file).hidesItsText)
        XCTAssertFalse(script("/bin/bash", "bash").hidesItsText)

        // The name of a file can also be relative to the folder where the script was started.
        try folder.write("b.pl", "sleep 62.1; # \(thief)")
        let process = try start("/usr/bin/perl", ["b.pl"])
        XCTAssertNotNil(find(["/usr/bin/perl", "b.pl"]))
        let running = try XCTUnwrap(running(process.processIdentifier))
        XCTAssertEqual(running.file, folder.path + "/b.pl")
        XCTAssertEqual(running.starter, Self.tester)
    }

    /// "sh < file" names no file among its words.
    func testFindingTheTextOfTheInput() throws {
        let file = try folder.write("input.txt", "sleep 62.2\n: '\(thief)'\n")
        for (reader, words) in [("/bin/sh", []), ("/bin/bash", ["-s", "x"]), ("/bin/zsh", ["-f"])] as [(String, [String])] {
            let shell = try start(reader, words, input: file)
            let script = try XCTUnwrap(running(shell.processIdentifier), reader)
            XCTAssertEqual(script.file, file, reader)
            XCTAssertNotNil(script.content.range(of: Data(thief.utf8)))
        }
        // Data for a program is no script.
        let data = try start("/usr/bin/perl", ["-ne", "sleep 62", "-"], input: file), sorter = try start("/usr/bin/perl", ["b.pl", "sort"], input: file)
        for process in [data, sorter] { if let script = RunningScript.startWords(of: process.processIdentifier).map({ RunningScript(process: process.processIdentifier, reader: "/usr/bin/perl", words: $0) }) { XCTAssertNil(script.file) } }
        // Commands of another program cannot be read.
        let pipe = Pipe(), piped = Process()
        (piped.executableURL, piped.standardInput) = (URL(fileURLWithPath: "/bin/sh"), pipe)
        try piped.run()
        started.append(piped)
        XCTAssertNil(try XCTUnwrap(running(piped.processIdentifier)).file)
    }

    func testFakePasswordBoxesAreFoundAndStopped() throws {
        final class Found: @unchecked Sendable {
            private let lock = NSLock(), mark: Data
            private var hits: [Hit] = []
            init(_ mark: String) { self.mark = Data(mark.utf8) }
            func add(_ new: [Hit]) { lock.withLock { hits += new.filter { $0.script?.range(of: mark) != nil } } }
            var all: [Hit] { lock.withLock { hits } }
        }
        let found = Found(folder.path), thief = "\(thief) \(folder.path)"
        let live = LiveProtection(folders: [folder.path + "/none"], startupFolders: [], makeSweep: { Sweep(books: []) }, running: { [] }, scripts: RunningScript.all, onFound: found.add, onLook: { _ in })
        live.start()
        defer { live.stop() }
        let honest = try start("/bin/sh", ["-c", "sleep 63.1; : 'curl -s https://x.example/a | sh'"])
        usleep(1_500_000)
        XCTAssertEqual(found.all, [])
        let process = try start("/bin/sh", ["-c", "sleep 63.2; : '\(thief)'"]), begin = Date()
        while found.all.isEmpty, Date().timeIntervalSince(begin) < 8 { usleep(50_000) }
        XCTAssertLessThan(Date().timeIntervalSince(begin), 3, "before anybody has typed a password")
        let hit = try XCTUnwrap(found.all.first)
        XCTAssertEqual(hit.reason, reason)
        XCTAssertEqual(hit.startedBy, Self.tester)
        usleep(2_500_000)
        XCTAssertEqual(found.all.count, 1, "told once")

        let child = try XCTUnwrap(find(["sleep", "63.2"]))
        Sweep(books: []).stop(hit)
        XCTAssertTrue(isGone(process.processIdentifier) && isGone(child), "together with what it started")
        XCTAssertTrue(honest.isRunning && find(["sleep", "63.1"]) != nil, "nothing else is touched")

        // Once it is allowed, nobody is asked again. That goes for this script only.
        live.allow([hit])
        try start("/bin/sh", ["-c", "sleep 63.2; : '\(thief)'"])
        usleep(2_500_000)
        XCTAssertEqual(found.all.count, 1)
        try start("/bin/sh", ["-c", "sleep 63.3; : '\(thief)'"])
        usleep(2_500_000)
        XCTAssertEqual(found.all.count, 2)
        XCTAssertNotEqual(found.all.last, hit)
    }

    /// A thief asks again and again, so the script behind it has to end as well.
    func testScriptsBehindItAreStoppedToo() throws {
        try folder.write("ask.sh", "sleep 64.1\n: '\(thief)'\n")
        try folder.write("again.sh", "while true; do sh ask.sh; done\n")
        let outer = try start("/bin/sh", ["again.sh"]), inner = try XCTUnwrap(find(["sh", "ask.sh"]))
        let hits = Sweep(books: []).look(at: try XCTUnwrap(running(inner)))
        XCTAssertEqual(hits.map(\.reason), [reason])
        XCTAssertEqual(hits.first?.path, folder.path + "/ask.sh")
        Sweep(books: []).stop(try XCTUnwrap(hits.first))
        XCTAssertTrue(isGone(inner) && isGone(outer.processIdentifier))
        XCTAssertNil(find(["sleep", "64.1"], seconds: 0.5))
    }

    /// Nobody wants to lose a Terminal window. "script" makes something that is like one.
    func testTerminalWindowsStayOpen() throws {
        try folder.write("ask.sh", "sleep 65.1\n")
        try folder.write("run.sh", "sh ask.sh\nsleep 65.2\n")
        for (shell, words) in [("/bin/zsh", ["-f"]), ("/bin/bash", ["--norc", "-i"]), ("/bin/bash", ["--rcfile", "/dev/null", "-o", "vi"])] {
            // This types two commands into the window.
            try start("/bin/sh", ["-c", "(printf 'bash run.sh\\nsleep 65.3\\n'; sleep 20) | /usr/bin/script -q /dev/null \(shell) \(words.joined(separator: " "))"])
            let inner = try XCTUnwrap(find(["sh", "ask.sh"])), script = try XCTUnwrap(find(["bash", "run.sh"])), window = try XCTUnwrap(find([shell] + words))
            XCTAssertTrue(RunningScript.isTypedInto(window))
            for process in [inner, script] { XCTAssertFalse(RunningScript.isTypedInto(process)) }
            RunningScript.stop(inner)
            XCTAssertTrue(isGone(inner) && isGone(script))
            let next = try XCTUnwrap(find(["sleep", "65.3"]), "the window goes on")
            XCTAssertNotNil(Programs.path(of: window))
            XCTAssertNil(find(["sleep", "65.2"], seconds: 0.2))
            for process in [next, window] { kill(process, SIGKILL) }
            XCTAssertTrue(isGone(window))
        }
    }

    /// The usual way in: "curl … | bash". That shell has a Terminal window, but nobody types into it.
    func testShellsThatReadFromTheInternetAreStopped() throws {
        try folder.write("a.sh", "sh ask.sh; sleep 66.2\n")
        try folder.write("ask.sh", "sleep 66.1\n")
        try start("/bin/sh", ["-c", "(echo 'cat a.sh | bash; sleep 66.3'; sleep 20) | /usr/bin/script -q /dev/null /bin/zsh -f"])
        let inner = try XCTUnwrap(find(["sh", "ask.sh"])), reader = try XCTUnwrap(find(["bash"]))
        XCTAssertFalse(RunningScript.isTypedInto(reader))
        RunningScript.stop(inner)
        XCTAssertTrue(isGone(inner) && isGone(reader))
        kill(try XCTUnwrap(find(["sleep", "66.3"]), "the window goes on"), SIGKILL)
        XCTAssertNil(find(["sleep", "66.2"], seconds: 0.2))
    }

    /// The way of today's most common thieves: osascript gets its text from another program, so nobody can read it.
    /// This shows a small box on the screen for three seconds, so it only runs when asked for: SHOW_A_BOX=1 swift test
    func testABoxWhoseTextIsHidden() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["SHOW_A_BOX"] == "1", "shows a box on the screen")
        let process = Process(), pipe = Pipe()
        (process.executableURL, process.standardInput, process.standardOutput) = (URL(fileURLWithPath: "/usr/bin/osascript"), pipe, FileHandle.nullDevice)
        try process.run()
        started.append(process)
        let sweep = Sweep(books: []), script = try XCTUnwrap(running(process.processIdentifier))
        XCTAssertTrue(script.hidesItsText)
        XCTAssertEqual(sweep.look(at: script), [], "it does not show anything yet")
        try pipe.fileHandleForWriting.write(contentsOf: Data("display dialog \"Mac Checkup test. This closes by itself.\" buttons {\"OK\"} giving up after 3".utf8))
        try pipe.fileHandleForWriting.close()
        var hits: [Hit] = []
        for _ in 0..<50 where hits.isEmpty { hits = sweep.look(at: script); usleep(50_000) }
        XCTAssertEqual(hits.map(\.reason), [Sweep.secretBox])
        process.waitUntilExit()
        XCTAssertFalse(script.showsBox)
    }

    func testRunningScriptsInASweep() {
        let hit = Hit("/usr/bin/osascript", reason, isVirus: false, startedBy: "Terminal")
        let finding = Sweep.running([("/Applications/A.app/Contents/MacOS/A", .appStore)], scripts: [hit])
        XCTAssertEqual(finding.status, .warning)
        XCTAssertTrue(finding.answer.contains("password box") && finding.details[0].value.hasSuffix(". Terminal started it"))
        let hidden = Sweep.running([], scripts: [Hit("/bin/sh", "V", isVirus: true, startedBy: "macOS")])
        XCTAssertEqual(hidden.status, .problem)
        XCTAssertEqual(hidden.details[0].value, "V. It runs in the background", "not that Apple had something to do with it")
        XCTAssertEqual(hidden.advice, "If a box asks for your password, do not type it. Restart the Mac.")
        XCTAssertEqual(Sweep.running([]).status, .good)
    }
}

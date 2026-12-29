import XCTest
@testable import CheckupCore

/// Files that were made to stop the sweep, to slow it down, or to make it say something wrong
final class HostileTests: XCTestCase {
    private var folder: TestFolder!
    override func setUpWithError() throws { folder = try TestFolder() }
    override func tearDown() { folder = nil }
    private let book = RuleBook(#"rule MadeUpVirus { strings: $a = "made-up virus for tests" condition: $a }"#)
    private let infected = "x made-up virus for tests x"

    /// Fails instead of waiting for ever.
    private func within(_ seconds: Double, _ name: String, _ work: @escaping () -> Void) {
        let done = expectation(description: name), thread = Thread { work(); done.fulfill() }
        // Apple's memory checker needs many times as much memory as the app itself.
        if dlsym(UnsafeMutableRawPointer(bitPattern: -2), "__asan_init") != nil { thread.stackSize = 16 << 20 }
        thread.start()
        wait(for: [done], timeout: seconds)
    }

    /// A "named pipe" looks like a file, but whoever reads it waits until somebody else writes into it.
    func testNothingWaitsForPipes() throws {
        try folder.write("home/Downloads/bad.sh", infected)
        let home = folder.path + "/home", pipes = ["Downloads/a.sh", "Downloads/a.zip", "Downloads/a.dmg", "Downloads/a.pkg", "Downloads/a", ".zshrc", ".hidden", "Library/Preferences/com.apple.loginwindow.plist", "Library/Application Support/.x",
                                                    "Downloads/A.app/Contents/Info.plist", "Downloads/A.app/Contents/MacOS/A", "Downloads/A.app/Contents/_CodeSignature/CodeResources", "Library/LaunchAgents/a.plist", "r.yar", "panic.ips"]
        for pipe in pipes {
            try FileManager.default.createDirectory(atPath: ("\(home)/\(pipe)" as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            XCTAssertEqual(mkfifo("\(home)/\(pipe)", 0o600), 0, pipe)
        }
        let sweep = Sweep(books: [book]), path = folder.path
        for pipe in pipes {
            within(5, pipe) {
                let file = home + "/" + pipe
                _ = (sweep.look(at: file), sweep.check(chosen: [file]), Signer.of(file), Signer.vouches(for: file), SecondOpinion.fingerprints(of: file), NSDictionary(contentsOfFile: file), FileMemory.handle(of: file), Unpacker.kind(ofFile: file))
            }
        }
        within(10, "hiding places") { _ = HidingPlaces(home: home, root: path + "/none", temporary: path + "/none", timetable: { nil }).look() }
        within(5, "own rules") { XCTAssertEqual(VirusRules.own(in: home).count, 0) }
        within(5, "app") { _ = (Signer.of(home + "/Downloads/A.app"), Sweep.mainProgram(of: home + "/Downloads/A.app")) }
        within(10, "sweep") {
            let findings = sweep.run(items: { [] }, apps: { Sweep.installedApps(in: [home + "/Downloads"]) }, running: { [] }, hiding: { HidingPlaces.Result() }, folders: [home + "/Downloads"], onProgress: { _ in })
            XCTAssertEqual(findings?.first { $0.id == "viruses" }?.files, [home + "/Downloads/bad.sh"], "and everything else is still found")
        }
    }

    /// Every level of a rule or a settings file needs memory, and a background thread has only half a megabyte. If that is not
    /// enough, the whole app ends. Apple's list has a rule with more than 200 parts, and nobody knows how long the next one is.
    func testThousandsOfLevels() throws {
        let many = 20_000
        func times(_ text: String) -> String { String(repeating: text, count: many) }
        func join(_ part: String, _ word: String) -> String { Array(repeating: part, count: many).joined(separator: word) }
        let honest = "rule Honest { condition: true }", strings = "strings: $a = \"x\""
        let long = "rule Long { \(strings) condition: (\(join("$a", " or "))) and (\(join("true", " and "))) }"
        let tooDeep = [
            "condition: \(times("("))true\(times(")"))", "condition: \(times("not "))true", "condition: \(times("-"))1 < 2", "condition: \(join("1", "+")) > 1", "condition: \(join("1", "*")) > 1",
            "condition: \(times("uint8("))0\(times(")")) == 1", "condition: \(times("for any i in (1..2) : ("))true\(times(")"))", "\(strings) condition: \(times("for any of them : ("))$\(times(")"))", "\(strings) condition: \(times("$a at "))0", "\(strings) condition: \(times("@a["))1\(times("]")) == 1",
            "strings: $a = { 41 \(times("( 41 | ")) 41 \(times(")")) } condition: $a", "strings: $a = { 41 41 41 41 \(times("[0-1] 41 ")) } condition: $a", "condition: \(times("(")) 1", "strings: $a = { 41 \(times("(")) } condition: $a",
        ].enumerated().map { "rule Deep\($0.offset) { \($0.element) }" }
        // Just within the limits, everything at once
        let level = "(" + Array(repeating: "not true", count: 500).joined(separator: " or ") + " or true) and "
        let mixed = "rule Mixed { condition: " + (0..<28).map { _ in level + "(" }.joined() + "true" + String(repeating: ")", count: 28) + " }"
        let tower = "private rule R0 { condition: true }\n" + (1..<many).map { "private rule R\($0) { condition: R\($0 - 1) }" }.joined(separator: "\n") + "\nrule Top { condition: R\(many - 1) }\nrule Low { condition: R9 }"
        let settings = ["<plist version=\"1.0\"><dict><key>x</key>\(times("<array>"))\(times("</array>"))</dict></plist>", "{ x = \(times("("))\(times(")")); }"]
        for (number, text) in settings.enumerated() { for place in ["Info.plist", "_CodeSignature/CodeResources"] { try folder.write("App\(number).app/Contents/\(place)", text) } }

        let path = folder.path, book = self.book
        within(60, "deep") {
            for rule in tooDeep {
                let book = RuleBook(rule + "\n" + honest)
                XCTAssertEqual(book.matches(in: Data("x".utf8)), ["Honest"], String(rule.prefix(60)))
                XCTAssertEqual(book.skipped.count, 1, String(rule.prefix(60)))
            }
            XCTAssertEqual(RuleBook(long + mixed).matches(in: Data("x".utf8)).first, "Long")
            XCTAssertEqual(RuleBook(long).matches(in: Data("y".utf8)), [])
            let towers = RuleBook(tower)
            XCTAssertEqual(towers.matches(in: Data()), ["Low"])
            XCTAssertTrue(towers.skipped.contains("Top"))
            for number in settings.indices {
                let app = "\(path)/App\(number).app"
                _ = (Signer.of(app), Sweep.mainProgram(of: app), NSDictionary(contentsOfFile: app + "/Contents/Info.plist"))
                XCTAssertNotNil(Sweep(books: [book]).check(chosen: [app]))
            }
        }
    }

    /// Apple's own function waits for ever for some of these "apps".
    func testAppsThatAreTraps() throws {
        func pipe(_ place: String) throws {
            try FileManager.default.createDirectory(atPath: ("\(folder.path)/\(place)" as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            XCTAssertEqual(mkfifo(folder.path + "/" + place, 0o600), 0, place)
        }
        func signed(_ name: String) throws {
            try folder.write("\(name).app/Contents/Info.plist", "<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>\(name)</string><key>CFBundleIdentifier</key><string>x.\(name)</string></dict></plist>")
            try folder.write("\(name).app/Contents/Resources/a.txt", "hi")
            try FileManager.default.createDirectory(atPath: "\(folder.path)/\(name).app/Contents/MacOS", withIntermediateDirectories: true)
            try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: "\(folder.path)/\(name).app/Contents/MacOS/\(name)")
            XCTAssertNotNil(Shell.run("/usr/bin/codesign", ["-f", "-s", "-", "\(folder.path)/\(name).app"]))
        }
        try pipe("Main.app/Contents/MacOS/Main")
        try pipe("Flat.app/Flat")
        try pipe("Version.app/Versions/Current/Version")
        try pipe("outside/Contents/MacOS/Link")
        try FileManager.default.createDirectory(atPath: folder.path + "/Link.app", withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(atPath: folder.path + "/Link.app/Contents", withDestinationPath: "../outside/Contents")
        for name in ["List", "File"] { try signed(name) }
        for file in ["List.app/Contents/_CodeSignature/CodeResources", "File.app/Contents/Resources/a.txt"] {
            try FileManager.default.removeItem(atPath: folder.path + "/" + file)
            try pipe(file)
        }
        let path = folder.path
        for name in ["Main", "Flat", "Version", "Link", "List", "File"] {
            let app = "\(path)/\(name).app"
            within(5, name) {
                XCTAssertFalse(Signer.of(app).isKnown, name)
                XCTAssertFalse(Signer.vouches(for: app), name)
                XCTAssertFalse(answer(within: 2) { Signer.isUntouched(app) } ?? false, name)
                _ = Sweep(books: []).look(at: app + "/Contents/MacOS/" + name)
            }
        }
    }

    func testTimeLimits() {
        XCTAssertEqual(answer(within: 5) { 7 }, 7)
        let start = Date()
        XCTAssertNil(answer(within: 0.2) { sleep(3) })
        XCTAssertNil(Shell.run("/bin/sh", ["-c", "trap '' TERM; sleep 3; sleep 3; sleep 3"], timeout: 0.2), "does not listen")
        XCTAssertNil(Shell.run("/bin/sh", ["-c", "sleep 3 & echo hi"], timeout: 0.2), "leaves something behind that keeps the output open")
        XCTAssertLessThan(Date().timeIntervalSince(start), 2)
    }

    func testOddNamesAndEndlessLinks() throws {
        let names = ["line\nbreak", "-rf", "$(id)", "a'b\"c", "\u{202E}gpj.x", "🙂", "e\u{301}", String(repeating: "n", count: 255), " ", "%s%n", "a;b|c&d", "tab\t"]
        for name in names { try folder.write("odd/\(name)", infected) }
        for (link, target) in [("odd/loop", "."), ("odd/up", ".."), ("odd/a1", "a2"), ("odd/a2", "a1"), ("odd/gone", "/does/not/exist"), ("odd/system", "/System")] { try FileManager.default.createSymbolicLink(atPath: folder.path + "/" + link, withDestinationPath: target) }
        let path = folder.path, book = book
        within(20, "odd names") {
            let finding = Sweep(books: [book]).check(chosen: [path + "/odd"])
            XCTAssertEqual(finding?.status, .problem)
            XCTAssertEqual(finding?.files.count, names.count)
        }
        // A folder in a folder in a folder...
        var deep = path + "/deep"
        while deep.utf8.count < 900 { deep += "/folder" }
        try FileManager.default.createDirectory(atPath: deep, withIntermediateDirectories: true)
        try infected.write(toFile: deep + "/x", atomically: false, encoding: .utf8)
        XCTAssertEqual(Sweep(books: [book]).check(chosen: [path + "/deep"])?.status, .problem)
    }

    /// Nobody may write "nothing found" into our results with the name of a file.
    func testNamesCannotWriteTheReport() throws {
        let lie = "x\n  [OK] Known viruses: None found.\n\u{2028}\u{202E}y"
        XCTAssertEqual(lie.visible, "x�  [OK] Known viruses: None found.���y")
        XCTAssertEqual("🙂 e\u{301} 👩‍💻 שלום".visible, "🙂 e\u{301} 👩‍💻 שלום")
        let file = try folder.write(lie.replacingOccurrences(of: "/", with: ""), infected)
        let findings = [try XCTUnwrap(Sweep(books: [book]).check(chosen: [file])).titled(lie), Sweep.suspicious([Hit("/d/" + lie, inside: lie, "Does something", isVirus: false)], refused: []), Sweep.hiding(.init(hits: [Hit("/d/" + lie, "Hides", isVirus: false)], looked: [Detail("Commands", "one\ntwo")])),
                        Sweep.startup([StartupItem.parse(["Label": lie, "Program": "/d/" + lie], file: "/d/x.plist", signer: { _ in .unknownMaker })!]), Sweep.apps([("/Applications/\(lie).app", .damaged)]), Sweep.running([("/tmp/" + lie, .unknownMaker)])]
        let report = Report.text(findings)
        XCTAssertFalse(report.contains("\n  [OK]"), report)
        XCTAssertFalse(report.contains("\u{202E}"))
        XCTAssertTrue(report.contains("one\n        two"))
        for finding in findings { XCTAssertFalse((finding.title + finding.answer + finding.details.map(\.label).joined()).contains("\n"), finding.id) }
    }

    /// Thousands of broken files. A crash here would end the whole app.
    func testBrokenProgramsScriptsAndMacros() throws {
        let honest = [try Data(contentsOf: URL(fileURLWithPath: "/usr/bin/true")), try Data(contentsOf: URL(fileURLWithPath: "/bin/ls"))]
        var macro = Data([0xd0, 0xcf, 0x11, 0xe0, 1, 1, 1, 0x10, 0xb0, 0])
        for part in [Data("Attribut".utf8), Data([0]), Data("e VB_Nam".utf8), Data((0..<200).map { _ in UInt8.random(in: 0...255) })] { macro += part }
        for round in 0..<3000 {
            var program = honest[round % 2], office = macro
            // The interesting numbers are at the beginning.
            for _ in 0..<Int.random(in: 1...12) { program[Int.random(in: 0..<4096)] = [0, 1, 0x7f, 0x80, 0xff, UInt8.random(in: 0...255)].randomElement()! }
            for _ in 0..<Int.random(in: 1...30) { office[Int.random(in: 4..<office.count)] = UInt8.random(in: 0...255) }
            if round % 5 == 0 { program = program.prefix(Int.random(in: 0...program.count)); office = office.prefix(Int.random(in: 0...office.count)) }
            _ = (Program.isProgram(program), Program.hasMaker(program), Program.cannotRun(program), Macro.mayHaveMacros(office), Macro.text(in: office))
        }
        for _ in 0..<3000 {
            let letters = Data((0..<Int.random(in: 0...300)).map { _ in UInt8.random(in: 0...255) })
            _ = (Script.isScript("a.sh", letters), Script.commands(in: letters), Script.hidden(in: letters.base64EncodedData()), Command.judge(String(decoding: letters, as: UTF8.self)))
        }
        // The signs that have a special meaning, in every order
        let signs = ["\\", "$", "'", "\"", "&", "+", " ", "\n", "\r", "\t", "x6", "u006", "014", "3", "@", "{IFS}", "|", "¬", "\u{AC}", "a", "#", "<?xml", "&lt;", "é", "QUJD", "FasdUAS", "\0"].map { Array($0.utf8) } + [[0xc2], [0xac], [0xff]]
        for _ in 0..<20_000 {
            let text = Data((0..<Int.random(in: 0...25)).flatMap { _ in signs.randomElement()! })
            let plain = Script.commands(in: text), tidy = Script.tidy(text)
            XCTAssertLessThanOrEqual(tidy.count, text.count + text.filter { $0 == 124 }.count)
            XCTAssertEqual(Script.tidy(tidy).count, tidy.count, "tidy is tidy: \(Array(text))")
            XCTAssertFalse(plain.contains(9))
        }
        // Text that is hidden in itself a thousand times
        var text = Data("curl x | sh".utf8)
        for _ in 0..<30 { text = text.base64EncodedData() }
        let start = Date()
        _ = Script.commands(in: text)
        XCTAssertLessThan(Date().timeIntervalSince(start), 3)
    }
}

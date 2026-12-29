import CoreWLAN
import XCTest
@testable import CheckupCore

final class SecurityTests: XCTestCase {
    func testProtectionsThatAreOnOrOff() {
        XCTAssertEqual(SecurityChecks.encryption("FileVault is On.\n").status, .good)
        XCTAssertEqual(SecurityChecks.encryption("FileVault is Off.").status, .warning)
        XCTAssertEqual(SecurityChecks.systemProtection("System Integrity Protection status: enabled.").status, .good)
        XCTAssertEqual(SecurityChecks.systemProtection("System Integrity Protection status: disabled.").status, .problem)
        XCTAssertEqual(SecurityChecks.appCheck("assessments enabled").status, .good)
        XCTAssertEqual(SecurityChecks.appCheck("assessments disabled").status, .problem)
        XCTAssertEqual(SecurityChecks.firewall("Firewall is enabled. (State = 1)").status, .good)
        XCTAssertEqual(SecurityChecks.firewall("Firewall is set to block all non-essential incoming connections (State = 2)").status, .good)
        XCTAssertEqual(SecurityChecks.firewall("Firewall is disabled. (State = 0)").status, .warning)
    }

    /// The most important rule of this app: no clear answer never means "fine".
    func testUnclearAnswersAreNeverGood() {
        for text in [nil, "", "Error: not permitted", "something new in macOS 30"] {
            for finding in [SecurityChecks.encryption(text), SecurityChecks.systemProtection(text), SecurityChecks.appCheck(text),
                            SecurityChecks.firewall(text), SecurityChecks.screenLock(text)] {
                XCTAssertEqual(finding.status, .unknown, "\(finding.id) with \(text ?? "nothing")")
            }
        }
        for finding in [SecurityChecks.automaticUpdates(nil), SecurityChecks.signIn(nil), SecurityChecks.profiles(nil), SecurityChecks.virusProtection(version: nil, updated: nil),
                        ConnectionChecks.hosts(nil), ConnectionChecks.listeners(nil)] {
            XCTAssertEqual(finding.status, .unknown, finding.id)
        }
    }

    func testVirusListAge() {
        let now = Date()
        func finding(_ days: Double) -> Finding { SecurityChecks.virusProtection(version: "5380", updated: now.addingTimeInterval(-days * 86400), now: now) }
        XCTAssertEqual(finding(7).answer, "Up to date. The list was updated 7 days ago.")
        XCTAssertEqual(finding(0).answer, "Up to date. The list was updated today.")
        XCTAssertEqual(finding(90).status, .warning)
    }

    func testUpdates() {
        XCTAssertEqual(SecurityChecks.automaticUpdates(["AutomaticallyInstallMacOSUpdates": true]).status, .good)
        XCTAssertEqual(SecurityChecks.automaticUpdates(["AutomaticallyInstallMacOSUpdates": false]).status, .info)
        XCTAssertEqual(SecurityChecks.automaticUpdates(["CriticalUpdateInstall": false]).status, .problem)
        XCTAssertEqual(SecurityChecks.automaticUpdates(["ConfigDataInstall": NSNumber(value: 0)]).status, .problem)
    }

    func testScreenLockAndSignIn() {
        XCTAssertEqual(SecurityChecks.screenLock("screenLock delay is immediate").status, .good)
        XCTAssertEqual(SecurityChecks.screenLock("screenLock delay is 60 seconds").answer, "Asks for your password after 60 seconds.")
        XCTAssertEqual(SecurityChecks.screenLock("screenLock delay is 3600 seconds").status, .warning)
        XCTAssertEqual(SecurityChecks.screenLock("screenLock is off").status, .problem)
        XCTAssertEqual(SecurityChecks.signIn([:]).status, .good)
        XCTAssertEqual(SecurityChecks.signIn(["GuestEnabled": true]).status, .info)
        XCTAssertEqual(SecurityChecks.signIn(["autoLoginUser": "someone"]).status, .problem)
        XCTAssertFalse(SecurityChecks.signIn(["autoLoginUser": "someone"]).answer.contains("someone"), "no names in results")
    }

    func testRemoteAccess() {
        XCTAssertEqual(SecurityChecks.remoteAccess(openPorts: []).status, .good)
        XCTAssertEqual(SecurityChecks.remoteAccess(openPorts: [.fileSharing]).status, .info)
        XCTAssertEqual(SecurityChecks.remoteAccess(openPorts: [.remoteLogin, .screenSharing]).answer, "Switched on: Remote Login, Screen Sharing.")
    }

    func testKnockingOnAPort() throws {
        // Open a door ourselves, so the test does not depend on what this Mac has switched on.
        let door = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(door) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let port: UInt16 = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { pointer in
                XCTAssertEqual(Darwin.bind(door, pointer, size), 0)
                XCTAssertEqual(listen(door, 1), 0)
                XCTAssertEqual(getsockname(door, pointer, &size), 0)
            }
            return UInt16(bigEndian: $0.pointee.sin_port)
        }
        XCTAssertTrue(SecurityChecks.isOpen(port))
        XCTAssertFalse(SecurityChecks.isOpen(1))
    }

    func testProfiles() {
        XCTAssertEqual(SecurityChecks.profiles("There are no configuration profiles installed for user 'x'").status, .good)
        XCTAssertEqual(SecurityChecks.profiles("x[1] attribute: profileIdentifier: com.apple.ManagedSettings.effective").status, .good)
        XCTAssertEqual(SecurityChecks.profiles("x[1] attribute: profileIdentifier: com.adware.proxy").status, .warning)
    }

    // MARK: Connection

    func testWifi() {
        func status(_ kind: CWSecurity?, isOn: Bool = true, isConnected: Bool = true) -> Status {
            ConnectionChecks.wifi(isOn: isOn, isConnected: isConnected, security: kind).status
        }
        XCTAssertEqual(status(.wpa3Personal), .good)
        XCTAssertEqual(status(.wpa2Personal), .good)
        XCTAssertEqual(status(CWSecurity.none), .warning)
        XCTAssertEqual(status(.WEP), .warning)
        XCTAssertEqual(status(CWSecurity.none, isConnected: false), .info, "not connected is not an open network")
        XCTAssertEqual(status(nil, isOn: false), .info)
        XCTAssertEqual(status(.unknown), .unknown)
    }

    func testVPN() {
        XCTAssertEqual(ConnectionChecks.vpn(interface: "utun4").status, .good)
        XCTAssertEqual(ConnectionChecks.vpn(interface: "en0").status, .info)
        XCTAssertEqual(ConnectionChecks.vpn(interface: nil).status, .info)
    }

    func testProxy() {
        XCTAssertEqual(ConnectionChecks.proxy([:]).status, .good)
        XCTAssertEqual(ConnectionChecks.proxy(["HTTPEnable": 0, "HTTPProxy": "old.example"]).status, .good)
        let found = ConnectionChecks.proxy(["HTTPSEnable": 1, "HTTPSProxy": "10.0.0.9", "HTTPSPort": 8080])
        XCTAssertEqual(found.status, .warning)
        XCTAssertEqual(found.details, [Detail("Secure web", "10.0.0.9:8080")])
        XCTAssertEqual(ConnectionChecks.proxy(["ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": "http://x/p.pac"]).status, .warning)
    }

    func testHostsFile() {
        let normal = "##\n# Host Database\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1 localhost\n"
        XCTAssertEqual(ConnectionChecks.hosts(normal).status, .good)
        XCTAssertEqual(ConnectionChecks.hosts(normal + "0.0.0.0 ads.example # comment").status, .info)
        let hijacked = ConnectionChecks.hosts(normal + "203.0.113.5 bank.example www.bank.example\r\n# 1.2.3.4 ignored.example")
        XCTAssertEqual(hijacked.status, .warning)
        XCTAssertEqual(hijacked.details.map(\.label), ["bank.example", "www.bank.example"])
    }

    func testDNS() {
        XCTAssertEqual(ConnectionChecks.dns(byHand: [], inUse: ["192.168.1.1"]).status, .good)
        XCTAssertEqual(ConnectionChecks.dns(byHand: ["1.1.1.1"], inUse: ["1.1.1.1"]).answer, "Set by hand to Cloudflare.")
        XCTAssertEqual(ConnectionChecks.dns(byHand: ["203.0.113.7"], inUse: ["203.0.113.7"]).status, .info)
        XCTAssertTrue(["10.0.0.1", "192.168.0.1", "172.20.1.1", "100.100.1.1", "fe80::1", "fd00::1"].allSatisfy(ConnectionChecks.isPrivate))
        XCTAssertFalse(["172.32.0.1", "8.8.8.8", "2606:4700::1111"].contains(where: ConnectionChecks.isPrivate))
    }

    func testOpenConnections() {
        let text = """
        COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
        rapportd 10 me 8u IPv4 0x1 0t0 TCP *:49152 (LISTEN)
        rapportd 66 me 8u IPv4 0x1 0t0 TCP *:6666 (LISTEN)
        Python 20 me 8u IPv4 0x1 0t0 TCP 127.0.0.1:8000 (LISTEN)
        My\\x20Server 30 me 8u IPv6 0x1 0t0 TCP *:3000 (LISTEN)
        """
        let finding = ConnectionChecks.listeners(text) { $0 == 10 }
        XCTAssertEqual(finding.status, .info)
        XCTAssertEqual(finding.answer, "2 apps besides Apple's: My Server, rapportd.", "a program that only borrows Apple's name is not trusted")
        XCTAssertEqual(finding.details.map(\.label), ["My Server", "rapportd", "rapportd (Apple)"])
    }

    // MARK: Report

    func testReportHidesThePersonAndExplainsProblems() {
        let text = Report.text([
            Finding("a", .sweep, "Files", .problem, "Bad file at \(NSHomeDirectory())/x.", meaning: "m", advice: "Delete it.", details: [Detail("Where", "there")]),
            Finding("b", .health, "Heat", .good, "Cool.", meaning: "m", details: [Detail("Hidden", "detail")]),
        ])
        XCTAssertFalse(text.contains(NSHomeDirectory()))
        XCTAssertTrue(text.contains("[Problem] Files: Bad file at ~/x."))
        XCTAssertTrue(text.contains("What to do: Delete it."))
        XCTAssertFalse(text.contains("Hidden"), "details only where something is wrong")
        XCTAssertLessThan(text.range(of: "HEALTH")!.lowerBound, text.range(of: "VIRUS PROTECTION")!.lowerBound)
    }

    func testSummary() {
        func make(_ status: Status) -> Finding { Finding("x", .health, "X", status, "", meaning: "") }
        XCTAssertEqual(Report.summary([make(.good), make(.info)]), "Everything looks fine")
        XCTAssertEqual(Report.summary([make(.warning)]), "1 thing to look at")
        XCTAssertEqual(Report.summary([make(.problem), make(.problem), make(.warning)]), "2 problems found, and 1 thing to look at")
    }

    func testRunningATool() {
        XCTAssertEqual(Shell.run("/bin/echo", ["hi"]), "hi\n")
        XCTAssertNil(Shell.run("/does/not/exist"))
        let start = Date()
        XCTAssertNil(Shell.run("/bin/sleep", ["20"], timeout: 0.3))
        XCTAssertLessThan(Date().timeIntervalSince(start), 5)
        XCTAssertEqual(Shell.run("/usr/bin/seq", ["1", "60000"])?.split(separator: "\n").count, 60000, "long output must not get stuck")
    }
}

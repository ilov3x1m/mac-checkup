import Darwin
import Foundation

/// Are the protections that come with macOS switched on?
/// As in HealthChecks, the judging functions take plain values so they can be tested.
public enum SecurityChecks {
    public static func run() -> [Finding] {
        let updates = settings("/Library/Preferences/com.apple.SoftwareUpdate")
        let login = settings("/Library/Preferences/com.apple.loginwindow")
        return [
            encryption(Shell.run("/usr/bin/fdesetup", ["status"])),
            systemProtection(Shell.run("/usr/bin/csrutil", ["status"])),
            appCheck(Shell.run("/usr/sbin/spctl", ["--status"])),
            virusProtection(version: VirusRules.appleVersion, updated: VirusRules.appleUpdated),
            automaticUpdates(updates),
            firewall(Shell.run("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"])),
            screenLock(Shell.run("/usr/sbin/sysadminctl", ["-screenLock", "status"])),
            signIn(login),
            remoteAccess(openPorts: RemoteService.allCases.filter { isOpen($0.port) }),
            profiles(Shell.run("/usr/bin/profiles", ["list"])),
        ]
    }

    private static func settings(_ path: String) -> [String: Any]? {
        NSDictionary(contentsOfFile: path + ".plist") as? [String: Any]
    }

    private static let privacy = "com.apple.settings.PrivacySecurity.extension"

    /// Builds the result for a protection that is simply on or off.
    /// If the tool said something unexpected, the result is "could not check", never "on".
    private static func onOff(_ id: String, _ title: String, isOn: Bool?, whenOn: String, whenOff: String, offStatus: Status = .problem,
                              meaning: String, advice: String, action: Action? = nil) -> Finding {
        guard let isOn else {
            return Finding(id, .security, title, .unknown, "macOS did not give a clear answer.", meaning: meaning, action: action)
        }
        return Finding(id, .security, title, isOn ? .good : offStatus, isOn ? whenOn : whenOff,
                       meaning: meaning, advice: isOn ? nil : advice, action: action)
    }

    static func encryption(_ text: String?) -> Finding {
        let isOn = text.flatMap { $0.contains("FileVault is On") ? true : $0.contains("FileVault is Off") ? false : nil }
        return onOff("filevault", "Disk encryption", isOn: isOn, whenOn: "On. Nobody can read your files without your password.",
                     whenOff: "Off. Anyone who has the Mac could read your files.", offStatus: .warning,
                     meaning: "FileVault locks everything on the drive with your password.",
                     advice: "Turn on FileVault and keep the recovery key somewhere safe.",
                     action: .openSettings(privacy + "?FileVault"))
    }

    static func systemProtection(_ text: String?) -> Finding {
        let isOn = text.flatMap { $0.contains("status: enabled") ? true : $0.contains("status: disabled") ? false : nil }
        return onOff("sip", "System protection", isOn: isOn, whenOn: "On. Apps cannot change macOS itself.",
                     whenOff: "Off. Harmful software could change macOS itself.",
                     meaning: "System Integrity Protection stops every app, even with your password, from altering core parts of macOS.",
                     advice: "Start in Recovery, open Terminal and run: csrutil enable")
    }

    static func appCheck(_ text: String?) -> Finding {
        let isOn = text.flatMap { $0.contains("assessments enabled") ? true : $0.contains("assessments disabled") ? false : nil }
        return onOff("gatekeeper", "App check", isOn: isOn, whenOn: "On. macOS checks new apps before they open.",
                     whenOff: "Off. Any app can run without being checked.",
                     meaning: "Gatekeeper checks who made an app and whether Apple has scanned it for known viruses.",
                     advice: "In Privacy & Security, allow apps only from the App Store and known developers.",
                     action: .openSettings(privacy + "?Security"))
    }

    static func virusProtection(version: String?, updated: Date?, now: Date = Date()) -> Finding {
        let title = "Built-in virus protection"
        let meaning = "macOS has its own virus scanner, XProtect. Apple updates its list of known viruses in the background."
        guard let version, let updated else {
            return Finding("xprotect", .security, title, .unknown, "Apple's virus list was not found.", meaning: meaning)
        }
        let days = Int(now.timeIntervalSince(updated) / 86400)
        let old = days > 60
        return Finding("xprotect", .security, title, old ? .warning : .good,
                       old ? "The virus list is \(days) days old." : "Up to date. The list was updated \(days <= 0 ? "today" : counted(days, "day") + " ago").",
                       meaning: meaning, advice: old ? "Check for updates, and make sure security updates install automatically." : nil,
                       details: [Detail("Version", version), Detail("Updated", updated.formatted(date: .abbreviated, time: .omitted))],
                       action: .openSettings("com.apple.Software-Update-Settings.extension"))
    }

    static func automaticUpdates(_ settings: [String: Any]?) -> Finding {
        let title = "Automatic updates"
        let meaning = "Most attacks use holes that were already fixed. Installing updates quickly is the best protection there is."
        let action = Action.openSettings("com.apple.Software-Update-Settings.extension")
        guard let settings else {
            return Finding("updates", .security, title, .unknown, "The update settings could not be read.", meaning: meaning, action: action)
        }
        // Security fixes are on unless somebody switched them off.
        let security = settings["ConfigDataInstall"] as? Bool ?? true && settings["CriticalUpdateInstall"] as? Bool ?? true
        let system = settings["AutomaticallyInstallMacOSUpdates"] as? Bool ?? false
        let status: Status = !security ? .problem : system ? .good : .info
        let answer = !security ? "Security updates do not install by themselves."
            : system ? "Security fixes and macOS updates install by themselves." : "Security fixes install by themselves. macOS updates wait for you."
        return Finding("updates", .security, title, status, answer, meaning: meaning,
                       advice: security ? nil : "Turn on security responses and system files in Software Update.", action: action)
    }

    static func firewall(_ text: String?) -> Finding {
        let isOn = text.flatMap { $0.contains("State = 0") || $0.contains("disabled") ? false : $0.contains("enabled") || $0.contains("State =") ? true : nil }
        return onOff("firewall", "Firewall", isOn: isOn, whenOn: "On. Other devices cannot reach your apps uninvited.",
                     whenOff: "Off. Other devices on the network can try to connect.", offStatus: .warning,
                     meaning: "The firewall blocks unwanted connections from other devices. It matters most on public Wi-Fi.",
                     advice: "Turn on the firewall in Network settings.",
                     action: .openSettings("com.apple.Network-Settings.extension?Firewall"))
    }

    static func screenLock(_ text: String?) -> Finding {
        let title = "Screen lock"
        let action = Action.openSettings("com.apple.Lock-Screen-Settings.extension")
        let meaning = "A locked screen keeps people out when you walk away."
        let advice = "In Lock Screen settings, ask for the password immediately or after a few seconds."
        guard let text else {
            return Finding("lock", .security, title, .unknown, "macOS did not give a clear answer.", meaning: meaning, action: action)
        }
        if text.contains("immediate") {
            return Finding("lock", .security, title, .good, "Asks for your password straight away.", meaning: meaning, action: action)
        }
        if let match = text.firstMatch(of: #/delay is (\d+)/#), let seconds = Int(match.1) {
            let slow = seconds > 300
            return Finding("lock", .security, title, slow ? .warning : .good,
                           "Asks for your password after \(seconds < 120 ? counted(seconds, "second") : counted(seconds / 60, "minute")).",
                           meaning: meaning, advice: slow ? advice : nil, action: action)
        }
        if text.contains("screenLock is off") || text.contains("delay is off") {
            return Finding("lock", .security, title, .problem, "Never asks for your password.", meaning: meaning, advice: advice, action: action)
        }
        return Finding("lock", .security, title, .unknown, "macOS did not give a clear answer.", meaning: meaning, action: action)
    }

    static func signIn(_ settings: [String: Any]?) -> Finding {
        let title = "Signing in"
        let action = Action.openSettings("com.apple.Users-Groups-Settings.extension")
        let meaning = "Your password is the front door. Automatic login leaves it open to anyone who restarts the Mac."
        guard let settings else {
            return Finding("signin", .security, title, .unknown, "The login settings could not be read.", meaning: meaning, action: action)
        }
        let guest = settings["GuestEnabled"] as? Bool ?? false
        if settings["autoLoginUser"] != nil {
            return Finding("signin", .security, title, .problem, "The Mac signs in without a password.", meaning: meaning,
                           advice: "Turn off automatic login in Users & Groups.", action: action)
        }
        return Finding("signin", .security, title, guest ? .info : .good,
                       guest ? "A password is needed, but guests can use the Mac." : "A password is needed and guests are not allowed.",
                       meaning: meaning, action: action)
    }

    // MARK: Remote access

    enum RemoteService: CaseIterable {
        case remoteLogin, screenSharing, fileSharing, remoteManagement
        var port: UInt16 {
            switch self {
            case .remoteLogin: return 22
            case .screenSharing: return 5900
            case .fileSharing: return 445
            case .remoteManagement: return 3283
            }
        }
        var name: String {
            switch self {
            case .remoteLogin: return "Remote Login"
            case .screenSharing: return "Screen Sharing"
            case .fileSharing: return "File Sharing"
            case .remoteManagement: return "Remote Management"
            }
        }
    }

    static func remoteAccess(openPorts: [RemoteService]) -> Finding {
        let title = "Remote access"
        let action = Action.openSettings("com.apple.Sharing-Settings.extension")
        let meaning = "These services let another computer sign in, see your screen or open your files. Leave them off unless you use them. Remote control apps from other companies are not checked here."
        if openPorts.isEmpty {
            return Finding("remote", .security, title, .good, "Apple's sharing services are off.", meaning: meaning, action: action)
        }
        let onlyFiles = openPorts == [.fileSharing]
        return Finding("remote", .security, title, onlyFiles ? .info : .warning,
                       "Switched on: \(openPorts.map(\.name).joined(separator: ", ")).", meaning: meaning,
                       advice: "If you did not turn this on yourself, switch it off in Sharing.", action: action)
    }

    /// Knocks on one of this Mac's own doors. Nothing leaves the computer.
    static func isOpen(_ port: UInt16) -> Bool {
        let door = socket(AF_INET, SOCK_STREAM, 0)
        guard door >= 0 else { return false }
        defer { close(door) }
        var wait = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(door, SOL_SOCKET, SO_SNDTIMEO, &wait, socklen_t(MemoryLayout<timeval>.size))
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        return withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(door, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 }
        }
    }

    // MARK: Profiles

    static func profiles(_ text: String?) -> Finding {
        let title = "Management profiles"
        let action = Action.openSettings("com.apple.Profiles-Settings.extension")
        let meaning = "A profile can change security settings or send your traffic elsewhere. Schools and companies use them, and so does some adware."
        guard let text else {
            return Finding("profiles", .security, title, .unknown, "Profiles could not be listed.", meaning: meaning, action: action)
        }
        let names = text.matches(of: #/profileIdentifier: (\S+)/#).map { String($0.1) }
        let others = names.filter { !isScreenTime($0) }
        if !others.isEmpty {
            return Finding("profiles", .security, title, .warning, "\(counted(others.count, "profile")) can change how this Mac works.", meaning: meaning,
                           advice: "If your school or employer did not install this, remove it in Profiles.",
                           details: others.map { Detail("Profile", $0) }, action: action)
        }
        return Finding("profiles", .security, title, .good,
                       names.isEmpty ? "None installed." : "Only Apple's own Screen Time profiles.", meaning: meaning, action: names.isEmpty ? nil : action)
    }

    /// Screen Time limits are stored as profiles too.
    static func isScreenTime(_ name: String) -> Bool {
        name.contains("digital_health_restrictions") || name.hasPrefix("com.apple.ManagedSettings") || name.contains("force_date_time_configuration")
    }
}

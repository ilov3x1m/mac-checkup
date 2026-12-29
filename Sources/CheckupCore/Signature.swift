import Foundation
import Security

/// Who made a program? Every serious Mac app carries a signature that cannot be forged.
public enum Signer: Equatable, Sendable {
    case apple
    case appStore
    case developer(name: String, checkedByApple: Bool)
    case unknownMaker          // signed on somebody's own computer, or not signed at all
    case revoked               // Apple withdrew the maker's certificate, usually because of malware
    case damaged               // the program was changed after it was signed
    case missing

    public var text: String {
        switch self {
        case .apple: return "Apple"
        case .appStore: return "App Store"
        case .developer(let name, let checked): return checked ? name : "\(name), not checked by Apple"
        case .unknownMaker: return "unknown maker"
        case .revoked: return "blocked by Apple"
        case .damaged: return "changed after it was signed"
        case .missing: return "program is gone"
        }
    }

    var isKnown: Bool {
        switch self {
        case .apple, .appStore, .developer: return true
        default: return false
        }
    }

    /// Reading every file in a large app takes seconds, so only the program itself is verified, not its pictures and documents.
    private static let quick = SecCSFlags(rawValue: 1 << 0 | 1 << 2)        // kSecCSCheckAllArchitectures, kSecCSDoNotValidateResources
    private static let askApple = SecCSFlags(rawValue: 1 << 2 | 1 << 30)    // plus kSecCSEnforceRevocationChecks
    private static let revokedCode: OSStatus = -2147409652                  // CSSMERR_TP_CERT_REVOKED

    public static func of(_ path: String) -> Signer {
        guard FileManager.default.fileExists(atPath: path) else { return .missing }
        if isTrap(path) { return .unknownMaker }
        return answer(within: 60) { read(path) } ?? .unknownMaker
    }

    /// A "named pipe" looks like a file but has no end. Apple's functions would wait for ever if a program is one.
    private static func isTrap(_ path: String) -> Bool {
        let main = ["", "/Versions/Current"].compactMap { Sweep.mainProgram(of: path + $0) }
        return (main + [path, path + "/Contents/_CodeSignature/CodeResources"]).contains { file in
            var info = stat()
            return stat(file, &info) == 0 && ![S_IFREG, S_IFDIR].contains(info.st_mode & S_IFMT)
        }
    }

    private static func read(_ path: String) -> Signer {
        if Sweep.isInstaller(path) { return Shell.run("/usr/sbin/pkgutil", ["--check-signature", path], timeout: 30).map(installer) ?? .unknownMaker }
        var created: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &created) == errSecSuccess, let code = created else { return .unknownMaker }

        switch SecStaticCodeCheckValidity(code, quick, nil) {
        case errSecSuccess: break
        case revokedCode: return .revoked
        case errSecCSUnsigned: return .unknownMaker
        default: return .damaged
        }
        if satisfies(code, "anchor apple") { return .apple }
        guard satisfies(code, "anchor apple generic") else { return .unknownMaker }
        // Without internet this fails for other reasons, so only the clear answer counts.
        if SecStaticCodeCheckValidity(code, askApple, nil) == revokedCode { return .revoked }

        let maker = certificateName(code) ?? "unknown developer"
        if maker.hasPrefix("Apple Mac OS Application Signing") || maker.hasPrefix("Apple iPhone OS Application Signing") { return .appStore }
        let name = maker.replacingOccurrences(of: "Developer ID Application: ", with: "").replacing(#/ \([A-Z0-9]{10}\)$/#, with: "")
        return .developer(name: name, checkedByApple: satisfies(code, "notarized"))
    }

    /// Is this exactly what a known maker made, with nothing changed or added? Reads all of it, which takes a few
    /// seconds for a large app.
    static func vouches(for path: String) -> Bool {
        switch of(path) {
        case .apple, .appStore, .developer(_, checkedByApple: true): break
        default: return false
        }
        // Installers and disk images have been checked completely by now, and nobody can change the system volume.
        return Sweep.isInstaller(path) || path.hasSuffix(".dmg") || isOnSystemVolume(path) || answer(within: 300) { isUntouched(path) } ?? false
    }

    /// Does the signature of this app cover all its files, and are they still the same?
    static func isUntouched(_ app: String) -> Bool {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: app) as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: 1 << 0 | 1 << 3), nil) == errSecSuccess     // kSecCSCheckAllArchitectures, kSecCSCheckNestedCode
        else { return false }
        // The signature of a system app covers only its program, because macOS guards the rest. In a copy of such an
        // app, anybody could add files unnoticed.
        let list = ["/Contents", ""].lazy.compactMap { NSDictionary(contentsOfFile: app + $0 + "/_CodeSignature/CodeResources") }.first
        return (list?["files2"] as? [String: Any])?.isEmpty == false
    }

    /// The volume with macOS itself is sealed.
    private static func isOnSystemVolume(_ path: String) -> Bool {
        var volume = statfs()
        guard statfs(path, &volume) == 0 else { return false }
        return withUnsafeBytes(of: volume.f_mntonname) { $0.prefix { $0 != 0 }.elementsEqual("/".utf8) }
    }

    /// Installers have a signature of their own kind, which only this tool of macOS can check.
    static func installer(_ answer: String) -> Signer {
        let status = answer.firstMatch(of: #/Status: ([^\n]*)/#)?.output.1 ?? ""
        if status.contains("revoked") { return .revoked }
        if status.contains("invalid") { return .damaged }
        if status.contains("Apple Software") { return .apple }
        guard status.contains("issued by Apple"), let maker = answer.firstMatch(of: #/1\. (?:Developer ID Installer: )?([^\n]*?)( \([A-Z0-9]{10}\))?\n/#)?.output.1 else { return .unknownMaker }
        return .developer(name: String(maker), checkedByApple: answer.contains("Notarization: trusted"))
    }

    private static func satisfies(_ code: SecStaticCode, _ rule: String) -> Bool {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(rule as CFString, [], &requirement) == errSecSuccess else { return false }
        return SecStaticCodeCheckValidity(code, quick, requirement) == errSecSuccess
    }

    private static func certificateName(_ code: SecStaticCode) -> String? {
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let certificates = (info as? [String: Any])?[kSecCodeInfoCertificates as String] as? [SecCertificate], let first = certificates.first
        else { return nil }
        return SecCertificateCopySubjectSummary(first) as String?
    }
}

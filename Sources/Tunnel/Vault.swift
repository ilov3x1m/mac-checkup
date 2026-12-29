import Foundation
import Security

/// Keeps the VPN settings in the Keychain, where macOS guards passwords. Other apps cannot read them without asking.
public struct Vault: Sendable {
    let name: String
    public init(name: String = "Mac Checkup VPN") { self.name = name }

    private var place: [String: Any] { [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: name, kSecAttrAccount as String: "settings"] }

    public func load() -> SavedVPN? {
        var found: CFTypeRef?
        guard SecItemCopyMatching(place.merging([kSecReturnData as String: true]) { $1 } as CFDictionary, &found) == errSecSuccess, let data = found as? Data else { return nil }
        return try? JSONDecoder().decode(SavedVPN.self, from: data)
    }

    /// nil removes everything. Returns false if macOS refused.
    @discardableResult
    public func save(_ settings: SavedVPN?) -> Bool {
        guard let settings, let data = try? JSONEncoder().encode(settings) else {
            let result = SecItemDelete(place as CFDictionary)
            return result == errSecSuccess || result == errSecItemNotFound
        }
        let changed = SecItemUpdate(place as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if changed != errSecItemNotFound { return changed == errSecSuccess }
        let new: [String: Any] = [kSecValueData as String: data, kSecAttrLabel as String: name, kSecAttrDescription as String: "VPN keys"]
        return SecItemAdd(place.merging(new) { $1 } as CFDictionary, nil) == errSecSuccess
    }
}

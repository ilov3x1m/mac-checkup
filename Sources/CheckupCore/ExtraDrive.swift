import DiskArbitration
import Foundation

/// A drive besides the one inside the Mac, such as a USB drive. It counts as storage once somebody has added it.
public struct ExtraDrive: Codable, Equatable, Identifiable, Sendable {
    public let id: String
    public var name: String
    public var space: Storage               // as it was when the drive was last there
    public var isConnected: Bool

    public init(id: String, name: String, space: Storage, isConnected: Bool = true) { (self.id, self.name, self.space, self.isConnected) = (id, name.visible, space, isConnected) }

    /// Every drive that somebody could add right now
    public static func connected() -> [ExtraDrive] {
        let keys: Set<URLResourceKey> = [.volumeNameKey, .volumeUUIDStringKey, .volumeAvailableCapacityKey, .volumeTotalCapacityKey, .volumeIsReadOnlyKey,
                                         .volumeIsLocalKey, .volumeIsInternalKey, .volumeIsRemovableKey, .volumeIsBrowsableKey, .volumeIsRootFileSystemKey]
        let session = DASessionCreate(nil)
        var seen: Set<String> = []
        return (FileManager.default.mountedVolumeURLs(includingResourceValuesForKeys: Array(keys), options: .skipHiddenVolumes) ?? []).compactMap { place in
            guard let about = try? place.resourceValues(forKeys: keys), about.volumeIsRootFileSystem != true, about.volumeIsBrowsable == true, about.volumeIsLocal == true,
                  about.volumeIsReadOnly != true, let free = about.volumeAvailableCapacity, let total = about.volumeTotalCapacity, total > 0 else { return nil }
            // More volumes on the drive inside the Mac share its space. A card in the slot of the Mac also says "internal", but it can be taken out.
            if about.volumeIsInternal == true, about.volumeIsRemovable != true { return nil }
            let more = session.flatMap { DADiskCreateFromVolumePath(nil, $0, place as CFURL) }.flatMap { DADiskCopyDescription($0) as? [String: Any] } ?? [:]
            // An opened disk image is only a file on a drive that is counted already.
            if more[kDADiskDescriptionDeviceProtocolKey as String] as? String == "Virtual Interface" { return nil }
            // The volumes of one APFS drive, such as "disk9s1" and "disk9s2", share their space too, so only the first one counts.
            if more[kDADiskDescriptionVolumeKindKey as String] as? String == "apfs", let device = more[kDADiskDescriptionMediaBSDNameKey as String] as? String,
               let whole = device.range(of: "^disk[0-9]+", options: .regularExpression), !seen.insert(String(device[whole])).inserted { return nil }
            let name = about.volumeName ?? place.lastPathComponent
            return ExtraDrive(id: about.volumeUUIDString ?? "\(name) \(total)", name: name, space: Storage(free: Int64(free), total: Int64(total)))
        }
    }

    /// The added drives with their latest numbers. One that is not plugged in stays on the list.
    public static func current(_ added: [ExtraDrive], found: [ExtraDrive]) -> [ExtraDrive] {
        added.map { drive in
            if let now = found.first(where: { $0.id == drive.id }) { return now }
            return ExtraDrive(id: drive.id, name: drive.name, space: drive.space, isConnected: false)
        }
    }

    private static let key = "ExtraDrives"
    public static func saved(in settings: UserDefaults?) -> [ExtraDrive] { settings?.data(forKey: key).flatMap { try? JSONDecoder().decode([ExtraDrive].self, from: $0) } ?? [] }
    public static func save(_ drives: [ExtraDrive], in settings: UserDefaults?) { settings?.set(try? JSONEncoder().encode(drives), forKey: key) }
}

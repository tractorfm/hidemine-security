import Foundation
import UniformTypeIdentifiers

public enum VaultKind: String, Codable, Sendable {
    /// Created on demand by entering an unused combination; disappears again when emptied.
    case regular
    /// The vault created at first launch. Kept even when empty.
    case primary
    /// The "under pressure" vault. Kept even when empty.
    case decoy

    var survivesEmpty: Bool { self != .regular }
}

public enum StorageLocation: String, Codable, Sendable {
    case local
    case cloud
}

public enum FileCategory: String, Codable, CaseIterable, Sendable {
    case folder, image, pdf, video, audio, note, other

    public static func of(fileName: String) -> FileCategory {
        let ext = (fileName as NSString).pathExtension.lowercased()
        switch ext {
        case "md", "markdown", "txt", "text": return .note
        case "pdf": return .pdf
        // Plain text by type, but a table: it is shown as one rather than opened in the note editor.
        case "csv": return .other
        default: break
        }
        guard !ext.isEmpty else { return .other }
        return ExtensionCategories.shared.category(for: ext)
    }

    fileprivate static func lookedUp(extension ext: String) -> FileCategory {
        guard let type = UTType(filenameExtension: ext) else { return .other }
        if type.conforms(to: .image) { return .image }
        if type.conforms(to: .pdf) { return .pdf }
        if type.conforms(to: .movie) || type.conforms(to: .video) { return .video }
        if type.conforms(to: .audio) { return .audio }
        if type.conforms(to: .plainText) { return .note }
        return .other
    }
}

/// Asking the system what kind of file an extension stands for is slow enough to matter when it
/// is done for every item of a list, and several times per item when sorting by type. Each
/// extension is looked up once.
private final class ExtensionCategories: @unchecked Sendable {
    static let shared = ExtensionCategories()
    private let lock = NSLock()
    private var known: [String: FileCategory] = [:]

    func category(for ext: String) -> FileCategory {
        lock.lock()
        defer { lock.unlock() }
        if let category = known[ext] { return category }
        let category = FileCategory.lookedUp(extension: ext)
        // Vaults hold a handful of distinct extensions; this only guards against odd ones piling up.
        if known.count < 512 { known[ext] = category }
        return category
    }
}

/// A file or folder inside a vault. Lives only inside the encrypted index.
public struct VaultEntry: Codable, Hashable, Identifiable, Sendable {
    public var id: String
    /// Containing folder, nil for the vault root.
    public var parentID: String?
    public var name: String
    public var isFolder: Bool
    /// Plaintext size in bytes (0 for folders).
    public var size: Int64
    /// When the content was originally created (e.g. when a photo was taken).
    public var createdAt: Date
    public var modifiedAt: Date
    public var addedAt: Date

    var blobID: String?
    var key: Data?
    var thumbBlobID: String?
    var thumbKey: Data?

    public var pixelWidth: Int?
    public var pixelHeight: Int?
    public var duration: Double?

    public var category: FileCategory {
        isFolder ? .folder : FileCategory.of(fileName: name)
    }

    public var hasThumbnail: Bool { thumbBlobID != nil }

    /// Stands for the contents as they are now: another one after every edit. Nil for a folder.
    public var contentID: String? { blobID }

    public var fileExtension: String {
        (name as NSString).pathExtension.lowercased()
    }

    var blobIDs: [String] {
        [blobID, thumbBlobID].compactMap { $0 }
    }
}

public enum SortKey: String, Codable, CaseIterable, Sendable {
    case name, date, type, size
}

public enum ViewMode: String, Codable, Sendable {
    case list, gallery
}

/// Per-vault presentation preferences, stored inside the encrypted index.
public struct VaultPreferences: Codable, Equatable, Sendable {
    public var viewMode: ViewMode = .gallery
    public var sortKey: SortKey = .date
    public var sortAscending: Bool = false

    public init() {}
}

struct VaultIndex: Codable {
    /// To be raised with every change that an older version of the app must not write over: it
    /// would leave out what it does not know. An index with a higher version is not opened.
    static let currentVersion = 1

    var version = VaultIndex.currentVersion
    var kind: VaultKind
    var createdAt = Date()
    var entries: [String: VaultEntry] = [:]
    var preferences = VaultPreferences()
    /// Set on the primary vault once a pressure vault has been configured from it.
    var pressureVaultConfigured = false
    /// Optional name the user gave this vault. Like everything else it only exists encrypted.
    var name: String?
    /// A random name for this vault, for something outside it that has to refer to it (a capture
    /// kept aside to be added later). Made with the index; a vault later made under the same
    /// combination gets another.
    var identity = BlobID.random()
    /// Identities this vault also answers to: those of copies that were merged into it.
    var formerIdentities: [String] = []
    /// The hashes of stored indexes that were folded into this one (the device's into iCloud's, or
    /// one made under another installation secret). One that still hashes to its entry here is a
    /// leftover that could not be removed then, not something new to fold in.
    var folded: [Data]?
    static let foldedLimit = 16
    /// Blobs whose contents were destroyed (deleted or replaced) and folders that were deleted,
    /// most recent last: random names, of things that no longer exist. When two devices saved at
    /// the same time, this tells what one of them destroyed from what the other one added.
    var removed: [String]?
    static let removedLimit = 1000
    /// Cleanup that storage would not allow yet, done as soon as it does: indexes written under
    /// another combination by a change that was taken back, and the key blobs that go with them.
    var unretired: [Leftover]?
    /// Drop-box items (`SealedInbox`) whose contents were added, with when: noted in the write
    /// that adds them (`ImportMetadata.inboxItem`). An item that outlasts being added, because the
    /// drop box would not let go of it, is then only taken out again, never added a second time.
    /// Kept for as long as an item can wait there, and as long again.
    var addedFromInbox: [String: Date]?
    static let addedFromInboxKept = 2 * SealedInbox.lifetime

    /// Notes that the drop-box item `id` was added, and forgets those noted too long ago to matter.
    mutating func noteAdded(inboxItem id: String, at date: Date = Date()) {
        var noted = (addedFromInbox ?? [:]).filter { date.timeIntervalSince($0.value) < Self.addedFromInboxKept }
        noted[id] = date
        addedFromInbox = noted
    }

    /// Blobs that a merge copies into the store this index is in, from a copy of the vault kept
    /// elsewhere, or that a transfer stores there before adding them (`Vault.beginStaging`).
    /// They are noted here before the first of them is copied, and the note goes in the same
    /// write that stores the index listing them. One that is still noted after that was copied
    /// for an index that was never stored, that lost to what another device stored at the same
    /// time, or for a transfer that did not finish: it is no part of the vault unless a version
    /// of the index that is still to be folded in lists it. The device that noted it takes it away once that can be told, and
    /// it goes with the vault when the vault is deleted. Nothing lands in the store without a
    /// record of it, so nothing is left there that no one knows of.
    var incoming: [Incoming]?

    struct Incoming: Codable, Hashable {
        var blob: String
        /// The device whose merge it is. Only that one takes the blob away: to any other, an
        /// index that notes a blob and does not list it may be a merge that is still under way.
        var device: String
    }

    /// Set in the index written for a new combination: the index it was made from. While that
    /// one still exists and still notes this one as unfinished, the change of combination did not
    /// complete, and this index is only a copy that lists the same files.
    var supersedes: Earlier?

    /// Only where the earlier index is. The key to it is not kept here: while the change is
    /// unfinished it sits in a blob of its own, which is destroyed when the change completes
    /// (see `Vault.link`).
    struct Earlier: Codable, Equatable {
        var locator: String
        /// The store the key blob was written to. The blob is not part of the vault and does not
        /// move with it, so it is cleaned up where it is, not where the vault is now.
        var linkAt: StorageLocation
        /// For a blob on a device, which device: "this device" is a different store for each
        /// device that opens a vault kept in iCloud.
        var linkDevice: String?
        /// The hash of the key the blob holds; see `Leftover.linkHolds`.
        var linkHolds: Data
    }

    /// An index that should no longer exist, and the key blob found through it. Once the index is
    /// known to be gone only what it takes to destroy the blob is kept: the index's own key would
    /// also open whatever is made under that combination later.
    struct Leftover: Codable, Hashable {
        /// Where the index is, the key needed to empty it, and the hash of its stored bytes. A
        /// locator can come to hold something else (a vault made later under that combination),
        /// so only an index that still hashes to `stamp` is ever touched.
        struct Stray: Codable, Hashable {
            var locator: String
            var indexKey: Data
            var stamp: Data
        }

        /// Nil when there is no index to remove, or no longer: only the key blob is left.
        var stray: Stray?
        var location: StorageLocation
        /// For a note about this device's store, which device: on another device that opens the
        /// vault in iCloud, "the device's store" is a different one.
        var device: String?
        /// Where the key blob is, and the key it is sealed with. Neither leads to the index.
        var linkLocator: String
        var linkKey: Data
        /// The hash of the key held by the blob that leads back to this vault's own index (see
        /// `Vault.link`), so that only that blob is ever destroyed with the index, whatever the
        /// vault's own key has become since.
        var linkHolds: Data
    }

    /// A regular vault with nothing in it: it goes away once nothing else needs its index.
    var isVacant: Bool {
        entries.isEmpty && !kind.survivesEmpty
    }

    /// True for an index that stands for no vault at all: the placeholder written where an index
    /// could not be removed. Storage is free to drop it, and it never counts as a second copy.
    /// An index that still records cleanup to be done (leftover indexes, the key blob of a
    /// change of combination, or blobs a merge brought in) is not one: it is the only record of
    /// that work.
    var isBlank: Bool {
        isVacant && (unretired ?? []).isEmpty && supersedes == nil && (incoming ?? []).isEmpty
    }

    func encoded() throws -> Data {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        return try encoder.encode(self)
    }

    /// Throws `newerVersion` for an index a later version of the app has written. Opened here, the
    /// next save would leave out everything this version does not know.
    static func decode(_ data: Data) throws -> VaultIndex {
        struct Header: Decodable { var version: Int }
        let decoder = PropertyListDecoder()
        guard try decoder.decode(Header.self, from: data).version <= currentVersion else { throw VaultError.newerVersion }
        return try decoder.decode(VaultIndex.self, from: data)
    }

    /// Records what no longer exists.
    mutating func noteRemoved(_ ids: [String]) {
        guard !ids.isEmpty else { return }
        removed = Array(((removed ?? []) + ids).suffix(Self.removedLimit))
    }

    /// What the index lists does exist, whatever another copy did with its own.
    mutating func forgetRemovedIfListed() {
        let listed = Set(entries.values.map { $0.blobID ?? $0.id })
        removed?.removeAll(where: listed.contains)
    }
}

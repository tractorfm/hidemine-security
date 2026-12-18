import CryptoKit
import Foundation

public enum StoreError: Error, Equatable {
    case blobMissing
    case downloadTimedOut
    case cloudUnavailable
}

/// A flat directory of encrypted blobs named by random 128-bit identifiers.
///
/// Every vault keeps its index, files and thumbnails here side by side, so the directory listing
/// reveals neither how many vaults exist nor which blob belongs to which vault.
public final class BlobStore {
    public let root: URL
    /// True when the directory lives in an iCloud ubiquity container.
    public let isUbiquitous: Bool
    private let fileManager = FileManager.default

    enum Operation { case write, remove }
    /// Test hook: returns true for operations that should fail the way a full or read-only volume
    /// makes them fail.
    var fault: ((Operation, String) -> Bool)?
    /// Test hook: stands in for the versions iCloud keeps when two devices stored a blob at the
    /// same time.
    var conflictSource: ((String) -> [Conflict])?

    /// Asked while a read waits for iCloud to bring a blob down: true ends the wait at once, as if
    /// it had run out of time. The app answers true while the device has no network, when
    /// nothing can come down. Set before the store is used.
    public var givesUpWaiting: (() -> Bool)?
    /// Told on the waiting thread when a read starts waiting for iCloud (true) and when it stops
    /// (false), so that whoever waits for the read can say why it takes so long. Set before the
    /// store is used.
    public var onDownloadWait: ((Bool) -> Void)?
    /// How often a wait asks iCloud again for what it waits for: a request made right after the
    /// app was installed, while iCloud is still listing the container, can come to nothing.
    static let downloadRequestInterval: TimeInterval = 10

    public init(root: URL, isUbiquitous: Bool = false) throws {
        self.root = root
        self.isUbiquitous = isUbiquitous
        try fileManager.createDirectory(at: root, withIntermediateDirectories: true)
    }

    /// Makes sure the store's folder itself is present on this device.
    ///
    /// In iCloud a folder can exist only as a placeholder that has not been downloaded yet (typically
    /// right after a container is first created, or after the system reclaimed space). Until it is
    /// materialised every read and write inside it fails, and existing blobs look missing. Returns
    /// false if the folder could not be made available within `timeout`.
    public func prepareForUse(timeout: TimeInterval = 3) -> Bool {
        guard isUbiquitous else { return true }
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            if (try? fileManager.contentsOfDirectory(atPath: root.path)) != nil { return true }
            try? fileManager.startDownloadingUbiquitousItem(at: root)
            if Date() >= deadline { return false }
            Thread.sleep(forTimeInterval: 0.3)
        }
    }

    public func url(for id: String) -> URL {
        root.appendingPathComponent(id, isDirectory: false)
    }

    /// Placeholder name iCloud uses for an item that is not downloaded yet (older systems).
    private func placeholderURL(for id: String) -> URL {
        root.appendingPathComponent(".\(id).icloud", isDirectory: false)
    }

    public func exists(_ id: String) -> Bool {
        if fileManager.fileExists(atPath: url(for: id).path) { return true }
        return isUbiquitous && fileManager.fileExists(atPath: placeholderURL(for: id).path)
    }

    /// Makes sure the blob's bytes are on this device, downloading from iCloud when needed.
    public func ensureAvailable(_ id: String, timeout: TimeInterval = 120) throws {
        let target = url(for: id)
        guard isUbiquitous else {
            guard fileManager.fileExists(atPath: target.path) else { throw StoreError.blobMissing }
            return
        }
        guard exists(id) else { throw StoreError.blobMissing }
        if isDownloaded(target) { return }
        let downloaded = waitForDownload(of: target, timeout: timeout) { self.isDownloaded(target) }
        if !downloaded { throw StoreError.downloadTimedOut }
    }

    /// Asks iCloud for `target` and waits until `isThere` says it has come, the time is up, or
    /// `givesUpWaiting` says to stop. Whoever listens to `onDownloadWait` hears of the wait.
    private func waitForDownload(of target: URL, timeout: TimeInterval, until isThere: () -> Bool) -> Bool {
        onDownloadWait?(true)
        defer { onDownloadWait?(false) }
        let deadline = Date().addingTimeInterval(timeout)
        var asked = Date.distantPast
        while true {
            if isThere() { return true }
            if Date() >= deadline || givesUpWaiting?() == true { return false }
            if Date().timeIntervalSince(asked) >= Self.downloadRequestInterval {
                try? fileManager.startDownloadingUbiquitousItem(at: target)
                asked = Date()
            }
            Thread.sleep(forTimeInterval: 0.2)
        }
    }

    /// Nil when iCloud does not track the item (yet): the bytes are local.
    private func downloadingStatus(_ url: URL) -> URLUbiquitousItemDownloadingStatus? {
        var fresh = url
        fresh.removeAllCachedResourceValues()
        let values = try? fresh.resourceValues(forKeys: [.ubiquitousItemDownloadingStatusKey, .isUbiquitousItemKey])
        return values?.isUbiquitousItem == true ? values?.ubiquitousItemDownloadingStatus : nil
    }

    private func isDownloaded(_ url: URL) -> Bool {
        guard fileManager.fileExists(atPath: url.path) else { return false }
        guard let status = downloadingStatus(url) else { return true }
        return status == .current || status == .downloaded
    }

    /// For a blob that is written more than once (an index): asks iCloud for the newest version
    /// and waits a little for it. Without a connection what is on the device is the newest there is.
    public func fetchLatest(_ id: String, timeout: TimeInterval = 5) {
        guard isUbiquitous, exists(id) else { return }
        let target = url(for: id)
        func isCurrent() -> Bool {
            guard fileManager.fileExists(atPath: target.path) else { return false }
            guard let status = downloadingStatus(target) else { return true }
            return status == .current
        }
        if isCurrent() { return }
        _ = waitForDownload(of: target, timeout: timeout, until: isCurrent)
    }

    /// A version of a blob that another device stored at the same time as the one that counts.
    struct Conflict {
        let read: () throws -> Data
        /// Called once what it holds is stored elsewhere: iCloud need not keep it any more.
        let settle: () -> Void
    }

    /// Asks the system, which takes a moment: not for the main thread.
    func conflicts(of id: String) -> [Conflict] {
        if let conflictSource { return conflictSource(id) }
        guard isUbiquitous, let versions = NSFileVersion.unresolvedConflictVersionsOfItem(at: url(for: id)) else { return [] }
        return versions.map { version in
            Conflict(read: {
                var result: Result<Data, Error> = .failure(StoreError.blobMissing)
                var failure: NSError?
                // The contents may have to be downloaded first.
                NSFileCoordinator().coordinate(readingItemAt: version.url, options: .withoutChanges, error: &failure) { readable in
                    result = Result { try Data(contentsOf: readable) }
                }
                if let failure { throw failure }
                return try result.get()
            }, settle: {
                version.isResolved = true
                try? version.remove()
            })
        }
    }

    public func read(_ id: String) throws -> Data {
        try ensureAvailable(id)
        return try Data(contentsOf: url(for: id), options: .mappedIfSafe)
    }

    public func write(_ data: Data, id: String) throws {
        if fault?(.write, id) == true { throw CocoaError(.fileWriteNoPermission) }
        BlobStore.gate.lock()
        defer { BlobStore.gate.unlock() }
        try data.write(to: url(for: id), options: .atomic)
    }

    /// Held while a blob is looked at and then written, so that of several callers in this
    /// process, through whichever store object, only one does that at a time; see `replace`.
    private static let gate = NSLock()

    /// Replaces a blob only while it is still what `expected` is the SHA-256 of. Looking and
    /// writing are one step for every caller in this process: of two that try to replace the
    /// same bytes at the same moment, the second finds what the first one wrote. Returns false
    /// when something else is there, or nothing, or what is there cannot be read now.
    func replace(_ data: Data, id: String, expecting expected: Data) throws -> Bool {
        if fault?(.write, id) == true { throw CocoaError(.fileWriteNoPermission) }
        BlobStore.gate.lock()
        defer { BlobStore.gate.unlock() }
        guard let current = try? Data(contentsOf: url(for: id), options: .mappedIfSafe),
              Data(SHA256.hash(data: current)) == expected else { return false }
        try data.write(to: url(for: id), options: .atomic)
        return true
    }

    /// Stores a blob only where the store holds nothing under `id`, in a single step: of two
    /// callers that try at the same moment, one succeeds. Returns false when something is there.
    public func create(_ data: Data, id: String) throws -> Bool {
        if fault?(.write, id) == true { throw CocoaError(.fileWriteNoPermission) }
        // A blob that iCloud has not brought to this device yet is there all the same.
        guard isAbsent(id) else {
            if exists(id) { return false }
            throw CocoaError(.fileWriteNoPermission)
        }
        let temporary = temporaryURL()
        defer { try? fileManager.removeItem(at: temporary) }
        try data.write(to: temporary)
        if renamex_np(temporary.path, url(for: id).path, UInt32(RENAME_EXCL)) == 0 { return true }
        switch errno {
        case EEXIST:
            return false
        case ENOTSUP, EXDEV:
            // A volume that cannot move a file into place that way. Written where it goes, it is
            // still only made when nothing is there.
            do {
                try data.write(to: url(for: id), options: .withoutOverwriting)
                return true
            } catch CocoaError.fileWriteFileExists {
                return false
            }
        default:
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    }

    /// A scratch location on the same volume for building a blob before it is committed.
    public func temporaryURL() -> URL {
        let directory = fileManager.temporaryDirectory.appendingPathComponent("blobs", isDirectory: true)
        try? fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory.appendingPathComponent(UUID().uuidString, isDirectory: false)
    }

    /// Moves a finished blob into the store under `id`.
    public func commit(_ temporary: URL, as id: String) throws {
        if fault?(.write, id) == true { throw CocoaError(.fileWriteNoPermission) }
        let target = url(for: id)
        if fileManager.fileExists(atPath: target.path) {
            try fileManager.removeItem(at: target)
        }
        try fileManager.moveItem(at: temporary, to: target)
    }

    /// Moves a blob here from another store, replacing one of the same name.
    public func take(_ id: String, from other: BlobStore) throws {
        guard other !== self else { return }
        try other.ensureAvailable(id)
        try commit(other.url(for: id), as: id)
    }

    /// Copies a blob here from another store, replacing one of the same name, and checks that all
    /// of it arrived. The other store keeps its blob.
    public func copy(_ id: String, from other: BlobStore) throws {
        guard other !== self else { return }
        try other.ensureAvailable(id)
        let temporary = temporaryURL()
        defer { try? fileManager.removeItem(at: temporary) }
        try fileManager.copyItem(at: other.url(for: id), to: temporary)
        try commit(temporary, as: id)
        guard size(of: id) == other.size(of: id) else { throw VaultError.verificationFailed }
    }

    /// Removes a blob. Returns false unless it is known to be gone afterwards: a store that cannot
    /// be looked into does not count as empty.
    @discardableResult
    public func remove(_ id: String) -> Bool {
        if fault?(.remove, id) == true { return false }
        try? fileManager.removeItem(at: url(for: id))
        if isUbiquitous { try? fileManager.removeItem(at: placeholderURL(for: id)) }
        return isAbsent(id)
    }

    /// Removes a blob only while it is still what `expected` is the SHA-256 of, looking and
    /// removing in one step like `replace`. Returns false when something else is there, or when
    /// it is not known to be gone afterwards.
    func remove(_ id: String, expecting expected: Data) -> Bool {
        if fault?(.remove, id) == true { return false }
        BlobStore.gate.lock()
        defer { BlobStore.gate.unlock() }
        let isSame = (try? Data(contentsOf: url(for: id), options: .mappedIfSafe)).map { Data(SHA256.hash(data: $0)) == expected }
        guard isSame == true else { return false }
        try? fileManager.removeItem(at: url(for: id))
        if isUbiquitous { try? fileManager.removeItem(at: placeholderURL(for: id)) }
        return isAbsent(id)
    }

    /// True only when the store is known to hold nothing under `id`. When it cannot tell (no
    /// permission, an IO error), the blob is assumed to be there.
    public func isAbsent(_ id: String) -> Bool {
        Self.isAbsent(url(for: id)) && (!isUbiquitous || Self.isAbsent(placeholderURL(for: id)))
    }

    /// True only when the system says there is nothing at `url`. When it cannot tell (no permission,
    /// an IO error), the item is assumed to be there.
    public static func isAbsent(_ url: URL) -> Bool {
        var information = stat()
        if lstat(url.path, &information) == 0 { return false }
        return errno == ENOENT
    }

    /// Size on disk of a blob, or 0 when it is missing or not downloaded.
    public func size(of id: String) -> Int64 {
        let attributes = try? fileManager.attributesOfItem(atPath: url(for: id).path)
        return (attributes?[.size] as? NSNumber)?.int64Value ?? 0
    }

    /// Removes every blob in the store. Returns false if anything is still there afterwards, or if
    /// the store could not be listed to find out.
    @discardableResult
    public func removeAll() -> Bool {
        guard let items = try? fileManager.contentsOfDirectory(at: root, includingPropertiesForKeys: nil) else {
            // No folder, no blobs. Anything else means the contents are unknown.
            return Self.isAbsent(root)
        }
        var removedAll = true
        for item in items {
            if fault?(.remove, item.lastPathComponent) == true {
                removedAll = false
                continue
            }
            try? fileManager.removeItem(at: item)
            if !Self.isAbsent(item) { removedAll = false }
        }
        return removedAll
    }

    public var blobCount: Int {
        ((try? fileManager.contentsOfDirectory(atPath: root.path)) ?? []).count
    }

    /// Deletes leftovers from interrupted imports.
    public static func purgeTemporaryFiles() {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("blobs", isDirectory: true)
        try? FileManager.default.removeItem(at: directory)
    }
}

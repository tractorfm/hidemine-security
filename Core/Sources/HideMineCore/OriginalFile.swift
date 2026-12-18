import CryptoKit
import Foundation

/// What a file held when it was read: its length and the SHA-256 of its bytes. Enough to tell
/// later whether the file is still the one that was read.
public struct FileFingerprint: Equatable {
    public let size: Int64
    public let sha256: Data

    public init(size: Int64, sha256: Data) {
        self.size = size
        self.sha256 = sha256
    }

    /// Reads the file through once, a piece at a time.
    public init(ofFileAt url: URL) throws {
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        var hash = SHA256()
        var size: Int64 = 0
        while true {
            let count = try autoreleasepool { () throws -> Int in
                let chunk = try input.read(upToCount: BlobCipher.chunkSize) ?? Data()
                hash.update(data: chunk)
                return chunk.count
            }
            if count == 0 { break }
            size += Int64(count)
        }
        self.init(size: size, sha256: Data(hash.finalize()))
    }
}

/// The file that something in a vault was copied from, when it is to be deleted afterwards.
public enum OriginalFile {
    public enum Removal: Equatable {
        /// The file still held what was copied, and is gone.
        case removed
        /// The file holds something else now: it was edited, or replaced, after it was copied.
        /// It was left alone.
        case changed
        /// The file's contents are what was copied, but it carries more beside them: a
        /// resource fork, which the copy does not include. It was left alone.
        case holdsMore
        /// The file could not be read or could not be deleted. It was left alone.
        case failed
    }

    /// Deletes the file, but only while it still holds exactly what was copied into the vault.
    ///
    /// Between the copy and this call lie the rest of an import, which can be long, and often a
    /// question the user takes their time over. The file can be edited or replaced meanwhile,
    /// and deleting it then would destroy the only copy of the change: the vault holds the
    /// earlier bytes. So the file is read again and compared with what was copied, inside the
    /// same coordinated write as the deletion. An app that coordinates its own access to the
    /// file cannot get in between the two.
    public static func remove(_ url: URL, ifStill copied: FileFingerprint) -> Removal {
        var removal = Removal.failed
        var coordinationError: NSError?
        NSFileCoordinator().coordinate(writingItemAt: url, options: .forDeleting, error: &coordinationError) { target in
            // A different length is a different file, and costs nothing to find out.
            if let size = (try? target.resourceValues(forKeys: [.fileSizeKey]))?.fileSize, Int64(size) != copied.size {
                removal = .changed
                return
            }
            guard let current = try? FileFingerprint(ofFileAt: target) else { return }
            guard current == copied else {
                removal = .changed
                return
            }
            guard resourceForkSize(of: target) == 0 else {
                removal = .holdsMore
                return
            }
            removal = (try? FileManager.default.removeItem(at: target)) != nil ? .removed : .failed
        }
        return removal
    }

    /// The length of the file's resource fork: a second stream of data that files made by older
    /// Mac software carry beside their contents, and that some still do (custom icons, old
    /// fonts and documents). Reading a file reads its contents only, so a vault never receives
    /// it, and deleting the file would destroy it. Zero for a file without one.
    public static func resourceForkSize(of url: URL) -> Int {
        let size = url.withUnsafeFileSystemRepresentation { path -> Int in
            guard let path else { return 0 }
            return getxattr(path, XATTR_RESOURCEFORK_NAME, nil, 0, 0, XATTR_NOFOLLOW)
        }
        return max(0, size)
    }
}

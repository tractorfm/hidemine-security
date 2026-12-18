package fm.tractor.hidemine.core

import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.security.MessageDigest

/**
 * Port of the platform-independent part of OriginalFile.swift: what a file held when it was
 * read, its length and the SHA-256 of its bytes. Enough to tell later whether the file is still
 * the one that was read.
 */
class FileFingerprint(val size: Long, val sha256: ByteArray) {
    override fun equals(other: Any?): Boolean =
        other is FileFingerprint && other.size == size && other.sha256.contentEquals(sha256)

    override fun hashCode(): Int = size.hashCode() * 31 + sha256.contentHashCode()

    override fun toString(): String = "FileFingerprint(size=$size, sha256=${sha256.toHex()})"

    companion object {
        /** Swift's `init(ofFileAt:)`: reads the file through once, a piece at a time. */
        operator fun invoke(ofFileAt: File): FileFingerprint = FileInputStream(ofFileAt).use { invoke(ofStream = it) }

        /** The same for a stream (a `content:` URI on Android), read to its end. Not closed here. */
        operator fun invoke(ofStream: InputStream): FileFingerprint {
            val hash = MessageDigest.getInstance("SHA-256")
            var size = 0L
            val buffer = ByteArray(BlobCipher.chunkSize)
            while (true) {
                val count = ofStream.read(buffer)
                if (count < 0) break
                hash.update(buffer, 0, count)
                size += count
            }
            return FileFingerprint(size, hash.digest())
        }
    }
}

/**
 * The file that something in a vault was copied from, when it is to be deleted afterwards.
 *
 * Deleting it is platform code (iOS coordinates the read and the deletion with
 * `NSFileCoordinator` and refuses a file with a resource fork; Android deletes through the
 * content resolver). What is common is the rule: the file goes only while it still holds exactly
 * what was copied, since an edit made after the copy exists nowhere else.
 */
object OriginalFile {
    enum class Removal {
        /** The file still held what was copied, and is gone. */
        REMOVED,

        /** The file holds something else now: it was edited, or replaced, after it was copied. It was left alone. */
        CHANGED,

        /** The file's contents are what was copied, but it carries more beside them (a resource fork on iOS). It was left alone. */
        HOLDS_MORE,

        /** The file could not be read or could not be deleted. It was left alone. */
        FAILED,
    }

    /**
     * The checks of Swift's `remove(_:ifStill:)` before it deletes: null when the file still holds
     * what was copied and may be deleted, otherwise why not. `size` is the file's length as the
     * platform reports it (null if unknown): a different length is a different file, and costs
     * nothing to find out. `fingerprint` reads the file again (null if it cannot be read).
     */
    fun check(copied: FileFingerprint, size: Long?, fingerprint: () -> FileFingerprint?): Removal? {
        if (size != null && size != copied.size) return Removal.CHANGED
        val current = fingerprint() ?: return Removal.FAILED
        if (current != copied) return Removal.CHANGED
        return null
    }
}

package fm.tractor.hidemine.core

import java.io.File
import java.io.IOException
import java.nio.file.AccessDeniedException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.FileSystemException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.UUID
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** Port of `StoreError` (BlobStore.swift). Equal by kind, like Swift's enum cases. */
sealed class StoreException(message: String) : Exception(message) {
    class BlobMissing : StoreException("Blob missing")
    class DownloadTimedOut : StoreException("Download timed out")
    class CloudUnavailable : StoreException("Cloud unavailable")

    override fun equals(other: Any?): Boolean = other != null && other::class == this::class
    override fun hashCode(): Int = this::class.hashCode()
}

/**
 * A flat directory of encrypted blobs named by random 128-bit identifiers (android.md 3.5).
 *
 * Every vault keeps its index, files and thumbnails here side by side, so the directory listing
 * reveals neither how many vaults exist nor which blob belongs to which vault.
 *
 * On iOS the second store is a folder in iCloud (`isUbiquitous`), whose items can be placeholders
 * still to be downloaded and can have versions stored at the same time by other devices. The
 * hooks for that ([prepareForUse], [ensureAvailable], [fetchLatest], [conflicts]) are open, so
 * that a store backed by Google Drive can supply them; this class itself only knows a folder.
 */
open class BlobStore(
    val root: File,
    /** True when the directory is the local side of a synchronised store (iCloud on iOS). */
    val isUbiquitous: Boolean = false,
) {
    internal enum class Operation { WRITE, REMOVE }

    /**
     * Test hook: returns true for operations that should fail the way a full or read-only volume
     * makes them fail.
     */
    @Volatile
    internal var fault: ((Operation, String) -> Boolean)? = null

    /**
     * Test hook: stands in for the versions iCloud keeps when two devices stored a blob at the
     * same time.
     */
    @Volatile
    internal var conflictSource: ((String) -> List<Conflict>)? = null

    init {
        root.mkdirs()
        if (!root.isDirectory) throw IOException("Cannot create ${root.path}")
    }

    /**
     * Makes sure the store's folder itself is present on this device. Returns false if the folder
     * could not be made available within `timeout` seconds.
     */
    open fun prepareForUse(timeout: Double = 3.0): Boolean {
        if (!isUbiquitous) return true
        val deadline = System.nanoTime() + (timeout * 1e9).toLong()
        while (true) {
            if (root.list() != null) return true
            if (System.nanoTime() >= deadline) return false
            Thread.sleep(300)
        }
    }

    fun url(id: String): File = File(root, id)

    /** Placeholder name iCloud uses for an item that is not downloaded yet (older systems). */
    private fun placeholderURL(id: String): File = File(root, ".$id.icloud")

    open fun exists(id: String): Boolean {
        if (url(id).exists()) return true
        return isUbiquitous && placeholderURL(id).exists()
    }

    /** Makes sure the blob's bytes are on this device, downloading them when needed. */
    open fun ensureAvailable(id: String, timeout: Double = 120.0) {
        val target = url(id)
        if (!isUbiquitous) {
            if (!target.exists()) throw StoreException.BlobMissing()
            return
        }
        if (!exists(id)) throw StoreException.BlobMissing()
        if (target.exists()) return
        val deadline = System.nanoTime() + (timeout * 1e9).toLong()
        while (System.nanoTime() < deadline) {
            if (target.exists()) return
            Thread.sleep(200)
        }
        throw StoreException.DownloadTimedOut()
    }

    /**
     * For a blob that is written more than once (an index): asks for the newest version and waits
     * a little for it. Without a connection what is on the device is the newest there is.
     */
    open fun fetchLatest(id: String, timeout: Double = 5.0) {}

    /** A version of a blob that another device stored at the same time as the one that counts. */
    class Conflict(
        val read: () -> ByteArray,
        /** Called once what it holds is stored elsewhere: storage need not keep it any more. */
        val settle: () -> Unit,
    )

    /** Asks the system, which takes a moment: not for the main thread. */
    open fun conflicts(id: String): List<Conflict> {
        conflictSource?.let { return it(id) }
        return emptyList()
    }

    open fun read(id: String): ByteArray {
        ensureAvailable(id)
        return Files.readAllBytes(url(id).toPath())
    }

    open fun write(data: ByteArray, id: String) {
        if (fault?.invoke(Operation.WRITE, id) == true) throw AccessDeniedException(url(id).path)
        gate.withLock { writeAtomically(data, url(id)) }
    }

    /**
     * Replaces a blob only while it is still what `expecting` is the SHA-256 of. Looking and
     * writing are one step for every caller in this process: of two that try to replace the
     * same bytes at the same moment, the second finds what the first one wrote. Returns false
     * when something else is there, or nothing, or what is there cannot be read now.
     */
    internal open fun replace(data: ByteArray, id: String, expecting: ByteArray): Boolean {
        if (fault?.invoke(Operation.WRITE, id) == true) throw AccessDeniedException(url(id).path)
        gate.withLock {
            val current = try {
                Files.readAllBytes(url(id).toPath())
            } catch (e: IOException) {
                return false
            }
            if (!Hash.sha256(current).contentEquals(expecting)) return false
            writeAtomically(data, url(id))
            return true
        }
    }

    /**
     * Stores a blob only where the store holds nothing under `id`, in a single step: of two
     * callers that try at the same moment, one succeeds. Returns false when something is there.
     */
    open fun create(data: ByteArray, id: String): Boolean {
        if (fault?.invoke(Operation.WRITE, id) == true) throw AccessDeniedException(url(id).path)
        // A blob that has not been brought to this device yet is there all the same.
        if (!isAbsent(id)) {
            if (exists(id)) return false
            throw AccessDeniedException(url(id).path)
        }
        val temporary = temporaryURL()
        try {
            temporary.writeBytes(data)
            // A hard link is made only where nothing is, all at once, as `renamex_np` with
            // `RENAME_EXCL` does on iOS.
            try {
                Files.createLink(url(id).toPath(), temporary.toPath())
                return true
            } catch (e: FileAlreadyExistsException) {
                return false
            } catch (e: UnsupportedOperationException) {
                // A volume without hard links: see below.
            } catch (e: FileSystemException) {
                // Another volume, or one without hard links. Written where it goes, it is still
                // only made when nothing is there; a real failure shows again below.
            }
            try {
                Files.newOutputStream(url(id).toPath(), StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE).use {
                    it.write(data)
                }
                return true
            } catch (e: FileAlreadyExistsException) {
                return false
            }
        } finally {
            temporary.delete()
        }
    }

    /** A scratch location on the same volume for building a blob before it is committed. */
    fun temporaryURL(): File {
        val directory = temporaryDirectory
        directory.mkdirs()
        return File(directory, UUID.randomUUID().toString().uppercase())
    }

    /** Moves a finished blob into the store under `as`. */
    open fun commit(temporary: File, `as`: String) {
        if (fault?.invoke(Operation.WRITE, `as`) == true) throw AccessDeniedException(url(`as`).path)
        val target = url(`as`)
        if (target.exists()) Files.delete(target.toPath())
        Files.move(temporary.toPath(), target.toPath())
    }

    /** Moves a blob here from another store, replacing one of the same name. */
    open fun take(id: String, from: BlobStore) {
        if (from === this) return
        from.ensureAvailable(id)
        commit(from.url(id), id)
    }

    /**
     * Copies a blob here from another store, replacing one of the same name, and checks that all
     * of it arrived. The other store keeps its blob.
     */
    open fun copy(id: String, from: BlobStore) {
        if (from === this) return
        from.ensureAvailable(id)
        val temporary = temporaryURL()
        try {
            Files.copy(from.url(id).toPath(), temporary.toPath())
            commit(temporary, id)
            if (size(id) != from.size(id)) throw VaultException.VerificationFailed()
        } finally {
            temporary.delete()
        }
    }

    /**
     * Removes a blob. Returns false unless it is known to be gone afterwards: a store that cannot
     * be looked into does not count as empty.
     */
    open fun remove(id: String): Boolean {
        if (fault?.invoke(Operation.REMOVE, id) == true) return false
        deleteQuietly(url(id))
        if (isUbiquitous) deleteQuietly(placeholderURL(id))
        return isAbsent(id)
    }

    /**
     * Removes a blob only while it is still what `expecting` is the SHA-256 of, looking and
     * removing in one step like `replace`. Returns false when something else is there, or when
     * it is not known to be gone afterwards.
     */
    internal open fun remove(id: String, expecting: ByteArray): Boolean {
        if (fault?.invoke(Operation.REMOVE, id) == true) return false
        gate.withLock {
            val current = try {
                Files.readAllBytes(url(id).toPath())
            } catch (e: IOException) {
                return false
            }
            if (!Hash.sha256(current).contentEquals(expecting)) return false
            deleteQuietly(url(id))
            if (isUbiquitous) deleteQuietly(placeholderURL(id))
            return isAbsent(id)
        }
    }

    /**
     * True only when the store is known to hold nothing under `id`. When it cannot tell (no
     * permission, an IO error), the blob is assumed to be there.
     */
    open fun isAbsent(id: String): Boolean =
        isAbsent(url(id)) && (!isUbiquitous || isAbsent(placeholderURL(id)))

    /** Size on disk of a blob, or 0 when it is missing or not downloaded. */
    open fun size(id: String): Long = url(id).let { if (it.isFile) it.length() else 0L }

    /**
     * Removes every blob in the store. Returns false if anything is still there afterwards, or if
     * the store could not be listed to find out.
     */
    open fun removeAll(): Boolean {
        // No folder, no blobs. Anything else means the contents are unknown.
        val items = root.listFiles() ?: return isAbsent(root)
        var removedAll = true
        for (item in items) {
            if (fault?.invoke(Operation.REMOVE, item.name) == true) {
                removedAll = false
                continue
            }
            if (item.isDirectory) item.deleteRecursively() else deleteQuietly(item)
            if (!isAbsent(item)) removedAll = false
        }
        return removedAll
    }

    open val blobCount: Int get() = root.list()?.size ?: 0

    companion object {
        /**
         * Held while a blob is looked at and then written, so that of several callers in this
         * process, through whichever store object, only one does that at a time; see `replace`.
         */
        private val gate = ReentrantLock()

        /**
         * Where blobs are built before they are moved into a store. On iOS the system's temporary
         * folder; the app sets this to a folder on the same volume as its stores (in its cache).
         */
        @Volatile
        var temporaryDirectory: File = File(System.getProperty("java.io.tmpdir"), "blobs")

        /**
         * True only when the system says there is nothing at `url`. When it cannot tell (no
         * permission, an IO error), the item is assumed to be there.
         */
        fun isAbsent(url: File): Boolean = Files.notExists(url.toPath(), LinkOption.NOFOLLOW_LINKS)

        /** Deletes leftovers from interrupted imports. */
        fun purgeTemporaryFiles() {
            temporaryDirectory.deleteRecursively()
        }

        private fun deleteQuietly(file: File) {
            try {
                Files.deleteIfExists(file.toPath())
            } catch (e: IOException) {
                // What is still there is found by `isAbsent`.
            }
        }

        /** Swift's `Data.write(to:options: .atomic)`: written elsewhere, then moved into place. */
        private fun writeAtomically(data: ByteArray, target: File) {
            val directory = temporaryDirectory
            directory.mkdirs()
            var temporary = File(directory, UUID.randomUUID().toString())
            try {
                temporary.writeBytes(data)
                try {
                    Files.move(temporary.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                } catch (e: AtomicMoveNotSupportedException) {
                    // Another volume: written next to the target instead, and renamed there.
                    temporary.delete()
                    temporary = File(target.parentFile, ".${target.name}.${UUID.randomUUID()}")
                    temporary.writeBytes(data)
                    Files.move(temporary.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                }
            } finally {
                temporary.delete()
            }
        }
    }
}

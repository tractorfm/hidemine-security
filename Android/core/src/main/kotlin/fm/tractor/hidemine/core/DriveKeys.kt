package fm.tractor.hidemine.core

import java.io.File
import java.nio.file.Files
import java.util.UUID

/**
 * The `key` file in the Drive app data folder (android.md 3.11, 5.15): read under a recovery
 * phrase, and stored again.
 *
 * Like an index, `key` is never written over: a save uploads a new file and then deletes the
 * versions it was made from. Of several versions the latest `createdTime` counts (equal times: the
 * larger file ID). Versions sealed with the same phrase are folded into one (the union of the
 * secrets, the later pressure pattern). A version sealed with another phrase is left alone: two
 * phones that set up Drive at the same moment each made a phrase, and the one whose `key` does not
 * count asks for the other phrase, then adds its own secrets.
 *
 * Every call goes to Drive: never on the main thread.
 */
class DriveKeys(private val service: DriveService, private val scratchFolder: File) {

    /** What the versions of `key` in Drive hold under one recovery phrase. */
    class Reading(
        /** Every version in Drive, oldest first: the last one counts. */
        val versions: List<DriveFile>,
        /** The versions this phrase opens. */
        val opened: List<DriveFile>,
        /** What they hold, folded into one; null when the phrase opens none. */
        val file: DriveKeyFile?,
    ) {
        /** There is no `key` in Drive yet: this is the first phone. */
        val isEmpty: Boolean get() = versions.isEmpty()

        /** The version that counts is one this phrase opens. */
        val opensCurrent: Boolean get() = versions.lastOrNull()?.let { last -> opened.any { it.id == last.id } } ?: false
    }

    /** Every version of `key` in Drive, oldest first. */
    fun versions(): List<DriveFile> = service.list(DriveKeyFile.fileName).sortedWith(DriveFile.order)

    /**
     * Reads every version with the key of a recovery phrase. A version it does not open (another
     * phrase, or damaged) is passed over; one that cannot be downloaded fails the whole reading,
     * since what it holds is not known.
     */
    fun read(recoveryKey: ByteArray, versions: List<DriveFile> = versions()): Reading {
        val opened = ArrayList<DriveFile>()
        var merged: DriveKeyFile? = null
        // The newest first, so that its entries are kept where two say different things.
        for (version in versions.sortedWith(DriveFile.order).reversed()) {
            val sealed = try {
                download(version)
            } catch (e: DriveException.NotFound) {
                continue
            }
            val file = try {
                DriveKeyFile.open(sealed, recoveryKey)
            } catch (e: CryptoException) {
                continue
            } catch (e: DriveKeyFile.DriveKeyFileException) {
                continue
            }
            merged = merged?.merged(file) ?: file
            opened.add(version)
        }
        return Reading(versions.sortedWith(DriveFile.order), opened.sortedWith(DriveFile.order), merged)
    }

    /**
     * Stores `file` sealed with `recoveryKey` as a new version of `key`, then deletes the versions
     * it was made from. Returns the new version.
     */
    fun store(file: DriveKeyFile, recoveryKey: ByteArray, replacing: List<DriveFile>): DriveFile =
        upload(file, recoveryKey).also { stored -> delete(replacing.map { it.id }.filter { it != stored.id }) }

    /**
     * Stores `file` sealed with `recoveryKey` as a new version of `key` and deletes nothing: once
     * it is there it is the version that counts, and the caller deletes the ones it replaces
     * ([delete]) after keeping what it needs to know. Returns the new version.
     */
    fun upload(file: DriveKeyFile, recoveryKey: ByteArray): DriveFile = upload(file.sealed(recoveryKey))

    /**
     * Stores bytes made by [DriveKeyFile.sealed] as a new version of `key`, as [upload] does: for
     * a caller that notes their MD5 first, to tell later whether a try whose answer was lost
     * arrived ([DriveCleanup]).
     */
    fun upload(sealed: ByteArray): DriveFile {
        scratchFolder.mkdirs()
        val temporary = File(scratchFolder, "key-" + UUID.randomUUID())
        try {
            temporary.writeBytes(sealed)
            return service.upload(DriveKeyFile.fileName, temporary)
        } finally {
            temporary.delete()
        }
    }

    /** Deletes versions of `key` by ID; one that is gone already counts as deleted. */
    fun delete(ids: Collection<String>) {
        for (id in ids) {
            try {
                service.delete(id)
            } catch (e: DriveException.NotFound) {
                // Gone already.
            }
        }
    }

    /** Deletes every version of `key`. */
    fun deleteAll() {
        for (version in service.list(DriveKeyFile.fileName)) {
            try {
                service.delete(version.id)
            } catch (e: DriveException.NotFound) {
                // Gone already.
            }
        }
    }

    private fun download(version: DriveFile): ByteArray {
        scratchFolder.mkdirs()
        val temporary = File(scratchFolder, "key-" + UUID.randomUUID())
        try {
            service.download(version.id, temporary)
            return Files.readAllBytes(temporary.toPath())
        } finally {
            temporary.delete()
        }
    }
}

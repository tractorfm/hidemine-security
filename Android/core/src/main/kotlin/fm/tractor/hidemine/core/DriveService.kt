package fm.tractor.hidemine.core

import java.io.File
import java.io.IOException

/**
 * A file in the Google Drive app data folder (android.md 3.11). Several files can have the same
 * name: they are versions of it stored at the same time.
 */
class DriveFile(
    val id: String,
    val name: String,
    val size: Long,
    /** Drive's `createdTime`, milliseconds since 1970. Of several versions, the latest counts. */
    val createdTime: Long,
    /** Drive's `md5Checksum` of the contents, lower-case hex; null when Drive gave none. */
    val md5: String?,
) {
    override fun equals(other: Any?): Boolean =
        other is DriveFile && other.id == id && other.name == name && other.size == size &&
            other.createdTime == createdTime && other.md5 == md5

    override fun hashCode(): Int = id.hashCode()
    override fun toString(): String = "DriveFile($name, $id, $size bytes, created $createdTime)"

    companion object {
        /**
         * The order in which versions under one name count: the latest `createdTime`, and of equal
         * times the larger file ID (android.md 3.11). The last one counts.
         */
        val order: Comparator<DriveFile> = compareBy<DriveFile>({ it.createdTime }, { it.id })

        /** The version that counts among `files`, or null when there is none. */
        fun winner(files: Collection<DriveFile>): DriveFile? = files.maxWithOrNull(order)
    }
}

/** One entry of Drive's `changes.list`: a file that was added or changed, or one that went. */
class DriveChange(val fileId: String, /** Null when the file was deleted. */ val file: DriveFile?)

/** What `changes.list` returned, and the page token to ask from next time. */
class DriveChanges(val changes: List<DriveChange>, val newPageToken: String)

/**
 * What the app needs of the Drive API, in the app data folder only (`spaces=appDataFolder`,
 * scope `drive.appdata`). Every call is synchronous and may take long: never on the main thread.
 *
 * The app implements it over the REST API; the tests and development builds have fakes. Errors
 * are [DriveException]s.
 */
interface DriveService {
    /** Every file in the app data folder, or those with the name `name`. */
    fun list(name: String? = null): List<DriveFile>

    /** Writes the contents of a file to `to`. [DriveException.NotFound] when it is gone. */
    fun download(id: String, to: File)

    /** Stores a new file under `name`, never over another one, and returns it as Drive keeps it. */
    fun upload(name: String, from: File): DriveFile

    /** Deletes a file for good. A file that is gone already counts as deleted. */
    fun delete(id: String)

    /** The page token from which [changes] reports what happens from now on. */
    fun startPageToken(): String

    /**
     * Everything that changed since `pageToken`, every page of it. Throws
     * [DriveException.PageTokenExpired] when Drive no longer knows the token: the whole folder
     * is listed again then.
     */
    fun changes(pageToken: String): DriveChanges
}

/** Why a Drive call failed. */
sealed class DriveException(message: String, cause: Throwable? = null) : IOException(message, cause) {
    /** No connection, a timeout, Drive busy or failing: worth trying again later. */
    class Offline(message: String = "Google Drive can't be reached", cause: Throwable? = null) : DriveException(message, cause)

    /** Access was revoked, or has to be given again on a screen. */
    class NotAuthorized(message: String = "Not authorized for Google Drive", cause: Throwable? = null) : DriveException(message, cause)

    /** The Google account's storage is full. */
    class StorageFull : DriveException("Google Drive storage is full")

    /** The file is not there (any more). */
    class NotFound(val id: String) : DriveException("No file $id in Google Drive")

    /** `changes.list` no longer knows the saved page token. */
    class PageTokenExpired : DriveException("The page token expired")

    /** What arrived is not what was sent or stored. */
    class Corrupted(message: String) : DriveException(message)

    /** Drive refused the request for another reason; trying again will not help. */
    class Refused(val status: Int, message: String) : DriveException("Google Drive refused the request ($status): $message")
}

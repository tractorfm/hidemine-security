package fm.tractor.hidemine.core

import java.io.File
import java.security.MessageDigest

/**
 * Google Drive's app data folder in memory, for the tests (android.md 5.15 "Tests"): files with
 * IDs, names that several files can share, `createdTime` from a clock that only goes forward, MD5
 * checksums, and `changes.list` from page tokens. Faults can be switched on: no connection, a
 * download that fails, an upload whose answer is lost.
 */
internal class FakeDriveService : DriveService {
    class Stored(val id: String, val name: String, val data: ByteArray, val createdTime: Long) {
        fun asFile() = DriveFile(id, name, data.size.toLong(), createdTime, md5(data))
    }

    private val files = LinkedHashMap<String, Stored>()

    /** Every file that was added or deleted, in order; a page token is a position in it. */
    private val changeLog = ArrayList<String>()
    private var nextID = 1

    /** Drive's clock, in milliseconds. Every upload is a second later than the one before. */
    var clock = 1_800_000_000_000L

    /** No connection: every call fails. */
    @Volatile var offline = false

    /** Downloads of these files fail as without a connection. */
    @Volatile var unreadable: Set<String> = emptySet()

    /** The next upload is stored, but the answer does not arrive. */
    @Volatile var losesNextAnswer = false

    /** Uploads of these names fail as without a connection. */
    @Volatile var refusedNames: Set<String> = emptySet()

    /** Called before every upload and deletion, with what is about to happen. */
    @Volatile var observer: ((String) -> Unit)? = null

    /** "upload <name>" and "delete <name>" for every upload and deletion, in order. */
    val calls = ArrayList<String>()

    @Synchronized
    fun all(): List<DriveFile> = files.values.map { it.asFile() }

    @Synchronized
    fun named(name: String): List<DriveFile> = files.values.filter { it.name == name }.map { it.asFile() }.sortedWith(DriveFile.order)

    @Synchronized
    fun data(id: String): ByteArray? = files[id]?.data

    /** Stores a file as another phone would, without any of the faults. */
    @Synchronized
    fun put(name: String, data: ByteArray, createdTime: Long? = null): DriveFile {
        val stored = Stored(newID(), name, data, createdTime ?: tick())
        files[stored.id] = stored
        changeLog.add(stored.id)
        return stored.asFile()
    }

    @Synchronized
    fun remove(id: String) {
        if (files.remove(id) != null) changeLog.add(id)
    }

    private fun newID(): String = "id" + (nextID++).toString().padStart(6, '0')

    private fun tick(): Long {
        clock += 1_000
        return clock
    }

    private fun requireOnline() {
        if (offline) throw DriveException.Offline()
    }

    @Synchronized
    override fun list(name: String?): List<DriveFile> {
        requireOnline()
        return files.values.filter { name == null || it.name == name }.map { it.asFile() }
    }

    @Synchronized
    override fun download(id: String, to: File) {
        requireOnline()
        if (id in unreadable) throw DriveException.Offline()
        val stored = files[id] ?: throw DriveException.NotFound(id)
        to.writeBytes(stored.data)
    }

    override fun upload(name: String, from: File): DriveFile {
        observer?.invoke("upload $name")
        synchronized(this) {
            requireOnline()
            if (name in refusedNames) throw DriveException.Offline()
            calls.add("upload $name")
            val stored = Stored(newID(), name, from.readBytes(), tick())
            files[stored.id] = stored
            changeLog.add(stored.id)
            if (losesNextAnswer) {
                losesNextAnswer = false
                throw DriveException.Offline("The connection dropped before the answer")
            }
            return stored.asFile()
        }
    }

    override fun delete(id: String) {
        val name = synchronized(this) { files[id]?.name }
        observer?.invoke("delete ${name ?: id}")
        synchronized(this) {
            requireOnline()
            val stored = files.remove(id) ?: throw DriveException.NotFound(id)
            calls.add("delete ${stored.name}")
            changeLog.add(id)
        }
    }

    @Synchronized
    override fun startPageToken(): String {
        requireOnline()
        return changeLog.size.toString()
    }

    @Synchronized
    override fun changes(pageToken: String): DriveChanges {
        requireOnline()
        val from = pageToken.toIntOrNull()?.takeIf { it in 0..changeLog.size } ?: throw DriveException.PageTokenExpired()
        val changes = changeLog.subList(from, changeLog.size).distinct().map { id -> DriveChange(id, files[id]?.asFile()) }
        return DriveChanges(changes, changeLog.size.toString())
    }

    companion object {
        fun md5(data: ByteArray): String = MessageDigest.getInstance("MD5").digest(data).toHex()
    }
}

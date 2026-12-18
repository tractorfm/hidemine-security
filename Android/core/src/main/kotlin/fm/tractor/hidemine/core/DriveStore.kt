package fm.tractor.hidemine.core

import java.io.BufferedWriter
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.OutputStreamWriter
import java.nio.file.AccessDeniedException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * The core's second store, backed by the Google Drive app data folder (android.md 3.11, 5.15).
 *
 * It is a folder on the phone (`root`, the app's `noBackupFilesDir/Drive/Store`) that this class
 * keeps in step with Drive, as iCloud keeps the container's folder on iOS, and the vault code
 * works on it unchanged:
 *
 * - What the vault stores lands in the folder at once and is uploaded later by [push], strictly in
 *   the order it was written, so an index is never in Drive before the blobs it lists, and a blob
 *   it no longer lists is not deleted before it.
 * - [pull] learns what changed in Drive (`changes.list` from a saved page token). Indexes that are
 *   on the phone are brought up to date at once; other blobs are downloaded when they are read
 *   ([ensureAvailable]). [fetchLatest] asks Drive for news before an index is read.
 * - Versions (3.11): an index, a change link and `key` are never written over in Drive. Each save
 *   uploads a new file under the name and then deletes the file it was made from (the one whose
 *   bytes it read, by their SHA-256). Of several files under one name the latest `createdTime`
 *   counts (equal times: the larger file ID); the others are versions stored at the same time,
 *   iCloud's conflict versions, which [conflicts] hands to the vault to fold in and settle. A blob
 *   is deleted by deleting every file under its name that this phone knows of.
 *
 * What it knows (the files in Drive, which of them the phone's copy is, the uploads and deletions
 * still to do, the page token) is kept in `syncFolder` as a journal of small records, so that an
 * upload or deletion goes on after the app was closed (the app runs [push] from `WorkManager`)
 * and nothing is uploaded twice. A save is recorded before its copy takes its place: when the
 * record can't be written the save fails, and when the app stops in between the next start puts
 * the copy in place. Only encrypted blobs ever pass through here: it never opens a hideout.
 *
 * Network calls never hold the store's lock. Safe to use from any thread; never from the main one.
 */
class DriveStore(
    root: File,
    val service: DriveService,
    /** Where the journal, the uploads waiting to go and downloaded versions are kept. */
    val syncFolder: File,
) : BlobStore(root, isUbiquitous = true) {

    // MARK: - State

    private class Known(val file: DriveFile) {
        /** SHA-256 of the contents, hex, once they were on this phone. */
        var sha256: String? = null
    }

    /**
     * Bytes a save was made from, and so the file it replaces in Drive: by its SHA-256, Drive's
     * MD5 of it, or its Drive ID, whichever is known.
     */
    private class Base(val sha256: String?, val md5: String?, val id: String?) {
        fun matches(known: Known): Boolean =
            (id != null && known.file.id == id) ||
                (sha256 != null && known.sha256 == sha256) ||
                (md5 != null && known.file.md5 == md5)

        fun encoded(): List<Any?> = listOf(sha256, md5, id)
    }

    private sealed class Op(val seq: Long, val name: String)

    /** A file to upload: `staged` is a snapshot of what was written, in the outbox. */
    private class Upload(seq: Long, name: String, val bases: List<Base>, val staged: String) : Op(seq, name) {
        /** Being uploaded now: a later save is not folded into it. */
        var started = false

        /** The blob was removed meanwhile: what is uploaded goes again at once. */
        var cancelled = false

        /** Loaded from disk, or tried before: it may be in Drive already. */
        var uncertain = false
    }

    /** Files to delete in Drive, by ID: what this phone knew under the name when it was queued. */
    private class Delete(seq: Long, name: String, val ids: List<String>) : Op(seq, name)

    private val lock = ReentrantLock()
    private val pushLock = ReentrantLock()
    private val pullLock = ReentrantLock()
    private val downloadLocks = Array(32) { ReentrantLock() }

    private val files = HashMap<String, Known>()
    private val names = HashMap<String, LinkedHashSet<String>>()

    /** Names whose bytes are in [root]: the Drive file they are, or null for bytes written here. */
    private val mirrorOf = HashMap<String, String?>()
    private val queue = java.util.TreeMap<Long, Op>()

    /** Files a queued or running deletion is taking away, with how many deletions name each. */
    private val hidden = HashMap<String, Int>()
    private var pageToken: String? = null
    private var nextSeq = 1L

    /** Files this phone deleted lately: a listing made before they went does not bring them back. */
    private val recentlyDeleted = object : LinkedHashMap<String, Unit>() {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Unit>?): Boolean = size > 10_000
    }

    /** Names whose copy here could not be brought up to date the last time. */
    private val stale = HashSet<String>()

    private var closed = false
    private var lastPullAttempt = 0L
    private var lastPullFailure: Exception? = null
    private var notifyPending = false

    private val outbox = File(syncFolder, "outbox")
    private val versions = File(syncFolder, "versions")
    private val scratchFolder = File(syncFolder, "tmp")
    private val journalFile = File(syncFolder, "journal")
    private val snapshotFile = File(syncFolder, "state")
    private var journal: BufferedWriter? = null
    private var journalLines = 0

    /** The journal may end in a line cut short: only a snapshot writes what is known now. */
    private var journalTorn = false

    /**
     * Called, outside the store's lock, whenever there is something new to upload or delete: the
     * app schedules [push] then.
     */
    @Volatile
    var onPending: (() -> Unit)? = null

    /** Called after [pull] with the names of the files that changed in Drive. */
    @Volatile
    var onRemoteChange: ((Set<String>) -> Unit)? = null

    init {
        for (folder in listOf(syncFolder, outbox, versions, scratchFolder)) {
            folder.mkdirs()
            if (!folder.isDirectory) throw IOException("Cannot create ${folder.path}")
        }
        load()
    }

    // MARK: - What is there

    /** True once Drive's folder was listed at least once: before that, nothing can be told. */
    val isCatalogued: Boolean get() = lock.withLock { pageToken != null }

    /** Uploads and deletions still to be done. */
    val pendingCount: Int get() = lock.withLock { queue.size }

    /** Uploads still to be done, and the bytes they carry. */
    val pendingUploadBytes: Long
        get() = lock.withLock {
            queue.values.filterIsInstance<Upload>().filter { !it.cancelled }.sumOf { File(outbox, it.staged).length() }
        }

    /** What is queued, for tests and logs: names and IDs only. */
    internal fun describeQueue(): String = lock.withLock {
        queue.values.joinToString { op ->
            when (op) {
                is Upload -> "u${op.seq}:${op.name.take(4)}${if (op.cancelled) "(cancelled)" else ""}"
                is Delete -> "d${op.seq}:${op.name.take(4)}${op.ids}"
            }
        }
    }

    /** The files in Drive under `name`, as last seen, without those being deleted. */
    fun remoteFiles(name: String): List<DriveFile> = lock.withLock { live(name).map { it.file } }

    /** Every name in Drive, as last seen. */
    fun remoteNames(): Set<String> = lock.withLock { names.keys.filter { live(it).isNotEmpty() }.toSet() }

    /**
     * The ID of every file in Drive this phone knows of, those being deleted too: what a reset
     * that can't reach Drive deletes later. An upload whose answer was lost is not among them.
     */
    fun remoteIds(): Set<String> = lock.withLock { files.keys.toSet() }

    /** A file another part of the app stored in Drive (`key`): known before the next [pull]. */
    fun learn(file: DriveFile) = mutate {
        if (!closed && files[file.id]?.file != file && !recentlyDeleted.containsKey(file.id)) commit(fileRecord(file))
    }

    override fun prepareForUse(timeout: Double): Boolean {
        if (isCatalogued) return true
        return try {
            pull()
            true
        } catch (e: Exception) {
            false
        }
    }

    override fun exists(id: String): Boolean = lock.withLock {
        if (closed) return false
        url(id).exists() || live(id).isNotEmpty()
    }

    override fun isAbsent(id: String): Boolean = lock.withLock {
        // Before the folder in Drive was ever listed, or after signing out, what is there is unknown.
        if (closed || pageToken == null) return false
        BlobStore.isAbsent(url(id)) && live(id).isEmpty()
    }

    override val blobCount: Int
        get() = lock.withLock {
            val all = HashSet<String>()
            root.list()?.let { all.addAll(it) }
            for (name in names.keys) if (live(name).isNotEmpty()) all.add(name)
            all.size
        }

    /** Makes sure the blob's bytes are on this phone, downloading the version that counts. */
    override fun ensureAvailable(id: String, timeout: Double) {
        repeat(4) {
            val wanted = lock.withLock {
                if (closed) throw StoreException.CloudUnavailable()
                if (url(id).exists()) return
                DriveFile.winner(live(id).map { it.file })
                    ?: throw if (pageToken == null) StoreException.DownloadTimedOut() else StoreException.BlobMissing()
            }
            try {
                bringIn(id, wanted)
            } catch (e: DriveException.NotFound) {
                // Gone meanwhile: the next version that counts is tried.
            } catch (e: DriveException) {
                throw StoreException.DownloadTimedOut()
            }
        }
        if (!url(id).exists()) throw StoreException.DownloadTimedOut()
    }

    /**
     * For a blob that is written more than once (an index): asks Drive what changed, at most every
     * few seconds, and brings the copy here up to the version that counts. Without a connection
     * what is on the phone is the newest there is.
     */
    override fun fetchLatest(id: String, timeout: Double) {
        if (lock.withLock { closed }) return
        try {
            pull(maxAgeMillis = 3_000)
        } catch (e: Exception) {
            return
        }
        val wanted = lock.withLock {
            if (!url(id).exists() || isDirty(id)) return
            val winner = DriveFile.winner(live(id).map { it.file }) ?: return
            if (winner.id == mirrorOf[id]) return
            winner
        }
        try {
            bringIn(id, wanted)
        } catch (e: Exception) {
            lock.withLock { stale.add(id) }
        }
    }

    /**
     * The versions stored next to the one that counts here: every file under the name but the one
     * this phone's copy is, and those a save waiting to be uploaded was made from (it replaces
     * them). Reading one may download it.
     */
    override fun conflicts(id: String): List<Conflict> {
        conflictSource?.let { return it(id) }
        val others = lock.withLock {
            if (closed) return emptyList()
            val live = live(id)
            if (live.isEmpty()) return emptyList()
            val counted = when {
                !url(id).exists() -> DriveFile.winner(live.map { it.file })?.id
                isDirty(id) -> null
                else -> mirrorOf[id]
            }
            val superseded = pendingBases(id)
            live.filter { known -> known.file.id != counted && superseded.none { it.matches(known) } }.map { it.file }
        }
        return others.sortedWith(DriveFile.order).map { file ->
            Conflict(read = { readVersion(file) }, settle = { settle(file) })
        }
    }

    // MARK: - Writing

    override fun write(data: ByteArray, id: String) {
        if (fault?.invoke(Operation.WRITE, id) == true) throw AccessDeniedException(url(id).path)
        mutate {
            requireOpen()
            save(id, overwritten(id)) { it.writeBytes(data) }
        }
    }

    override fun replace(data: ByteArray, id: String, expecting: ByteArray): Boolean {
        if (fault?.invoke(Operation.WRITE, id) == true) throw AccessDeniedException(url(id).path)
        return mutate {
            requireOpen()
            val current = try {
                Files.readAllBytes(url(id).toPath())
            } catch (e: IOException) {
                null
            }
            if (current == null || !Hash.sha256(current).contentEquals(expecting)) {
                false
            } else {
                val base = Base(expecting.toHex(), md5(current), if (isDirty(id)) null else mirrorOf[id])
                save(id, listOf(base)) { it.writeBytes(data) }
                true
            }
        }
    }

    override fun create(data: ByteArray, id: String): Boolean {
        if (fault?.invoke(Operation.WRITE, id) == true) throw AccessDeniedException(url(id).path)
        return mutate {
            requireOpen()
            if (pageToken == null) throw AccessDeniedException(url(id).path)
            if (url(id).exists() || live(id).isNotEmpty()) {
                false
            } else {
                val temporary = scratch()
                try {
                    temporary.writeBytes(data)
                    enqueueUpload(id, emptyList(), stageNext(temporary)) { Files.move(temporary.toPath(), url(id).toPath()) }
                } catch (e: FileAlreadyExistsException) {
                    return@mutate false
                } finally {
                    temporary.delete()
                }
                true
            }
        }
    }

    override fun commit(temporary: File, `as`: String) {
        if (fault?.invoke(Operation.WRITE, `as`) == true) throw AccessDeniedException(url(`as`).path)
        mutate {
            requireOpen()
            val bases = overwritten(`as`)
            enqueueUpload(`as`, bases, stageNext(temporary)) { moveReplacing(temporary, url(`as`)) }
        }
    }

    // MARK: - Removing

    override fun remove(id: String): Boolean {
        if (fault?.invoke(Operation.REMOVE, id) == true) return false
        return mutate {
            if (closed) return@mutate false
            val ids = names[id]?.filter { !isHidden(it) } ?: emptyList()
            if (!recordRemoval(mapOf(id to ids))) return@mutate false
            if (!deleteQuietly(url(id))) return@mutate false
            if (mirrorOf.containsKey(id)) commit(unmirrorRecord(id))
            true
        }
    }

    override fun remove(id: String, expecting: ByteArray): Boolean {
        if (fault?.invoke(Operation.REMOVE, id) == true) return false
        return mutate {
            if (closed) return@mutate false
            val current = try {
                Files.readAllBytes(url(id).toPath())
            } catch (e: IOException) {
                return@mutate false
            }
            if (!Hash.sha256(current).contentEquals(expecting)) return@mutate false
            val bases = listOf(Base(expecting.toHex(), md5(current), if (isDirty(id)) null else mirrorOf[id])) + pendingBases(id)
            // Versions another phone stored meanwhile stay: they were not what was read.
            val ids = live(id).filter { known -> bases.any { it.matches(known) } }.map { it.file.id }
            if (!recordRemoval(mapOf(id to ids))) return@mutate false
            if (!deleteQuietly(url(id))) return@mutate false
            if (mirrorOf.containsKey(id)) commit(unmirrorRecord(id))
            live(id).isEmpty()
        }
    }

    override fun removeAll(): Boolean = mutate {
        if (closed) return@mutate false
        val doomed = LinkedHashMap<String, List<String>>()
        for (op in queue.values) if (op is Upload) doomed[op.name] = emptyList()
        for ((name, ids) in names) doomed[name] = ids.filter { !isHidden(it) }
        if (!recordRemoval(doomed)) return@mutate false
        var removedAll = true
        for (item in root.listFiles() ?: emptyArray()) {
            if (fault?.invoke(Operation.REMOVE, item.name) == true) {
                removedAll = false
                continue
            }
            if (!deleteQuietly(item)) removedAll = false
        }
        for (name in mirrorOf.keys.toList()) if (!url(name).exists()) commit(unmirrorRecord(name))
        removedAll && root.list()?.isEmpty() == true
    }

    // MARK: - Uploading and deleting

    /**
     * Uploads and deletes what is queued, in order, until nothing is left. Throws a
     * [DriveException] when Drive cannot be reached or refuses; what is left is tried again by the
     * next call. One call at a time.
     */
    fun push() {
        pushLock.withLock {
            while (true) {
                val op = mutate {
                    requireOpen()
                    queue.values.firstOrNull()?.also { if (it is Upload) it.started = true }
                } ?: return
                try {
                    when (op) {
                        is Upload -> send(op)
                        is Delete -> erase(op)
                    }
                } catch (e: Exception) {
                    mutate {
                        if (op is Upload) {
                            op.started = false
                            op.uncertain = true
                        }
                    }
                    throw e
                }
            }
        }
    }

    private fun send(op: Upload) {
        val staged = File(outbox, op.staged)
        if (op.cancelled || !staged.exists()) {
            // Removed before it went, or it may have gone just before: nothing of it stays.
            if (op.uncertain && staged.exists()) {
                val md5 = hashes(staged).second
                for (file in service.list(op.name)) if (file.md5 == md5) deleteRemote(file.id)
            }
            mutate { commit(doneRecord(op.seq)) }
            staged.delete()
            return
        }
        val (sha, md5) = hashes(staged)
        val length = staged.length()
        // Tried before: it may have arrived without the answer saying so.
        val sent = (if (op.uncertain) service.list(op.name).firstOrNull { it.md5 == md5 && it.size == length } else null)
            ?: service.upload(op.name, staged)
        if (sent.md5 != null && sent.md5 != md5) {
            try {
                service.delete(sent.id)
            } catch (e: DriveException) {
                // Found and removed by the next try, which looks for it by its checksum.
            }
            throw DriveException.Corrupted("What Drive stored for ${op.name} is not what was sent")
        }
        val victims = mutate {
            commit(fileRecord(sent))
            commit(shaRecord(sent.id, sha))
            val doomed = if (op.cancelled) {
                listOf(sent.id)
            } else {
                val later = queue.values.any { it is Upload && it.name == op.name && it.seq > op.seq && !it.cancelled }
                if (!later && url(op.name).exists()) commit(mirrorRecord(op.name, sent.id))
                live(op.name).filter { known -> known.file.id != sent.id && op.bases.any { it.matches(known) } }.map { it.file.id }
            }
            doomed.forEach { hide(it) }
            doomed
        }
        try {
            for (id in victims) {
                deleteRemote(id)
                mutate { commit(goneRecord(id)) }
            }
        } finally {
            mutate { victims.forEach { unhide(it) } }
        }
        mutate { commit(doneRecord(op.seq)) }
        staged.delete()
    }

    private fun erase(op: Delete) {
        for (id in op.ids) {
            if (lock.withLock { files[id] == null }) continue
            deleteRemote(id)
            mutate { commit(goneRecord(id)) }
        }
        mutate { commit(doneRecord(op.seq)) }
    }

    private fun deleteRemote(id: String) {
        try {
            service.delete(id)
        } catch (e: DriveException.NotFound) {
            // Gone already.
        }
        lock.withLock { recentlyDeleted[id] = Unit }
    }

    // MARK: - Changes from Drive

    /**
     * Asks Drive what changed since the last time (the whole folder the first time), and brings
     * the indexes on this phone up to date. With `maxAgeMillis`, does nothing when the last try is
     * more recent than that (and fails again if it failed). One call at a time.
     */
    fun pull(maxAgeMillis: Long = 0) {
        pullLock.withLock {
            val now = System.currentTimeMillis()
            if (maxAgeMillis > 0 && now - lastPullAttempt in 0 until maxAgeMillis) {
                lastPullFailure?.let { throw it }
                return
            }
            lastPullAttempt = now
            val touched = try {
                fetchChanges()
            } catch (e: Exception) {
                lastPullFailure = e
                throw e
            }
            lastPullFailure = null
            refreshMirrors(touched)
            if (touched.isNotEmpty()) onRemoteChange?.invoke(touched)
        }
    }

    private fun fetchChanges(): Set<String> {
        val token = lock.withLock {
            requireOpen()
            pageToken
        }
        if (token != null) {
            val result = try {
                service.changes(token)
            } catch (e: DriveException.PageTokenExpired) {
                null
            }
            if (result != null) {
                return mutate {
                    val touched = HashSet<String>()
                    for (change in result.changes) {
                        val known = files[change.fileId]
                        known?.let { touched.add(it.file.name) }
                        val file = change.file
                        if (file == null) {
                            if (known != null) commit(goneRecord(change.fileId))
                        } else if (known?.file != file && !recentlyDeleted.containsKey(file.id)) {
                            touched.add(file.name)
                            commit(fileRecord(file))
                        }
                    }
                    commit(tokenRecord(result.newPageToken))
                    touched
                }
            }
        }
        // The first time, or Drive forgot the token: the whole folder.
        val knownBefore = lock.withLock { files.keys.toHashSet() }
        val start = service.startPageToken()
        val all = service.list(null)
        return mutate {
            val touched = HashSet<String>(mirrorOf.keys)
            val present = all.associateBy { it.id }
            for (id in knownBefore) {
                val known = files[id] ?: continue
                if (id !in present) {
                    touched.add(known.file.name)
                    commit(goneRecord(id))
                }
            }
            for (file in all) {
                if (files[file.id]?.file == file || recentlyDeleted.containsKey(file.id)) continue
                touched.add(file.name)
                commit(fileRecord(file))
            }
            commit(tokenRecord(start))
            touched
        }
    }

    /**
     * The copies on this phone of what changed: one whose name went from Drive goes too, one that
     * another version now counts over is replaced by it. Bytes written here and not uploaded yet
     * stay as they are: they count here, and the other versions are folded into them.
     */
    private fun refreshMirrors(touched: Set<String>) {
        val wanted = mutate {
            val candidates = touched + stale
            stale.clear()
            candidates.mapNotNull { name ->
                val target = url(name)
                if (!target.exists() || isDirty(name)) return@mapNotNull null
                val winner = DriveFile.winner(live(name).map { it.file })
                when {
                    winner == null -> {
                        if (pageToken != null && deleteQuietly(target)) commit(unmirrorRecord(name))
                        null
                    }
                    winner.id != mirrorOf[name] -> name to winner
                    else -> null
                }
            }
        }
        for ((name, file) in wanted) {
            try {
                bringIn(name, file)
            } catch (e: Exception) {
                lock.withLock { stale.add(name) }
            }
        }
    }

    /**
     * Downloads a file into the folder as the copy of `name`, unless something was written there
     * meanwhile. The copy it replaces is kept aside while it is still a version in Drive, for the
     * vault to fold in. Returns true when the copy here is that file.
     */
    private fun bringIn(name: String, file: DriveFile): Boolean {
        downloadLocks[(name.hashCode() and 0x7fffffff) % downloadLocks.size].withLock {
            if (lock.withLock { url(name).exists() && (mirrorOf[name] == file.id || isDirty(name)) }) {
                return lock.withLock { mirrorOf[name] == file.id }
            }
            val temporary = scratch()
            try {
                try {
                    service.download(file.id, temporary)
                } catch (e: DriveException.NotFound) {
                    mutate { if (files[file.id] != null) commit(goneRecord(file.id)) }
                    throw e
                }
                val (sha, md5) = hashes(temporary)
                if (file.md5 != null && file.md5 != md5) throw DriveException.Corrupted("The download of ${file.id} does not match its checksum")
                return mutate {
                    if (closed || isDirty(name) || files[file.id] == null || isHidden(file.id)) return@mutate false
                    val target = url(name)
                    val previous = mirrorOf[name]
                    if (target.exists() && previous == file.id) return@mutate true
                    if (target.exists() && previous != null && files[previous] != null) {
                        try {
                            moveReplacing(target, File(versions, previous))
                        } catch (e: IOException) {
                            // Downloaded again when it is read.
                        }
                    }
                    moveReplacing(temporary, target)
                    commit(mirrorRecord(name, file.id))
                    commit(shaRecord(file.id, sha))
                    true
                }
            } finally {
                temporary.delete()
            }
        }
    }

    private fun readVersion(file: DriveFile): ByteArray {
        val kept = File(versions, file.id)
        if (kept.exists()) return Files.readAllBytes(kept.toPath())
        val temporary = scratch()
        try {
            try {
                service.download(file.id, temporary)
            } catch (e: DriveException.NotFound) {
                mutate { if (files[file.id] != null) commit(goneRecord(file.id)) }
                throw e
            }
            val bytes = Files.readAllBytes(temporary.toPath())
            if (file.md5 != null && md5(bytes) != file.md5) throw DriveException.Corrupted("The download of ${file.id} does not match its checksum")
            mutate {
                if (files[file.id] != null) {
                    commit(shaRecord(file.id, Hash.sha256(bytes).toHex()))
                    try {
                        moveReplacing(temporary, kept)
                    } catch (e: IOException) {
                        // Downloaded again when it is read again.
                    }
                }
            }
            return bytes
        } finally {
            temporary.delete()
        }
    }

    /** A version was folded into the one that counts: it is deleted in Drive after what holds it. */
    private fun settle(file: DriveFile) = mutate {
        if (closed || files[file.id] == null || isHidden(file.id)) return@mutate
        enqueueDelete(file.name, listOf(file.id))
    }

    /** No more work: after signing out. What is queued stays on disk until the folder is deleted. */
    fun close() = mutate {
        closed = true
        try {
            journal?.close()
        } catch (e: IOException) {
            // Nothing more is written.
        }
        journal = null
    }

    // MARK: - Helpers (called with the lock held)

    private fun requireOpen() {
        if (closed) throw StoreException.CloudUnavailable()
    }

    private fun isHidden(id: String): Boolean = (hidden[id] ?: 0) > 0

    private fun hide(id: String) {
        hidden[id] = (hidden[id] ?: 0) + 1
    }

    private fun unhide(id: String) {
        val count = (hidden[id] ?: 0) - 1
        if (count > 0) hidden[id] = count else hidden.remove(id)
    }

    /** The files under `name` that are not being deleted. */
    private fun live(name: String): List<Known> {
        val ids = names[name] ?: return emptyList()
        return ids.mapNotNull { id -> files[id]?.takeIf { !isHidden(id) } }
    }

    /** Bytes written here under `name` and not uploaded yet. */
    private fun isDirty(name: String): Boolean = queue.values.any { it is Upload && it.name == name && !it.cancelled }

    private fun pendingBases(name: String): List<Base> =
        queue.values.filter { it is Upload && it.name == name && !it.cancelled }.flatMap { (it as Upload).bases }

    /** What a write that does not look first replaces: the copy here, or what Drive holds. */
    private fun overwritten(name: String): List<Base> {
        val target = url(name)
        if (target.exists()) {
            val (sha, md5) = hashes(target)
            return listOf(Base(sha, md5, if (isDirty(name)) null else mirrorOf[name]))
        }
        return live(name).map { Base(null, null, it.file.id) }
    }

    /**
     * Queues the upload of `staged` ([stageNext], made just before) as what the folder holds under
     * `name`, then has `place` put the copy there. The upload is on disk before the copy changes
     * ([commitDurably]): when it can't be written, this throws and nothing has changed; when the
     * app stops before the copy is in place, [load] puts it there. When `place` fails, the upload
     * is taken back. One that is waiting under the same name, with no deletion queued after it,
     * is folded into this one (it goes at the end, after everything written before it), and is
     * retired only after all that. One that may be in Drive already ([mayHaveArrived]) is not:
     * it may be the only copy another phone can read (a new hideout's index), so it is found or
     * uploaded first, and this one replaces it once Drive has this one. `staged` is deleted on any
     * failure.
     */
    private fun enqueueUpload(name: String, bases: List<Base>, staged: File, place: () -> Unit = {}) {
        val seq = nextSeq
        check(staged.name == seq.toString()) { "Staged out of turn" }
        val waiting = queue.values.lastOrNull { it is Upload && it.name == name && !it.cancelled } as Upload?
        val folded = waiting?.takeIf { !mayHaveArrived(it) && queue.tailMap(it.seq, false).values.none { op -> op is Delete } }
        val mirrored = mirrorOf.containsKey(name)
        val mirror = mirrorOf[name]
        try {
            commitDurably(listOf(mirrorRecord(name, null), uploadRecord(seq, name, (folded?.bases ?: emptyList()) + bases, staged.name)))
        } catch (e: Exception) {
            staged.delete()
            throw e
        }
        try {
            place()
        } catch (e: Exception) {
            commit(doneRecord(seq))
            commit(if (mirrored) mirrorRecord(name, mirror) else unmirrorRecord(name))
            staged.delete()
            throw e
        }
        if (folded != null) {
            commit(doneRecord(folded.seq))
            File(outbox, folded.staged).delete()
        }
        notifyPending = true
    }

    private fun enqueueDelete(name: String, ids: List<String>) {
        commit(deleteRecord(nextSeq, name, ids))
        notifyPending = true
    }

    /** Whether an upload may have reached Drive: being uploaded now, or tried before. */
    private fun mayHaveArrived(op: Upload): Boolean = op.started || op.uncertain

    /**
     * Records that the names in `doomed` are taken away, before the copies here go: the uploads
     * queued under them are taken back, and the IDs each maps to are queued for deletion in Drive.
     * An upload that may have reached Drive ([mayHaveArrived]) is cancelled rather than dropped,
     * with its snapshot: [send] finds what arrived of it then, and deletes it. All of it is on disk
     * first ([commitDurably]): false, with nothing changed, when it can't be written.
     */
    private fun recordRemoval(doomed: Map<String, List<String>>): Boolean {
        val records = ArrayList<Map<String, Any?>>()
        val dropped = ArrayList<File>()
        for (op in queue.values) {
            if (op !is Upload || op.cancelled || op.name !in doomed) continue
            if (mayHaveArrived(op)) {
                records.add(cancelRecord(op.seq))
            } else {
                records.add(doneRecord(op.seq))
                dropped.add(File(outbox, op.staged))
            }
        }
        var seq = nextSeq
        for ((name, ids) in doomed) if (ids.isNotEmpty()) records.add(deleteRecord(seq++, name, ids))
        if (records.isEmpty()) return true
        try {
            commitDurably(records)
        } catch (e: IOException) {
            return false
        }
        dropped.forEach { it.delete() }
        notifyPending = true
        return true
    }

    /**
     * Writes the folder's copy of `name` and queues its upload. The upload is staged and recorded
     * before the copy takes its place: when either fails, neither the copy nor the queue has
     * changed.
     */
    private fun save(name: String, bases: List<Base>, fill: (File) -> Unit) {
        val temporary = scratch()
        try {
            fill(temporary)
            enqueueUpload(name, bases, stageNext(temporary)) { moveReplacing(temporary, url(name)) }
        } finally {
            temporary.delete()
        }
    }

    /**
     * A snapshot of `source` in the outbox for the next upload ([enqueueUpload], under the same
     * hold of the lock): a second name for the same bytes, or a copy. Nothing is recorded yet.
     */
    private fun stageNext(source: File): File {
        val staged = File(outbox, nextSeq.toString())
        staged.delete()
        try {
            try {
                Files.createLink(staged.toPath(), source.toPath())
            } catch (e: Exception) {
                Files.copy(source.toPath(), staged.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
        } catch (e: Exception) {
            staged.delete()
            throw e
        }
        return staged
    }

    private fun scratch(): File = File(scratchFolder, UUID.randomUUID().toString())

    private fun moveReplacing(from: File, to: File) {
        try {
            Files.move(from.toPath(), to.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        } catch (e: AtomicMoveNotSupportedException) {
            Files.move(from.toPath(), to.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
    }

    private fun deleteQuietly(file: File): Boolean {
        try {
            Files.deleteIfExists(file.toPath())
        } catch (e: IOException) {
            return false
        }
        return BlobStore.isAbsent(file)
    }

    /** Runs `block` with the lock held, then tells the app about new work, outside the lock. */
    private inline fun <T> mutate(block: () -> T): T {
        try {
            return lock.withLock(block)
        } finally {
            val notify = lock.withLock { notifyPending.also { notifyPending = false } }
            if (notify) onPending?.invoke()
        }
    }

    // MARK: - Journal

    private fun fileRecord(file: DriveFile) = mapOf(
        "k" to "f", "id" to file.id, "n" to file.name, "s" to file.size, "c" to file.createdTime, "m" to file.md5,
    )

    private fun shaRecord(id: String, sha: String) = mapOf("k" to "h", "id" to id, "h" to sha)
    private fun goneRecord(id: String) = mapOf("k" to "g", "id" to id)
    private fun mirrorRecord(name: String, id: String?) = mapOf("k" to "o", "n" to name, "id" to id)
    private fun unmirrorRecord(name: String) = mapOf("k" to "x", "n" to name)
    private fun tokenRecord(token: String) = mapOf("k" to "t", "t" to token)
    private fun doneRecord(seq: Long) = mapOf("k" to "z", "q" to seq)
    private fun cancelRecord(seq: Long) = mapOf("k" to "c", "q" to seq)

    private fun uploadRecord(seq: Long, name: String, bases: List<Base>, staged: String) = mapOf(
        "k" to "u", "q" to seq, "n" to name, "st" to staged, "b" to bases.map { it.encoded() },
    )

    private fun deleteRecord(seq: Long, name: String, ids: List<String>) = mapOf("k" to "d", "q" to seq, "n" to name, "ids" to ids)

    /**
     * Applies a record to what is in memory and appends it to the journal. When the journal
     * can't take it, what is in memory goes on: the snapshot writes it whole.
     */
    private fun commit(record: Map<String, Any?>) {
        apply(Json.Fields(record))
        if (closed) return
        if (!append(listOf(record)) || journalLines > 5_000) compact()
    }

    /**
     * Records that must be on disk before what follows them happens (an upload, before its copy
     * takes its place and the upload it takes over is retired): appended to the journal, or else
     * written with a fresh snapshot, and only then applied in memory. Throws when neither can be
     * written: nothing has changed then.
     */
    private fun commitDurably(records: List<Map<String, Any?>>) {
        requireOpen()
        if (!append(records) && !compact(records)) throw IOException("Can't write the journal in ${syncFolder.path}")
        records.forEach { apply(Json.Fields(it)) }
        if (journalLines > 5_000) compact()
    }

    /** Appends records to the journal. False when they may not all be there. */
    private fun append(records: List<Map<String, Any?>>): Boolean {
        if (journalTorn) return false
        return try {
            val writer = journal ?: BufferedWriter(OutputStreamWriter(FileOutputStream(journalFile, true), Charsets.UTF_8)).also { journal = it }
            for (record in records) {
                writer.write(Json.write(record))
                writer.write("\n")
            }
            writer.flush()
            journalLines += records.size
            true
        } catch (e: IOException) {
            // A line may be cut short at the end: nothing is appended after it until a snapshot
            // starts the journal anew.
            journalTorn = true
            try {
                journal?.close()
            } catch (ignored: IOException) {
                // Closed all the same.
            }
            journal = null
            false
        }
    }

    private fun apply(record: Json.Fields) {
        when (record.string("k")) {
            "f" -> {
                val file = DriveFile(record.string("id"), record.string("n"), record.long("s"), record.long("c"), record.optionalString("m"))
                val previous = files[file.id]
                if (previous != null && previous.file.name != file.name) names[previous.file.name]?.remove(file.id)
                files[file.id] = Known(file).also { it.sha256 = previous?.sha256 }
                names.getOrPut(file.name) { LinkedHashSet() }.add(file.id)
            }
            "h" -> files[record.string("id")]?.sha256 = record.string("h")
            "g" -> {
                val id = record.string("id")
                val known = files.remove(id)
                if (known != null) {
                    val ids = names[known.file.name]
                    ids?.remove(id)
                    if (ids != null && ids.isEmpty()) names.remove(known.file.name)
                }
                File(versions, id).delete()
            }
            "o" -> mirrorOf[record.string("n")] = record.optionalString("id")
            "x" -> mirrorOf.remove(record.string("n"))
            "t" -> pageToken = record.string("t")
            "u" -> {
                val seq = record.long("q")
                val bases = record.list("b").map { entry ->
                    val parts = entry as? List<*> ?: throw JsonException("Wrong type for b")
                    Base(parts.getOrNull(0) as? String, parts.getOrNull(1) as? String, parts.getOrNull(2) as? String)
                }
                removeOp(seq)
                queue[seq] = Upload(seq, record.string("n"), bases, record.string("st"))
                nextSeq = maxOf(nextSeq, seq + 1)
            }
            "c" -> (queue[record.long("q")] as? Upload)?.cancelled = true
            "d" -> {
                val seq = record.long("q")
                val ids = record.list("ids").map { it as? String ?: throw JsonException("Wrong type for ids") }
                removeOp(seq)
                queue[seq] = Delete(seq, record.string("n"), ids)
                ids.forEach { hide(it) }
                nextSeq = maxOf(nextSeq, seq + 1)
            }
            "z" -> removeOp(record.long("q"))
        }
    }

    private fun removeOp(seq: Long) {
        val op = queue.remove(seq) ?: return
        if (op is Delete) op.ids.forEach { unhide(it) }
    }

    /**
     * Writes what is known as a fresh snapshot, followed by `extra` (records not applied yet), and
     * starts the journal anew. True once the snapshot is in place.
     */
    private fun compact(extra: List<Map<String, Any?>> = emptyList()): Boolean {
        if (closed) return false
        val records = ArrayList<Map<String, Any?>>()
        pageToken?.let { records.add(tokenRecord(it)) }
        for (known in files.values) {
            records.add(fileRecord(known.file))
            known.sha256?.let { records.add(shaRecord(known.file.id, it)) }
        }
        for ((name, id) in mirrorOf) records.add(mirrorRecord(name, id))
        for (op in queue.values) {
            when (op) {
                is Upload -> {
                    records.add(uploadRecord(op.seq, op.name, op.bases, op.staged))
                    if (op.cancelled) records.add(cancelRecord(op.seq))
                }
                is Delete -> records.add(deleteRecord(op.seq, op.name, op.ids))
            }
        }
        records.addAll(extra)
        val temporary = File(syncFolder, "state.new")
        try {
            FileOutputStream(temporary).use { stream ->
                val writer = BufferedWriter(OutputStreamWriter(stream, Charsets.UTF_8))
                for (record in records) {
                    writer.write(Json.write(record))
                    writer.write("\n")
                }
                writer.flush()
                stream.fd.sync()
            }
            moveReplacing(temporary, snapshotFile)
        } catch (e: IOException) {
            temporary.delete()
            return false
        }
        try {
            journal?.close()
        } catch (e: IOException) {
            // Its lines are in the snapshot.
        }
        journal = null
        // Deleted rather than emptied: that works whenever the snapshot could be put in its place.
        journalTorn = try {
            Files.deleteIfExists(journalFile.toPath())
            false
        } catch (e: IOException) {
            true
        }
        journalLines = 0
        return true
    }

    private fun readRecords(file: File) {
        if (!file.exists()) return
        file.bufferedReader(Charsets.UTF_8).useLines { lines ->
            for (line in lines) {
                if (line.isBlank()) continue
                try {
                    apply(Json.Fields(Json.asObject(Json.parse(line)) ?: continue))
                } catch (e: JsonException) {
                    // A line cut short when the app was stopped: the rest of what it meant is redone.
                }
            }
        }
    }

    /**
     * Reads the snapshot and the journal, then squares them with the folders: a copy without a
     * record (written just before the app was stopped) is uploaded, or recognised as a download;
     * a record without its copy is dropped.
     */
    private fun load() = lock.withLock {
        readRecords(snapshotFile)
        readRecords(journalFile)
        scratchFolder.listFiles()?.forEach { it.delete() }

        for (op in queue.values.toList()) {
            if (op is Upload && !File(outbox, op.staged).exists()) removeOp(op.seq)
        }
        // A save recorded just before the app was stopped, whose copy was not in place yet
        // (enqueueUpload): the copy is what was staged for its last upload, whether an older
        // copy is there or none (a first save).
        val latest = HashMap<String, Upload>()
        for (op in queue.values) if (op is Upload && !op.cancelled) latest[op.name] = op
        for ((name, op) in latest) {
            val copy = url(name)
            val staged = File(outbox, op.staged)
            if (copy.exists() && sameBytes(staged, copy)) continue
            val temporary = scratch()
            try {
                try {
                    Files.createLink(temporary.toPath(), staged.toPath())
                } catch (e: Exception) {
                    Files.copy(staged.toPath(), temporary.toPath(), StandardCopyOption.REPLACE_EXISTING)
                }
                moveReplacing(temporary, copy)
            } catch (e: IOException) {
                // Read from Drive once uploaded, rather than an older copy taken for it.
                deleteQuietly(copy)
            } finally {
                temporary.delete()
            }
        }
        for (name in mirrorOf.keys.toList()) {
            if (!url(name).exists()) mirrorOf.remove(name)
        }
        val unrecorded = root.listFiles()?.filter { it.isFile && !mirrorOf.containsKey(it.name) } ?: emptyList()
        val referenced = queue.values.filterIsInstance<Upload>().map { it.staged }.toHashSet()
        outbox.listFiles()?.forEach { if (it.name !in referenced) it.delete() }
        versions.listFiles()?.forEach { if (files[it.name] == null) it.delete() }
        queue.values.forEach { if (it is Upload) it.uncertain = true }
        compact()

        for (file in unrecorded) {
            val (sha, md5) = hashes(file)
            val same = live(file.name).firstOrNull { it.file.md5 == md5 || it.sha256 == sha }
            if (same != null) {
                commit(mirrorRecord(file.name, same.file.id))
                commit(shaRecord(same.file.id, sha))
            } else {
                try {
                    enqueueUpload(file.name, emptyList(), stageNext(file))
                } catch (e: IOException) {
                    // Still without a record: tried again at the next start.
                }
            }
        }
        notifyPending = false
        Unit
    }

    /** Whether two files hold the same bytes: one file under two names, or equal contents. */
    private fun sameBytes(a: File, b: File): Boolean = try {
        Files.isSameFile(a.toPath(), b.toPath()) || (a.length() == b.length() && hashes(a) == hashes(b))
    } catch (e: IOException) {
        false
    }

    companion object {
        private fun md5(data: ByteArray): String = MessageDigest.getInstance("MD5").digest(data).toHex()

        /** SHA-256 and MD5 of a file, hex, in one pass. */
        private fun hashes(file: File): Pair<String, String> {
            val sha = MessageDigest.getInstance("SHA-256")
            val md5 = MessageDigest.getInstance("MD5")
            FileInputStream(file).use { input ->
                val buffer = ByteArray(256 * 1024)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    sha.update(buffer, 0, count)
                    md5.update(buffer, 0, count)
                }
            }
            return sha.digest().toHex() to md5.digest().toHex()
        }
    }
}

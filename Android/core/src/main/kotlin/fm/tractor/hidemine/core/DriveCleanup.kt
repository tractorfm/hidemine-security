package fm.tractor.hidemine.core

import java.util.UUID

/**
 * Files to delete in a Google Drive that could not be deleted at the time (android.md 5.2, 5.15):
 * what a reset found there while Drive could not be reached, and the versions of `key` a new
 * recovery phrase replaced. Each job names its account and the files by ID, so that nothing put
 * there later (a new hideout, after a reset on another phone) is ever touched. The app keeps the
 * jobs outside the account's folder on the phone: they outlive signing out.
 *
 * A reset that could not list Drive ([Job.complete] false) stays after its files are gone, with
 * none: Drive may hold files another phone added, and only a reset that lists Drive again
 * ([addReset]) can say it was emptied.
 *
 * A job with [Job.ifKey] belongs to a phrase change ([replacing]): its files are deleted only once
 * a version of `key` with that MD5 is known to be in Drive. It is left alone while that version is
 * uploading; if the upload failed (perhaps only its answer was lost) Drive is asked later, and the
 * job is dropped if the version is not there (the old phrase still counts).
 *
 * `read` and `write` keep the jobs: `read` gives null when there are none and throws when they
 * can't be read, which leaves them as they are (nothing is written over what could not be read).
 * Calls to Drive hold no lock: two runs at once delete some files twice, which Drive answers with
 * "not found".
 */
class DriveCleanup(private val read: () -> ByteArray?, private val write: (ByteArray?) -> Unit) {

    data class Job(
        val id: String,
        val account: String,
        val files: List<String>,
        /** From a reset: the reset is not finished while it is left. */
        val reset: Boolean,
        /** MD5 of the `key` version whose arrival the deletion waits on. */
        val ifKey: String?,
        /**
         * The job names every file there was. False for a reset that could not ask Drive: files
         * another phone added since this one last looked are not among them.
         */
        val complete: Boolean = true,
    ) {
        /** Kept only to say that Drive was not emptied: an incomplete reset whose files are gone. */
        internal val isReminder: Boolean get() = reset && !complete && files.isEmpty()
    }

    private val lock = Any()
    private var cached: List<Job>? = null

    /** MD5s of the `key` versions on their way to Drive now ([replacing]). */
    private val uploading = HashSet<String>()

    /** Every job left, oldest first, reminders too. Throws when they can't be read. */
    fun jobs(): List<Job> = synchronized(lock) { load() }

    /**
     * Whether files are left to delete for `account` (any account: null). Throws when the jobs
     * can't be read.
     */
    fun hasJobs(account: String? = null): Boolean =
        jobs().any { it.files.isNotEmpty() && (account == null || it.account.equals(account, ignoreCase = true)) }

    /** Adds a job, unless there is nothing to delete. Throws when the jobs can't be read or kept. */
    fun add(account: String, files: Collection<String>) {
        if (files.isEmpty()) return
        synchronized(lock) {
            save(load() + Job(UUID.randomUUID().toString(), account, files.distinct(), false, null))
        }
    }

    /**
     * Adds what a reset is to delete in `account`'s Drive. `complete`: Drive was listed, so `files`
     * is all there is, and the account's earlier resets are complete too (what they could not know
     * of is among `files`); their reminders go. Otherwise the job is kept, once its files are gone,
     * as a reminder ([Job.isReminder]), even when it has none from the start. Throws when the jobs
     * can't be read or kept.
     */
    fun addReset(account: String, files: Collection<String>, complete: Boolean) {
        synchronized(lock) {
            val earlier = load()
            fun mine(job: Job) = job.reset && job.account.equals(account, ignoreCase = true)
            val kept = if (!complete) {
                earlier
            } else {
                earlier.mapNotNull { if (!mine(it) || it.complete) it else if (it.files.isEmpty()) null else it.copy(complete = true) }
            }
            val reminded = !complete && files.isEmpty() && kept.any { mine(it) && it.isReminder }
            val added = if (files.isEmpty() && (complete || reminded)) {
                emptyList()
            } else {
                listOf(Job(UUID.randomUUID().toString(), account, files.distinct(), true, null, complete))
            }
            if (kept != earlier || added.isNotEmpty()) save(kept + added)
        }
    }

    /**
     * Runs `upload`, which stores a new version of `key` whose bytes have the MD5 `ifKey`, with a
     * job that deletes `files` (what it replaces) once that version is known to be in Drive. The
     * job is kept before the upload starts and left alone while it runs; once the upload has
     * succeeded it waits on nothing. Throws, before uploading, when the job can't be kept.
     */
    fun <T> replacing(account: String, files: Collection<String>, ifKey: String, upload: () -> T): T {
        synchronized(lock) {
            if (files.isNotEmpty()) save(load() + Job(UUID.randomUUID().toString(), account, files.distinct(), false, ifKey))
            uploading += ifKey
        }
        try {
            val result = upload()
            try {
                synchronized(lock) {
                    val jobs = load()
                    if (jobs.any { it.ifKey == ifKey }) save(jobs.map { if (it.ifKey == ifKey) it.copy(ifKey = null) else it })
                }
            } catch (e: Exception) {
                // Still waiting on the version, which Drive has: deleted all the same.
            }
            return result
        } finally {
            synchronized(lock) { uploading -= ifKey }
        }
    }

    /**
     * Deletes what the jobs name, oldest first, for `only` that account (null: every account),
     * with the Drive `service` gives for an account. A job whose files are all gone is dropped;
     * one that fails keeps what is still to delete. Once every job was tried, throws a failure:
     * one that may pass (no connection) rather than an access that was taken back.
     */
    fun finish(only: String? = null, service: (String) -> DriveService) {
        var failure: Exception? = null
        for (job in jobs()) {
            if (job.files.isEmpty() || (only != null && !job.account.equals(only, ignoreCase = true))) continue
            try {
                run(job, service(job.account))
            } catch (e: Exception) {
                if (failure == null || failure is DriveException.NotAuthorized) failure = e
            }
        }
        failure?.let { throw it }
    }

    private fun run(job: Job, drive: DriveService) {
        val files = job.files
        if (job.ifKey != null) {
            // On its way: whether it arrives is known once the upload is over.
            if (synchronized(lock) { job.ifKey in uploading }) return
            if (drive.list(DriveKeyFile.fileName).none { it.md5 == job.ifKey }) {
                // The phrase change never reached Drive: what the old phrase opens still counts.
                replace(job, emptyList(), null)
                return
            }
            // It did: the old versions go, whatever comes after this new one.
            replace(job, files, null)
        }
        val left = ArrayList(files)
        try {
            while (left.isNotEmpty()) {
                try {
                    drive.delete(left[left.lastIndex])
                } catch (e: DriveException.NotFound) {
                    // Gone already.
                }
                left.removeAt(left.lastIndex)
            }
        } finally {
            if (left.size != files.size) replace(job, left, null)
        }
    }

    /** The job, with only `files` left to delete (none: dropped, unless it becomes a reminder). */
    private fun replace(job: Job, files: List<String>, ifKey: String?) = synchronized(lock) {
        val jobs = load()
        if (jobs.none { it.id == job.id }) return@synchronized
        save(
            jobs.mapNotNull {
                if (it.id != job.id) it else if (files.isEmpty() && (!it.reset || it.complete)) null else it.copy(files = files, ifKey = ifKey)
            },
        )
    }

    /**
     * The jobs, read once. A failure to read them is thrown (and they are read again next time);
     * what reads but does not parse holds nothing that could be used, and counts as none.
     */
    private fun load(): List<Job> {
        cached?.let { return it }
        val data = read()
        val jobs = if (data == null) {
            emptyList()
        } else {
            try {
                (Json.parse(data) as? List<*>)?.mapNotNull { entry ->
                    val fields = Json.Fields(Json.asObject(entry) ?: return@mapNotNull null)
                    Job(
                        fields.string("id"),
                        fields.string("account"),
                        fields.list("files").filterIsInstance<String>(),
                        fields.optionalBoolean("reset") ?: false,
                        fields.optionalString("ifKey"),
                        fields.optionalBoolean("complete") ?: true,
                    )
                } ?: emptyList()
            } catch (e: JsonException) {
                emptyList()
            }
        }
        cached = jobs
        return jobs
    }

    private fun save(jobs: List<Job>) {
        write(
            if (jobs.isEmpty()) {
                null
            } else {
                Json.encode(
                    jobs.map {
                        mapOf(
                            "id" to it.id, "account" to it.account, "files" to it.files, "reset" to it.reset,
                            "ifKey" to it.ifKey, "complete" to it.complete,
                        )
                    },
                )
            },
        )
        cached = jobs
    }
}

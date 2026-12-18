package fm.tractor.hidemine.core

import org.junit.After
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Deletions left for later (android.md 5.2, 5.15): a reset that could not reach Drive, the
 * versions of `key` a new phrase replaced, and a phrase change whose answer was lost.
 */
internal class DriveCleanupTests {
    private lateinit var root: File
    private lateinit var drive: FakeDriveService

    /** What the app keeps on disk, here in memory: a new object over it is the app started again. */
    private var kept: ByteArray? = null
    private fun cleanup() = DriveCleanup(read = { kept }, write = { kept = it })

    private val account = "someone@example.com"

    @Before
    fun setUp() {
        root = Files.createTempDirectory("hm-cleanup-").toFile()
        drive = FakeDriveService()
    }

    @After
    fun tearDown() {
        root.deleteRecursively()
    }

    @Test
    fun testAResetLeftForLaterDeletesWhatWasThereThenAndNothingPutThereSince() {
        val index = drive.put("index", "old".toByteArray())
        val blob = drive.put("blob", "old".toByteArray())
        val key = drive.put(DriveKeyFile.fileName, "old".toByteArray())

        // Reset offline: what the phone knew is kept for later, not known to be all there was.
        drive.offline = true
        cleanup().addReset(account, listOf(index.id, blob.id, key.id), complete = false)
        assertFailsWith<DriveException.Offline> { cleanup().finish { drive } }
        val job = cleanup().jobs().single()
        assertTrue(job.reset)
        assertFalse(job.complete)

        // Meanwhile another phone reset Drive too, and set up a new hideout with a new phrase.
        drive.offline = false
        drive.remove(index.id)
        drive.remove(key.id)
        val newIndex = drive.put("index", "new".toByteArray())
        val newKey = drive.put(DriveKeyFile.fileName, "new".toByteArray())

        cleanup().finish { drive }
        assertEquals(setOf(newIndex.id, newKey.id), drive.all().map { it.id }.toSet(), "Only what was there at the reset goes")
        assertFalse(cleanup().hasJobs())
        assertTrue(cleanup().jobs().single().isReminder, "Drive is still not known to be empty")
    }

    @Test
    fun testAResetThatCouldNotListDriveIsRememberedUntilOneThatCould() {
        // Offline, knowing of nothing: there is nothing to delete, and Drive is not emptied.
        cleanup().addReset(account, emptyList(), complete = false)
        cleanup().addReset(account, emptyList(), complete = false)
        val reminder = cleanup().jobs().single()
        assertTrue(reminder.isReminder)
        assertFalse(cleanup().hasJobs(), "Nothing for the upload work")
        cleanup().finish { drive }
        assertTrue(drive.calls.isEmpty())

        // Another account's Drive listed says nothing of this one.
        cleanup().addReset("other@example.com", emptyList(), complete = true)
        assertEquals(listOf(reminder), cleanup().jobs())

        // This one's, listed: what is there now is all there is.
        val file = drive.put("blob", "x".toByteArray())
        cleanup().addReset(account.uppercase(), listOf(file.id), complete = true)
        val job = cleanup().jobs().single()
        assertTrue(job.complete)
        cleanup().finish { drive }
        assertTrue(drive.all().isEmpty())
        assertNull(kept)
    }

    @Test
    fun testWhatIsDeletedIsNotDeletedAgainAfterAFailure() {
        val files = (1..4).map { drive.put("blob$it", "x".toByteArray()) }
        cleanup().addReset(account, files.map { it.id }, complete = true)
        var deletions = 0
        drive.observer = { call -> if (call.startsWith("delete") && ++deletions == 3) drive.offline = true }
        assertFailsWith<DriveException.Offline> { cleanup().finish { drive } }
        assertEquals(2, cleanup().jobs().single().files.size, "Two are left")

        drive.observer = null
        drive.offline = false
        cleanup().finish { drive }
        assertTrue(drive.all().isEmpty())
        assertEquals(4, drive.calls.count { it.startsWith("delete") })
        assertFalse(cleanup().hasJobs())
    }

    @Test
    fun testOnlyTheAccountAskedForIsCleanedUp() {
        val other = FakeDriveService()
        val mine = drive.put("blob", "x".toByteArray())
        val theirs = other.put("blob", "x".toByteArray())
        cleanup().addReset(account, listOf(mine.id), complete = true)
        cleanup().add("other@example.com", listOf(theirs.id))

        cleanup().finish(only = account.uppercase()) { if (it == account) drive else other }
        assertTrue(drive.all().isEmpty())
        assertEquals(1, other.all().size)
        assertTrue(cleanup().hasJobs("OTHER@example.com"))
        assertFalse(cleanup().hasJobs(account))
    }

    @Test
    fun testAPhraseChangeWhoseAnswerWasLostIsFinishedOnceDriveIsKnownToHaveIt() {
        val keys = DriveKeys(drive, File(root, "scratch"))
        val oldPhrase = RecoveryPhrase.recoveryKey(RecoveryPhrase.generate())
        val newPhrase = RecoveryPhrase.recoveryKey(RecoveryPhrase.generate())
        val file = DriveKeyFile(listOf(DriveKeyFile.Secret("001700000000-" + "a".repeat(32), ByteArray(32) { 1 })))
        keys.upload(file, oldPhrase)
        val old = keys.read(oldPhrase).opened

        // The new `key` is noted before it goes; Drive takes it, and the answer is lost.
        val sealed = file.sealed(newPhrase)
        drive.losesNextAnswer = true
        assertFailsWith<DriveException> {
            cleanup().replacing(account, old.map { it.id }, FakeDriveService.md5(sealed)) { keys.upload(sealed) }
        }
        assertEquals(FakeDriveService.md5(sealed), cleanup().jobs().single().ifKey, "Not known to be there")

        assertTrue(keys.read(newPhrase).opensCurrent, "The phone keeps the new phrase")
        cleanup().finish { drive }
        assertNull(keys.read(oldPhrase).file, "The old phrase opens nothing any more")
        assertEquals(1, keys.versions().size)
        assertFalse(cleanup().hasJobs())
    }

    @Test
    fun testAPhraseChangeThatNeverArrivedLeavesTheOldKey() {
        val keys = DriveKeys(drive, File(root, "scratch"))
        val oldPhrase = RecoveryPhrase.recoveryKey(RecoveryPhrase.generate())
        val newPhrase = RecoveryPhrase.recoveryKey(RecoveryPhrase.generate())
        val file = DriveKeyFile(listOf(DriveKeyFile.Secret("001700000000-" + "a".repeat(32), ByteArray(32) { 1 })))
        keys.upload(file, oldPhrase)
        val old = keys.read(oldPhrase).opened

        val sealed = file.sealed(newPhrase)
        drive.offline = true
        assertFailsWith<DriveException> {
            cleanup().replacing(account, old.map { it.id }, FakeDriveService.md5(sealed)) { keys.upload(sealed) }
        }
        drive.offline = false

        cleanup().finish { drive }
        assertTrue(keys.read(oldPhrase).opensCurrent, "The old phrase still counts")
        assertFalse(cleanup().hasJobs())
    }

    @Test
    fun testAPhraseChangeIsLeftAloneWhileItsKeyIsUploading() {
        val keys = DriveKeys(drive, File(root, "scratch"))
        val oldPhrase = RecoveryPhrase.recoveryKey(RecoveryPhrase.generate())
        val newPhrase = RecoveryPhrase.recoveryKey(RecoveryPhrase.generate())
        val file = DriveKeyFile(listOf(DriveKeyFile.Secret("001700000000-" + "a".repeat(32), ByteArray(32) { 1 })))
        keys.upload(file, oldPhrase)
        val old = keys.read(oldPhrase).opened

        val sealed = file.sealed(newPhrase)
        val jobs = cleanup()
        jobs.replacing(account, old.map { it.id }, FakeDriveService.md5(sealed)) {
            // The upload work runs meanwhile, before the new version is there.
            jobs.finish { drive }
            assertTrue(jobs.hasJobs(), "Kept while the new version is on its way")
            assertTrue(keys.read(oldPhrase).opensCurrent)
            keys.upload(sealed)
        }
        assertNull(cleanup().jobs().single().ifKey, "Waits on nothing once the upload succeeded")

        cleanup().finish { drive }
        assertNull(keys.read(oldPhrase).file, "The old phrase opens nothing any more")
        assertTrue(keys.read(newPhrase).opensCurrent)
        assertFalse(cleanup().hasJobs())
    }

    @Test
    fun testJobsThatCannotBeReadAreNotWrittenOver() {
        cleanup().addReset(account, listOf("id-a"), complete = true)
        var failing = true
        val jobs = DriveCleanup(read = { if (failing) throw java.io.IOException("The Keystore is busy") else kept }, write = { kept = it })
        assertFailsWith<java.io.IOException> { jobs.hasJobs() }
        assertFailsWith<java.io.IOException> { jobs.add(account, listOf("id-b")) }
        assertFailsWith<java.io.IOException> { jobs.finish { drive } }

        failing = false
        jobs.add(account, listOf("id-b"))
        assertEquals(listOf(listOf("id-a"), listOf("id-b")), cleanup().jobs().map { it.files }, "The earlier reset is kept")
    }
}

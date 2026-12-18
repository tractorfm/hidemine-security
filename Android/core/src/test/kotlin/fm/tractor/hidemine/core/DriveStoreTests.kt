package fm.tractor.hidemine.core

import org.junit.After
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import kotlin.random.Random
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The Drive-backed store and its sync engine against a fake Drive (android.md 3.11, 5.15
 * "Tests"): every case of 3.11, uploads in order, downloads when read, and two phones that keep
 * one hideout in step.
 */
internal class DriveStoreTests {
    private lateinit var root: File
    private lateinit var drive: FakeDriveService
    private val secret = ByteArray(32) { 9 }
    private val kdf = KDFParameters(memoryKiB = 256, iterations = 1, parallelism = 1)
    private val pattern = Combination(listOf(0, 6, 12, 13)) ?: error("pattern")

    /** A phone: its own folders, its own copy of the Drive folder, the same installation secret. */
    private inner class Phone(val name: String) {
        val folder = File(root, name)
        val local = BlobStore(File(folder, "Store"))
        var store = makeStore()

        fun makeStore() = DriveStore(File(folder, "Drive/Store"), drive, File(folder, "Drive/Sync"))

        val environment: VaultEnvironment
            get() = VaultEnvironment(local = local, cloud = store, installSecrets = listOf(secret), kdf = kdf, deviceID = name)

        fun open(combination: Combination = pattern): Vault =
            Vault.open(combination = combination, environment = environment, newVaultLocation = StorageLocation.CLOUD)

        /** Uploads what is queued, then learns what changed in Drive. */
        fun sync() {
            store.push()
            store.pull()
        }

        /** The app stopped and started again: a new store object over the same folders. */
        fun restart() {
            store.close()
            store = makeStore()
        }
    }

    @Before
    fun setUp() {
        root = Files.createTempDirectory("hm-drive-").toFile()
        BlobStore.temporaryDirectory = File(root, "blobs")
        drive = FakeDriveService()
    }

    @After
    fun tearDown() {
        root.deleteRecursively()
    }

    private fun phone(name: String): Phone = Phone(name).also { it.store.pull() }

    private fun Vault.names(): Set<String> = allEntries().filter { !it.isFolder }.map { it.name }.toSet()

    private fun Vault.text(name: String): String {
        val entry = allEntries().firstOrNull { it.name == name } ?: fail("No $name")
        return String(contents(entry.id).data)
    }

    /** The names in Drive that hold more than one file. */
    private fun versionedNames(): Map<String, Int> =
        drive.all().groupBy { it.name }.filterValues { it.size > 1 }.mapValues { it.value.size }

    // MARK: - The store itself

    @Test
    fun testWhatIsWrittenIsUploadedOnceAndReadBackElsewhere() {
        val a = phone("a")
        assertTrue(a.store.create("one".toByteArray(), "00000000000000000000000000000001"))
        assertFalse(a.store.create("two".toByteArray(), "00000000000000000000000000000001"), "Only where nothing is")
        assertEquals(1, a.store.pendingCount)
        a.store.push()
        assertEquals(0, a.store.pendingCount)
        assertEquals(1, drive.named("00000000000000000000000000000001").size)

        val b = phone("b")
        assertTrue(b.store.exists("00000000000000000000000000000001"))
        assertFalse(b.store.url("00000000000000000000000000000001").exists(), "Not downloaded before it is read")
        assertEquals("one", String(b.store.read("00000000000000000000000000000001")))
        assertFalse(b.store.create("three".toByteArray(), "00000000000000000000000000000001"), "Something is there already")
    }

    @Test
    fun testASaveReplacesTheFileItWasMadeFromAndOnlyThatOne() {
        val a = phone("a")
        val id = "00000000000000000000000000000002"
        assertTrue(a.store.create("v1".toByteArray(), id))
        a.store.push()
        assertFalse(a.store.replace("v2".toByteArray(), id, Hash.sha256("other".toByteArray())), "Not what is there")
        assertTrue(a.store.replace("v2".toByteArray(), id, Hash.sha256("v1".toByteArray())))
        a.store.push()
        val files = drive.named(id)
        assertEquals(1, files.size, "The file it was made from is deleted")
        assertEquals("v2", String(assertNotNull(drive.data(files[0].id))))

        // Saved again before the last save went: one upload, which replaces the first.
        assertTrue(a.store.replace("v3".toByteArray(), id, Hash.sha256("v2".toByteArray())))
        assertTrue(a.store.replace("v4".toByteArray(), id, Hash.sha256("v3".toByteArray())))
        val before = drive.calls.size
        a.store.push()
        assertEquals(listOf("upload $id", "delete $id"), drive.calls.drop(before))
        assertEquals("v4", String(assertNotNull(drive.data(drive.named(id).single().id))))
    }

    @Test
    fun testASaveThatCannotBeStagedLeavesTheQueuedOneAndTheCopyAsTheyWere() {
        val a = phone("a")
        val id = "0000000000000000000000000000000a"
        assertTrue(a.store.create("v1".toByteArray(), id))
        a.store.push()
        assertTrue(a.store.replace("v2".toByteArray(), id, Hash.sha256("v1".toByteArray())))
        assertEquals(1, a.store.pendingCount)

        // The outbox refuses the next snapshot (a full disk): every kind of save fails as a whole.
        val outbox = File(a.folder, "Drive/Sync/outbox")
        assertTrue(outbox.setWritable(false))
        try {
            assertFailsWith<Exception> { a.store.replace("v3".toByteArray(), id, Hash.sha256("v2".toByteArray())) }
            assertFailsWith<Exception> { a.store.write("v3".toByteArray(), id) }
            val temporary = File(root, "v3").apply { writeBytes("v3".toByteArray()) }
            assertFailsWith<Exception> { a.store.commit(temporary, id) }
            assertTrue(temporary.exists(), "Not moved in")
            assertFailsWith<Exception> { a.store.create("new".toByteArray(), "0000000000000000000000000000000b") }
            assertFalse(a.store.url("0000000000000000000000000000000b").exists())
        } finally {
            outbox.setWritable(true)
        }
        assertEquals("v2", String(a.store.read(id)), "The copy is the one queued")
        assertEquals(1, a.store.pendingCount)

        a.restart()
        assertEquals(1, a.store.pendingCount, "The queued save outlives the failure and a restart")
        a.store.push()
        assertEquals("v2", String(assertNotNull(drive.data(drive.named(id).single().id))))
    }

    @Test
    fun testASaveThatCannotBeRecordedLeavesTheQueuedOneAndTheCopyAsTheyWere() {
        val a = phone("a")
        val id = "0000000000000000000000000000000c"
        assertTrue(a.store.create("v1".toByteArray(), id))
        a.store.push()
        assertTrue(a.store.replace("v2".toByteArray(), id, Hash.sha256("v1".toByteArray())))
        // Started again: no journal is open, so the next record has to make one.
        a.restart()

        // Staging works, but neither the journal nor a snapshot can be written (a full disk).
        val sync = File(a.folder, "Drive/Sync")
        val journal = File(sync, "journal")
        assertTrue(sync.setWritable(false))
        if (journal.exists()) assertTrue(journal.setWritable(false))
        try {
            assertFailsWith<Exception> { a.store.replace("v3".toByteArray(), id, Hash.sha256("v2".toByteArray())) }
            assertFailsWith<Exception> { a.store.write("v3".toByteArray(), id) }
            val temporary = File(root, "v3").apply { writeBytes("v3".toByteArray()) }
            assertFailsWith<Exception> { a.store.commit(temporary, id) }
            assertTrue(temporary.exists(), "Not moved in")
            assertFailsWith<Exception> { a.store.create("new".toByteArray(), "0000000000000000000000000000000d") }
            assertFalse(a.store.url("0000000000000000000000000000000d").exists())
        } finally {
            sync.setWritable(true)
            journal.setWritable(true)
        }
        assertEquals("v2", String(a.store.read(id)), "The copy is the one queued")
        assertEquals(1, a.store.pendingCount)

        a.restart()
        assertEquals(1, a.store.pendingCount, "The queued save outlives the failure and a restart")
        a.store.push()
        assertEquals("v2", String(assertNotNull(drive.data(drive.named(id).single().id))))
        assertEquals("v2", String(a.store.read(id)))
    }

    @Test
    fun testASaveWhoseCopyCannotTakeItsPlaceIsTakenBack() {
        val a = phone("a")
        val id = "0000000000000000000000000000000e"
        assertTrue(a.store.create("v1".toByteArray(), id))
        a.store.push()
        assertTrue(a.store.replace("v2".toByteArray(), id, Hash.sha256("v1".toByteArray())))

        val folder = File(a.folder, "Drive/Store")
        assertTrue(folder.setWritable(false))
        try {
            assertFailsWith<Exception> { a.store.replace("v3".toByteArray(), id, Hash.sha256("v2".toByteArray())) }
            assertFailsWith<Exception> { a.store.create("new".toByteArray(), "0000000000000000000000000000000f") }
        } finally {
            folder.setWritable(true)
        }
        assertEquals("v2", String(a.store.read(id)))
        assertEquals(1, a.store.pendingCount, "Only the save before, which the failed one would have taken over")

        a.restart()
        assertEquals(1, a.store.pendingCount)
        a.store.push()
        assertEquals(listOf(id), drive.all().map { it.name }, "Nothing of the saves that failed")
        assertEquals("v2", String(assertNotNull(drive.data(drive.named(id).single().id))))
    }

    @Test
    fun testASaveRecordedJustBeforeTheAppStoppedIsFinishedAtTheNextStart() {
        val a = phone("a")
        val id = "00000000000000000000000000000010"
        assertTrue(a.store.create("v1".toByteArray(), id))
        a.store.push()
        assertTrue(a.store.replace("v2".toByteArray(), id, Hash.sha256("v1".toByteArray())))
        a.store.close()

        // The app stopped after the save was recorded and before its copy took its place: the
        // copy is still the one before.
        val copy = a.store.url(id)
        assertTrue(copy.delete())
        copy.writeBytes("v1".toByteArray())

        a.store = a.makeStore()
        assertEquals("v2", String(a.store.read(id)), "The copy is what was saved")
        assertEquals(1, a.store.pendingCount)
        a.sync()
        assertEquals("v2", String(assertNotNull(drive.data(drive.named(id).single().id))))
        assertEquals("v2", String(a.store.read(id)))
        assertEquals(0, a.store.pendingCount)
    }

    @Test
    fun testACreateRecordedJustBeforeTheAppStoppedIsFinishedAtTheNextStart() {
        val a = phone("a")
        val id = "00000000000000000000000000000011"
        assertTrue(a.store.create("first".toByteArray(), id))
        a.store.close()

        // The app stopped after the create was recorded and before its copy took its place.
        assertTrue(a.store.url(id).delete())

        a.store = a.makeStore()
        assertFalse(a.store.isAbsent(id))
        assertEquals("first", String(a.store.read(id)), "Readable before it is uploaded")
        assertFalse(a.store.create("second".toByteArray(), id), "Taken already")
        a.sync()
        assertEquals("first", String(assertNotNull(drive.data(drive.named(id).single().id))))
        assertEquals(0, a.store.pendingCount)
    }

    @Test
    fun testRemovingWhatWasReadLeavesAVersionAnotherPhoneStored() {
        val a = phone("a")
        val id = "00000000000000000000000000000003"
        assertTrue(a.store.create("mine".toByteArray(), id))
        a.store.push()
        val theirs = drive.put(id, "theirs".toByteArray())
        a.store.pull()
        assertEquals("theirs", String(a.store.read(id)), "The later version counts")
        assertEquals(1, a.store.conflicts(id).size)

        // What counts here is theirs now; removing it leaves mine, the other version.
        assertFalse(a.store.remove(id, Hash.sha256("theirs".toByteArray())), "Not gone: another version is there")
        a.store.push()
        assertNull(drive.data(theirs.id))
        assertEquals(1, drive.named(id).size)
        assertEquals("mine", String(a.store.read(id)))
    }

    @Test
    fun testAnUploadWhoseAnswerWasLostIsDeletedWhenItsBlobIsRemovedOrSavedOver() {
        val a = phone("a")
        val removed = "00000000000000000000000000000012"
        val saved = "00000000000000000000000000000013"
        assertTrue(a.store.create("gone".toByteArray(), removed))
        drive.losesNextAnswer = true
        assertFailsWith<DriveException.Offline> { a.store.push() }
        assertEquals(1, drive.named(removed).size, "It arrived; the phone doesn't know its ID")

        assertTrue(a.store.remove(removed))
        assertTrue(a.store.create("v1".toByteArray(), saved))
        drive.losesNextAnswer = true
        assertFailsWith<DriveException.Offline> { a.store.push() }
        assertTrue(a.store.replace("v2".toByteArray(), saved, Hash.sha256("v1".toByteArray())))
        a.restart()
        a.sync()

        assertTrue(drive.named(removed).isEmpty(), "What arrived is found and deleted")
        assertEquals("v2", String(assertNotNull(drive.data(drive.named(saved).single().id))), "Only the save that counts")
        assertEquals(0, a.store.pendingCount)
    }

    @Test
    fun testAHideoutStaysInDriveWhileASaveOverAnIndexWhoseAnswerWasLostIsPending() {
        val a = phone("a")
        val vault = a.open()
        vault.claim(VaultKind.PRIMARY)
        val index = assertNotNull(a.store.root.list()).single()
        vault.importData("first".toByteArray(), name = "a.txt", parentID = null)

        // The new hideout's first index reaches Drive, and the answer is lost.
        drive.observer = { call -> if (call == "upload $index") drive.losesNextAnswer = true }
        assertFailsWith<DriveException.Offline> { a.store.push() }
        drive.observer = null
        assertEquals(setOf("a.txt"), phone("b").open().names())

        // A file added meanwhile: Drive takes its blob but not the new index, for now.
        vault.importData("second".toByteArray(), name = "b.txt", parentID = null)
        drive.refusedNames = setOf(index)
        assertFailsWith<DriveException.Offline> { a.store.push() }
        assertEquals(setOf("a.txt"), phone("c").open().names(), "The index in Drive stays until the new one is there")

        drive.refusedNames = emptySet()
        a.sync()
        assertEquals(1, drive.named(index).size)
        assertEquals(setOf("a.txt", "b.txt"), phone("d").open().names())
        assertEquals(0, a.store.pendingCount)
    }

    @Test
    fun testARemovalThatCannotBeRecordedIsNotDone() {
        val a = phone("a")
        val id = "00000000000000000000000000000014"
        val other = "00000000000000000000000000000015"
        assertTrue(a.store.create("kept".toByteArray(), id))
        assertTrue(a.store.create("also".toByteArray(), other))
        a.store.push()
        // Started again: no journal is open, so the next record has to make one.
        a.restart()

        // Neither the journal nor a snapshot can be written (a full disk).
        val sync = File(a.folder, "Drive/Sync")
        val journal = File(sync, "journal")
        assertTrue(sync.setWritable(false))
        if (journal.exists()) assertTrue(journal.setWritable(false))
        try {
            assertFalse(a.store.remove(id))
            assertFalse(a.store.remove(other, Hash.sha256("also".toByteArray())))
            assertFalse(a.store.removeAll())
        } finally {
            sync.setWritable(true)
            journal.setWritable(true)
        }
        assertEquals("kept", String(a.store.read(id)), "The copy is still here")
        assertEquals(0, a.store.pendingCount)

        a.restart()
        a.sync()
        assertEquals(2, drive.all().size, "Nothing was deleted")
        assertTrue(a.store.remove(id), "Done once it can be recorded")
        a.restart()
        a.sync()
        assertEquals(listOf(other), drive.all().map { it.name })
    }

    @Test
    fun testDeletingABlobDeletesEveryFileUnderItsName() {
        val a = phone("a")
        val vault = a.open()
        vault.claim(VaultKind.PRIMARY)
        val entry = vault.importData("hello".toByteArray(), name = "a.txt", parentID = null)
        a.sync()
        val blob = assertNotNull(entry.blobID)
        // The same blob stored twice (an upload tried again by another phone).
        drive.put(blob, assertNotNull(drive.data(drive.named(blob).single().id)))
        a.store.pull()
        assertEquals(2, a.store.remoteFiles(blob).size)

        vault.delete(listOf(entry.id))
        a.sync()
        assertTrue(drive.named(blob).isEmpty(), "Every file under the name is gone")
        assertFalse(a.store.exists(blob))
    }

    // MARK: - Order

    @Test
    fun testUploadsGoInTheOrderTheyWereWrittenAndAnIndexComesAfterItsBlobs() {
        val a = phone("a")
        val vault = a.open()
        vault.claim(VaultKind.PRIMARY)
        a.sync()
        val index = drive.all().single().name
        drive.calls.clear()

        val first = vault.importData("first".toByteArray(), name = "a.txt", parentID = null)
        val second = vault.importData("second".toByteArray(), name = "b.txt", parentID = null)
        a.store.push()
        val uploads = drive.calls.filter { it.startsWith("upload") }
        val lastIndex = uploads.lastIndexOf("upload $index")
        assertTrue(lastIndex >= 0)
        for (blob in first.blobIDs + second.blobIDs) {
            val at = uploads.indexOf("upload $blob")
            assertTrue(at in 0 until lastIndex, "$blob goes before the index that lists it")
        }
        assertEquals(1, drive.named(index).size)

        // Deleting: the index that no longer lists the blob goes first, the blob after it.
        drive.calls.clear()
        vault.delete(listOf(first.id))
        a.store.push()
        val upload = drive.calls.indexOf("upload $index")
        val deletion = drive.calls.indexOf("delete ${first.blobID}")
        assertTrue(upload >= 0 && deletion > upload, "Blob deleted after the index: ${drive.calls}")

        // A save after a deletion is not moved ahead of it.
        drive.calls.clear()
        vault.rename(second.id, to = "c.txt")
        vault.delete(listOf(second.id))
        vault.importData("third".toByteArray(), name = "d.txt", parentID = null)
        a.store.push()
        val indexUploads = drive.calls.withIndex().filter { it.value == "upload $index" }.map { it.index }
        val blobDeletion = drive.calls.indexOf("delete ${second.blobID}")
        assertTrue(indexUploads.any { it < blobDeletion }, "An index without the blob went before it was deleted: ${drive.calls}")
        assertEquals(1, drive.named(index).size)
    }

    @Test
    fun testAnUploadWhoseAnswerWasLostIsNotStoredTwice() {
        val a = phone("a")
        val id = "00000000000000000000000000000004"
        assertTrue(a.store.create("data".toByteArray(), id))
        drive.losesNextAnswer = true
        try {
            a.store.push()
            fail("The lost answer is an error")
        } catch (e: DriveException.Offline) {
            // Tried again below.
        }
        a.store.push()
        assertEquals(1, drive.named(id).size)
        assertEquals(0, a.store.pendingCount)
    }

    @Test
    fun testWhatIsQueuedOutlivesTheApp() {
        val a = phone("a")
        val vault = a.open()
        vault.claim(VaultKind.PRIMARY)
        vault.importData("kept".toByteArray(), name = "a.txt", parentID = null)
        val pending = a.store.pendingCount
        assertTrue(pending > 0)
        a.restart()
        assertEquals(pending, a.store.pendingCount)
        // A blob written just before the app was stopped, before anything was recorded of it.
        File(a.store.root, "0000000000000000000000000000000f").writeBytes("unrecorded".toByteArray())
        a.restart()
        a.store.push()
        assertEquals(1, drive.named("0000000000000000000000000000000f").size)

        val b = phone("b")
        assertEquals(setOf("a.txt"), b.open().names())
        assertEquals("kept", b.open().text("a.txt"))
    }

    // MARK: - Downloads

    @Test
    fun testABlobThatIsNotOnThePhoneYetIsDownloadedWhenRead() {
        val a = phone("a")
        val vault = a.open()
        vault.claim(VaultKind.PRIMARY)
        val entry = vault.importData("from a".toByteArray(), name = "a.txt", parentID = null)
        a.sync()

        val b = phone("b")
        val blob = assertNotNull(entry.blobID)
        assertFalse(b.store.url(blob).exists())
        val opened = b.open()
        assertEquals(StorageLocation.CLOUD, opened.location)
        assertEquals("from a", opened.text("a.txt"))
        assertTrue(b.store.url(blob).exists(), "Downloaded when read")

        // Without a connection, what is not here cannot be read, and says so.
        val later = vault.importData("later".toByteArray(), name = "b.txt", parentID = null)
        a.sync()
        b.store.pull()
        opened.refresh()
        drive.offline = true
        try {
            opened.contents(later.id)
            fail("Nothing to read without a connection")
        } catch (e: StoreException.DownloadTimedOut) {
            // As iCloud does when a download does not come.
        }
        drive.offline = false
        assertEquals("later", opened.text("b.txt"))
    }

    // MARK: - Versions (3.11)

    @Test
    fun testTwoSavesAtOnceLeaveTwoVersionsThatAreFoldedIntoOne() {
        val a = phone("a")
        val vaultA = a.open()
        vaultA.claim(VaultKind.PRIMARY)
        vaultA.importData("a".toByteArray(), name = "a.txt", parentID = null)
        a.sync()
        val b = phone("b")
        val vaultB = b.open()
        assertEquals(setOf("a.txt"), vaultB.names())
        val index = drive.all().first { vaultA.allEntries().none { e -> it.name in e.blobIDs } }.name

        // Both save at the same moment, from the same index.
        vaultA.importData("x".toByteArray(), name = "x.txt", parentID = null)
        vaultB.importData("y".toByteArray(), name = "y.txt", parentID = null)
        a.store.push()
        b.store.push()
        assertEquals(2, drive.named(index).size, "Nothing is lost: two versions")

        // The phone whose version does not count folds the other in.
        a.store.pull()
        assertEquals(1, a.store.conflicts(index).size)
        vaultA.refresh()
        assertEquals(setOf("a.txt", "x.txt", "y.txt"), vaultA.names())
        a.store.push()
        assertEquals(1, drive.named(index).size, "Folded and settled")

        b.store.pull()
        vaultB.refresh()
        assertEquals(setOf("a.txt", "x.txt", "y.txt"), vaultB.names())
        assertEquals("y", vaultA.text("y.txt"))
        assertEquals("x", vaultB.text("x.txt"))
        assertTrue(versionedNames().isEmpty())
    }

    @Test
    fun testTwoHideoutsMadeAtOnceUnderOnePatternBecomeOne() {
        val a = phone("a")
        val b = phone("b")
        val vaultA = a.open()
        val vaultB = b.open()
        assertFalse(vaultA.isPersisted)
        assertFalse(vaultB.isPersisted)
        vaultA.importData("from a".toByteArray(), name = "a.txt", parentID = null)
        vaultB.importData("from b".toByteArray(), name = "b.txt", parentID = null)
        a.store.push()
        b.store.push()
        assertEquals(1, versionedNames().size, "Two indexes under the one name")

        a.store.pull()
        vaultA.refresh()
        assertEquals(setOf("a.txt", "b.txt"), vaultA.names())
        a.store.push()
        b.store.pull()
        vaultB.refresh()
        assertEquals(setOf("a.txt", "b.txt"), vaultB.names())
        assertTrue(versionedNames().isEmpty())

        // A third phone opens the one hideout.
        val c = phone("c")
        val vaultC = c.open()
        assertEquals(setOf("a.txt", "b.txt"), vaultC.names())
        assertEquals("from b", vaultC.text("b.txt"))
    }

    @Test
    fun testAVersionThatCannotBeReadIsLeftForLater() {
        val a = phone("a")
        val b = phone("b")
        val vaultA = a.open()
        vaultA.claim(VaultKind.PRIMARY)
        a.sync()
        val vaultB = b.open()
        vaultA.importData("x".toByteArray(), name = "x.txt", parentID = null)
        vaultB.importData("y".toByteArray(), name = "y.txt", parentID = null)
        a.store.push()
        b.store.push()
        val index = versionedNames().keys.single()
        val (older, newer) = drive.named(index)

        // A third phone that has neither: the version that does not count cannot be downloaded.
        val c = phone("c")
        drive.unreadable = setOf(older.id)
        val vaultC = c.open()
        assertEquals(setOf("y.txt"), vaultC.names(), "What counts opens")
        c.store.push()
        assertEquals(2, drive.named(index).size, "The version is left where it is")

        drive.unreadable = emptySet()
        c.store.pull()
        vaultC.refresh()
        assertEquals(setOf("x.txt", "y.txt"), vaultC.names())
        c.store.push()
        assertEquals(1, drive.named(index).size)
        assertNull(drive.data(newer.id))

        // One that is damaged past reading is not folded, and not deleted either.
        val damaged = drive.put(index, ByteArray(200) { 7 }, createdTime = 1)
        c.store.pull()
        vaultC.refresh()
        c.store.push()
        assertEquals(setOf("x.txt", "y.txt"), vaultC.names())
        assertNotNull(drive.data(damaged.id), "Left alone")
    }

    @Test
    fun testTwoKeyFilesUnderOnePhraseAreFoldedAndUnderTwoTheOneThatCountsWins() {
        val keys = DriveKeys(drive, File(root, "scratch"))
        val phrase1 = RecoveryPhrase.recoveryKey(RecoveryPhrase.generate())
        val phrase2 = RecoveryPhrase.recoveryKey(RecoveryPhrase.generate())
        val secretA = DriveKeyFile.Secret("001700000000-" + "a".repeat(32), ByteArray(32) { 1 })
        val secretB = DriveKeyFile.Secret("001700000001-" + "b".repeat(32), ByteArray(32) { 2 })
        assertTrue(keys.read(phrase1).isEmpty)

        // Two phones store `key` at the same moment, under the same phrase.
        keys.store(DriveKeyFile(listOf(secretA)), phrase1, replacing = emptyList())
        keys.store(DriveKeyFile(listOf(secretB), pressure = DriveKeyFile.Pressure(byteArrayOf(1, 2, 3, 4), Timestamp(10.0))), phrase1, replacing = emptyList())
        val reading = keys.read(phrase1)
        assertEquals(2, reading.versions.size)
        assertEquals(2, reading.opened.size)
        val merged = assertNotNull(reading.file)
        assertEquals(listOf(secretA.account, secretB.account), merged.secrets.map { it.account })
        assertNotNull(merged.pressure)
        keys.store(merged, phrase1, replacing = reading.opened)
        assertEquals(1, keys.versions().size)

        // A wrong phrase opens nothing.
        val wrong = keys.read(RecoveryPhrase.recoveryKey(RecoveryPhrase.generate()))
        assertNull(wrong.file)
        assertFalse(wrong.isEmpty)

        // Another phone set Drive up at the same moment with a phrase of its own, a little later.
        keys.store(DriveKeyFile(listOf(secretB)), phrase2, replacing = emptyList())
        val first = keys.read(phrase1)
        assertFalse(first.opensCurrent, "The other phrase's key counts")
        assertNotNull(first.file)
        val second = keys.read(phrase2)
        assertTrue(second.opensCurrent)
        // That phone asks for the other phrase, and adds its own secrets.
        val joined = assertNotNull(second.file).merged(assertNotNull(first.file))
        keys.store(joined, phrase2, replacing = second.opened + first.opened)
        val final = keys.read(phrase2)
        assertEquals(1, final.versions.size)
        assertEquals(2, assertNotNull(final.file).secrets.size)
        assertNull(keys.read(phrase1).file)
    }

    // MARK: - Two phones

    @Test
    fun testTwoPhonesKeepOneHideoutInStep() {
        var versionsSeen = 0
        for (seed in 1..30) {
            drive = FakeDriveService()
            versionsSeen += twoPhones(seed, File(root, "seed$seed"))
        }
        assertTrue(versionsSeen > 0, "Versions stored at the same time came up")
    }

    /**
     * Two phones edit, upload, learn of changes and open again in a random order, then keep in step
     * until nothing changes. Returns how many times Drive held two versions of the index.
     */
    private fun twoPhones(seed: Int, folder: File): Int {
        folder.mkdirs()
        val a = Phone("seed$seed/a").also { it.store.pull() }
        val first = a.open()
        first.claim(VaultKind.PRIMARY)
        // Never deleted: a hideout emptied at the very moment another phone saves to it is a limit
        // of the vault itself (README, "Limits worth knowing"), the same with iCloud.
        val keep = first.importData("kept".toByteArray(), name = "keep.txt", parentID = null)
        a.sync()
        val b = Phone("seed$seed/b").also { it.store.pull() }
        val phones = listOf(a, b)
        val vaults = mutableListOf(first, b.open())
        val random = Random(seed)
        var counter = 0
        var versionsSeen = 0
        repeat(120) {
            val which = random.nextInt(2)
            val phone = phones[which]
            val vault = vaults[which]
            runCatching {
                when (random.nextInt(9)) {
                    0, 1 -> vault.importData("file ${counter}".toByteArray(), name = "f${counter++}.txt", parentID = null)
                    2 -> vault.allEntries().filter { !it.isFolder && it.id != keep.id }.randomOrNull(random)?.let { vault.delete(listOf(it.id)) }
                    3 -> vault.allEntries().filter { !it.isFolder && it.id != keep.id }.randomOrNull(random)?.let { vault.rename(it.id, to = "r${counter++}.txt") }
                    4, 5 -> phone.store.push()
                    6, 7 -> {
                        phone.store.pull()
                        vault.refresh()
                    }
                    else -> {
                        phone.store.pull()
                        vaults[which] = phone.open()
                    }
                }
            }
            if (versionedNames().isNotEmpty()) versionsSeen++
        }
        // Then both keep in step until nothing changes.
        repeat(6) {
            for ((i, phone) in phones.withIndex()) {
                phone.store.push()
                phone.store.pull()
                vaults[i].refresh()
                phone.store.push()
            }
        }
        val names = vaults.map { v -> v.allEntries().map { it.id to it.name }.toSet() }
        assertEquals(names[0], names[1], "Seed $seed: both phones show the same hideout")
        assertTrue(versionedNames().isEmpty(), "Seed $seed: one version of every index: ${versionedNames()}")
        val listed = HashSet<String>()
        for (entry in vaults[0].allEntries().filter { !it.isFolder }) {
            listed.addAll(entry.blobIDs)
            for (blob in entry.blobIDs) assertTrue(drive.named(blob).isNotEmpty(), "Seed $seed: ${entry.name}'s data is in Drive")
            assertEquals(String(vaults[1].contents(entry.id).data), String(vaults[0].contents(entry.id).data))
        }
        val unlisted = drive.all().map { it.name }.toSet() - listed
        assertEquals(1, unlisted.size, "Seed $seed: nothing in Drive but the index and what it lists: $unlisted")
        assertEquals(0, a.store.pendingCount)
        assertEquals(0, b.store.pendingCount)

        // A third phone sees the same.
        val c = Phone("seed$seed/c").also { it.store.pull() }
        assertEquals(names[0], c.open().allEntries().map { it.id to it.name }.toSet(), "Seed $seed")
        return versionsSeen
    }

    @Test
    fun testAHideoutMovesToDriveAndBack() {
        val a = phone("a")
        val vault = Vault.open(pattern, a.environment, newVaultLocation = StorageLocation.LOCAL)
        vault.claim(VaultKind.PRIMARY)
        vault.importData("moved".toByteArray(), name = "a.txt", parentID = null)
        assertEquals(StorageLocation.LOCAL, vault.location)
        vault.relocate(StorageLocation.CLOUD)
        assertEquals(StorageLocation.CLOUD, vault.location)
        assertEquals(0, a.local.blobCount)
        a.sync()

        val b = phone("b")
        val there = b.open()
        assertEquals("moved", there.text("a.txt"))
        b.store.close()

        // Back to the device: what is not downloaded yet comes down first.
        a.restart()
        a.store.root.listFiles()?.filter { !it.name.startsWith(".") }?.forEach { blob ->
            // Not on the phone any more, as on a phone that just signed in.
            if (blob.length() > 0 && vault.allEntries().any { blob.name in it.blobIDs }) blob.delete()
        }
        a.restart()
        val reopened = a.open()
        reopened.relocate(StorageLocation.LOCAL)
        assertEquals(StorageLocation.LOCAL, reopened.location)
        assertEquals("moved", reopened.text("a.txt"))
        a.sync()
        assertTrue(drive.all().isEmpty(), "Nothing left in Drive: ${drive.all()}")
    }
}

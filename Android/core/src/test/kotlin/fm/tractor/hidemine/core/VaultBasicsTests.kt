package fm.tractor.hidemine.core

import org.junit.Test
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Port of the first part of `VaultTests` (HideMineCoreTests.swift): opening, adding, the
 * transfer, organising, the whole-vault operations, and a save that fails.
 */
internal class VaultBasicsTests : VaultTestCase() {
    @Test
    fun testUnknownCombinationOpensAnEmptyVaultWithoutTouchingDisk() {
        val vault = open(P(0, 1, 6))
        assertFalse(vault.isPersisted)
        assertTrue(vault.isEmpty)
        assertEquals(VaultKind.REGULAR, vault.kind)
        assertEquals(0, environment.local.blobCount)
        assertThrowsError { open(P(0, 1, 2)) }
    }

    @Test
    fun testImportPersistsAndReopens() {
        val content = SecureRandom.data(BlobCipher.chunkSize + 4242)
        val source = writeSource(content)
        val vault = open(P(0, 1, 6))
        val entry = vault.importFile(
            at = source, name = "photo.jpg", parentID = null,
            metadata = ImportMetadata(thumbnail = "thumb".utf8, pixelWidth = 10, pixelHeight = 20),
        )
        assertTrue(vault.isPersisted)
        assertEquals(content.size.toLong(), entry.size)
        assertEquals(FileCategory.IMAGE, entry.category)
        // Index + content + thumbnail.
        assertEquals(3, environment.local.blobCount)

        val reopened = open(P(0, 1, 6))
        assertTrue(reopened.isPersisted)
        val entries = reopened.entries(null)
        assertEquals(listOf("photo.jpg"), entries.map { it.name })
        assertBytes(content, reopened.data(entry.id))
        assertBytes("thumb".utf8, reopened.thumbnailData(entry.id))
        reopened.reader(entry.id).use { assertBytes(content.copyOfRange(10, 15), it.read(offset = 10, length = 5)) }

        // A different combination sees nothing of it.
        val other = open(P(0, 1, 7))
        assertTrue(other.isEmpty)
        assertFalse(other.isPersisted)
    }

    @Test
    fun testImportSaysWhatWasReadFromTheFile() {
        val content = SecureRandom.data(BlobCipher.chunkSize + 77)
        val source = writeSource(content)
        val vault = open(P(0, 1, 6))
        val imported = vault.importFileWithFingerprint(at = source, name = "a.bin", parentID = null)
        assertEquals(FileFingerprint(size = content.size.toLong(), sha256 = Hash.sha256(content)), imported.source)
        assertEquals(imported.source, FileFingerprint(ofFileAt = source))
        assertBytes(content, vault.data(imported.entry.id))
    }

    /**
     * An original is deleted only while it still holds what was copied from it: an edit made
     * after the copy exists nowhere else.
     *
     * Swift's `OriginalFile.remove(_:ifStill:)` is platform code (it coordinates with
     * `NSFileCoordinator`); the Kotlin core has its rule, `OriginalFile.check`. The deletion here
     * is what a platform does with that answer.
     */
    @Test
    fun testOriginalIsRemovedOnlyWhileItHoldsWhatWasCopied() {
        fun remove(file: File, ifStill: FileFingerprint): OriginalFile.Removal {
            val size = if (file.isFile) file.length() else null
            OriginalFile.check(ifStill, size) { attempt { FileFingerprint(ofFileAt = file) } }?.let { return it }
            return if (file.delete()) OriginalFile.Removal.REMOVED else OriginalFile.Removal.FAILED
        }
        val content = "the version that was copied".utf8
        val vault = open(P(0, 1, 6))

        // Untouched since the copy: it goes.
        val untouched = writeSource(content, name = "untouched.txt")
        val first = vault.importFileWithFingerprint(at = untouched, name = "untouched.txt", parentID = null)
        assertEquals(OriginalFile.Removal.REMOVED, remove(untouched, first.source))
        assertFalse(untouched.exists())

        // Replaced after the copy by something just as long: it stays, with the new bytes.
        val replaced = writeSource(content, name = "replaced.txt")
        val second = vault.importFileWithFingerprint(at = replaced, name = "replaced.txt", parentID = null)
        val edit = "the version nobody copied!!".utf8
        assertEquals(content.size, edit.size)
        replaced.writeBytes(edit)
        assertEquals(OriginalFile.Removal.CHANGED, remove(replaced, second.source))
        assertBytes(edit, replaced.readBytes())
        assertBytes(content, vault.data(second.entry.id))

        // Added to after the copy: it stays.
        val longer = writeSource(content, name = "longer.txt")
        val third = vault.importFileWithFingerprint(at = longer, name = "longer.txt", parentID = null)
        longer.writeBytes(content + "!".utf8)
        assertEquals(OriginalFile.Removal.CHANGED, remove(longer, third.source))
        assertBytes(content + "!".utf8, longer.readBytes())

        // Gone already: there is nothing to delete, and it is not reported as removed.
        val gone = File(root, "gone.txt")
        assertEquals(OriginalFile.Removal.FAILED, remove(gone, first.source))
    }

    // testOriginalWithAResourceForkIsKept is not ported: resource forks are a macOS file system
    // feature (an extended attribute); Android files have none.

    // Transfer

    @Test
    fun testTransferMovesAVaultToAnotherDevice() {
        val vault = open(P(0, 1, 6))
        vault.name = "Travel"
        val folder = vault.createFolder(name = "Scans", parentID = null)
        val inner = vault.createFolder(name = "2026", parentID = folder.id)
        val big = SecureRandom.data(BlobCipher.chunkSize * 2 + 4321)
        val small = "a note".utf8
        val photo = vault.importFile(
            at = writeSource(big, name = "big.bin"), name = "Passport.jpg", parentID = inner.id,
            metadata = ImportMetadata(createdAt = date(1_000_000.0), thumbnail = "thumb".utf8, pixelWidth = 40, pixelHeight = 30),
        )
        vault.importData(small, name = "Note.txt", parentID = null)

        // The receiving device shows its code; the sending device writes the file for it.
        val invitation = Transfer.Invitation()
        assertNotNull(Transfer.publicKey(fromCode = invitation.code))
        val file = File(root, "Travel.hidemine")
        val reported = ArrayList<Double>()
        Transfer.export(vault, combination = P(0, 1, 6), forCode = invitation.code, to = file, parameters = environment.kdf) {
            reported.add(it)
        }
        assertEquals(1.0, reported.last())
        assertTrue(Transfer.isTransfer(file))
        // Nothing of the contents is readable in the file.
        val raw = file.readBytes()
        assertFalse(raw.contains(small))
        assertFalse(raw.contains("Passport".utf8))

        val pkg = Transfer.open(file, invitation = invitation, combination = P(0, 1, 6), parameters = environment.kdf)
        assertEquals("Travel", pkg.name)
        assertEquals(Transfer.Summary(files = 2, folders = 2, bytes = (big.size + small.size).toLong()), pkg.summary)

        // On the other device the same combination opens a vault of its own, empty until now.
        val there = Vault.open(combination = P(0, 1, 6), environment = otherDevice())
        assertTrue(there.isEmpty)
        assertEquals(2, Transfer.receive(pkg, into = there, folderName = "Received"))
        val reopened = Vault.open(combination = P(0, 1, 6), environment = otherDevice())
        assertEquals("Travel", reopened.name, "An empty hideout takes the name of the one received")
        val scans = assertNotNull(reopened.entries(null).firstOrNull { it.name == "Scans" })
        val year = assertNotNull(reopened.entries(scans.id).firstOrNull { it.name == "2026" })
        val received = assertNotNull(reopened.entries(year.id).firstOrNull())
        assertEquals("Passport.jpg", received.name)
        assertBytes(big, reopened.data(received.id))
        assertBytes("thumb".utf8, reopened.thumbnailData(received.id))
        assertEquals(photo.createdAt, received.createdAt)
        assertEquals(40, received.pixelWidth)
        val note = assertNotNull(reopened.entries(null).firstOrNull { it.name == "Note.txt" })
        assertBytes(small, reopened.data(note.id))
    }

    @Test
    fun testTransferOpensOnlyWithItsDeviceAndCombination() {
        val vault = open(P(0, 1, 6))
        vault.importData("x".utf8, name = "x.txt", parentID = null)
        val invitation = Transfer.Invitation()
        val file = File(root, "x.hidemine")
        Transfer.export(vault, combination = P(0, 1, 6), forCode = invitation.code, to = file, parameters = environment.kdf)

        assertThrowsError(Transfer.TransferException.WrongCombination()) {
            Transfer.open(file, invitation = invitation, combination = P(0, 1, 7), parameters = environment.kdf)
        }
        assertThrowsError(Transfer.TransferException.NotForThisDevice()) {
            Transfer.open(file, invitation = Transfer.Invitation(), combination = P(0, 1, 6), parameters = environment.kdf)
        }
        // A device that keeps its invitation across a restart still opens it.
        val kept = Transfer.Invitation(rawRepresentation = invitation.rawRepresentation)
        Transfer.open(file, invitation = kept, combination = P(0, 1, 6), parameters = environment.kdf)

        // Anything changed in the file is noticed.
        val tampered = file.readBytes()
        tampered[tampered.size - 20] = (tampered[tampered.size - 20].toInt() xor 0x01).toByte()
        val broken = File(root, "broken.hidemine")
        broken.writeBytes(tampered)
        assertThrowsError { Transfer.open(broken, invitation = invitation, combination = P(0, 1, 6), parameters = environment.kdf) }

        val plain = writeSource("not a transfer".utf8, name = "plain.hidemine")
        assertFalse(Transfer.isTransfer(plain))
        assertThrowsError(Transfer.TransferException.NotATransfer()) {
            Transfer.open(plain, invitation = invitation, combination = P(0, 1, 6), parameters = environment.kdf)
        }
        assertNull(Transfer.publicKey(fromCode = "hidemine-transfer:1:abc"))
        assertThrowsError {
            Transfer.export(vault, combination = P(0, 1, 6), forCode = "nonsense", to = file, parameters = environment.kdf)
        }
    }

    /** A receive that fails part of the way leaves nothing behind, so trying again adds each file once. */
    @Test
    fun testTransferReceiveIsAllOrNothing() {
        val vault = open(P(0, 1, 6))
        // The first file fills the first chunk of the transfer file, the second the next three.
        val first = SecureRandom.data(BlobCipher.chunkSize)
        val second = SecureRandom.data(BlobCipher.chunkSize * 3)
        vault.importData(first, name = "a.bin", parentID = null)
        vault.importData(second, name = "b.bin", parentID = null)
        val invitation = Transfer.Invitation()
        val file = File(root, "two.hidemine")
        Transfer.export(vault, combination = P(0, 1, 6), forCode = invitation.code, to = file, parameters = environment.kdf)

        // Damaged in the middle, inside the second file: it opens (the manifest is at the end),
        // the first file is received, the second fails.
        val damaged = file.readBytes()
        damaged[damaged.size / 2] = (damaged[damaged.size / 2].toInt() xor 0x01).toByte()
        val broken = File(root, "broken.hidemine")
        broken.writeBytes(damaged)
        val there = Vault.open(combination = P(0, 1, 6), environment = otherDevice())
        val pkg = Transfer.open(broken, invitation = invitation, combination = P(0, 1, 6), parameters = environment.kdf)
        assertThrowsError { Transfer.receive(pkg, into = there, folderName = "Received") }
        assertTrue(there.entries(null).isEmpty(), "What was received before the failure is gone again")

        // Received again, whole: each file once.
        val intact = Transfer.open(file, invitation = invitation, combination = P(0, 1, 6), parameters = environment.kdf)
        assertEquals(2, Transfer.receive(intact, into = there, folderName = "Received"))
        val reopened = Vault.open(combination = P(0, 1, 6), environment = otherDevice())
        assertEquals(listOf("a.bin", "b.bin"), reopened.entries(null).map { it.name }.sorted())
    }

    /**
     * Storage that stops taking writes as the last file is being stored, and can't remove
     * anything either, so what was stored can't be taken away: still nothing is added, the
     * hideout keeps what it had and its name, and receiving again adds each file once.
     */
    @Test
    fun testTransferReceiveAddsNothingWhenStorageFailsAndCannotBeCleared() {
        val vault = open(P(0, 1, 6))
        vault.name = "Trip"
        vault.importData(SecureRandom.data(BlobCipher.chunkSize + 10), name = "a.txt", parentID = null)
        vault.importData("b".utf8, name = "b.txt", parentID = null)
        val invitation = Transfer.Invitation()
        val file = File(root, "trip.hidemine")
        Transfer.export(vault, combination = P(0, 1, 6), forCode = invitation.code, to = file, parameters = environment.kdf)

        for (holdsSomething in listOf(true, false)) {
            val device = otherDevice()
            val there = Vault.open(combination = P(0, 1, 6), environment = device)
            if (holdsSomething) there.importData("mine".utf8, name = "a.txt", parentID = null)
            val stored = listing(device.local)
            val pkg = Transfer.open(file, invitation = invitation, combination = P(0, 1, 6), parameters = environment.kdf)
            assertThrowsError {
                Transfer.receive(pkg, into = there, folderName = "Received") { fraction ->
                    // The last piece is read: from here on nothing is written or removed.
                    if (fraction >= 1) device.local.fault = { _, _ -> true }
                }
            }
            device.local.fault = null
            assertTrue(listing(device.local) != stored)
            val after = Vault.open(combination = P(0, 1, 6), environment = device)
            // What the transfer stored was on record, and goes once storage lets it.
            assertEquals(stored, listing(device.local))
            assertEquals(if (holdsSomething) listOf("a.txt") else emptyList(), after.allEntries().map { it.name })
            assertNull(after.name, "The name comes with what is received, or not at all")

            assertEquals(2, Transfer.receive(pkg, into = after, folderName = "Received"))
            val reopened = Vault.open(combination = P(0, 1, 6), environment = device)
            val names = reopened.allEntries().filter { !it.isFolder }.map { it.name }.sorted()
            assertEquals(if (holdsSomething) listOf("a.txt", "a.txt", "b.txt") else listOf("a.txt", "b.txt"), names)
            if (holdsSomething) {
                val folder = assertNotNull(reopened.entries(null).firstOrNull { it.isFolder })
                assertEquals("Received", folder.name)
                assertEquals(listOf("a.txt", "b.txt"), reopened.entries(folder.id).map { it.name }.sorted())
                assertNull(reopened.name)
            } else {
                assertEquals("Trip", reopened.name)
            }
            File(root, "other-device").deleteRecursively()
        }
    }

    /**
     * Files stored for a transfer are added in one write of the index, with their folders and
     * the hideout's name. When that write fails, none of it is there.
     */
    @Test
    fun testStagedFilesAreAddedInOneWriteOfTheIndex() {
        for (holdsSomething in listOf(true, false)) {
            val vault = open(P(0, 1, 6))
            if (holdsSomething) vault.importData("mine".utf8, name = "a.txt", parentID = null)
            fun stage(into: Vault): Pair<List<Vault.StagedEntry>, List<Vault.StagedSlot>> {
                val reserved = into.beginStaging(count = 2)
                val a = into.stage(reserved[0], thumbnail = "t".utf8) { ByteArray(0) }
                var given = false
                val b = into.stage(reserved[1], thumbnail = null) {
                    val piece = if (given) ByteArray(0) else "b".utf8
                    given = true
                    piece
                }
                val date = date(1_000_000.0)
                return Pair(
                    listOf(
                        Vault.StagedEntry(key = "f", parent = null, name = "Folder", file = null, createdAt = date, modifiedAt = date),
                        Vault.StagedEntry(key = "a", parent = "f", name = "a.txt", file = a, createdAt = date, modifiedAt = date),
                        Vault.StagedEntry(key = "b", parent = null, name = "b.txt", file = b, createdAt = date, modifiedAt = date),
                    ),
                    reserved,
                )
            }
            val before = listing(environment.local)
            val staged = stage(vault)
            // Everything is stored; now the index can't be written, nor anything removed.
            environment.local.fault = { _, _ -> true }
            assertThrowsError { vault.commitStaged(staged.first, reserved = staged.second, name = "Trip", folderName = "Received") }
            environment.local.fault = null
            assertEquals(if (holdsSomething) listOf("a.txt") else emptyList(), vault.allEntries().map { it.name })
            assertNull(vault.name)
            // What was stored is on record, and taken away when the hideout is opened again.
            val reopened = open(P(0, 1, 6))
            assertEquals(if (holdsSomething) listOf("a.txt") else emptyList(), reopened.allEntries().map { it.name })
            assertNull(reopened.name)
            assertEquals(before, listing(environment.local))

            val again = stage(reopened)
            assertEquals(2, reopened.commitStaged(again.first, reserved = again.second, name = "Trip", folderName = "Received"))
            val after = open(P(0, 1, 6))
            val top = if (holdsSomething) assertNotNull(after.entries(null).firstOrNull { it.name == "Received" }).id else null
            assertEquals(if (holdsSomething) null else "Trip", after.name)
            val folder = assertNotNull(after.entries(top).firstOrNull { it.name == "Folder" })
            assertEquals(listOf("a.txt"), after.entries(folder.id).map { it.name })
            val b = assertNotNull(after.entries(top).firstOrNull { it.name == "b.txt" })
            assertBytes("b".utf8, after.data(b.id))
            assertEquals(date(1_000_000.0), b.createdAt)
            after.destroy()
        }
    }

    /**
     * What a transfer stores is on record before it is stored. Opening the hideout again while
     * the transfer runs leaves it alone; when the app was closed half-way, the next opening
     * takes it away. Nothing is left that no index knows of. On the device and in iCloud.
     */
    @Test
    fun testWhatAnUnfinishedTransferStoredGoesWhenTheHideoutIsOpenedAgain() {
        fun once(text: String): () -> ByteArray {
            var given = false
            return {
                val piece = if (given) ByteArray(0) else text.utf8
                given = true
                piece
            }
        }
        val date = date(1_000_000.0)
        for (location in listOf(StorageLocation.LOCAL, StorageLocation.CLOUD)) {
            val store = if (location == StorageLocation.CLOUD) cloud else environment.local
            for (holdsSomething in listOf(true, false)) {
                val baseline = listing(store)
                val vault = open(P(0, 1, 6), new = location)
                if (holdsSomething) vault.importData("mine".utf8, name = "a.txt", parentID = null)
                val before = listing(store)

                // Opened again meanwhile: what is being stored stays, and is added.
                var reserved = vault.beginStaging(count = 1)
                val file = vault.stage(reserved[0], thumbnail = "t".utf8, nextChunk = once("b"))
                open(P(0, 1, 6))
                val entry = Vault.StagedEntry(key = "b", parent = null, name = "b.txt", file = file, createdAt = date, modifiedAt = date)
                assertEquals(1, vault.commitStaged(listOf(entry), reserved = reserved, name = null, folderName = "Received"))
                val added = listing(store)
                assertEquals(if (holdsSomething) 2 else 3, (added - before).size, "The file and its thumbnail (and the index)")

                // Cut short: the app is closed once the first of two files is stored.
                reserved = vault.beginStaging(count = 2)
                vault.stage(reserved[0], thumbnail = "t".utf8, nextChunk = once("c"))
                assertEquals(2, (listing(store) - added).size)
                Vault.releaseStaging(reserved.flatMap { it.blobs })
                val reopened = open(P(0, 1, 6))
                assertEquals(added, listing(store), "$location")
                val names = reopened.allEntries().filter { !it.isFolder }.map { it.name }.sorted()
                assertEquals(if (holdsSomething) listOf("a.txt", "b.txt") else listOf("b.txt"), names)
                val b = assertNotNull(reopened.allEntries().firstOrNull { it.name == "b.txt" })
                assertBytes("b".utf8, reopened.data(b.id))
                reopened.destroy()
                assertEquals(baseline, listing(store))
            }
        }
    }

    /**
     * A transfer cut short on the device while iCloud was unreachable, and iCloud back before the
     * hideout is opened again: folding the device's copy into iCloud takes away what the transfer
     * stored. While that will not go, the device's copy keeps its note of it, and a later opening
     * takes it away.
     */
    @Test
    fun testWhatATransferStoredOfflineGoesWhenTheDeviceCopyIsFoldedIntoICloud() {
        for (removable in listOf(true, false)) {
            val inCloud = open(P(0, 1, 6), new = StorageLocation.CLOUD)
            inCloud.importData("first".utf8, name = "a.txt", parentID = null)
            val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
            val split = Vault.open(combination = P(0, 1, 6), environment = offline)
            split.importData("second".utf8, name = "b.txt", parentID = null)

            // The app is closed once the file is stored.
            val reserved = split.beginStaging(count = 1)
            var given = false
            split.stage(reserved[0], thumbnail = "t".utf8) {
                val piece = if (given) ByteArray(0) else "c".utf8
                given = true
                piece
            }
            Vault.releaseStaging(reserved.flatMap { it.blobs })
            assertEquals(4, environment.local.blobCount, "The index, b.txt, and the staged file and its thumbnail")

            if (!removable) {
                environment.local.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id == reserved[0].blobID }
            }
            val joined = open(P(0, 1, 6))
            environment.local.fault = null
            assertEquals(StorageLocation.CLOUD, joined.location)
            assertEquals(listOf("a.txt", "b.txt"), joined.allEntries().map { it.name }.sorted())
            if (!removable) {
                assertTrue(environment.local.exists(reserved[0].blobID), "Still noted by the device's copy")
                assertEquals(listOf("a.txt", "b.txt"), open(P(0, 1, 6)).allEntries().map { it.name }.sorted())
            }
            assertEquals(0, environment.local.blobCount, "Nothing is left on the device")
            open(P(0, 1, 6)).destroy()
        }
    }

    /**
     * A receive on the device that finishes while another handle of the hideout is folding the
     * device's copy into iCloud: what it reported as received is kept, and reads back.
     */
    @Test
    fun testATransferThatFinishesDuringAMergeIntoICloudKeepsWhatItReceived() {
        val inCloud = open(P(0, 1, 6), new = StorageLocation.CLOUD)
        inCloud.claim(VaultKind.PRIMARY)
        val cloud = this.cloud
        val cloudIndex = indexBlob(cloud)
        inCloud.importData("first".utf8, name = "a.txt", parentID = null)
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val split = Vault.open(combination = P(0, 1, 6), environment = offline)
        val second = assertNotNull(split.importData("second".utf8, name = "b.txt", parentID = null).blobID)

        // The receive has stored its file, and is paused before adding it.
        val reserved = split.beginStaging(count = 1)
        var given = false
        val file = split.stage(reserved[0], thumbnail = null) {
            val piece = if (given) ByteArray(0) else "received".utf8
            given = true
            piece
        }
        val date = date(1_000_000.0)
        val entry = Vault.StagedEntry(key = "c", parent = null, name = "c.txt", file = file, createdAt = date, modifiedAt = date)

        // Another handle folds the device's copy into iCloud. As it stores the merged index (what
        // the device holds is copied by then), the receive goes on and adds the file.
        var added: Int? = null
        cloud.fault = { operation, id ->
            if (added == null && operation == BlobStore.Operation.WRITE && id == cloudIndex && cloud.exists(second)) {
                added = attempt { split.commitStaged(listOf(entry), reserved = reserved, name = null, folderName = "Received") }
            }
            false
        }
        val joined = open(P(0, 1, 6))
        cloud.fault = null
        assertEquals(1, added, "The receive reported the file as added")
        assertEquals(StorageLocation.CLOUD, joined.location)

        val reopened = open(P(0, 1, 6))
        assertEquals(listOf("a.txt", "b.txt", "c.txt"), reopened.allEntries().filter { !it.isFolder }.map { it.name }.sorted())
        val received = assertNotNull(reopened.allEntries().firstOrNull { it.name == "c.txt" })
        assertBytes("received".utf8, reopened.data(received.id))
        assertEquals(0, environment.local.blobCount, "Nothing is left on the device")
    }

    /** Taking back a transfer of many files tries each name once, in the one store they went to. */
    @Test
    fun testTakingBackManyStagedFilesRemovesEachOnce() {
        val vault = open(P(0, 1, 6))
        vault.importData("mine".utf8, name = "a.txt", parentID = null)
        val before = environment.local.blobCount
        val reserved = vault.beginStaging(count = 64)
        val date = date(1_000_000.0)
        val entries = reserved.mapIndexed { number, slot ->
            var given = false
            val file = vault.stage(slot, thumbnail = null) {
                val piece = if (given) ByteArray(0) else "$number".utf8
                given = true
                piece
            }
            Vault.StagedEntry(key = "$number", parent = null, name = "$number.txt", file = file, createdAt = date, modifiedAt = date)
        }
        // The index can't be written; removing works, and is counted.
        var removals = 0
        environment.local.fault = { operation, _ ->
            if (operation != BlobStore.Operation.REMOVE) {
                true
            } else {
                removals += 1
                false
            }
        }
        assertThrowsError { vault.commitStaged(entries, reserved = reserved, name = null, folderName = "Received") }
        environment.local.fault = null
        assertEquals(2 * 64, removals, "Each file's name and its thumbnail's, once")
        assertEquals(before, environment.local.blobCount)
        assertEquals(listOf("a.txt"), vault.allEntries().map { it.name })
    }

    /**
     * A transfer file that says its manifest is longer than anything can be, or whose manifest
     * points outside the file, is refused as damaged, without a crash and before anything is added.
     */
    @Test
    fun testTransferRefusesLengthsThatDoNotFit() {
        val invitation = Transfer.Invitation()
        fun transfer(content: ByteArray, name: String): File {
            val ephemeral = X25519.generatePrivateKey()
            val salt = SecureRandom.data(Transfer.saltSize)
            val sender = X25519.publicKey(ephemeral)
            val receiver = invitation.publicKey
            val key = Transfer.fileKey(
                shared = X25519.sharedSecret(ephemeral, invitation.publicKey), combination = P(0, 1, 6),
                salt = salt, sender = sender, receiver = receiver, parameters = environment.kdf,
            )
            val url = File(root, name)
            val pieces = mutableListOf(content)
            BlobCipher.encrypt(
                to = url, key = key, progress = null, header = Transfer.magic + byteArrayOf(Transfer.version) + sender + receiver + salt,
            ) { if (pieces.isEmpty()) ByteArray(0) else pieces.removeAt(0) }
            return url
        }
        fun length(value: Long): ByteArray = ByteArray(8) { i -> (value ushr (56 - 8 * i)).toByte() }

        // A length beyond what a signed 64-bit number holds.
        val huge = transfer("x".utf8 + length(-1L), "huge.hidemine")
        assertThrowsError(Transfer.TransferException.NotATransfer()) {
            Transfer.open(huge, invitation = invitation, combination = P(0, 1, 6), parameters = environment.kdf)
        }
        // A well-formed manifest whose file lies past the end of the content.
        val manifest = """{"items":[{"id":"f","name":"far.bin","isFolder":false,"createdAt":0,"modifiedAt":0,"offset":9223372036854775000,"length":5000}]}""".utf8
        val far = transfer("abc".utf8 + manifest + length(manifest.size.toLong()), "far.hidemine")
        assertThrowsError(Transfer.TransferException.NotATransfer()) {
            Transfer.open(far, invitation = invitation, combination = P(0, 1, 6), parameters = environment.kdf)
        }
        // The same manifest pointing at the three bytes that are there opens.
        val near = """{"items":[{"id":"f","name":"near.bin","isFolder":false,"createdAt":0,"modifiedAt":0,"offset":0,"length":3}]}""".utf8
        val fine = transfer("abc".utf8 + near + length(near.size.toLong()), "near.hidemine")
        val pkg = Transfer.open(fine, invitation = invitation, combination = P(0, 1, 6), parameters = environment.kdf)
        assertEquals(1, pkg.summary.files)
    }

    @Test
    fun testNothingOnDiskRevealsContent() {
        val marker = "TOP-SECRET-MARKER-0123456789".utf8
        val vault = open(P(0, 1, 6))
        vault.importData(marker, name = "TOP-SECRET-NAME.txt", parentID = null)
        for (name in listing(environment.local)) {
            assertFalse(name.contains("SECRET"))
            val bytes = File(environment.local.root, name).readBytes()
            assertFalse(bytes.contains(marker))
            assertFalse(bytes.contains("TOP-SECRET-NAME".utf8))
            assertFalse(bytes.contains("bplist".utf8))
        }
    }

    @Test
    fun testEmptiedRegularVaultIsRemovedButPrimaryAndDecoyStay() {
        val regular = open(P(0, 1, 6))
        val entry = regular.importData("x".utf8, name = "a.txt", parentID = null)
        assertEquals(2, environment.local.blobCount)
        regular.delete(listOf(entry.id))
        assertFalse(regular.isPersisted)
        assertEquals(0, environment.local.blobCount)

        val primary = open(P(5, 6, 11))
        primary.claim(VaultKind.PRIMARY)
        val decoy = open(P(10, 11, 16))
        decoy.claim(VaultKind.DECOY)
        assertEquals(2, environment.local.blobCount)
        val note = primary.importData("x".utf8, name = "a.txt", parentID = null)
        primary.delete(listOf(note.id))
        assertEquals(2, environment.local.blobCount)
        assertEquals(VaultKind.PRIMARY, open(P(5, 6, 11)).kind)
        assertEquals(VaultKind.DECOY, open(P(10, 11, 16)).kind)
    }

    @Test
    fun testFoldersNamesMoveAndRecursiveDelete() {
        val vault = open(P(0, 1, 6))
        val folder = vault.createFolder(name = "Docs", parentID = null)
        val sub = vault.createFolder(name = "Taxes", parentID = folder.id)
        val a = vault.importData("a".utf8, name = "note.md", parentID = null)
        val b = vault.importData("b".utf8, name = "note.md", parentID = null)
        assertEquals("note 2.md", b.name)
        assertEquals("docs 2", vault.createFolder(name = "docs", parentID = null).name)

        vault.move(listOf(a.id, b.id), to = sub.id)
        assertEquals(setOf("note.md", "note 2.md"), vault.entries(sub.id).map { it.name }.toSet())
        assertEquals(listOf("Docs", "Taxes"), vault.path(sub.id).map { it.name })
        assertThrowsError { vault.move(listOf(folder.id), to = sub.id) }
        assertThrowsError { vault.createFolder(name = " / ", parentID = "missing") }

        assertEquals("renamed.md", vault.rename(a.id, to = "renamed.md").name)
        assertEquals("note 2 2.md", vault.rename(a.id, to = "note 2.md").name)

        val before = environment.local.blobCount
        vault.delete(listOf(folder.id))
        assertEquals(listOf("docs 2"), vault.entries(null).map { it.name })
        assertEquals(before - 2, environment.local.blobCount)
    }

    @Test
    fun testUpdateDataReplacesBlob() {
        val vault = open(P(0, 1, 6))
        val note = vault.importData("v1".utf8, name = "n.md", parentID = null)
        val count = environment.local.blobCount
        vault.updateData("version two".utf8, note.id)
        assertEquals(count, environment.local.blobCount)
        assertBytes("version two".utf8, open(P(0, 1, 6)).data(note.id))
    }

    @Test
    fun testReplaceContentsFromFile() {
        val vault = open(P(0, 1, 6))
        val original = vault.importData(
            ByteArray(5000), name = "clip.mov", parentID = null,
            metadata = ImportMetadata(thumbnail = "old".utf8, pixelWidth = 100, pixelHeight = 50, duration = 9.0),
        )
        val blobsBefore = environment.local.blobCount
        val edited = SecureRandom.data(BlobCipher.chunkSize + 77)
        val source = writeSource(edited, name = "edited.mov")
        val updated = vault.replaceContents(
            of = original.id, withFileAt = source,
            metadata = ImportMetadata(thumbnail = "new".utf8, pixelWidth = 50, pixelHeight = 50, duration = 4.0),
            newName = "clip.m4a",
        )
        assertEquals(original.id, updated.id)
        assertEquals("clip.m4a", updated.name)
        assertEquals(edited.size.toLong(), updated.size)
        assertEquals(4.0, updated.duration)
        assertEquals(50, updated.pixelWidth)
        assertEquals(blobsBefore, environment.local.blobCount, "The old content and preview are gone")
        val reopened = open(P(0, 1, 6))
        assertBytes(edited, reopened.data(original.id))
        assertBytes("new".utf8, reopened.thumbnailData(original.id))
        assertThrowsError { vault.replaceContents(of = "missing", withFileAt = source) }
    }

    @Test
    fun testChangeCombinationReencryptsEverything() {
        val content = SecureRandom.data(300_000)
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val file = vault.importData(content, name = "doc.pdf", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8))
        val folder = vault.createFolder(name = "F", parentID = null)
        val before = listing(environment.local)

        // A combination that already opens another vault is refused.
        val occupied = open(P(2, 3, 8))
        occupied.importData("x".utf8, name = "x.txt", parentID = null)
        assertThrowsError(VaultException.CombinationInUse()) { vault.changeCombination(P(2, 3, 8)) }
        assertThrowsError(VaultException.CombinationInUse()) { vault.changeCombination(P(0, 1, 6)) }

        var lastProgress = 0.0
        vault.changeCombination(P(20, 21, 16, 4)) { lastProgress = it }
        assertEquals(1.0, lastProgress)

        // Every blob of this vault was replaced by a differently named, differently keyed one.
        val after = listing(environment.local)
        assertEquals(0, after.intersect(before).size)

        val old = open(P(0, 1, 6))
        assertFalse(old.isPersisted)
        val moved = open(P(20, 21, 16, 4))
        assertEquals(VaultKind.PRIMARY, moved.kind)
        assertBytes(content, moved.data(file.id))
        assertBytes("t".utf8, moved.thumbnailData(file.id))
        assertNotNull(moved.entry(folder.id))
        assertBytes(content, vault.data(file.id))
    }

    @Test
    fun testRelocateBetweenLocalAndCloud() {
        val vault = open(P(0, 1, 6))
        val file = vault.importData("cloud me".utf8, name = "a.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8))
        vault.relocate(StorageLocation.CLOUD)
        assertEquals(0, environment.local.blobCount)
        assertEquals(3, environment.cloud?.blobCount)

        val reopened = open(P(0, 1, 6))
        assertEquals(StorageLocation.CLOUD, reopened.location)
        assertBytes("cloud me".utf8, reopened.data(file.id))
        reopened.relocate(StorageLocation.LOCAL)
        assertEquals(0, environment.cloud?.blobCount)
        assertEquals(StorageLocation.LOCAL, open(P(0, 1, 6)).location)

        // New vaults honour the requested default location.
        val fresh = open(P(3, 4, 9), new = StorageLocation.CLOUD)
        fresh.importData("x".utf8, name = "x.txt", parentID = null)
        assertEquals(2, environment.cloud?.blobCount)
    }

    @Test
    fun testDestroyAndDestroyAll() {
        val a = open(P(0, 1, 6))
        a.importData("a".utf8, name = "a.txt", parentID = null)
        val b = open(P(2, 3, 8))
        b.claim(VaultKind.DECOY)
        b.importData("b".utf8, name = "b.txt", parentID = null)
        a.destroy()
        assertEquals(2, environment.local.blobCount)
        assertFalse(open(P(0, 1, 6)).isPersisted)
        environment.destroyAllData()
        assertEquals(0, environment.local.blobCount)
        assertFalse(open(P(2, 3, 8)).isPersisted)

        // A store that is known but not in use yet is emptied too, and counts when it cannot be.
        val pending = BlobStore(File(root, "pending"))
        pending.write("x".utf8, "0a")
        pending.fault = { operation, _ -> operation == BlobStore.Operation.REMOVE }
        assertThrowsError(VaultException.DeletionIncomplete()) { environment.destroyAllData(alsoIn = pending) }
        pending.fault = null
        environment.destroyAllData(alsoIn = pending)
        assertEquals(0, pending.blobCount)
    }

    @Test
    fun testAFailedSaveLeavesTheOriginalReadable() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val picture = vault.importData("picture".utf8, name = "a.jpg", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8))
        val note = vault.importData("note".utf8, name = "n.md", parentID = null)
        val other = vault.importData("other".utf8, name = "o.txt", parentID = null)
        val stored = environment.local.blobCount

        // The index cannot be written: every kind of edit fails and leaves no trace.
        environment.local.fault = { operation, id -> operation == BlobStore.Operation.WRITE && id == index }
        val edited = writeSource("edited picture".utf8)
        assertThrowsError { vault.replaceContents(of = picture.id, withFileAt = edited, newName = "b.jpg") }
        assertThrowsError { vault.updateData("edited note".utf8, note.id) }
        assertThrowsError { vault.importData("new".utf8, name = "new.txt", parentID = null) }
        assertThrowsError { vault.rename(note.id, to = "renamed.md") }
        assertThrowsError { vault.createFolder(name = "F", parentID = null) }
        assertThrowsError { vault.delete(listOf(other.id)) }
        assertThrowsError { vault.changeCombination(P(2, 3, 8)) }
        assertEquals("a.jpg", vault.entry(picture.id)?.name)
        assertEquals(3, vault.entries(null).size)
        assertEquals(stored, environment.local.blobCount, "Nothing may be left behind or taken away")

        // An unrelated edit that does succeed must not record any of the failed ones.
        environment.local.fault = null
        vault.rename(other.id, to = "still here.txt")
        val reopened = open(P(0, 1, 6))
        assertBytes("picture".utf8, reopened.data(picture.id))
        assertBytes("t".utf8, reopened.thumbnailData(picture.id))
        assertBytes("note".utf8, reopened.data(note.id))
        assertBytes("other".utf8, reopened.data(other.id))
        assertEquals(setOf("a.jpg", "n.md", "still here.txt"), reopened.entries(null).map { it.name }.toSet())
        assertFalse(open(P(2, 3, 8)).isPersisted, "The combination was not changed")
    }

    private inline fun <T> attempt(body: () -> T): T? = try {
        body()
    } catch (e: Exception) {
        null
    }
}

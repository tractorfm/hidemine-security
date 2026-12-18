package fm.tractor.hidemine.core

import org.junit.Assume
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Port of the part of `VaultTests` (HideMineCoreTests.swift) from merged identities to the start
 * of "Several devices": copies under several installation secrets, iCloud on its way, what
 * cleanup notes hold, and versions stored by several devices.
 */
internal class VaultCloudTests : VaultTestCase() {
    @Test
    fun testAMergedVaultAnswersToTheIdentitiesOfBothCopies() {
        val cloud = this.cloud
        // Offline on this device, and on another device in iCloud, the same combination gets a
        // hideout of its own, each with its own identity.
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val here = Vault.open(combination = P(0, 1, 6), environment = offline)
        here.importData("here".utf8, name = "a.txt", parentID = null)
        val hereIdentity = assertNotNull(here.identity)
        val elsewhere = VaultEnvironment(
            local = BlobStore(File(root, "other")), cloud = cloud,
            installSecrets = environment.installSecrets, kdf = environment.kdf,
        )
        val there = Vault.open(combination = P(0, 1, 6), environment = elsewhere)
        there.claim(VaultKind.PRIMARY)
        there.relocate(StorageLocation.CLOUD)
        there.importData("there".utf8, name = "b.txt", parentID = null)
        val thereIdentity = assertNotNull(there.identity)
        assertNotEquals(hereIdentity, thereIdentity)

        val merged = open(P(0, 1, 6))
        assertEquals(2, merged.fileCount)
        assertEquals(setOf(hereIdentity, thereIdentity), merged.identities)
        assertEquals(setOf(hereIdentity, thereIdentity), open(P(0, 1, 6)).identities)
    }

    @Test
    fun testAVaultHasAnIdentityOfItsOwn() {
        val vault = open(P(0, 1, 6))
        assertNull(vault.identity, "Nothing stored, nothing that would find it again")
        assertTrue(vault.identities.isEmpty())
        val file = vault.importData("x".utf8, name = "x.txt", parentID = null)
        val identity = assertNotNull(vault.identity)
        assertEquals(setOf(identity), vault.identities)
        assertEquals(identity, open(P(0, 1, 6)).identity)
        vault.changeCombination(P(2, 3, 8))
        assertEquals(identity, open(P(2, 3, 8)).identity, "Still the same vault")

        // Emptied, a regular vault is no longer stored, and opened again it would be a new one.
        vault.delete(listOf(file.id))
        assertNull(vault.identity)
        assertTrue(vault.identities.isEmpty())

        val next = open(P(2, 3, 8))
        next.importData("y".utf8, name = "y.txt", parentID = null)
        assertNotEquals(identity, next.identity, "A vault made later under the same combination is another one")
        next.destroy()
        assertNull(next.identity)
        next.importData("z".utf8, name = "z.txt", parentID = null)
        assertNotEquals(identity, open(P(2, 3, 8)).identity)
    }

    // testAPictureSharedAsAnArchivedObjectIsUnwrapped is ported in FileContentTests (with archives made by Foundation).

    @Test
    fun testADamagedKeyBlobDoesNotMakeAnUnfinishedChangeLookFinished() {
        val (_, file, _, stray, link) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // The blob reads, but is not what was written: neither the key nor the retired marker.
        environment.local.write(ByteArray(80) { 7 }, link)
        environment.local.fault = { _, id -> id == stray }
        assertThrowsError("The copy must not open as a hideout of its own") { open(P(2, 3, 8)) }
        environment.local.fault = null
        assertBytes("secret".utf8, open(P(0, 1, 6)).data(file.id))
    }

    @Test
    fun testAKeyBlobLeftBehindByAMoveIsDestroyedWhereItWasWritten() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        // The change goes through, but its key blob can be neither removed nor overwritten.
        var retired = false
        var link: String? = null
        environment.local.fault = fault@{ operation, id ->
            if (operation == BlobStore.Operation.REMOVE && id == index) {
                retired = true
                return@fault false
            }
            if (!retired) return@fault false
            if (link == null && operation == BlobStore.Operation.REMOVE) link = id
            id == link
        }
        vault.changeCombination(P(2, 3, 8))
        environment.local.fault = null
        val kept = assertNotNull(link)

        // The hideout moves to iCloud before anything else is saved. The blob stays behind on
        // the device, and that is where the next save must destroy it.
        vault.relocate(StorageLocation.CLOUD)
        assertTrue(environment.local.exists(kept))
        vault.rename(file.id, to = "b.txt")
        assertTrue(environment.local.isAbsent(kept))
        assertEquals(0, environment.local.blobCount)
        assertEquals("b.txt", open(P(2, 3, 8)).entry(file.id)?.name)
    }

    @Test
    fun testAKeyBlobThatOutlivesAFinishedChangeIsDestroyedAtTheNextOpening() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        var retired = false
        var link: String? = null
        environment.local.fault = fault@{ operation, id ->
            if (operation == BlobStore.Operation.REMOVE && id == index) {
                retired = true
                return@fault false
            }
            if (!retired) return@fault false
            if (link == null && operation == BlobStore.Operation.REMOVE) link = id
            id == link
        }
        vault.changeCombination(P(2, 3, 8))
        environment.local.fault = null
        val kept = assertNotNull(link)

        val reopened = open(P(2, 3, 8))
        assertTrue(environment.local.isAbsent(kept))
        assertBytes("secret".utf8, reopened.data(file.id))
        assertEquals(2, environment.local.blobCount)
        assertFalse(open(P(0, 1, 6)).isPersisted)
    }

    @Test
    fun testAMarkLeftOnAFinishedChangeNeverLeadsToAVaultMadeLater() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        // The change goes through, but the last write, which drops the new index's mark of
        // where it came from, fails.
        var retired = false
        environment.local.fault = fault@{ operation, id ->
            if (operation == BlobStore.Operation.REMOVE && id == index) {
                retired = true
                return@fault false
            }
            retired && operation == BlobStore.Operation.WRITE
        }
        vault.changeCombination(P(2, 3, 8))
        environment.local.fault = null
        assertTrue(retired)

        // The new index still says where it came from, but holds no key to it, and the blob that
        // held the key during the change is gone: nothing can open what the old combination is
        // given to next.
        val newKeys = VaultKeys.fromMaster(
            KeyDerivation.masterKey(combination = P(2, 3, 8), installSecret = environment.installSecrets[0], parameters = environment.kdf),
        )
        val stored = VaultIndex.decode(BlobCipher.decrypt(environment.local.read(newKeys.locator), newKeys.indexKey))
        assertEquals(index, stored.supersedes?.locator)
        assertEquals(2, environment.local.blobCount, "The index and the file, and no key left lying about")

        // The old combination is free, and a new vault is made under it.
        val other = open(P(0, 1, 6))
        assertFalse(other.isPersisted)
        val theirs = other.importData("another vault".utf8, name = "x.txt", parentID = null)

        // Each combination opens its own vault.
        val changed = open(P(2, 3, 8))
        assertEquals(1, changed.fileCount)
        assertBytes("secret".utf8, changed.data(file.id))
        assertNull(changed.entry(theirs.id))
        assertBytes("another vault".utf8, open(P(0, 1, 6)).data(theirs.id))
        changed.rename(file.id, to = "b.txt")
        assertEquals("b.txt", open(P(2, 3, 8)).entry(file.id)?.name)
        assertEquals(1, open(P(0, 1, 6)).fileCount)
    }

    @Test
    fun testAPlaceholderLeftWhereAnIndexCouldNotBeRemovedReservesNothing() {
        val regular = open(P(2, 3, 8))
        val only = regular.importData("x".utf8, name = "x.txt", parentID = null)
        environment.local.fault = { operation, _ -> operation == BlobStore.Operation.REMOVE }
        regular.delete(listOf(only.id))
        environment.local.fault = null
        assertEquals(2, environment.local.blobCount, "An emptied index and the blob that could not be removed")

        // Another vault can take the combination.
        val vault = open(P(0, 1, 6))
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        vault.changeCombination(P(2, 3, 8))
        assertBytes("secret".utf8, open(P(2, 3, 8)).data(file.id))
        open(P(2, 3, 8)).changeCombination(P(0, 1, 6))

        // And by itself it opens as a combination that was never used, and is dropped.
        environment.local.fault = { operation, _ -> operation == BlobStore.Operation.REMOVE }
        val again = open(P(5, 6, 11))
        val other = again.importData("y".utf8, name = "y.txt", parentID = null)
        again.delete(listOf(other.id))
        environment.local.fault = null
        val before = environment.local.blobCount
        assertFalse(open(P(5, 6, 11)).isPersisted)
        assertEquals(before - 1, environment.local.blobCount)
    }

    @Test
    fun testDeletingAVaultAlsoRemovesAnIndexLeftUnderAnotherCombination() {
        val (vault, _, _, _, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // While it cannot be removed, the vault is not reported as deleted.
        var writes = false
        environment.local.fault = { operation, _ ->
            if (operation == BlobStore.Operation.WRITE) writes = true
            true
        }
        assertThrowsError(VaultException.DeletionFailed()) { vault.destroy() }
        assertTrue(writes)
        assertTrue(open(P(0, 1, 6)).isPersisted)
        environment.local.fault = null

        vault.destroy()
        assertFalse(open(P(0, 1, 6)).isPersisted)
        assertFalse(open(P(2, 3, 8)).isPersisted)
        assertEquals(0, environment.local.blobCount)
    }

    @Test
    fun testWhatChangesWhileAVaultMovesArrivesWithIt() {
        val vault = open(P(0, 1, 6))
        val kept = vault.importData("kept".utf8, name = "a.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8))
        val doomed = vault.importData("doomed".utf8, name = "b.txt", parentID = null)
        vault.importData("another".utf8, name = "c.txt", parentID = null)

        // During the copy a file is added and another is deleted.
        var late: VaultEntry? = null
        vault.relocate(StorageLocation.CLOUD) { _ ->
            if (late != null) return@relocate
            late = attempt { vault.importData("late".utf8, name = "late.txt", parentID = null) }
            attempt { vault.delete(listOf(doomed.id)) }
        }
        val added = assertNotNull(late)
        assertEquals(0, environment.local.blobCount)
        assertEquals(5, environment.cloud?.blobCount, "The index, three files and a thumbnail, with nothing extra")

        val reopened = open(P(0, 1, 6))
        assertEquals(StorageLocation.CLOUD, reopened.location)
        assertBytes("late".utf8, reopened.data(added.id))
        assertBytes("kept".utf8, reopened.data(kept.id))
        assertBytes("t".utf8, reopened.thumbnailData(kept.id))
        assertNull(reopened.entry(doomed.id))
        assertEquals(3, reopened.fileCount)
    }

    @Test
    fun testAStoreThatCannotBeLookedIntoIsNotTakenForEmpty() {
        Assume.assumeFalse("Permissions do not hold back the superuser", System.getProperty("user.name") == "root")
        val vault = open(P(0, 1, 6))
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        val folder = environment.local.root
        fun setPermissions(permissions: String) {
            Files.setPosixFilePermissions(folder.toPath(), PosixFilePermissions.fromString(permissions))
        }
        val restore = { attempt { setPermissions("rwxr-xr-x") } }
        try {
            // 0: the folder cannot even be listed. 5: it can be listed but nothing can be removed.
            for (permissions in listOf("---------", "r-xr-xr-x")) {
                setPermissions(permissions)
                assertThrowsError(VaultException.DeletionFailed()) { vault.destroy() }
                assertThrowsError(VaultException.DeletionIncomplete()) { environment.destroyAllData() }
                assertFalse(environment.local.removeAll())
            }
            restore()
            assertBytes("secret".utf8, open(P(0, 1, 6)).data(file.id), "It was all still there")

            vault.destroy()
            assertFalse(open(P(0, 1, 6)).isPersisted)
            environment.destroyAllData()
            assertEquals(0, environment.local.blobCount)
            // A store whose folder is gone holds nothing.
            check(folder.deleteRecursively()) { "Cannot remove $folder" }
            assertTrue(environment.local.removeAll())
        } finally {
            restore()
        }
    }

    @Test
    fun testACombinationChangeThatCannotRetireTheOldOneIsTakenBack() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8))

        // The old index can be neither removed nor replaced once the new one is in place.
        var retiring = false
        environment.local.fault = fault@{ operation, id ->
            if (id != index) return@fault false
            if (operation == BlobStore.Operation.REMOVE) retiring = true
            retiring
        }
        assertThrowsError(VaultException.CombinationNotChanged()) { vault.changeCombination(P(2, 3, 8)) }
        assertTrue(retiring)
        environment.local.fault = null

        // Only one combination opens these files, and it is still the old one.
        assertFalse(open(P(2, 3, 8)).isPersisted, "The new combination must open nothing")
        assertBytes("secret".utf8, open(P(0, 1, 6)).data(file.id))
        assertBytes("secret".utf8, vault.data(file.id))
        assertBytes("t".utf8, vault.thumbnailData(file.id))
        vault.rename(file.id, to = "b.txt")
        assertEquals("b.txt", open(P(0, 1, 6)).entry(file.id)?.name)
        assertEquals(3, environment.local.blobCount)

        // Once storage behaves, the change goes through.
        vault.changeCombination(P(2, 3, 8))
        assertFalse(open(P(0, 1, 6)).isPersisted)
        assertBytes("secret".utf8, open(P(2, 3, 8)).data(file.id))
    }

    @Test
    fun testVaultsUnderAnOlderInstallSecretStayReachable() {
        val vault = open(P(0, 1, 6))
        vault.importData("old".utf8, name = "a.txt", parentID = null)
        // A second secret appears and sorts first (e.g. created on another device).
        environment = VaultEnvironment(
            local = environment.local, cloud = environment.cloud,
            installSecrets = listOf(ByteArray(32) { 1 }, ByteArray(32) { 9 }), kdf = environment.kdf,
        )
        val reopened = open(P(0, 1, 6))
        assertTrue(reopened.isPersisted)
        assertEquals(1, reopened.entries(null).size)
    }

    // Copies under several installation secrets

    @Test
    fun testACopyMadeOfflineUnderOneSecretJoinsTheICloudVaultUnderAnother() {
        val cloud = this.cloud
        val first = open(P(0, 1, 6), new = StorageLocation.CLOUD).importData("first".utf8, name = "a.txt", parentID = null)
        // Another secret sorts first. Opened without iCloud, the combination looks unused under
        // both, and what is added goes under that one.
        val secrets = listOf(ByteArray(32) { 1 }, environment.installSecrets[0])
        environment = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = secrets, kdf = environment.kdf)
        val second = Vault.open(combination = P(0, 1, 6), environment = offline).importData("second".utf8, name = "a.txt", parentID = null)

        // Locked and opened again, still without iCloud, which arrives while it is open.
        val reopened = Vault.open(combination = P(0, 1, 6), environment = offline)
        assertEquals(1, reopened.fileCount)
        assertTrue(reopened.attachCloud(cloud))
        assertBytes("first".utf8, reopened.data(first.id))
        assertBytes("second".utf8, reopened.data(second.id))
        assertEquals(0, environment.local.blobCount)
        assertEquals(3, cloud.blobCount)

        // The same, with iCloud there at the next opening.
        val third = Vault.open(combination = P(0, 1, 6), environment = offline).importData("third".utf8, name = "c.txt", parentID = null)
        val opened = open(P(0, 1, 6))
        assertEquals(StorageLocation.CLOUD, opened.location)
        assertEquals(setOf(first.id, second.id, third.id), opened.allEntries().map { it.id }.toSet())
        assertBytes("third".utf8, opened.data(third.id))
        assertEquals(0, environment.local.blobCount)
        assertEquals(4, cloud.blobCount)
    }

    @Test
    fun testVaultsTwoDevicesMadeUnderTheirOwnSecretsBecomeOne() {
        val cloud = this.cloud
        val secrets = listOf(ByteArray(32) { 1 }, environment.installSecrets[0])
        val files = ArrayList<VaultEntry>()
        for ((number, secret) in secrets.withIndex()) {
            val alone = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = listOf(secret), kdf = environment.kdf)
            files.add(
                Vault.open(combination = P(0, 1, 6), environment = alone, newVaultLocation = StorageLocation.CLOUD).importData(
                    "$number".utf8, name = "a.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8),
                ),
            )
        }
        environment = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        // Their index cannot be taken away at first: nothing is folded in twice.
        val stuck = keys(
            P(0, 1, 6),
            VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf),
        ).locator
        cloud.fault = { _, id -> id == stuck }
        assertEquals(2, open(P(0, 1, 6)).fileCount)
        assertEquals(2, open(P(0, 1, 6)).fileCount)
        cloud.fault = null
        val opened = open(P(0, 1, 6))
        assertEquals(2, opened.fileCount)
        for ((number, file) in files.withIndex()) {
            assertBytes("$number".utf8, opened.data(file.id))
            assertNotNull(opened.thumbnailData(file.id))
        }
        assertEquals(5, cloud.blobCount, "One index, two files, two thumbnails")
        assertFalse(cloud.exists(stuck))
    }

    // iCloud on its way

    @Test
    fun testNothingIsGivenACombinationWhileICloudIsOnItsWay() {
        val cloud = this.cloud
        val regular = open(P(2, 3, 8), new = StorageLocation.CLOUD).importData("in iCloud".utf8, name = "a.txt", parentID = null)
        val waiting = VaultEnvironment(
            local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf, awaitsCloud = true,
        )
        // Neither a new pressure vault nor an existing one takes a combination that may be in use.
        assertThrowsError(VaultException.CloudNotReady()) {
            Vault.open(combination = P(2, 3, 8), environment = waiting).claim(VaultKind.DECOY)
        }
        val pressure = open(P(0, 1, 6))
        pressure.claim(VaultKind.DECOY)
        val late = Vault.open(combination = P(0, 1, 6), environment = waiting)
        assertThrowsError(VaultException.CloudNotReady()) { late.changeCombination(P(2, 3, 8)) }
        assertFalse(late.attachCloud(cloud))
        assertThrowsError(VaultException.CombinationInUse()) { late.changeCombination(P(2, 3, 8)) }
        late.changeCombination(P(4, 5, 10))
        assertEquals(VaultKind.DECOY, open(P(4, 5, 10)).kind)
        assertEquals(VaultKind.REGULAR, open(P(2, 3, 8)).kind)
        assertBytes("in iCloud".utf8, open(P(2, 3, 8)).data(regular.id))
        // A vault that is not a pressure vault can be set up meanwhile.
        Vault.open(combination = P(3, 4, 9), environment = waiting).claim(VaultKind.PRIMARY)
    }

    @Test
    fun testAnItemFromTheDropBoxIsNotedInTheWriteThatAddsIt() {
        val vault = open(P(0, 1, 6))
        vault.importData("photo".utf8, name = "a.jpg", parentID = null, metadata = ImportMetadata(inboxItem = "item-1"))
        assertTrue(vault.hasAdded(inboxItem = "item-1"))
        assertFalse(vault.hasAdded(inboxItem = "item-2"))
        // A write that fails notes nothing.
        environment.local.fault = { _, _ -> true }
        assertThrowsError {
            vault.importData("other".utf8, name = "b.jpg", parentID = null, metadata = ImportMetadata(inboxItem = "item-2"))
        }
        environment.local.fault = null
        assertFalse(vault.hasAdded(inboxItem = "item-2"))
        val reopened = open(P(0, 1, 6))
        assertTrue(reopened.hasAdded(inboxItem = "item-1"))
        assertFalse(reopened.hasAdded(inboxItem = "item-2"))
        assertEquals(1, reopened.fileCount)

        // Notes older than an item can wait in the drop box, and as long again, are let go.
        var index = VaultIndex(kind = VaultKind.REGULAR)
        index = index.noteAdded(inboxItem = "old", at = Timestamp.now() + -3 * SealedInbox.lifetime)
        index = index.noteAdded(inboxItem = "recent", at = Timestamp.now() + -SealedInbox.lifetime)
        index = index.noteAdded(inboxItem = "new")
        assertEquals(setOf("recent", "new"), (index.addedFromInbox?.keys ?: emptySet()).toSet())
    }

    @Test
    fun testAVaultInBothPlacesIsNotDeletedWhileICloudIsOnItsWay() {
        // A pressure vault on the device whose move to iCloud left a copy in each place.
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.DECOY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        val cloud = this.cloud
        environment.local.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id == index }
        var withdrawing = false
        cloud.fault = fault@{ operation, id ->
            if (id != index) return@fault false
            if (operation == BlobStore.Operation.REMOVE) withdrawing = true
            withdrawing
        }
        assertThrowsError(VaultException.DeletionFailed()) { vault.relocate(StorageLocation.CLOUD) }
        environment.local.fault = null
        cloud.fault = null
        assertTrue(environment.local.exists(index))
        assertTrue(cloud.exists(index))

        // Opened while iCloud is on its way, the copy on the device is found, and nothing goes.
        val waiting = VaultEnvironment(
            local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf, awaitsCloud = true,
        )
        val early = Vault.open(combination = P(0, 1, 6), environment = waiting)
        assertTrue(early.isPersisted)
        assertEquals(VaultKind.DECOY, early.kind)
        val counts = environment.local.blobCount to cloud.blobCount
        assertThrowsError(VaultException.CloudNotReady()) { early.destroy() }
        assertEquals(counts.first, environment.local.blobCount)
        assertEquals(counts.second, cloud.blobCount)

        // With iCloud there, it is whole, and deleting it takes both copies.
        val joined = open(P(0, 1, 6))
        assertEquals(VaultKind.DECOY, joined.kind)
        assertBytes("secret".utf8, joined.data(file.id))
        joined.destroy()
        assertEquals(0, environment.local.blobCount)
        assertEquals(0, cloud.blobCount)
        assertFalse(open(P(0, 1, 6)).isPersisted)
    }

    @Test
    fun testICloudArrivingDuringAChangeOfCombinationWaitsForIt() {
        val cloud = this.cloud
        val secrets = listOf(environment.installSecrets[0], ByteArray(32) { 1 })
        val other = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf)
        val inCloud = Vault.open(combination = P(0, 1, 6), environment = other, newVaultLocation = StorageLocation.CLOUD)
            .importData("in iCloud".utf8, name = "a.txt", parentID = null)
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = secrets, kdf = environment.kdf)
        val vault = Vault.open(combination = P(0, 1, 6), environment = offline)
        for (number in 0 until 3) vault.importData("$number".utf8, name = "$number.txt", parentID = null)

        var arrival: Thread? = null
        var arrived = false
        vault.changeCombination(P(2, 3, 8)) { _ ->
            if (arrived) return@changeCombination
            arrived = true
            arrival = Thread { attempt { vault.attachCloud(cloud) } }.also { it.start() }
            Thread.sleep(300)
        }
        arrival?.join()
        assertTrue(arrived)
        fun check(vault: Vault) {
            assertEquals(3, vault.fileCount)
            for (entry in vault.allEntries()) assertBytes(entry.name.take(1).utf8, vault.data(entry.id))
        }
        check(vault)
        assertNotNull(vault.environment.cloud)
        environment = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        check(open(P(2, 3, 8)))
        assertBytes("in iCloud".utf8, open(P(0, 1, 6)).data(inCloud.id))
    }

    // What cleanup notes hold

    // Swift's `index(of:in:holds:)` is `VaultTestCase.indexHolds`.

    @Test
    fun testANoteAboutAKeyBlobHoldsNoKeyToAVault() {
        // Taken back: the index written for the new combination is gone, its key blob is not.
        val (vault, file, link, fault) = takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8))
        environment.local.fault = fault
        vault.rename(file.id, to = "b.txt")
        assertEquals(1, storedIndex(P(0, 1, 6), environment.local).unretired?.size)
        val stray = keys(P(2, 3, 8)).indexKey
        assertFalse(indexHolds(P(0, 1, 6), environment.local, stray))
        // Nor does what the vault is moved to next.
        vault.changeCombination(P(5, 6, 11))
        assertFalse(indexHolds(P(5, 6, 11), environment.local, stray))
        assertFalse(indexHolds(P(5, 6, 11), environment.local, keys(P(0, 1, 6)).indexKey))
        assertEquals(1, storedIndex(P(5, 6, 11), environment.local).unretired?.size)
        environment.local.fault = null
        vault.rename(file.id, to = "c.txt")
        assertTrue(environment.local.isAbsent(link))
        assertNull(storedIndex(P(5, 6, 11), environment.local).unretired)
    }

    @Test
    fun testANoteTakenOverByAMergeHoldsNoKeyToAVault() {
        // On the device: a finished change to the combination, its key blob still to be destroyed.
        val cloud = this.cloud
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val vault = Vault.open(combination = P(0, 1, 6), environment = offline)
        vault.importData("device".utf8, name = "a.txt", parentID = null)
        val link = Vault.link(keys(P(2, 3, 8))).locator
        environment.local.fault = { operation, id -> id == link && (operation == BlobStore.Operation.REMOVE || environment.local.exists(link)) }
        vault.changeCombination(P(2, 3, 8))
        assertNotNull(storedIndex(P(2, 3, 8), environment.local).supersedes)
        // iCloud has a vault under the same combination, and the two become one.
        val alone = VaultEnvironment(
            local = BlobStore(File(root, "elsewhere")), cloud = cloud,
            installSecrets = environment.installSecrets, kdf = environment.kdf, deviceID = "elsewhere",
        )
        Vault.open(combination = P(2, 3, 8), environment = alone, newVaultLocation = StorageLocation.CLOUD).importData("cloud".utf8, name = "b.txt", parentID = null)
        val merged = open(P(2, 3, 8))
        assertEquals(2, merged.fileCount)
        assertEquals(1, storedIndex(P(2, 3, 8), cloud).unretired?.size)
        // Through another change, the new index keeps the record but not the key.
        merged.changeCombination(P(5, 6, 11))
        assertEquals(1, storedIndex(P(5, 6, 11), cloud).unretired?.size)
        assertFalse(indexHolds(P(5, 6, 11), cloud, keys(P(2, 3, 8)).indexKey))
        environment.local.fault = null
        assertEquals(2, open(P(5, 6, 11)).fileCount)
        assertTrue(environment.local.isAbsent(link))
    }

    @Test
    fun testChangingAnEmptiedVaultKeepsTheRecordOfItsKeyBlob() {
        val (vault, file, link, fault) = takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8))
        // Emptied while the blob is stuck, the vault is nothing but the record of it.
        environment.local.fault = fault
        vault.setKind(VaultKind.REGULAR)
        vault.delete(listOf(file.id))
        assertTrue(vault.isEmpty)
        assertEquals(1, storedIndex(P(0, 1, 6), environment.local).unretired?.size)
        // The same change is tried again: the blob can be neither removed nor overwritten still.
        assertThrowsError { vault.changeCombination(P(2, 3, 8)) }
        assertTrue(environment.local.exists(link))
        assertFalse(assertNotNull(storedIndex(P(0, 1, 6), environment.local).unretired).isEmpty(), "The only record of the blob")

        // It can be overwritten, not removed: it goes on holding nothing.
        environment.local.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id == link }
        open(P(0, 1, 6)).changeCombination(P(2, 3, 8))
        assertNull(attempt { BlobCipher.decrypt(environment.local.read(link), keys(P(0, 1, 6)).indexKey) })
        // XCTAssertNotEqual on Data: the bytes differ.
        assertFalse(
            BlobCipher.decrypt(environment.local.read(link), Vault.link(keys(P(2, 3, 8))).key)
                .contentEquals(keys(P(0, 1, 6)).indexKey),
        )
        assertEquals(1, environment.local.blobCount, "Only the blob that could not be removed")
    }

    // Several devices

    // Swift's `device(_:)` is `VaultTestCase.device`.

    @Test
    fun testAVaultOpenOnOneDeviceKeepsWhatAnotherAdds() {
        val (phone, mac) = device("phone") to device("mac")
        val first = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
            .importData("first".utf8, name = "a.txt", parentID = null)
        val onMac = Vault.open(combination = P(0, 1, 6), environment = mac)
        val onPhone = Vault.open(combination = P(0, 1, 6), environment = phone)
        val second = onPhone.importData("second".utf8, name = "b.txt", parentID = null)
        onPhone.delete(listOf(first.id))
        // The Mac saves what it has to what is there now.
        val third = onMac.importData("third".utf8, name = "b.txt", parentID = null)
        assertEquals("b 2.txt", third.name)
        assertEquals(setOf(second.id, third.id), onMac.allEntries().map { it.id }.toSet())
        assertBytes("second".utf8, onMac.data(second.id))
        // The phone shows it when it looks.
        assertTrue(onPhone.refresh())
        assertFalse(onPhone.refresh())
        assertEquals(setOf(second.id, third.id), onPhone.allEntries().map { it.id }.toSet())
        assertThrowsError(VaultException.EntryNotFound()) { onMac.rename(first.id, to = "gone.txt") }
        assertEquals(2, Vault.open(combination = P(0, 1, 6), environment = phone).fileCount)
    }

    @Test
    fun testAVaultThatLooksNewIsNotWrittenOverOneMadeElsewhere() {
        val (phone, mac) = device("phone") to device("mac")
        val onMac = Vault.open(combination = P(0, 1, 6), environment = mac, newVaultLocation = StorageLocation.CLOUD)
        assertFalse(onMac.isPersisted)
        val first = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
            .importData("first".utf8, name = "a.txt", parentID = null)
        onMac.importData("second".utf8, name = "b.txt", parentID = null)
        assertEquals(2, onMac.fileCount)
        assertBytes("first".utf8, onMac.data(first.id))
    }

    @Test
    fun testAVaultThatIsNoLongerThereIsNotWrittenAgain() {
        val (phone, mac) = device("phone") to device("mac")
        val vault = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
        val file = vault.importData("first".utf8, name = "a.txt", parentID = null)
        val onMac = Vault.open(combination = P(0, 1, 6), environment = mac)
        fun refuses(message: String) {
            val blobs = environment.cloud?.blobCount
            for (attempt in listOf<() -> Unit>(
                { onMac.importData("x".utf8, name = "x.txt", parentID = null) },
                { onMac.destroy() }, { onMac.changeCombination(P(10, 11, 16)) }, { onMac.relocate(StorageLocation.LOCAL) },
            )) {
                assertThrowsError(VaultException.ChangedElsewhere(), message) { attempt() }
            }
            assertEquals(blobs, environment.cloud?.blobCount, message)
        }
        val identity = onMac.identity
        vault.changeCombination(P(2, 3, 8))
        refuses("given another combination")
        assertEquals(identity, onMac.identity, "What is kept for it is still found by its name")
        assertEquals(identity, vault.identity)
        // Another vault is made where it was.
        val newer = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
        newer.importData("newer".utf8, name = "n.txt", parentID = null)
        refuses("another vault in its place")
        assertEquals(1, Vault.open(combination = P(0, 1, 6), environment = phone).fileCount)
        assertBytes("first".utf8, Vault.open(combination = P(2, 3, 8), environment = phone).data(file.id))
    }

    @Test
    fun testAVaultIsNotReportedDeletedWhileICloudIsGone() {
        val cloud = this.cloud
        val vault = open(P(0, 1, 6), new = StorageLocation.CLOUD)
        val file = vault.importData("first".utf8, name = "a.txt", parentID = null)
        // Signed out of iCloud: its whole folder is away.
        val away = File(root, "away")
        Files.move(cloud.root.toPath(), away.toPath())
        assertThrowsError(StoreException.CloudUnavailable()) { vault.destroy() }
        assertThrowsError(StoreException.CloudUnavailable()) { vault.rename(file.id, to = "b.txt") }
        Files.move(away.toPath(), cloud.root.toPath())
        assertBytes("first".utf8, vault.data(file.id))
        vault.destroy()
        assertEquals(0, cloud.blobCount)
    }

    @Test
    fun testAnEditOfContentsReplacedElsewhereKeepsBoth() {
        val (phone, mac) = device("phone") to device("mac")
        val note = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
            .importData("one".utf8, name = "note.md", parentID = null)
        val onMac = Vault.open(combination = P(0, 1, 6), environment = mac)
        val opened = onMac.contents(of = note.id)
        assertBytes("one".utf8, opened.data)
        Vault.open(combination = P(0, 1, 6), environment = phone).updateData("from the phone".utf8, note.id)
        // The note is still on screen on the Mac, as it was.
        var saved = onMac.updateData("from the Mac".utf8, note.id, editing = opened.contentID)
        assertEquals(note.id, saved.id)
        assertEquals(2, onMac.fileCount)
        val other = assertNotNull(onMac.allEntries().firstOrNull { it.id != note.id })
        assertEquals("note 2.md", other.name)
        assertBytes("from the phone".utf8, onMac.data(other.id))
        // Saved again from the same screen, it replaces its own.
        saved = onMac.updateData("from the Mac, again".utf8, note.id, editing = saved.contentID)
        assertEquals(2, onMac.fileCount)
        assertBytes("from the Mac, again".utf8, onMac.data(note.id))
        assertEquals(3, environment.cloud?.blobCount)
    }

    // Swift's `keepAsConflict(_:of:)` is `VaultTestCase.keepAsConflict`.

    @Test
    fun testVersionsTwoDevicesStoredAtTheSameTimeBecomeOne() {
        val (phone, mac) = device("phone") to device("mac")
        val cloud = this.cloud
        val locator = keys(P(0, 1, 6)).locator
        val onPhone = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
        val folder = onPhone.createFolder(name = "Old", parentID = null)
        val inside = onPhone.importData("inside".utf8, name = "i.txt", parentID = folder.id)
        val deleted = onPhone.importData("deleted".utf8, name = "d.txt", parentID = null)
        val edited = onPhone.importData("edited".utf8, name = "e.txt", parentID = null)
        val both = onPhone.importData("both".utf8, name = "both.txt", parentID = null)
        val common = cloud.read(locator)

        // The phone, without a connection.
        onPhone.delete(listOf(folder.id, deleted.id))
        onPhone.updateData("edited on the phone".utf8, edited.id)
        onPhone.updateData("both, on the phone".utf8, both.id)
        val fromPhone = onPhone.importData("phone".utf8, name = "new.txt", parentID = null)
        val phoneVersion = cloud.read(locator)
        // The Mac, at the same time, from what both had before.
        cloud.write(common, locator)
        val onMac = Vault.open(combination = P(0, 1, 6), environment = mac)
        onMac.updateData("both, on the Mac".utf8, both.id)
        val fromMac = onMac.importData("mac".utf8, name = "new.txt", parentID = null)
        val macVersion = cloud.read(locator)

        // Whichever of the two iCloud lets count, and whether it is found at an opening or while
        // the vault is open, the result is the same.
        for ((number, versions) in listOf(macVersion to phoneVersion, phoneVersion to macVersion).withIndex()) {
            val (winner, loser) = versions
            cloud.write(winner, locator)
            keepAsConflict(loser, of = P(0, 1, 6))
            val vault = if (number == 0) open(P(0, 1, 6)) else onMac
            if (number == 1) assertTrue(vault.refresh())
            assertTrue(cloud.conflicts(locator).isEmpty(), "Folded in, it is settled")
            val kept = assertNotNull(vault.allEntries().firstOrNull { it.name == "both 2.txt" })
            assertEquals(setOf(edited.id, both.id, kept.id, fromPhone.id, fromMac.id), vault.allEntries().map { it.id }.toSet())
            assertNull(vault.entry(inside.id))
            assertBytes("edited on the phone".utf8, vault.data(edited.id))
            // Sets of Data: compared as lists of bytes, which compare by content.
            assertEquals(
                setOf("both, on the phone".utf8.toList(), "both, on the Mac".utf8.toList()),
                setOf(vault.data(both.id).toList(), vault.data(kept.id).toList()),
            )
            assertBytes("mac".utf8, vault.data(fromMac.id))
            assertBytes("phone".utf8, vault.data(fromPhone.id))
            assertEquals(5, vault.allEntries().map { it.name }.toSet().size, "Names stay unique")
            cloud.conflictSource = null
        }
    }

    @Test
    fun testTwoVaultsMadeAtTheSameTimeUnderOneCombinationBecomeOne() {
        val (phone, mac) = device("phone") to device("mac")
        val cloud = this.cloud
        val locator = keys(P(0, 1, 6)).locator
        val first = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
            .importData("first".utf8, name = "a.txt", parentID = null)
        val phoneVersion = cloud.read(locator)
        cloud.remove(locator)
        val onMac = Vault.open(combination = P(0, 1, 6), environment = mac, newVaultLocation = StorageLocation.CLOUD)
        val second = onMac.importData("second".utf8, name = "a.txt", parentID = null)
        keepAsConflict(phoneVersion, of = P(0, 1, 6))
        assertTrue(onMac.refresh())
        assertEquals(setOf(first.id, second.id), onMac.allEntries().map { it.id }.toSet())
        assertBytes("first".utf8, open(P(0, 1, 6)).data(first.id))
        assertEquals(2, onMac.identities.size)
    }

    @Test
    fun testAVersionThatCannotBeReadIsNotThrownAway() {
        val cloud = this.cloud
        val locator = keys(P(0, 1, 6)).locator
        val vault = open(P(0, 1, 6), new = StorageLocation.CLOUD)
        val first = vault.importData("first".utf8, name = "a.txt", parentID = null)
        var other = vault.importData("other".utf8, name = "b.txt", parentID = null)
        val version = cloud.read(locator)
        vault.delete(listOf(first.id))
        other = assertNotNull(vault.entry(other.id))

        var isThere = true
        var isReadable = false
        cloud.conflictSource = { id ->
            if (id == locator && isThere) {
                listOf(
                    BlobStore.Conflict(
                        read = { if (isReadable) version else throw StoreException.DownloadTimedOut() }, settle = { isThere = false },
                    ),
                )
            } else {
                emptyList()
            }
        }
        // What would take it away waits until it has been read.
        assertThrowsError(StoreException.DownloadTimedOut()) { vault.changeCombination(P(2, 3, 8)) }
        assertThrowsError(StoreException.DownloadTimedOut()) { vault.relocate(StorageLocation.LOCAL) }
        vault.delete(listOf(other.id))
        assertTrue(cloud.exists(locator), "The index stays for as long as the version does")
        assertTrue(open(P(0, 1, 6)).isEmpty)
        assertTrue(isThere)
        isReadable = true
        assertTrue(open(P(0, 1, 6)).isEmpty, "Everything it lists was deleted")
        assertFalse(isThere)
        assertFalse(cloud.exists(locator))
    }

    // Swift's `asNewerVersion(_:keys:)` is `VaultTestCase.asNewerVersion`.

    @Test
    fun testAMergeThatCouldNotBeStoredHidesNothingAnotherDeviceStored() {
        val (phone, mac) = device("phone") to device("mac")
        val cloud = this.cloud
        val locator = keys(P(0, 1, 6)).locator
        val onPhone = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
        onPhone.importData("first".utf8, name = "a.txt", parentID = null)
        val onMac = Vault.open(combination = P(0, 1, 6), environment = mac)
        val earlier = cloud.read(locator)
        val folder = onPhone.createFolder(name = "New", parentID = null)
        // iCloud keeps a version besides the index, and the index cannot be written when the Mac
        // comes to fold it in.
        keepAsConflict(earlier, of = P(0, 1, 6))
        cloud.fault = { operation, id -> operation == BlobStore.Operation.WRITE && id == locator }
        assertThrowsError { onMac.relocate(StorageLocation.LOCAL) }
        cloud.fault = null
        // What the Mac saves next is saved to what the phone stored.
        onMac.importData("second".utf8, name = "b.txt", parentID = null)
        assertNotNull(onMac.entry(folder.id))
        assertNotNull(Vault.open(combination = P(0, 1, 6), environment = phone).entry(folder.id))
    }

    @Test
    fun testTheSameEditInSeveralVersionsIsTakenInOnce() {
        val (phone, mac) = device("phone") to device("mac")
        val cloud = this.cloud
        val locator = keys(P(0, 1, 6)).locator
        val onPhone = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
        val both = onPhone.importData("both".utf8, name = "both.txt", parentID = null)
        val common = cloud.read(locator)
        // Two versions from the phone, both with its edit.
        onPhone.updateData("on the phone".utf8, both.id, thumbnail = "t".utf8)
        val first = cloud.read(locator)
        val extra = onPhone.importData("extra".utf8, name = "extra.txt", parentID = null)
        val second = cloud.read(locator)
        // The Mac's edit of the same file is the one that counts.
        cloud.write(common, locator)
        Vault.open(combination = P(0, 1, 6), environment = mac).updateData("on the Mac".utf8, both.id)
        keepAsConflict(first, second, of = P(0, 1, 6))

        val vault = open(P(0, 1, 6))
        assertTrue(cloud.conflicts(locator).isEmpty())
        val kept = assertNotNull(vault.allEntries().firstOrNull { it.name == "both 2.txt" })
        assertEquals(setOf(both.id, kept.id, extra.id), vault.allEntries().map { it.id }.toSet())
        assertEquals(5, cloud.blobCount, "One index, three files and a thumbnail")
        // Each has contents of its own: deleting one takes nothing from another.
        vault.delete(listOf(kept.id))
        assertBytes("on the Mac".utf8, vault.data(both.id))
        assertBytes("extra".utf8, vault.data(extra.id))
        assertEquals(3, cloud.blobCount)
    }

    @Test
    fun testWhatAnEmptiedVersionDeletedStaysDeleted() {
        val (phone, mac) = device("phone") to device("mac")
        val cloud = this.cloud
        val locator = keys(P(0, 1, 6)).locator
        val onPhone = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
        val folder = onPhone.createFolder(name = "Old", parentID = null)
        val common = cloud.read(locator)
        // The phone deletes the last thing in the vault. Its index cannot be removed, and stays
        // with nothing in it but the record of that.
        cloud.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id == locator }
        onPhone.delete(listOf(folder.id))
        cloud.fault = null
        val emptied = cloud.read(locator)
        assertTrue(storedIndex(P(0, 1, 6), cloud).isBlank)
        // The Mac added a file at the same time, and its version is the one that counts.
        cloud.write(common, locator)
        val onMac = Vault.open(combination = P(0, 1, 6), environment = mac)
        val added = onMac.importData("added".utf8, name = "a.txt", parentID = null)
        keepAsConflict(emptied, of = P(0, 1, 6))
        assertTrue(onMac.refresh())
        assertTrue(cloud.conflicts(locator).isEmpty())
        assertEquals(listOf(added.id), onMac.allEntries().map { it.id })
        assertEquals(listOf(added.id), open(P(0, 1, 6)).allEntries().map { it.id })

        // With nothing added, nothing is left of the vault.
        cloud.write(common, locator)
        keepAsConflict(emptied, of = P(0, 1, 6))
        assertTrue(open(P(0, 1, 6)).isEmpty)
        assertFalse(cloud.exists(locator))
    }

    @Test
    fun testAnEditElsewhereDoesNotUndoARenameOrAMove() {
        val (phone, mac) = device("phone") to device("mac")
        val cloud = this.cloud
        val locator = keys(P(0, 1, 6)).locator
        val onPhone = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
        val file = onPhone.importData("original".utf8, name = "original.txt", parentID = null)
        val common = cloud.read(locator)
        onPhone.updateData("edited".utf8, file.id)
        val edit = cloud.read(locator)
        // The Mac renames and moves it, and its version is the one that counts.
        cloud.write(common, locator)
        val onMac = Vault.open(combination = P(0, 1, 6), environment = mac)
        val folder = onMac.createFolder(name = "Papers", parentID = null)
        onMac.rename(file.id, to = "renamed.txt")
        onMac.move(listOf(file.id), to = folder.id)
        keepAsConflict(edit, of = P(0, 1, 6))

        assertTrue(onMac.refresh())
        for (vault in listOf(onMac, open(P(0, 1, 6)))) {
            assertEquals(1, vault.fileCount)
            val entry = assertNotNull(vault.entry(file.id))
            assertEquals("renamed.txt", entry.name)
            assertEquals(folder.id, entry.parentID)
            assertBytes("edited".utf8, vault.data(file.id))
        }
    }

    @Test
    fun testAKindIsNotGivenToAVaultThatArrivedMeanwhile() {
        val (phone, mac) = device("phone") to device("mac")
        val cloud = this.cloud
        val combinations = listOf(P(0, 1, 6), P(2, 3, 8), P(3, 4, 9), P(5, 6, 11))
        for ((number, combination) in combinations.withIndex()) {
            val kind = if (number < 2) VaultKind.DECOY else VaultKind.PRIMARY
            // Unused when it is opened, whether it is to be kept in iCloud or on the device.
            val new = Vault.open(
                combination = combination, environment = mac,
                newVaultLocation = if (number % 2 == 0) StorageLocation.CLOUD else StorageLocation.LOCAL,
            )
            assertFalse(new.isPersisted)
            val file = Vault.open(combination = combination, environment = phone, newVaultLocation = StorageLocation.CLOUD)
                .importData("regular".utf8, name = "a.txt", parentID = null)
            assertThrowsError(VaultException.CombinationInUse(), "$number") { new.claim(kind) }
            val stored = Vault.open(combination = combination, environment = phone)
            assertEquals(VaultKind.REGULAR, stored.kind, "$number")
            assertBytes("regular".utf8, stored.data(file.id))
            assertEquals(0, mac.local.blobCount)
        }
        // The same for a vault another device stored under a secret of its own.
        val secrets = listOf(environment.installSecrets[0], ByteArray(32) { 1 })
        val both = VaultEnvironment(local = mac.local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        val alone = VaultEnvironment(local = phone.local, cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf)
        val new = Vault.open(combination = P(4, 5, 10), environment = both, newVaultLocation = StorageLocation.CLOUD)
        Vault.open(combination = P(4, 5, 10), environment = alone, newVaultLocation = StorageLocation.CLOUD).importData("regular".utf8, name = "a.txt", parentID = null)
        assertThrowsError(VaultException.CombinationInUse()) { new.claim(VaultKind.DECOY) }
        assertEquals(VaultKind.REGULAR, Vault.open(combination = P(4, 5, 10), environment = alone).kind)
        // A combination that is still unused is taken.
        Vault.open(combination = P(10, 11, 16), environment = both, newVaultLocation = StorageLocation.CLOUD).claim(VaultKind.DECOY)
        assertEquals(VaultKind.DECOY, Vault.open(combination = P(10, 11, 16), environment = both).kind)
    }

    @Test
    fun testDeletionReadsEverythingItWouldRemoveFirst() {
        val cloud = this.cloud
        val keys = keys(P(0, 1, 6))
        val vault = open(P(0, 1, 6), new = StorageLocation.CLOUD)
        val file = vault.importData("first".utf8, name = "a.txt", parentID = null)
        val stored = cloud.read(keys.locator)
        val blobs = cloud.blobCount
        fun refuses(expected: Throwable, message: String) {
            assertThrowsError(expected, message) { vault.destroy() }
            assertEquals(blobs, cloud.blobCount, message)
            assertBytes(stored, attempt { cloud.read(keys.locator) }, message)
            assertBytes("first".utf8, attempt { vault.data(file.id) }, message)
        }
        // Another device stored a version at the same time, with a later version of the app.
        keepAsConflict(asNewerVersion(stored, keys = keys), of = P(0, 1, 6))
        refuses(VaultException.NewerVersion(), "a newer version beside the index")
        // One that cannot be read to tell.
        cloud.conflictSource = { id ->
            if (id == keys.locator) listOf(BlobStore.Conflict(read = { throw StoreException.DownloadTimedOut() }, settle = {})) else emptyList()
        }
        refuses(StoreException.DownloadTimedOut(), "a version that cannot be read")
        cloud.conflictSource = null
        // A copy on the device, left by a merge, that a later version of the app has written since.
        val copy = asNewerVersion(stored, keys = keys)
        environment.local.write(copy, keys.locator)
        refuses(VaultException.NewerVersion(), "a newer copy on the device")
        assertBytes(copy, environment.local.read(keys.locator))
        environment.local.remove(keys.locator)
        // What is damaged past reading tells nothing, and goes with the rest.
        keepAsConflict(ByteArray(64), of = P(0, 1, 6))
        vault.destroy()
        assertEquals(0, cloud.blobCount)
    }

    private inline fun <T> attempt(body: () -> T): T? = try {
        body()
    } catch (e: Exception) {
        null
    }
}

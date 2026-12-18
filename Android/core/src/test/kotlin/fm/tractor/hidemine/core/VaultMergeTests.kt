package fm.tractor.hidemine.core

import org.junit.Assume
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * Port of the part of `VaultTests` (HideMineCoreTests.swift) about iCloud arriving late and the
 * copies a merge or a move leaves behind, deletion that cannot finish, and the key blob and
 * marks of a change of combination.
 */
internal class VaultMergeTests : VaultTestCase() {
    @Test
    fun testAVaultOpenedWithoutICloudIsJoinedWithItsICloudCopy() {
        val inCloud = open(P(0, 1, 6), new = StorageLocation.CLOUD)
        inCloud.claim(VaultKind.PRIMARY)
        val folder = inCloud.createFolder(name = "Trips", parentID = null)
        val first = inCloud.importData("first".utf8, name = "a.txt", parentID = folder.id)
        inCloud.importData("top".utf8, name = "a.txt", parentID = null)
        val cloud = assertNotNull(environment.cloud)

        // iCloud is not reachable: the combination opens what looks like a new, empty vault.
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val empty = Vault.open(combination = P(0, 1, 6), environment = offline, newVaultLocation = StorageLocation.CLOUD)
        assertFalse(empty.isPersisted)
        assertThrowsError { empty.relocate(StorageLocation.CLOUD) }
        // When iCloud arrives the open vault shows what was there all along, and can be moved.
        assertTrue(empty.attachCloud(cloud, newVaultLocation = StorageLocation.CLOUD))
        assertBytes("first".utf8, empty.data(first.id))
        assertEquals(VaultKind.PRIMARY, empty.kind)
        assertEquals(StorageLocation.CLOUD, empty.location)

        // Something is added before iCloud arrives: a second index for the same combination.
        val split = Vault.open(combination = P(0, 1, 6), environment = offline)
        val second = split.importData("second".utf8, name = "a.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8))
        assertEquals(3, environment.local.blobCount)
        assertTrue(split.attachCloud(cloud))
        assertEquals(StorageLocation.CLOUD, split.location)
        assertEquals(0, environment.local.blobCount)
        assertBytes("first".utf8, split.data(first.id))
        assertBytes("second".utf8, split.data(second.id))
        assertBytes("t".utf8, split.thumbnailData(second.id))
        assertEquals("a 2.txt", split.entry(second.id)?.name, "Names stay unique within a folder")
        split.relocate(StorageLocation.LOCAL)
        split.relocate(StorageLocation.CLOUD)

        // The same thing found at the next opening instead of while open.
        val again = Vault.open(combination = P(0, 1, 6), environment = offline)
        val third = again.importData("third".utf8, name = "c.txt", parentID = null)
        val joined = open(P(0, 1, 6))
        assertEquals(StorageLocation.CLOUD, joined.location)
        assertEquals(VaultKind.PRIMARY, joined.kind)
        assertEquals(4, joined.fileCount)
        assertBytes("third".utf8, joined.data(third.id))
        assertBytes("second".utf8, joined.data(second.id))
        assertEquals(0, environment.local.blobCount)
        assertEquals(4, open(P(0, 1, 6)).fileCount)

        // A vault that was never in iCloud just learns that iCloud is there.
        val plain = Vault.open(combination = P(3, 4, 9), environment = offline)
        plain.importData("x".utf8, name = "x.txt", parentID = null)
        assertFalse(plain.attachCloud(cloud, newVaultLocation = StorageLocation.CLOUD))
        assertEquals(StorageLocation.LOCAL, plain.location)
        plain.relocate(StorageLocation.CLOUD)
        assertEquals(StorageLocation.CLOUD, open(P(3, 4, 9)).location)
    }

    @Test
    fun testICloudArrivingLateIsLookedThroughUnderEveryInstallSecret() {
        val cloud = assertNotNull(environment.cloud)
        val inCloud = open(P(0, 1, 6), new = StorageLocation.CLOUD)
        val first = inCloud.importData("first".utf8, name = "a.txt", parentID = null)
        // A second secret appears and sorts first, and iCloud is not there yet.
        val secrets = listOf(ByteArray(32) { 1 }, environment.installSecrets[0])
        environment = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = secrets, kdf = environment.kdf)

        val late = Vault.open(combination = P(0, 1, 6), environment = offline)
        assertFalse(late.isPersisted)
        assertTrue(late.attachCloud(cloud))
        assertBytes("first".utf8, late.data(first.id))
        assertEquals(StorageLocation.CLOUD, late.location)
        // It goes on under the secret it was found with.
        late.changeCombination(P(2, 3, 8))
        assertBytes("first".utf8, open(P(2, 3, 8)).data(first.id))
        assertFalse(open(P(0, 1, 6)).isPersisted)

        // What was added before iCloud came joins it there, under that secret too.
        val split = Vault.open(combination = P(2, 3, 8), environment = offline)
        val second = split.importData("second".utf8, name = "b.txt", parentID = null)
        assertTrue(split.attachCloud(cloud))
        assertEquals(2, split.fileCount)
        assertEquals(0, environment.local.blobCount)
        val joined = open(P(2, 3, 8))
        assertBytes("first".utf8, joined.data(first.id))
        assertBytes("second".utf8, joined.data(second.id))

        // A combination changed before iCloud came leads to nothing the old one did.
        val changed = Vault.open(combination = P(2, 3, 8), environment = offline)
        changed.changeCombination(P(4, 5, 10))
        assertFalse(changed.attachCloud(cloud))
        assertTrue(changed.isEmpty)
    }

    @Test
    fun testDeletionSaysWhenDataIsStillThere() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)

        // The index cannot be removed: the vault is still there, and says so.
        environment.local.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id == index }
        assertThrowsError(VaultException.DeletionFailed()) { vault.destroy() }
        assertBytes("secret".utf8, open(P(0, 1, 6)).data(file.id))
        assertThrowsError(VaultException.DeletionFailed()) { vault.relocate(StorageLocation.CLOUD) }
        assertEquals(StorageLocation.LOCAL, vault.location)
        assertEquals(2, environment.cloud?.blobCount, "The copy stored in iCloud stays, to be folded in at the next opening")
        assertThrowsError(VaultException.DeletionIncomplete()) { environment.destroyAllData() }

        // A file's data cannot be removed: the vault is gone, but not everything left storage.
        val again = open(P(0, 1, 6))
        again.importData("more".utf8, name = "b.txt", parentID = null)
        environment.local.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id != index }
        assertThrowsError(VaultException.DeletionIncomplete()) { again.destroy() }
        assertFalse(open(P(0, 1, 6)).isPersisted)
        environment.local.fault = null
        environment.destroyAllData()

        // An emptied vault whose index cannot be removed must not keep listing what was deleted.
        val regular = open(P(2, 3, 8))
        val only = regular.importData("x".utf8, name = "x.txt", parentID = null)
        environment.local.fault = { operation, _ -> operation == BlobStore.Operation.REMOVE }
        regular.delete(listOf(only.id))
        assertTrue(open(P(2, 3, 8)).isEmpty)

        // The old combination must not keep opening the list of files after a change.
        environment.local.fault = null
        val rekeyed = open(P(3, 4, 9))
        rekeyed.claim(VaultKind.DECOY)
        val kept = rekeyed.importData("kept".utf8, name = "k.txt", parentID = null)
        environment.local.fault = { operation, _ -> operation == BlobStore.Operation.REMOVE }
        rekeyed.changeCombination(P(10, 11, 16))
        environment.local.fault = null
        assertTrue(open(P(3, 4, 9)).isEmpty)
        assertBytes("kept".utf8, open(P(10, 11, 16)).data(kept.id))
    }

    @Test
    fun testAFailedICloudMergeLeavesTheDeviceVaultReadable() {
        val inCloud = open(P(0, 1, 6), new = StorageLocation.CLOUD)
        inCloud.claim(VaultKind.PRIMARY)
        val cloud = assertNotNull(environment.cloud)
        val cloudIndex = indexBlob(cloud)
        val first = inCloud.importData("first".utf8, name = "a.txt", parentID = null)

        // Opened while iCloud is unreachable, and something is added on the device.
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val split = Vault.open(combination = P(0, 1, 6), environment = offline)
        val second = split.importData("second".utf8, name = "b.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8))
        val onDevice = environment.local.blobCount
        val inICloud = cloud.blobCount

        // iCloud arrives, but the merged index cannot be written there.
        cloud.fault = { operation, id -> operation == BlobStore.Operation.WRITE && id == cloudIndex }
        assertThrowsError { split.attachCloud(cloud) }
        assertEquals(StorageLocation.LOCAL, split.location)
        assertBytes("second".utf8, split.data(second.id))
        assertBytes("t".utf8, split.thumbnailData(second.id))
        assertEquals(onDevice, environment.local.blobCount, "The device keeps everything until the merge is stored")
        assertEquals(inICloud, cloud.blobCount, "Nothing is left behind in iCloud")
        assertBytes("second".utf8, Vault.open(combination = P(0, 1, 6), environment = offline).data(second.id))
        // Found at opening instead, it fails the same way and harms nothing.
        assertThrowsError { open(P(0, 1, 6)) }
        assertBytes("second".utf8, Vault.open(combination = P(0, 1, 6), environment = offline).data(second.id))
        assertEquals(onDevice, environment.local.blobCount)

        // Once iCloud can be written, the same open vault joins it.
        cloud.fault = null
        assertTrue(split.attachCloud(cloud))
        assertEquals(StorageLocation.CLOUD, split.location)
        assertBytes("first".utf8, split.data(first.id))
        assertBytes("second".utf8, split.data(second.id))
        assertEquals(0, environment.local.blobCount)
        assertEquals(2, open(P(0, 1, 6)).fileCount)
    }

    @Test
    fun testAVaultDeletedAfterAMergeLeftACopyBehindDoesNotReopen() {
        val (vault, first, second, offline, index) = mergedLeavingTheDeviceCopy(P(0, 1, 6))
        assertBytes("second".utf8, Vault.open(combination = P(0, 1, 6), environment = offline).data(second.id))

        // While the vault's own index cannot be removed, nothing at all is deleted: not the copy
        // on the device either, which holds a file of its own by now.
        val copy = Vault.open(combination = P(0, 1, 6), environment = offline)
        val only = copy.importData("only on the device".utf8, name = "c.txt", parentID = null)
        val cloud = assertNotNull(environment.cloud)
        cloud.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id == index }
        assertThrowsError(VaultException.DeletionFailed()) { vault.destroy() }
        cloud.fault = null
        assertBytes("first".utf8, vault.data(first.id), "Nothing was deleted")
        assertBytes("only on the device".utf8, Vault.open(combination = P(0, 1, 6), environment = offline).data(only.id))

        // While the copy on the device cannot be removed, the vault is not reported as deleted:
        // its own part is gone, and it goes on as the copy that is still there.
        environment.local.fault = { _, id -> id == index }
        assertThrowsError(VaultException.DeletionFailed()) { vault.destroy() }
        environment.local.fault = null
        assertEquals(0, cloud.blobCount)
        assertEquals(StorageLocation.LOCAL, vault.location)
        assertNull(vault.entry(first.id))
        assertBytes("second".utf8, vault.data(second.id))
        assertBytes("only on the device".utf8, vault.data(only.id))

        vault.destroy()
        assertFalse(Vault.open(combination = P(0, 1, 6), environment = offline).isPersisted, "The device copy must not open again")
        assertFalse(open(P(0, 1, 6)).isPersisted)
        assertEquals(0, environment.local.blobCount)
        assertEquals(0, environment.cloud?.blobCount)
    }

    @Test
    fun testACopyLeftBehindByAMergeIsNotFoldedInTwice() {
        val (vault, first, second, _, _) = mergedLeavingTheDeviceCopy(P(0, 1, 6))
        // What is deleted or changed in iCloud afterwards must not come back from the old copy.
        vault.delete(listOf(second.id))
        vault.updateData("first, changed".utf8, first.id)

        val reopened = open(P(0, 1, 6))
        assertNull(reopened.entry(second.id))
        assertEquals(1, reopened.fileCount)
        assertBytes("first, changed".utf8, reopened.data(first.id))
        assertEquals(0, environment.local.blobCount, "The old copy is cleared away")
        assertEquals(1, open(P(0, 1, 6)).fileCount)
    }

    @Test
    fun testAnEditMadeOnACopyLeftBehindByAMergeIsKept() {
        val (_, first, second, offline, _) = mergedLeavingTheDeviceCopy(P(0, 1, 6))
        // Offline again, the copy on the device is opened and a file in it is changed.
        val copy = Vault.open(combination = P(0, 1, 6), environment = offline)
        copy.updateData("second, newer on the device".utf8, second.id)
        val third = copy.importData("third".utf8, name = "c.txt", parentID = null)

        // Back online both versions of the changed file are there, and nothing else is lost.
        val reopened = open(P(0, 1, 6))
        assertEquals(StorageLocation.CLOUD, reopened.location)
        assertEquals(4, reopened.fileCount)
        assertBytes("first".utf8, reopened.data(first.id))
        assertBytes("second".utf8, reopened.data(second.id))
        assertBytes("third".utf8, reopened.data(third.id))
        val other = assertNotNull(reopened.allEntries().firstOrNull { it.name == "b 2.txt" })
        assertBytes("second, newer on the device".utf8, reopened.data(other.id))
        assertEquals(0, environment.local.blobCount)
        assertEquals(4, open(P(0, 1, 6)).fileCount)
    }

    @Test
    fun testACopyFoldedInMoreThanOnceNeverSharesItsDataBetweenTwoItems() {
        val (_, _, second, offline, index) = mergedLeavingTheDeviceCopy(P(0, 1, 6))
        val stuck: (BlobStore.Operation, String) -> Boolean = { _, id -> id == index }

        // Offline, a file is changed in the copy; folded in, both versions are kept. The copy
        // cannot be cleared away this time either.
        Vault.open(combination = P(0, 1, 6), environment = offline).updateData("second, newer".utf8, second.id)
        environment.local.fault = stuck
        assertEquals(3, open(P(0, 1, 6)).fileCount)
        environment.local.fault = null

        // Something unrelated changes in the copy, so it is folded in once more.
        Vault.open(combination = P(0, 1, 6), environment = offline).importData("unrelated".utf8, name = "z.txt", parentID = null)
        environment.local.fault = stuck
        val joined = open(P(0, 1, 6))
        environment.local.fault = null
        assertEquals(4, joined.fileCount, "The newer version must not be brought in a second time")

        // Deleting the newer version leaves everything else readable.
        val newer = assertNotNull(joined.allEntries().firstOrNull { it.name == "b 2.txt" })
        assertBytes("second, newer".utf8, joined.data(newer.id))
        joined.delete(listOf(newer.id))
        for (entry in joined.allEntries()) assertNoThrow(entry.name) { joined.data(entry.id) }
        assertBytes("second".utf8, joined.data(second.id))
        assertEquals(3, joined.fileCount)
    }

    @Test
    fun testAMoveToICloudThatCannotTakeTheDevicesIndexAwayLeavesBothCopiesWhole() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8))
        val cloud = assertNotNull(environment.cloud)

        // The index at the source cannot be removed. The one just stored in iCloud is not taken
        // away again: another device may have saved to it by then.
        environment.local.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id == index }
        var withdrawing = false
        cloud.fault = { operation, id ->
            if (operation == BlobStore.Operation.REMOVE && id == index) withdrawing = true
            false
        }
        assertFalse(vault.hasCopyInCloud)
        assertThrowsError(VaultException.DeletionFailed()) { vault.relocate(StorageLocation.CLOUD) }
        assertFalse(withdrawing)
        environment.local.fault = null
        cloud.fault = null
        assertEquals(StorageLocation.LOCAL, vault.location)
        assertTrue(vault.hasCopyInCloud, "Which is what the user is told with the failure")
        assertBytes("secret".utf8, vault.data(file.id))

        // Seen without the device's copy, the destination is whole, not a list of missing files.
        val elsewhere = VaultEnvironment(
            local = BlobStore(File(root, "elsewhere")), cloud = cloud,
            installSecrets = environment.installSecrets, kdf = environment.kdf,
        )
        val there = Vault.open(combination = P(0, 1, 6), environment = elsewhere)
        assertBytes("secret".utf8, there.data(file.id))
        assertBytes("t".utf8, there.thumbnailData(file.id))

        // The move is tried again and fails earlier this time: its index cannot be stored. The
        // copy that was already at the destination must stay whole.
        cloud.fault = { operation, id -> operation == BlobStore.Operation.WRITE && id == index }
        assertThrowsError { vault.relocate(StorageLocation.CLOUD) }
        cloud.fault = null
        assertEquals(StorageLocation.LOCAL, vault.location)
        assertBytes("secret".utf8, vault.data(file.id))
        val still = Vault.open(combination = P(0, 1, 6), environment = elsewhere)
        assertBytes("secret".utf8, still.data(file.id))
        assertBytes("t".utf8, still.thumbnailData(file.id))

        // Tried again once more, everything reaches iCloud, but the device's own index can be
        // neither removed nor emptied. A hideout that still opens on the device has not moved.
        environment.local.fault = { _, id -> id == index }
        assertThrowsError(VaultException.DeletionFailed()) { vault.relocate(StorageLocation.CLOUD) }
        environment.local.fault = null
        assertEquals(StorageLocation.LOCAL, vault.location)
        assertBytes("secret".utf8, vault.data(file.id))
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        assertBytes("secret".utf8, Vault.open(combination = P(0, 1, 6), environment = offline).data(file.id))

        // A third try goes through, leaving one copy with nothing extra.
        val added = vault.importData("added since".utf8, name = "b.txt", parentID = null)
        vault.relocate(StorageLocation.CLOUD)
        assertEquals(0, environment.local.blobCount)
        assertEquals(4, cloud.blobCount)
        assertFalse(vault.hasCopyInCloud, "It is the vault that is in iCloud now, not a copy")
        val joined = open(P(0, 1, 6))
        assertEquals(StorageLocation.CLOUD, joined.location)
        assertEquals(2, joined.fileCount)
        assertBytes("secret".utf8, joined.data(file.id))
        assertBytes("added since".utf8, joined.data(added.id))
    }

    @Test
    fun testMovingAgainKeepsWhatWasAddedToTheCopyAtTheDestination() {
        // A vault in iCloud whose move to the device could take neither index away.
        val vault = open(P(0, 1, 6), new = StorageLocation.CLOUD)
        vault.claim(VaultKind.PRIMARY)
        val cloud = assertNotNull(environment.cloud)
        val index = indexBlob(cloud)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        cloud.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id == index }
        var withdrawing = false
        environment.local.fault = { operation, id ->
            if (id != index) {
                false
            } else {
                if (operation == BlobStore.Operation.REMOVE) withdrawing = true
                withdrawing
            }
        }
        assertThrowsError(VaultException.DeletionFailed()) { vault.relocate(StorageLocation.LOCAL) }
        cloud.fault = null
        environment.local.fault = null
        assertEquals(StorageLocation.CLOUD, vault.location)

        // The copy on the device is used on its own, offline, and gains a file.
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val added = Vault.open(combination = P(0, 1, 6), environment = offline)
            .importData("only in the copy".utf8, name = "b.txt", parentID = null)

        // The move is tried again from the vault in iCloud, and this time it goes through.
        vault.relocate(StorageLocation.LOCAL)
        assertEquals(StorageLocation.LOCAL, vault.location)
        assertBytes("secret".utf8, vault.data(file.id))
        assertBytes("only in the copy".utf8, vault.data(added.id))
        assertEquals(0, cloud.blobCount)
        assertEquals(3, environment.local.blobCount)
        val reopened = open(P(0, 1, 6))
        assertEquals(StorageLocation.LOCAL, reopened.location)
        assertEquals(2, reopened.fileCount)
        assertBytes("only in the copy".utf8, reopened.data(added.id))
    }

    @Test
    fun testTwoCopiesLeftByAMoveBecomeOneVaultWhenBothAreInView() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8))
        val cloud = assertNotNull(environment.cloud)
        environment.local.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id == index }
        var withdrawing = false
        cloud.fault = { operation, id ->
            if (id != index) {
                false
            } else {
                if (operation == BlobStore.Operation.REMOVE) withdrawing = true
                withdrawing
            }
        }
        assertThrowsError(VaultException.DeletionFailed()) { vault.relocate(StorageLocation.CLOUD) }
        environment.local.fault = null
        cloud.fault = null

        val joined = open(P(0, 1, 6))
        assertEquals(1, joined.fileCount)
        assertBytes("secret".utf8, joined.data(file.id))
        assertEquals(0, environment.local.blobCount)
        assertEquals(3, cloud.blobCount)
    }

    @Test
    fun testAnIndexLeftUnderTheNewCombinationIsRemovedAsSoonAsStorageAllows() {
        // By the next change saved in the open vault.
        val (first, file, _, _, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        first.rename(file.id, to = "b.txt")
        assertFalse(open(P(2, 3, 8)).isPersisted, "The new combination must open nothing")
        assertEquals("b.txt", open(P(0, 1, 6)).entry(file.id)?.name)

        // By the next opening, even though nothing could be written once storage began to fail:
        // what was about to be written had been noted before.
        val (_, other, _, _, _) = leftOpeningWithBoth(P(5, 6, 11), P(7, 8, 13))
        val reopened = open(P(5, 6, 11))
        assertFalse(open(P(7, 8, 13)).isPersisted)
        assertBytes("secret".utf8, reopened.data(other.id))

        // By trying the change again, which then goes through.
        val (third, last, _, _, _) = leftOpeningWithBoth(P(10, 11, 16), P(12, 13, 18))
        third.changeCombination(P(12, 13, 18))
        assertFalse(open(P(10, 11, 16)).isPersisted)
        assertBytes("secret".utf8, open(P(12, 13, 18)).data(last.id))
    }

    @Test
    fun testCleaningUpAfterACombinationChangeNeverTouchesAVaultMadeLater() {
        val (_, _, index, _, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // At the next opening the stray index is removed, but the vault cannot save that it was.
        environment.local.fault = { operation, id -> operation == BlobStore.Operation.WRITE && id == index }
        open(P(0, 1, 6))
        environment.local.fault = null
        assertFalse(open(P(2, 3, 8)).isPersisted)

        // The combination is free again, and a new vault is made under it.
        val fresh = open(P(2, 3, 8))
        val mine = fresh.importData("another vault".utf8, name = "x.txt", parentID = null)

        // The first vault still carries its note. It must see that what is there now is not
        // what the note was about.
        val original = open(P(0, 1, 6))
        assertBytes("another vault".utf8, open(P(2, 3, 8)).data(mine.id))
        assertThrowsError(VaultException.CombinationInUse()) { original.changeCombination(P(2, 3, 8)) }
        assertBytes("another vault".utf8, open(P(2, 3, 8)).data(mine.id))
        original.destroy()
        assertBytes("another vault".utf8, open(P(2, 3, 8)).data(mine.id))
        assertEquals(1, open(P(2, 3, 8)).fileCount)
    }

    @Test
    fun testTheCopyLeftByAnUnfinishedCombinationChangeOpensTheOriginal() {
        val (_, file, _, stray, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // Storage still will not let the stray index go, and the hideout is used through the new
        // combination. Both indexes list the same files: an edit must not pull one from under
        // the other.
        environment.local.fault = { _, id -> id == stray }
        val viaNew = open(P(2, 3, 8))
        viaNew.updateData("changed through the new combination".utf8, file.id)
        val added = viaNew.importData("added through it".utf8, name = "b.txt", parentID = null)
        assertBytes("changed through the new combination".utf8, open(P(0, 1, 6)).data(file.id))
        assertBytes("added through it".utf8, open(P(0, 1, 6)).data(added.id))
        assertBytes("changed through the new combination".utf8, open(P(2, 3, 8)).data(file.id))
        environment.local.fault = null

        // Once storage allows, the stray index goes and one combination is left.
        open(P(0, 1, 6))
        assertFalse(open(P(2, 3, 8)).isPersisted)
        val original = open(P(0, 1, 6))
        assertEquals(2, original.fileCount)
        for (entry in original.allEntries()) assertNoThrow(entry.name) { original.data(entry.id) }
    }

    @Test
    fun testTheCopyLeftByAnUnfinishedChangeLeadsToTheOriginalWhenICloudArrivesLate() {
        val (_, file, _, stray, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud = true)
        val cloud = assertNotNull(environment.cloud)
        cloud.fault = { _, id -> id == stray }

        // The new combination is entered while iCloud is away: an empty hideout, to which
        // something is added. Then iCloud arrives with the copy the change left behind.
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val late = Vault.open(combination = P(2, 3, 8), environment = offline)
        assertFalse(late.isPersisted)
        val added = late.importData("added before iCloud came".utf8, name = "b.txt", parentID = null)
        assertTrue(late.attachCloud(cloud))
        late.updateData("changed through the new combination".utf8, file.id)
        cloud.fault = null

        // It became the original hideout: one list of the files, with nothing pulled from under it.
        val original = open(P(0, 1, 6))
        assertBytes("changed through the new combination".utf8, original.data(file.id))
        assertBytes("added before iCloud came".utf8, original.data(added.id))
        for (entry in original.allEntries()) assertNoThrow(entry.name) { original.data(entry.id) }
        assertEquals(0, environment.local.blobCount, "What was added on the device moved into the hideout")
        assertFalse(open(P(2, 3, 8)).isPersisted)
    }

    @Test
    fun testAnOriginalThatCannotBeReadIsNotGuessedAway() {
        Assume.assumeFalse("Permissions do not hold back the superuser", System.getProperty("user.name") == "root")
        val (_, file, index, stray, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        environment.local.fault = { _, id -> id == stray }
        val path = environment.local.url(index)
        val restore = { attempt { setPermissions(path, "rw-r--r--") } }
        try {
            // For a while the original's index is there but cannot be read. Whether the change
            // finished cannot be told, so the copy is not opened as a hideout of its own.
            setPermissions(path, "---------")
            assertThrowsError { open(P(2, 3, 8)) }
            restore()

            val viaNew = open(P(2, 3, 8))
            viaNew.updateData("changed".utf8, file.id)
            environment.local.fault = null
            assertBytes("changed".utf8, open(P(0, 1, 6)).data(file.id))
            assertFalse(open(P(2, 3, 8)).isPersisted)
        } finally {
            restore()
        }
    }

    @Test
    fun testWhatWasAddedOfflineUnderTheNewCombinationJoinsTheOriginalAtTheNextOpening() {
        val (_, file, _, stray, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud = true)
        val cloud = assertNotNull(environment.cloud)
        cloud.fault = { _, id -> id == stray }

        // Offline, the new combination opens an empty hideout and a file is added to it. That
        // index on the device carries no mark; the copy in iCloud does.
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val added = Vault.open(combination = P(2, 3, 8), environment = offline)
            .importData("added offline".utf8, name = "b.txt", parentID = null)

        // Opened again with iCloud in view, it is the original hideout, with the addition in it.
        val both = open(P(2, 3, 8))
        assertBytes("added offline".utf8, both.data(added.id))
        both.updateData("changed through the new combination".utf8, file.id)
        cloud.fault = null

        val original = open(P(0, 1, 6))
        assertEquals(2, original.fileCount)
        assertBytes("changed through the new combination".utf8, original.data(file.id))
        assertBytes("added offline".utf8, original.data(added.id))
        for (entry in original.allEntries()) assertNoThrow(entry.name) { original.data(entry.id) }
        assertEquals(0, environment.local.blobCount)
    }

    @Test
    fun testAKeyBlobThatCannotBeReadDoesNotMakeAnUnfinishedChangeLookFinished() {
        Assume.assumeFalse("Permissions do not hold back the superuser", System.getProperty("user.name") == "root")
        val (_, file, _, stray, link) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        environment.local.fault = { _, id -> id == stray }
        val path = environment.local.url(link)
        val restore = { attempt { setPermissions(path, "rw-r--r--") } }
        try {
            setPermissions(path, "---------")
            assertThrowsError("The copy must not open as a hideout of its own") { open(P(2, 3, 8)) }
            restore()

            val viaNew = open(P(2, 3, 8))
            viaNew.updateData("changed".utf8, file.id)
            environment.local.fault = null
            assertBytes("changed".utf8, open(P(0, 1, 6)).data(file.id))
        } finally {
            restore()
        }
    }

    @Test
    fun testAKeyBlobThatOutlivesAFinishedChangeIsDestroyedLater() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)

        // The change goes through, but the blob with the key to the old index can be neither
        // removed nor overwritten.
        var retired = false
        var link: String? = null
        environment.local.fault = { operation, id ->
            if (operation == BlobStore.Operation.REMOVE && id == index) {
                retired = true
                false
            } else if (!retired) {
                false
            } else {
                if (link == null && operation == BlobStore.Operation.REMOVE) link = id
                id == link
            }
        }
        vault.changeCombination(P(2, 3, 8))
        environment.local.fault = null
        val kept = assertNotNull(link)
        assertTrue(environment.local.exists(kept), "This is the state to recover from")

        // Any later save, or the next opening, finishes the job.
        vault.rename(file.id, to = "b.txt")
        assertTrue(environment.local.isAbsent(kept))
        assertEquals(2, environment.local.blobCount)
        assertEquals("b.txt", open(P(2, 3, 8)).entry(file.id)?.name)
    }

    @Test
    fun testAKeyBlobOnOneDeviceIsNotSettledByAnother() {
        val deviceA = VaultEnvironment(
            local = environment.local, cloud = environment.cloud, installSecrets = environment.installSecrets,
            kdf = environment.kdf, deviceID = "A",
        )
        val vault = Vault.open(combination = P(0, 1, 6), environment = deviceA)
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        var retired = false
        var link: String? = null
        environment.local.fault = { operation, id ->
            if (operation == BlobStore.Operation.REMOVE && id == index) {
                retired = true
                false
            } else if (!retired) {
                false
            } else {
                if (link == null && operation == BlobStore.Operation.REMOVE) link = id
                id == link
            }
        }
        vault.changeCombination(P(2, 3, 8))
        environment.local.fault = null
        val kept = assertNotNull(link)
        // The key blob is on device A. The hideout moves to iCloud before anything else is saved.
        vault.relocate(StorageLocation.CLOUD)

        // Device B opens and changes it. Its own store has no such blob, which settles nothing.
        val deviceB = VaultEnvironment(
            local = BlobStore(File(root, "deviceB")), cloud = environment.cloud,
            installSecrets = environment.installSecrets, kdf = environment.kdf, deviceID = "B",
        )
        val onB = Vault.open(combination = P(2, 3, 8), environment = deviceB)
        onB.rename(file.id, to = "b.txt")
        val newKeys = keys(P(2, 3, 8))
        val cloud = assertNotNull(environment.cloud)
        val stored = VaultIndex.decode(BlobCipher.decrypt(cloud.read(newKeys.locator), newKeys.indexKey))
        assertNotNull(stored.supersedes, "The mark stays until device A has destroyed its blob")

        // On device A the next opening does it.
        Vault.open(combination = P(2, 3, 8), environment = deviceA)
        assertTrue(environment.local.isAbsent(kept))
        val after = VaultIndex.decode(BlobCipher.decrypt(cloud.read(newKeys.locator), newKeys.indexKey))
        assertNull(after.supersedes)
    }

    @Test
    fun testATakenBackChangeKeepsTryingToDestroyItsKeyBlob() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        // The old index can be neither removed nor emptied, so the change is taken back. The new
        // index goes, but the blob with the key to the old one can be neither removed nor
        // overwritten.
        var retiring = false
        val written = ArrayList<String>()
        environment.local.fault = { operation, id ->
            if (operation == BlobStore.Operation.REMOVE && id == index) retiring = true
            if (!retiring && operation == BlobStore.Operation.WRITE && id != index) written.add(id)
            when {
                retiring && id == index -> true
                retiring && written.size >= 2 && id == written[written.size - 2] -> true
                else -> false
            }
        }
        assertThrowsError(VaultException.CombinationNotChanged()) { vault.changeCombination(P(2, 3, 8)) }
        environment.local.fault = null
        val link = written[written.size - 2]
        assertTrue(environment.local.exists(link))
        assertFalse(open(P(2, 3, 8)).isPersisted)

        // The next save finishes it.
        vault.rename(file.id, to = "b.txt")
        assertTrue(environment.local.isAbsent(link))
        assertEquals("b.txt", open(P(0, 1, 6)).entry(file.id)?.name)
        assertEquals(2, environment.local.blobCount)
    }

    @Test
    fun testADamagedKeyBlobDoesNotBlockDeletion() {
        val (_, _, link, _) = takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8))
        environment.local.write(SecureRandom.data(40), link)
        open(P(0, 1, 6)).destroy()
        assertFalse(open(P(0, 1, 6)).isPersisted)
    }

    @Test
    fun testANoteAboutAKeyBlobOnOneDeviceIsKeptOnAnother() {
        val deviceA = VaultEnvironment(
            local = environment.local, cloud = environment.cloud, installSecrets = environment.installSecrets,
            kdf = environment.kdf, deviceID = "A",
        )
        val (vault, file, link, fault) = takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8), environment = deviceA)
        environment.local.fault = fault
        vault.relocate(StorageLocation.CLOUD)
        val cloud = assertNotNull(environment.cloud)

        // Device B opens and changes it: its own store has no such blob, which settles nothing.
        val deviceB = VaultEnvironment(
            local = BlobStore(File(root, "deviceB")), cloud = cloud,
            installSecrets = environment.installSecrets, kdf = environment.kdf, deviceID = "B",
        )
        Vault.open(combination = P(0, 1, 6), environment = deviceB).rename(file.id, to = "b.txt")
        assertEquals(1, storedIndex(P(0, 1, 6), cloud).unretired?.size, "The note stays for device A")

        // Device A, once storage lets it, finishes the job.
        environment.local.fault = null
        Vault.open(combination = P(0, 1, 6), environment = deviceA).rename(file.id, to = "c.txt")
        assertTrue(environment.local.isAbsent(link))
        assertNull(storedIndex(P(0, 1, 6), cloud).unretired)
    }

    @Test
    fun testAPendingKeyBlobSurvivesAnotherChangeOfCombination() {
        val (vault, file, link, fault) = takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8))
        // While the blob is still stuck, the hideout changes to yet another combination.
        environment.local.fault = fault
        vault.changeCombination(P(5, 6, 11))
        environment.local.fault = null
        assertTrue(environment.local.exists(link))

        // The blob holds the key the hideout had before; it is still recognised as its own.
        vault.rename(file.id, to = "b.txt")
        assertTrue(environment.local.isAbsent(link))
        assertEquals("b.txt", open(P(5, 6, 11)).entry(file.id)?.name)
        assertFalse(open(P(0, 1, 6)).isPersisted)
        assertFalse(open(P(2, 3, 8)).isPersisted)
    }

    @Test
    fun testALiveKeyBlobHoldsUpDeletion() {
        val (_, file, link, fault) = takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8))
        // The blob still holds this hideout's key and cannot be destroyed: that key would open
        // anything made under the old combination later, so the hideout is not reported gone.
        environment.local.fault = fault
        val vault = open(P(0, 1, 6))
        assertThrowsError(VaultException.DeletionFailed()) { vault.destroy() }
        environment.local.fault = null
        assertBytes("secret".utf8, open(P(0, 1, 6)).data(file.id), "Nothing was deleted")

        open(P(0, 1, 6)).destroy()
        assertTrue(environment.local.isAbsent(link))
        assertFalse(open(P(0, 1, 6)).isPersisted)
    }

    @Test
    fun testAKeyBlobThatCannotBeReadHoldsUpDeletion() {
        Assume.assumeFalse("Permissions do not hold back the superuser", System.getProperty("user.name") == "root")
        val (_, file, link, _) = takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8))
        // For a while the blob is there but cannot be read: it may still hold the key.
        val path = environment.local.url(link)
        val restore = { attempt { setPermissions(path, "rw-r--r--") } }
        try {
            setPermissions(path, "---------")
            assertThrowsError(VaultException.DeletionFailed()) { open(P(0, 1, 6)).destroy() }
            restore()
            assertBytes("secret".utf8, open(P(0, 1, 6)).data(file.id), "Nothing was deleted")

            open(P(0, 1, 6)).destroy()
            assertTrue(environment.local.isAbsent(link))
            assertFalse(open(P(0, 1, 6)).isPersisted)
        } finally {
            restore()
        }
    }

    @Test
    fun testTheKeyBlobOfAFinishedChangeHoldsUpDeletion() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        // The change goes through, but the blob with the key to the old index can be neither
        // removed nor overwritten: the mark on the new index is all that records it.
        var retired = false
        var link: String? = null
        val stuck: (BlobStore.Operation, String) -> Boolean = { operation, id ->
            if (operation == BlobStore.Operation.REMOVE && id == index) {
                retired = true
                false
            } else if (!retired) {
                false
            } else {
                if (link == null && operation == BlobStore.Operation.REMOVE) link = id
                id == link
            }
        }
        environment.local.fault = stuck
        vault.changeCombination(P(2, 3, 8))
        val kept = assertNotNull(link)
        assertThrowsError(VaultException.DeletionFailed()) { vault.destroy() }
        environment.local.fault = null
        assertBytes("secret".utf8, vault.data(file.id), "Nothing was deleted")
        assertTrue(environment.local.exists(kept))

        vault.destroy()
        assertTrue(environment.local.isAbsent(kept))
        assertFalse(open(P(2, 3, 8)).isPersisted)
    }

    /**
     * Lets the old index of a change go, then holds on to the next blob removed after it: the
     * change's key blob, which can then be neither removed nor overwritten.
     */
    private class StuckLink {
        var id: String? = null
        private var retired = false

        fun fault(after: String): (BlobStore.Operation, String) -> Boolean = { operation, blob ->
            if (operation == BlobStore.Operation.REMOVE && blob == after) {
                retired = true
                false
            } else if (!retired) {
                false
            } else {
                if (id == null && operation == BlobStore.Operation.REMOVE) id = blob
                blob == id
            }
        }
    }

    @Test
    fun testEmptyingAVaultKeepsTheRecordOfAKeyBlobStillToBeDestroyed() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        vault.setKind(VaultKind.REGULAR)
        val link = StuckLink()
        environment.local.fault = link.fault(after = index)
        vault.changeCombination(P(2, 3, 8))
        val kept = assertNotNull(link.id)

        // Emptied, a regular hideout goes away, but its index is the only record of the key blob.
        vault.delete(listOf(file.id))
        assertNull(vault.identity, "An emptied hideout keeps nothing aside")
        assertTrue(open(P(2, 3, 8)).isPersisted, "The index stays while the key blob does")
        assertThrowsError(VaultException.DeletionFailed()) { vault.destroy() }

        // Once storage lets go, opening destroys the blob, and the empty hideout goes with it.
        environment.local.fault = null
        assertFalse(open(P(2, 3, 8)).isPersisted)
        assertTrue(environment.local.isAbsent(kept))
        assertFalse(open(P(2, 3, 8)).isPersisted)
    }

    @Test
    fun testAnEmptiedVaultWhoseIndexStaysDoesNotGetItsIdentityBack() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        vault.setKind(VaultKind.REGULAR)
        val identity = assertNotNull(vault.identity)
        val link = StuckLink()
        environment.local.fault = link.fault(after = index)
        vault.changeCombination(P(2, 3, 8))
        vault.delete(listOf(file.id))

        // What is added under the combination next makes another vault, in this session or a later
        // one, and the record of the key blob stays with it.
        val next = open(P(2, 3, 8))
        assertNull(next.identity)
        next.importData("y".utf8, name = "y.txt", parentID = null)
        assertNotNull(next.identity)
        assertFalse(next.identities.contains(identity))
        assertFalse(open(P(2, 3, 8)).identities.contains(identity))
        assertNotNull(storedIndex(P(2, 3, 8), environment.local).supersedes)
        assertThrowsError(VaultException.DeletionFailed()) { next.destroy() }
        environment.local.fault = null
        next.destroy()
        assertEquals(0, environment.local.blobCount)
    }

    @Test
    fun testAMergeKeepsTheRecordOfTheDevicesKeyBlob() {
        // On this device, a change of combination whose key blob could not be destroyed.
        val cloud = assertNotNull(environment.cloud)
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf, deviceID = "A")
        val here = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = environment.installSecrets, kdf = environment.kdf, deviceID = "A")
        val device = Vault.open(combination = P(0, 1, 6), environment = offline)
        device.claim(VaultKind.PRIMARY)
        val deviceIndex = indexBlob(environment.local)
        val mine = device.importData("mine".utf8, name = "a.txt", parentID = null)
        val onDevice = StuckLink()
        environment.local.fault = onDevice.fault(after = deviceIndex)
        device.changeCombination(P(2, 3, 8))
        val deviceLink = assertNotNull(onDevice.id)

        // In iCloud, a hideout made on another device under the same combination, by a change of
        // its own whose key blob could not be destroyed either.
        val elsewhere = VaultEnvironment(
            local = BlobStore(File(root, "other")), cloud = cloud,
            installSecrets = environment.installSecrets, kdf = environment.kdf, deviceID = "B",
        )
        val other = Vault.open(combination = P(4, 5, 10), environment = elsewhere, newVaultLocation = StorageLocation.CLOUD)
        other.claim(VaultKind.PRIMARY)
        val cloudIndex = indexBlob(cloud)
        val theirs = other.importData("theirs".utf8, name = "b.txt", parentID = null)
        val inCloud = StuckLink()
        cloud.fault = inCloud.fault(after = cloudIndex)
        other.changeCombination(P(2, 3, 8))
        val cloudLink = assertNotNull(inCloud.id)
        assertEquals(deviceLink, cloudLink, "Found through the same combination, in two stores")

        // The two become one, which knows of both key blobs.
        val merged = Vault.open(combination = P(2, 3, 8), environment = here)
        assertEquals(2, merged.fileCount)
        val stored = storedIndex(P(2, 3, 8), cloud)
        assertEquals(StorageLocation.CLOUD, stored.supersedes?.linkAt)
        assertEquals(listOf(StorageLocation.LOCAL), stored.unretired?.map { it.location })
        // Either one holds up deletion.
        assertThrowsError(VaultException.DeletionFailed()) { merged.destroy() }
        cloud.fault = null
        assertThrowsError(VaultException.DeletionFailed()) { merged.destroy() }
        assertBytes("mine".utf8, merged.data(mine.id), "Nothing was deleted")
        assertBytes("theirs".utf8, merged.data(theirs.id))

        // The note follows the hideout to another combination, and leads to the blob from there.
        Vault.open(combination = P(2, 3, 8), environment = here).changeCombination(P(6, 7, 12))
        assertTrue(environment.local.exists(deviceLink))
        assertTrue(cloud.isAbsent(cloudLink))
        environment.local.fault = null
        Vault.open(combination = P(6, 7, 12), environment = here).destroy()
        assertTrue(environment.local.isAbsent(deviceLink))
        assertEquals(0, environment.local.blobCount)
        assertEquals(0, cloud.blobCount)
    }

    @Test
    fun testAMoveOntoACopyKeepsTheRecordOfTheDevicesKeyBlob() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        vault.importData("here".utf8, name = "a.txt", parentID = null)
        val link = StuckLink()
        environment.local.fault = link.fault(after = index)
        vault.changeCombination(P(2, 3, 8))
        val kept = assertNotNull(link.id)

        // A copy of the hideout turns up in iCloud, and the open one is moved there.
        val cloud = assertNotNull(environment.cloud)
        val elsewhere = VaultEnvironment(
            local = BlobStore(File(root, "other")), cloud = cloud,
            installSecrets = environment.installSecrets, kdf = environment.kdf,
        )
        Vault.open(combination = P(2, 3, 8), environment = elsewhere, newVaultLocation = StorageLocation.CLOUD)
            .importData("there".utf8, name = "b.txt", parentID = null)
        vault.relocate(StorageLocation.CLOUD)
        assertEquals(2, vault.fileCount)
        assertThrowsError(VaultException.DeletionFailed()) { vault.destroy() }
        assertEquals(1, storedIndex(P(2, 3, 8), cloud).unretired?.size)

        environment.local.fault = null
        vault.destroy()
        assertTrue(environment.local.isAbsent(kept))
        assertEquals(0, environment.local.blobCount)
        assertEquals(0, cloud.blobCount)
    }

    @Test
    fun testAChangeOfCombinationWaitsForTheKeyBlobOfTheLastOne() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        val link = StuckLink()
        environment.local.fault = link.fault(after = index)
        vault.changeCombination(P(2, 3, 8))
        val kept = assertNotNull(link.id)

        // A second change would replace the mark that records the first one's key blob.
        assertThrowsError(VaultException.CombinationNotChanged()) {
            vault.changeCombination(P(4, 5, 10))
        }
        assertFalse(open(P(4, 5, 10)).isPersisted)
        assertBytes("secret".utf8, open(P(2, 3, 8)).data(file.id))

        environment.local.fault = null
        vault.changeCombination(P(4, 5, 10))
        assertTrue(environment.local.isAbsent(kept))
        assertBytes("secret".utf8, open(P(4, 5, 10)).data(file.id))
        assertFalse(open(P(2, 3, 8)).isPersisted)
    }

    /** Swift's `XCTAssertNoThrow(expression, message)`. */
    private inline fun assertNoThrow(message: String? = null, body: () -> Unit) {
        try {
            body()
        } catch (e: Exception) {
            fail((message?.let { "$it: " } ?: "") + "Unexpected error $e")
        }
    }

    /** What Swift does with `FileManager.setAttributes([.posixPermissions: ...])`. */
    private fun setPermissions(file: File, permissions: String) {
        Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString(permissions))
    }

    private inline fun <T> attempt(body: () -> T): T? = try {
        body()
    } catch (e: Exception) {
        null
    }
}

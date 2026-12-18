package fm.tractor.hidemine.core

import org.junit.Test
import java.io.File
import java.util.Collections
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Port of the "Several devices" part of `VaultTests` (HideMineCoreTests.swift): copies of a vault
 * under other secrets, indexes left by a change of combination, the versions iCloud keeps, and
 * handles and threads that store at the same moment.
 */
internal class VaultDevicesTests : VaultTestCase() {
    @Test
    fun testAVaultIsNotMovedOrRekeyedFromUnderACopyThatStillListsItsFiles() {
        val cloud = this.cloud
        val (files, copy, secrets) = twoVaultsUnderTheirOwnSecrets(P(0, 1, 6))
        // The copy is folded in, and its index cannot be taken away.
        cloud.fault = { _, id -> id == copy }
        val vault = open(P(0, 1, 6))
        assertEquals(2, vault.fileCount)
        assertThrowsError(VaultException.DeletionFailed()) { vault.relocate(StorageLocation.LOCAL) }
        assertThrowsError(VaultException.CombinationNotChanged()) { vault.changeCombination(P(2, 3, 8)) }
        assertEquals(StorageLocation.CLOUD, vault.location)
        assertEquals(0, environment.local.blobCount)
        assertFalse(open(P(2, 3, 8)).isPersisted)
        // A device that has the other secret only still reads everything its copy lists.
        val other = VaultEnvironment(
            local = BlobStore(File(root, "other")), cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf,
        )
        val elsewhere = Vault.open(combination = P(0, 1, 6), environment = other)
        assertBytes("1".utf8, elsewhere.data(files[1].id))
        // What it adds to its copy meanwhile moves along, once storage lets go of the copy.
        cloud.fault = null
        val third = elsewhere.importData("third".utf8, name = "c.txt", parentID = null)
        vault.relocate(StorageLocation.LOCAL)
        assertEquals((files.map { it.id } + third.id).toSet(), vault.allEntries().map { it.id }.toSet())
        for (entry in vault.allEntries()) assertNoThrow { vault.data(entry.id) }
        assertEquals(0, cloud.blobCount)
        assertEquals(6, environment.local.blobCount, "One index, three files, two thumbnails")
        // And the old combination opens nothing once it is changed.
        vault.changeCombination(P(2, 3, 8))
        assertFalse(open(P(0, 1, 6)).isPersisted)
        assertEquals(3, open(P(2, 3, 8)).fileCount)
    }

    @Test
    fun testAVaultIsNotMovedFromUnderAnIndexLeftByAChangeOfCombination() {
        val cloud = this.cloud
        val (vault, file, _, stray, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud = true)
        cloud.fault = { _, id -> id == stray }
        assertThrowsError(VaultException.DeletionFailed()) { vault.relocate(StorageLocation.LOCAL) }
        assertEquals(StorageLocation.CLOUD, vault.location)
        assertEquals(0, environment.local.blobCount)
        assertBytes("secret".utf8, open(P(2, 3, 8)).data(file.id), "It still leads to all of the vault")
        cloud.fault = null
        vault.relocate(StorageLocation.LOCAL)
        assertEquals(0, cloud.blobCount)
        assertFalse(open(P(2, 3, 8)).isPersisted)
        assertBytes("secret".utf8, open(P(0, 1, 6)).data(file.id))
    }

    @Test
    fun testDeletingAVaultDeletesItsCopiesUnderOtherSecrets() {
        val cloud = this.cloud
        val (files, copy, _) = twoVaultsUnderTheirOwnSecrets(P(0, 1, 6))
        // The copy is folded in, and its index cannot be taken away: not then, not now.
        cloud.fault = { _, id -> id == copy }
        val vault = open(P(0, 1, 6))
        assertEquals(2, vault.fileCount)
        assertThrowsError(VaultException.DeletionFailed()) { vault.destroy() }
        // What is left is whole: the copy and all it lists.
        assertEquals(listOf(files[1].id), vault.allEntries().map { it.id })
        assertBytes("1".utf8, vault.data(files[1].id))
        assertEquals(3, cloud.blobCount, "The copy's index, its file and the thumbnail")
        val reopened = open(P(0, 1, 6))
        assertBytes("1".utf8, reopened.data(files[1].id))
        assertNotNull(reopened.thumbnailData(files[1].id))
        cloud.fault = null
        reopened.destroy()
        assertEquals(0, cloud.blobCount)
        assertFalse(open(P(0, 1, 6)).isPersisted)

        // With nothing in the way, one deletion takes both.
        val stuck = twoVaultsUnderTheirOwnSecrets(P(2, 3, 8)).copy
        cloud.fault = { _, id -> id == stuck }
        val merged = open(P(2, 3, 8))
        cloud.fault = null
        assertEquals(6, cloud.blobCount, "Two indexes, two files, two thumbnails")
        merged.destroy()
        assertEquals(0, cloud.blobCount)
    }

    @Test
    fun testANoteStoredWhenAChangeIsTakenBackHoldsNoKeyToAVault() {
        val local = environment.local
        /** The notes of the vault as stored right now, before anything else is saved. */
        fun check(old: Combination, new: Combination, message: String) {
            val notes = assertNotNull(storedIndex(old, local).unretired, message)
            assertEquals(1, notes.size, message)
            assertNull(notes.firstOrNull()?.stray, message)
            assertFalse(indexHolds(old, local, keys(new).indexKey), message)
            assertTrue(local.isAbsent(keys(new).locator), message)
        }

        // Taken back after the new index was written: the old one could be neither removed nor
        // emptied when it was to go, and is written as usual otherwise. The blob with the key to
        // it can be written once and not touched again.
        var vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val oldIndex = indexBlob(local)
        vault.importData("secret".utf8, name = "a.txt", parentID = null)
        var link = Vault.link(keys(P(2, 3, 8))).locator
        var emptying = false
        local.fault = fault@{ operation, id ->
            if (id == link) return@fault operation == BlobStore.Operation.REMOVE || local.exists(link)
            if (id != oldIndex) return@fault false
            if (operation == BlobStore.Operation.REMOVE) {
                emptying = true
                return@fault true
            }
            // Swift's `defer { emptying = false }` after `return emptying`.
            val failing = emptying
            emptying = false
            failing
        }
        assertThrowsError(VaultException.CombinationNotChanged()) { vault.changeCombination(P(2, 3, 8)) }
        check(P(0, 1, 6), P(2, 3, 8), "taken back")
        // Tried again with the blob still stuck, there is still one note.
        assertThrowsError { vault.changeCombination(P(2, 3, 8)) }
        check(P(0, 1, 6), P(2, 3, 8), "taken back twice")

        // The new index could not be written at all.
        vault = open(P(3, 4, 9))
        vault.importData("secret".utf8, name = "a.txt", parentID = null)
        link = Vault.link(keys(P(5, 6, 11))).locator
        val stray = keys(P(5, 6, 11)).locator
        local.fault = fault@{ operation, id ->
            if (id == link) return@fault operation == BlobStore.Operation.REMOVE || local.exists(link)
            id == stray && operation == BlobStore.Operation.WRITE
        }
        assertThrowsError { vault.changeCombination(P(5, 6, 11)) }
        check(P(3, 4, 9), P(5, 6, 11), "never written")
    }

    @Test
    fun testAVaultReachedThroughACombinationItNeverGotAnswersToItsOwnOnly() {
        val (_, file, _, _, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // The combination the change was to give it leads to the vault, and the index that led
        // there goes now that storage allows.
        val reached = open(P(2, 3, 8))
        assertBytes("secret".utf8, reached.data(file.id))
        // So the combination is free, and another vault is made under it.
        val fresh = open(P(2, 3, 8))
        assertFalse(fresh.isPersisted)
        val other = fresh.importData("another vault".utf8, name = "x.txt", parentID = null)

        // Nothing done to the first, through the handle that reached it, touches the other.
        assertThrowsError(VaultException.CombinationInUse()) { reached.changeCombination(P(2, 3, 8)) }
        reached.relocate(StorageLocation.CLOUD)
        reached.destroy()
        assertFalse(open(P(0, 1, 6)).isPersisted)
        val kept = open(P(2, 3, 8))
        assertEquals(1, kept.fileCount)
        assertBytes("another vault".utf8, kept.data(other.id))
    }

    @Test
    fun testNothingIsDoneThroughAnIndexThatOnlyLeadsToAnotherVault() {
        val cloud = this.cloud
        fun refusesAll(vault: Vault, movingTo: StorageLocation, message: String) {
            val stored = listOf(cloud.blobCount, vault.environment.local.blobCount)
            assertThrowsError(VaultException.ChangedElsewhere(), message) { vault.relocate(movingTo) }
            assertThrowsError(VaultException.ChangedElsewhere(), message) { vault.changeCombination(P(3, 4, 9)) }
            assertThrowsError(VaultException.ChangedElsewhere(), message) { vault.destroy() }
            assertEquals(stored, listOf(cloud.blobCount, vault.environment.local.blobCount), message)
            assertNotEquals(movingTo, vault.location, message)
        }

        // A vault on the Mac, where no other device sees it.
        val mac = device("mac")
        val mine = Vault.open(combination = P(2, 3, 8), environment = mac)
        val file = mine.importData("on the Mac".utf8, name = "m.txt", parentID = null)
        // Elsewhere, a vault in iCloud was to get the same combination, and the change stopped
        // half-way: an index under that combination lists the other vault's files.
        val (_, theirs, _, _, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud = true)
        refusesAll(mine, movingTo = StorageLocation.CLOUD, "under the same keys, in the other store")
        assertBytes("on the Mac".utf8, mine.data(file.id))

        // Opened again, the combination shows all it leads to, as one vault, and that is what is
        // deleted.
        val both = Vault.open(combination = P(2, 3, 8), environment = mac)
        assertEquals(setOf(file.id, theirs.id), both.allEntries().map { it.id }.toSet())
        for (entry in both.allEntries()) assertNoThrow(entry.name) { both.data(entry.id) }
        assertEquals(both.identity, open(P(0, 1, 6)).identity)
        both.destroy()
        assertEquals(0, cloud.blobCount)
        assertEquals(0, mac.local.blobCount)

        // The same when that index is in the vault's own store, under another installation
        // secret, where a copy of the vault would be.
        val secrets = listOf(ByteArray(32) { 1 }, ByteArray(32) { 9 })
        val all = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        val kept = Vault.open(combination = P(7, 8, 13), environment = all, newVaultLocation = StorageLocation.CLOUD)
        val own = kept.importData("kept".utf8, name = "k.txt", parentID = null)
        environment = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf)
        val (_, other, _, _, _) = leftOpeningWithBoth(P(5, 6, 11), P(7, 8, 13), inCloud = true)
        refusesAll(kept, movingTo = StorageLocation.LOCAL, "under another secret, in the same store")
        assertBytes("kept".utf8, kept.data(own.id))
        // The vault it leads to still reads its file.
        assertBytes("secret".utf8, open(P(5, 6, 11)).data(other.id))
    }

    @Test
    fun testAVersionThatArrivesNextToACopyAlreadyFoldedInIsFoldedInToo() {
        val cloud = this.cloud
        // Found when the vault is moved.
        var (vault, files, added, copy, _) = mergedWithAVersionArrivingLater(P(0, 1, 6))
        // What the vault destroyed meanwhile does not come back with it.
        vault.delete(listOf(files[1].id))
        vault.relocate(StorageLocation.LOCAL)
        assertEquals(setOf(files[0].id, added.id), vault.allEntries().map { it.id }.toSet())
        assertBytes("third".utf8, vault.data(added.id))
        assertEquals(0, cloud.blobCount)
        assertTrue(cloud.conflicts(copy).isEmpty(), "Folded in, it is settled")
        vault.destroy()

        // Found when the vault is opened, with storage still holding on to the index.
        mergedWithAVersionArrivingLater(P(2, 3, 8)).let {
            vault = it.vault
            files = it.files
            added = it.added
            copy = it.copy
        }
        cloud.fault = { _, id -> id == copy }
        var reopened = open(P(2, 3, 8))
        assertEquals((files.map { it.id } + added.id).toSet(), reopened.allEntries().map { it.id }.toSet())
        assertBytes("third".utf8, reopened.data(added.id))
        // And only once.
        reopened = open(P(2, 3, 8))
        assertEquals(3, reopened.fileCount)
        cloud.fault = null
        assertEquals(3, open(P(2, 3, 8)).fileCount)
        assertTrue(cloud.isAbsent(copy))
    }

    @Test
    fun testADeletionThatLeavesACopyLeavesWhatItsVersionsList() {
        val cloud = this.cloud
        val (vault, files, added, copy, alone) = mergedWithAVersionArrivingLater(P(0, 1, 6))
        cloud.fault = { _, id -> id == copy }
        assertThrowsError(VaultException.DeletionFailed()) { vault.destroy() }
        cloud.fault = null
        // The index that stayed is whole, and so is what the version next to it adds to it.
        val left = Vault.open(combination = P(0, 1, 6), environment = alone)
        assertEquals(setOf(files[1].id, added.id), left.allEntries().map { it.id }.toSet())
        for (entry in left.allEntries()) assertNoThrow(entry.name) { left.data(entry.id) }
        assertNotNull(left.thumbnailData(files[1].id))
        left.destroy()
        assertEquals(0, cloud.blobCount)
    }

    @Test
    fun testACombinationIsNotChangedFromUnderAnIndexLeftByAnEarlierChange() {
        val local = environment.local
        val (vault, file, _, stray, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // Storage still will not let that index go. A change to a third combination would
        // replace the files it lists.
        local.fault = { _, id -> id == stray }
        assertThrowsError(VaultException.BothCombinationsOpen()) { vault.changeCombination(P(3, 4, 9)) }
        assertFalse(open(P(3, 4, 9)).isPersisted)
        assertBytes("secret".utf8, open(P(2, 3, 8)).data(file.id))
        // A change to the combination it is under replaces it with the files. While it cannot
        // be written either, it goes on leading to the vault.
        assertThrowsError { vault.changeCombination(P(2, 3, 8)) }
        assertBytes("secret".utf8, open(P(2, 3, 8)).data(file.id))
        assertBytes("secret".utf8, open(P(0, 1, 6)).data(file.id))
        assertEquals(vault.identity, open(P(2, 3, 8)).identity)

        local.fault = null
        vault.changeCombination(P(3, 4, 9))
        assertFalse(open(P(0, 1, 6)).isPersisted)
        assertFalse(open(P(2, 3, 8)).isPersisted)
        assertBytes("secret".utf8, open(P(3, 4, 9)).data(file.id))
        assertEquals(2, local.blobCount, "One index and one file")
    }

    @Test
    fun testAChangeOfCombinationTakesAlongWhatTurnedUpSinceTheVaultWasOpened() {
        val cloud = this.cloud
        val secrets = listOf(ByteArray(32) { 1 }, ByteArray(32) { 9 })
        environment = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        val alone = VaultEnvironment(
            local = BlobStore(File(root, "alone")), cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf,
        )
        // A vault on the device. While it is open, another device, which has a secret of its own
        // only, stores one in iCloud under the same combination.
        val vault = open(P(0, 1, 6))
        val mine = vault.importData("on the device".utf8, name = "a.txt", parentID = null)
        val theirs = Vault.open(combination = P(0, 1, 6), environment = alone, newVaultLocation = StorageLocation.CLOUD)
            .importData("in iCloud".utf8, name = "b.txt", parentID = null)
        vault.changeCombination(P(2, 3, 8))
        for (reach in listOf(environment, alone)) {
            assertFalse(Vault.open(combination = P(0, 1, 6), environment = reach).isPersisted, "The old combination opens nothing")
            val changed = Vault.open(combination = P(2, 3, 8), environment = reach)
            assertEquals(setOf(mine.id, theirs.id), changed.allEntries().map { it.id }.toSet())
            for (entry in changed.allEntries()) assertNoThrow(entry.name) { changed.data(entry.id) }
        }
        assertEquals(StorageLocation.CLOUD, vault.location, "Where part of it was")
        assertEquals(0, environment.local.blobCount)

        // The same for what was added on the device, under the same secret, while iCloud was away.
        val kept = open(P(3, 4, 9), new = StorageLocation.CLOUD)
        val first = kept.importData("in iCloud".utf8, name = "a.txt", parentID = null)
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = secrets, kdf = environment.kdf)
        val second = Vault.open(combination = P(3, 4, 9), environment = offline).importData("offline".utf8, name = "b.txt", parentID = null)
        val device = keys(P(3, 4, 9)).locator
        // While that index cannot be taken away, the old combination would go on opening it.
        environment.local.fault = { _, id -> id == device }
        assertThrowsError(VaultException.CombinationNotChanged()) { kept.changeCombination(P(5, 6, 11)) }
        assertFalse(open(P(5, 6, 11)).isPersisted)
        assertEquals(2, open(P(3, 4, 9)).fileCount)
        environment.local.fault = null
        kept.changeCombination(P(5, 6, 11))
        assertFalse(open(P(3, 4, 9)).isPersisted)
        assertFalse(Vault.open(combination = P(3, 4, 9), environment = offline).isPersisted)
        val changed = open(P(5, 6, 11))
        assertEquals(setOf(first.id, second.id), changed.allEntries().map { it.id }.toSet())
        for (entry in changed.allEntries()) assertNoThrow(entry.name) { changed.data(entry.id) }
    }

    @Test
    fun testDeletingAVaultAlsoRemovesWhatACopyLeftUnderAnotherCombination() {
        val cloud = this.cloud
        val secrets = listOf(ByteArray(32) { 1 }, ByteArray(32) { 9 })
        val both = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        val vault = Vault.open(combination = P(0, 1, 6), environment = both, newVaultLocation = StorageLocation.CLOUD)
        vault.importData("mine".utf8, name = "m.txt", parentID = null)
        // While it is open, a device that has the second secret only makes a vault under the
        // same combination, and a change of its combination stops half-way: an index under the
        // new one is left, and lists the same files.
        environment = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf)
        leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud = true)
        assertEquals(6, cloud.blobCount, "Two indexes with a file each, the index that was left, and the key that leads back from it")
        // The note about that index is the copy's, not the vault's own.
        vault.destroy()
        assertEquals(0, cloud.blobCount)
        for (combination in listOf(P(0, 1, 6), P(2, 3, 8))) {
            assertFalse(open(combination).isPersisted)
            assertFalse(Vault.open(combination = combination, environment = both).isPersisted)
        }
    }

    @Test
    fun testACopyThatGotItsCombinationByAChangeGoesWithTheVaultAndItsKeyBlob() {
        val cloud = this.cloud
        val secrets = listOf(ByteArray(32) { 1 }, ByteArray(32) { 9 })
        val both = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        val alone = VaultEnvironment(
            local = BlobStore(File(root, "alone")), cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf,
        )
        val vault = Vault.open(combination = P(2, 3, 8), environment = both, newVaultLocation = StorageLocation.CLOUD)
        vault.importData("mine".utf8, name = "m.txt", parentID = null)
        // While it is open, a device that has the second secret only gives a vault of its own
        // this combination. The change goes through, but the blob with the key to the old index
        // can be neither removed nor overwritten: the mark on that vault's index records it.
        val theirs = Vault.open(combination = P(0, 1, 6), environment = alone, newVaultLocation = StorageLocation.CLOUD)
        theirs.importData("theirs".utf8, name = "t.txt", parentID = null)
        val old = keys(P(0, 1, 6), alone).locator
        val link = Vault.link(keys(P(2, 3, 8), alone)).locator
        var retired = false
        cloud.fault = { operation, id ->
            if (operation == BlobStore.Operation.REMOVE && id == old) retired = true
            retired && id == link
        }
        theirs.changeCombination(P(2, 3, 8))
        assertTrue(cloud.exists(link))
        // That key would open whatever is made under the old combination next. The copy's mark
        // is the only record of it, so the copy does not go before the blob has.
        val stored = cloud.blobCount
        assertThrowsError(VaultException.DeletionFailed()) { vault.destroy() }
        assertEquals(stored, cloud.blobCount)
        assertEquals(1, vault.fileCount)
        cloud.fault = null
        vault.destroy()
        assertEquals(0, cloud.blobCount)
        assertFalse(Vault.open(combination = P(2, 3, 8), environment = alone).isPersisted)
    }

    @Test
    fun testOfTwoCallersThatTakeACombinationAtTheSameMomentOneGetsIt() {
        // `turn` is which of the first caller's writes of the index the second one meets: a
        // placeholder is looked at first and written over in a second step.
        for ((way, turn) in listOf(0 to 1, 1 to 1, 1 to 2, 2 to 1, 3 to 1)) {
            // The second begins its claim at the very moment the first is about to store its own.
            var (first, second, store, locator) = twoClaimants(way, P(0, 1, 6))
            var inner: Result<Unit>? = null
            var writes = 0
            val before = store.fault
            store.fault = { operation, id ->
                if (operation == BlobStore.Operation.WRITE && id == locator && inner == null) {
                    writes += 1
                    if (writes == turn) inner = runCatching { second.claim(VaultKind.DECOY) }
                }
                before?.invoke(operation, id) ?: false
            }
            val outer = runCatching { first.claim(VaultKind.PRIMARY) }
            checkOneClaim(
                listOf(outer, assertNotNull(inner)), listOf(VaultKind.PRIMARY, VaultKind.DECOY), P(0, 1, 6),
                "one inside the other, $way/$turn",
            )

            // The same from two threads: one is held up just before it stores, for long enough
            // that the other would be done if nothing made it wait.
            twoClaimants(way, P(2, 3, 8)).let {
                first = it.first
                second = it.second
                store = it.store
                locator = it.locator
            }
            val reached = Semaphore(0)
            val done = Semaphore(0)
            val finished = Semaphore(0)
            val guardian = ReentrantLock()
            var seen = 0
            val earlier = store.fault
            store.fault = { operation, id ->
                guardian.lock()
                if (operation == BlobStore.Operation.WRITE && id == locator) seen += 1
                val hold = operation == BlobStore.Operation.WRITE && id == locator && seen == turn
                guardian.unlock()
                if (hold) {
                    reached.release()
                    done.tryAcquire(300, TimeUnit.MILLISECONDS)
                }
                earlier?.invoke(operation, id) ?: false
            }
            var slow: Result<Unit> = Result.success(Unit)
            Thread {
                slow = runCatching { first.claim(VaultKind.PRIMARY) }
                finished.release()
            }.start()
            assertTrue(reached.tryAcquire(30, TimeUnit.SECONDS), "The first is held up as it stores: $way/$turn")
            val fast = runCatching { second.claim(VaultKind.DECOY) }
            done.release()
            assertTrue(finished.tryAcquire(30, TimeUnit.SECONDS), "The first finishes: $way/$turn")
            checkOneClaim(listOf(slow, fast), listOf(VaultKind.PRIMARY, VaultKind.DECOY), P(2, 3, 8), "two threads, $way/$turn")
        }
    }

    @Test
    fun testAVaultMadeUnderTheCombinationMeanwhileIsNeverWrittenOver() {
        val local = environment.local
        val cloud = this.cloud
        // By the first thing stored in a vault that was opened before the other was made.
        val early = open(P(0, 1, 6))
        val made = open(P(0, 1, 6)).importData("made meanwhile".utf8, name = "a.txt", parentID = null)
        val late = early.importData("stored later".utf8, name = "b.txt", parentID = null)
        assertEquals(setOf(made.id, late.id), open(P(0, 1, 6)).allEntries().map { it.id }.toSet())

        // Nor when the other is stored at the very moment this one is about to be.
        var locator = keys(P(2, 3, 8)).locator
        var other: VaultEntry? = null
        fun meanwhile(store: BlobStore, make: () -> VaultEntry) {
            var met = false
            store.fault = { operation, id ->
                if (operation == BlobStore.Operation.WRITE && id == locator && !met) {
                    met = true
                    other = attempt { make() }
                }
                false
            }
        }
        meanwhile(local) { open(P(2, 3, 8)).importData("made meanwhile".utf8, name = "a.txt", parentID = null) }
        val racing = open(P(2, 3, 8))
        val mine = racing.importData("stored at the same moment".utf8, name = "b.txt", parentID = null)
        local.fault = null
        var stored = open(P(2, 3, 8))
        assertEquals(setOf(assertNotNull(other).id, mine.id), stored.allEntries().map { it.id }.toSet())
        for (entry in stored.allEntries()) assertNoThrow(entry.name) { stored.data(entry.id) }
        assertEquals(stored.allEntries().map { it.id }.toSet(), racing.allEntries().map { it.id }.toSet())

        // Nor where a placeholder is, which either of them may write over: only one of them
        // writes over that, and the other finds what the first one made.
        val reserved = keys(P(7, 8, 13))
        local.write(BlobCipher.encrypt(VaultIndex(kind = VaultKind.REGULAR).encoded(), reserved.indexKey), reserved.locator)
        for (turn in listOf(1, 2)) {
            local.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id == reserved.locator }
            val (early, late) = open(P(7, 8, 13)) to open(P(7, 8, 13))
            assertFalse(early.isPersisted || late.isPersisted || local.isAbsent(reserved.locator))
            var writes = 0
            var theirs: VaultEntry? = null
            local.fault = { operation, id ->
                if (operation == BlobStore.Operation.WRITE && id == reserved.locator && theirs == null) {
                    writes += 1
                    if (writes == turn) theirs = attempt { late.importData("made meanwhile".utf8, name = "a.txt", parentID = null) }
                }
                operation == BlobStore.Operation.REMOVE && id == reserved.locator
            }
            val ours = early.importData("stored at the same moment".utf8, name = "b.txt", parentID = null)
            stored = open(P(7, 8, 13))
            assertEquals(setOf(assertNotNull(theirs).id, ours.id), stored.allEntries().map { it.id }.toSet(), "$turn")
            for (entry in stored.allEntries()) assertNoThrow(entry.name) { stored.data(entry.id) }
            stored.delete(stored.allEntries().map { it.id })
            assertFalse(open(P(7, 8, 13)).isPersisted)
        }
        local.fault = null

        // By a change of combination, between finding the new one free and storing under it.
        val vault = open(P(3, 4, 9))
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        locator = keys(P(5, 6, 11)).locator
        other = null
        meanwhile(local) { open(P(5, 6, 11)).importData("made meanwhile".utf8, name = "x.txt", parentID = null) }
        assertThrowsError(VaultException.CombinationInUse()) { vault.changeCombination(P(5, 6, 11)) }
        local.fault = null
        stored = open(P(5, 6, 11))
        assertEquals(listOf(assertNotNull(other).id), stored.allEntries().map { it.id })
        assertBytes("made meanwhile".utf8, stored.data(assertNotNull(other).id))
        assertBytes("secret".utf8, open(P(3, 4, 9)).data(file.id))
        assertTrue(local.isAbsent(Vault.link(keys(P(5, 6, 11))).locator), "Nothing leads from the other vault to this one")
        assertNull(storedIndex(P(3, 4, 9), local).unretired)

        // By a move, between finding the destination free and storing there.
        val mac = device("mac")
        locator = keys(P(3, 4, 9)).locator
        other = null
        meanwhile(cloud) {
            Vault.open(combination = P(3, 4, 9), environment = mac, newVaultLocation = StorageLocation.CLOUD)
                .importData("made meanwhile".utf8, name = "y.txt", parentID = null)
        }
        assertThrowsError(VaultException.ChangedElsewhere()) { vault.relocate(StorageLocation.CLOUD) }
        cloud.fault = null
        assertEquals(StorageLocation.LOCAL, vault.location)
        assertBytes("secret".utf8, vault.data(file.id))
        val arrived = Vault.open(combination = P(3, 4, 9), environment = mac)
        assertEquals(listOf(assertNotNull(other).id), arrived.allEntries().map { it.id })
        assertBytes("made meanwhile".utf8, arrived.data(assertNotNull(other).id))
        assertEquals(2, cloud.blobCount, "Its index and its file")
    }

    @Test
    fun testTwoDevicesThatTakeACombinationAtTheSameTimeShareOneVault() {
        val (phone, mac) = device("phone") to device("mac")
        val cloud = this.cloud
        val locator = keys(P(0, 1, 6)).locator
        val onPhone = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
        onPhone.claim(VaultKind.DECOY)
        val first = onPhone.importData("phone".utf8, name = "a.txt", parentID = null)
        val phoneVersion = cloud.read(locator)
        // The Mac sees none of it yet, and iCloud then lets the Mac's index count.
        cloud.remove(locator)
        val onMac = Vault.open(combination = P(0, 1, 6), environment = mac, newVaultLocation = StorageLocation.CLOUD)
        onMac.claim(VaultKind.PRIMARY)
        val second = onMac.importData("mac".utf8, name = "a.txt", parentID = null)
        keepAsConflict(phoneVersion, of = P(0, 1, 6))

        // The phone, whose index was set aside, finds both when it looks, and goes on from there.
        assertTrue(onPhone.refresh())
        assertTrue(cloud.conflicts(locator).isEmpty())
        assertEquals(setOf(first.id, second.id), onPhone.allEntries().map { it.id }.toSet())
        assertEquals(VaultKind.PRIMARY, onPhone.kind, "The kind of the one iCloud kept")
        val third = onPhone.importData("after".utf8, name = "c.txt", parentID = null)
        assertTrue(onMac.refresh())
        assertEquals(setOf(first.id, second.id, third.id), onMac.allEntries().map { it.id }.toSet())
        assertEquals(onPhone.identity, onMac.identity)
        assertEquals(2, onMac.identities.size, "It answers to both")
        for (entry in onMac.allEntries()) assertNoThrow(entry.name) { onMac.data(entry.id) }
    }

    @Test
    fun testWhatOneHandleStoresIsNotLostToAnother() {
        val cloud = this.cloud
        for ((location, combination) in listOf(StorageLocation.LOCAL to P(0, 1, 6), StorageLocation.CLOUD to P(2, 3, 8))) {
            val store = if (location == StorageLocation.LOCAL) environment.local else cloud
            val locator = keys(combination).locator
            // Two handles of one vault that was empty when both were opened, storing in turn.
            val first = open(combination, new = location)
            val second = open(combination, new = location)
            val a = first.createFolder(name = "A", parentID = null)
            val b = second.createFolder(name = "B", parentID = null)
            val c = first.createFolder(name = "C", parentID = null)
            assertEquals(setOf("A", "B", "C"), open(combination).allEntries().map { it.name }.toSet(), location.rawValue)
            assertEquals(setOf(a.id, b.id, c.id), first.allEntries().map { it.id }.toSet())

            // One stores at the very moment the other is about to.
            var inner: VaultEntry? = null
            var met = false
            store.fault = { operation, id ->
                if (operation == BlobStore.Operation.WRITE && id == locator && !met) {
                    met = true
                    inner = attempt { second.createFolder(name = "D", parentID = null) }
                }
                false
            }
            val outer = first.createFolder(name = "E", parentID = null)
            store.fault = null
            assertEquals(setOf("A", "B", "C", "D", "E"), open(combination).allEntries().map { it.name }.toSet(), location.rawValue)
            assertNotNull(inner)

            // Several threads, each with a handle of its own, each adding many things.
            val handles = (0 until 4).map { open(combination) }
            concurrentPerform(handles.size) { number ->
                for (item in 0 until 10) attempt { handles[number].createFolder(name = "T$number-$item", parentID = null) }
            }
            assertEquals(45, open(combination).allEntries().size, location.rawValue)

            // What one deleted is gone for the other, and a deleted vault is not written again.
            second.delete(listOf(outer.id))
            assertThrowsError(VaultException.EntryNotFound()) { first.rename(outer.id, to = "F") }
            assertEquals(44, first.allEntries().size)
            second.destroy()
            assertThrowsError(VaultException.ChangedElsewhere()) { first.createFolder(name = "G", parentID = null) }
            assertFalse(open(combination).isPersisted, location.rawValue)
        }
    }

    @Test
    fun testWhatAnotherHandleStoresWhileAVaultIsMovedOrChangedIsNotSilentlyLost() {
        val cloud = this.cloud
        for (moving in listOf(true, false)) {
            val (old, new) = if (moving) P(0, 1, 6) to P(0, 1, 6) else P(2, 3, 8) to P(3, 4, 9)
            val first = open(old)
            val file = first.importData("secret".utf8, name = "a.txt", parentID = null)
            val second = open(old)
            // The move, or the change, is held up at the moment it stores the index in its new
            // place, for long enough that the other handle would be done if nothing made it wait.
            val (store, locator) = (if (moving) cloud else environment.local) to keys(new).locator
            val reached = Semaphore(0)
            val done = Semaphore(0)
            val finished = Semaphore(0)
            val guardian = ReentrantLock()
            var held = false
            store.fault = { operation, id ->
                guardian.lock()
                val hold = operation == BlobStore.Operation.WRITE && id == locator && !held
                if (hold) held = true
                guardian.unlock()
                if (hold) {
                    reached.release()
                    done.tryAcquire(300, TimeUnit.MILLISECONDS)
                }
                false
            }
            var outcome: Result<Unit> = Result.success(Unit)
            Thread {
                outcome = runCatching { if (moving) first.relocate(StorageLocation.CLOUD) else first.changeCombination(new) }
                finished.release()
            }.start()
            assertTrue(reached.tryAcquire(30, TimeUnit.SECONDS), "The index is stored in its new place: $moving")
            val late = runCatching { second.createFolder(name = "late", parentID = null) }
            done.release()
            assertTrue(finished.tryAcquire(30, TimeUnit.SECONDS), "The move or change finishes: $moving")
            store.fault = null
            assertNoThrow("$moving") { outcome.getOrThrow() }
            // Either it was refused, or it is in the vault where the vault is now.
            val now = open(new)
            assertBytes("secret".utf8, now.data(file.id))
            late.fold(
                onSuccess = { folder -> assertNotNull(now.entry(folder.id), "Stored, and then gone: $moving") },
                onFailure = { error -> assertEquals<Throwable>(VaultException.ChangedElsewhere(), error, "$moving") },
            )
            assertEquals(2, environment.local.blobCount + cloud.blobCount, "One index and one file")
            now.destroy()
        }
    }

    @Test
    fun testAnEditInAVersionOfACopyReplacesWhatTheVaultTookFromThatCopy() {
        val cloud = this.cloud
        val (files, copy, secrets) = twoVaultsUnderTheirOwnSecrets(P(0, 1, 6))
        // The copy is folded in while storage will not let go of its index.
        cloud.fault = { _, id -> id == copy }
        val vault = open(P(0, 1, 6))
        assertEquals(2, vault.fileCount)
        cloud.fault = null
        // A device that has the second secret only then edits the file in its copy, which
        // destroys the contents both indexes list. iCloud keeps that as a version next to it.
        val alone = VaultEnvironment(
            local = BlobStore(File(root, "alone")), cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf,
        )
        val before = cloud.read(copy)
        Vault.open(combination = P(0, 1, 6), environment = alone).updateData("edited".utf8, files[1].id)
        val versions = mutableListOf(cloud.read(copy))
        cloud.write(before, copy)
        cloud.conflictSource = { id ->
            if (id == copy) {
                versions.toList().map { data -> BlobStore.Conflict(read = { data }, settle = { versions.removeAll { it.contentEquals(data) } }) }
            } else {
                emptyList()
            }
        }
        // The vault ends up with the edit in place of what it had, not next to it.
        vault.relocate(StorageLocation.LOCAL)
        assertEquals(files.map { it.id }.toSet(), vault.allEntries().map { it.id }.toSet())
        assertBytes("edited".utf8, vault.data(files[1].id))
        assertEquals("a 2.txt", vault.entry(files[1].id)?.name, "Where the vault had it")
        for (entry in vault.allEntries()) assertNoThrow(entry.name) { vault.data(entry.id) }
        assertEquals(0, cloud.blobCount)
        vault.relocate(StorageLocation.CLOUD)
        assertEquals(2, open(P(0, 1, 6)).fileCount)
    }

    @Test
    fun testAnEmptyVaultThatFindsAnIndexUnderItsCombinationBecomesWhatThatLeadsTo() {
        val local = environment.local
        for (stuck in listOf(false, true)) {
            val (old, new) = if (stuck) P(5, 6, 11) to P(7, 8, 13) else P(0, 1, 6) to P(2, 3, 8)
            // Opened when nothing was stored under the combination.
            val empty = open(new)
            assertFalse(empty.isPersisted)
            // Then a change that was to give another vault this combination stops half-way.
            val (_, file, _, stray, _) = leftOpeningWithBoth(old, new)
            if (stuck) local.fault = { _, id -> id == stray }
            // What is stored through the empty one goes into that vault: there is one list of
            // its files, not a second one that can be written to.
            val added = empty.importData("added".utf8, name = "b.txt", parentID = null)
            assertEquals(setOf(file.id, added.id), empty.allEntries().map { it.id }.toSet(), "$stuck")
            assertEquals(open(old).identity, empty.identity)
            empty.delete(listOf(file.id))
            val original = open(old)
            assertEquals(listOf(added.id), original.allEntries().map { it.id }, "$stuck")
            assertBytes("added".utf8, original.data(added.id))
            local.fault = null
            open(old)
            assertFalse(open(new).isPersisted, "$stuck")
            // Nor is it given a kind as if it were unused.
            val late = open(P(10, 11, 16))
            leftOpeningWithBoth(if (stuck) P(12, 13, 18) else P(15, 16, 21), P(10, 11, 16))
            assertThrowsError(VaultException.CombinationInUse()) { late.claim(VaultKind.DECOY) }
            assertEquals(VaultKind.PRIMARY, late.kind, "It is the vault that index led to")
            late.destroy()
        }
    }

    @Test
    fun testARetriedChangeDoesNotTakeACombinationThatIsInUseInTheOtherStore() {
        val mac = device("mac")
        val (vault, file, _, stray, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // Storage still holds on to the index the change left on the device. Meanwhile another
        // device stores a vault of its own under that combination, in iCloud.
        environment.local.fault = { _, id -> id == stray }
        val other = Vault.open(combination = P(2, 3, 8), environment = mac, newVaultLocation = StorageLocation.CLOUD)
            .importData("another vault".utf8, name = "x.txt", parentID = null)
        val blobs = environment.local.blobCount
        assertThrowsError(VaultException.CombinationInUse()) { vault.changeCombination(P(2, 3, 8)) }
        assertEquals(blobs, environment.local.blobCount, "Nothing was re-encrypted for it")
        environment.local.fault = null
        val theirs = Vault.open(combination = P(2, 3, 8), environment = mac)
        assertEquals(listOf(other.id), theirs.allEntries().map { it.id })
        assertBytes("another vault".utf8, theirs.data(other.id))
        assertBytes("secret".utf8, open(P(0, 1, 6)).data(file.id))
    }

    @Test
    fun testAVaultReachedThroughAnotherCombinationIsOpenedWithItsOwnBeforeAllOfItIsChanged() {
        val cloud = this.cloud
        val secrets = listOf(ByteArray(32) { 1 }, ByteArray(32) { 9 })
        environment = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        val alone = VaultEnvironment(
            local = BlobStore(File(root, "alone")), cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf,
        )
        val (_, file, _, _, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // A device that has the second secret only keeps a vault under the same combination.
        val theirs = Vault.open(combination = P(0, 1, 6), environment = alone, newVaultLocation = StorageLocation.CLOUD)
            .importData("theirs".utf8, name = "t.txt", parentID = null)
        // Reached through the combination it was to get, the vault knows its own keys, and not
        // what its combination opens under the other secret.
        val reached = open(P(2, 3, 8))
        assertEquals(listOf(file.id), reached.allEntries().map { it.id })
        assertThrowsError(VaultException.ChangedElsewhere()) { reached.changeCombination(P(3, 4, 9)) }
        assertThrowsError(VaultException.ChangedElsewhere()) { reached.relocate(StorageLocation.CLOUD) }
        assertThrowsError(VaultException.ChangedElsewhere()) { reached.destroy() }
        assertFalse(open(P(3, 4, 9)).isPersisted)
        assertBytes("secret".utf8, reached.data(file.id))
        // It can still be used, and opened with its own combination it is all there, and changed
        // as a whole: the old combination then opens nothing anywhere.
        reached.importData("more".utf8, name = "m.txt", parentID = null)
        val whole = open(P(0, 1, 6))
        assertEquals(3, whole.fileCount)
        whole.changeCombination(P(3, 4, 9))
        for (reach in listOf(environment, alone)) {
            assertFalse(Vault.open(combination = P(0, 1, 6), environment = reach).isPersisted)
            val changed = Vault.open(combination = P(3, 4, 9), environment = reach)
            assertEquals(3, changed.fileCount)
            assertNotNull(changed.entry(theirs.id))
            for (entry in changed.allEntries()) assertNoThrow(entry.name) { changed.data(entry.id) }
        }
    }

    @Test
    fun testAHideoutKeepsItsKindWhateverAnotherIndexUnderItsCombinationSays() {
        val (phone, mac) = device("phone") to device("mac")
        val cloud = this.cloud
        // Two devices store under one combination at the same time, and iCloud lets one count.
        val pairs = listOf(VaultKind.REGULAR to VaultKind.DECOY, VaultKind.DECOY to VaultKind.REGULAR, VaultKind.PRIMARY to VaultKind.DECOY)
        for ((number, pair) in pairs.withIndex()) {
            val (kept, aside) = pair
            val combination = listOf(P(0, 1, 6), P(2, 3, 8), P(3, 4, 9))[number]
            val locator = keys(combination).locator
            fun make(kind: VaultKind, on: VaultEnvironment): Vault {
                val vault = Vault.open(combination = combination, environment = on, newVaultLocation = StorageLocation.CLOUD)
                if (kind != VaultKind.REGULAR) vault.claim(kind)
                vault.importData(kind.rawValue.utf8, name = "a.txt", parentID = null)
                return vault
            }
            make(aside, on = phone)
            val version = cloud.read(locator)
            cloud.remove(locator)
            val onMac = make(kept, on = mac)
            keepAsConflict(version, of = combination)
            assertTrue(onMac.refresh())
            assertTrue(cloud.conflicts(locator).isEmpty())
            assertEquals(2, onMac.fileCount)
            assertEquals(kept, onMac.kind, "${kept.rawValue} with ${aside.rawValue} beside it")
            assertEquals(kept, open(combination).kind)
            cloud.conflictSource = null
        }
        // A copy on the device is folded into the vault in iCloud, which stays what it is.
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        for ((number, pair) in listOf(VaultKind.REGULAR to VaultKind.DECOY, VaultKind.DECOY to VaultKind.REGULAR).withIndex()) {
            val (kept, folded) = pair
            val combination = listOf(P(5, 6, 11), P(7, 8, 13))[number]
            val inCloud = Vault.open(combination = combination, environment = mac, newVaultLocation = StorageLocation.CLOUD)
            if (kept != VaultKind.REGULAR) inCloud.claim(kept)
            inCloud.importData("in iCloud".utf8, name = "a.txt", parentID = null)
            val onDevice = Vault.open(combination = combination, environment = offline)
            if (folded != VaultKind.REGULAR) onDevice.claim(folded)
            onDevice.importData("on the device".utf8, name = "b.txt", parentID = null)
            val joined = open(combination)
            assertEquals(2, joined.fileCount)
            assertEquals(kept, joined.kind, "${kept.rawValue} with a ${folded.rawValue} copy")
        }
    }

    @Test
    fun testAVaultThatTurnsOutToBeAnotherIsNotDeletedBeforeItsVersionsAreRead() {
        val cloud = this.cloud
        // Opened when nothing was stored under the combination.
        val empty = open(P(2, 3, 8), new = StorageLocation.CLOUD)
        assertFalse(empty.isPersisted)
        // Then a change that was to give another vault this combination stops half-way, and
        // another device stores a version of that vault's index which cannot be read here yet.
        val (_, file, index, _, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud = true)
        val keys = keys(P(0, 1, 6))
        assertEquals(keys.locator, index)
        cloud.conflictSource = { id ->
            if (id == index) listOf(BlobStore.Conflict(read = { throw StoreException.DownloadTimedOut() }, settle = {})) else emptyList()
        }
        // Deleting through the empty one is deleting that vault, version and all. While the
        // version cannot be read, nothing at all is touched.
        val stored = cloud.blobCount
        fun isWhole(): Boolean {
            val listed = storedIndex(P(0, 1, 6), cloud).entries[file.id]
            return cloud.blobCount == stored && listed?.blobID?.let { cloud.exists(it) } == true
        }
        assertThrowsError(StoreException.DownloadTimedOut()) { empty.destroy() }
        assertTrue(isWhole())
        keepAsConflict(asNewerVersion(cloud.read(index), keys), of = P(0, 1, 6))
        assertThrowsError(VaultException.NewerVersion()) { empty.destroy() }
        assertTrue(isWhole())
        cloud.conflictSource = null
        empty.destroy()
        assertEquals(0, cloud.blobCount)
    }

    @Test
    fun testASaveMadeWhileAnOpeningFoldsTwoCopiesTogetherIsKept() {
        val cloud = this.cloud
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        for (onDevice in listOf(false, true)) {
            val combination = if (onDevice) P(2, 3, 8) else P(0, 1, 6)
            val locator = keys(combination).locator
            // A vault in iCloud, and a copy of it made on the device while iCloud was away.
            val kept = open(combination, new = StorageLocation.CLOUD)
            val first = kept.importData("in iCloud".utf8, name = "a.txt", parentID = null)
            val apart = Vault.open(combination = combination, environment = offline)
            val second = apart.importData("on the device".utf8, name = "b.txt", parentID = null)
            // An opening folds the two together. At the moment it is about to store the result
            // in iCloud, or to take the device's index away, something is saved to that very
            // index through a handle that was open before.
            var late: VaultEntry? = null
            var met = false
            val store = if (onDevice) local else cloud
            store.fault = { operation, id ->
                if (id == locator && operation == (if (onDevice) BlobStore.Operation.REMOVE else BlobStore.Operation.WRITE) && !met) {
                    met = true
                    late = attempt { (if (onDevice) apart else kept).createFolder(name = "late", parentID = null) }
                }
                false
            }
            val joined = open(combination)
            store.fault = null
            val folder = assertNotNull(late, "$onDevice")
            assertEquals(setOf(first.id, second.id, folder.id), joined.allEntries().map { it.id }.toSet(), "$onDevice")
            assertEquals(setOf(first.id, second.id, folder.id), open(combination).allEntries().map { it.id }.toSet(), "$onDevice")
            for (entry in joined.allEntries()) if (!entry.isFolder) assertNoThrow(entry.name) { joined.data(entry.id) }
            assertEquals(0, local.blobCount, "The device's copy is gone, with nothing left in it: $onDevice")
        }
    }

    @Test
    fun testAMoveThatLosesToAnotherMoveOfTheSameVaultLeavesItWhole() {
        val cloud = this.cloud
        val local = environment.local
        fun check(outcomes: List<Result<Unit>>, combination: Combination, file: VaultEntry, message: String) {
            val moved = outcomes.filter { it.isSuccess }
            assertEquals(1, moved.size, message)
            for (outcome in outcomes) outcome.exceptionOrNull()?.let { assertEquals<Throwable>(VaultException.ChangedElsewhere(), it, message) }
            cloud.fault = null
            val vault = open(combination)
            assertEquals(StorageLocation.CLOUD, vault.location, message)
            assertBytes("secret".utf8, vault.data(file.id), message)
            assertNotNull(vault.thumbnailData(file.id), message)
            assertEquals(3, cloud.blobCount, "The index, the file and its thumbnail: $message")
            assertEquals(0, local.blobCount, message)
            vault.destroy()
        }
        fun twoHandles(combination: Combination): Triple<Vault, Vault, VaultEntry> {
            val first = open(combination)
            val file = first.importData(
                "secret".utf8, name = "a.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8),
            )
            return Triple(first, open(combination), file)
        }

        // The second moves the vault at the very moment the first is about to store its index
        // at the destination.
        var (first, second, file) = twoHandles(P(0, 1, 6))
        var locator = keys(P(0, 1, 6)).locator
        var inner: Result<Unit>? = null
        var met = false
        cloud.fault = { operation, id ->
            if (operation == BlobStore.Operation.WRITE && id == locator && !met) {
                met = true
                inner = runCatching { second.relocate(StorageLocation.CLOUD) }
            }
            false
        }
        val outer = runCatching { first.relocate(StorageLocation.CLOUD) }
        check(listOf(outer, assertNotNull(inner)), P(0, 1, 6), file, "one inside the other")

        // The same from two threads.
        twoHandles(P(2, 3, 8)).let {
            first = it.first
            second = it.second
            file = it.third
        }
        locator = keys(P(2, 3, 8)).locator
        val reached = Semaphore(0)
        val done = Semaphore(0)
        val finished = Semaphore(0)
        val guardian = ReentrantLock()
        var held = false
        cloud.fault = { operation, id ->
            guardian.lock()
            val hold = operation == BlobStore.Operation.WRITE && id == locator && !held
            if (hold) held = true
            guardian.unlock()
            if (hold) {
                reached.release()
                done.tryAcquire(300, TimeUnit.MILLISECONDS)
            }
            false
        }
        var slow: Result<Unit> = Result.success(Unit)
        val (mover, other) = first to second
        Thread {
            slow = runCatching { mover.relocate(StorageLocation.CLOUD) }
            finished.release()
        }.start()
        assertTrue(reached.tryAcquire(30, TimeUnit.SECONDS), "The first move stores its index at the destination")
        val fast = runCatching { other.relocate(StorageLocation.CLOUD) }
        done.release()
        assertTrue(finished.tryAcquire(30, TimeUnit.SECONDS), "The first move finishes")
        check(listOf(slow, fast), P(2, 3, 8), file, "two threads")
    }

    @Test
    fun testAChangeThatFindsItsVaultIsAnotherOneAsksForThatToBeOpenedFirst() {
        val cloud = this.cloud
        val secrets = listOf(ByteArray(32) { 1 }, ByteArray(32) { 9 })
        environment = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        val alone = VaultEnvironment(
            local = BlobStore(File(root, "alone")), cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf,
        )
        // Opened when nothing was stored under the combination, under either secret.
        val empty = open(P(2, 3, 8))
        assertFalse(empty.isPersisted)
        // Then a change that was to give another vault this combination stops half-way. A copy
        // of that vault is kept under the second secret.
        val (_, file, _, _, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        val theirs = Vault.open(combination = P(0, 1, 6), environment = alone, newVaultLocation = StorageLocation.CLOUD)
            .importData("theirs".utf8, name = "t.txt", parentID = null)
        // Whatever is done to the whole of what the empty one has become would leave the copy
        // out: it knows that vault's keys under one secret only.
        assertThrowsError(VaultException.ChangedElsewhere()) { empty.changeCombination(P(3, 4, 9)) }
        assertThrowsError(VaultException.ChangedElsewhere()) { empty.relocate(StorageLocation.CLOUD) }
        assertThrowsError(VaultException.ChangedElsewhere()) { empty.destroy() }
        assertFalse(open(P(3, 4, 9)).isPersisted)
        assertBytes("theirs".utf8, Vault.open(combination = P(0, 1, 6), environment = alone).data(theirs.id))
        // Opened with its own combination it is all there, and changes as a whole.
        val whole = open(P(0, 1, 6))
        assertEquals(setOf(file.id, theirs.id), whole.allEntries().map { it.id }.toSet())
        whole.changeCombination(P(3, 4, 9))
        for (reach in listOf(environment, alone)) {
            assertFalse(Vault.open(combination = P(0, 1, 6), environment = reach).isPersisted)
            assertEquals(2, Vault.open(combination = P(3, 4, 9), environment = reach).fileCount)
        }
    }

    // Swift's language and Foundation, as these tests use them

    /** Swift's `XCTAssertNoThrow(expression, message)`. */
    private inline fun assertNoThrow(message: String? = null, body: () -> Unit) {
        try {
            body()
        } catch (e: Exception) {
            throw AssertionError((message?.let { "$it: " } ?: "") + "unexpected error $e", e)
        }
    }

    /** Swift's `try?`. */
    private inline fun <T> attempt(body: () -> T): T? = try {
        body()
    } catch (e: Exception) {
        null
    }

    /**
     * Swift's `DispatchQueue.concurrentPerform(iterations:execute:)`: runs `body` on as many
     * threads at once and waits for all of them. What one of them throws fails the test.
     */
    private fun concurrentPerform(iterations: Int, body: (Int) -> Unit) {
        val failures = Collections.synchronizedList(ArrayList<Throwable>())
        val threads = (0 until iterations).map { number ->
            Thread {
                try {
                    body(number)
                } catch (e: Throwable) {
                    failures.add(e)
                }
            }
        }
        threads.forEach { it.start() }
        for (thread in threads) {
            thread.join(60_000)
            assertFalse(thread.isAlive, "A thread is still running")
        }
        failures.firstOrNull()?.let { throw it }
    }
}

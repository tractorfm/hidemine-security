package fm.tractor.hidemine.core

import org.junit.After
import org.junit.Test
import java.io.File
import java.util.Collections
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Port of the last part of `VaultTests` (HideMineCoreTests.swift), "Several devices" from the
 * first thing stored in an empty vault on: what is stored, merged, moved or deleted while
 * something else does the same, a newer or damaged index, and sorting.
 */
internal class VaultRacesTests : VaultTestCase() {
    @Test
    fun testTheFirstThingStoredGoesWhereTheCombinationLeadsByThen() {
        val cloud = this.cloud
        val mac = device("mac")
        // A vault turns up in iCloud, under the same secret, after an empty one was opened that
        // is to be kept on the device.
        var empty = open(P(2, 3, 8))
        var theirs = Vault.open(combination = P(2, 3, 8), environment = mac, newVaultLocation = StorageLocation.CLOUD)
            .importData("in iCloud".utf8, name = "a.txt", parentID = null)
        var folder = empty.createFolder(name = "mine", parentID = null)
        assertEquals(setOf(theirs.id, folder.id), empty.allEntries().map { it.id }.toSet())
        assertEquals(StorageLocation.CLOUD, empty.location)
        assertEquals(0, environment.local.blobCount)

        // The same when it is under another installation secret this device has.
        val secrets = listOf(ByteArray(32) { 1 }, ByteArray(32) { 9 })
        environment = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        val alone = VaultEnvironment(
            local = BlobStore(File(root, "alone")), cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf,
        )
        empty = open(P(0, 1, 6))
        theirs = Vault.open(combination = P(0, 1, 6), environment = alone, newVaultLocation = StorageLocation.CLOUD)
            .importData("in iCloud".utf8, name = "a.txt", parentID = null)
        folder = empty.createFolder(name = "mine", parentID = null)
        assertEquals(setOf(theirs.id, folder.id), empty.allEntries().map { it.id }.toSet())
        assertEquals(Vault.open(combination = P(0, 1, 6), environment = alone).identity, empty.identity)
        assertEquals(0, environment.local.blobCount)
        assertEquals(2, Vault.open(combination = P(0, 1, 6), environment = alone).allEntries().size)
    }

    @Test
    fun testTheFirstThingStoredKeepsWhatWasStoredWhileItsCopiesBecameOne() {
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val locator = keys(P(0, 1, 6)).locator
        // Opened when nothing was stored under the combination.
        val empty = open(P(0, 1, 6))
        assertFalse(empty.isPersisted)
        // Then there is a vault in iCloud, and a copy of it made on the device while iCloud was away.
        val kept = open(P(0, 1, 6), new = StorageLocation.CLOUD)
        val first = kept.importData("in iCloud".utf8, name = "a.txt", parentID = null)
        val second = Vault.open(combination = P(0, 1, 6), environment = offline)
            .importData("on the device".utf8, name = "b.txt", parentID = null)
        // The first thing stored through the empty one folds the two together. Once the merged
        // index is in iCloud, and the device's is about to go, something is saved to the vault
        // through the handle that was open before.
        var late: VaultEntry? = null
        var met = false
        local.fault = { operation, id ->
            if (id == locator && operation == BlobStore.Operation.REMOVE && !met) {
                met = true
                late = attempt { kept.createFolder(name = "late", parentID = null) }
            }
            false
        }
        val mine = empty.createFolder(name = "mine", parentID = null)
        local.fault = null
        val all = setOf(first.id, second.id, assertNotNull(late).id, mine.id)
        assertEquals(all, open(P(0, 1, 6)).allEntries().map { it.id }.toSet())
        assertEquals(all, empty.allEntries().map { it.id }.toSet())
        assertEquals(StorageLocation.CLOUD, empty.location)
    }

    @Test
    fun testAPlaceholderThatBecameAVaultMeanwhileIsNotTakenAway() {
        val cloud = this.cloud
        for (threads in listOf(false, true)) {
            val combination = if (threads) P(2, 3, 8) else P(0, 1, 6)
            val reserved = keys(combination)
            // A placeholder in iCloud, left where an index could not be removed.
            cloud.write(BlobCipher.encrypt(VaultIndex(kind = VaultKind.REGULAR).encoded(), reserved.indexKey), reserved.locator)
            cloud.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id == reserved.locator }
            val mine = open(combination)
            val theirs = open(combination, new = StorageLocation.CLOUD)
            assertFalse(mine.isPersisted || theirs.isPersisted || cloud.isAbsent(reserved.locator))
            // The first thing stored on the device finds the placeholder. At the moment it is
            // about to clear it away, another handle takes the combination for the first
            // hideout, in iCloud, and stores a folder there.
            var taken: Result<VaultEntry>? = null
            fun take() {
                taken = runCatching {
                    theirs.claim(VaultKind.PRIMARY)
                    theirs.createFolder(name = "theirs", parentID = null)
                }
            }
            val guardian = Any()
            var met = false
            val reached = Semaphore(0)
            val done = Semaphore(0)
            cloud.fault = fault@{ operation, id ->
                val first = synchronized(guardian) {
                    val first = operation == BlobStore.Operation.REMOVE && id == reserved.locator && !met
                    if (first) met = true
                    first
                }
                if (!first) return@fault false
                if (threads) {
                    reached.release()
                    done.tryAcquire(5, TimeUnit.SECONDS)
                } else {
                    take()
                }
                false
            }
            var folder: Result<VaultEntry>? = null
            if (threads) {
                val finished = Semaphore(0)
                Thread {
                    folder = runCatching { mine.createFolder(name = "mine", parentID = null) }
                    finished.release()
                }.start()
                assertTrue(reached.tryAcquire(30, TimeUnit.SECONDS), "The other thread never reached the placeholder")
                take()
                done.release()
                assertTrue(finished.tryAcquire(30, TimeUnit.SECONDS), "The other thread did not finish")
            } else {
                folder = runCatching { mine.createFolder(name = "mine", parentID = null) }
            }
            cloud.fault = null
            val stored = open(combination)
            assertEquals(
                setOf(assertNotNull(taken).getOrThrow().id, assertNotNull(folder).getOrThrow().id),
                stored.allEntries().map { it.id }.toSet(), "$threads",
            )
            assertEquals(VaultKind.PRIMARY, stored.kind, "$threads")
            assertEquals(StorageLocation.CLOUD, stored.location, "$threads")
            assertEquals(0, environment.local.blobCount, "$threads")
        }
    }

    @Test
    fun testWhatIsDoneToAWholeVaultMovesNothingWhileAVersionCannotBeRead() {
        val cloud = this.cloud
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val mac = device("mac")
        for (empty in listOf(true, false)) {
            val combination = if (empty) P(0, 1, 6) else P(2, 3, 8)
            val keys = this.keys(combination)
            // A vault opened when nothing was stored under the combination, or one kept on the
            // device.
            val vault = open(combination)
            val mine: VaultEntry?
            if (empty) {
                mine = Vault.open(combination = combination, environment = offline)
                    .importData("on the device".utf8, name = "b.txt", parentID = null)
            } else {
                mine = vault.importData("on the device".utf8, name = "b.txt", parentID = null)
            }
            // Then another device makes a vault under the combination in iCloud, and a third
            // stores a version of its index that cannot be read here yet.
            @Suppress("UNUSED_VARIABLE")
            val theirs = Vault.open(combination = combination, environment = mac, newVaultLocation = StorageLocation.CLOUD)
                .importData("in iCloud".utf8, name = "a.txt", parentID = null)
            cloud.conflictSource = { id ->
                if (id == keys.locator) listOf(BlobStore.Conflict(read = { throw StoreException.DownloadTimedOut() }, settle = {})) else emptyList()
            }
            val before = Before(local.read(keys.locator), cloud.read(keys.locator), local.blobCount, cloud.blobCount)
            fun isUntouched(): Boolean =
                local.read(keys.locator).contentEquals(before.local) && cloud.read(keys.locator).contentEquals(before.cloud) &&
                    local.blobCount == before.localCount && cloud.blobCount == before.cloudCount
            // Deleting it, changing its combination and moving it all begin by making one vault
            // of the two, which carries the device's file into iCloud. None of them gets that
            // far: each is refused with everything where it was.
            assertThrowsError(StoreException.DownloadTimedOut(), "$empty") { vault.destroy() }
            assertTrue(isUntouched(), "$empty")
            assertThrowsError(StoreException.DownloadTimedOut(), "$empty") { vault.changeCombination(P(5, 6, 11)) }
            assertTrue(isUntouched(), "$empty")
            assertThrowsError(StoreException.DownloadTimedOut(), "$empty") { vault.relocate(StorageLocation.CLOUD) }
            assertTrue(isUntouched(), "$empty")
            // The same while the version is from a later version of the app.
            keepAsConflict(asNewerVersion(cloud.read(keys.locator), keys), of = combination)
            assertThrowsError(VaultException.NewerVersion(), "$empty") { vault.destroy() }
            assertTrue(isUntouched(), "$empty")
            assertBytes(
                "on the device".utf8, Vault.open(combination = combination, environment = offline).data(assertNotNull(mine).id),
            )
            // Once it can be read, all of it goes.
            cloud.conflictSource = null
            vault.destroy()
            assertEquals(0, local.blobCount, "$empty")
            assertEquals(0, cloud.blobCount, "$empty")
        }
    }

    @Test
    fun testWhatAMergeCopiedForAnIndexItDidNotStoreDoesNotStay() {
        val cloud = this.cloud
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val locator = keys(P(0, 1, 6)).locator
        // A vault in iCloud, and a copy of it made on the device while iCloud was away.
        val kept = open(P(0, 1, 6), new = StorageLocation.CLOUD)
        val first = kept.importData("in iCloud".utf8, name = "a.txt", parentID = null)
        val apart = Vault.open(combination = P(0, 1, 6), environment = offline)
        val deleted = apart.importData("deleted meanwhile".utf8, name = "b.txt", parentID = null)
        val second = apart.importData("on the device".utf8, name = "c.txt", parentID = null)
        val carried = contents(second, P(0, 1, 6), local)
        // An opening folds the two together, and has copied the device's files to iCloud. At
        // the moment it is about to store the merged index, both indexes are stored again: a
        // folder is added in iCloud, and one of the files is deleted on the device.
        var late: VaultEntry? = null
        var met = false
        cloud.fault = { operation, id ->
            if (id == locator && operation == BlobStore.Operation.WRITE && cloud.exists(carried) && !met) {
                met = true
                late = attempt { kept.createFolder(name = "late", parentID = null) }
                try {
                    apart.delete(listOf(deleted.id))
                } catch (e: Exception) {
                    recordFailure(e)
                }
            }
            false
        }
        val joined = open(P(0, 1, 6))
        cloud.fault = null
        // The merge is made again, of what is there then. What it had copied of the deleted
        // file is in no index, and does not stay.
        assertEquals(setOf(first.id, second.id, assertNotNull(late).id), joined.allEntries().map { it.id }.toSet())
        assertBytes("on the device".utf8, joined.data(second.id))
        assertEquals(3, cloud.blobCount, "The index and the two files")
        assertEquals(0, local.blobCount)
        joined.destroy()
        assertEquals(0, cloud.blobCount)
    }

    @Test
    fun testAMergeThatFailsLeavesWhatAnotherMergeOfTheSameIndexStored() {
        val cloud = this.cloud
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        for (threads in listOf(false, true)) {
            val combination = if (threads) P(2, 3, 8) else P(0, 1, 6)
            val locator = keys(combination).locator
            // A vault in iCloud, and a copy of it made on the device while iCloud was away.
            val first = open(combination, new = StorageLocation.CLOUD).importData("in iCloud".utf8, name = "a.txt", parentID = null)
            val second = Vault.open(combination = combination, environment = offline).importData(
                "on the device".utf8, name = "b.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8),
            )
            val carried = contents(second, combination, local)
            // Two openings fold the two together at the same time. The first has copied the
            // device's file to iCloud and then cannot store the merged index. The second finds
            // the file in place, stores the index and takes the device's copy away.
            val guardian = Any()
            var met = false
            var other: Result<Vault>? = null
            val reached = Semaphore(0)
            val done = Semaphore(0)
            cloud.fault = fault@{ operation, id ->
                val isFirst = synchronized(guardian) {
                    val isFirst = operation == BlobStore.Operation.WRITE && id == locator && cloud.exists(carried) && !met
                    if (isFirst) met = true
                    isFirst
                }
                if (!isFirst) return@fault false
                if (threads) {
                    reached.release()
                    done.tryAcquire(500, TimeUnit.MILLISECONDS)
                } else {
                    other = runCatching { open(combination) }
                }
                true
            }
            var failed: Result<Vault>? = null
            if (threads) {
                val finished = Semaphore(0)
                Thread {
                    failed = runCatching { open(combination) }
                    finished.release()
                }.start()
                assertTrue(reached.tryAcquire(30, TimeUnit.SECONDS), "The other thread never reached the merged index")
                other = runCatching { open(combination) }
                done.release()
                assertTrue(finished.tryAcquire(30, TimeUnit.SECONDS), "The other thread did not finish")
            } else {
                failed = runCatching { open(combination) }
            }
            cloud.fault = null
            assertThrowsError("$threads") { assertNotNull(failed).getOrThrow() }
            val joined = assertNotNull(other).getOrThrow()
            for (vault in listOf(joined, open(combination))) {
                assertEquals(setOf(first.id, second.id), vault.allEntries().map { it.id }.toSet(), "$threads")
                assertBytes("on the device".utf8, vault.data(second.id), "$threads")
                assertBytes("t".utf8, vault.thumbnailData(second.id), "$threads")
            }
            assertEquals(0, local.blobCount, "$threads")
            joined.destroy()
            assertEquals(0, cloud.blobCount, "$threads")
        }
    }

    @Test
    fun testAnOpeningDuringAChangeOfCombinationLeavesOneVaultThatIsWhole() {
        val cloud = this.cloud
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val mac = device("mac")
        // Whichever of the two the vault ends up under, that combination opens the file and
        // the other does not.
        fun check(outcome: Result<Unit>, old: Combination, new: Combination, file: VaultEntry, message: String) {
            local.fault = null
            cloud.fault = null
            val underOld = open(old)
            val underNew = open(new)
            if (outcome.isSuccess) {
                assertBytes("on the device".utf8, underNew.data(file.id), message)
                assertNotNull(underNew.thumbnailData(file.id), message)
                assertNull(underOld.entry(file.id), message)
            } else {
                assertBytes("on the device".utf8, underOld.data(file.id), message)
                assertNotNull(underOld.thumbnailData(file.id), message)
                assertFalse(underNew.isPersisted, message)
            }
        }
        // A vault on the device, open since before iCloud arrived, and one that another device
        // made under the same combination in iCloud.
        fun setUp(combination: Combination): Pair<Vault, VaultEntry> {
            val vault = Vault.open(combination = combination, environment = offline)
            val file = vault.importData(
                "on the device".utf8, name = "b.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8),
            )
            Vault.open(combination = combination, environment = mac, newVaultLocation = StorageLocation.CLOUD)
                .importData("in iCloud".utf8, name = "a.txt", parentID = null)
            return vault to file
        }

        // The combination is entered again, and the two are folded together, at the moment the
        // change of combination has the key back to the old index to store, or the old index to
        // take away.
        val pairs = listOf(P(0, 1, 6) to P(2, 3, 8), P(5, 6, 11) to P(7, 8, 13))
        for ((number, pair) in pairs.withIndex()) {
            val (old, new) = pair
            val (vault, file) = setUp(old)
            val watched = if (number == 0) Vault.link(keys(new)).locator else keys(old).locator
            var met = false
            var opened: Result<Vault>? = null
            local.fault = { operation, id ->
                if (id == watched && operation == (if (number == 0) BlobStore.Operation.WRITE else BlobStore.Operation.REMOVE) && !met) {
                    met = true
                    opened = runCatching { open(old) }
                }
                false
            }
            val outcome = runCatching { vault.changeCombination(new) }
            assertNoThrow("$number") { assertNotNull(opened).getOrThrow() }
            check(outcome, old, new, file, "one inside the other, $number")
        }

        // The same from two threads: the opening has read the device's index and is about to
        // store the merged one when the change of combination completes.
        val (old, new) = P(10, 11, 16) to P(12, 13, 18)
        val (vault, file) = setUp(old)
        val link = Vault.link(keys(new)).locator
        val locator = keys(old).locator
        val guardian = Any()
        var heldChange = false
        var heldOpening = false
        val changeReached = Semaphore(0)
        val changeGo = Semaphore(0)
        val openingReached = Semaphore(0)
        val openingGo = Semaphore(0)
        local.fault = { operation, id ->
            val hold = synchronized(guardian) {
                val hold = operation == BlobStore.Operation.WRITE && id == link && !heldChange
                if (hold) heldChange = true
                hold
            }
            if (hold) {
                changeReached.release()
                changeGo.tryAcquire(5, TimeUnit.SECONDS)
            }
            false
        }
        cloud.fault = { operation, id ->
            val hold = synchronized(guardian) {
                val hold = operation == BlobStore.Operation.WRITE && id == locator && !heldOpening
                if (hold) heldOpening = true
                hold
            }
            if (hold) {
                openingReached.release()
                openingGo.tryAcquire(5, TimeUnit.SECONDS)
            }
            false
        }
        var outcome: Result<Unit> = Result.success(Unit)
        var opened: Result<Vault>? = null
        val changed = Semaphore(0)
        val joined = Semaphore(0)
        Thread {
            outcome = runCatching { vault.changeCombination(new) }
            changed.release()
        }.start()
        assertTrue(changeReached.tryAcquire(30, TimeUnit.SECONDS), "The change never reached the key blob")
        Thread {
            opened = runCatching { open(old) }
            joined.release()
        }.start()
        // The opening gets as far as it can while the change is held.
        openingReached.tryAcquire(500, TimeUnit.MILLISECONDS)
        changeGo.release()
        assertTrue(changed.tryAcquire(30, TimeUnit.SECONDS), "The change did not finish")
        openingGo.release()
        assertTrue(joined.tryAcquire(30, TimeUnit.SECONDS), "The opening did not finish")
        assertNotNull(opened).getOrThrow()
        check(outcome, old, new, file, "two threads")
    }

    @Test
    fun testWhatIsStoredWhileAVaultIsDeletedOrEmptiedIsNotLeftBehind() {
        val phone = device("phone")
        val mac = device("mac")
        val cloud = this.cloud
        val locator = keys(P(0, 1, 6)).locator
        // A vault in iCloud, open on two devices. One deletes it, and at the moment its index is
        // about to go the other stores a file in it.
        var onPhone = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
        var file = onPhone.importData("first".utf8, name = "a.txt", parentID = null)
        var onMac = Vault.open(combination = P(0, 1, 6), environment = mac)
        var late: VaultEntry? = null
        var met = false
        cloud.fault = { operation, id ->
            if (id == locator && operation == BlobStore.Operation.REMOVE && !met) {
                met = true
                late = attempt { onMac.importData("stored meanwhile".utf8, name = "b.txt", parentID = null) }
            }
            false
        }
        onPhone.destroy()
        assertNotNull(late)
        assertEquals(0, cloud.blobCount, "What the other stored went with the vault")
        assertFalse(Vault.open(combination = P(0, 1, 6), environment = mac).isPersisted)

        // The same when one deletes the last thing in it: the vault is not taken away from
        // under what the other has just stored.
        onPhone = Vault.open(combination = P(0, 1, 6), environment = phone, newVaultLocation = StorageLocation.CLOUD)
        file = onPhone.importData("first".utf8, name = "a.txt", parentID = null)
        onMac = Vault.open(combination = P(0, 1, 6), environment = mac)
        late = null
        met = false
        onPhone.delete(listOf(file.id))
        cloud.fault = null
        val stored = Vault.open(combination = P(0, 1, 6), environment = phone)
        assertEquals(listOf(assertNotNull(late).id), stored.allEntries().map { it.id })
        assertBytes("stored meanwhile".utf8, stored.data(assertNotNull(late).id))
        assertEquals(2, cloud.blobCount, "The index and the one file")
    }

    @Test
    fun testWhatAMergeCopiedStaysWhileAVersionOfTheIndexListsIt() {
        val cloud = this.cloud
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val mac = device("mac")
        for (readable in listOf(true, false)) {
            val combination = if (readable) P(0, 1, 6) else P(2, 3, 8)
            val locator = keys(combination).locator
            // A vault another device keeps in iCloud. What it stored last has not arrived here.
            val theirs = Vault.open(combination = combination, environment = mac, newVaultLocation = StorageLocation.CLOUD)
            val first = theirs.importData("in iCloud".utf8, name = "a.txt", parentID = null)
            val arrived = cloud.read(locator)
            val late = theirs.createFolder(name = "late", parentID = null)
            val onItsWay = cloud.read(locator)
            cloud.write(arrived, locator)
            // And a copy of the vault made on this device while iCloud was away.
            val second = Vault.open(combination = combination, environment = offline).importData(
                "on the device".utf8, name = "b.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8),
            )
            val carried = contents(second, combination, local)
            // An opening folds the two together, and has copied the device's file to iCloud.
            // Before it stores the merged index another opening does the same: it finds the file
            // in place, stores an index that lists it and takes the device's copy away. Then
            // what the other device stored arrives. iCloud keeps that as the index, and sets the
            // one that lists the device's file aside as a version of it.
            var met = false
            var other: Result<Vault>? = null
            var merged = ByteArray(0)
            cloud.fault = fault@{ operation, id ->
                if (!(operation == BlobStore.Operation.WRITE && id == locator && cloud.exists(carried) && !met)) return@fault false
                met = true
                other = runCatching { open(combination) }
                try {
                    merged = cloud.read(locator)
                    cloud.write(onItsWay, locator)
                    if (readable) {
                        keepAsConflict(merged, of = combination)
                    } else {
                        // Which cannot be read here yet.
                        cloud.conflictSource = { id ->
                            if (id == locator) listOf(BlobStore.Conflict(read = { throw StoreException.DownloadTimedOut() }, settle = {})) else emptyList()
                        }
                    }
                } catch (e: Exception) {
                    recordFailure(e)
                }
                false
            }
            val joined = open(combination)
            cloud.fault = null
            assertNoThrow("$readable") { assertNotNull(other).getOrThrow() }
            // The first opening finds the device's index gone and an index in iCloud that does
            // not list what it copied. It is still part of the vault: the version lists it.
            if (!readable) {
                assertEquals(setOf(first.id, late.id), joined.allEntries().map { it.id }.toSet())
                keepAsConflict(merged, of = combination)
            }
            joined.refresh()
            for (vault in listOf(joined, open(combination))) {
                assertEquals(setOf(first.id, late.id, second.id), vault.allEntries().map { it.id }.toSet(), "$readable")
                assertBytes("on the device".utf8, vault.data(second.id), "$readable")
                assertBytes("t".utf8, vault.thumbnailData(second.id), "$readable")
            }
            assertEquals(0, local.blobCount, "$readable")
            joined.destroy()
            assertEquals(0, cloud.blobCount, "$readable")
        }
    }

    @Test
    fun testAMoveThatIsTakenBackLeavesWhatWasStoredAtTheDestinationMeanwhile() {
        val cloud = this.cloud
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val mac = device("mac")
        // The last two: iCloud keeps what was saved there as a version next to the index, which
        // itself is as the move stored it. It does so at once, or only after the first time it
        // is asked whether there are versions, when it says there are none.
        val cases = listOf(
            MoveCase(P(0, 1, 6), StorageLocation.CLOUD, false, Arrival.inTheIndex),
            MoveCase(P(2, 3, 8), StorageLocation.CLOUD, true, Arrival.inTheIndex),
            MoveCase(P(5, 6, 11), StorageLocation.LOCAL, false, Arrival.inTheIndex),
            MoveCase(P(7, 8, 13), StorageLocation.CLOUD, false, Arrival.asAVersion),
            MoveCase(P(10, 11, 16), StorageLocation.CLOUD, false, Arrival.asAVersionLater),
        )
        for ((combination, destination, threads, arrival) in cases) {
            val message = "to ${destination.rawValue}, $threads, $arrival"
            val locator = keys(combination).locator
            val origin = if (destination == StorageLocation.CLOUD) StorageLocation.LOCAL else StorageLocation.CLOUD
            val source = if (destination == StorageLocation.CLOUD) local else cloud
            // A vault in one of the two stores. Something else has the combination open that
            // sees only the other store, with nothing under the combination there so far:
            // another device for iCloud, and for this device what was opened without iCloud.
            val vault = open(combination, new = origin)
            val first = vault.importData("first".utf8, name = "a.txt", parentID = null)
            val elsewhere = if (destination == StorageLocation.CLOUD) mac else offline
            val other = Vault.open(combination = combination, environment = elsewhere, newVaultLocation = destination)
            // The vault moves. Its index is at the destination, and the one where it was will
            // not go. At that moment the other one stores a file in the vault it finds there.
            val guardian = Any()
            var met = false
            var late: Result<VaultEntry>? = null
            source.fault = fault@{ operation, id ->
                if (!(operation == BlobStore.Operation.REMOVE && id == locator)) return@fault false
                val isFirst = synchronized(guardian) {
                    val isFirst = !met
                    met = true
                    isFirst
                }
                if (!isFirst) return@fault true
                fun store() {
                    late = runCatching { other.importData("stored meanwhile".utf8, name = "b.txt", parentID = null) }
                }
                if (threads) {
                    val stored = Semaphore(0)
                    Thread {
                        store()
                        stored.release()
                    }.start()
                    stored.tryAcquire(5, TimeUnit.SECONDS)
                } else if (arrival != Arrival.inTheIndex) {
                    fun deliver() {
                        try {
                            val published = cloud.read(locator)
                            store()
                            val saved = cloud.read(locator)
                            cloud.write(published, locator)
                            keepAsConflict(saved, of = combination)
                        } catch (e: Exception) {
                            recordFailure(e)
                        }
                    }
                    if (arrival == Arrival.asAVersion) {
                        deliver()
                    } else {
                        cloud.conflictSource = { id ->
                            if (id == locator) deliver()
                            emptyList()
                        }
                    }
                } else {
                    store()
                }
                true
            }
            assertThrowsError(VaultException.DeletionFailed(), message) { vault.relocate(destination) }
            source.fault = null
            // The vault is where it was. The index the move had stored at the destination is
            // not taken away from under what was saved to it there.
            assertEquals(origin, vault.location, message)
            assertEquals(destination == StorageLocation.CLOUD, vault.hasCopyInCloud, message)
            assertBytes("first".utf8, vault.data(first.id), message)
            val entry = assertNotNull(late).getOrThrow()
            val found = Vault.open(combination = combination, environment = elsewhere)
            assertBytes("stored meanwhile".utf8, found.data(entry.id), message)
            assertBytes("first".utf8, found.data(first.id), message)
            // With both in view the two are one vault, which holds each file once.
            val joined = open(combination)
            assertEquals(StorageLocation.CLOUD, joined.location, message)
            assertEquals(setOf(first.id, entry.id), joined.allEntries().map { it.id }.toSet(), message)
            assertBytes("first".utf8, joined.data(first.id), message)
            assertBytes("stored meanwhile".utf8, joined.data(entry.id), message)
            assertEquals(0, local.blobCount, message)
            assertEquals(3, cloud.blobCount, "The index and the two files, " + message)
            joined.destroy()
            assertEquals(0, cloud.blobCount, message)
        }
    }

    @Test
    fun testACombinationIsNotChangedPartWayWhileAnIndexItOpensCannotBeUsed() {
        val cloud = this.cloud
        val local = environment.local
        val secrets = listOf(ByteArray(32) { 9 }, ByteArray(32) { 1 })
        environment = VaultEnvironment(local = local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = secrets, kdf = environment.kdf)
        val alone = VaultEnvironment(
            local = BlobStore(File(root, "alone")), cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf,
        )
        val mac = device("mac")
        val own = keys(P(0, 1, 6))
        val other = keys(P(0, 1, 6), alone)
        // A vault kept on the device, and open.
        val vault = open(P(0, 1, 6))
        val mine = vault.importData("on the device".utf8, name = "b.txt", parentID = null)
        // Since it was opened, another device has made a vault under the combination in iCloud,
        // and so has one that had an installation secret of its own.
        Vault.open(combination = P(0, 1, 6), environment = mac, newVaultLocation = StorageLocation.CLOUD)
            .importData("in iCloud".utf8, name = "a.txt", parentID = null)
        Vault.open(combination = P(0, 1, 6), environment = alone, newVaultLocation = StorageLocation.CLOUD)
            .importData("under another secret".utf8, name = "c.txt", parentID = null)
        val sealed = cloud.read(other.locator)
        val before = Before(local.read(own.locator), cloud.read(own.locator), local.blobCount, cloud.blobCount)
        fun isUntouched(): Boolean =
            local.read(own.locator).contentEquals(before.local) && cloud.read(own.locator).contentEquals(before.cloud) &&
                local.blobCount == before.localCount && cloud.blobCount == before.cloudCount
        // Changing the combination begins by making one vault of everything the old one opens,
        // which carries the device's file into iCloud. While one of those indexes cannot be
        // used, damaged or written by a later version of the app, it does not get that far.
        cloud.write(ByteArray(64), other.locator)
        assertThrowsError(VaultException.CorruptedIndex()) { vault.changeCombination(P(5, 6, 11)) }
        assertTrue(isUntouched())
        cloud.write(asNewerVersion(sealed, other), other.locator)
        assertThrowsError(VaultException.NewerVersion()) { vault.changeCombination(P(5, 6, 11)) }
        assertTrue(isUntouched())
        // The same goes for entering the combination: it does not open, and nothing has moved.
        assertThrowsError(VaultException.NewerVersion()) { open(P(0, 1, 6)) }
        assertTrue(isUntouched())
        // Nor is the vault deleted next to an index it cannot make sense of.
        assertThrowsError(VaultException.NewerVersion()) { vault.destroy() }
        assertTrue(isUntouched())
        assertBytes("on the device".utf8, Vault.open(combination = P(0, 1, 6), environment = offline).data(mine.id))
        // Once it can be used, the three become one vault under the new combination.
        cloud.write(sealed, other.locator)
        vault.changeCombination(P(5, 6, 11))
        val changed = open(P(5, 6, 11))
        assertEquals(setOf("a.txt", "b.txt", "c.txt"), changed.allEntries().map { it.name }.toSet())
        assertBytes("on the device".utf8, changed.data(mine.id))
        assertFalse(open(P(0, 1, 6)).isPersisted)
        assertEquals(0, local.blobCount)
        assertEquals(4, cloud.blobCount, "The index and the three files")
    }

    @Test
    fun testAChangeToACombinationInUseIsRefusedWithEverythingWhereItWas() {
        val cloud = this.cloud
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val mac = device("mac")
        // The last one: the combination that is taken opens no vault of its own, only an index
        // that leads to another vault, left by a change that stopped half-way.
        val cases = listOf(
            ChangeCase(false, false, P(0, 1, 6), P(5, 6, 11), P(7, 8, 13)),
            ChangeCase(true, false, P(2, 3, 8), P(10, 11, 16), P(12, 13, 18)),
            ChangeCase(false, true, P(15, 16, 21), P(17, 18, 23), P(1, 2, 7)),
        )
        for ((empty, leading, old, taken, free) in cases) {
            val own = keys(old)
            // A vault kept on the device, and open. Or, opened when nothing was stored under
            // the combination: the vault was made on the device since, by something else.
            val vault = open(old)
            val writer = if (empty) Vault.open(combination = old, environment = offline) else vault
            val mine = writer.importData("on the device".utf8, name = "b.txt", parentID = null)
            assertEquals(!empty, vault.isPersisted)
            // Since then another device has made one under the same combination in iCloud.
            // Another combination opens a vault already.
            Vault.open(combination = old, environment = mac, newVaultLocation = StorageLocation.CLOUD)
                .importData("in iCloud".utf8, name = "a.txt", parentID = null)
            if (leading) {
                leftOpeningWithBoth(P(6, 7, 12), taken)
            } else {
                open(taken).importData("another vault".utf8, name = "c.txt", parentID = null)
            }
            val before = Before(local.read(own.locator), cloud.read(own.locator), local.blobCount, cloud.blobCount)
            // Changing the combination makes one vault of the two first, which carries the
            // device's file into iCloud. A change to a combination that is taken does not get
            // that far.
            val message = "$empty, $leading"
            assertThrowsError(VaultException.CombinationInUse(), message) { vault.changeCombination(taken) }
            assertBytes(before.local, local.read(own.locator), message)
            assertBytes(before.cloud, cloud.read(own.locator), message)
            assertEquals(before.localCount, local.blobCount, message)
            assertEquals(before.cloudCount, cloud.blobCount, message)
            assertEquals(StorageLocation.LOCAL, vault.location, message)
            assertBytes("on the device".utf8, Vault.open(combination = old, environment = offline).data(mine.id), message)
            // One that is free goes through, and takes both along.
            vault.changeCombination(free)
            assertEquals(setOf("a.txt", "b.txt"), open(free).allEntries().map { it.name }.toSet(), message)
            assertFalse(open(old).isPersisted, message)
        }
    }

    @Test
    fun testWhatACopyTakesInWhileItsVaultIsDeletedGoesWithIt() {
        val cloud = this.cloud
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        for (threads in listOf(false, true)) {
            val combination = if (threads) P(2, 3, 8) else P(0, 1, 6)
            val locator = keys(combination).locator
            // A vault in iCloud, open here, and a copy of it made on the device since, by
            // something that could not see iCloud.
            val vault = open(combination, new = StorageLocation.CLOUD)
            vault.importData("in iCloud".utf8, name = "a.txt", parentID = null)
            val apart = Vault.open(combination = combination, environment = offline)
            apart.importData("on the device".utf8, name = "b.txt", parentID = null)
            // The vault is deleted, and the copy with it. Deletion has read what the copy lists
            // and is about to take its index away when a file is stored in the copy.
            val guardian = Any()
            var met = false
            var late: Result<VaultEntry>? = null
            local.fault = fault@{ operation, id ->
                val isFirst = synchronized(guardian) {
                    val isFirst = operation == BlobStore.Operation.REMOVE && id == locator && !met
                    if (isFirst) met = true
                    isFirst
                }
                if (!isFirst) return@fault false
                fun store() {
                    late = runCatching { apart.importData("stored meanwhile".utf8, name = "c.txt", parentID = null) }
                }
                if (threads) {
                    val stored = Semaphore(0)
                    Thread {
                        store()
                        stored.release()
                    }.start()
                    stored.tryAcquire(5, TimeUnit.SECONDS)
                } else {
                    store()
                }
                false
            }
            vault.destroy()
            local.fault = null
            assertNoThrow("$threads") { assertNotNull(late).getOrThrow() }
            // What the copy lists by then is looked at again, and goes with the rest.
            assertEquals(0, local.blobCount, "$threads")
            assertEquals(0, cloud.blobCount, "$threads")
            assertFalse(open(combination).isPersisted, "$threads")
        }
    }

    @Test
    fun testDeletingAVaultNeverDeletesTheOneACopyOfItCameToLeadTo() {
        val cloud = this.cloud
        val local = environment.local
        val mac = device("mac")
        // Another vault, kept in iCloud, whose change to this combination stopped half-way. It
        // left an index under this combination that only leads to it, which has not arrived on
        // this device yet.
        val (_, theirs, _, stray, _) = leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud = true)
        val leading = cloud.read(stray)
        assertTrue(cloud.remove(stray))
        // A vault on the device under that combination, and a copy of it that another device
        // made in iCloud.
        val vault = open(P(2, 3, 8))
        vault.importData("mine".utf8, name = "b.txt", parentID = null)
        Vault.open(combination = P(2, 3, 8), environment = mac, newVaultLocation = StorageLocation.CLOUD)
            .importData("a copy".utf8, name = "c.txt", parentID = null)
        assertEquals(stray, keys(P(2, 3, 8)).locator)
        // The vault is deleted. Its own index is gone and the copy's is about to go when iCloud
        // puts the index that leads to the other vault in its place.
        var met = false
        cloud.fault = { operation, id ->
            if (operation == BlobStore.Operation.REMOVE && id == stray && !met) {
                met = true
                try {
                    cloud.write(leading, stray)
                } catch (e: Exception) {
                    recordFailure(e)
                }
            }
            false
        }
        assertThrowsError(VaultException.ChangedElsewhere()) { vault.destroy() }
        cloud.fault = null
        assertTrue(met)
        assertEquals(0, local.blobCount, "What the vault kept on the device went")
        // The other vault was not the one to delete, and is not deleted through this handle
        // afterwards either: the handle is no vault any more.
        assertThrowsError(VaultException.ChangedElsewhere()) { vault.destroy() }
        assertThrowsError(VaultException.ChangedElsewhere()) { vault.importData("more".utf8, name = "d.txt", parentID = null) }
        assertBytes("secret".utf8, open(P(0, 1, 6)).data(theirs.id))
    }

    @Test
    fun testADeletionThatLooksAgainStillSaysWhatWouldNotGo() {
        val cloud = this.cloud
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val locator = keys(P(0, 1, 6)).locator
        // A vault in iCloud, open here, and a copy of it made on the device since.
        val vault = open(P(0, 1, 6), new = StorageLocation.CLOUD)
        val first = vault.importData("in iCloud".utf8, name = "a.txt", parentID = null)
        val stuck = assertNotNull(storedIndex(P(0, 1, 6), cloud).entries[first.id]?.blobID)
        val apart = Vault.open(combination = P(0, 1, 6), environment = offline)
        apart.importData("on the device".utf8, name = "b.txt", parentID = null)
        // The vault is deleted. A file is stored in the copy at the moment its index is to go,
        // so all that is left is looked at again. Storage will not let go of the file the vault
        // kept in iCloud, whose index is gone by then.
        var met = false
        local.fault = { operation, id ->
            if (operation == BlobStore.Operation.REMOVE && id == locator && !met) {
                met = true
                attempt { apart.importData("stored meanwhile".utf8, name = "c.txt", parentID = null) }
            }
            false
        }
        cloud.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id == stuck }
        assertThrowsError(VaultException.DeletionIncomplete()) { vault.destroy() }
        local.fault = null
        cloud.fault = null
        assertTrue(met)
        // The vault is gone, with what the copy took in. What would not go is reported.
        assertFalse(open(P(0, 1, 6)).isPersisted)
        assertEquals(0, local.blobCount)
        assertEquals(1, cloud.blobCount, "The file that storage kept")
        assertTrue(cloud.exists(stuck))
    }

    @Test
    fun testWhatAMergeCouldNotSettleIsRememberedUntilItCanBe() {
        val cloud = this.cloud
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        // What holds the cleanup up: a version of the index that cannot be read yet and then
        // can, the same while the index cannot be written any more either, a version that turns
        // out to be damaged, or storage that will not let go of the file.
        for ((number, obstacle) in Obstacle.values().withIndex()) {
            val combination = listOf(P(0, 1, 6), P(2, 3, 8), P(5, 6, 11), P(7, 8, 13))[number]
            val locator = keys(combination).locator
            // A vault in iCloud, and a copy of it made on the device while iCloud was away.
            val kept = open(combination, new = StorageLocation.CLOUD)
            val first = kept.importData("in iCloud".utf8, name = "a.txt", parentID = null)
            val version = cloud.read(locator)
            val apart = Vault.open(combination = combination, environment = offline)
            val deleted = apart.importData("deleted meanwhile".utf8, name = "b.txt", parentID = null)
            val second = apart.importData("on the device".utf8, name = "c.txt", parentID = null)
            val inQuestion = contents(deleted, combination, local)
            if (obstacle != Obstacle.refused) {
                // iCloud keeps a version of the index that another device stored, and that
                // cannot be read here yet.
                cloud.conflictSource = { id ->
                    if (id == locator) listOf(BlobStore.Conflict(read = { throw StoreException.DownloadTimedOut() }, settle = {})) else emptyList()
                }
            }
            // An opening folds the two together, and has copied the device's files to iCloud. At
            // the moment it is about to store the merged index, both indexes are stored again: a
            // folder is added in iCloud, and one of the files is deleted on the device. The
            // merge is made again, and stores an index that does not list that file.
            var late: VaultEntry? = null
            var met = false
            var busy = false
            var later = 0
            cloud.fault = fault@{ operation, id ->
                if (id == locator && operation == BlobStore.Operation.WRITE && cloud.exists(inQuestion) && !met) {
                    met = true
                    busy = true
                    late = attempt { kept.createFolder(name = "late", parentID = null) }
                    try {
                        apart.delete(listOf(deleted.id))
                    } catch (e: Exception) {
                        recordFailure(e)
                    }
                    busy = false
                    return@fault false
                }
                if (id == locator && operation == BlobStore.Operation.WRITE && met && !busy) {
                    // From the moment the merged index is stored, the index cannot be written.
                    later += 1
                    if (obstacle == Obstacle.unwritable && later > 1) return@fault true
                }
                obstacle == Obstacle.refused && operation == BlobStore.Operation.REMOVE && id == inQuestion
            }
            val joined = open(combination)
            cloud.fault = null
            assertEquals(1, later, "Nothing is left to write once the merged index is stored, $obstacle")
            // What it had copied of the deleted file is in no index. It stays for the time
            // being: the version might list it, or storage keeps it. The index has said that it
            // was brought there since before it was.
            val listed = setOf(first.id, second.id, assertNotNull(late).id)
            assertEquals(listed, joined.allEntries().map { it.id }.toSet(), "$obstacle")
            assertEquals(4, cloud.blobCount, "The index, the two files and the one in question, $obstacle")
            assertEquals(0, local.blobCount, "$obstacle")
            assertEquals(listOf(inQuestion), storedIndex(combination, cloud).incoming?.map { it.blob }, "$obstacle")
            // The version can be read, and does not list it; it turns out to be damaged past
            // reading, and lists nothing; or storage lets go. The next look at the vault takes
            // the file away.
            when (obstacle) {
                Obstacle.unread, Obstacle.unwritable -> keepAsConflict(version, of = combination)
                Obstacle.damaged -> keepAsConflict(ByteArray(64), of = combination)
                Obstacle.refused -> {}
            }
            joined.refresh()
            assertEquals(listed, joined.allEntries().map { it.id }.toSet(), "$obstacle")
            assertBytes("on the device".utf8, joined.data(second.id), "$obstacle")
            assertEquals(3, cloud.blobCount, "The index and the two files, $obstacle")
            assertNull(storedIndex(combination, cloud).incoming, "$obstacle")
            joined.destroy()
            assertEquals(0, cloud.blobCount, "$obstacle")
            cloud.conflictSource = null

            // While it is on record it also goes with the vault, whoever deletes it.
            if (obstacle == Obstacle.unread) {
                val again = open(P(10, 11, 16), new = StorageLocation.CLOUD)
                again.importData("in iCloud".utf8, name = "a.txt", parentID = null)
                rewriteIndex(P(10, 11, 16), cloud) {
                    it.copy(incoming = listOf(VaultIndex.Incoming(blob = "0123456789abcdef0123456789abcdef", device = "another")))
                }
                cloud.write("brought here by a merge".utf8, "0123456789abcdef0123456789abcdef")
                again.refresh()
                assertEquals(3, cloud.blobCount, "Not this device's to take away while the vault is there")
                again.destroy()
                assertEquals(0, cloud.blobCount)
            }
        }
    }

    @Test
    fun testNothingAMergeBringsToICloudIsLeftThereUnrecorded() {
        val cloud = this.cloud
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val mac = device("mac")
        // The merge cannot note what it is about to copy. Or it cannot store the merged index
        // and cannot take back what it copied, and is made again later; or the device's copy is
        // deleted before anything else happens.
        for ((number, course) in Course.values().withIndex()) {
            val combination = listOf(P(0, 1, 6), P(2, 3, 8), P(5, 6, 11))[number]
            val locator = keys(combination).locator
            // A vault in iCloud, and a copy of it made on the device while iCloud was away.
            val theirs = Vault.open(combination = combination, environment = mac, newVaultLocation = StorageLocation.CLOUD)
            val first = theirs.importData("in iCloud".utf8, name = "a.txt", parentID = null)
            val apart = Vault.open(combination = combination, environment = offline)
            val second = apart.importData(
                "on the device".utf8, name = "b.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8),
            )
            val carried = contents(second, combination, local)
            val before = cloud.read(locator)
            // An opening is to fold the two together, and the iCloud index cannot be written
            // from the start. Or, once the device's file has been copied, the index cannot be
            // written and nothing can be removed.
            cloud.fault = fault@{ operation, id ->
                if (course == Course.notNoted) return@fault operation == BlobStore.Operation.WRITE && id == locator
                cloud.exists(carried) &&
                    (operation == BlobStore.Operation.REMOVE || (operation == BlobStore.Operation.WRITE && id == locator))
            }
            assertThrowsError("$course") { open(combination) }
            cloud.fault = null
            assertBytes("on the device".utf8, Vault.open(combination = combination, environment = offline).data(second.id))
            when (course) {
                Course.notNoted -> {
                    // Nothing was copied, and nothing has changed.
                    assertBytes(before, cloud.read(locator))
                    assertEquals(2, cloud.blobCount, "The index and its file")
                }
                Course.madeAgain, Course.deletedSince -> {
                    // What was copied is there, and on record in the index.
                    assertEquals(4, cloud.blobCount, "The index, its file, and the device's file with its thumbnail")
                    assertEquals(2, storedIndex(combination, cloud).incoming?.size, "$course")
                    assertEquals(setOf(first.id), Vault.open(combination = combination, environment = mac).allEntries().map { it.id }.toSet())
                }
            }
            if (course == Course.deletedSince) {
                // The device's copy is deleted. The next look at the vault from this device
                // takes away what was brought to iCloud for it. Another device leaves it alone:
                // seen from there, the merge may be still under way.
                apart.destroy()
                theirs.refresh()
                assertEquals(4, cloud.blobCount)
                val alone = open(combination)
                assertEquals(setOf(first.id), alone.allEntries().map { it.id }.toSet())
                assertEquals(2, cloud.blobCount, "The index and its file")
                assertNull(storedIndex(combination, cloud).incoming)
                alone.destroy()
            } else {
                // Made again, the merge finds the file in place where it was copied, and the
                // index that lists it has no note left.
                val joined = open(combination)
                assertEquals(setOf(first.id, second.id), joined.allEntries().map { it.id }.toSet(), "$course")
                assertBytes("on the device".utf8, joined.data(second.id), "$course")
                assertBytes("t".utf8, joined.thumbnailData(second.id), "$course")
                assertNull(storedIndex(combination, cloud).incoming, "$course")
                assertEquals(4, cloud.blobCount, "$course")
                assertEquals(0, local.blobCount, "$course")
                joined.destroy()
            }
            assertEquals(0, cloud.blobCount, "$course")
            assertEquals(0, local.blobCount, "$course")
        }
    }

    @Test
    fun testWhatAVersionFoldedInWhileAMergeCleansUpListsIsNotTakenAway() {
        val cloud = this.cloud
        val local = environment.local
        val offline = VaultEnvironment(local = local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val mac = device("mac")
        for (threads in listOf(false, true)) {
            val combination = if (threads) P(2, 3, 8) else P(0, 1, 6)
            val locator = keys(combination).locator
            // A vault another device keeps in iCloud, and has open. What it stored last has not
            // arrived here.
            val theirs = Vault.open(combination = combination, environment = mac, newVaultLocation = StorageLocation.CLOUD)
            val first = theirs.importData("in iCloud".utf8, name = "a.txt", parentID = null)
            val arrived = cloud.read(locator)
            val late = theirs.createFolder(name = "late", parentID = null)
            val onItsWay = cloud.read(locator)
            cloud.write(arrived, locator)
            // And a copy of the vault made on this device while iCloud was away.
            val second = Vault.open(combination = combination, environment = offline)
                .importData("on the device".utf8, name = "b.txt", parentID = null)
            val carried = contents(second, combination, local)
            // An opening folds the two together, and has copied the device's file to iCloud.
            // Another opening stores an index that lists it and takes the device's copy away,
            // and then what the other device stored arrives: iCloud keeps that as the index, and
            // the one that lists the device's file as a version of it. The first opening finds
            // an index that does not list what it copied. At the moment it asks which versions
            // there are, the other device folds that version in, and it is a version no more.
            val guardian = Any()
            var versions = mutableListOf<ByteArray>()
            var met = false
            var asked = false
            var other: Result<Vault>? = null
            var refreshed: Result<Boolean>? = null
            val waited = Semaphore(0)
            val finished = Semaphore(0)
            cloud.fault = fault@{ operation, id ->
                if (!(operation == BlobStore.Operation.WRITE && id == locator && cloud.exists(carried) && !met)) return@fault false
                met = true
                other = runCatching { open(combination) }
                try {
                    val merged = cloud.read(locator)
                    cloud.write(onItsWay, locator)
                    versions = mutableListOf(merged)
                } catch (e: Exception) {
                    recordFailure(e)
                }
                cloud.conflictSource = source@{ id ->
                    if (id != locator) return@source emptyList()
                    val isFirst = synchronized(guardian) {
                        val isFirst = !asked
                        asked = true
                        isFirst
                    }
                    if (isFirst && threads) {
                        Thread {
                            refreshed = runCatching { theirs.refresh() }
                            waited.release()
                            finished.release()
                        }.start()
                        waited.tryAcquire(500, TimeUnit.MILLISECONDS)
                    } else if (isFirst) {
                        refreshed = runCatching { theirs.refresh() }
                        finished.release()
                    }
                    synchronized(guardian) {
                        versions.map { data ->
                            BlobStore.Conflict(read = { data }, settle = {
                                synchronized(guardian) { versions.removeAll { it.contentEquals(data) } }
                            })
                        }
                    }
                }
                false
            }
            val joined = open(combination)
            assertTrue(finished.tryAcquire(10, TimeUnit.SECONDS), "$threads")
            cloud.fault = null
            assertNoThrow("$threads") { assertNotNull(other).getOrThrow() }
            assertNoThrow("$threads") { assertNotNull(refreshed).getOrThrow() }
            // Whichever of the two came first, the index that is stored lists the file, and the
            // file is there.
            joined.refresh()
            for (vault in listOf(joined, open(combination), Vault.open(combination = combination, environment = mac))) {
                assertEquals(setOf(first.id, late.id, second.id), vault.allEntries().map { it.id }.toSet(), "$threads")
                assertBytes("on the device".utf8, vault.data(second.id), "$threads")
            }
            assertEquals(0, local.blobCount, "$threads")
            joined.destroy()
            assertEquals(0, cloud.blobCount, "$threads")
            cloud.conflictSource = null
        }
    }

    @Test
    fun testANewerIndexIsNeitherOpenedNorWrittenOver() {
        val cloud = this.cloud
        val vault = open(P(0, 1, 6), new = StorageLocation.CLOUD)
        vault.importData("first".utf8, name = "a.txt", parentID = null)
        val keys = this.keys(P(0, 1, 6))
        val sealed = asNewerVersion(cloud.read(keys.locator), keys)
        cloud.write(sealed, keys.locator)

        assertThrowsError(VaultException.NewerVersion()) { open(P(0, 1, 6)) }
        // Nor by a vault that was open when another device was updated.
        assertThrowsError(VaultException.NewerVersion()) { vault.importData("second".utf8, name = "b.txt", parentID = null) }
        assertThrowsError(VaultException.NewerVersion()) { vault.destroy() }
        assertBytes(sealed, cloud.read(keys.locator))
        assertThrowsError(VaultException.CombinationInUse()) { open(P(2, 3, 8)).changeCombination(P(0, 1, 6)) }
    }

    @Test
    fun testCorruptedIndexIsReportedNotOverwritten() {
        val vault = open(P(0, 1, 6))
        vault.claim(VaultKind.PRIMARY)
        val name = assertNotNull(listing(environment.local).firstOrNull())
        File(environment.local.root, name).writeBytes(ByteArray(64))
        assertThrowsError(VaultException.CorruptedIndex()) { open(P(0, 1, 6)) }
    }

    @Test
    fun testSorting() {
        val vault = open(P(0, 1, 6))
        vault.createFolder(name = "zeta", parentID = null)
        vault.importData(ByteArray(30), name = "b10.pdf", parentID = null, metadata = ImportMetadata(createdAt = date(300.0)))
        vault.importData(ByteArray(10), name = "b2.jpg", parentID = null, metadata = ImportMetadata(createdAt = date(100.0)))
        vault.importData(ByteArray(20), name = "a.md", parentID = null, metadata = ImportMetadata(createdAt = date(200.0)))
        val all = vault.entries(null)
        assertEquals(listOf("zeta", "a.md", "b2.jpg", "b10.pdf"), all.sorted(by = SortKey.NAME, ascending = true).map { it.name })
        assertEquals(listOf("zeta", "b10.pdf", "a.md", "b2.jpg"), all.sorted(by = SortKey.DATE, ascending = false).map { it.name })
        assertEquals(listOf("zeta", "b2.jpg", "a.md", "b10.pdf"), all.sorted(by = SortKey.SIZE, ascending = true).map { it.name })
        assertEquals(listOf("zeta", "b2.jpg", "a.md", "b10.pdf"), all.sorted(by = SortKey.TYPE, ascending = true).map { it.name })
    }

    // Helpers

    /** Swift's tuple of what is stored under a combination before something is tried. */
    private class Before(val local: ByteArray, val cloud: ByteArray, val localCount: Int, val cloudCount: Int)

    /** How what was saved at the destination meanwhile reaches iCloud. */
    @Suppress("EnumEntryName")
    private enum class Arrival { inTheIndex, asAVersion, asAVersionLater }

    private data class MoveCase(
        val combination: Combination, val destination: StorageLocation, val threads: Boolean, val arrival: Arrival,
    )

    private data class ChangeCase(
        val empty: Boolean, val leading: Boolean, val old: Combination, val taken: Combination, val free: Combination,
    )

    @Suppress("EnumEntryName")
    private enum class Obstacle { unread, unwritable, damaged, refused }

    @Suppress("EnumEntryName")
    private enum class Course { notNoted, madeAgain, deletedSince }

    /**
     * Swift's `XCTFail` inside a storage hook: the failure is recorded and the test goes on, as
     * XCTest does, rather than being thrown through the vault code. The test fails at its end.
     */
    private val failures: MutableList<String> = Collections.synchronizedList(ArrayList())

    private fun recordFailure(error: Throwable) {
        failures.add("$error")
    }

    @After
    fun failOnRecordedFailures() {
        assertTrue(failures.isEmpty(), "Failures inside storage hooks: $failures")
    }

    /** Swift's `XCTAssertNoThrow(expression, message)`. */
    private inline fun assertNoThrow(message: String, body: () -> Unit) {
        try {
            body()
        } catch (e: Exception) {
            throw AssertionError("$message: unexpected $e", e)
        }
    }

    private inline fun <T> attempt(body: () -> T): T? = try {
        body()
    } catch (e: Exception) {
        null
    }
}

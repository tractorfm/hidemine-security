package fm.tractor.hidemine.core

import org.junit.After
import org.junit.Before
import java.io.File
import java.nio.file.Files
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * What the `VaultTests` class of HideMineCoreTests.swift sets up for every test, and its helpers.
 * The tests themselves are in the `Vault*Tests` classes, one per part of the Swift class.
 */
internal abstract class VaultTestCase {
    protected lateinit var root: File
    protected lateinit var environment: VaultEnvironment

    @Before
    fun setUpVault() {
        root = Files.createTempDirectory("hm-").toFile()
        environment = VaultEnvironment(
            local = BlobStore(File(root, "local")),
            cloud = BlobStore(File(root, "cloud")),
            installSecrets = listOf(ByteArray(32) { 9 }),
            kdf = KDFParameters(memoryKiB = 256, iterations = 1, parallelism = 1),
        )
    }

    @After
    fun tearDownVault() {
        root.deleteRecursively()
    }

    // Swift's literals and Foundation, as the tests use them

    @Suppress("FunctionName")
    protected fun P(vararg indices: Int): Combination =
        Combination(indices.toList()) ?: fail("Invalid test pattern ${indices.toList()}")

    protected val String.utf8: ByteArray get() = toByteArray(Charsets.UTF_8)

    /** Swift's `Date(timeIntervalSince1970:)`. */
    protected fun date(sinceUnixEpoch: Double): Timestamp = Timestamp.fromUnixSeconds(sinceUnixEpoch)

    /** The names in a store's folder (`FileManager.contentsOfDirectory`). */
    protected fun listing(store: BlobStore): Set<String> = listing(store.root)

    protected fun listing(folder: File): Set<String> = (folder.list() ?: fail("Cannot list $folder")).toSet()

    /** Swift's `data.range(of:) != nil`. */
    protected fun ByteArray.contains(part: ByteArray): Boolean {
        if (part.isEmpty()) return true
        outer@ for (i in 0..size - part.size) {
            for (j in part.indices) if (this[i + j] != part[j]) continue@outer
            return true
        }
        return false
    }

    protected fun assertBytes(expected: ByteArray?, actual: ByteArray?, message: String? = null) {
        if (expected == null || actual == null) {
            assertEquals(expected?.toHex(), actual?.toHex(), message)
            return
        }
        assertTrue(expected.contentEquals(actual), (message?.let { "$it: " } ?: "") + "expected ${expected.size} bytes ${preview(expected)}, got ${actual.size} bytes ${preview(actual)}")
    }

    private fun preview(bytes: ByteArray): String =
        if (bytes.size <= 64 && bytes.all { it in 32..126 }) "\"${String(bytes)}\"" else bytes.copyOf(minOf(16, bytes.size)).toHex()

    /** Swift's `XCTAssertThrowsError(expression)`: returns what was thrown. */
    protected fun assertThrowsError(message: String? = null, body: () -> Unit): Throwable {
        try {
            body()
        } catch (e: Throwable) {
            if (e is AssertionError) throw e
            return e
        }
        fail(message ?: "Expected an error")
    }

    /** Swift's `XCTAssertThrowsError(expression) { XCTAssertEqual($0 as? SomeError, expected) }`. */
    protected fun assertThrowsError(expected: Throwable, message: String? = null, body: () -> Unit) {
        val error = assertThrowsError(message, body)
        assertEquals(expected, error, message)
    }

    protected fun open(pattern: Combination, new: StorageLocation = StorageLocation.LOCAL): Vault =
        Vault.open(combination = pattern, environment = environment, newVaultLocation = new)

    protected fun writeSource(data: ByteArray, name: String = "source.bin"): File {
        val file = File(root, name)
        file.writeBytes(data)
        return file
    }

    protected val cloud: BlobStore get() = assertNotNull(environment.cloud)

    // The helpers of the Swift class

    /** Another device: its own stores and its own installation secret. */
    protected fun otherDevice(): VaultEnvironment {
        val other = File(root, "other-device")
        return VaultEnvironment(
            local = BlobStore(File(other, "local")), cloud = null,
            installSecrets = listOf(ByteArray(32) { 7 }), kdf = environment.kdf,
        )
    }

    /** The only blob of a kept, empty vault is its index. */
    protected fun indexBlob(store: BlobStore): String {
        val names = listing(store)
        assertEquals(1, names.size)
        return assertNotNull(names.firstOrNull())
    }

    protected data class MergedCopy(
        val vault: Vault, val first: VaultEntry, val second: VaultEntry, val offline: VaultEnvironment, val index: String,
    )

    /**
     * A vault in iCloud holding "first" whose device copy, holding "second", has been folded in
     * but could not be cleaned up: the device's index could be neither removed nor emptied, so
     * it is still there with its blobs.
     */
    protected fun mergedLeavingTheDeviceCopy(combination: Combination): MergedCopy {
        val inCloud = open(combination, new = StorageLocation.CLOUD)
        inCloud.claim(VaultKind.PRIMARY)
        val index = indexBlob(cloud)
        val first = inCloud.importData("first".utf8, name = "a.txt", parentID = null)
        val offline = VaultEnvironment(local = environment.local, cloud = null, installSecrets = environment.installSecrets, kdf = environment.kdf)
        val split = Vault.open(combination = combination, environment = offline)
        val second = split.importData("second".utf8, name = "b.txt", parentID = null)

        environment.local.fault = { _, id -> id == index }
        val joined = open(combination)
        environment.local.fault = null
        assertEquals(StorageLocation.CLOUD, joined.location)
        assertEquals(2, joined.fileCount)
        assertEquals(2, environment.local.blobCount, "The device's index and its one file are still there")
        return MergedCopy(joined, first, second, offline, index)
    }

    protected data class LeftOpen(val vault: Vault, val file: VaultEntry, val index: String, val stray: String, val link: String)

    /**
     * A vault whose change of combination was taken back while storage refused every removal and
     * every write from then on, so that an index is left under the new combination too.
     */
    protected fun leftOpeningWithBoth(old: Combination, new: Combination, inCloud: Boolean = false): LeftOpen {
        val store = if (inCloud) cloud else environment.local
        val before = listing(store)
        val vault = open(old, new = if (inCloud) StorageLocation.CLOUD else StorageLocation.LOCAL)
        vault.claim(VaultKind.PRIMARY)
        val index = assertNotNull((listing(store) - before).firstOrNull())
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)

        var retiring = false
        // The last things written before the old index is to go are the blob holding the key
        // back to it and then the index for the new combination.
        val written = ArrayList<String>()
        store.fault = { operation, id ->
            if (operation == BlobStore.Operation.REMOVE && id == index) retiring = true
            if (!retiring && operation == BlobStore.Operation.WRITE && id != index) written.add(id)
            retiring
        }
        assertThrowsError(VaultException.BothCombinationsOpen()) { vault.changeCombination(new) }
        assertTrue(open(new).isPersisted, "This is the state the error reports")
        assertBytes("secret".utf8, vault.data(file.id))
        store.fault = null
        val stray = assertNotNull(written.lastOrNull())
        val link = assertNotNull(written.dropLast(1).lastOrNull())
        return LeftOpen(vault, file, index, stray, link)
    }

    protected fun keys(combination: Combination, environment: VaultEnvironment? = null): VaultKeys {
        val env = environment ?: this.environment
        return VaultKeys.fromMaster(KeyDerivation.masterKey(combination, env.installSecrets[0], env.kdf))
    }

    /** Reads, changes and writes back the index stored under `combination` in `store`. */
    protected fun rewriteIndex(combination: Combination, store: BlobStore, change: (VaultIndex) -> VaultIndex) {
        val keys = keys(combination)
        val stored = VaultIndex.decode(BlobCipher.decrypt(store.read(keys.locator), keys.indexKey))
        store.write(BlobCipher.encrypt(change(stored).encoded(), keys.indexKey), keys.locator)
    }

    protected fun storedIndex(combination: Combination, store: BlobStore): VaultIndex {
        val keys = keys(combination)
        return VaultIndex.decode(BlobCipher.decrypt(store.read(keys.locator), keys.indexKey))
    }

    /**
     * The blob that holds `entry`'s contents, as the index stored under `combination` in `store`
     * lists it. A merge writes the iCloud index twice: once to note what it is about to copy,
     * and once to store the merged index. Once this blob is in iCloud, the next write is the
     * second of the two.
     */
    protected fun contents(entry: VaultEntry, combination: Combination, store: BlobStore): String =
        assertNotNull(storedIndex(combination, store).entries[entry.id]?.blobID)

    protected data class TakenBack(
        val vault: Vault, val file: VaultEntry, val link: String, val fault: (BlobStore.Operation, String) -> Boolean,
    )

    /**
     * A vault whose change of combination was taken back while the key blob it had written could
     * be neither removed nor overwritten. Returns the blob's identifier.
     */
    protected fun takenBackWithKeyBlobLeft(old: Combination, new: Combination, environment: VaultEnvironment? = null): TakenBack {
        val vault = Vault.open(combination = old, environment = environment ?: this.environment)
        vault.claim(VaultKind.PRIMARY)
        val index = indexBlob(this.environment.local)
        val file = vault.importData("secret".utf8, name = "a.txt", parentID = null)
        var retiring = false
        val written = ArrayList<String>()
        var link: String? = null
        this.environment.local.fault = { operation, id ->
            if (operation == BlobStore.Operation.REMOVE && id == index) retiring = true
            if (!retiring && operation == BlobStore.Operation.WRITE && id != index) written.add(id)
            if (retiring && id == index) {
                true
            } else {
                if (retiring && link == null && written.size >= 2) link = written[written.size - 2]
                id == link
            }
        }
        assertThrowsError(VaultException.CombinationNotChanged()) { vault.changeCombination(new) }
        val kept = assertNotNull(link)
        this.environment.local.fault = null
        return TakenBack(vault, file, kept) { _, id -> id == kept }
    }

    /** True if `data` is in the index stored under `combination` (Swift's `index(of:in:holds:)`). */
    protected fun indexHolds(combination: Combination, store: BlobStore, data: ByteArray): Boolean {
        val keys = keys(combination)
        val plain = BlobCipher.decrypt(store.read(keys.locator), keys.indexKey)
        return plain.contains(data)
    }

    /** Another device with the same iCloud and the same secret. */
    protected fun device(name: String): VaultEnvironment = VaultEnvironment(
        local = BlobStore(File(root, name)), cloud = environment.cloud,
        installSecrets = environment.installSecrets, kdf = environment.kdf, deviceID = name,
    )

    /** Makes `stored` the versions iCloud keeps of an index besides the one that counts. */
    protected fun keepAsConflict(vararg stored: ByteArray, of: Combination) {
        val cloud = this.cloud
        val locator = keys(of).locator
        val versions = stored.toMutableList()
        cloud.conflictSource = { id ->
            if (id == locator) {
                versions.toList().map { data ->
                    BlobStore.Conflict(read = { data }, settle = { versions.removeAll { it.contentEquals(data) } })
                }
            } else {
                emptyList()
            }
        }
    }

    /** What a later version of the app would store in place of `sealed`. */
    protected fun asNewerVersion(sealed: ByteArray, keys: VaultKeys): ByteArray {
        val plain = BlobCipher.decrypt(sealed, keys.indexKey)
        @Suppress("UNCHECKED_CAST")
        val newer = LinkedHashMap(assertNotNull(BinaryPlist.decode(plain) as? Map<String, Any>))
        newer["version"] = (VaultIndex.currentVersion + 1).toLong()
        newer["entries"] = "something this version cannot make sense of"
        return BlobCipher.encrypt(BinaryPlist.encode(newer), keys.indexKey)
    }

    protected data class TwoVaults(val files: List<VaultEntry>, val copy: String, val secrets: List<ByteArray>)

    /**
     * Two vaults in iCloud under one combination, each made by a device with a secret of its
     * own and holding one file with a thumbnail. Leaves `environment` with both secrets, and
     * returns the index of the vault under the second one, which is the one folded into the other.
     */
    protected fun twoVaultsUnderTheirOwnSecrets(combination: Combination): TwoVaults {
        val cloud = this.cloud
        val secrets = listOf(ByteArray(32) { 1 }, ByteArray(32) { 9 })
        val files = ArrayList<VaultEntry>()
        var copy = ""
        for ((number, secret) in secrets.withIndex()) {
            val alone = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = listOf(secret), kdf = environment.kdf)
            files.add(
                Vault.open(combination = combination, environment = alone, newVaultLocation = StorageLocation.CLOUD).importData(
                    "$number".utf8, name = "a.txt", parentID = null, metadata = ImportMetadata(thumbnail = "t".utf8),
                ),
            )
            copy = keys(combination, alone).locator
        }
        environment = VaultEnvironment(local = environment.local, cloud = cloud, installSecrets = secrets, kdf = environment.kdf)
        return TwoVaults(files, copy, secrets)
    }

    protected data class ArrivingLater(
        val vault: Vault, val files: List<VaultEntry>, val added: VaultEntry, val copy: String, val alone: VaultEnvironment,
    )

    /**
     * Two vaults under one combination and their own secrets, as above, the second folded into
     * the first while storage would not let its index go. Another device, which has the second
     * secret only, then adds a file to that index, and iCloud keeps the result next to it as a
     * version stored at the same time. Returns the merged vault, the files, and that index.
     */
    protected fun mergedWithAVersionArrivingLater(combination: Combination): ArrivingLater {
        val cloud = this.cloud
        val (files, copy, secrets) = twoVaultsUnderTheirOwnSecrets(combination)
        cloud.fault = { _, id -> id == copy }
        val vault = open(combination)
        assertEquals(2, vault.fileCount)
        cloud.fault = null
        val alone = VaultEnvironment(
            local = BlobStore(File(root, "alone")), cloud = cloud, installSecrets = listOf(secrets[1]), kdf = environment.kdf,
        )
        val before = cloud.read(copy)
        val added = Vault.open(combination = combination, environment = alone).importData("third".utf8, name = "c.txt", parentID = null)
        val versions = mutableListOf(cloud.read(copy))
        cloud.write(before, copy)
        cloud.conflictSource = { id ->
            if (id == copy) {
                versions.toList().map { data -> BlobStore.Conflict(read = { data }, settle = { versions.removeAll { it.contentEquals(data) } }) }
            } else {
                emptyList()
            }
        }
        return ArrivingLater(vault, files, added, copy, alone)
    }

    protected data class Claimants(val first: Vault, val second: Vault, val store: BlobStore, val locator: String)

    /**
     * Two handles of a new vault: both keep the vault in the same store, both find a placeholder
     * there that cannot be removed, or one keeps it on the device and the other in iCloud.
     */
    protected fun twoClaimants(way: Int, combination: Combination): Claimants {
        val cloud = this.cloud
        val keys = keys(combination)
        if (way == 1) {
            environment.local.write(BlobCipher.encrypt(VaultIndex(kind = VaultKind.REGULAR).encoded(), keys.indexKey), keys.locator)
            environment.local.fault = { operation, id -> operation == BlobStore.Operation.REMOVE && id == keys.locator }
        }
        val first = open(combination, new = if (way == 3) StorageLocation.CLOUD else StorageLocation.LOCAL)
        val second = open(combination, new = if (way == 2) StorageLocation.CLOUD else StorageLocation.LOCAL)
        assertFalse(first.isPersisted || second.isPersisted)
        return Claimants(first, second, if (first.location == StorageLocation.CLOUD) cloud else environment.local, keys.locator)
    }

    protected fun checkOneClaim(outcomes: List<Result<Unit>>, kinds: List<VaultKind>, combination: Combination, message: String) {
        val won = outcomes.indices.filter { outcomes[it].isSuccess }
        assertEquals(1, won.size, "Exactly one gets it: $message")
        for ((number, outcome) in outcomes.withIndex()) {
            if (number in won) continue
            assertEquals<Throwable?>(VaultException.CombinationInUse(), outcome.exceptionOrNull(), message)
        }
        environment.local.fault = null
        cloud.fault = null
        val stored = open(combination)
        assertTrue(stored.isPersisted, message)
        won.firstOrNull()?.let { assertEquals(kinds[it], stored.kind, message) }
        assertEquals(1, environment.local.blobCount + cloud.blobCount, "One index, in one store: $message")
        stored.destroy()
    }
}

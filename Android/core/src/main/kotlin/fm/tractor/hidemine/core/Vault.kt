package fm.tractor.hidemine.core

import java.io.File
import java.io.FileInputStream
import java.nio.file.Files
import java.nio.file.attribute.BasicFileAttributeView
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.security.MessageDigest
import java.time.Instant
import java.util.concurrent.locks.ReentrantLock

/** Port of `VaultError` (Vault.swift). Equal by kind, like Swift's enum cases. */
sealed class VaultException(message: String) : Exception(message) {
    class IncompleteCombination : VaultException("Incomplete combination")
    class CombinationInUse : VaultException("Combination in use")
    class EntryNotFound : VaultException("Entry not found")
    class NotAFile : VaultException("Not a file")
    class InvalidName : VaultException("Invalid name")
    class InvalidDestination : VaultException("Invalid destination")
    class CloudUnavailable : VaultException("Cloud unavailable")
    class VerificationFailed : VaultException("Verification failed")
    class CorruptedIndex : VaultException("Corrupted index")

    /** The index was written by a later version of the app. Nothing is changed. */
    class NewerVersion : VaultException("Newer version")

    /**
     * What is stored is no longer this vault: another device deleted or emptied it, moved it to
     * its own storage, or gave it another combination. Nothing is changed. Also thrown when the
     * vault has to be opened again before something can be done to all of it: an index its
     * combination opens turned out to lead to another vault, or the vault was reached through
     * such an index and does not know every place its own combination opens.
     */
    class ChangedElsewhere : VaultException("Changed elsewhere")

    /** The cloud has not arrived on this device yet, so whether a combination is free cannot be told. */
    class CloudNotReady : VaultException("Cloud not ready")

    /** Data that should have been removed is still in storage and still readable. */
    class DeletionFailed : VaultException("Deletion failed")

    /** The keys are gone, so nothing can be read any more, but some encrypted data is still in storage. */
    class DeletionIncomplete : VaultException("Deletion incomplete")

    /**
     * The old combination could not be retired, so the change was taken back: the vault opens
     * with the old combination only, as before.
     */
    class CombinationNotChanged : VaultException("Combination not changed")

    /**
     * As above, but storage would not let go of the index written for the new combination
     * either: until it does, both combinations open the vault. Also thrown before a change is
     * begun, while an index that an earlier one left under another combination is still there.
     */
    class BothCombinationsOpen : VaultException("Both combinations open")

    /** Everything stored was erased, but the installation secret is still kept. */
    class SecretNotRemoved : VaultException("Secret not removed")

    override fun equals(other: Any?): Boolean = other != null && other::class == this::class
    override fun hashCode(): Int = this::class.hashCode()
}

/**
 * Where vault data lives and the secret that binds it to this installation. A value: change it
 * with `copy`.
 */
data class VaultEnvironment(
    val local: BlobStore,
    val cloud: BlobStore?,
    /** Installation secrets, oldest first. Normally exactly one; see `InstallSecretStore`. */
    val installSecrets: List<ByteArray>,
    val kdf: KDFParameters = KDFParameters.v1,
    /**
     * Tells this device's store apart from other devices' when a note in a vault kept in the
     * cloud refers to "the device". Random, kept on the device, never synchronised.
     */
    val deviceID: String = "",
    /**
     * True while there is a cloud store that has not arrived on this device. What it holds is
     * unknown until then.
     */
    val awaitsCloud: Boolean = false,
) {
    init {
        require(installSecrets.isNotEmpty()) { "At least one installation secret is required" }
    }

    internal fun store(location: StorageLocation): BlobStore = when (location) {
        StorageLocation.LOCAL -> local
        StorageLocation.CLOUD -> cloud ?: throw VaultException.CloudUnavailable()
    }

    /**
     * Permanently removes every blob of every vault, on this device and in the cloud. Every store
     * is always attempted; throws if anything is still there afterwards.
     *
     * `alsoIn` is a cloud store that is known but not in use yet because its folder has not
     * arrived on this device. It is emptied if it can be reached now; if it cannot, what it holds
     * is unknown and counts as still there.
     */
    fun destroyAllData(alsoIn: BlobStore? = null) {
        val localGone = local.removeAll()
        val cloudGone = cloud?.removeAll() ?: true
        val pendingGone = alsoIn?.let { it.prepareForUse() && it.removeAll() } ?: true
        if (!(localGone && cloudGone && pendingGone)) throw VaultException.DeletionIncomplete()
    }
}

/** Optional details recorded when a file is added. */
data class ImportMetadata(
    val createdAt: Timestamp? = null,
    val thumbnail: ByteArray? = null,
    val pixelWidth: Int? = null,
    val pixelHeight: Int? = null,
    val duration: Double? = null,
    /**
     * The drop-box item (`SealedInbox`) this is added from, if any. Noted in the same write of
     * the index as the file, so that the item is never added again (`Vault.hasAdded`).
     */
    val inboxItem: String? = null,
)

/** What `Vault.importFileWithFingerprint` returns: the entry, and what was read from the file. */
data class ImportedFile(val entry: VaultEntry, val source: FileFingerprint)

/** What `Vault.contents` returns: a file's contents and what `contentID` says they are. */
class FileContents(val data: ByteArray, val contentID: String?)

/**
 * An unlocked vault. Holds the keys in memory for as long as it is referenced.
 *
 * Safe to use from any thread. Heavy work (encryption, file IO) runs on the caller's thread,
 * so call mutating methods off the main thread.
 *
 * A line-by-line port of Vault.swift. Where Swift returns from inside a closure, the closures
 * here are not inlined, so that such a `return` has to name the closure it leaves.
 */
class Vault private constructor(
    environment: VaultEnvironment,
    keys: VaultKeys,
    index: VaultIndex,
    installSecret: ByteArray,
    location: StorageLocation,
    isPersisted: Boolean,
    candidates: List<Candidate>,
) {
    /** The stores this vault can live in. The cloud may join after the vault was opened; see `attachCloud`. */
    val environment: VaultEnvironment get() = withLock { _environment }

    private val lock = ReentrantLock()

    /**
     * Held for the whole of an operation that decides, or depends on, which store and which keys
     * the vault has: re-keying, moving, joining the cloud, deleting. Taken before `lock`, never
     * while holding it.
     */
    private val operations = ReentrantLock()
    private var _environment: VaultEnvironment = environment
    private var keys: VaultKeys = keys
    private var index: VaultIndex = index
    private var installSecret: ByteArray = installSecret
    private var _location: StorageLocation = location
    private var _isPersisted: Boolean = isPersisted

    /**
     * The hash of the index as it was last read from or written to storage here. Anything else
     * found there was stored since, by another device or by another handle of this vault, and
     * the index is written only over what hashes to this. For a vault with nothing stored yet:
     * the hash of a placeholder seen where its index is to go, which may be written over.
     */
    private var lastStored: ByteArray? = null

    /**
     * What this vault's combination opens under each installation secret. A copy of the vault
     * can turn up under any of them when the cloud arrives. The vault's own keys are among them.
     */
    private var candidates: List<Candidate> = candidates

    /** What a combination opens under one installation secret. */
    private class Candidate(val secret: ByteArray, val keys: VaultKeys)

    /** What is stored under a combination, as one vault. */
    private class Found(
        var secret: ByteArray,
        var keys: VaultKeys,
        var index: VaultIndex,
        /**
         * The hash of the stored bytes that `index` was read from, or was stored as. The vault is
         * written only over those: anything else there by then was stored since the lookup.
         */
        var stamp: ByteArray,
        var location: StorageLocation,
        /** A mark was dropped from the index, which has yet to be stored without it. */
        var staleMark: Boolean,
        /** What the vault's own combination opens; see `Vault.candidates`. */
        var candidates: List<Candidate> = emptyList(),
    )

    /** An index as it is stored: what it holds, and the hash of its stored bytes. */
    private data class Stored(val index: VaultIndex, val stamp: ByteArray)

    /**
     * A version of an index that another device stored at the same time as the one that counts:
     * what it holds, and the hash of its stored bytes.
     */
    private class Version(val version: BlobStore.Conflict, val index: VaultIndex, val stamp: ByteArray)

    /**
     * Where the key to the earlier index is kept while a change of combination is unfinished,
     * and the key that blob is sealed with.
     */
    internal data class Link(val locator: String, val key: ByteArray)

    private sealed class LinkState {
        object Absent : LinkState()
        object Retired : LinkState()
        class Key(val key: ByteArray) : LinkState()

        /** Reads, but is not something this app wrote there. */
        object Damaged : LinkState()
    }

    /** Where cleaning up a key blob stands. */
    private enum class LinkCleanup {
        /** Nothing of it left to do. */
        DONE,

        /**
         * The blob may still hold the key: it holds this vault's key and could not be
         * destroyed, or it is there and could not be read. That key opens whatever is later made
         * under the combination it was derived from, so the vault is not gone while it stays.
         */
        HELD,

        /**
         * Cannot be settled from here: the blob is in another device's own store or in a store
         * that is away, or it holds nothing anyone could read. Tried again later.
         */
        LATER,
    }

    private enum class Cleanup {
        /** Nothing noted is left that no index lists. */
        DONE,

        /**
         * Some of it is still being stored by a transfer in this process, a version of the
         * index can't be read to tell, or storage will not let go of it.
         */
        KEPT,

        /** The index has been stored again since it was read: what it noted may be listed now. */
        CHANGED,
    }

    private enum class Retirement {
        /** Removed or emptied here. */
        GONE,

        /** It was not there any more: something else took it away. */
        VANISHED,

        /** Storage would neither remove nor empty it. */
        STUCK,

        /** It has been stored again since it was read. */
        CHANGED,
    }

    private enum class LeftoverState {
        /** Still the index the note was written for. */
        STRAY,

        /** Nothing is there any more, or something else is: not this vault's to touch. */
        SETTLED,

        /** The store is not reachable from here (the cloud is away). */
        UNREACHABLE,

        /** Something is there, but it cannot be read to tell what. */
        UNKNOWN,
    }

    /**
     * Where an index of this vault can be: under its own keys or under what its combination
     * opens with another installation secret, in a store within reach.
     */
    private class Place(val secret: ByteArray, val keys: VaultKeys, val store: BlobStore, val location: StorageLocation)

    /**
     * A version of an index that is still next to it: what it holds (null when it is damaged
     * past reading), and how to tell storage that it is done with.
     */
    private class Remnant(val index: VaultIndex?, val settle: () -> Unit)

    /** An index that goes with the vault, with everything that is stored of it. */
    private class Doomed(
        val place: Place,
        /** Null when it is damaged past reading. */
        val index: VaultIndex?,
        /** The hash of the stored bytes it was read from: it goes only while it is still those. */
        val stamp: ByteArray?,
        val versions: List<Remnant>,
    ) {
        val all: List<VaultIndex> get() = listOfNotNull(index) + versions.mapNotNull { it.index }

        /** Every blob that the index, or a version of it, lists, or notes as brought in. */
        val blobs: List<String>
            get() = all.flatMap { index -> index.entries.values.flatMap { it.blobIDs } + (index.incoming ?: emptyList()).map { it.blob } }
    }

    /** What a deletion that has to look again takes along from one pass to the next. */
    private class Carried {
        /**
         * Blobs whose index is gone already and that are still there: storage would not let go
         * of them, or an index that was still there listed them, or could not be read to tell.
         * They go at the end, when no index is left. If they will not, the deletion is
         * incomplete, and says so.
         */
        var blobs: List<Pair<BlobStore, List<String>>> = emptyList()

        /**
         * Set once part of the vault is gone: the copies that were still there at that point,
         * by the name of their place, with the identities each answered to. From then on only
         * those are deleted. Anything else found under the combination was made there since,
         * and is another vault.
         */
        var copies: Map<String, Set<String>>? = null
    }

    // Many at once

    /**
     * A file encrypted into storage, read back and compared, but not in the index yet: see
     * `stage` and `commitStaged`.
     */
    internal class StagedFile(
        val blobID: String,
        val key: ByteArray,
        val size: Long,
        val thumbBlobID: String?,
        val thumbKey: ByteArray?,
        val store: BlobStore,
    ) {
        val blobs: List<String> get() = listOfNotNull(blobID, thumbBlobID)
    }

    /**
     * The names a file is staged under, chosen and noted before it is written (see
     * `beginStaging`). The thumbnail's is noted whether or not there is one.
     */
    internal data class StagedSlot(val blobID: String, val thumbBlobID: String) {
        val blobs: List<String> get() = listOf(blobID, thumbBlobID)
    }

    /**
     * One entry of `commitStaged`: a folder (`file` null), or a staged file. `parent` is the
     * `key` of a folder listed before it, or null for the top of what is added.
     */
    internal data class StagedEntry(
        val key: String,
        val parent: String?,
        val name: String,
        val file: StagedFile?,
        val createdAt: Timestamp,
        val modifiedAt: Timestamp,
        val pixelWidth: Int? = null,
        val pixelHeight: Int? = null,
        val duration: Double? = null,
    )

    companion object {
        /**
         * Encodes and decodes a small index once and throws it away, so that the first real use
         * does not pay for loading the classes involved.
         */
        fun warmUp() {
            val now = Timestamp.now()
            val entry = VaultEntry(
                id = BlobID.random(), parentID = null, name = "x", isFolder = false, size = 0,
                createdAt = now, modifiedAt = now, addedAt = now,
            )
            val index = VaultIndex(kind = VaultKind.REGULAR).withEntry(entry)
            attempt { VaultIndex.decode(index.encoded()) }
        }

        // Opening

        /**
         * Opens the vault that belongs to `combination`.
         *
         * Every valid combination opens a vault. If nothing is stored under the combination yet,
         * an empty vault is returned that only touches the disk once something is added to it.
         */
        fun open(
            combination: Combination,
            environment: VaultEnvironment,
            newVaultLocation: StorageLocation = StorageLocation.LOCAL,
        ): Vault {
            if (!combination.isComplete) throw VaultException.IncompleteCombination()
            val candidates = candidates(combination, environment)
            val found = find(candidates, environment)
            if (found != null) {
                val vault = Vault(
                    environment = environment, keys = found.keys, index = found.index,
                    installSecret = found.secret, location = found.location, isPersisted = true, candidates = found.candidates,
                )
                vault.withLock {
                    vault.lastStored = found.stamp
                    vault.finish(found)
                }
                vault.foldConflicts()
                return vault
            }
            val location = if (newVaultLocation == StorageLocation.CLOUD && environment.cloud != null) StorageLocation.CLOUD else StorageLocation.LOCAL
            return Vault(
                environment = environment, keys = candidates[0].keys, index = VaultIndex(kind = VaultKind.REGULAR),
                installSecret = candidates[0].secret, location = location, isPersisted = false, candidates = candidates,
            )
        }

        private fun candidates(combination: Combination, environment: VaultEnvironment): List<Candidate> =
            environment.installSecrets.map { secret ->
                val master = KeyDerivation.masterKey(combination, secret, environment.kdf)
                Candidate(secret, VaultKeys.fromMaster(master))
            }

        /**
         * Looks in every store under every installation secret, and folds what is found into one
         * vault: into the copy in the cloud if there is one (the one under the oldest secret), since
         * that is the one other devices see.
         *
         * Every index this is going to read is read once before any of them is folded into another
         * (see `requireUsable`).
         */
        private fun find(candidates: List<Candidate>, environment: VaultEnvironment): Found? {
            requireUsable(candidates, environment)
            val copies = candidates.mapNotNull { lookUp(it, environment) }.toMutableList()
            if (copies.isEmpty()) return null
            val first = copies.indexOfFirst { it.location == StorageLocation.CLOUD }
            val vault = copies.removeAt(if (first >= 0) first else 0)
            // A vault reached through an index that only led to it (left by a change that was to
            // give it this combination, and did not complete) is not this combination's. Once that
            // index is gone the combination is free, and whatever is made under it then is no part
            // of the vault: the vault answers to its own keys only.
            val isOwn = candidates.any { it.keys.locator == vault.keys.locator }
            vault.candidates = if (isOwn) candidates else listOf(Candidate(vault.secret, vault.keys))
            val store = environment.store(vault.location)
            for (copy in copies) {
                var versions: List<Version> = emptyList()
                if (copy.location == StorageLocation.CLOUD) {
                    // Versions of it that other devices stored go when its index does. While one of
                    // them cannot be read, the copy is left for another opening.
                    versions = conflicts(copy.keys, store)
                    if (versions.size != store.conflicts(copy.keys.locator).size) continue
                }
                val merged = merge(
                    environment.store(copy.location), copy.keys, store, vault.keys, environment.deviceID, versions,
                )
                vault.index = merged.index
                vault.stamp = merged.stamp
                // They are in the vault now, and need not keep their index from going.
                versions.forEach { it.version.settle() }
            }
            return vault
        }

        /**
         * A lookup reads the indexes a combination opens one after another, and has folded the
         * ones before into each other by the time it comes to one it cannot use: damaged,
         * written by a later version of the app, or not to be read now. So all of them are read
         * here first, and such an index stops the lookup with everything where it was.
         *
         * With no more than one index under the combination there is nothing to fold, and the
         * lookup reads that one itself.
         */
        private fun requireUsable(candidates: List<Candidate>, environment: VaultEnvironment) {
            val stores = listOfNotNull(environment.local, environment.cloud)
            val seen = HashSet<String>()
            val all = candidates.map { it.keys }.filter { seen.add(it.locator) }
            if (all.sumOf { keys -> stores.count { it.exists(keys.locator) } } <= 1) return
            for (keys in all) {
                environment.cloud?.fetchLatest(keys.locator)
                var isMarked = false
                for (store in stores) {
                    if (!store.exists(keys.locator)) continue
                    if (decode(store.read(keys.locator), keys).supersedes != null) isMarked = true
                }
                // An index left by a change of combination that did not complete leads to the one
                // it was made from, which is then read in its place.
                if (!isMarked) continue
                val original = unfinishedChange(keys, environment) ?: continue
                if (!seen.add(original.locator)) continue
                environment.cloud?.fetchLatest(original.locator)
                for (store in stores) {
                    if (store.exists(original.locator)) decode(store.read(original.locator), original)
                }
            }
        }

        /** What a combination opens under one installation secret. */
        private fun lookUp(candidate: Candidate, environment: VaultEnvironment): Found? {
            var keys = candidate.keys
            var staleMark = false
            environment.cloud?.fetchLatest(keys.locator)
            // A placeholder left where an index could not be removed stands for no vault. It is
            // dropped if storage allows now, and written over when the combination is used again.
            var onDevice = liveIndex(keys, environment.local)
            var inCloud = environment.cloud?.let { liveIndex(keys, it) }
            // An index made on the device under this combination while the marked copy in the
            // cloud could not be seen. It is no reason to overlook the mark, and it is folded into
            // the original below.
            var stranded = false
            if (onDevice?.index?.supersedes != null || inCloud?.index?.supersedes != null) {
                val original = unfinishedChange(keys, environment)
                if (original != null) {
                    // This combination was to replace another, and the change did not complete:
                    // both indexes exist and list the same files. Opened as a vault of its own,
                    // this copy would delete data the other still lists. It opens the other.
                    val device = onDevice
                    if (device != null && device.index.supersedes == null) stranded = true
                    keys = original
                    environment.cloud?.fetchLatest(keys.locator)
                    onDevice = liveIndex(keys, environment.local)
                    inCloud = environment.cloud?.let { liveIndex(keys, it) }
                } else {
                    // The change did complete. The mark goes once the key that was kept for it
                    // has been destroyed; while that cannot be done it stays, so that the next
                    // opening tries again. Each index has a mark of its own: they can be about
                    // two changes, with the key blobs in different stores.
                    val deviceMark = onDevice?.index?.supersedes
                    if (onDevice != null && deviceMark != null && settleLink(keys, deviceMark, environment) == LinkCleanup.DONE) {
                        onDevice = onDevice.copy(index = onDevice.index.copy(supersedes = null))
                        staleMark = true
                    }
                    val cloudMark = inCloud?.index?.supersedes
                    if (inCloud != null && cloudMark != null && settleLink(keys, cloudMark, environment) == LinkCleanup.DONE) {
                        inCloud = inCloud.copy(index = inCloud.index.copy(supersedes = null))
                        staleMark = true
                    }
                }
            }
            val device = onDevice
            val cloud = inCloud
            val found = when {
                device == null && cloud == null -> return null
                cloud == null -> Found(candidate.secret, keys, device!!.index, device.stamp, StorageLocation.LOCAL, staleMark)
                device == null -> Found(candidate.secret, keys, cloud.index, cloud.stamp, StorageLocation.CLOUD, staleMark)
                else -> {
                    val merged = merge(environment.local, keys, environment.cloud!!, keys, environment.deviceID)
                    // The merge works from what is stored, where a mark that was dropped just now still is.
                    val index = if (cloud.index.supersedes == null) merged.index.copy(supersedes = null) else merged.index
                    Found(candidate.secret, keys, index, merged.stamp, StorageLocation.CLOUD, staleMark)
                }
            }
            val cloudStore = environment.cloud
            if (stranded && found.location == StorageLocation.CLOUD && cloudStore != null) {
                val dropped = found.index.supersedes == null
                val merged = merge(environment.local, candidate.keys, cloudStore, keys, environment.deviceID)
                found.index = merged.index
                found.stamp = merged.stamp
                if (dropped) found.index = found.index.copy(supersedes = null)
            }
            return found
        }

        private fun storedIndex(keys: VaultKeys, store: BlobStore): VaultIndex? {
            if (!store.exists(keys.locator)) return null
            return decode(store.read(keys.locator), keys)
        }

        private fun decode(sealed: ByteArray, keys: VaultKeys): VaultIndex {
            try {
                return VaultIndex.decode(BlobCipher.decrypt(sealed, keys.indexKey))
            } catch (e: VaultException.NewerVersion) {
                throw VaultException.NewerVersion()
            } catch (e: Exception) {
                throw VaultException.CorruptedIndex()
            }
        }

        /**
         * What a stored index holds, or null when it is damaged past telling. One written by a
         * later version of the app is not damaged, and throws.
         */
        private fun inspect(sealed: ByteArray, keys: VaultKeys): VaultIndex? {
            try {
                return decode(sealed, keys)
            } catch (e: VaultException.NewerVersion) {
                throw e
            } catch (e: Exception) {
                return null
            }
        }

        private fun hash(data: ByteArray): ByteArray = Hash.sha256(data)

        /**
         * The index stored under `keys`, unless it is only a placeholder, which is then removed.
         * One that has another device's version next to it, still to be folded in, is not only
         * that.
         *
         * A placeholder is removed only while it is still the one that was read: a vault can be
         * made over it at any moment, by another handle or another device. What is there then is
         * looked at again.
         */
        private fun liveIndex(keys: VaultKeys, store: BlobStore): Stored? {
            for (round in 0 until 5) {
                if (!store.exists(keys.locator)) return null
                val sealed = store.read(keys.locator)
                val index = decode(sealed, keys)
                val stamp = hash(sealed)
                if (!index.isBlank || store.conflicts(keys.locator).isNotEmpty()) return Stored(index, stamp)
                if (store.remove(keys.locator, stamp) || store.isAbsent(keys.locator)) return null
                // Still the placeholder, which storage will not let go of: it stands for no vault.
                if (attempt { store.read(keys.locator) }?.let { hash(it) }.sameBytes(stamp)) return null
            }
            throw VaultException.ChangedElsewhere()
        }

        /**
         * For an index marked as written for a new combination: the keys of the index it was made
         * from, if that one is still there and still notes this very index (by the hash of its
         * bytes) as unfinished business. Anything else under the old combination, such as a vault
         * made there later, is not it.
         */
        private fun unfinishedChange(keys: VaultKeys, environment: VaultEnvironment): VaultKeys? {
            val stores = listOfNotNull(environment.local, environment.cloud)
            for (store in stores) {
                val copy = storedIndex(keys, store) ?: continue
                val earlier = copy.supersedes ?: continue
                // Nothing left where the earlier index was: the change completed, there is nothing
                // to lead to and nothing of it to protect.
                if (stores.none { !it.isAbsent(earlier.locator) }) continue
                // The key to the earlier index is kept in a blob of its own while the change is
                // unfinished. No blob, or one that says it was retired, means the change is done.
                // Anything else that does not read as the key leaves the question open, and the
                // opening fails rather than guess.
                val originalKey: ByteArray = when (val state = linkState(link(keys), store)) {
                    LinkState.Absent, LinkState.Retired -> continue
                    is LinkState.Key -> state.key
                    LinkState.Damaged -> throw VaultException.CorruptedIndex()
                }
                val stamp = hash(store.read(keys.locator))
                val original = VaultKeys(locator = earlier.locator, indexKey = originalKey)
                // An earlier index that is there but cannot be read leaves the question open, and
                // the error is passed on: opening this copy on a guess would let two indexes of
                // the same files be written to side by side.
                for (candidate in stores) {
                    if (candidate.isAbsent(original.locator)) continue
                    val index = storedIndex(original, candidate) ?: continue
                    val notes = index.unretired ?: emptyList()
                    if (notes.any { val stray = it.stray; stray != null && stray.locator == keys.locator && stray.stamp.contentEquals(stamp) }) {
                        return original
                    }
                }
            }
            return null
        }

        /**
         * Where the key to the earlier index is kept while a change of combination is unfinished,
         * and the key that blob is sealed with. Both follow from the new combination's index key,
         * so whoever enters the new combination finds it, and nothing has to be written into an
         * index.
         */
        internal fun link(keys: VaultKeys): Link {
            fun derive(purpose: String, count: Int): ByteArray =
                HKDF.deriveKey(keys.indexKey, info = (KeyDerivation.version + purpose).toByteArray(), length = count)
            return Link(BlobID.string(derive("/change-link", BlobID.byteCount)), derive("/change-link-key", 32))
        }

        /**
         * What a key blob, once retired but not removable, holds instead of the key. It is sealed
         * with the blob's own key, so that a retired blob can be told from a damaged one.
         */
        private val retiredLink: ByteArray = (KeyDerivation.version + "/change-link/retired").toByteArray()

        /** What a key blob holds. Throws when it is there but cannot be read. */
        private fun linkState(link: Link, store: BlobStore): LinkState {
            if (store.isAbsent(link.locator)) return LinkState.Absent
            val sealed = store.read(link.locator)
            val plain = attempt { BlobCipher.decrypt(sealed, link.key) } ?: return LinkState.Damaged
            if (plain.contentEquals(retiredLink)) return LinkState.Retired
            return if (plain.size == 32) LinkState.Key(plain) else LinkState.Damaged
        }

        /**
         * Makes the blob holding the key to the earlier index useless: removed, or, where it cannot
         * be removed, overwritten with the retired marker.
         */
        private fun destroyLink(link: Link, store: BlobStore): Boolean {
            if (store.remove(link.locator)) return true
            val marker = attempt { BlobCipher.encrypt(retiredLink, link.key) } ?: return false
            return succeeds { store.write(marker, link.locator) }
        }

        /**
         * Destroys the key blob a mark refers to, in the store it was written to. Anything but
         * `DONE` keeps the mark, so that the attempt is repeated.
         */
        private fun settleLink(keys: VaultKeys, mark: VaultIndex.Earlier, environment: VaultEnvironment): LinkCleanup {
            // A blob on a device is settled by that device only; on any other this would look into
            // a different store, find nothing there, and drop the mark too early.
            if (mark.linkAt == StorageLocation.LOCAL && mark.linkDevice != environment.deviceID) return LinkCleanup.LATER
            val store = attempt { environment.store(mark.linkAt) } ?: return LinkCleanup.LATER
            return if (destroyLink(link(keys), store)) LinkCleanup.DONE else LinkCleanup.HELD
        }

        /** Whether `keys` open a vault in `store`. An index that cannot be read counts as one. */
        private fun isTaken(keys: VaultKeys, store: BlobStore): Boolean {
            if (store.isAbsent(keys.locator)) return false
            val index = attempt { storedIndex(keys, store) } ?: return true
            return !index.isBlank || store.conflicts(keys.locator).isNotEmpty()
        }

        /**
         * One combination, one vault. A second index for the same keys appears on the device when
         * a vault kept in the cloud is opened while the cloud is unreachable and something is added
         * to what then looks like an empty vault. Left alone, the device copy would hide the cloud
         * one, so the two are folded into the cloud vault: nothing from either is dropped. The same
         * is done with a copy made under another installation secret, which has keys of its own
         * (`own`) and can be in either store.
         *
         * The device keeps everything until the merged index is safely in the cloud: blobs are
         * copied over, the merged index is written, and only then are the device's index and
         * blobs removed. If it fails part-way, both vaults are as they were and it can simply be
         * tried again.
         *
         * Nothing is copied to the cloud without a record of it. The blobs about to be copied are
         * noted in the cloud index first (see `VaultIndex.incoming`), and the write that stores
         * the merged index, which lists them, takes the note away again.
         *
         * `versions` are versions of the device's index that other devices stored at the same
         * time. They are folded into it first, and count towards what was taken in.
         *
         * One merge runs at a time in this process, and none while a move, a change of
         * combination or a deletion is at the step that settles which index lists what (see
         * `inTurn`).
         */
        private fun merge(
            deviceStore: BlobStore, own: VaultKeys, cloudStore: BlobStore, keys: VaultKeys,
            deviceID: String, versions: List<Version> = emptyList(),
        ): Stored = inTurn {
            // Blobs this merge has copied to the cloud.
            val copied = HashSet<String>()
            try {
                var merged = merge(deviceStore, own, cloudStore, keys, deviceID, versions, copied)
                // What was copied for an index that was then not stored, because either index had
                // been stored again by then, and that the one stored in the end does not list, is
                // no part of the vault.
                settleIncoming(deviceID, keys, cloudStore)?.let { merged = it }
                merged
            } catch (e: Exception) {
                if (cloudStore.isAbsent(keys.locator)) {
                    // No index, no vault, and no note: what was copied for it is nobody's.
                    copied.forEach { cloudStore.remove(it) }
                } else {
                    settleIncoming(deviceID, keys, cloudStore)
                }
                throw e
            }
        }

        private fun merge(
            deviceStore: BlobStore, own: VaultKeys, cloudStore: BlobStore, keys: VaultKeys,
            deviceID: String, versions: List<Version>, copied: MutableSet<String>,
        ): Stored {
            // Both indexes are read here, and neither is written or taken away unless it is still
            // what was read: something else that has the vault open may store either of them at
            // any moment. When that happened, the merge is made again, of what is there then.
            for (round in 0 until 5) {
                if (cloudStore.isAbsent(keys.locator)) throw VaultException.ChangedElsewhere()
                val sealedCloud = cloudStore.read(keys.locator)
                val cloud = decode(sealedCloud, keys)
                if (deviceStore.isAbsent(own.locator)) return Stored(cloud, hash(sealedCloud))
                val sealedDevice = deviceStore.read(own.locator)
                val base = hash(sealedDevice)
                var device = decode(sealedDevice, own)
                for (version in versions) device = fold(version.index, own, device)
                // The index alone, and the index with the versions next to it.
                val stamp = if (versions.isEmpty()) {
                    base
                } else {
                    val parts = listOf(base) + versions.map { it.stamp }.sortedWith(::compareUnsigned)
                    hash(parts.fold(ByteArray(0)) { all, part -> all + part })
                }

                var mergedIndex = cloud
                var mergedStamp = hash(sealedCloud)
                if (cloud.folded?.any { it.contentEquals(stamp) } != true) {
                    if (deviceStore === cloudStore) {
                        // One store holds the blobs of both, so the two are lists of the same
                        // blobs, like versions of one index: contents either of them destroyed
                        // are gone for both, and a blob is taken in once.
                        mergedIndex = fold(device, own, cloud)
                    } else {
                        mergedIndex = takeDetails(device, own, mergedIndex)
                        // One blob belongs to one entry: deleting either of two that shared it
                        // would break the other. A device entry whose blob the cloud already lists
                        // was folded in before.
                        val listed = mergedIndex.entries.values.mapNotNullTo(HashSet()) { it.blobID }
                        // Contents the vault has destroyed since it last took this index in stay
                        // destroyed.
                        val removed = (mergedIndex.removed ?: emptyList()).toHashSet()
                        // What the device holds of them and the cloud does not.
                        val wanted = ArrayList<String>()
                        val entries = LinkedHashMap(mergedIndex.entries)
                        // Folders first, so that a file's folder is known to exist by the time the
                        // file arrives.
                        for (original in device.entries.values.sortedByDescending { it.isFolder }) {
                            var entry = original
                            val blob = entry.blobID
                            if (blob != null && blob in removed) continue
                            if (blob != null && !listed.add(blob)) continue
                            val existing = entries[entry.id]
                            if (existing != null) {
                                // The same item is in both. With the same contents there is nothing
                                // to add; with different ones the device's version is kept next to
                                // the cloud's.
                                if (entry.isFolder) continue
                                entry = entry.copy(id = BlobID.random())
                                if (entry.thumbBlobID == existing.thumbBlobID) entry = entry.copy(thumbBlobID = null, thumbKey = null)
                            }
                            val parent = entry.parentID
                            if (parent != null && entries[parent] == null && device.entries[parent] == null) entry = entry.copy(parentID = null)
                            entry = entry.copy(name = uniqueName(entry.name, entry.parentID, entry.id, entries))
                            // A blob the cloud already holds under this name is the same blob.
                            wanted += entry.blobIDs.filter { deviceStore.exists(it) && !cloudStore.exists(it) }
                            entries[entry.id] = entry
                        }
                        mergedIndex = mergedIndex.copy(entries = entries).forgetRemovedIfListed()
                        // They are noted in the index as it is before the first of them is copied, so
                        // that whatever becomes of this merge, what it brought here is on record.
                        val noted = (cloud.incoming ?: emptyList()).filter { it.device == deviceID }.mapTo(HashSet()) { it.blob }
                        val fresh = unique(wanted).filter { it !in noted }
                        if (fresh.isNotEmpty()) {
                            val ahead = cloud.copy(incoming = (cloud.incoming ?: emptyList()) + fresh.map { VaultIndex.Incoming(it, deviceID) })
                            val sealed = BlobCipher.encrypt(ahead.encoded(), keys.indexKey)
                            if (!cloudStore.replace(sealed, keys.locator, mergedStamp)) continue
                            mergedStamp = hash(sealed)
                            mergedIndex = mergedIndex.copy(incoming = ahead.incoming)
                        }
                        for (blob in unique(wanted)) {
                            copied.add(blob)
                            cloudStore.copy(blob, deviceStore)
                        }
                    }
                    // The index that lists a blob needs no note of it: the two change in one write.
                    val stored = mergedIndex.entries.values.flatMapTo(HashSet()) { it.blobIDs }
                    var incoming = mergedIndex.incoming?.filter { it.blob !in stored }
                    if (incoming?.isEmpty() == true) incoming = null
                    mergedIndex = mergedIndex.copy(
                        incoming = incoming,
                        folded = uniqueBytes((mergedIndex.folded ?: emptyList()) + uniqueBytes(listOf(base, stamp))).takeLast(VaultIndex.foldedLimit),
                    )
                    val sealed = BlobCipher.encrypt(mergedIndex.encoded(), keys.indexKey)
                    // Nothing is stored for a device index that is no longer the one that was read:
                    // what it listed may have gone elsewhere since, or been deleted.
                    if (!attempt { deviceStore.read(own.locator) }?.let { hash(it) }.sameBytes(base)) continue
                    if (!cloudStore.replace(sealed, keys.locator, mergedStamp)) continue
                    mergedStamp = hash(sealed)
                }
                if (deviceStore === cloudStore) {
                    // Within one store the blobs are the vault's own by now. Only the index goes.
                    if (retire(own, deviceStore, base) == Retirement.CHANGED) continue
                    return Stored(mergedIndex, mergedStamp)
                }
                // An index that an unfinished change of combination left on the device lists the
                // same blobs. It goes before they do; while it will not, the device's copy stays whole.
                if (!retireStrays(device, deviceStore)) return Stored(mergedIndex, mergedStamp)
                // What a transfer on this device stored there, noted by the device's index but not
                // listed, would be on record nowhere once that index is gone. It goes first; while
                // some of it is still being stored, or will not go, the device's copy stays whole
                // and keeps the note.
                when (removeUnlisted(deviceID, device, base, own, deviceStore)) {
                    // A transfer may have listed what it stored by now: made again, of what is there.
                    Cleanup.CHANGED -> continue
                    Cleanup.KEPT -> return Stored(mergedIndex, mergedStamp)
                    Cleanup.DONE -> {}
                }
                when (retire(own, deviceStore, base)) {
                    Retirement.CHANGED -> continue
                    Retirement.GONE -> {
                        // The device's blobs go only once its index no longer lists them, and one
                        // that the vault lists only once the cloud holds it.
                        val listed = mergedIndex.entries.values.flatMapTo(HashSet()) { it.blobIDs }
                        for (blob in device.entries.values.flatMap { it.blobIDs }) {
                            if (blob in listed && deviceStore.exists(blob) && !cloudStore.exists(blob)) {
                                if (!succeeds { cloudStore.copy(blob, deviceStore) }) continue
                            }
                            deviceStore.remove(blob)
                        }
                    }
                    // Something else took it away, and answers for what it listed.
                    Retirement.VANISHED -> {}
                    // It keeps its blobs, so that it goes on working offline.
                    Retirement.STUCK -> {}
                }
                return Stored(mergedIndex, mergedStamp)
            }
            throw VaultException.ChangedElsewhere()
        }

        /**
         * Whatever takes blobs away because no index lists them, or stores an index and then takes
         * away what it was made from, does that in turn with the others in this process: merges,
         * and the step of a move, a change of combination or a deletion that settles which index
         * lists what. Taken last, after a handle's lock and the gate of its index.
         */
        private fun <T> inTurn(body: () -> T): T {
            turns.lock()
            try {
                return body()
            } finally {
                turns.unlock()
            }
        }

        private val turns = ReentrantLock()

        /**
         * Takes away what merges on this device brought into `store` for the vault under `keys`
         * and that is no part of it (see `VaultIndex.incoming`): still noted, and listed neither by
         * the index nor by a version of it that another device stored at the same time and that is
         * still to be folded in. The note of what went is taken out of the index, and so is the
         * note of what is listed after all.
         *
         * While a version cannot be read, what it may list stays, and so does what storage will
         * not let go of. Both stay noted, so this can be done again. Returns the index as stored
         * here, if a note was taken out.
         */
        private fun settleIncoming(deviceID: String, keys: VaultKeys, store: BlobStore): Stored? {
            for (round in 0 until 3) {
                if (store.isAbsent(keys.locator)) return null
                val sealed = attempt { store.read(keys.locator) } ?: return null
                var index = attempt { decode(sealed, keys) } ?: return null
                val own = (index.incoming ?: emptyList()).filter { it.device == deviceID && !isStaging(it.blob) }
                if (own.isEmpty()) return null
                val stamp = hash(sealed)
                val listed = index.entries.values.flatMapTo(HashSet()) { it.blobIDs }
                val settled = own.filterTo(HashSet()) { it.blob in listed }
                val adrift = own.filter { it.blob !in listed }
                if (adrift.isNotEmpty()) {
                    val kept = blobsKept(index, keys, store)
                    if (kept != null) {
                        if (!attempt { store.read(keys.locator) }?.let { hash(it) }.sameBytes(stamp)) continue
                        for (note in adrift) {
                            if (note.blob !in kept && store.remove(note.blob)) settled.add(note)
                        }
                    }
                }
                if (settled.isEmpty()) return null
                var incoming = index.incoming?.filter { it !in settled }
                if (incoming?.isEmpty() == true) incoming = null
                index = index.copy(incoming = incoming)
                val resealed = attempt { BlobCipher.encrypt(index.encoded(), keys.indexKey) } ?: return null
                // If this cannot be stored the note outlives the blob, and is dropped the next time.
                if (attempt { store.replace(resealed, keys.locator, stamp) } == true) return Stored(index, hash(resealed))
            }
            return null
        }

        /**
         * Every blob that is part of the vault whose index, stored under `keys` in `store`, holds
         * `index`: what that lists, and what it will list once the versions that other devices
         * stored next to it at the same time are folded in (see `fold`).
         *
         * Null while that cannot be told, because a version cannot be read now or is from a later
         * version of the app: nothing is taken from under one of those.
         */
        private fun blobsKept(index: VaultIndex, keys: VaultKeys, store: BlobStore): Set<String>? {
            val kept = index.entries.values.flatMapTo(HashSet()) { it.blobIDs }
            var whole = index
            for (version in store.conflicts(keys.locator)) {
                val sealed = attempt { version.read() } ?: return null
                try {
                    // One that is damaged past reading lists nothing that could be read again.
                    val listed = inspect(sealed, keys) ?: continue
                    whole = fold(listed, keys, whole)
                } catch (e: Exception) {
                    return null
                }
                kept.addAll(whole.entries.values.flatMap { it.blobIDs })
            }
            return kept
        }

        /**
         * The same for the index that is stored under `keys` in `store` now, whatever it holds:
         * nothing when there is none. Null also while that index cannot be read.
         */
        private fun blobsKept(keys: VaultKeys, store: BlobStore): Set<String>? {
            if (store.isAbsent(keys.locator)) return emptySet()
            val sealed = attempt { store.read(keys.locator) } ?: return null
            return try {
                // Damaged past reading, it lists nothing itself; the versions next to it may.
                blobsKept(inspect(sealed, keys) ?: VaultIndex(kind = VaultKind.REGULAR), keys, store)
            } catch (e: Exception) {
                null
            }
        }

        /**
         * Removes the indexes that an unfinished change of combination left in `store`, as noted
         * in `index`, each only while it is still the one the note was written for. Returns false
         * while one of them stays, or cannot be read to tell.
         */
        private fun retireStrays(index: VaultIndex, store: BlobStore): Boolean {
            for (stray in (index.unretired ?: emptyList()).mapNotNull { it.stray }) {
                if (store.isAbsent(stray.locator)) continue
                val sealed = attempt { store.read(stray.locator) } ?: return false
                // Something else is under that combination by now, which is not this vault's.
                if (!hash(sealed).contentEquals(stray.stamp)) continue
                val keys = VaultKeys(locator = stray.locator, indexKey = stray.indexKey)
                if (retire(keys, store, stray.stamp) == Retirement.STUCK) return false
            }
            return true
        }

        /**
         * Removes from `store` what this device noted as brought in for the index stored there
         * under `keys`, which holds `index` as read when it was what `stamp` is the hash of (see
         * `VaultIndex.incoming`), and that neither it nor a version of it lists.
         *
         * A transfer lets go of what it stored (`releaseStaging`) only once the index that lists
         * it is written. So what is still being stored is looked at first, and the index after.
         */
        private fun removeUnlisted(deviceID: String, index: VaultIndex, stamp: ByteArray, keys: VaultKeys, store: BlobStore): Cleanup {
            val noted = (index.incoming ?: emptyList()).filter { it.device == deviceID }.map { it.blob }
            if (noted.isEmpty()) return Cleanup.DONE
            if (noted.any { isStaging(it) }) return Cleanup.KEPT
            if (!attempt { store.read(keys.locator) }?.let { hash(it) }.sameBytes(stamp)) return Cleanup.CHANGED
            val kept = blobsKept(index, keys, store) ?: return Cleanup.KEPT
            var removedAll = true
            for (blob in unique(noted)) {
                if (blob !in kept && !store.remove(blob)) removedAll = false
            }
            return if (removedAll) Cleanup.DONE else Cleanup.KEPT
        }

        /**
         * As `retire`, for an index that something else may store again at any moment: it is
         * removed or emptied only while it is still what `stamp` is the hash of.
         */
        private fun retire(keys: VaultKeys, store: BlobStore, stamp: ByteArray): Retirement {
            fun isChanged(): Boolean =
                !store.isAbsent(keys.locator) && !attempt { store.read(keys.locator) }?.let { hash(it) }.sameBytes(stamp)
            if (store.remove(keys.locator, stamp)) return Retirement.GONE
            if (store.isAbsent(keys.locator)) return Retirement.VANISHED
            if (isChanged()) return Retirement.CHANGED
            val blank = attempt { BlobCipher.encrypt(VaultIndex(kind = VaultKind.REGULAR).encoded(), keys.indexKey) }
            if (blank != null && attempt { store.replace(blank, keys.locator, stamp) } == true) return Retirement.GONE
            if (store.isAbsent(keys.locator)) return Retirement.VANISHED
            return if (isChanged()) Retirement.CHANGED else Retirement.STUCK
        }

        /** What two indexes that become one say about the vault itself, besides its contents. */
        private fun takeDetails(other: VaultIndex, own: VaultKeys, into: VaultIndex): VaultIndex {
            var merged = into
            // The kind is that of the index that counts, whatever the other one is: a hideout with
            // things in it does not become a pressure hideout because another index said so. Only
            // an index with nothing in it, which stands for no vault of its own, has no kind to keep.
            if (merged.isVacant) merged = merged.copy(kind = other.kind)
            merged = merged.copy(
                pressureVaultConfigured = merged.pressureVaultConfigured || other.pressureVaultConfigured,
                name = merged.name ?: other.name,
            )
            // A copy that had a name of its own may have things kept for it under that name. One
            // with nothing in it has not: it is given another name every time it is stored.
            if (!other.isVacant) {
                merged = merged.copy(
                    formerIdentities = (merged.formerIdentities + other.formerIdentities + other.identity)
                        .toSet().minus(merged.identity).sorted(),
                )
            }
            val added = LinkedHashMap(other.addedFromInbox ?: emptyMap())
            for ((item, date) in merged.addedFromInbox ?: emptyMap()) {
                val earlier = added[item]
                added[item] = if (earlier == null) date else maxOf(earlier, date)
            }
            merged = merged.copy(
                createdAt = minOf(merged.createdAt, other.createdAt),
                removed = unique((other.removed ?: emptyList()) + (merged.removed ?: emptyList())).takeLast(VaultIndex.removedLimit),
                folded = uniqueBytes((other.folded ?: emptyList()) + (merged.folded ?: emptyList())).takeLast(VaultIndex.foldedLimit),
                addedFromInbox = if (added.isEmpty()) null else added,
            )
            val notes = (other.unretired ?: emptyList()).toMutableList()
            val mark = other.supersedes
            if (mark != null && mark != merged.supersedes) {
                // That index is about to go, and its mark is the only record of a key blob still
                // to be destroyed. It is carried as a note, which leads to the blob whatever keys
                // the merged index is stored under, next to a mark that index may have itself.
                val link = link(own)
                notes.add(
                    VaultIndex.Leftover(
                        stray = null, location = mark.linkAt, device = mark.linkDevice,
                        linkLocator = link.locator, linkKey = link.key, linkHolds = mark.linkHolds,
                    ),
                )
            }
            val existing = merged.unretired ?: emptyList()
            notes.removeAll { it in existing }
            if (notes.isNotEmpty()) merged = merged.copy(unretired = existing + notes)
            return merged
        }

        private fun <T> unique(items: List<T>): List<T> {
            val seen = HashSet<T>()
            return items.filter { seen.add(it) }
        }

        /** `unique` for byte arrays, which Swift compares by their bytes. */
        private fun uniqueBytes(items: List<ByteArray>): List<ByteArray> {
            val seen = HashSet<String>()
            return items.filter { seen.add(it.toHex()) }
        }

        /** Swift's `Data.lexicographicallyPrecedes`: bytes compared as unsigned numbers. */
        private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
            for (i in 0 until minOf(a.size, b.size)) {
                val x = a[i].toInt() and 0xFF
                val y = b[i].toInt() and 0xFF
                if (x != y) return x.compareTo(y)
            }
            return a.size.compareTo(b.size)
        }

        /**
         * Folds a version of the index that another device stored at the same time into the one
         * that counts. Both are lists of blobs in the same store, so nothing is copied.
         *
         * What either of them destroyed goes, what either of them added stays, and contents
         * replaced on one side only are the replaced ones. Contents replaced on both sides are
         * kept in both versions. Where an item is, and what it is called, is as in the index that
         * counts.
         *
         * A version with nothing in it is folded in like any other: what it records as destroyed
         * was destroyed.
         */
        private fun fold(other: VaultIndex, keys: VaultKeys, index: VaultIndex): VaultIndex {
            var merged = takeDetails(other, keys, index)
            // What was brought in for either is in the store both are in.
            val incoming = unique((merged.incoming ?: emptyList()) + (other.incoming ?: emptyList()))
            merged = merged.copy(incoming = if (incoming.isEmpty()) null else incoming)
            val removed = (merged.removed ?: emptyList()).toHashSet()
            fun isStale(entry: VaultEntry): Boolean = (entry.blobID ?: entry.id) in removed

            // Contents the other side replaced go. The item itself stays where this index has it,
            // under the name it has here, and takes the new contents below.
            val entries = LinkedHashMap(merged.entries)
            val places = HashMap<String, Pair<String?, String>>()
            for (entry in merged.entries.values) {
                if (!entry.isFolder && isStale(entry)) {
                    places[entry.id] = entry.parentID to entry.name
                    entries.remove(entry.id)
                }
            }
            // One blob belongs to one entry: deleting either of two that shared it would break the
            // other. Several versions can hold the same edit, and it is taken in once.
            val listed = entries.values.flatMapTo(HashSet()) { it.blobIDs }
            // Folders first, so that a file's folder is known to exist by the time the file arrives.
            for (original in other.entries.values.sortedByDescending { it.isFolder }) {
                if (!original.isFolder && isStale(original)) continue
                var entry = original
                val blob = entry.blobID
                if (blob != null && !listed.add(blob)) continue
                val thumbnail = entry.thumbBlobID
                if (thumbnail != null && !listed.add(thumbnail)) entry = entry.copy(thumbBlobID = null, thumbKey = null)
                if (entries[entry.id] != null) {
                    // The same item with other contents here (a folder is the same folder).
                    if (entry.isFolder) continue
                    entry = entry.copy(id = BlobID.random())
                } else {
                    val place = places[entry.id]
                    if (place != null) entry = entry.copy(parentID = place.first, name = place.second)
                }
                val parent = entry.parentID
                if (parent != null && entries[parent] == null && other.entries[parent] == null) entry = entry.copy(parentID = null)
                entry = entry.copy(name = uniqueName(entry.name, entry.parentID, entry.id, entries))
                entries[entry.id] = entry
            }
            // A folder that was deleted goes, unless the other side put something into it.
            while (true) {
                val used = entries.values.mapNotNullTo(HashSet()) { it.parentID }
                val emptied = entries.values.filter { it.isFolder && isStale(it) && it.id !in used }
                if (emptied.isEmpty()) break
                emptied.forEach { entries.remove(it.id) }
            }
            return merged.copy(entries = entries).forgetRemovedIfListed()
        }

        /**
         * The versions of an index that are kept because two devices stored it at the same time.
         * One that cannot be read now, or is from a later version of the app, is left out, and
         * stays where it is for another time. They may have to be downloaded: not with the lock
         * held.
         */
        private fun conflicts(keys: VaultKeys, store: BlobStore): List<Version> =
            store.conflicts(keys.locator).mapNotNull { version ->
                val sealed = attempt { version.read() } ?: return@mapNotNull null
                val index = attempt { decode(sealed, keys) } ?: return@mapNotNull null
                Version(version, index, hash(sealed))
            }

        /** A name as it is kept: trimmed, at most 60 characters, null when nothing is left. */
        internal fun cleanedName(name: String?): String? {
            // Foundation's `.whitespacesAndNewlines`, not Kotlin's `trim()`: those differ (U+200B,
            // U+0085 are trimmed in Swift, U+001C...U+001F are not), and the name is stored.
            val cleaned = name?.trimmingScalars(::isFoundationWhitespaceOrNewline) ?: return null
            if (cleaned.isEmpty()) return null
            return prefix(cleaned, 60)
        }

        /** Held by the one claim that is under way in this process; see `claim`. */
        private val claims = ReentrantLock()

        /** What the combination being claimed opens. Only touched with `claims` held. */
        private val claiming = HashSet<String>()

        /**
         * Blobs a transfer in this process is staging (`beginStaging`). Noted in the index like
         * anything else brought in, but not adrift while the transfer runs: another handle of the
         * vault, or the cloud catching up, does not take them away from under it.
         */
        private val staging = HashSet<String>()
        private val stagingLock = ReentrantLock()

        internal fun holdStaging(blobs: List<String>) {
            stagingLock.lock()
            try {
                staging.addAll(blobs)
            } finally {
                stagingLock.unlock()
            }
        }

        internal fun releaseStaging(blobs: List<String>) {
            stagingLock.lock()
            try {
                staging.removeAll(blobs.toSet())
            } finally {
                stagingLock.unlock()
            }
        }

        private fun isStaging(blob: String): Boolean {
            stagingLock.lock()
            try {
                return blob in staging
            } finally {
                stagingLock.unlock()
            }
        }

        /**
         * Makes the index stored under `keys` stop listing anything: it is removed, or, when it
         * cannot be removed, replaced by an empty one. Returns false when neither worked.
         */
        private fun retire(keys: VaultKeys, store: BlobStore): Boolean {
            if (store.remove(keys.locator)) return true
            val blank = attempt { BlobCipher.encrypt(VaultIndex(kind = VaultKind.REGULAR).encoded(), keys.indexKey) } ?: return false
            return succeeds { store.write(blank, keys.locator) }
        }

        /**
         * The hash of a placeholder stored under `keys`: an index that stands for no vault, left
         * where one could not be removed. Null when nothing is there, or something else is.
         */
        private fun placeholder(keys: VaultKeys, store: BlobStore): ByteArray? {
            if (store.isAbsent(keys.locator)) return null
            val sealed = attempt { store.read(keys.locator) } ?: return null
            val index = attempt { decode(sealed, keys) } ?: return null
            if (!index.isBlank || store.conflicts(keys.locator).isNotEmpty()) return null
            return hash(sealed)
        }

        /**
         * Stores an index where the vault has none yet. It is made there in a single step, and is
         * never written over another: whatever turned up under the locator since it was looked at
         * stays, and `changedElsewhere` is thrown. Only what hashes to `known` is written over: a
         * placeholder, or an index of this vault's own that is being replaced.
         */
        private fun create(sealed: ByteArray, locator: String, store: BlobStore, known: ByteArray?) {
            if (store.create(sealed, locator)) return
            if (known == null || !store.replace(sealed, locator, known)) throw VaultException.ChangedElsewhere()
        }

        private fun name(place: Place): String = place.location.rawValue + "/" + place.keys.locator

        /**
         * A lock for each stored index, shared by every handle in this process, whichever store
         * object it reaches the index through. Taken after a handle's own lock, never before it.
         */
        private fun gate(locator: String, store: BlobStore): ReentrantLock {
            val name = store.root.absoluteFile.normalize().path + "/" + locator
            gatesLock.lock()
            try {
                return gates.getOrPut(name) { ReentrantLock() }
            } finally {
                gatesLock.unlock()
            }
        }

        private val gates = HashMap<String, ReentrantLock>()
        private val gatesLock = ReentrantLock()

        private fun uniqueName(name: String, parentID: String?, excluding: String?, among: Map<String, VaultEntry>): String {
            val taken = among.values.filter { it.parentID == parentID && it.id != excluding }.mapTo(HashSet()) { nameKey(it.name) }
            if (nameKey(name) !in taken) return name
            val ext = FileCategory.pathExtension(name)
            val stem = if (ext.isEmpty()) name else name.substring(0, name.length - ext.length - 1)
            var counter = 2
            while (true) {
                val candidate = if (ext.isEmpty()) "$stem $counter" else "$stem $counter.$ext"
                if (nameKey(candidate) !in taken) return candidate
                counter += 1
            }
        }

        /**
         * What Swift's `Set` of `lowercased()` names compares: every scalar lowercased on its own
         * (`lowercased()` knows no context, so a final Σ is σ, not ς as `lowercase()` makes it),
         * and text that is canonically equivalent (a composed é and e + U+0301) as the same.
         */
        private fun nameKey(name: String): String {
            val lowered = StringBuilder(name.length)
            var i = 0
            while (i < name.length) {
                val scalar = name.codePointAt(i)
                lowered.append(String(Character.toChars(scalar)).lowercase())
                i += Character.charCount(scalar)
            }
            return java.text.Normalizer.normalize(lowered, java.text.Normalizer.Form.NFC)
        }

        internal fun sanitized(name: String): String {
            val cleaned = name.replace("/", "-").replace(":", "-").trimmingScalars(::isFoundationWhitespaceOrNewline)
            if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") throw VaultException.InvalidName()
            return prefix(cleaned, 200)
        }

        /** Swift's `String.prefix`: the first `count` characters, as Swift counts them. */
        private fun prefix(text: String, count: Int): String {
            if (text.length <= count) return text
            return text.swiftCharacters().take(count).joinToString("")
        }

        private fun verify(blobAt: File, key: ByteArray, expected: ByteArray, size: Long) {
            BlobCipher.Reader(blobAt, key).use { reader ->
                if (reader.plainSize != size) throw VaultException.VerificationFailed()
                val digest = MessageDigest.getInstance("SHA-256")
                for (i in 0 until reader.chunkCount) digest.update(reader.chunk(i))
                if (!digest.digest().contentEquals(expected)) throw VaultException.VerificationFailed()
            }
        }

        private fun timestamp(time: FileTime): Timestamp {
            val instant: Instant = time.toInstant()
            return Timestamp(instant.epochSecond - Timestamp.UNIX_OFFSET + instant.nano / 1e9)
        }
    }

    /** Finishes what is left to do for a vault that was just found. Call with the lock held. */
    private fun finish(found: Found) {
        retireLeftovers()
        if (found.staleMark) attempt { persist() }
    }

    /**
     * Folds such versions into this vault. Returns false when that could not be stored; nothing
     * has changed then.
     */
    private fun foldConflicts(): Boolean {
        val (store, keys) = withLock { Pair(if (_location == StorageLocation.CLOUD) _environment.cloud else null, this.keys) }
        if (store == null) {
            // On the device there are no versions to fold in, but there can be notes to settle.
            val here = withLock { attempt { _environment.store(_location) } }
            if (here != null) settleIncoming(keys, here)
            return true
        }
        val conflicts = conflicts(keys, store)
        if (conflicts.isEmpty()) {
            settleIncoming(keys, store)
            return true
        }
        // Stored in turn with whatever takes blobs away because no index lists them (see
        // `inTurn`): a merge that has looked at the index and its versions to tell what it may
        // remove is not overtaken by a version that is folded in and then gone.
        val folded = withIndex {
            inTurn {
                if (_location != StorageLocation.CLOUD || this.keys.locator != keys.locator) return@inTurn false
                // What is stored now is taken in first, and stays taken in should the rest fail: the
                // vault is then exactly what is stored, which is what the next change is made to.
                // That can be another vault's index, with this vault's own next to it as one of the
                // versions: two devices each made a vault under the combination at the same moment.
                try {
                    catchUp(conflicts.map { it.index })
                } catch (e: Exception) {
                    return@inTurn false
                }
                // A vault with nothing stored yet can have turned out to be another one just now.
                if (_location != StorageLocation.CLOUD || this.keys.locator != keys.locator) return@inTurn false
                val before = index
                try {
                    for (conflict in conflicts) index = fold(conflict.index, keys, index)
                    persist()
                } catch (e: Exception) {
                    index = before
                    return@inTurn false
                }
                conflicts.forEach { it.version.settle() }
                // An index that stood for nothing but these versions can go now.
                if (index.isBlank) attempt { persist() }
                true
            }
        }
        if (folded) settleIncoming(keys, store)
        return folded
    }

    /**
     * Takes away what a merge on this device brought into the cloud for this vault, or a transfer
     * on this device stored for it in either place, and that could not be settled at the time.
     * `store` is the one the vault is in. Not to be called with the lock held.
     */
    private fun settleIncoming(keys: VaultKeys, store: BlobStore) {
        val isNoted = withLock {
            attempt { _environment.store(_location) } === store && this.keys.locator == keys.locator &&
                (index.incoming ?: emptyList()).any { it.device == _environment.deviceID && !isStaging(it.blob) }
        }
        if (!isNoted) return
        withIndex {
            inTurn {
                if (attempt { _environment.store(_location) } !== store || this.keys.locator != keys.locator || !_isPersisted) return@inTurn
                // What it stored is taken in like anything else that was stored meanwhile.
                if (Vault.settleIncoming(_environment.deviceID, keys, store) == null) return@inTurn
                attempt { catchUp() }
                // An index that stood for nothing but what was noted can go now.
                if (index.isBlank) attempt { persist() }
            }
        }
    }

    /** The same, for when the index is about to leave the cloud, and those versions would go with it. */
    private fun requireNoConflicts() {
        foldConflicts()
        val (store, locator) = withLock { Pair(if (_location == StorageLocation.CLOUD) _environment.cloud else null, keys.locator) }
        if (store != null && store.conflicts(locator).isNotEmpty()) throw StoreException.DownloadTimedOut()
    }

    /**
     * Tells an open vault that the cloud has become reachable. If the vault turns out to exist in
     * the cloud its contents are taken from there (and merged with anything added in the
     * meantime); returns true when what the vault shows has changed.
     */
    fun attachCloud(store: BlobStore, newVaultLocation: StorageLocation = StorageLocation.LOCAL): Boolean {
        // Reading the cloud's copy of the index can wait a long time for a download. That is done
        // before the vault is held, so that whatever else uses it meanwhile is not kept waiting.
        val wanted = withLock { if (_environment.cloud == null && _location == StorageLocation.LOCAL) candidates else emptyList() }
        for (candidate in wanted) {
            if (!store.exists(candidate.keys.locator)) continue
            store.ensureAvailable(candidate.keys.locator)
            store.fetchLatest(candidate.keys.locator)
        }
        val joined = exclusively {
            withLock {
                if (_environment.cloud != null) return@withLock false
                val reach = _environment.copy(cloud = store, awaitsCloud = false)
                if (_location != StorageLocation.LOCAL) {
                    _environment = reach
                    return@withLock false
                }
                // The combination is looked up again as at opening, under every secret, now that
                // the cloud can be seen. If that fails the vault stays as it was, without the
                // cloud, so that calling this again tries again.
                val found = find(candidates, reach)
                _environment = reach
                if (found == null) {
                    if (!_isPersisted && newVaultLocation == StorageLocation.CLOUD) _location = StorageLocation.CLOUD
                    return@withLock false
                }
                adopt(found)
                found.location == StorageLocation.CLOUD
            }
        }
        if (joined) foldConflicts()
        return joined
    }

    /** Makes the vault what a lookup of its combination found. Call with the lock held. */
    private fun adopt(found: Found) {
        index = found.index
        keys = found.keys
        installSecret = found.secret
        candidates = found.candidates
        _location = found.location
        _isPersisted = true
        // Stored over only while that is still what is there: anything stored since the lookup,
        // by another handle or another device, is taken in first.
        lastStored = found.stamp
        finish(found)
    }

    /**
     * Looks the combination up again as at opening, in every store and under every installation
     * secret: a copy of the vault may have turned up since. Not to be called with the lock held.
     */
    private fun reunite() {
        val (cloud, wanted) = withLock { Pair(_environment.cloud, candidates) }
        if (cloud != null) {
            for (candidate in wanted) {
                if (!cloud.exists(candidate.keys.locator)) continue
                cloud.ensureAvailable(candidate.keys.locator)
                cloud.fetchLatest(candidate.keys.locator)
            }
        }
        withLock {
            catchUp()
            val found = find(candidates, _environment) ?: return@withLock
            adopt(found)
        }
        foldConflicts()
    }

    /**
     * Takes in what other devices have stored of this vault since it was last read here. Returns
     * true when what the vault shows has changed. Waits for a download if need be: not for the
     * main thread.
     */
    fun refresh(): Boolean {
        class Seen(val store: BlobStore?, val locator: String, val entries: Map<String, VaultEntry>, val name: String?)
        val seen = withLock {
            Seen(if (_location == StorageLocation.CLOUD) _environment.cloud else null, keys.locator, index.entries, index.name)
        }
        val store = seen.store ?: return false
        store.fetchLatest(seen.locator)
        // Versions stored at the same time come first: this vault's own index may be one of them,
        // set aside for a vault another device made under the combination at the same moment.
        foldConflicts()
        withLock { catchUp() }
        return withLock { index.entries != seen.entries || index.name != seen.name }
    }

    // State

    val kind: VaultKind get() = withLock { index.kind }
    val location: StorageLocation get() = withLock { _location }

    /** False for a brand-new vault that has nothing stored on disk yet. */
    val isPersisted: Boolean get() = withLock { _isPersisted }

    /**
     * Opened while the cloud was still on its way (`VaultEnvironment.awaitsCloud`), and not joined
     * with it since: what is kept in the cloud can't be seen from here yet, so not finding
     * something says nothing about whether it is there.
     */
    val awaitsCloud: Boolean get() = withLock { _environment.awaitsCloud }
    val isEmpty: Boolean get() = withLock { index.entries.isEmpty() }
    val createdAt: Timestamp get() = withLock { index.createdAt }

    var preferences: VaultPreferences
        get() = withLock { index.preferences }
        set(newValue) {
            withLock {
                if (index.preferences == newValue) return@withLock
                attempt { save { index = index.copy(preferences = newValue) } }
            }
        }

    /** The name the user gave this vault, if any. Setting an empty name clears it. */
    var name: String?
        get() = withLock { index.name }
        set(newValue) {
            withLock {
                attempt { save { index = index.copy(name = cleanedName(newValue)) } }
            }
        }

    /**
     * A random name for this vault, stable for as long as it exists, for something outside it
     * that has to refer to it. Null while nothing of the vault is stored, or only cleanup is
     * (a regular vault that is new, or was emptied): opened again, it would be a new vault with
     * another name.
     */
    val identity: String? get() = withLock { if (_isPersisted && !index.isVacant) index.identity else null }

    /** Every name this vault answers to: its own and those of copies merged into it. */
    val identities: Set<String>
        get() = withLock { if (_isPersisted && !index.isVacant) (listOf(index.identity) + index.formerIdentities).toSet() else emptySet() }

    /** True on a primary vault from which a pressure vault has been set up. */
    val pressureVaultConfigured: Boolean get() = withLock { index.pressureVaultConfigured }

    fun markPressureVaultConfigured(configured: Boolean) {
        save { index = index.copy(pressureVaultConfigured = configured) }
    }

    /**
     * Stores this vault, which has to be new, as a primary or pressure vault: one that is kept
     * even when empty (Swift's `claim(as:)`).
     *
     * Its combination has to be unused, and that is settled here, in the step that stores it:
     * a vault may have been stored under it since this one was opened. One claim at a time
     * looks in both stores and stores its index, which is made only where there is none (or
     * over a placeholder that is still the one that was seen). Throws `combinationInUse`
     * otherwise, and changes nothing of what is stored.
     *
     * A pressure vault is not made while the cloud is on its way: a vault kept there under the
     * same combination would become part of it.
     */
    fun claim(kind: VaultKind) {
        // One claim at a time, from the look in both stores to the stored index.
        claims.lock()
        try {
            val wanted = withLock { candidates.map { it.keys.locator }.toSet() }
            // Other threads wait above. This is a claim begun from inside another one, on its thread.
            if (claiming.any { it in wanted }) throw VaultException.CombinationInUse()
            claiming.addAll(wanted)
            try {
                withLock {
                    if (kind == VaultKind.DECOY && _environment.awaitsCloud) throw VaultException.CloudNotReady()
                    save {
                        // `save` has just taken in what the cloud holds under these keys by now.
                        if (_isPersisted) throw VaultException.CombinationInUse()
                        val stores = listOfNotNull(_environment.local, _environment.cloud)
                        for (candidate in candidates) {
                            for (store in stores) {
                                if (isTaken(candidate.keys, store)) throw VaultException.CombinationInUse()
                            }
                        }
                        index = index.copy(kind = kind)
                    }
                }
            } finally {
                claiming.removeAll(wanted)
            }
        } finally {
            claims.unlock()
        }
    }

    /**
     * Changes what kind of vault this is, whatever it holds. The app never does: it gives a kind
     * to a new vault only, with `claim`.
     */
    internal fun setKind(kind: VaultKind) {
        save { index = index.copy(kind = kind) }
    }

    val fileCount: Int get() = withLock { index.entries.values.count { !it.isFolder } }
    val totalSize: Long get() = withLock { index.entries.values.sumOf { it.size } }

    // Reading the tree

    fun entry(id: String): VaultEntry? = withLock { index.entries[id] }

    /** Swift's `entries(in:)`: the direct children of a folder, or of the top when null. */
    fun entries(parentID: String?): List<VaultEntry> = withLock { index.entries.values.filter { it.parentID == parentID } }

    fun allEntries(): List<VaultEntry> = withLock { index.entries.values.toList() }

    fun allFolders(): List<VaultEntry> = withLock { index.entries.values.filter { it.isFolder } }

    /** Folders from the root down to (and including) `to`. */
    fun path(to: String?): List<VaultEntry> = withLock {
        val result = ArrayList<VaultEntry>()
        var cursor = to
        while (cursor != null) {
            val entry = index.entries[cursor] ?: break
            result.add(0, entry)
            cursor = entry.parentID
        }
        result
    }

    /**
     * Path of an entry relative to a folder, in the form used by references inside notes:
     * `photo.jpg`, `Trips/photo.jpg`, `../photo.jpg`.
     */
    fun relativePath(to: String, fromFolder: String?): String? = withLock {
        if (index.entries[to] == null) return@withLock null
        val target = path(to).map { it.name }
        val base = path(fromFolder).map { it.name }
        var shared = 0
        while (shared < base.size && shared < target.size - 1 && base[shared] == target[shared]) shared += 1
        val up = List(base.size - shared) { ".." }
        (up + target.subList(shared, target.size)).joinToString("/")
    }

    /**
     * Resolves a reference written in a note. A leading `/` starts at the top of the vault;
     * otherwise the path is relative to `relativeTo`. Names are matched case-insensitively.
     */
    fun entry(atPath: String, relativeTo: String?): VaultEntry? = withLock {
        var current: String? = if (atPath.startsWith("/")) null else relativeTo
        val parts = atPath.split("/").filter { it != "." && it.isNotEmpty() }
        if (parts.isEmpty()) return@withLock null
        var found: VaultEntry? = null
        for ((offset, part) in parts.withIndex()) {
            if (part == "..") {
                val here = current ?: return@withLock null
                val folder = index.entries[here] ?: return@withLock null
                current = folder.parentID
                found = null
                continue
            }
            val match = index.entries.values.firstOrNull { it.parentID == current && it.name.equals(part, ignoreCase = true) }
                ?: return@withLock null
            found = match
            if (offset < parts.size - 1) {
                if (!match.isFolder) return@withLock null
                current = match.id
            }
        }
        found
    }

    /** Number of direct children of a folder. */
    fun childCount(of: String): Int = withLock { index.entries.values.count { it.parentID == of } }

    // Reading content

    /** Swift's `data(for:)`. */
    fun data(id: String): ByteArray {
        val (entry, store) = fileEntry(id)
        val blobID = entry.blobID ?: throw VaultException.NotAFile()
        val key = entry.key ?: throw VaultException.NotAFile()
        return BlobCipher.decrypt(store.read(blobID), key)
    }

    /** A file's contents and what `contentID` says they are, for an edit of them that is stored later (see `updateData`). */
    fun contents(of: String): FileContents {
        val (entry, store) = fileEntry(of)
        val blobID = entry.blobID ?: throw VaultException.NotAFile()
        val key = entry.key ?: throw VaultException.NotAFile()
        return FileContents(BlobCipher.decrypt(store.read(blobID), key), blobID)
    }

    /** Swift's `thumbnailData(for:)`. */
    fun thumbnailData(id: String): ByteArray? {
        val (entry, store) = attempt { fileEntry(id) } ?: return null
        val blobID = entry.thumbBlobID ?: return null
        val key = entry.thumbKey ?: return null
        val sealed = attempt { store.read(blobID) } ?: return null
        return attempt { BlobCipher.decrypt(sealed, key) }
    }

    /** Random-access reader over a file's decrypted contents; nothing is written to disk. Close it after use. */
    fun reader(id: String): BlobCipher.Reader {
        val (entry, store) = fileEntry(id)
        val blobID = entry.blobID ?: throw VaultException.NotAFile()
        val key = entry.key ?: throw VaultException.NotAFile()
        store.ensureAvailable(blobID)
        return BlobCipher.Reader(store.url(blobID), key)
    }

    /** Writes a decrypted copy of a file to `to`. Only used for explicit export. */
    fun export(id: String, to: File, progress: BlobCipher.Progress? = null) {
        val (entry, store) = fileEntry(id)
        val blobID = entry.blobID ?: throw VaultException.NotAFile()
        val key = entry.key ?: throw VaultException.NotAFile()
        store.ensureAvailable(blobID)
        BlobCipher.decryptFile(store.url(blobID), to, key, progress)
        attempt {
            Files.getFileAttributeView(to.toPath(), BasicFileAttributeView::class.java).setTimes(
                FileTime.from(entry.modifiedAt.toInstant()), null, FileTime.from(entry.createdAt.toInstant()),
            )
        }
    }

    private fun fileEntry(id: String): Pair<VaultEntry, BlobStore> = withLock {
        val entry = index.entries[id] ?: throw VaultException.EntryNotFound()
        if (entry.isFolder) throw VaultException.NotAFile()
        Pair(entry, _environment.store(_location))
    }

    // Adding content

    fun createFolder(name: String, parentID: String?): VaultEntry {
        val cleaned = sanitized(name)
        return save {
            requireFolder(parentID)
            val now = Timestamp.now()
            val entry = VaultEntry(
                id = BlobID.random(), parentID = parentID,
                name = uniqueName(cleaned, parentID, null), isFolder = true, size = 0,
                createdAt = now, modifiedAt = now, addedAt = now,
            )
            index = index.withEntry(entry)
            entry
        }
    }

    /**
     * Encrypts the file at `at` into the vault. The encrypted copy is read back and compared with
     * the source before the entry is recorded, so a successful return means the data is safely stored.
     */
    fun importFile(
        at: File, name: String, parentID: String?, metadata: ImportMetadata = ImportMetadata(),
        progress: BlobCipher.Progress? = null,
    ): VaultEntry = importFileWithFingerprint(at, name, parentID, metadata, progress).entry

    /**
     * As `importFile`, and also returns what was read from the file: its length and its digest.
     * The encrypted copy was compared with exactly that, so the file may be deleted afterwards
     * only while it still matches it.
     */
    fun importFileWithFingerprint(
        at: File, name: String, parentID: String?, metadata: ImportMetadata = ImportMetadata(),
        progress: BlobCipher.Progress? = null,
    ): ImportedFile {
        val cleaned = sanitized(name)
        val store = withLock { _environment.store(_location) }
        val key = BlobCipher.randomKey()
        val temporary = store.temporaryURL()
        try {
            val sourceHash = MessageDigest.getInstance("SHA-256")
            val size = FileInputStream(at).use { input ->
                BlobCipher.encrypt(to = temporary, key = key, progress = progress) {
                    val chunk = input.read(upToCount = BlobCipher.chunkSize)
                    sourceHash.update(chunk)
                    chunk
                }
            }
            val digest = sourceHash.digest()
            verify(temporary, key, digest, size)

            val attributes = attempt { Files.readAttributes(at.toPath(), BasicFileAttributes::class.java) }
            val fileCreated = attributes?.creationTime()?.let { timestamp(it) }
            val fileModified = attributes?.lastModifiedTime()?.let { timestamp(it) }
            val entry = commit(
                temporary = temporary, key = key, size = size, name = cleaned, parentID = parentID,
                createdAt = metadata.createdAt ?: fileCreated ?: Timestamp.now(),
                modifiedAt = fileModified ?: metadata.createdAt ?: Timestamp.now(),
                metadata = metadata, store = store,
            )
            return ImportedFile(entry, FileFingerprint(size = size, sha256 = digest))
        } finally {
            temporary.delete()
        }
    }

    /**
     * Encrypts what `nextChunk` hands over (each exactly `BlobCipher.chunkSize` bytes except
     * the last, empty at the end) into the vault, without it ever being on disk unencrypted. Read
     * back and compared like everything else that is added. Used for what arrives in a transfer.
     */
    fun importStream(
        name: String, parentID: String?, metadata: ImportMetadata = ImportMetadata(), modifiedAt: Timestamp? = null,
        progress: BlobCipher.Progress? = null, nextChunk: () -> ByteArray,
    ): VaultEntry {
        val cleaned = sanitized(name)
        val store = withLock { _environment.store(_location) }
        val key = BlobCipher.randomKey()
        val temporary = store.temporaryURL()
        try {
            val hash = MessageDigest.getInstance("SHA-256")
            val size = BlobCipher.encrypt(to = temporary, key = key, progress = progress) {
                val chunk = nextChunk()
                hash.update(chunk)
                chunk
            }
            verify(temporary, key, hash.digest(), size)
            val now = Timestamp.now()
            return commit(
                temporary = temporary, key = key, size = size, name = cleaned, parentID = parentID,
                createdAt = metadata.createdAt ?: now, modifiedAt = modifiedAt ?: now, metadata = metadata, store = store,
            )
        } finally {
            temporary.delete()
        }
    }

    // Many at once

    /**
     * Chooses the names of `count` files about to be staged, and notes them in the index
     * (`VaultIndex.incoming`) in one write, before the first of them is stored. Whatever becomes
     * of the transfer, what it stored is on record: `commitStaged` drops the note in the write
     * that lists the files, and `discardStaged` once they are gone. What is still noted after that
     * goes the next time the vault is opened on this device (`settleIncoming`), or with the
     * vault when it is deleted. Until then it is the transfer's, and nothing in this process
     * takes it away (`isStaging`).
     */
    internal fun beginStaging(count: Int): List<StagedSlot> {
        val slots = List(count) { StagedSlot(blobID = BlobID.random(), thumbBlobID = BlobID.random()) }
        if (slots.isEmpty()) return emptyList()
        val blobs = slots.flatMap { it.blobs }
        holdStaging(blobs)
        try {
            save {
                val device = _environment.deviceID
                index = index.copy(incoming = (index.incoming ?: emptyList()) + blobs.map { VaultIndex.Incoming(it, device) })
            }
        } catch (e: Exception) {
            releaseStaging(blobs)
            throw e
        }
        return slots
    }

    /**
     * Encrypts what `nextChunk` hands over (as for `importStream`) into storage under the names
     * of `slot` (see `beginStaging`), without adding it to the index: `commitStaged` adds many
     * such files at once, or `discardStaged` takes them away.
     */
    internal fun stage(slot: StagedSlot, thumbnail: ByteArray?, nextChunk: () -> ByteArray): StagedFile {
        val store = withLock { _environment.store(_location) }
        val key = BlobCipher.randomKey()
        val temporary = store.temporaryURL()
        try {
            val hash = MessageDigest.getInstance("SHA-256")
            val size = BlobCipher.encrypt(to = temporary, key = key, progress = null) {
                val chunk = nextChunk()
                hash.update(chunk)
                chunk
            }
            verify(temporary, key, hash.digest(), size)
            store.commit(temporary, slot.blobID)
            var thumbBlobID: String? = null
            var thumbKey: ByteArray? = null
            if (thumbnail != null) {
                val thumbnailKey = BlobCipher.randomKey()
                // Written whole or not at all, like the file itself.
                if (succeeds { store.write(BlobCipher.encrypt(thumbnail, thumbnailKey), slot.thumbBlobID) }) {
                    thumbBlobID = slot.thumbBlobID
                    thumbKey = thumbnailKey
                }
            }
            return StagedFile(
                blobID = slot.blobID, key = key, size = size, thumbBlobID = thumbBlobID, thumbKey = thumbKey, store = store,
            )
        } finally {
            temporary.delete()
        }
    }

    /**
     * Adds staged files, and the folders they go in, in one write of the index: all of them are
     * there afterwards, or, if it throws, none (what was staged is then taken away). They go at
     * the top level of a vault that is empty, which takes `name` if it has none, and otherwise
     * into a new folder named `folderName`, so that nothing is mixed into what was there. Both
     * are decided as the index is written. Returns how many files were added. `reserved` is
     * what `beginStaging` gave: their note goes in the same write.
     */
    internal fun commitStaged(entries: List<StagedEntry>, reserved: List<StagedSlot>, name: String?, folderName: String): Int {
        val files = entries.mapNotNull { it.file }
        val noted = reserved.flatMap { it.blobs }.toHashSet()
        try {
            val total = save {
                for (file in files) settle(file.blobs, file.store)
                // The index that lists them needs no note of them. A name no file took holds nothing.
                var incoming = index.incoming?.filter { it.blob !in noted }
                if (incoming?.isEmpty() == true) incoming = null
                index = index.copy(incoming = incoming)
                val now = Timestamp.now()
                var top: String? = null
                val all = LinkedHashMap(index.entries)
                if (all.isEmpty()) {
                    val cleaned = cleanedName(name)
                    if (index.name == null && cleaned != null) index = index.copy(name = cleaned)
                } else {
                    val folder = VaultEntry(
                        id = BlobID.random(), parentID = null,
                        name = uniqueName(sanitized(folderName), null, null, all), isFolder = true, size = 0,
                        createdAt = now, modifiedAt = now, addedAt = now,
                    )
                    all[folder.id] = folder
                    top = folder.id
                }
                val made = HashMap<String, String>()
                var added = 0
                for (entry in entries) {
                    val parent = entry.parent?.let { made[it] } ?: top
                    val itemName = uniqueName(sanitized(entry.name), parent, null, all)
                    val file = entry.file
                    val item = if (file != null) {
                        added += 1
                        VaultEntry(
                            id = BlobID.random(), parentID = parent, name = itemName, isFolder = false, size = file.size,
                            createdAt = entry.createdAt, modifiedAt = entry.modifiedAt, addedAt = now,
                            blobID = file.blobID, key = file.key, thumbBlobID = file.thumbBlobID, thumbKey = file.thumbKey,
                            pixelWidth = entry.pixelWidth, pixelHeight = entry.pixelHeight, duration = entry.duration,
                        )
                    } else {
                        VaultEntry(
                            id = BlobID.random(), parentID = parent, name = itemName, isFolder = true, size = 0,
                            createdAt = now, modifiedAt = now, addedAt = now,
                        )
                    }
                    all[item.id] = item
                    made[entry.key] = item.id
                }
                index = index.copy(entries = all)
                added
            }
            releaseStaging(noted.toList())
            return total
        } catch (e: Exception) {
            discardStaged(files, reserved)
            throw e
        }
    }

    /**
     * Takes staged files away again, and the note of them (`beginStaging`) with them. What
     * can't be removed now stays noted, and goes once a later opening finds it can.
     */
    internal fun discardStaged(files: List<StagedFile>, reserved: List<StagedSlot>) {
        try {
            // Where they were stored, and where the vault is now, should it have moved since: each
            // store once, however many files went to it.
            val stores = ArrayList<BlobStore>()
            for (store in listOfNotNull(withLock { attempt { _environment.store(_location) } }) + files.map { it.store }) {
                if (stores.none { it === store }) stores.add(store)
            }
            val gone = reserved.flatMap { it.blobs }.filter { blob -> stores.all { it.remove(blob) } }.toHashSet()
            if (gone.isEmpty()) return
            attempt {
                save {
                    var incoming = index.incoming?.filter { it.blob !in gone }
                    if (incoming?.isEmpty() == true) incoming = null
                    index = index.copy(incoming = incoming)
                }
            }
        } finally {
            releaseStaging(reserved.flatMap { it.blobs })
        }
    }

    /** Encrypts in-memory data (a note, a camera capture) into the vault. */
    fun importData(data: ByteArray, name: String, parentID: String?, metadata: ImportMetadata = ImportMetadata()): VaultEntry {
        val cleaned = sanitized(name)
        val store = withLock { _environment.store(_location) }
        val key = BlobCipher.randomKey()
        val temporary = store.temporaryURL()
        try {
            temporary.writeBytes(BlobCipher.encrypt(data, key))
            verify(temporary, key, Hash.sha256(data), data.size.toLong())
            val now = Timestamp.now()
            return commit(
                temporary = temporary, key = key, size = data.size.toLong(), name = cleaned, parentID = parentID,
                createdAt = metadata.createdAt ?: now, modifiedAt = now, metadata = metadata, store = store,
            )
        } finally {
            temporary.delete()
        }
    }

    private fun commit(
        temporary: File, key: ByteArray, size: Long, name: String, parentID: String?,
        createdAt: Timestamp, modifiedAt: Timestamp, metadata: ImportMetadata, store: BlobStore,
    ): VaultEntry {
        val blobID = BlobID.random()
        store.commit(temporary, blobID)
        var thumbBlobID: String? = null
        var thumbKey: ByteArray? = null
        val thumbnail = metadata.thumbnail
        if (thumbnail != null) {
            val thumbnailKey = BlobCipher.randomKey()
            val id = BlobID.random()
            if (succeeds { store.write(BlobCipher.encrypt(thumbnail, thumbnailKey), id) }) {
                thumbBlobID = id
                thumbKey = thumbnailKey
            }
        }
        val blobs = listOfNotNull(blobID, thumbBlobID)
        val thumbnailID = thumbBlobID
        val thumbnailKey = thumbKey
        try {
            return save {
                requireFolder(parentID)
                settle(blobs, store)
                val entry = VaultEntry(
                    id = BlobID.random(), parentID = parentID,
                    name = uniqueName(name, parentID, null), isFolder = false, size = size,
                    createdAt = createdAt, modifiedAt = modifiedAt, addedAt = Timestamp.now(),
                    blobID = blobID, key = key, thumbBlobID = thumbnailID, thumbKey = thumbnailKey,
                    pixelWidth = metadata.pixelWidth, pixelHeight = metadata.pixelHeight, duration = metadata.duration,
                )
                index = index.withEntry(entry)
                metadata.inboxItem?.let { index = index.noteAdded(it) }
                entry
            }
        } catch (e: Exception) {
            discard(blobs, store)
            throw e
        }
    }

    /**
     * Whether the contents of the drop-box item `inboxItem` were added to this vault (see
     * `ImportMetadata.inboxItem`). Such an item is only to be taken out of the drop box.
     */
    fun hasAdded(inboxItem: String): Boolean = withLock { index.addedFromInbox?.get(inboxItem) != null }

    /**
     * Replaces a file with the contents of the file at `withFileAt` (used after editing a picture,
     * a video or a recording). The new copy is verified against the file before the old one is
     * destroyed. `editing` is as for `updateData`.
     */
    fun replaceContents(
        of: String, withFileAt: File, editing: String? = null,
        metadata: ImportMetadata = ImportMetadata(), newName: String? = null,
        progress: BlobCipher.Progress? = null,
    ): VaultEntry {
        val id = of
        val (_, store) = fileEntry(id)
        val key = BlobCipher.randomKey()
        val temporary = store.temporaryURL()
        try {
            val sourceHash = MessageDigest.getInstance("SHA-256")
            val size = FileInputStream(withFileAt).use { input ->
                BlobCipher.encrypt(to = temporary, key = key, progress = progress) {
                    val chunk = input.read(upToCount = BlobCipher.chunkSize)
                    sourceHash.update(chunk)
                    chunk
                }
            }
            verify(temporary, key, sourceHash.digest(), size)
            val blobID = BlobID.random()
            store.commit(temporary, blobID)

            var thumbBlobID: String? = null
            var thumbKey: ByteArray? = null
            val thumbnail = metadata.thumbnail
            if (thumbnail != null) {
                val thumbnailKey = BlobCipher.randomKey()
                val thumbnailID = BlobID.random()
                if (succeeds { store.write(BlobCipher.encrypt(thumbnail, thumbnailKey), thumbnailID) }) {
                    thumbBlobID = thumbnailID
                    thumbKey = thumbnailKey
                }
            }
            val blobs = listOfNotNull(blobID, thumbBlobID)
            val newThumbID = thumbBlobID
            val newThumbKey = thumbKey
            try {
                val (updated, replaced) = save {
                    var entry = index.entries[id] ?: throw VaultException.EntryNotFound()
                    settle(blobs, store)
                    if (newName != null) entry = entry.copy(name = uniqueName(sanitized(newName), entry.parentID, id))
                    val replaced = makeRoom(entry, editing)
                    entry = entry.copy(
                        blobID = blobID, key = key, thumbBlobID = newThumbID, thumbKey = newThumbKey, size = size,
                        modifiedAt = Timestamp.now(), pixelWidth = metadata.pixelWidth, pixelHeight = metadata.pixelHeight,
                        duration = metadata.duration,
                    )
                    index = index.withEntry(entry)
                    Pair(entry, replaced)
                }
                // Only now that the index no longer mentions them.
                discard(replaced, store)
                return updated
            } catch (e: Exception) {
                discard(blobs, store)
                throw e
            }
        } finally {
            temporary.delete()
        }
    }

    /**
     * Replaces a file's contents (used when a note is edited). The old blob is destroyed.
     * Swift's `updateData(_:for:editing:thumbnail:pixelWidth:pixelHeight:)`.
     *
     * `editing` says which contents were edited. If they have been replaced since, on another
     * device, what is there now stays as an item of its own: the edit was not made to that.
     */
    fun updateData(
        data: ByteArray, id: String, editing: String? = null,
        thumbnail: ByteArray? = null, pixelWidth: Int? = null, pixelHeight: Int? = null,
    ): VaultEntry {
        val (_, store) = fileEntry(id)
        val key = BlobCipher.randomKey()
        val blobID = BlobID.random()
        store.write(BlobCipher.encrypt(data, key), blobID)
        var thumbBlobID: String? = null
        var thumbKey: ByteArray? = null
        if (thumbnail != null) {
            val thumbnailKey = BlobCipher.randomKey()
            val thumbnailID = BlobID.random()
            if (succeeds { store.write(BlobCipher.encrypt(thumbnail, thumbnailKey), thumbnailID) }) {
                thumbBlobID = thumbnailID
                thumbKey = thumbnailKey
            }
        }
        val blobs = listOfNotNull(blobID, thumbBlobID)
        val newThumbID = thumbBlobID
        val newThumbKey = thumbKey
        try {
            val (updated, replaced) = save {
                var entry = index.entries[id] ?: throw VaultException.EntryNotFound()
                settle(blobs, store)
                val replaced = makeRoom(entry, editing)
                entry = entry.copy(
                    blobID = blobID, key = key, thumbBlobID = newThumbID, thumbKey = newThumbKey,
                    size = data.size.toLong(), modifiedAt = Timestamp.now(),
                    pixelWidth = pixelWidth ?: entry.pixelWidth, pixelHeight = pixelHeight ?: entry.pixelHeight,
                )
                index = index.withEntry(entry)
                Pair(entry, replaced)
            }
            // Only now that the index no longer mentions them.
            discard(replaced, store)
            return updated
        } catch (e: Exception) {
            discard(blobs, store)
            throw e
        }
    }

    /**
     * Called when the contents of `entry` are about to be replaced by an edit of `contentID`.
     * Returns the blobs to be destroyed: none when they are not the ones that were edited, which
     * get an entry of their own. Call inside a `save`.
     */
    private fun makeRoom(entry: VaultEntry, contentID: String?): List<String> {
        if (contentID == null || entry.blobID == contentID) {
            index = index.noteRemoved(listOfNotNull(entry.blobID))
            return entry.blobIDs
        }
        val other = entry.copy(id = BlobID.random(), name = uniqueName(entry.name, entry.parentID, null))
        index = index.withEntry(other)
        return emptyList()
    }

    // Organising

    fun rename(id: String, to: String): VaultEntry {
        val cleaned = sanitized(to)
        return save {
            val current = index.entries[id] ?: throw VaultException.EntryNotFound()
            val entry = current.copy(name = uniqueName(cleaned, current.parentID, id))
            index = index.withEntry(entry)
            entry
        }
    }

    fun move(ids: List<String>, to: String?) {
        val parentID = to
        save {
            requireFolder(parentID)
            val destinationPath = path(parentID).mapTo(HashSet()) { it.id }
            for (id in ids) {
                val entry = index.entries[id] ?: continue
                // A folder cannot be moved into itself or one of its descendants.
                if (entry.isFolder && id in destinationPath) throw VaultException.InvalidDestination()
                if (entry.parentID == parentID) continue
                index = index.withEntry(entry.copy(name = uniqueName(entry.name, parentID, id), parentID = parentID))
            }
        }
    }

    /** Permanently deletes entries (folders with everything inside them). There is no trash. */
    fun delete(ids: List<String>) {
        val (store, blobs) = save {
            val doomed = LinkedHashSet<String>()
            val queue = ids.toMutableList()
            while (queue.isNotEmpty()) {
                val id = queue.removeAt(queue.size - 1)
                if (index.entries[id] == null || !doomed.add(id)) continue
                queue.addAll(index.entries.values.filter { it.parentID == id }.map { it.id })
            }
            val blobs = doomed.flatMap { index.entries[it]?.blobIDs ?: emptyList() }
            val store = _environment.store(_location)
            index = index.noteRemoved(doomed.mapNotNull { index.entries[it] }.map { it.blobID ?: it.id })
            index = index.copy(entries = index.entries - doomed)
            Pair(store, blobs)
        }
        // The index, which held their keys, no longer lists them; what is left is unreadable.
        blobs.forEach { store.remove(it) }
    }

    // Whole-vault operations

    /**
     * Re-keys the vault to a new combination and re-encrypts every blob under fresh keys.
     *
     * Files are converted one at a time, so only one file's worth of extra space is needed and an
     * interruption leaves the vault fully usable under the old combination. If it throws, the
     * vault still belongs to the old combination.
     *
     * Not done while the cloud is on its way: what it holds under the new combination cannot be
     * seen, and would become part of this vault when the cloud arrives.
     */
    fun changeCombination(to: Combination, progress: ((Double) -> Unit)? = null) {
        if (!to.isComplete) throw VaultException.IncompleteCombination()
        // Held throughout: the store and the installation secret the vault has now are the ones
        // it has at the end.
        exclusively {
            val environment = withLock { _environment }
            if (environment.awaitsCloud) throw VaultException.CloudNotReady()
            // A combination that is taken is refused first of all: before what the old one
            // opens is made one vault, and, for a vault with nothing stored yet, before it is
            // settled what its combination leads to. Either can carry files from the device
            // into the cloud. The same is asked again further down, of what was stored since.
            val newCandidates = candidates(to, environment)
            requireFree(newCandidates, environment)
            asWhole { rekey(newCandidates, progress) }
        }
        progress?.invoke(1.0)
    }

    /**
     * Throws `combinationInUse` when the combination the vault is to get opens anything,
     * under any installation secret and in either store: a vault, an index that only leads to
     * one, or something that cannot be read to tell. Only what an earlier attempt of this
     * vault's left there is not counted. Nothing is changed by looking. Not to be called with
     * the lock held.
     */
    private fun requireFree(newCandidates: List<Candidate>, environment: VaultEnvironment) {
        val left = ArrayList<VaultIndex.Leftover.Stray>()
        for (place in withLock { places() }) {
            if (!place.store.exists(place.keys.locator)) continue
            val sealed = attempt { place.store.read(place.keys.locator) } ?: continue
            val listed = attempt { decode(sealed, place.keys) } ?: continue
            left += (listed.unretired ?: emptyList()).mapNotNull { it.stray }
        }
        for (candidate in newCandidates) {
            for (store in listOfNotNull(environment.local, environment.cloud)) {
                if (!isTaken(candidate.keys, store)) continue
                val stamp = attempt { store.read(candidate.keys.locator) }?.let { hash(it) }
                if (left.none { it.locator == candidate.keys.locator && stamp.sameBytes(it.stamp) }) throw VaultException.CombinationInUse()
            }
        }
    }

    private fun rekey(newCandidates: List<Candidate>, progress: ((Double) -> Unit)?) {
        if (withLock { _environment.awaitsCloud }) throw VaultException.CloudNotReady()
        withLock {
            requireEveryCandidate()
            requireNoIndexOfAnotherVault()
        }
        // Everything the old combination opens changes with it, so it is one vault first: a copy
        // in the other store, or under another installation secret, may have turned up since the
        // vault was opened. Left out, it would go on opening with the old combination.
        reunite()
        // What was found may have made the vault another one than it was a moment ago, so the
        // same is asked of that, before anything of it is replaced.
        withLock {
            requireEveryCandidate()
            requireNoIndexOfAnotherVault()
        }
        val (environment, secret) = withLock { Pair(_environment, installSecret) }
        val newKeys = newCandidates.firstOrNull { it.secret.contentEquals(secret) }?.keys ?: throw VaultException.CombinationNotChanged()
        requireNoConflicts()
        // What an earlier attempt left behind is removed first. What cannot be removed, but is
        // still verifiably that index, is replaced below.
        val ownLeftovers = withIndex {
            catchUp()
            // A copy that storage would not let go of still opens with the old combination.
            try {
                requireNoCopies(everywhere = true)
            } catch (e: VaultException.DeletionFailed) {
                throw VaultException.CombinationNotChanged()
            }
            // The key blob of the previous change goes first: this change's mark would replace
            // the one that records it, and nothing else leads to it.
            if (index.supersedes != null) dropMark()
            if (index.supersedes != null) throw VaultException.CombinationNotChanged()
            strays(newKeys)
        }
        val store = withLock { environment.store(_location) }

        // The new combination must not open an existing vault, under any installation secret
        // and in either store. Only what an earlier attempt of this vault's left is not counted:
        // that very index, in the vault's own store, for as long as it is what the note about
        // it says. The same locator in the other store is another vault's.
        fun checkFree(own: List<String>) {
            for (candidate in newCandidates) {
                for (other in listOfNotNull(environment.local, environment.cloud)) {
                    if (other === store && candidate.keys.locator in own) continue
                    if (isTaken(candidate.keys, other)) throw VaultException.CombinationInUse()
                }
            }
        }
        checkFree(ownLeftovers)

        val files = withLock { index.entries.values.filter { !it.isFolder } }
        val totalBytes = maxOf(1L, files.sumOf { it.size })
        var doneBytes = 0L

        for (file in files) {
            val oldBlob = file.blobID ?: continue
            val oldKey = file.key ?: continue
            // Deleted or replaced on another device in the meantime.
            if (withLock { index.entries[file.id]?.blobID } != oldBlob) continue
            store.ensureAvailable(oldBlob)
            val newKey = BlobCipher.randomKey()
            val newBlob = BlobID.random()
            val temporary = store.temporaryURL()
            try {
                val base = doneBytes
                BlobCipher.reencryptFile(store.url(oldBlob), oldKey, temporary, newKey) { processed ->
                    progress?.invoke((base + processed).toDouble() / totalBytes.toDouble())
                }
                store.commit(temporary, newBlob)

                var newThumbBlob: String? = null
                var newThumbKey: ByteArray? = null
                val thumbBlob = file.thumbBlobID
                val thumbKey = file.thumbKey
                if (thumbBlob != null && thumbKey != null) {
                    val plain = attempt { BlobCipher.decrypt(store.read(thumbBlob), thumbKey) }
                    if (plain != null) {
                        val key = BlobCipher.randomKey()
                        val id = BlobID.random()
                        if (succeeds { store.write(BlobCipher.encrypt(plain, key), id) }) {
                            newThumbBlob = id
                            newThumbKey = key
                        }
                    }
                }

                val newBlobs = listOfNotNull(newBlob, newThumbBlob)
                val thumbnailID = newThumbBlob
                val thumbnailKey = newThumbKey
                try {
                    val replaced = save {
                        val entry = index.entries[file.id]
                        if (entry == null || entry.blobID != oldBlob) return@save false
                        index = index.noteRemoved(listOf(oldBlob)).withEntry(
                            entry.copy(blobID = newBlob, key = newKey, thumbBlobID = thumbnailID, thumbKey = thumbnailKey),
                        )
                        true
                    }
                    (if (replaced) file.blobIDs else newBlobs).forEach { store.remove(it) }
                } catch (e: Exception) {
                    discard(newBlobs, store)
                    throw e
                }
            } finally {
                temporary.delete()
            }
            doneBytes += file.size
            progress?.invoke(doneBytes.toDouble() / totalBytes.toDouble())
        }

        requireNoConflicts()
        // From here to the end nothing else in this process folds an index into another: a
        // merge that took the old index now would take the new one's files with it.
        withIndex {
            inTurn {
                catchUp()
                requireNoIndexOfAnotherVault()
                try {
                    requireNoCopies(everywhere = true)
                } catch (e: VaultException.DeletionFailed) {
                    throw VaultException.CombinationNotChanged()
                }
                checkFree(strays(newKeys))
                val oldKeys = keys
                val leftovers = index.unretired
                if (!_isPersisted || index.isBlank) {
                    // Nothing worth storing: only the keys change, and no index stays behind. What
                    // is there goes only while it is what was read just now: a vault stored there
                    // since, by another device, is not this one.
                    if (_isPersisted) {
                        val known = lastStored
                        if (known != null) {
                            if (retire(oldKeys, store, known) == Retirement.CHANGED) throw VaultException.ChangedElsewhere()
                        } else {
                            retire(oldKeys, store)
                        }
                    }
                    keys = newKeys
                    candidates = newCandidates
                    _isPersisted = false
                    lastStored = null
                    return@inTurn
                }
                // An index an earlier attempt left under this very combination, and its key blob,
                // are replaced now. What is in another store is not written to, so its note stays.
                val link = link(newKeys)
                val others = (leftovers ?: emptyList()).filter { it.linkLocator != link.locator || !isInCurrentStore(it) }

                // The new index is prepared first, so that the vault can note exactly what it is
                // about to write (where, and the hash of those bytes) before any of it exists. The
                // new index names the one it is made from. The key that opens the old index is not
                // written into the new one: it goes into a small blob of its own, found through the
                // new combination and destroyed as soon as the change is settled either way.
                val linkHolds = hash(oldKeys.indexKey)
                val device = if (_location == StorageLocation.LOCAL) _environment.deviceID else null
                val successor = index.copy(
                    unretired = if (others.isEmpty()) null else others,
                    supersedes = VaultIndex.Earlier(locator = oldKeys.locator, linkAt = _location, linkDevice = device, linkHolds = linkHolds),
                    // Nothing older was ever stored under the new combination.
                    removed = null,
                )
                val sealed = BlobCipher.encrypt(successor.encoded(), newKeys.indexKey)
                val note = VaultIndex.Leftover(
                    stray = VaultIndex.Leftover.Stray(locator = newKeys.locator, indexKey = newKeys.indexKey, stamp = hash(sealed)),
                    location = _location, device = device,
                    linkLocator = link.locator, linkKey = link.key, linkHolds = linkHolds,
                )
                // The note as it is kept once that index is not there: with what it takes to
                // destroy the key blob, and no key to an index.
                val keyOnly = note.copy(stray = null)
                index = index.copy(unretired = others + note)
                // Neither the key blob nor the new index is written over anything but what an
                // earlier attempt of this vault's left there, or a placeholder.
                val earlier = (leftovers ?: emptyList()).firstOrNull {
                    it.stray?.locator == newKeys.locator && isInCurrentStore(it) && state(it) == LeftoverState.STRAY
                }?.stray
                val vouched = (leftovers ?: emptyList()).filter { it.linkLocator == link.locator && isInCurrentStore(it) }.map { it.linkHolds } + listOf(linkHolds)
                var linkWritten = false
                try {
                    persist()
                    val sealedKey = BlobCipher.encrypt(oldKeys.indexKey, link.key)
                    when (val state = linkState(link, store)) {
                        LinkState.Absent -> if (!store.create(sealedKey, link.locator)) throw VaultException.CombinationInUse()
                        is LinkState.Key -> {
                            val held = hash(state.key)
                            if (vouched.none { it.contentEquals(held) }) throw VaultException.CombinationInUse()
                            store.write(sealedKey, link.locator)
                        }
                        LinkState.Retired, LinkState.Damaged -> store.write(sealedKey, link.locator)
                    }
                    linkWritten = true
                    try {
                        val known = earlier?.stamp ?: placeholder(newKeys, store)
                        Vault.create(sealed, newKeys.locator, store, known)
                    } catch (e: VaultException.ChangedElsewhere) {
                        throw VaultException.CombinationInUse()
                    }
                } catch (e: Exception) {
                    // The new index was not written. An index an earlier attempt left there is still
                    // what it was, then, and keeps its note and the key blob that leads back from it.
                    // Otherwise the note stays for as long as the blob may hold the key.
                    index = if (earlier != null && !store.isAbsent(newKeys.locator)) {
                        index.copy(unretired = leftovers)
                    } else if (!linkWritten || destroyLink(link, store)) {
                        index.copy(unretired = leftovers)
                    } else {
                        index.copy(unretired = unique((leftovers ?: emptyList()) + keyOnly))
                    }
                    attempt { persist() }
                    throw e
                }
                val oldStored = lastStored
                keys = newKeys
                lastStored = hash(sealed)
                index = index.copy(unretired = successor.unretired)
                // The old combination must stop opening a list of these files. Its note goes with
                // it, and the new index no longer needs to say where it came from. The old index
                // goes only while it is still the one the new index was made from.
                val oldGone = if (oldStored != null) retire(oldKeys, store, oldStored) == Retirement.GONE else retire(oldKeys, store)
                if (oldGone) {
                    candidates = newCandidates
                    index = index.copy(removed = null)
                    // The change is done. The mark on the new index is dropped only once the key
                    // kept for it has been destroyed; otherwise it stays, and with it the reason to
                    // try again at every save and at the next opening.
                    if (destroyLink(link, store)) {
                        attempt { persist() }
                    } else {
                        index = index.copy(supersedes = successor.supersedes)
                    }
                    return@inTurn
                }
                // It still does, so the change is taken back rather than leaving two combinations
                // that open the same files: the old index is current (every step above was saved
                // to it), and the one just written for the new combination is withdrawn.
                keys = oldKeys
                lastStored = oldStored
                // Withdrawn only while it is what was just written. Anything else there is not it.
                if (retire(newKeys, store, hash(sealed)) != Retirement.STUCK) {
                    // The stray index is gone. The blob with the key to this index goes too; while
                    // it cannot be, the note stays, and the attempt is repeated at every save.
                    index = index.copy(
                        unretired = if (destroyLink(link, store)) leftovers else unique((leftovers ?: emptyList()) + keyOnly),
                    )
                    attempt { persist() }
                    throw VaultException.CombinationNotChanged()
                }
                // Storage lets go of neither, so for now each combination opens an index. The note
                // stays: the stray one is removed after any later change, when the vault is next
                // opened, or when the change is tried again.
                index = index.copy(unretired = others + note)
                throw VaultException.BothCombinationsOpen()
            }
        }
    }

    /** Whether a note is about the store the vault is in now. Call with the lock held. */
    private fun isInCurrentStore(leftover: VaultIndex.Leftover): Boolean =
        leftover.location == _location && (_location == StorageLocation.CLOUD || leftover.device == _environment.deviceID)

    /**
     * What a note points at now. A locator can come to hold another vault, made later under that
     * combination, so the stored bytes are compared with the hash taken when the note was written.
     */
    private fun state(leftover: VaultIndex.Leftover): LeftoverState {
        // Only a key blob is left: there is no index to remove.
        val stray = leftover.stray ?: return LeftoverState.SETTLED
        // Another device's own store cannot be looked into from here.
        if (leftover.location == StorageLocation.LOCAL && leftover.device != _environment.deviceID) return LeftoverState.UNREACHABLE
        val store = attempt { _environment.store(leftover.location) } ?: return LeftoverState.UNREACHABLE
        if (store.isAbsent(stray.locator)) return LeftoverState.SETTLED
        val sealed = attempt { store.read(stray.locator) } ?: return LeftoverState.UNKNOWN
        return if (hash(sealed).contentEquals(stray.stamp)) LeftoverState.STRAY else LeftoverState.SETTLED
    }

    /**
     * For a vault whose change of combination completed while the key kept for it could not be
     * destroyed: tries again, and drops the mark from the index once it is gone. Call with the
     * lock held.
     */
    private fun dropMark() {
        val mark = index.supersedes ?: return
        if (settleLink(keys, mark, _environment) != LinkCleanup.DONE) return
        index = index.copy(supersedes = null)
        attempt { persist() }
    }

    /**
     * Destroys the key blob a note refers to, if it still holds this vault's key. Nothing is left
     * to do when it is gone, retired, or holds someone else's key. Call with the lock held.
     */
    private fun retireLink(leftover: VaultIndex.Leftover): LinkCleanup {
        if (leftover.location == StorageLocation.LOCAL && leftover.device != _environment.deviceID) return LinkCleanup.LATER
        val store = attempt { _environment.store(leftover.location) } ?: return LinkCleanup.LATER
        val link = Link(leftover.linkLocator, leftover.linkKey)
        val state = try {
            linkState(link, store)
        } catch (e: Exception) {
            // It is there and could not be read: it may still hold this vault's key.
            return LinkCleanup.HELD
        }
        return when (state) {
            LinkState.Absent, LinkState.Retired -> LinkCleanup.DONE
            is LinkState.Key -> when {
                !hash(state.key).contentEquals(leftover.linkHolds) -> LinkCleanup.DONE
                destroyLink(link, store) -> LinkCleanup.DONE
                else -> LinkCleanup.HELD
            }
            LinkState.Damaged -> LinkCleanup.LATER
        }
    }

    /**
     * Removes the indexes noted in `unretired` from storage, and forgets notes that no longer
     * point at one. Returns false while a store that can be reached may still hold one. Call
     * with the lock held.
     */
    private fun retireLeftovers(): Boolean {
        val leftovers = index.unretired
        if (leftovers.isNullOrEmpty()) return true
        val (remaining, allGone) = retire(leftovers)
        if (remaining != leftovers) {
            index = index.copy(unretired = if (remaining.isEmpty()) null else remaining)
            // If this cannot be saved the note outlives the index it was about, and is dropped
            // the next time, when it is found to point at nothing or at something else.
            if (_isPersisted) attempt { persist() }
        }
        return allGone
    }

    /**
     * Removes the indexes that `leftovers` note, and the key blobs kept for them. Returns the
     * notes that are still needed, and false while a store that can be reached may still hold
     * one of those indexes or keys. Call with the lock held.
     */
    private fun retire(leftovers: List<VaultIndex.Leftover>): Pair<List<VaultIndex.Leftover>, Boolean> {
        val remaining = ArrayList<VaultIndex.Leftover>()
        var allGone = true

        // Keeps a note while its key blob is not done with; one that may still hold the key also
        // holds up deletion. The index is gone by now, so the note keeps no key to it: that key
        // would open whatever vault is made under the combination next.
        fun settleLink(note: VaultIndex.Leftover) {
            val leftover = note.copy(stray = null)
            when (retireLink(leftover)) {
                LinkCleanup.DONE -> {}
                LinkCleanup.HELD -> {
                    remaining.add(leftover)
                    allGone = false
                }
                LinkCleanup.LATER -> remaining.add(leftover)
            }
        }

        for (leftover in leftovers) {
            when (state(leftover)) {
                // The index is gone; a key blob that went with it may not have. The note stays
                // until it has.
                LeftoverState.SETTLED -> settleLink(leftover)
                LeftoverState.UNREACHABLE -> remaining.add(leftover)
                LeftoverState.UNKNOWN -> {
                    remaining.add(leftover)
                    allGone = false
                }
                LeftoverState.STRAY -> {
                    // Removed only while it is still that index: a vault can be made under the
                    // combination at any moment, and is then not this vault's to touch.
                    val stray = leftover.stray
                    val store = attempt { _environment.store(leftover.location) }
                    if (stray != null && store != null &&
                        Vault.retire(VaultKeys(locator = stray.locator, indexKey = stray.indexKey), store, stray.stamp) != Retirement.STUCK
                    ) {
                        settleLink(leftover)
                        continue
                    }
                    remaining.add(leftover)
                    allGone = false
                }
            }
        }
        return Pair(unique(remaining), allGone)
    }

    /**
     * An index that a change of combination left behind lists the vault's files as well, and
     * goes on opening for as long as storage will not let it go. Before those files are
     * replaced, every such index in the vault's store has to be gone, except one under `keys`,
     * the combination the vault is about to get: that one is replaced with the files. Returns
     * the locators of those that are still verifiably what was left; throws
     * `bothCombinationsOpen` while there is one under another combination. Call with the lock
     * held.
     */
    private fun strays(besides: VaultKeys): List<String> {
        retireLeftovers()
        val left = (index.unretired ?: emptyList()).filter { isInCurrentStore(it) && it.stray != null && state(it) != LeftoverState.SETTLED }
        if (!left.all { it.stray?.locator == besides.locator }) throw VaultException.BothCombinationsOpen()
        return left.filter { state(it) == LeftoverState.STRAY }.mapNotNull { it.stray?.locator }
    }

    /**
     * Versions of an index that other devices stored at the same time go with it, or hold up
     * what is done to the whole vault. Throws while one of them cannot be read (it may have to
     * be downloaded), or is from a later version of the app: next to any index the vault's
     * combination opens, in either store, and next to the index one of those only leads to.
     * For a vault with nothing stored yet, which is about to become what those indexes are,
     * the same goes for the indexes themselves. Nothing is changed by looking. Not to be called
     * with the lock held.
     */
    private fun requireReadableVersions() {
        class Reach(val environment: VaultEnvironment, val persisted: Boolean, val keys: List<VaultKeys>)
        val reach = withLock { Reach(_environment, _isPersisted, places().map { it.keys }) }
        val environment = reach.environment
        val seen = HashSet<String>()
        val all = reach.keys.filter { seen.add(it.locator) }.toMutableList()
        if (!reach.persisted) {
            // A vault with nothing stored yet becomes whatever its combination leads to.
            for (keys in all.toList()) {
                val original = unfinishedChange(keys, environment) ?: continue
                if (seen.add(original.locator)) all.add(original)
            }
        }
        for (keys in all) {
            for (store in listOfNotNull(environment.local, environment.cloud)) {
                if (!reach.persisted && store.exists(keys.locator)) decode(store.read(keys.locator), keys)
                for (version in store.conflicts(keys.locator)) {
                    val sealed = attempt { version.read() } ?: throw StoreException.DownloadTimedOut()
                    inspect(sealed, keys)
                }
            }
        }
    }

    /**
     * Something a vault's combination opens can be an index that only leads to another vault:
     * left by a change that was to give that vault this combination, and did not complete. It
     * lists the other vault's files, which are not this one's to move, replace or delete, so
     * it is never treated as a copy of this vault. Throws `changedElsewhere` while one is in
     * reach, or while one cannot be told from a copy. Call with the lock held.
     */
    private fun requireNoIndexOfAnotherVault() {
        val store = _environment.store(_location)
        for (place in places()) {
            if (place.store === store && place.keys.locator == keys.locator) continue
            if (!place.store.exists(place.keys.locator)) continue
            if (!succeeds { place.store.ensureAvailable(place.keys.locator, timeout = 5.0) }) continue
            val sealed = attempt { place.store.read(place.keys.locator) } ?: continue
            val listed = attempt { decode(sealed, place.keys) } ?: continue
            if (listed.supersedes == null) continue
            val original = try {
                unfinishedChange(place.keys, _environment)
            } catch (e: Exception) {
                throw VaultException.ChangedElsewhere()
            }
            if (original != null) throw VaultException.ChangedElsewhere()
        }
    }

    /**
     * A vault that was reached through an index that only led to it knows its own keys, and not
     * what its combination opens under the other installation secrets: a copy there would be
     * left out of whatever is done to the whole vault. Throws `changedElsewhere` then: the
     * vault is to be opened again, with its own combination. Call with the lock held.
     */
    private fun requireEveryCandidate() {
        if (candidates.size < _environment.installSecrets.size) throw VaultException.ChangedElsewhere()
    }

    /**
     * Copies of the vault made under another installation secret are folded into it when it is
     * opened, and their indexes removed. One that storage would not let go of then still lists
     * the vault's blobs, and another may have been made since. Before those blobs are moved
     * away, every such index in the vault's store has to be gone.
     *
     * Folds in what there is and removes it. Throws `deletionFailed` while one stays. Versions
     * of a copy may have to be downloaded: not to be called with the lock held.
     */
    private fun absorbCopies() {
        val (store, others) = withLock {
            Pair(_environment.store(_location), candidates.filter { !it.secret.contentEquals(installSecret) })
        }
        for (other in others) {
            if (store.isAbsent(other.keys.locator)) continue
            // While one of its versions cannot be read, the copy cannot be taken away.
            val versions = conflicts(other.keys, store)
            if (versions.size != store.conflicts(other.keys.locator).size) throw StoreException.DownloadTimedOut()
            withIndex {
                catchUp()
                if (liveIndex(other.keys, store) == null) return@withIndex
                // Stored by the merge itself.
                val merged = merge(store, other.keys, store, keys, _environment.deviceID, versions)
                index = merged.index
                lastStored = merged.stamp
                _isPersisted = true
                // The versions are in the vault now, and need not keep their index from going.
                versions.forEach { it.version.settle() }
                if (liveIndex(other.keys, store) != null) throw VaultException.DeletionFailed()
            }
        }
    }

    /**
     * Throws `deletionFailed` while another index that the vault's combination opens is still
     * there: one under another installation secret in the vault's store or, with `everywhere`,
     * any in either store. One that cannot be looked at counts as there. Call with the lock held.
     */
    private fun requireNoCopies(everywhere: Boolean = false) {
        val store = _environment.store(_location)
        for (place in places()) {
            if (place.store === store && place.keys.locator == keys.locator) continue
            if (!(everywhere || place.store === store) || place.store.isAbsent(place.keys.locator)) continue
            if (!place.store.exists(place.keys.locator)) throw VaultException.DeletionFailed()
            place.store.ensureAvailable(place.keys.locator, timeout = 5.0)
            if (liveIndex(place.keys, place.store) != null) throw VaultException.DeletionFailed()
        }
    }

    /**
     * An index that a change of combination left behind lists the vault's blobs as well. Throws
     * `deletionFailed` while one is in the vault's store and cannot be removed. Call with the
     * lock held.
     */
    private fun requireNoStrays() {
        retireLeftovers()
        val stuck = (index.unretired ?: emptyList()).any { isInCurrentStore(it) && it.stray != null && state(it) != LeftoverState.SETTLED }
        if (stuck) throw VaultException.DeletionFailed()
    }

    /**
     * Moves the whole vault between this device and the cloud. Data is copied and checked before
     * the originals are removed.
     *
     * A move to the cloud that cannot take the device's index away fails with the vault still on
     * the device, and leaves what it stored in the cloud (see `hasCopyInCloud`).
     */
    fun relocate(to: StorageLocation, progress: ((Double) -> Unit)? = null) {
        asWhole { move(to, progress) }
    }

    /**
     * True for a vault kept on this device while its combination opens something in the cloud as
     * well: the copy that a move to the cloud stored there and could not finish with, or a vault
     * another device made under the combination. The next time the combination is opened with
     * both in view, the two become one vault, kept in the cloud.
     *
     * Reads what is stored in the cloud, which can wait for a download: not for the main thread.
     */
    val hasCopyInCloud: Boolean
        get() {
            val (cloud, reach) = withLock {
                Pair(
                    if (_location == StorageLocation.LOCAL && _isPersisted) _environment.cloud else null,
                    places().filter { it.location == StorageLocation.CLOUD }.map { it.keys },
                )
            }
            if (cloud == null) return false
            return reach.any { isTaken(it, cloud) }
        }

    private fun move(destination: StorageLocation, progress: ((Double) -> Unit)?) {
        // Where the vault is comes first: one with nothing stored yet may have turned out to be
        // a vault that is kept elsewhere.
        withIndex { catchUp() }
        requireNoConflicts()
        val source = withLock { _environment.store(_location) }
        val target = environment.store(destination)
        if (!withLock { _location != destination }) return
        if (!isPersisted) {
            withLock { _location = destination }
            return
        }
        // Nothing is moved that may be another vault's, or while part of this one is out of sight.
        withLock {
            requireEveryCandidate()
            requireNoIndexOfAnotherVault()
        }
        // No other index may go on listing what is about to leave this store.
        absorbCopies()
        withLock {
            requireNoCopies()
            requireNoStrays()
        }

        // A copy of the vault can already be at the destination, left by an earlier move that
        // could take neither index away, and it may have been used since. It is never written
        // over. The two are folded together first, by the rules of a merge, so that nothing
        // either of them holds is lost.
        val arrived = withIndex {
            if (liveIndex(keys, target) == null) return@withIndex false
            if (destination == StorageLocation.CLOUD) {
                val merged = merge(source, keys, target, keys, _environment.deviceID)
                // A move is done when the vault no longer opens where it was. If the device's
                // index could not be taken away, the vault stays on the device and the move is
                // reported as failed; the cloud now holds everything too, and knows which device
                // index it took in.
                if (liveIndex(keys, source) != null) throw VaultException.DeletionFailed()
                index = merged.index
                lastStored = merged.stamp
                _location = StorageLocation.CLOUD
                return@withIndex true
            }
            // The vault is in the cloud and the copy on the device: the copy is folded into the
            // vault, which then moves as usual. The copy has to be gone before that.
            val merged = merge(target, keys, source, keys, _environment.deviceID)
            index = merged.index
            lastStored = merged.stamp
            if (liveIndex(keys, target) != null) throw VaultException.DeletionFailed()
            false
        }
        if (arrived) {
            progress?.invoke(1.0)
            return
        }

        // Everything of the vault that this move has put at the destination.
        val copied = HashSet<String>()
        // Copies an index at the destination still lists, should that index outlast a failed move.
        var listed: MutableSet<String> = HashSet()
        fun bring(blob: String) {
            copied.add(blob)
            target.copy(blob, source)
        }
        try {
            // The bulk is copied without holding the vault up.
            val blobs = withLock { index.entries.values.flatMap { it.blobIDs } }
            for ((offset, blob) in blobs.withIndex()) {
                try {
                    bring(blob)
                } catch (e: Exception) {
                    // Deleted or replaced in the meantime: there is nothing to move.
                    if (!withLock { index.entries.values.any { it.blobIDs.contains(blob) } }) continue
                    throw e
                }
                progress?.invoke((offset + 1).toDouble() / (blobs.size + 1).toDouble())
            }
            requireNoConflicts()
            withIndex {
                inTurn {
                    // Another device may have changed the vault meanwhile, or made one at the
                    // destination under the same combination, which is not written over.
                    catchUp()
                    requireNoIndexOfAnotherVault()
                    if (liveIndex(keys, target) != null) throw VaultException.ChangedElsewhere()
                    // A placeholder that could not be removed stands for no vault, and is written over.
                    val blank = placeholder(keys, target)
                    requireNoCopies()
                    requireNoStrays()
                    // Whatever was added or replaced while that ran follows now, with changes held
                    // off, so the index published at the destination lists nothing that is not
                    // there. So does what another move of the same vault, which did not get this
                    // far, took away again on its way out.
                    val current = index.entries.values.flatMapTo(HashSet()) { it.blobIDs }
                    for (blob in current) {
                        if (blob !in copied || !target.exists(blob)) bring(blob)
                    }
                    val origin = _location
                    val stored = lastStored
                    // What a merge brought in where the vault was (see `VaultIndex.incoming`) is
                    // about that store, and does not travel in the index: it goes with what is left
                    // behind there. Except what a transfer that is under way here is storing: that
                    // follows the vault when the transfer is done (see `settle`), and so does its note.
                    val incoming = index.incoming
                    val staging = (incoming ?: emptyList()).filter { isStaging(it.blob) }
                    index = index.copy(incoming = if (staging.isEmpty()) null else staging)
                    _location = destination
                    try {
                        // Made there, not written over a vault that arrived this very moment.
                        persist(creating = true, over = blank)
                    } catch (e: Exception) {
                        _location = origin
                        lastStored = stored
                        index = index.copy(incoming = incoming)
                        throw e
                    }
                    val published = lastStored
                    // The index goes from where the vault was only while it is still the one that
                    // was just stored at the destination: stored again since, it holds something
                    // the new one does not.
                    val isGone = if (stored != null) source.remove(keys.locator, stored) else source.remove(keys.locator)
                    if (!(isGone || source.isAbsent(keys.locator))) {
                        // The vault stays where it was, and the move is reported as failed.
                        val isSame = stored == null || attempt { source.read(keys.locator) }?.let { hash(it) }.sameBytes(stored)
                        _location = origin
                        lastStored = stored
                        index = index.copy(incoming = incoming)
                        // A copy on the device is taken away again, while it is still the index
                        // that was just stored there. If it will not go, its blobs stay with it.
                        //
                        // A copy in the cloud stays: another device may have opened it and saved
                        // to it by now. It is whole, with all it lists, and the two copies become
                        // one vault the next time the combination is opened, as any two do.
                        if (destination == StorageLocation.LOCAL && published != null &&
                            retire(keys, target, published) == Retirement.STUCK
                        ) {
                            listed = current
                        }
                        throw if (isSame) VaultException.DeletionFailed() else VaultException.ChangedElsewhere()
                    }
                    // What was deleted or replaced meanwhile is no part of the vault any more.
                    (copied - current).forEach { target.remove(it) }
                    incoming?.filter { !isStaging(it.blob) }?.forEach { source.remove(it.blob) }
                }
            }
        } catch (e: Exception) {
            // What an index at the destination lists stays there: this move's own, where it could
            // not be withdrawn, or one that another handle put there by moving the same vault or
            // by folding it into one that was there. While that index cannot be read, nothing is
            // taken from under it. None is stored between the look and the removal.
            val locator = withLock { keys }
            inTurn {
                if (!target.isAbsent(locator.locator)) {
                    // Nor from under a version of it that is still to be folded in.
                    val published = attempt { storedIndex(locator, target) }
                    val kept = published?.let { blobsKept(it, locator, target) }
                    if (kept != null) listed.addAll(kept) else listed = HashSet(copied)
                }
                (copied - listed).forEach { target.remove(it) }
            }
            throw e
        }
        copied.forEach { source.remove(it) }
        progress?.invoke(1.0)
    }

    /**
     * Permanently deletes this vault and everything in it: every index its combination opens,
     * under any installation secret and in either store, and all that they list.
     *
     * Everything that would go is read first. While any of it was written by a later version of
     * the app, or cannot be read to tell, nothing is deleted. What is damaged past reading does
     * not hold deletion up.
     *
     * Not done while the cloud is on its way (`awaitsCloud`): a copy kept there can't be reached
     * yet and would outlive the deletion.
     */
    fun destroy() {
        exclusively {
            if (withLock { _environment.awaitsCloud }) throw VaultException.CloudNotReady()
            // Everything is looked at, and then removed only while it is still what was looked
            // at. When an index was stored again in between, by another handle or another device,
            // all that is left is looked at once more.
            val carried = Carried()
            for (round in 0 until 3) {
                if (asWhole { erase(carried) }) return@exclusively
            }
            throw VaultException.ChangedElsewhere()
        }
    }

    /**
     * One pass of a deletion. Returns false when something that was looked at had changed by
     * the time it was to go: what is left is still there, and whole.
     */
    private fun erase(carried: Carried): Boolean {
        // What other devices stored at the same time is folded in where that works, so
        // that what they added goes too.
        foldConflicts()
        // Versions that are still there go when their index does. They may have to be
        // downloaded, so they are read before the vault is held.
        val scanned = withLock { places() }
        val versions = HashMap<String, MutableList<Remnant>>()
        for (place in scanned) {
            for (version in place.store.conflicts(place.keys.locator)) {
                val sealed = attempt { version.read() } ?: throw StoreException.DownloadTimedOut()
                versions.getOrPut(name(place)) { ArrayList() }.add(Remnant(inspect(sealed, place.keys), version.settle))
            }
        }
        // Deleted only if those are still the places the vault is in: what the combination
        // leads to can have changed while they were read. Nothing else in this process folds one
        // of them into another meanwhile.
        return withIndex {
            inTurn { eraseAll(versions, scanned.map { name(it) }, carried) }
        }
    }

    /** Every such place. Call with the lock held. */
    private fun places(): List<Place> {
        val seen = HashSet<String>()
        val all = (listOf(installSecret to keys) + candidates.map { it.secret to it.keys }).filter { seen.add(it.second.locator) }
        val stores = listOf(_environment.local to StorageLocation.LOCAL, _environment.cloud to StorageLocation.CLOUD)
        return all.flatMap { (secret, keys) ->
            stores.mapNotNull { (store, location) -> store?.let { Place(secret, keys, it, location) } }
        }
    }

    /**
     * `versions` are the versions of each index that could not be folded into it, by the name
     * of the place the index is in, read for the places in `scanned`. Returns false when those
     * are not the places the vault is in any more, or an index was stored again after it was
     * read here: nothing is deleted that such an index lists.
     *
     * Once part of the vault is gone, a pass deletes only what was there to be seen at that
     * point (see `Carried`): the vault that the user chose to delete, and never one that has
     * turned up under its combination since. It throws `changedElsewhere` for anything else.
     */
    private fun eraseAll(versions: Map<String, List<Remnant>>, scanned: List<String>, carried: Carried): Boolean {
        // What other devices added goes with it. What is stored has to be this vault, within reach
        // and readable: it is not deleted by an app too old to tell what it is. Only an index
        // that is damaged need not be read.
        var damaged = false
        try {
            catchUp()
        } catch (e: VaultException.CorruptedIndex) {
            damaged = true
        } catch (e: StoreException) {
            // The device's own store cannot be looked into: what is in it is still there.
            if (_location == StorageLocation.LOCAL) throw VaultException.DeletionFailed()
            throw e
        }
        if (places().map { name(it) } != scanned) return false
        // Nothing is deleted that may be another vault's, or while part of this one is out of sight.
        requireEveryCandidate()
        requireNoIndexOfAnotherVault()
        val store = _environment.store(_location)
        val own = Place(installSecret, keys, store, _location)
        // Every other index the combination opens would open again as this vault, and may hold
        // files of its own. They are only looked at here. A store that cannot be looked into
        // might hold one.
        val copies = ArrayList<Doomed>()
        for (place in places()) {
            if (place.store === store && place.keys.locator == keys.locator) continue
            val locator = place.keys.locator
            if (place.store.isAbsent(locator)) continue
            if (!place.store.exists(locator)) throw VaultException.DeletionFailed()
            place.store.ensureAvailable(locator, timeout = 5.0)
            val sealed = place.store.read(locator)
            val listed = inspect(sealed, place.keys)
            val chosen = carried.copies
            if (chosen != null) {
                // Not there when the vault's own index went, or not what was there then.
                val known = chosen[name(place)] ?: throw VaultException.ChangedElsewhere()
                if (listed != null && (listOf(listed.identity) + listed.formerIdentities).none { it in known }) {
                    throw VaultException.ChangedElsewhere()
                }
            }
            copies.add(Doomed(place, listed, hash(sealed), versions[name(place)] ?: emptyList()))
        }
        val remnants = Doomed(own, null, null, versions[name(own)] ?: emptyList())
        // Indexes left under another combination only repeat the one that notes them, so removing
        // them loses nothing. They go first, with the key blobs kept for them: if one stays,
        // nothing of the vault has changed.
        if (!retireLeftovers()) throw VaultException.DeletionFailed()
        // The same goes for the key blob of a change of combination that completed while the
        // blob could not be destroyed: the mark on the index is the only record of it.
        val mark = index.supersedes
        if (mark != null && settleLink(keys, mark, _environment) == LinkCleanup.HELD) throw VaultException.DeletionFailed()
        // A copy has notes and a mark of its own, and so has a version of an index. Removed
        // without them, what they are about would stay behind, and go on opening.
        for (other in listOf(remnants) + copies) {
            if (!retire(unique(other.all.flatMap { it.unretired ?: emptyList() })).second) throw VaultException.DeletionFailed()
            for (otherMark in other.all.mapNotNull { it.supersedes }) {
                if (settleLink(other.place.keys, otherMark, _environment) == LinkCleanup.HELD) throw VaultException.DeletionFailed()
            }
        }
        // The index holds the names and every file's key, so once it is gone nothing of the
        // vault can be read. It is the first thing removed: if it cannot be, nothing has changed.
        // It goes while it is still the one that was read above.
        if (_isPersisted) {
            val known = if (damaged) null else lastStored
            val isGone = if (known != null) store.remove(keys.locator, known) else store.remove(keys.locator)
            if (!isGone && !store.isAbsent(keys.locator)) {
                if (known != null && !attempt { store.read(keys.locator) }?.let { hash(it) }.sameBytes(known)) return false
                throw VaultException.DeletionFailed()
            }
        }
        remnants.versions.forEach { it.settle() }
        // Blobs go last, once no index is left that lists them: also those of indexes that
        // went in an earlier pass.
        val held = index.entries.values.flatMap { it.blobIDs } + (index.incoming ?: emptyList()).map { it.blob }
        val doomed = ArrayList(carried.blobs + listOf(Pair(store, held + remnants.blobs)))
        for ((number, copy) in copies.withIndex()) {
            // A copy goes only while it is the index that was read above, like the vault's own.
            // One that something else took away meanwhile is gone all the same.
            var retirement = copy.stamp?.let { retire(copy.place.keys, copy.place.store, it) }
            if (retirement == Retirement.CHANGED) {
                val place = copy.place
                val sealed = attempt { place.store.read(place.keys.locator) }
                val current = sealed?.let { bytes -> attempt { decode(bytes, place.keys) } }
                if (current != null && current.isBlank && place.store.conflicts(place.keys.locator).isEmpty()) {
                    // Emptied by something else meanwhile: what is there stands for no vault.
                    retirement = Retirement.VANISHED
                } else {
                    // Stored again since: it lists things that have not been looked at, and that
                    // would stay behind. Of what the indexes that are gone by now listed, what an
                    // index that is still there lists stays, as it is at this moment, and
                    // everything in its store while one of those cannot be read. What stays, and
                    // what storage will not let go of, is taken along to the next pass.
                    val rest = copies.subList(number, copies.size)
                    carried.blobs = doomed.mapNotNull { (doomedStore, blobs) ->
                        var kept: Set<String>? = emptySet()
                        for (other in rest) {
                            if (other.place.store !== doomedStore) continue
                            val listed = blobsKept(other.place.keys, doomedStore)
                            val before = kept
                            kept = if (before == null || listed == null) null else before + listed + other.blobs
                        }
                        val known = kept
                        val left = blobs.filter { blob ->
                            if (known == null || blob in known) true else !doomedStore.remove(blob)
                        }
                        if (left.isEmpty()) null else Pair(doomedStore, left)
                    }
                    val chosen = LinkedHashMap<String, Set<String>>()
                    for (other in rest) {
                        val identities = other.index?.let { (listOf(it.identity) + it.formerIdentities).toSet() } ?: emptySet()
                        chosen.putIfAbsent(name(other.place), identities)
                    }
                    carried.copies = chosen
                    // The deletion goes on with this copy only if it is that copy still, with
                    // something added. Another vault that was made in its place, or an index
                    // that only leads to another vault, is not what was to be deleted, and
                    // neither is whatever cannot be told from those.
                    var isThatCopy = false
                    val was = copy.index
                    if (current != null && was != null &&
                        (listOf(was.identity) + was.formerIdentities).any { it in (listOf(current.identity) + current.formerIdentities) }
                    ) {
                        isThatCopy = current.supersedes == null
                        if (!isThatCopy) {
                            try {
                                isThatCopy = unfinishedChange(place.keys, _environment) == null
                            } catch (e: Exception) {
                            }
                        }
                    }
                    if (!isThatCopy || sealed == null || current == null) {
                        // The vault's own index is gone. This handle is no vault any more, and
                        // does not become whatever the combination opens now.
                        index = VaultIndex(kind = VaultKind.REGULAR)
                        lastStored = null
                        throw VaultException.ChangedElsewhere()
                    }
                    index = current
                    keys = place.keys
                    installSecret = place.secret
                    _location = place.location
                    _isPersisted = true
                    lastStored = hash(sealed)
                    return false
                }
            }
            if (retirement == Retirement.STUCK) {
                // That copy is still there and still opens, and those after it have not been
                // touched. What they list stays, so that they stay whole, and so does what the
                // versions next to them list, which are folded into them later; the rest goes.
                for ((doomedStore, blobs) in doomed) {
                    val kept = copies.subList(number, copies.size).filter { it.place.store === doomedStore }.flatMapTo(HashSet()) { it.blobs }
                    blobs.filter { it !in kept }.forEach { doomedStore.remove(it) }
                }
                // The vault goes on as what is left.
                val survivor = copy.index
                if (survivor != null) {
                    index = survivor
                    keys = copy.place.keys
                    installSecret = copy.place.secret
                    _location = copy.place.location
                    _isPersisted = true
                    lastStored = null
                } else {
                    index = VaultIndex(kind = VaultKind.REGULAR)
                    _isPersisted = false
                    lastStored = null
                }
                throw VaultException.DeletionFailed()
            }
            // An index that could only be emptied still has its versions next to it.
            copy.versions.forEach { it.settle() }
            doomed.add(Pair(copy.place.store, copy.blobs))
        }
        val left = doomed.flatMap { (doomedStore, blobs) -> blobs.filter { !doomedStore.remove(it) } }
        index = index.copy(
            entries = emptyMap(), kind = VaultKind.REGULAR, name = null, pressureVaultConfigured = false,
            unretired = null, supersedes = null, identity = BlobID.random(), formerIdentities = emptyList(),
            folded = null, removed = null, incoming = null, addedFromInbox = null,
        )
        _isPersisted = false
        lastStored = null
        if (left.isNotEmpty()) throw VaultException.DeletionIncomplete()
        return true
    }

    // Internals

    /**
     * Writes the encrypted index. A regular vault with nothing in it is removed from disk instead.
     *
     * A vault that has nothing stored yet does not write its index over whatever is there: the
     * index is made, in one step, only where there is none (see `Vault.create`). `creating`
     * asks for the same where the vault is stored but not in this place, with `over` as what
     * may be written over there. A stored vault writes over the index it last saw there (see
     * `lastStored`), and over no other: `changedElsewhere` when it has been stored since.
     */
    private fun persist(creating: Boolean = false, over: ByteArray? = null) {
        val store = _environment.store(_location)
        if (index.isVacant) {
            // Emptied, the vault is gone, even while its index stays to record cleanup. Whatever
            // is added under it next makes another vault, which must not answer to this one's names.
            index = index.copy(identity = BlobID.random(), formerIdentities = emptyList())
        }
        if (index.isBlank) {
            if (!_isPersisted) return
            // Another device's version that is still to be folded in would go with it.
            val isAlone = _location == StorageLocation.LOCAL || store.conflicts(keys.locator).isEmpty()
            // Removed only while it is what was last seen there, like any other write.
            val known = lastStored
            if (isAlone && (if (known != null) store.remove(keys.locator, known) else store.remove(keys.locator))) {
                _isPersisted = false
                lastStored = null
                return
            }
            // It could not be removed: at least it must not keep listing what was deleted. If it
            // was stored again since, the write below says so.
        }
        val sealed = BlobCipher.encrypt(index.encoded(), keys.indexKey)
        if (creating) {
            Vault.create(sealed, keys.locator, store, over)
        } else if (!_isPersisted) {
            Vault.create(sealed, keys.locator, store, lastStored)
        } else {
            val known = lastStored
            if (known != null) {
                // Written over what was last seen there and nothing else: another handle of this
                // vault, or another device, may have stored it since. The caller looks again.
                if (!store.replace(sealed, keys.locator, known)) throw VaultException.ChangedElsewhere()
            } else {
                store.write(sealed, keys.locator)
            }
        }
        lastStored = hash(sealed)
        _isPersisted = true
    }

    /**
     * Brings the vault up to date with what is stored, where other devices write too (in the
     * cloud) and so can another handle of the same vault in this process (in either store). A
     * change is always made to that and never to an older list, which would drop what they
     * added.
     *
     * A vault that has nothing stored yet has no index to call its own. Its combination is
     * looked up the way an opening does, and the vault becomes what an opening would find now.
     *
     * Throws, and changes nothing, when what is there cannot be read or is not this vault any
     * more. `rivals` are versions stored at the same time as what is there, about to be folded
     * into it: with this vault's own index among them, another vault's index in its place is
     * not the end of this one. Call with the lock held.
     */
    private fun catchUp(rivals: List<VaultIndex> = emptyList()) {
        if (!_isPersisted) {
            val found = find(candidates, _environment)
            if (found != null) {
                adopt(found)
            } else {
                // A placeholder that could not be removed stands for no vault. Its index is
                // written over that, while it is still that.
                lastStored = attempt { _environment.store(_location) }?.let { placeholder(keys, it) }
            }
            return
        }
        val store = when (_location) {
            StorageLocation.CLOUD -> _environment.cloud ?: return
            StorageLocation.LOCAL -> _environment.local
        }
        if (store.isAbsent(keys.locator)) {
            throw if (_location == StorageLocation.CLOUD && BlobStore.isAbsent(store.root)) {
                StoreException.CloudUnavailable()
            } else {
                VaultException.ChangedElsewhere()
            }
        }
        store.ensureAvailable(keys.locator, timeout = 5.0)
        val sealed = store.read(keys.locator)
        val stamp = hash(sealed)
        if (stamp.sameBytes(lastStored)) return
        val stored = try {
            decode(sealed, keys)
        } catch (e: VaultException.CorruptedIndex) {
            if (_location != StorageLocation.LOCAL) throw e
            // On the device only this app writes, so an index that no longer reads there is
            // damaged, not ahead. What is in memory is the best there is of it, and the change
            // at hand stores that over the damaged one.
            lastStored = stamp
            return
        }
        val own = (listOf(index.identity) + index.formerIdentities).toHashSet()
        fun isThisVault(other: VaultIndex): Boolean = (listOf(other.identity) + other.formerIdentities).any { it in own }
        if (!isThisVault(stored) && rivals.none { isThisVault(it) }) throw VaultException.ChangedElsewhere()
        index = stored
        lastStored = stamp
    }

    private fun requireFolder(id: String?) {
        if (id == null) return
        val entry = index.entries[id]
        if (entry == null || !entry.isFolder) throw VaultException.InvalidDestination()
    }

    /**
     * Changes the index and writes it to storage. The change is made to what is stored now. If
     * writing fails the change is taken back, so what is in memory never runs ahead of what is
     * stored.
     *
     * Looking at what is stored, changing it and writing it back are one step as far as anyone
     * else can tell. If it was stored in between all the same, by another device or from inside
     * this very save, what is there is taken in and the change is made again, to that. `change`
     * can therefore run more than once.
     */
    private fun <T> save(change: () -> T): T = withIndex { saveTurn(change) }

    private fun <T> saveTurn(change: () -> T): T {
        var repeats = 0
        while (true) {
            catchUp()
            val before = index
            val result: T
            try {
                result = change()
            } catch (e: Exception) {
                index = before
                throw e
            }
            try {
                persist()
            } catch (e: VaultException.ChangedElsewhere) {
                index = before
                if (repeats < 4) {
                    repeats += 1
                    continue
                }
                throw e
            } catch (e: Exception) {
                index = before
                throw e
            }
            if (index.unretired != null) retireLeftovers()
            if (index.supersedes != null) dropMark()
            return result
        }
    }

    /**
     * Blobs are written before the lock is taken. If the vault has moved to another store since
     * (the cloud arrived, or it was relocated), they follow it. Call with the lock held.
     */
    private fun settle(blobs: List<String>, store: BlobStore) {
        val current = _environment.store(_location)
        // A change that is made a second time finds them where the first try put them.
        for (id in blobs) {
            if (current === store || !store.isAbsent(id) || !current.exists(id)) current.take(id, store)
        }
    }

    /** Removes blobs the index does not (or no longer) mention. */
    private fun discard(blobs: List<String>, store: BlobStore) {
        val current = withLock { attempt { _environment.store(_location) } }
        for (id in blobs) {
            store.remove(id)
            if (current != null && current !== store) current.remove(id)
        }
    }

    private fun uniqueName(name: String, parentID: String?, excluding: String?): String =
        uniqueName(name, parentID, excluding, index.entries)

    /** Runs an operation that must not overlap with another of its kind; see `operations`. */
    private fun <T> exclusively(body: () -> T): T {
        operations.lock()
        try {
            return body()
        } finally {
            operations.unlock()
        }
    }

    /**
     * Runs what is done to the vault as a whole: a move, a change of combination, a deletion.
     * One of them runs at a time for a vault, whichever handle asks. What the combination
     * leads to is settled before it begins.
     *
     * Before any of it, the versions next to every index it could touch are read (see
     * `requireReadableVersions`): an operation that is going to be refused for one of them is
     * refused with everything where it was.
     */
    private fun <T> asWhole(body: () -> T): T = exclusively {
        requireReadableVersions()
        withIndex { if (!_isPersisted) catchUp() }
        val turn = withLock { attempt { _environment.store(_location) }?.let { gate("whole/" + keys.locator, it) } }
        turn?.lock()
        try {
            body()
        } finally {
            turn?.unlock()
        }
    }

    private fun <T> withLock(body: () -> T): T {
        lock.lock()
        try {
            return body()
        } finally {
            lock.unlock()
        }
    }

    /**
     * As `withLock`, for what looks at the stored index and then writes or removes it: the
     * gate of that index is held as well, so that no other handle of the vault stores it in
     * between.
     */
    private fun <T> withIndex(body: () -> T): T = withLock {
        val gate = attempt { _environment.store(_location) }?.let { gate(keys.locator, it) }
        gate?.lock()
        try {
            body()
        } finally {
            gate?.unlock()
        }
    }
}

/** Swift's `try?`: the value, or null when it throws. */
private inline fun <T> attempt(body: () -> T): T? = try {
    body()
} catch (e: Exception) {
    null
}

/** Swift's `(try? something()) != nil` for something that returns nothing. */
private inline fun succeeds(body: () -> Unit): Boolean = try {
    body()
    true
} catch (e: Exception) {
    false
}

// Sorting and filtering

/** Sorts entries for display. Folders always come first. Swift's `sorted(by:ascending:)`. */
fun List<VaultEntry>.sorted(by: SortKey, ascending: Boolean): List<VaultEntry> {
    // The kind of a file is worked out from its name. That is done once per item here, not
    // twice for every comparison the sort makes; so is the key its name sorts by.
    val kinds = if (by == SortKey.TYPE) map { it.category.rawValue + "." + it.fileExtension } else emptyList()
    val order = NaturalOrder()
    val names = map { order.key(it.name) }
    return indices.sortedWith { i, j ->
        val a = this[i]
        val b = this[j]
        if (a.isFolder != b.isFolder) return@sortedWith if (a.isFolder) -1 else 1
        val result = when (by) {
            SortKey.NAME -> order.compare(names[i], names[j])
            SortKey.DATE -> a.createdAt.compareTo(b.createdAt)
            SortKey.SIZE -> a.size.compareTo(b.size)
            SortKey.TYPE -> kinds[i].compareTo(kinds[j]).coerceIn(-1, 1)
        }
        if (result == 0) return@sortedWith order.compare(names[i], names[j])
        if (ascending) result else -result
    }.map { this[it] }
}

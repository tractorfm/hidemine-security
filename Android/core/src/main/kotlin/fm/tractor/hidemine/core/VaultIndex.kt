package fm.tractor.hidemine.core

/**
 * Port of VaultIndex.swift. The index is a binary property list with exactly the keys and types
 * Swift's `PropertyListEncoder` writes for these types (android.md 3.6); see [BinaryPlist].
 *
 * Swift's structs are value types: a copy never changes when the original does. Here they are
 * immutable data classes, changed with `copy`, which gives the same.
 */
enum class VaultKind(val rawValue: String) {
    /** Created on demand by entering an unused combination; disappears again when emptied. */
    REGULAR("regular"),
    /** The vault created at first launch. Kept even when empty. */
    PRIMARY("primary"),
    /** The "under pressure" vault. Kept even when empty. */
    DECOY("decoy");

    internal val survivesEmpty: Boolean get() = this != REGULAR

    companion object {
        fun fromRawValue(rawValue: String): VaultKind? = entries.firstOrNull { it.rawValue == rawValue }
    }
}

enum class StorageLocation(val rawValue: String) {
    LOCAL("local"),
    CLOUD("cloud");

    companion object {
        fun fromRawValue(rawValue: String): StorageLocation? = entries.firstOrNull { it.rawValue == rawValue }
    }
}

/** A file or folder inside a vault. Lives only inside the encrypted index. */
data class VaultEntry(
    val id: String,
    /** Containing folder, null for the vault root. */
    val parentID: String?,
    val name: String,
    val isFolder: Boolean,
    /** Plaintext size in bytes (0 for folders). */
    val size: Long,
    /** When the content was originally created (e.g. when a photo was taken). */
    val createdAt: Timestamp,
    val modifiedAt: Timestamp,
    val addedAt: Timestamp,
    internal val blobID: String? = null,
    internal val key: ByteArray? = null,
    internal val thumbBlobID: String? = null,
    internal val thumbKey: ByteArray? = null,
    val pixelWidth: Int? = null,
    val pixelHeight: Int? = null,
    val duration: Double? = null,
) {
    val category: FileCategory get() = if (isFolder) FileCategory.FOLDER else FileCategory.of(name)

    val hasThumbnail: Boolean get() = thumbBlobID != null

    /** Stands for the contents as they are now: another one after every edit. Null for a folder. */
    val contentID: String? get() = blobID

    val fileExtension: String get() = FileCategory.pathExtension(name).lowercase()

    internal val blobIDs: List<String> get() = listOfNotNull(blobID, thumbBlobID)

    // Swift compares `Data` by its bytes; a ByteArray compares by identity.
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VaultEntry) return false
        return id == other.id && parentID == other.parentID && name == other.name && isFolder == other.isFolder &&
            size == other.size && createdAt == other.createdAt && modifiedAt == other.modifiedAt &&
            addedAt == other.addedAt && blobID == other.blobID && key.sameBytes(other.key) &&
            thumbBlobID == other.thumbBlobID && thumbKey.sameBytes(other.thumbKey) &&
            pixelWidth == other.pixelWidth && pixelHeight == other.pixelHeight && duration == other.duration
    }

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + (parentID?.hashCode() ?: 0)
        result = 31 * result + name.hashCode()
        result = 31 * result + (blobID?.hashCode() ?: 0)
        result = 31 * result + size.hashCode()
        return result
    }

    override fun toString(): String = "VaultEntry(id=$id, parentID=$parentID, name=$name, isFolder=$isFolder, size=$size)"
}

enum class SortKey(val rawValue: String) {
    NAME("name"), DATE("date"), TYPE("type"), SIZE("size");

    companion object {
        fun fromRawValue(rawValue: String): SortKey? = entries.firstOrNull { it.rawValue == rawValue }
    }
}

enum class ViewMode(val rawValue: String) {
    LIST("list"), GALLERY("gallery");

    companion object {
        fun fromRawValue(rawValue: String): ViewMode? = entries.firstOrNull { it.rawValue == rawValue }
    }
}

/** Per-vault presentation preferences, stored inside the encrypted index. */
data class VaultPreferences(
    val viewMode: ViewMode = ViewMode.GALLERY,
    val sortKey: SortKey = SortKey.DATE,
    val sortAscending: Boolean = false,
)

internal data class VaultIndex(
    val version: Int = currentVersion,
    val kind: VaultKind,
    val createdAt: Timestamp = Timestamp.now(),
    val entries: Map<String, VaultEntry> = emptyMap(),
    val preferences: VaultPreferences = VaultPreferences(),
    /** Set on the primary vault once a pressure vault has been configured from it. */
    val pressureVaultConfigured: Boolean = false,
    /** Optional name the user gave this vault. Like everything else it only exists encrypted. */
    val name: String? = null,
    /**
     * A random name for this vault, for something outside it that has to refer to it (a capture
     * kept aside to be added later). Made with the index; a vault later made under the same
     * combination gets another.
     */
    val identity: String = BlobID.random(),
    /** Identities this vault also answers to: those of copies that were merged into it. */
    val formerIdentities: List<String> = emptyList(),
    /**
     * The hashes of stored indexes that were folded into this one (the device's into iCloud's, or
     * one made under another installation secret). One that still hashes to its entry here is a
     * leftover that could not be removed then, not something new to fold in.
     */
    val folded: List<ByteArray>? = null,
    /**
     * Blobs whose contents were destroyed (deleted or replaced) and folders that were deleted,
     * most recent last: random names, of things that no longer exist. When two devices saved at
     * the same time, this tells what one of them destroyed from what the other one added.
     */
    val removed: List<String>? = null,
    /**
     * Cleanup that storage would not allow yet, done as soon as it does: indexes written under
     * another combination by a change that was taken back, and the key blobs that go with them.
     */
    val unretired: List<Leftover>? = null,
    /**
     * Drop-box items (`SealedInbox`) whose contents were added, with when: noted in the write
     * that adds them (`ImportMetadata.inboxItem`). An item that outlasts being added, because the
     * drop box would not let go of it, is then only taken out again, never added a second time.
     * Kept for as long as an item can wait there, and as long again.
     */
    val addedFromInbox: Map<String, Timestamp>? = null,
    /**
     * Blobs that a merge copies into the store this index is in, from a copy of the vault kept
     * elsewhere, or that a transfer stores there before adding them (`Vault.beginStaging`).
     * They are noted here before the first of them is copied, and the note goes in the same
     * write that stores the index listing them. One that is still noted after that was copied
     * for an index that was never stored, that lost to what another device stored at the same
     * time, or for a transfer that did not finish: it is no part of the vault unless a version
     * of the index that is still to be folded in lists it. The device that noted it takes it
     * away once that can be told, and it goes with the vault when the vault is deleted. Nothing
     * lands in the store without a record of it, so nothing is left there that no one knows of.
     */
    val incoming: List<Incoming>? = null,
    /**
     * Set in the index written for a new combination: the index it was made from. While that
     * one still exists and still notes this one as unfinished, the change of combination did not
     * complete, and this index is only a copy that lists the same files.
     */
    val supersedes: Earlier? = null,
) {
    data class Incoming(
        val blob: String,
        /**
         * The device whose merge it is. Only that one takes the blob away: to any other, an
         * index that notes a blob and does not list it may be a merge that is still under way.
         */
        val device: String,
    )

    /**
     * Only where the earlier index is. The key to it is not kept here: while the change is
     * unfinished it sits in a blob of its own, which is destroyed when the change completes
     * (see `Vault.link`).
     */
    class Earlier(
        val locator: String,
        /**
         * The store the key blob was written to. The blob is not part of the vault and does not
         * move with it, so it is cleaned up where it is, not where the vault is now.
         */
        val linkAt: StorageLocation,
        /**
         * For a blob on a device, which device: "this device" is a different store for each
         * device that opens a vault kept in iCloud.
         */
        val linkDevice: String?,
        /** The hash of the key the blob holds; see `Leftover.linkHolds`. */
        val linkHolds: ByteArray,
    ) {
        override fun equals(other: Any?): Boolean =
            other is Earlier && locator == other.locator && linkAt == other.linkAt &&
                linkDevice == other.linkDevice && linkHolds.contentEquals(other.linkHolds)

        override fun hashCode(): Int = locator.hashCode() * 31 + linkHolds.contentHashCode()
    }

    /**
     * An index that should no longer exist, and the key blob found through it. Once the index is
     * known to be gone only what it takes to destroy the blob is kept: the index's own key would
     * also open whatever is made under that combination later.
     */
    data class Leftover(
        /** Null when there is no index to remove, or no longer: only the key blob is left. */
        val stray: Stray?,
        val location: StorageLocation,
        /**
         * For a note about this device's store, which device: on another device that opens the
         * vault in iCloud, "the device's store" is a different one.
         */
        val device: String?,
        /** Where the key blob is, and the key it is sealed with. Neither leads to the index. */
        val linkLocator: String,
        val linkKey: ByteArray,
        /**
         * The hash of the key held by the blob that leads back to this vault's own index (see
         * `Vault.link`), so that only that blob is ever destroyed with the index, whatever the
         * vault's own key has become since.
         */
        val linkHolds: ByteArray,
    ) {
        /**
         * Where the index is, the key needed to empty it, and the hash of its stored bytes. A
         * locator can come to hold something else (a vault made later under that combination),
         * so only an index that still hashes to `stamp` is ever touched.
         */
        class Stray(val locator: String, val indexKey: ByteArray, val stamp: ByteArray) {
            override fun equals(other: Any?): Boolean =
                other is Stray && locator == other.locator && indexKey.contentEquals(other.indexKey) &&
                    stamp.contentEquals(other.stamp)

            override fun hashCode(): Int = locator.hashCode() * 31 + stamp.contentHashCode()
        }

        override fun equals(other: Any?): Boolean =
            other is Leftover && stray == other.stray && location == other.location && device == other.device &&
                linkLocator == other.linkLocator && linkKey.contentEquals(other.linkKey) &&
                linkHolds.contentEquals(other.linkHolds)

        override fun hashCode(): Int = linkLocator.hashCode() * 31 + linkHolds.contentHashCode()
    }

    /** Notes that the drop-box item `id` was added, and forgets those noted too long ago to matter. */
    fun noteAdded(inboxItem: String, at: Timestamp = Timestamp.now()): VaultIndex {
        val noted = LinkedHashMap((addedFromInbox ?: emptyMap()).filter { at - it.value < addedFromInboxKept })
        noted[inboxItem] = at
        return copy(addedFromInbox = noted)
    }

    /** A regular vault with nothing in it: it goes away once nothing else needs its index. */
    val isVacant: Boolean get() = entries.isEmpty() && !kind.survivesEmpty

    /**
     * True for an index that stands for no vault at all: the placeholder written where an index
     * could not be removed. Storage is free to drop it, and it never counts as a second copy.
     * An index that still records cleanup to be done (leftover indexes, the key blob of a
     * change of combination, or blobs a merge brought in) is not one: it is the only record of
     * that work.
     */
    val isBlank: Boolean
        get() = isVacant && unretired.isNullOrEmpty() && supersedes == null && incoming.isNullOrEmpty()

    fun encoded(): ByteArray = BinaryPlist.encode(toPlist())

    /** Records what no longer exists. */
    fun noteRemoved(ids: List<String>): VaultIndex {
        if (ids.isEmpty()) return this
        return copy(removed = ((removed ?: emptyList()) + ids).takeLast(removedLimit))
    }

    /** What the index lists does exist, whatever another copy did with its own. */
    fun forgetRemovedIfListed(): VaultIndex {
        val removed = removed ?: return this
        val listed = entries.values.mapTo(HashSet()) { it.blobID ?: it.id }
        return copy(removed = removed.filter { it !in listed })
    }

    /** The same index with `entry` in it, under its ID. */
    fun withEntry(entry: VaultEntry): VaultIndex = copy(entries = entries + (entry.id to entry))

    fun withoutEntry(id: String): VaultIndex = copy(entries = entries - id)

    companion object {
        /**
         * To be raised with every change that an older version of the app must not write over: it
         * would leave out what it does not know. An index with a higher version is not opened.
         */
        const val currentVersion = 1
        const val foldedLimit = 16
        const val removedLimit = 1000
        val addedFromInboxKept: Double = 2 * SealedInbox.lifetime

        /**
         * Throws `newerVersion` for an index a later version of the app has written. Opened here,
         * the next save would leave out everything this version does not know. Anything that does
         * not decode throws another exception.
         */
        fun decode(data: ByteArray): VaultIndex {
            val root = Plist(BinaryPlist.decode(data) as? Map<*, *> ?: throw BinaryPlist.FormatException("Not a dictionary"))
            if (root.int("version") > currentVersion) throw VaultException.NewerVersion()
            return fromPlist(root)
        }

        private fun fromPlist(root: Plist): VaultIndex {
            val preferences = root.dict("preferences")
            return VaultIndex(
                version = root.int("version"),
                kind = VaultKind.fromRawValue(root.string("kind")) ?: root.fail("kind"),
                createdAt = root.date("createdAt"),
                entries = root.dict("entries").let { entries ->
                    entries.keys().associateWithTo(LinkedHashMap()) { entry(entries.dict(it)) }
                },
                preferences = VaultPreferences(
                    viewMode = ViewMode.fromRawValue(preferences.string("viewMode")) ?: preferences.fail("viewMode"),
                    sortKey = SortKey.fromRawValue(preferences.string("sortKey")) ?: preferences.fail("sortKey"),
                    sortAscending = preferences.bool("sortAscending"),
                ),
                pressureVaultConfigured = root.bool("pressureVaultConfigured"),
                name = root.stringOrNull("name"),
                identity = root.string("identity"),
                formerIdentities = root.list("formerIdentities").map { it.asString() },
                folded = root.listOrNull("folded")?.map { it.asData() },
                removed = root.listOrNull("removed")?.map { it.asString() },
                unretired = root.listOrNull("unretired")?.map { leftover(it.asDict()) },
                addedFromInbox = root.dictOrNull("addedFromInbox")?.let { dates ->
                    dates.keys().associateWithTo(LinkedHashMap()) { dates.date(it) }
                },
                incoming = root.listOrNull("incoming")?.map {
                    val note = it.asDict()
                    Incoming(blob = note.string("blob"), device = note.string("device"))
                },
                supersedes = root.dictOrNull("supersedes")?.let {
                    Earlier(
                        locator = it.string("locator"),
                        linkAt = StorageLocation.fromRawValue(it.string("linkAt")) ?: it.fail("linkAt"),
                        linkDevice = it.stringOrNull("linkDevice"),
                        linkHolds = it.data("linkHolds"),
                    )
                },
            )
        }

        private fun entry(fields: Plist) = VaultEntry(
            id = fields.string("id"),
            parentID = fields.stringOrNull("parentID"),
            name = fields.string("name"),
            isFolder = fields.bool("isFolder"),
            size = fields.long("size"),
            createdAt = fields.date("createdAt"),
            modifiedAt = fields.date("modifiedAt"),
            addedAt = fields.date("addedAt"),
            blobID = fields.stringOrNull("blobID"),
            key = fields.dataOrNull("key"),
            thumbBlobID = fields.stringOrNull("thumbBlobID"),
            thumbKey = fields.dataOrNull("thumbKey"),
            pixelWidth = fields.intOrNull("pixelWidth"),
            pixelHeight = fields.intOrNull("pixelHeight"),
            duration = fields.doubleOrNull("duration"),
        )

        private fun leftover(fields: Plist) = Leftover(
            stray = fields.dictOrNull("stray")?.let {
                Leftover.Stray(locator = it.string("locator"), indexKey = it.data("indexKey"), stamp = it.data("stamp"))
            },
            location = StorageLocation.fromRawValue(fields.string("location")) ?: fields.fail("location"),
            device = fields.stringOrNull("device"),
            linkLocator = fields.string("linkLocator"),
            linkKey = fields.data("linkKey"),
            linkHolds = fields.data("linkHolds"),
        )
    }

    /** What Swift's `PropertyListEncoder` makes of the index: every key that has a value. */
    private fun toPlist(): Map<String, Any> {
        val root = LinkedHashMap<String, Any>()
        root["version"] = version.toLong()
        root["kind"] = kind.rawValue
        root["createdAt"] = createdAt
        root["entries"] = entries.mapValuesTo(LinkedHashMap()) { entryPlist(it.value) }
        root["preferences"] = linkedMapOf<String, Any>(
            "viewMode" to preferences.viewMode.rawValue,
            "sortKey" to preferences.sortKey.rawValue,
            "sortAscending" to preferences.sortAscending,
        )
        root["pressureVaultConfigured"] = pressureVaultConfigured
        name?.let { root["name"] = it }
        root["identity"] = identity
        root["formerIdentities"] = formerIdentities
        folded?.let { root["folded"] = it }
        removed?.let { root["removed"] = it }
        unretired?.let { list -> root["unretired"] = list.map { leftoverPlist(it) } }
        addedFromInbox?.let { root["addedFromInbox"] = LinkedHashMap(it) }
        incoming?.let { list -> root["incoming"] = list.map { linkedMapOf<String, Any>("blob" to it.blob, "device" to it.device) } }
        supersedes?.let {
            val mark = linkedMapOf<String, Any>("locator" to it.locator, "linkAt" to it.linkAt.rawValue)
            it.linkDevice?.let { device -> mark["linkDevice"] = device }
            mark["linkHolds"] = it.linkHolds
            root["supersedes"] = mark
        }
        return root
    }

    private fun entryPlist(entry: VaultEntry): Map<String, Any> {
        val fields = LinkedHashMap<String, Any>()
        fields["id"] = entry.id
        entry.parentID?.let { fields["parentID"] = it }
        fields["name"] = entry.name
        fields["isFolder"] = entry.isFolder
        fields["size"] = entry.size
        fields["createdAt"] = entry.createdAt
        fields["modifiedAt"] = entry.modifiedAt
        fields["addedAt"] = entry.addedAt
        entry.blobID?.let { fields["blobID"] = it }
        entry.key?.let { fields["key"] = it }
        entry.thumbBlobID?.let { fields["thumbBlobID"] = it }
        entry.thumbKey?.let { fields["thumbKey"] = it }
        entry.pixelWidth?.let { fields["pixelWidth"] = it.toLong() }
        entry.pixelHeight?.let { fields["pixelHeight"] = it.toLong() }
        // A real even when it is whole, as Swift writes a Double.
        entry.duration?.let { fields["duration"] = it }
        return fields
    }

    private fun leftoverPlist(leftover: Leftover): Map<String, Any> {
        val fields = LinkedHashMap<String, Any>()
        leftover.stray?.let {
            fields["stray"] = linkedMapOf<String, Any>("locator" to it.locator, "indexKey" to it.indexKey, "stamp" to it.stamp)
        }
        fields["location"] = leftover.location.rawValue
        leftover.device?.let { fields["device"] = it }
        fields["linkLocator"] = leftover.linkLocator
        fields["linkKey"] = leftover.linkKey
        fields["linkHolds"] = leftover.linkHolds
        return fields
    }
}

/**
 * A decoded plist dictionary, read the way Swift's `PropertyListDecoder` reads one: a key that
 * is required must be there with the right type, an optional one may be missing, and keys
 * nobody asks for are ignored.
 */
private class Plist(private val map: Map<*, *>) {
    fun fail(key: String): Nothing = throw BinaryPlist.FormatException("Bad or missing value for $key")

    fun keys(): List<String> = map.keys.map { it as String }

    private fun value(key: String): Any = map[key] ?: fail(key)

    fun string(key: String): String = value(key) as? String ?: fail(key)
    fun stringOrNull(key: String): String? = map[key]?.let { it as? String ?: fail(key) }

    fun long(key: String): Long = integer(value(key)) ?: fail(key)
    fun int(key: String): Int = long(key).let { if (it in Int.MIN_VALUE..Int.MAX_VALUE) it.toInt() else fail(key) }
    fun intOrNull(key: String): Int? = map[key]?.let { _ -> int(key) }

    fun doubleOrNull(key: String): Double? = map[key]?.let {
        when (it) {
            is Double -> it
            is Long -> it.toDouble()
            else -> fail(key)
        }
    }

    fun bool(key: String): Boolean = value(key) as? Boolean ?: fail(key)
    fun date(key: String): Timestamp = value(key) as? Timestamp ?: fail(key)
    fun data(key: String): ByteArray = value(key) as? ByteArray ?: fail(key)
    fun dataOrNull(key: String): ByteArray? = map[key]?.let { it as? ByteArray ?: fail(key) }
    fun dict(key: String): Plist = Plist(value(key) as? Map<*, *> ?: fail(key))
    fun dictOrNull(key: String): Plist? = map[key]?.let { Plist(it as? Map<*, *> ?: fail(key)) }
    fun list(key: String): List<Any> = (value(key) as? List<*> ?: fail(key)).map { it!! }
    fun listOrNull(key: String): List<Any>? = map[key]?.let { _ -> list(key) }

    private fun integer(value: Any): Long? = when (value) {
        is Long -> value
        // A whole real reads as an integer, as it does in Swift.
        is Double -> if (value == Math.rint(value) && value >= Long.MIN_VALUE.toDouble() && value < Long.MAX_VALUE.toDouble()) value.toLong() else null
        else -> null
    }
}

private fun Any.asString(): String = this as? String ?: throw BinaryPlist.FormatException("Not a string")
private fun Any.asData(): ByteArray = this as? ByteArray ?: throw BinaryPlist.FormatException("Not data")
private fun Any.asDict(): Plist = Plist(this as? Map<*, *> ?: throw BinaryPlist.FormatException("Not a dictionary"))

/** Swift's `==` on two optional `Data`: equal bytes, or both absent. */
internal fun ByteArray?.sameBytes(other: ByteArray?): Boolean =
    if (this == null || other == null) this == null && other == null else this.contentEquals(other)

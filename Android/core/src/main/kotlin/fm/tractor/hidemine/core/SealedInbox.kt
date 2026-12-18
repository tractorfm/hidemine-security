package fm.tractor.hidemine.core

import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.nio.file.Files

/**
 * Port of SealedInbox.swift: a drop box for files on their way into a vault (android.md 3.9).
 *
 * The share target can add to it but cannot read it: every item is encrypted to a public key
 * whose private half exists only in the main app's key store. Items wait here, unreadable, until
 * the user opens a vault in the app and adds them to it. Nothing waits longer than `lifetime`.
 */
class SealedInbox(val directory: File) {
    data class Item(
        val id: String,
        val name: String,
        val receivedAt: Timestamp,
        /** For an item the app kept for one vault: that vault's identity, and the folder in it. */
        val vault: String? = null,
        val folder: String? = null,
    ) {
        /** After this it is never shown, opened or added. */
        val expiresAt: Timestamp get() = receivedAt + lifetime
    }

    /** Swift's `SealedInbox.InboxError`. */
    sealed class InboxException(message: String) : Exception(message) {
        class NotReady : InboxException("The drop box is not ready")
        class Malformed : InboxException("Malformed item")

        /** It waited longer than `lifetime`. */
        class Expired : InboxException("The item expired")

        /** The file to be sealed could not be read. Nothing is said about the inbox itself. */
        class Unreadable : InboxException("The file could not be read")

        override fun equals(other: Any?): Boolean = other is InboxException && other::class == this::class
        override fun hashCode(): Int = this::class.hashCode()
    }

    /** A key pair (`generateKeyPair`): the private key for the key store, the public key for `installPublicKey`. */
    class KeyPair(val privateKey: ByteArray, val publicKey: ByteArray)

    private class Metadata(val name: String, val receivedAt: Timestamp, val vault: String?, val folder: String?)

    private val publicKeyURL: File get() = File(directory, "public.key")

    // Keys (main app)

    /** Makes the inbox usable by publishing the public key next to it. */
    fun installPublicKey(publicKey: ByteArray) {
        if (!directory.isDirectory && !directory.mkdirs() && !directory.isDirectory) {
            throw IOException("Cannot create $directory")
        }
        val current = try {
            publicKeyURL.readBytes()
        } catch (e: IOException) {
            null
        }
        if (current == null || !current.contentEquals(publicKey)) {
            publicKeyURL.writeBytesAtomically(publicKey)
        }
    }

    /** True once the main app has run and published its key. */
    val isReady: Boolean
        get() = try {
            publicKeyURL.readBytes().size == keySize
        } catch (e: IOException) {
            false
        }

    // Sealing (share target)

    private fun sharedKey(ephemeral: ByteArray, recipient: ByteArray): ByteArray {
        val secret = X25519.sharedSecret(ephemeral, recipient)
        try {
            return HKDF.deriveKey(
                secret, salt = X25519.publicKey(ephemeral) + recipient,
                info = "${KeyDerivation.version}/inbox".toByteArray(), length = 32,
            )
        } finally {
            secret.fill(0)
        }
    }

    private fun recipientKey(): ByteArray {
        val key = try {
            publicKeyURL.readBytes()
        } catch (e: IOException) {
            null
        }
        if (key == null || key.size != keySize) throw InboxException.NotReady()
        return key
    }

    /**
     * Encrypts a file into the inbox with constant memory. `vault` and `folder` name where an
     * item the app keeps aside itself belongs; an item without them is placed by the user.
     * Returns the item's identifier, with which it can be withdrawn again (`remove(id)`). Throws
     * `Unreadable` when it is the file that is at fault, rather than the inbox.
     */
    fun seal(fileAt: File, name: String, vault: String? = null, folder: String? = null): String {
        val input = try {
            FileInputStream(fileAt)
        } catch (e: IOException) {
            throw InboxException.Unreadable()
        }
        return input.use {
            seal(name, vault, folder) {
                try {
                    input.read(upToCount = BlobCipher.chunkSize)
                } catch (e: IOException) {
                    throw InboxException.Unreadable()
                }
            }
        }
    }

    /**
     * Encrypts data in memory into the inbox, one chunk at a time, so that no second copy of it
     * is made.
     */
    fun seal(data: ByteArray, name: String, vault: String? = null, folder: String? = null): String {
        var offset = 0
        return seal(name, vault, folder) {
            val end = minOf(data.size, offset + BlobCipher.chunkSize)
            data.copyOfRange(offset, end).also { offset = end }
        }
    }

    private fun seal(name: String, vault: String?, folder: String?, nextChunk: () -> ByteArray): String {
        val recipient = recipientKey()
        val ephemeral = X25519.generatePrivateKey()
        val key = sharedKey(ephemeral, recipient)
        val id = BlobID.random()
        val item = File(directory, "$id.item")
        try {
            BlobCipher.encrypt(to = item, key = key, progress = null, nextChunk = nextChunk)
            writeMetadata(id, name, vault, folder, ephemeral, key)
        } catch (e: Throwable) {
            item.delete()
            throw e
        } finally {
            ephemeral.fill(0)
            key.fill(0)
        }
        return id
    }

    /** The metadata file is written last, so an item only counts once it is complete. */
    private fun writeMetadata(id: String, name: String, vault: String?, folder: String?, ephemeral: ByteArray, key: ByteArray) {
        val fields = LinkedHashMap<String, Any?>()
        fields["name"] = name
        fields["receivedAt"] = Timestamp.now().seconds
        if (vault != null) fields["vault"] = vault
        if (folder != null) fields["folder"] = folder
        val metadata = Json.encode(fields)
        val sealed = X25519.publicKey(ephemeral) + BlobCipher.encrypt(metadata, key)
        File(directory, "$id.meta").writeBytesAtomically(sealed)
    }

    // Opening (main app)

    private fun names(): List<String> = directory.list()?.toList() ?: emptyList()

    /** Number of complete items waiting. Needs no key. */
    val pendingCount: Int get() = names().count { it.endsWith(".meta") }

    private fun key(id: String, privateKey: ByteArray): Pair<ByteArray, ByteArray> {
        val sealed = File(directory, "$id.meta").readBytes()
        if (sealed.size <= keySize) throw InboxException.Malformed()
        val ephemeralPublic = sealed.copyOfRange(0, keySize)
        val ownPublic = X25519.publicKey(privateKey)
        val secret = X25519.sharedSecret(privateKey, ephemeralPublic)
        val key = try {
            HKDF.deriveKey(
                secret, salt = ephemeralPublic + ownPublic,
                info = "${KeyDerivation.version}/inbox".toByteArray(), length = 32,
            )
        } finally {
            secret.fill(0)
        }
        return key to sealed.copyOfRange(keySize, sealed.size)
    }

    private fun decodeMetadata(plain: ByteArray): Metadata {
        val fields = Json.Fields(Json.parseObject(plain))
        return Metadata(
            name = fields.string("name"),
            receivedAt = Timestamp(fields.double("receivedAt")),
            vault = fields.optionalString("vault"),
            folder = fields.optionalString("folder"),
        )
    }

    /**
     * Everything waiting that has not expired, oldest first. Items that cannot be read with this
     * key are skipped.
     */
    fun pendingItems(privateKey: ByteArray): List<Item> =
        names().filter { it.endsWith(".meta") }.mapNotNull { file ->
            val id = file.dropLast(5)
            val metadata = try {
                val (key, sealed) = key(id, privateKey)
                decodeMetadata(BlobCipher.decrypt(sealed, key))
            } catch (e: Exception) {
                return@mapNotNull null
            }
            val item = Item(id, metadata.name, metadata.receivedAt, metadata.vault, metadata.folder)
            if (hasExpired(item)) null else item
        }.sortedBy { it.receivedAt }

    /** Decrypts an item to `to`, unless it has expired since it was listed. */
    fun open(item: Item, privateKey: ByteArray, to: File) {
        if (hasExpired(item)) throw InboxException.Expired()
        val (key, _) = key(item.id, privateKey)
        try {
            BlobCipher.decryptFile(at = File(directory, item.id + ".item"), to = to, key = key)
        } finally {
            key.fill(0)
        }
    }

    fun remove(item: Item) {
        remove(id = item.id)
    }

    /** Withdraws an item. The metadata goes first, so that it stops counting at once. */
    fun remove(id: String) {
        File(directory, "$id.meta").delete()
        File(directory, "$id.item").delete()
    }

    /**
     * Deletes what has waited longer than `lifetime`. Needs no key: the age is taken from the
     * files, so the share target can do it too.
     */
    fun removeExpired() {
        removeItems(olderThan = lifetime)
    }

    internal fun removeItems(olderThan: Double) {
        val cutoff = Timestamp.now() + -olderThan
        for (name in names()) {
            if (!name.endsWith(".item") && !name.endsWith(".meta")) continue
            val file = File(directory, name)
            val modified = try {
                Timestamp.fromEpochMillis(Files.getLastModifiedTime(file.toPath()).toMillis())
            } catch (e: Exception) {
                null
            }
            if (modified != null && modified < cutoff) file.delete()
        }
    }

    /** Discards everything waiting. */
    fun removeAll() {
        for (name in names()) {
            if (name.endsWith(".item") || name.endsWith(".meta")) File(directory, name).delete()
        }
    }

    companion object {
        /**
         * How long an item may wait, in seconds. Older ones are never listed or opened, and are
         * deleted by `removeExpired`.
         */
        const val lifetime: Double = 24 * 3600.0

        private const val keySize = 32

        /** A new key pair. The private key belongs in the key store; the public key goes to `installPublicKey`. */
        fun generateKeyPair(): KeyPair {
            val privateKey = X25519.generatePrivateKey()
            return KeyPair(privateKey, X25519.publicKey(privateKey))
        }

        fun publicKey(forPrivateKey: ByteArray): ByteArray = X25519.publicKey(forPrivateKey)

        fun hasExpired(item: Item, now: Timestamp = Timestamp.now()): Boolean = now > item.expiresAt
    }
}

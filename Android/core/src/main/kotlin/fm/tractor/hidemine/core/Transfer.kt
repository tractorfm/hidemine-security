package fm.tractor.hidemine.core

import java.io.Closeable
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.text.Normalizer
import java.util.Base64

/**
 * Port of Transfer.swift: moving what a vault holds to another device, in one file
 * (android.md 3.8).
 *
 * The receiving device makes a key pair for the one transfer (`Invitation`) and shows its public
 * half as a code. The sending device reads the code and encrypts for it, with a key pair of its
 * own made for this file, and with the vault's combination: the key of the file is derived from
 * both the X25519 agreement and an Argon2id key of the combination. So the file opens only on
 * the device that showed the code, and there only with the combination. The device's own
 * installation secret is not part of it: it does not leave the device it belongs to.
 *
 * Layout: a header in the clear (`HMTRANSFER`, a version byte, the sender's public key, the
 * receiver's public key, a random salt), then one blob (`BlobCipher`) holding the contents one
 * after the other, the thumbnails, and at the end a manifest that says where each is and the
 * length of the manifest in its last eight bytes.
 */
object Transfer {
    const val fileExtension = "hidemine"

    /** The type the iOS app declares for the file. */
    const val typeIdentifier = "fm.tractor.hidemine.transfer"

    internal val magic: ByteArray = "HMTRANSFER".toByteArray(Charsets.US_ASCII)
    internal const val version: Byte = 1
    internal const val saltSize = 16
    internal const val keySize = 32
    internal val headerSize: Int get() = magic.size + 1 + keySize * 2 + saltSize
    internal const val codePrefix = "hidemine-transfer:1:"

    /** Swift's `Transfer.TransferError`. */
    sealed class TransferException(message: String) : Exception(message) {
        /** Not a transfer file, or one cut short. */
        class NotATransfer : TransferException("Not a transfer file")

        /** Made by a newer version of the app. */
        class UnsupportedVersion : TransferException("Made by a newer version of the app")

        /** Made for another device's code, or for this device's code of another time. */
        class NotForThisDevice : TransferException("Made for another device")

        /** The combination does not open it. */
        class WrongCombination : TransferException("Wrong combination")

        /** The code is not one the app shows. */
        class InvalidCode : TransferException("Invalid code")

        override fun equals(other: Any?): Boolean = other is TransferException && other::class == this::class
        override fun hashCode(): Int = this::class.hashCode()
    }

    // The receiving device's code

    /**
     * The receiving device's half: a key pair for one transfer. `Invitation()` makes a new one;
     * `Invitation(rawRepresentation)` takes back a kept private key (32 bytes, else
     * `CryptoException.IncorrectKeySize`).
     */
    class Invitation(rawRepresentation: ByteArray = X25519.generatePrivateKey()) {
        /** The private key, raw (Swift's `privateKey.rawRepresentation`). */
        val rawRepresentation: ByteArray = rawRepresentation.copyOf()
        val privateKey: ByteArray get() = rawRepresentation
        val publicKey: ByteArray = X25519.publicKey(this.rawRepresentation)

        /** What the receiving device shows, as a QR code or as text. */
        val code: String get() = codePrefix + base64URL(publicKey)
    }

    /** The public key in a code, if it is one. */
    fun publicKey(fromCode: String): ByteArray? {
        val trimmed = fromCode.trimmingScalars(::isFoundationWhitespaceOrNewline)
        if (!trimmed.startsWith(codePrefix)) return null
        val data = data(base64URL = trimmed.substring(codePrefix.length)) ?: return null
        return if (data.size == keySize) data else null
    }

    // What a file holds

    internal data class Manifest(val name: String?, val items: List<Item>) {
        /**
         * Checked before anything is received: every piece lies within the content (which ends
         * where the manifest begins), each item appears once, every parent is a folder listed
         * before it, and the sizes add up without overflowing.
         */
        fun isWellFormed(contentEnd: Long): Boolean {
            fun fits(offset: Long, length: Long): Boolean =
                offset >= 0 && length >= 0 && offset <= contentEnd && length <= contentEnd - offset
            val seen = HashSet<String>()
            val folders = HashSet<String>()
            var total = 0L
            for (item in items) {
                if (!seen.add(item.id)) return false
                if (item.parentID != null && item.parentID !in folders) return false
                if (item.isFolder) {
                    folders.add(item.id)
                    continue
                }
                if (!fits(item.offset, item.length)) return false
                if (item.thumbOffset != null && item.thumbLength != null) {
                    if (!fits(item.thumbOffset, item.thumbLength.toLong())) return false
                }
                total = try {
                    Math.addExact(total, item.length)
                } catch (e: ArithmeticException) {
                    return false
                }
            }
            return true
        }

        data class Item(
            val id: String,
            val parentID: String?,
            val name: String,
            val isFolder: Boolean,
            val createdAt: Timestamp,
            val modifiedAt: Timestamp,
            val offset: Long,
            val length: Long,
            val thumbOffset: Long? = null,
            val thumbLength: Int? = null,
            val pixelWidth: Int? = null,
            val pixelHeight: Int? = null,
            val duration: Double? = null,
        )

        /** As Swift's `JSONEncoder` writes it: absent optionals left out. */
        fun encoded(): ByteArray {
            val root = LinkedHashMap<String, Any?>()
            if (name != null) root["name"] = name
            root["items"] = items.map { item ->
                val fields = LinkedHashMap<String, Any?>()
                fields["id"] = item.id
                if (item.parentID != null) fields["parentID"] = item.parentID
                fields["name"] = item.name
                fields["isFolder"] = item.isFolder
                fields["createdAt"] = item.createdAt.seconds
                fields["modifiedAt"] = item.modifiedAt.seconds
                fields["offset"] = item.offset
                fields["length"] = item.length
                if (item.thumbOffset != null) fields["thumbOffset"] = item.thumbOffset
                if (item.thumbLength != null) fields["thumbLength"] = item.thumbLength
                if (item.pixelWidth != null) fields["pixelWidth"] = item.pixelWidth
                if (item.pixelHeight != null) fields["pixelHeight"] = item.pixelHeight
                if (item.duration != null) fields["duration"] = item.duration
                fields
            }
            return Json.encode(root)
        }

        companion object {
            /**
             * As Swift's `JSONDecoder` reads it: required keys present and not null, optional ones
             * missing or null, unknown keys ignored. Throws `JsonException` otherwise.
             */
            fun decode(data: ByteArray): Manifest {
                val root = Json.Fields(Json.parseObject(data))
                return Manifest(
                    name = root.optionalString("name"),
                    items = root.objects("items").map { item ->
                        Item(
                            id = item.string("id"),
                            parentID = item.optionalString("parentID"),
                            name = item.string("name"),
                            isFolder = item.boolean("isFolder"),
                            createdAt = Timestamp(item.double("createdAt")),
                            modifiedAt = Timestamp(item.double("modifiedAt")),
                            offset = item.long("offset"),
                            length = item.long("length"),
                            thumbOffset = item.optionalLong("thumbOffset"),
                            thumbLength = item.optionalInt("thumbLength"),
                            pixelWidth = item.optionalInt("pixelWidth"),
                            pixelHeight = item.optionalInt("pixelHeight"),
                            duration = item.optionalDouble("duration"),
                        )
                    },
                )
            }
        }
    }

    data class Summary(val files: Int, val folders: Int, val bytes: Long)

    fun summary(of: Vault): Summary {
        val entries = of.allEntries()
        val files = entries.filter { !it.isFolder }
        return Summary(files = files.size, folders = entries.size - files.size, bytes = files.sumOf { it.size })
    }

    // Sending

    /**
     * Writes everything `vault` holds into a transfer file at `to`, for the device whose code
     * this is. `progress` goes from 0 to 1.
     */
    fun export(
        vault: Vault, combination: Combination, forCode: String, to: File,
        parameters: KDFParameters = KDFParameters.v1, progress: ((Double) -> Unit)? = null,
    ) {
        val target = publicKey(fromCode = forCode) ?: throw TransferException.InvalidCode()
        val ephemeral = X25519.generatePrivateKey()
        val salt = SecureRandom.data(saltSize)
        val sender = X25519.publicKey(ephemeral)
        // A low-order key makes no secret; CryptoKit refuses it as well.
        val shared = try {
            X25519.sharedSecret(ephemeral, target)
        } catch (e: CryptoException.KeyAgreementFailed) {
            throw TransferException.InvalidCode()
        } finally {
            ephemeral.fill(0)
        }
        val key = fileKey(
            shared = shared, combination = combination, salt = salt,
            sender = sender, receiver = target, parameters = parameters,
        ).also { shared.fill(0) }
        val header = magic + byteArrayOf(version) + sender + target + salt

        // Folders first, each before what is in it, so that the receiver can make them in order.
        val all = vault.allEntries()
        val ordered = ArrayList<VaultEntry>()
        val parents = ArrayDeque<String?>()
        parents.addLast(null)
        while (parents.isNotEmpty()) {
            val parent = parents.removeFirst()
            val children = all.filter { it.parentID == parent }
                .sortedWith { a, b ->
                    val byKind = (if (a.isFolder) 0 else 1).compareTo(if (b.isFolder) 0 else 1)
                    if (byKind != 0) byKind else swiftCompare(a.name, b.name)
                }
            ordered += children
            children.filter { it.isFolder }.forEach { parents.addLast(it.id) }
        }
        val total = maxOf(1L, ordered.sumOf { it.size })
        ContentStream(vault, ordered, vault.name) { written ->
            progress?.invoke(minOf(1.0, written.toDouble() / total.toDouble()))
        }.use { stream ->
            try {
                BlobCipher.encrypt(to = to, key = key, progress = null, header = header) { stream.next() }
            } finally {
                key.fill(0)
            }
        }
        progress?.invoke(1.0)
    }

    /** Swift's `String <`: by Unicode scalars of the canonically composed text. */
    private fun swiftCompare(a: String, b: String): Int {
        val x = Normalizer.normalize(a, Normalizer.Form.NFC)
        val y = Normalizer.normalize(b, Normalizer.Form.NFC)
        var i = 0
        var j = 0
        while (i < x.length && j < y.length) {
            val p = x.codePointAt(i)
            val q = y.codePointAt(j)
            if (p != q) return p.compareTo(q)
            i += Character.charCount(p)
            j += Character.charCount(q)
        }
        return (x.length - i).compareTo(y.length - j)
    }

    /**
     * Hands the contents over in pieces of the blob cipher's chunk size: each file's bytes, then
     * the thumbnails, then the manifest and its length. Offsets are taken as it goes.
     */
    private class ContentStream(
        private val vault: Vault,
        private val entries: List<VaultEntry>,
        private val name: String?,
        private val progress: (Long) -> Unit,
    ) : Closeable {
        private val items = ArrayList<Manifest.Item>()
        private var pending = ByteArray(0)
        private var position = 0L
        private var contentBytes = 0L
        private var index = 0
        private var reader: BlobCipher.Reader? = null
        private var readOffset = 0L
        private var phase = Phase.CONTENTS

        private enum class Phase { CONTENTS, THUMBNAILS, MANIFEST, DONE }

        fun next(): ByteArray {
            while (pending.size < BlobCipher.chunkSize) {
                val piece = nextPiece() ?: break
                if (piece.isNotEmpty()) pending += piece
            }
            val count = minOf(BlobCipher.chunkSize, pending.size)
            val chunk = pending.copyOfRange(0, count)
            pending = pending.copyOfRange(count, pending.size)
            return chunk
        }

        override fun close() {
            reader?.close()
            reader = null
        }

        private fun nextPiece(): ByteArray? {
            when (phase) {
                Phase.CONTENTS -> {
                    val current = reader
                    if (current != null) {
                        if (readOffset < current.plainSize) {
                            val piece = current.read(offset = readOffset, length = BlobCipher.chunkSize)
                            readOffset += piece.size
                            position += piece.size
                            contentBytes += piece.size
                            progress(contentBytes)
                            return piece
                        }
                        current.close()
                        reader = null
                        index += 1
                        return ByteArray(0)
                    }
                    if (index >= entries.size) {
                        phase = Phase.THUMBNAILS
                        index = 0
                        return ByteArray(0)
                    }
                    val entry = entries[index]
                    items.add(
                        Manifest.Item(
                            id = entry.id, parentID = entry.parentID, name = entry.name, isFolder = entry.isFolder,
                            createdAt = entry.createdAt, modifiedAt = entry.modifiedAt, offset = position, length = 0,
                            pixelWidth = entry.pixelWidth, pixelHeight = entry.pixelHeight, duration = entry.duration,
                        ),
                    )
                    if (entry.isFolder) {
                        index += 1
                        return ByteArray(0)
                    }
                    val opened = vault.reader(entry.id)
                    items[items.size - 1] = items[items.size - 1].copy(length = opened.plainSize)
                    reader = opened
                    readOffset = 0
                    return ByteArray(0)
                }
                Phase.THUMBNAILS -> {
                    if (index >= entries.size) {
                        phase = Phase.MANIFEST
                        return ByteArray(0)
                    }
                    try {
                        val thumbnail = vault.thumbnailData(entries[index].id)
                        if (thumbnail == null || thumbnail.isEmpty()) return ByteArray(0)
                        items[index] = items[index].copy(thumbOffset = position, thumbLength = thumbnail.size)
                        position += thumbnail.size
                        return thumbnail
                    } finally {
                        index += 1
                    }
                }
                Phase.MANIFEST -> {
                    phase = Phase.DONE
                    val encoded = Manifest(name = name, items = items).encoded()
                    val length = ByteArray(8)
                    for (i in 0 until 8) length[i] = (encoded.size.toLong() ushr (56 - 8 * i)).toByte()
                    return encoded + length
                }
                Phase.DONE -> return null
            }
        }
    }

    // Receiving

    /**
     * A transfer file opened with its key: what it holds, ready to be received. It keeps the file
     * open: close it when done.
     */
    class Package internal constructor(internal val manifest: Manifest, internal val reader: BlobCipher.Reader) : Closeable {
        val name: String? = manifest.name

        val summary: Summary
            get() {
                val files = manifest.items.filter { !it.isFolder }
                return Summary(files = files.size, folders = manifest.items.size - files.size, bytes = files.sumOf { it.length })
            }

        override fun close() = reader.close()
    }

    /** True for a file that starts like a transfer file. */
    fun isTransfer(url: File): Boolean = try {
        FileInputStream(url).use { it.read(upToCount = magic.size) }.contentEquals(magic)
    } catch (e: IOException) {
        false
    }

    /** Opens a transfer file with this device's invitation and the combination. */
    fun open(url: File, invitation: Invitation, combination: Combination, parameters: KDFParameters = KDFParameters.v1): Package {
        val header = try {
            FileInputStream(url).use { input ->
                try {
                    input.read(upToCount = headerSize)
                } catch (e: IOException) {
                    ByteArray(0)
                }
            }
        } catch (e: IOException) {
            throw TransferException.NotATransfer()
        }
        if (header.size != headerSize || !header.copyOfRange(0, magic.size).contentEquals(magic)) {
            throw TransferException.NotATransfer()
        }
        var cursor = magic.size
        if (header[cursor] != version) throw TransferException.UnsupportedVersion()
        cursor += 1
        val sender = header.copyOfRange(cursor, cursor + keySize)
        cursor += keySize
        val receiver = header.copyOfRange(cursor, cursor + keySize)
        cursor += keySize
        val salt = header.copyOfRange(cursor, cursor + saltSize)
        if (!receiver.contentEquals(invitation.publicKey)) throw TransferException.NotForThisDevice()
        val shared = try {
            X25519.sharedSecret(invitation.privateKey, sender)
        } catch (e: CryptoException.KeyAgreementFailed) {
            // A low-order sender key: no file this app makes.
            throw TransferException.NotATransfer()
        }
        val key = fileKey(
            shared = shared, combination = combination, salt = salt,
            sender = sender, receiver = receiver, parameters = parameters,
        ).also { shared.fill(0) }
        val reader = try {
            BlobCipher.Reader(url, key, headerSize.toLong())
        } catch (e: Exception) {
            throw TransferException.NotATransfer()
        } finally {
            key.fill(0)
        }
        try {
            // The last eight bytes say how long the manifest before them is. A wrong key fails
            // here, on the first chunk that is read.
            val lengthData = try {
                reader.read(offset = reader.plainSize - 8, length = 8)
            } catch (e: CryptoException.AuthenticationFailed) {
                throw TransferException.WrongCombination()
            } catch (e: Exception) {
                throw TransferException.NotATransfer()
            }
            if (lengthData.size != 8) throw TransferException.NotATransfer()
            var stated = 0L
            for (byte in lengthData) stated = (stated shl 8) or (byte.toLong() and 0xff)
            // Read exactly: a length that doesn't fit is a damaged file, not a crash. (A
            // manifest over 2 GB, which Swift would try to read, cannot be held here.)
            if (stated <= 0 || stated > reader.plainSize - 8 || stated > Int.MAX_VALUE - 8) {
                throw TransferException.NotATransfer()
            }
            val contentEnd = reader.plainSize - 8 - stated
            val encoded = reader.read(offset = contentEnd, length = stated.toInt())
            val manifest = try {
                Manifest.decode(encoded)
            } catch (e: JsonException) {
                throw TransferException.NotATransfer()
            }
            if (!manifest.isWellFormed(contentEnd = contentEnd)) throw TransferException.NotATransfer()
            return Package(manifest, reader)
        } catch (e: Throwable) {
            reader.close()
            throw e
        }
    }

    /**
     * Adds what the package holds to `into`: at its top level if the vault is empty (which then
     * takes the package's name, if it has none), otherwise into a new folder named `folderName`.
     * All or nothing: every file is encrypted into storage first, each read back and compared,
     * and then the entries, their folders and the name are added in one write of the index.
     * If anything fails, nothing is added and what was stored is taken away again, so that
     * receiving again adds each file once. Returns how many files were added. `progress` goes
     * from 0 to 1.
     */
    fun receive(pkg: Package, into: Vault, folderName: String, progress: ((Double) -> Unit)? = null): Int {
        val vault = into
        val items = pkg.manifest.items
        val total = maxOf(1L, items.sumOf { if (it.isFolder) 0L else it.length })
        var done = 0L
        val staged = ArrayList<Vault.StagedFile>()
        val entries = ArrayList<Vault.StagedEntry>()
        // Noted before anything is stored, so that nothing is left that no index knows of.
        val reserved = vault.beginStaging(items.count { !it.isFolder })
        try {
            for (item in items) {
                var thumbnail: ByteArray? = null
                if (!item.isFolder && item.thumbOffset != null && item.thumbLength != null && item.thumbLength > 0) {
                    thumbnail = pkg.reader.read(offset = item.thumbOffset, length = item.thumbLength)
                }
                var position = 0L
                val file = if (item.isFolder) {
                    null
                } else {
                    vault.stage(reserved[staged.size], thumbnail) {
                        if (position >= item.length) {
                            ByteArray(0)
                        } else {
                            val piece = pkg.reader.read(
                                offset = item.offset + position,
                                length = minOf(BlobCipher.chunkSize.toLong(), item.length - position).toInt(),
                            )
                            if (piece.isEmpty()) throw TransferException.NotATransfer()
                            position += piece.size
                            progress?.invoke(minOf(1.0, (done + position).toDouble() / total.toDouble()))
                            piece
                        }
                    }
                }
                if (file != null) staged.add(file)
                entries.add(
                    Vault.StagedEntry(
                        key = item.id, parent = item.parentID, name = item.name, file = file,
                        createdAt = item.createdAt, modifiedAt = item.modifiedAt,
                        pixelWidth = item.pixelWidth, pixelHeight = item.pixelHeight, duration = item.duration,
                    ),
                )
                if (!item.isFolder) done += item.length
            }
        } catch (e: Throwable) {
            vault.discardStaged(staged, reserved)
            throw e
        }
        val added = vault.commitStaged(entries, reserved, pkg.name, folderName)
        progress?.invoke(1.0)
        return added
    }

    // Keys

    internal fun fileKey(
        shared: ByteArray, combination: Combination, salt: ByteArray, sender: ByteArray, receiver: ByteArray,
        parameters: KDFParameters,
    ): ByteArray {
        val combinationKey = KeyDerivation.argon2id(
            password = combination.keyMaterial, salt = salt, secret = ByteArray(0),
            associatedData = "${KeyDerivation.version}/transfer".toByteArray(), parameters = parameters, outputLength = 32,
        )
        val material = shared + combinationKey
        try {
            return HKDF.deriveKey(
                material, salt = salt,
                info = "${KeyDerivation.version}/transfer".toByteArray() + sender + receiver, length = 32,
            )
        } finally {
            combinationKey.fill(0)
            material.fill(0)
        }
    }

    internal fun base64URL(data: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(data)

    internal fun data(base64URL: String): ByteArray? {
        var base64 = base64URL.replace('-', '+').replace('_', '/')
        while (base64.swiftCharacters().size % 4 != 0) base64 += "="
        return try {
            Base64.getDecoder().decode(base64)
        } catch (e: IllegalArgumentException) {
            null
        }
    }
}

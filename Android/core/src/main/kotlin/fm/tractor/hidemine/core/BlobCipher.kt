package fm.tractor.hidemine.core

import java.io.Closeable
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Port of BlobCipher.swift: chunked authenticated encryption for blobs of any size
 * (android.md 3.4).
 *
 * Layout: `salt (16 bytes) || chunk 0 || chunk 1 || ...` where every chunk is
 * `AES-256-GCM ciphertext || tag (16 bytes)` of up to `chunkSize` plaintext bytes.
 *
 * - A fresh random salt per write derives a one-time subkey (HKDF-SHA256), so a key is never
 *   reused across writes and counter nonces are safe.
 * - The nonce carries the chunk index and a "final chunk" flag, so chunks cannot be reordered,
 *   dropped or truncated without failing authentication.
 * - Chunks are independent, which allows streaming with constant memory and random access.
 *
 * A blob has no header or magic bytes: it is indistinguishable from random data.
 */
object BlobCipher {
    const val chunkSize = 1 shl 20
    internal const val saltSize = 16
    internal const val tagSize = 16
    internal const val sealedChunkSize = chunkSize + tagSize

    /** Swift's `BlobCipher.Progress`: called with the plaintext bytes processed so far. */
    fun interface Progress {
        operator fun invoke(processedPlainBytes: Long)
    }

    // Keys and nonces

    internal fun subkey(key: ByteArray, salt: ByteArray): ByteArray =
        HKDF.deriveKey(key, salt = salt, info = "${KeyDerivation.version}/blob".toByteArray(), length = 32)

    internal fun nonce(index: Long, isFinal: Boolean): ByteArray {
        val bytes = ByteArray(12)
        bytes[3] = if (isFinal) 1 else 0
        for (i in 0 until 8) bytes[4 + i] = (index ushr (56 - 8 * i)).toByte()
        return bytes
    }

    fun randomKey(): ByteArray = SecureRandom.data(32)

    // Sizes

    /** Plaintext size of a blob given its size on disk, or null if the size is not valid. */
    fun plainSize(forCipherSize: Long): Long? {
        val body = forCipherSize - saltSize
        if (body < tagSize) return null
        val sealed = sealedChunkSize.toLong()
        val chunks = maxOf(1L, (body + sealed - 1) / sealed)
        val plain = body - chunks * tagSize
        return if (plain >= 0) plain else null
    }

    // In-memory

    fun encrypt(plaintext: ByteArray, key: ByteArray): ByteArray {
        val salt = SecureRandom.data(saltSize)
        val sub = subkey(key, salt)
        val chunkCount = maxOf(1, ((plaintext.size.toLong() + chunkSize - 1) / chunkSize).toInt())
        val output = ByteArray(saltSize + plaintext.size + chunkCount * tagSize)
        System.arraycopy(salt, 0, output, 0, saltSize)
        var written = saltSize
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        for (i in 0 until chunkCount) {
            val start = i * chunkSize
            val end = minOf(plaintext.size, start + chunkSize)
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(sub, "AES"), GCMParameterSpec(tagSize * 8, nonce(i.toLong(), i == chunkCount - 1)))
            written += cipher.doFinal(plaintext, start, end - start, output, written)
        }
        sub.fill(0)
        return output
    }

    fun decrypt(blob: ByteArray, key: ByteArray): ByteArray {
        val plainSize = plainSize(blob.size.toLong()) ?: throw CryptoException.MalformedBlob()
        val sub = subkey(key, blob.copyOfRange(0, saltSize))
        try {
            val output = ByteArray(plainSize.toInt())
            var written = 0
            var offset = saltSize
            var index = 0L
            do {
                val end = minOf(blob.size.toLong(), offset.toLong() + sealedChunkSize).toInt()
                val plain = open(blob, offset, end - offset, sub, index, isFinal = end == blob.size)
                System.arraycopy(plain, 0, output, written, plain.size)
                written += plain.size
                offset = end
                index += 1
            } while (offset < blob.size)
            return output
        } finally {
            sub.fill(0)
        }
    }

    internal fun open(sealed: ByteArray, key: ByteArray, index: Long, isFinal: Boolean): ByteArray =
        open(sealed, 0, sealed.size, key, index, isFinal)

    private fun open(sealed: ByteArray, offset: Int, length: Int, key: ByteArray, index: Long, isFinal: Boolean): ByteArray {
        if (length < tagSize) throw CryptoException.MalformedBlob()
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(tagSize * 8, nonce(index, isFinal)))
            return cipher.doFinal(sealed, offset, length)
        } catch (e: GeneralSecurityException) {
            throw CryptoException.AuthenticationFailed()
        }
    }

    private fun seal(plain: ByteArray, key: ByteArray, index: Long, isFinal: Boolean): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(tagSize * 8, nonce(index, isFinal)))
        return cipher.doFinal(plain)
    }

    // Streaming

    /** Encrypts a file to `to` with constant memory. Returns the plaintext size. */
    fun encryptFile(at: File, to: File, key: ByteArray, progress: Progress? = null): Long =
        FileInputStream(at).use { input ->
            encrypt(to = to, key = key, progress = progress) { input.read(upToCount = chunkSize) }
        }

    /**
     * Encrypts chunks produced by `nextChunk` (each exactly `chunkSize` bytes except the last,
     * empty to signal the end). Returns the plaintext size. `header` is written in front of the
     * blob as it is (a transfer file's, see `Transfer`); a blob of a vault has none.
     */
    internal fun encrypt(
        to: File, key: ByteArray, progress: Progress?, header: ByteArray = ByteArray(0), nextChunk: () -> ByteArray,
    ): Long {
        FileOutputStream(to).use { output ->
            if (header.isNotEmpty()) output.write(header)

            val salt = SecureRandom.data(saltSize)
            val sub = subkey(key, salt)
            try {
                output.write(salt)

                var total = 0L
                var index = 0L
                var current = nextChunk()
                while (true) {
                    val next = if (current.size == chunkSize) nextChunk() else ByteArray(0)
                    val isFinal = next.isEmpty()
                    output.write(seal(current, sub, index, isFinal))
                    total += current.size
                    index += 1
                    current = next
                    progress?.invoke(total)
                    if (isFinal) break
                }
                return total
            } finally {
                sub.fill(0)
            }
        }
    }

    /** Decrypts a blob file to `to` with constant memory. */
    fun decryptFile(at: File, to: File, key: ByteArray, progress: Progress? = null) {
        FileOutputStream(to).use { output ->
            decryptChunks(at, key) { chunk, total ->
                output.write(chunk)
                progress?.invoke(total)
            }
        }
    }

    /** Re-encrypts a blob under a new key without ever writing plaintext to disk. */
    fun reencryptFile(at: File, oldKey: ByteArray, to: File, newKey: ByteArray, progress: Progress? = null) {
        Reader(at, oldKey).use { reader ->
            var index = 0
            encrypt(to = to, key = newKey, progress = progress) {
                if (index >= reader.chunkCount) {
                    ByteArray(0)
                } else {
                    reader.chunk(index).also { index += 1 }
                }
            }
        }
    }

    private fun decryptChunks(source: File, key: ByteArray, handler: (chunk: ByteArray, totalPlain: Long) -> Unit) {
        Reader(source, key).use { reader ->
            var total = 0L
            for (index in 0 until reader.chunkCount) {
                val chunk = reader.chunk(index)
                total += chunk.size
                handler(chunk, total)
            }
        }
    }

    // Random access

    /**
     * Reads and authenticates arbitrary byte ranges of an encrypted blob file.
     *
     * Swift closes the file when the reader goes away; here it has to be closed (`use`).
     * Safe to use from several threads.
     */
    class Reader internal constructor(url: File, key: ByteArray, offset: Long) : Closeable {
        constructor(url: File, key: ByteArray) : this(url, key, 0)

        val plainSize: Long
        internal val chunkCount: Int
        private val handle = RandomAccessFile(url, "r")
        private val key: ByteArray
        private val cipherSize: Long

        /** Where the blob starts in the file: after a header, in a transfer file. */
        private val base: Long
        private var cachedIndex = -1
        private var cachedChunk = ByteArray(0)

        init {
            try {
                val size = handle.length() - offset
                val plain = if (offset >= 0 && size > 0) plainSize(size) else null
                if (plain == null) throw CryptoException.MalformedBlob()
                base = offset
                cipherSize = size
                plainSize = plain
                chunkCount = maxOf(1L, (plain + chunkSize - 1) / chunkSize).toInt()
                handle.seek(offset)
                val salt = ByteArray(saltSize)
                var filled = 0
                while (filled < saltSize) {
                    val count = handle.read(salt, filled, saltSize - filled)
                    if (count < 0) break
                    filled += count
                }
                if (filled != saltSize) throw CryptoException.MalformedBlob()
                this.key = subkey(key, salt)
            } catch (e: Throwable) {
                handle.close()
                throw e
            }
        }

        override fun close() {
            synchronized(this) { handle.close() }
        }

        /**
         * Decrypted contents of one chunk. The most recent chunk is cached, and the cached array
         * itself is returned: it must not be changed.
         */
        internal fun chunk(index: Int): ByteArray = synchronized(this) {
            if (index == cachedIndex) return cachedChunk
            if (index < 0 || index >= chunkCount) throw CryptoException.MalformedBlob()
            val offset = saltSize.toLong() + index.toLong() * sealedChunkSize
            val length = minOf(sealedChunkSize.toLong(), cipherSize - offset).toInt()
            handle.seek(base + offset)
            val sealed = ByteArray(length)
            var filled = 0
            while (filled < length) {
                val count = handle.read(sealed, filled, length - filled)
                if (count < 0) break
                filled += count
            }
            if (filled != length) throw CryptoException.MalformedBlob()
            val plain = open(sealed, key, index.toLong(), isFinal = index == chunkCount - 1)
            cachedIndex = index
            cachedChunk = plain
            plain
        }

        /** Decrypted bytes in `offset ..< offset + length`, clamped to the end of the blob. */
        fun read(offset: Long, length: Int): ByteArray {
            if (offset < 0 || length <= 0 || offset >= plainSize) return ByteArray(0)
            val end = minOf(plainSize, offset + length)
            val result = ByteArray((end - offset).toInt())
            var written = 0
            var position = offset
            while (position < end) {
                val index = (position / chunkSize).toInt()
                val chunk = chunk(index)
                val inChunk = (position - index.toLong() * chunkSize).toInt()
                val take = minOf(chunk.size - inChunk, (end - position).toInt())
                if (take <= 0) throw CryptoException.MalformedBlob()
                System.arraycopy(chunk, inChunk, result, written, take)
                written += take
                position += take
            }
            return result
        }

        fun readAll(): ByteArray {
            // Swift's Data can hold more; a ByteArray cannot. Larger blobs are read in ranges.
            if (plainSize > Int.MAX_VALUE - 8) throw OutOfMemoryError("Blob too large to read at once")
            return read(offset = 0, length = plainSize.toInt())
        }
    }
}

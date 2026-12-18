package fm.tractor.hidemine.core

import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail

private fun P(vararg indices: Int): Combination =
    Combination(indices = indices.toList()) ?: fail("Invalid test pattern ${indices.toList()}")

/** Port of CryptoTests (HideMineCoreTests.swift). */
class CryptoTests {
    private val directories = ArrayList<File>()

    @AfterTest
    fun tearDown() {
        directories.forEach { it.deleteRecursively() }
    }

    @Test
    fun testArgon2idMatchesRFC9106Vector() {
        val tag = KeyDerivation.argon2id(
            password = ByteArray(32) { 1 }, salt = ByteArray(16) { 2 },
            secret = ByteArray(8) { 3 }, associatedData = ByteArray(12) { 4 },
            parameters = KDFParameters(memoryKiB = 32, iterations = 3, parallelism = 4), outputLength = 32,
        )
        assertEquals("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", tag.toHex())
    }

    @Test
    fun testArgon2idVectorThroughBouncyCastleDirectly() {
        val tag = BouncyCastleArgon2.argon2id(
            password = ByteArray(32) { 1 }, salt = ByteArray(16) { 2 },
            secret = ByteArray(8) { 3 }, associatedData = ByteArray(12) { 4 },
            parameters = KDFParameters(memoryKiB = 32, iterations = 3, parallelism = 4), outputLength = 32,
        )
        assertEquals("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", tag.toHex())
    }

    @Test
    fun testMasterKeyDependsOnPatternAndSecret() {
        val fast = KDFParameters(memoryKiB = 256, iterations = 1, parallelism = 1)
        val secretA = ByteArray(32) { 7 }
        val secretB = ByteArray(32) { 8 }
        val a = KeyDerivation.masterKey(combination = P(0, 1, 6), installSecret = secretA, parameters = fast)
        val again = KeyDerivation.masterKey(combination = P(0, 1, 6), installSecret = secretA, parameters = fast)
        val otherPattern = KeyDerivation.masterKey(combination = P(0, 1, 7), installSecret = secretA, parameters = fast)
        val otherSecret = KeyDerivation.masterKey(combination = P(0, 1, 6), installSecret = secretB, parameters = fast)
        assertContentEquals(a, again)
        assertFalse(a.contentEquals(otherPattern))
        assertFalse(a.contentEquals(otherSecret))
    }

    @Test
    fun testProductionKDFCost() {
        val start = System.nanoTime()
        KeyDerivation.masterKey(combination = P(0, 1, 6), installSecret = ByteArray(32) { 7 })
        val elapsed = (System.nanoTime() - start) / 1e9
        println("Argon2id v1 parameters: ${(elapsed * 1000).toInt()} ms")
        assertTrue(elapsed < 5, "took $elapsed s")
    }

    @Test
    fun testRoundTripAtChunkBoundaries() {
        val key = BlobCipher.randomKey()
        val chunk = BlobCipher.chunkSize
        for (size in listOf(0, 1, 15, chunk - 1, chunk, chunk + 1, 2 * chunk, 2 * chunk + 123)) {
            val plain = SecureRandom.data(size)
            val sealed = BlobCipher.encrypt(plain, key)
            assertEquals(size.toLong(), BlobCipher.plainSize(forCipherSize = sealed.size.toLong()))
            assertContentEquals(plain, BlobCipher.decrypt(sealed, key), "size $size")
        }
    }

    @Test
    fun testEncryptionIsRandomised() {
        val key = BlobCipher.randomKey()
        val plain = "same".toByteArray()
        assertFalse(BlobCipher.encrypt(plain, key).contentEquals(BlobCipher.encrypt(plain, key)))
    }

    @Test
    fun testTamperingAndWrongKeyAreDetected() {
        val key = BlobCipher.randomKey()
        val chunk = BlobCipher.chunkSize
        val sealed = BlobCipher.encrypt(SecureRandom.data(2 * chunk + 10), key)

        val flipped = sealed.copyOf()
        flipped[40] = (flipped[40].toInt() xor 1).toByte()
        assertFailsWith<CryptoException> { BlobCipher.decrypt(flipped, key) }
        assertFailsWith<CryptoException> { BlobCipher.decrypt(sealed, BlobCipher.randomKey()) }

        // Dropping the last chunk leaves a well-formed stream whose new last chunk lacks the final flag.
        val truncated = sealed.copyOfRange(0, 16 + 2 * (chunk + 16))
        assertFailsWith<CryptoException> { BlobCipher.decrypt(truncated, key) }

        // Swapping two full chunks breaks their position binding.
        val swapped = sealed.copyOfRange(0, 16) +
            sealed.copyOfRange(16 + chunk + 16, 16 + 2 * (chunk + 16)) +
            sealed.copyOfRange(16, 16 + chunk + 16) +
            sealed.copyOfRange(16 + 2 * (chunk + 16), sealed.size)
        assertFailsWith<CryptoException> { BlobCipher.decrypt(swapped, key) }

        assertFailsWith<CryptoException> { BlobCipher.decrypt(ByteArray(20), key) }
    }

    @Test
    fun testStreamingMatchesInMemoryAndSupportsRandomAccess() {
        val directory = Files.createTempDirectory("hm-crypto-").toFile().also { directories.add(it) }

        val chunk = BlobCipher.chunkSize
        for (size in listOf(0, 5, chunk, 3 * chunk + 777)) {
            val plain = SecureRandom.data(size)
            val source = File(directory, "plain-$size")
            val sealedURL = File(directory, "sealed-$size")
            val restored = File(directory, "restored-$size")
            source.writeBytes(plain)

            val key = BlobCipher.randomKey()
            assertEquals(size.toLong(), BlobCipher.encryptFile(at = source, to = sealedURL, key = key))
            assertContentEquals(plain, BlobCipher.decrypt(sealedURL.readBytes(), key))
            BlobCipher.decryptFile(at = sealedURL, to = restored, key = key)
            assertContentEquals(plain, restored.readBytes())

            BlobCipher.Reader(url = sealedURL, key = key).use { reader ->
                assertEquals(size.toLong(), reader.plainSize)
                assertContentEquals(plain, reader.readAll())
                if (size > chunk) {
                    val offset = chunk - 100
                    assertContentEquals(plain.copyOfRange(offset, offset + 300), reader.read(offset = offset.toLong(), length = 300))
                    assertContentEquals(plain.copyOfRange(size - 10, size), reader.read(offset = (size - 10).toLong(), length = 500))
                }
            }

            val rekeyed = File(directory, "rekeyed-$size")
            val newKey = BlobCipher.randomKey()
            BlobCipher.reencryptFile(at = sealedURL, oldKey = key, to = rekeyed, newKey = newKey)
            assertContentEquals(plain, BlobCipher.decrypt(rekeyed.readBytes(), newKey))
        }
    }

    // Beyond the Swift tests: the format of android.md 3.4, byte for byte.

    @Test
    fun testFormatOfABlob() {
        val key = ByteArray(32) { it.toByte() }
        // Empty plaintext: salt and one tag, final flag set.
        val empty = BlobCipher.encrypt(ByteArray(0), key)
        assertEquals(32, empty.size)
        assertEquals(0L, BlobCipher.plainSize(forCipherSize = 32))
        assertEquals(null, BlobCipher.plainSize(forCipherSize = 31))

        // A chunk sealed by hand with the documented subkey and nonce opens as part of a blob.
        val salt = ByteArray(16) { (0xA0 + it).toByte() }
        val subkey = HKDF.deriveKey(key, salt = salt, info = "hidemine/v1/blob".toByteArray(), length = 32)
        fun seal(plain: ByteArray, index: Long, final: Boolean): ByteArray {
            val nonce = ByteArray(12)
            nonce[3] = if (final) 1 else 0
            for (i in 0 until 8) nonce[4 + i] = (index ushr (56 - 8 * i)).toByte()
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(subkey, "AES"), javax.crypto.spec.GCMParameterSpec(128, nonce))
            return cipher.doFinal(plain)
        }
        val first = SecureRandom.data(BlobCipher.chunkSize)
        val second = SecureRandom.data(5)
        val blob = salt + seal(first, 0, false) + seal(second, 1, true)
        assertContentEquals(first + second, BlobCipher.decrypt(blob, key))
        // Exactly one full chunk: no empty chunk after it.
        assertContentEquals(first, BlobCipher.decrypt(salt + seal(first, 0, true), key))
        assertEquals(16L + BlobCipher.chunkSize + 16, BlobCipher.encrypt(first, key).size.toLong())
        // A full chunk without the final flag is a blob cut short.
        assertFailsWith<CryptoException.AuthenticationFailed> { BlobCipher.decrypt(salt + seal(first, 0, false), key) }
    }

    @Test
    fun testReaderCachesAndProgressCounts() {
        val directory = Files.createTempDirectory("hm-crypto-").toFile().also { directories.add(it) }
        val plain = SecureRandom.data(2 * BlobCipher.chunkSize + 3)
        val source = File(directory, "plain").also { it.writeBytes(plain) }
        val sealed = File(directory, "sealed")
        val reported = ArrayList<Long>()
        BlobCipher.encryptFile(at = source, to = sealed, key = ByteArray(32), progress = { reported.add(it) })
        assertEquals(listOf(BlobCipher.chunkSize.toLong(), 2L * BlobCipher.chunkSize, plain.size.toLong()), reported)
        reported.clear()
        BlobCipher.decryptFile(at = sealed, to = File(directory, "out"), key = ByteArray(32), progress = { reported.add(it) })
        assertEquals(listOf(BlobCipher.chunkSize.toLong(), 2L * BlobCipher.chunkSize, plain.size.toLong()), reported)

        BlobCipher.Reader(url = sealed, key = ByteArray(32)).use { reader ->
            assertEquals(3, reader.chunkCount)
            assertContentEquals(plain.copyOfRange(10, 20), reader.read(offset = 10, length = 10))
            assertContentEquals(plain.copyOfRange(30, 40), reader.read(offset = 30, length = 10))
            assertEquals(0, reader.read(offset = plain.size.toLong(), length = 10).size)
            assertEquals(0, reader.read(offset = -1, length = 10).size)
        }
        assertFailsWith<CryptoException.AuthenticationFailed> {
            BlobCipher.Reader(url = sealed, key = ByteArray(32) { 1 }).use { it.read(offset = 0, length = 1) }
        }
        val tooShort = File(directory, "short").also { it.writeBytes(ByteArray(31)) }
        assertFailsWith<CryptoException.MalformedBlob> { BlobCipher.Reader(url = tooShort, key = ByteArray(32)) }
    }
}

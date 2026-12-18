package fm.tractor.hidemine.core

import java.security.MessageDigest
import java.security.SecureRandom as JavaSecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Port of `CryptoError` (KeyDerivation.swift). */
sealed class CryptoException(message: String) : Exception(message) {
    class KeyDerivationFailed(val status: Int) : CryptoException("Argon2 failed with status $status")
    class MalformedBlob : CryptoException("Malformed blob")
    class AuthenticationFailed : CryptoException("Authentication failed")
    class RandomGenerationFailed : CryptoException("Random generation failed")

    /** CryptoKit refuses a key of the wrong length (`CryptoKitError.incorrectKeySize`). */
    class IncorrectKeySize : CryptoException("Incorrect key size")

    /** X25519 gave the all-zero secret: the other side's public key is of low order. */
    class KeyAgreementFailed : CryptoException("Key agreement failed")

    override fun equals(other: Any?): Boolean =
        other is CryptoException && other::class == this::class &&
            (this !is KeyDerivationFailed || this.status == (other as KeyDerivationFailed).status)

    override fun hashCode(): Int = this::class.hashCode()
}

/** Argon2id cost parameters. Changing them changes every derived key, so they are versioned. */
data class KDFParameters(val memoryKiB: Int, val iterations: Int, val parallelism: Int) {
    companion object {
        /** 128 MiB, 4 passes, 4 lanes. */
        val v1 = KDFParameters(memoryKiB = 128 * 1024, iterations = 4, parallelism = 4)
    }
}

object KeyDerivation {
    const val version = "hidemine/v1"

    /** The Argon2 implementation: BouncyCastle on the JVM; the app installs `NativeArgon2`. */
    @Volatile
    var argon2: Argon2 = BouncyCastleArgon2

    /** Derives the 256-bit vault master key from a combination (android.md 3.3). */
    fun masterKey(
        combination: Combination,
        installSecret: ByteArray,
        parameters: KDFParameters = KDFParameters.v1,
    ): ByteArray {
        val salt = Hash.sha256("$version/salt".toByteArray() + installSecret).copyOf(16)
        return argon2id(
            password = combination.keyMaterial,
            salt = salt,
            secret = installSecret,
            associatedData = "$version/master".toByteArray(),
            parameters = parameters,
            outputLength = 32,
        )
    }

    /** Raw Argon2id, exposed so the implementation can be checked against published test vectors. */
    fun argon2id(
        password: ByteArray, salt: ByteArray, secret: ByteArray, associatedData: ByteArray,
        parameters: KDFParameters, outputLength: Int,
    ): ByteArray {
        val pwd = password.copyOf()
        val sec = secret.copyOf()
        try {
            return argon2.argon2id(pwd, salt, sec, associatedData, parameters, outputLength)
        } finally {
            pwd.fill(0)
            sec.fill(0)
        }
    }
}

/** Keys derived from a vault master key. */
class VaultKeys(
    /** Name of the blob holding the encrypted vault index. Only derivable with the combination. */
    val locator: String,
    /** Key that encrypts the vault index. */
    val indexKey: ByteArray,
) {
    companion object {
        fun fromMaster(master: ByteArray) = VaultKeys(
            locator = BlobID.string(HKDF.deriveKey(master, info = "${KeyDerivation.version}/locator".toByteArray(), length = BlobID.byteCount)),
            indexKey = HKDF.deriveKey(master, info = "${KeyDerivation.version}/index".toByteArray(), length = 32),
        )
    }
}

/**
 * Blob names are 128-bit values rendered as hex. Index blobs and content blobs are named the same
 * way, so nothing on disk tells them apart.
 */
object BlobID {
    const val byteCount = 16

    fun string(data: ByteArray): String = data.toHex()

    fun random(): String = string(SecureRandom.data(byteCount))

    /** 32 lowercase hex characters. */
    fun isValid(name: String): Boolean =
        name.length == byteCount * 2 && name.all { it in '0'..'9' || it in 'a'..'f' }
}

object SecureRandom {
    private val random = JavaSecureRandom()

    fun data(count: Int): ByteArray = ByteArray(count).also { random.nextBytes(it) }
}

/** HKDF-SHA256 (RFC 5869). An empty salt is treated as 32 zero bytes, as CryptoKit does. */
object HKDF {
    fun deriveKey(ikm: ByteArray, salt: ByteArray = ByteArray(0), info: ByteArray, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(if (salt.isEmpty()) ByteArray(32) else salt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        val output = ByteArray(length)
        var previous = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < length) {
            mac.update(previous)
            mac.update(info)
            mac.update(counter.toByte())
            previous = mac.doFinal()
            val count = minOf(previous.size, length - offset)
            System.arraycopy(previous, 0, output, offset, count)
            offset += count
            counter++
        }
        prk.fill(0)
        return output
    }
}

object Hash {
    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)
}

fun ByteArray.toHex(): String {
    val digits = "0123456789abcdef"
    val chars = CharArray(size * 2)
    for (i in indices) {
        val v = this[i].toInt() and 0xff
        chars[i * 2] = digits[v ushr 4]
        chars[i * 2 + 1] = digits[v and 0x0f]
    }
    return String(chars)
}

fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0) { "Odd hex length" }
    return ByteArray(length / 2) { i -> substring(i * 2, i * 2 + 2).toInt(16).toByte() }
}

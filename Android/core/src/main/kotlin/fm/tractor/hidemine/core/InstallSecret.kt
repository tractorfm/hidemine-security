package fm.tractor.hidemine.core

import java.util.Locale

/**
 * The platform-independent part of InstallSecretStore.swift (android.md 3.2): the 32-byte
 * installation secret, and the name each one is kept under. The store itself is platform code
 * (iOS: Keychain; Android: Keystore-wrapped files, android.md 5.2).
 */
object InstallSecret {
    const val size = 32

    /** A new secret. */
    fun generate(): ByteArray = SecureRandom.data(size)

    /**
     * The account a new secret is kept under: `%012d-<32 hex>`, Unix seconds then random, so
     * that names sort by creation time and every device agrees on which secret is the oldest.
     */
    fun accountName(unixSeconds: Long = System.currentTimeMillis() / 1000, random: String = BlobID.random()): String =
        String.format(Locale.ROOT, "%012d-%s", unixSeconds, random)

    /** Secrets by account name, oldest first, as `KeychainSecretStore.load` returns them; only 32-byte ones. */
    fun oldestFirst(secrets: Map<String, ByteArray>): List<ByteArray> =
        secrets.entries.filter { it.value.size == size }.sortedBy { it.key }.map { it.value }
}

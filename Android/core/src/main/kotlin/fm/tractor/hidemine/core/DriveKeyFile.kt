package fm.tractor.hidemine.core

import java.util.Base64

/**
 * The Drive key file, named `key` in the Drive app data folder (android.md 3.11): every
 * installation secret, and the pressure hideout's pattern, sealed as a blob (3.4) under
 * `RecoveryPhrase.recoveryKey`. Its plaintext is UTF-8 JSON:
 *
 * ```
 * {
 *   "version": 1,
 *   "secrets": [ { "account": "001733412000-9f86…", "secret": "<base64, 32 bytes>" } ],
 *   "pressure": { "pattern": "<base64 of the dot bytes>", "changedAt": 786643200.0 }
 * }
 * ```
 *
 * - `secrets` are sorted by account, so oldest first.
 * - `pressure` is absent until one is set; its `pattern` is null once it was removed.
 * - Keys this version does not know are kept when the file is written again, at the top level,
 *   in each secret and in the pressure entry.
 * - A file of a higher `version` is read, but not written: [encoded] refuses it.
 * - Merging ([merged]) is the union of the secrets by account and the pressure entry with the
 *   later `changedAt`. A secret is never taken out except by deleting the whole file.
 */
class DriveKeyFile(
    secrets: List<Secret> = emptyList(),
    val pressure: Pressure? = null,
    val version: Int = currentVersion,
    /** Top-level keys this version does not know, kept as they were read. */
    val unknownKeys: Map<String, Any?> = emptyMap(),
) {
    /** The secrets, one per account, sorted by account: oldest first. */
    val secrets: List<Secret> = secrets.distinctBy { it.account }.sortedBy { it.account }

    class Secret(val account: String, val secret: ByteArray, val unknownKeys: Map<String, Any?> = emptyMap()) {
        override fun equals(other: Any?): Boolean =
            other is Secret && other.account == account && other.secret.contentEquals(secret) && other.unknownKeys == unknownKeys

        override fun hashCode(): Int = account.hashCode() * 31 + secret.contentHashCode()
        override fun toString(): String = "Secret($account)"
    }

    /** The pressure hideout's pattern (its key material, one byte per dot), or null once removed. */
    class Pressure(val pattern: ByteArray?, val changedAt: Timestamp, val unknownKeys: Map<String, Any?> = emptyMap()) {
        /** The pattern as a combination, if there is one and it keeps to the rules. */
        val combination: Combination? get() = pattern?.let { bytes -> Combination(indices = bytes.map { it.toInt() and 0xff }) }

        override fun equals(other: Any?): Boolean =
            other is Pressure && other.changedAt == changedAt && other.unknownKeys == unknownKeys &&
                (if (pattern == null) other.pattern == null else other.pattern != null && other.pattern.contentEquals(pattern))

        override fun hashCode(): Int = changedAt.hashCode() * 31 + (pattern?.contentHashCode() ?: 0)
        override fun toString(): String = "Pressure(${if (pattern == null) "removed" else "${pattern.size} dots"}, $changedAt)"

        companion object {
            fun of(combination: Combination?, changedAt: Timestamp = Timestamp.now()) = Pressure(combination?.keyMaterial, changedAt)
        }
    }

    sealed class DriveKeyFileException(message: String) : Exception(message) {
        /** Not a key file this app can read: not JSON, or a key missing or of the wrong type. */
        class Malformed(val reason: String) : DriveKeyFileException("Malformed key file: $reason")

        /** Written by a later version of the app: read, but not to be written over. */
        class NewerVersion(val version: Int) : DriveKeyFileException("Key file version $version")

        override fun equals(other: Any?): Boolean = when (this) {
            is Malformed -> other is Malformed
            is NewerVersion -> other is NewerVersion && other.version == version
        }

        override fun hashCode(): Int = this::class.hashCode()
    }

    /** False for a file a later version of the app wrote. */
    val isWritable: Boolean get() = version <= currentVersion

    /**
     * This file with that one folded in: the union of the secrets by account (this file's entry
     * kept when both have one), the pressure entry with the later `changedAt` (this one's when
     * they are equal), unknown keys of both, and the higher version.
     */
    fun merged(with: DriveKeyFile): DriveKeyFile {
        val byAccount = LinkedHashMap<String, Secret>()
        for (secret in secrets + with.secrets) byAccount.putIfAbsent(secret.account, secret)
        val laterPressure = when {
            pressure == null -> with.pressure
            with.pressure == null -> pressure
            with.pressure.changedAt > pressure.changedAt -> with.pressure
            else -> pressure
        }
        return DriveKeyFile(
            secrets = byAccount.values.toList(),
            pressure = laterPressure,
            version = maxOf(version, with.version),
            unknownKeys = with.unknownKeys + unknownKeys,
        )
    }

    /** A phone's own secrets folded in (`account` → 32 bytes). */
    fun merged(secrets: Map<String, ByteArray>): DriveKeyFile =
        merged(DriveKeyFile(secrets = secrets.map { Secret(it.key, it.value) }, version = version))

    /** The pressure pattern set (or removed, with null) at `changedAt`, if that is later than what is there. */
    fun withPressure(pattern: ByteArray?, changedAt: Timestamp): DriveKeyFile =
        merged(DriveKeyFile(pressure = Pressure(pattern, changedAt), version = version))

    /** The plaintext JSON. Throws `NewerVersion` for a file a later version wrote. */
    fun encoded(): ByteArray {
        if (!isWritable) throw DriveKeyFileException.NewerVersion(version)
        val root = LinkedHashMap<String, Any?>()
        root["version"] = currentVersion
        root["secrets"] = secrets.map { secret ->
            LinkedHashMap<String, Any?>().apply {
                put("account", secret.account)
                put("secret", Base64.getEncoder().encodeToString(secret.secret))
                for ((key, value) in secret.unknownKeys) if (key !in this) put(key, value)
            }
        }
        pressure?.let { pressure ->
            root["pressure"] = LinkedHashMap<String, Any?>().apply {
                put("pattern", pressure.pattern?.let { Base64.getEncoder().encodeToString(it) })
                put("changedAt", pressure.changedAt.seconds)
                for ((key, value) in pressure.unknownKeys) if (key !in this) put(key, value)
            }
        }
        for ((key, value) in unknownKeys) if (key !in root) root[key] = value
        return Json.encode(root)
    }

    /** The file as stored: a blob under the recovery key. */
    fun sealed(recoveryKey: ByteArray): ByteArray = BlobCipher.encrypt(encoded(), recoveryKey)

    override fun equals(other: Any?): Boolean =
        other is DriveKeyFile && other.version == version && other.secrets == secrets && other.pressure == pressure &&
            other.unknownKeys == unknownKeys

    override fun hashCode(): Int = secrets.hashCode() * 31 + (pressure?.hashCode() ?: 0)

    override fun toString(): String = "DriveKeyFile(version=$version, secrets=$secrets, pressure=$pressure)"

    companion object {
        const val currentVersion = 1

        /** Its name in the Drive app data folder. */
        const val fileName = "key"

        private val knownKeys = setOf("version", "secrets", "pressure")

        /** Reads the plaintext JSON, of any version. */
        fun decode(data: ByteArray): DriveKeyFile {
            fun malformed(reason: String): Nothing = throw DriveKeyFileException.Malformed(reason)
            try {
                val root = Json.Fields(Json.parseObject(data))
                val version = root.int("version")
                if (version < 1) malformed("version $version")
                val secrets = root.objects("secrets").map { entry ->
                    val secret = base64(entry.string("secret")) ?: malformed("secret not base64")
                    if (secret.size != InstallSecret.size) malformed("secret of ${secret.size} bytes")
                    Secret(entry.string("account"), secret, entry.map.filterKeys { it != "account" && it != "secret" })
                }
                val pressure = root.optionalFields("pressure")?.let { entry ->
                    val pattern = entry.optionalString("pattern")?.let { base64(it) ?: malformed("pattern not base64") }
                    Pressure(pattern, Timestamp(entry.double("changedAt")), entry.map.filterKeys { it != "pattern" && it != "changedAt" })
                }
                return DriveKeyFile(secrets, pressure, version, root.map.filterKeys { it !in knownKeys })
            } catch (e: JsonException) {
                malformed(e.message ?: "not JSON")
            }
        }

        /**
         * Opens the stored file with the recovery key. A wrong key (another phrase) fails with
         * `CryptoException.AuthenticationFailed`.
         */
        fun open(sealed: ByteArray, recoveryKey: ByteArray): DriveKeyFile = decode(BlobCipher.decrypt(sealed, recoveryKey))

        private fun base64(text: String): ByteArray? = try {
            Base64.getDecoder().decode(text)
        } catch (e: IllegalArgumentException) {
            null
        }
    }
}

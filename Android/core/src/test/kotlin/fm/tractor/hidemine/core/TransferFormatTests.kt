package fm.tractor.hidemine.core

import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

private fun P(vararg indices: Int): Combination =
    Combination(indices = indices.toList()) ?: fail("Invalid test pattern ${indices.toList()}")

/**
 * The transfer file of android.md 3.8, byte for byte, without a vault (the transfer tests of
 * VaultTests cover sending and receiving whole vaults).
 */
class TransferFormatTests {
    private val fast = KDFParameters(memoryKiB = 256, iterations = 1, parallelism = 1)
    private val root: File = Files.createTempDirectory("hm-transfer-").toFile()

    @AfterTest
    fun tearDown() {
        root.deleteRecursively()
    }

    /** A transfer file made by hand, as Swift's `testTransferRefusesLengthsThatDoNotFit` makes one. */
    private fun transfer(
        invitation: Transfer.Invitation, content: ByteArray, name: String, combination: Combination = P(0, 1, 6),
        version: Byte = Transfer.version, sender: ByteArray? = null,
    ): File {
        val ephemeral = X25519.generatePrivateKey()
        val salt = SecureRandom.data(Transfer.saltSize)
        val senderPublic = sender ?: X25519.publicKey(ephemeral)
        val receiver = invitation.publicKey
        val key = Transfer.fileKey(
            shared = if (sender == null) X25519.sharedSecret(ephemeral, receiver) else ByteArray(32),
            combination = combination, salt = salt, sender = senderPublic, receiver = receiver, parameters = fast,
        )
        val url = File(root, name)
        val pieces = ArrayDeque(content.toList().chunked(BlobCipher.chunkSize).map { it.toByteArray() })
        BlobCipher.encrypt(to = url, key = key, progress = null, header = Transfer.magic + byteArrayOf(version) + senderPublic + receiver + salt) {
            pieces.removeFirstOrNull() ?: ByteArray(0)
        }
        return url
    }

    private fun length(value: Long): ByteArray = ByteArray(8) { (value ushr (56 - 8 * it)).toByte() }

    private fun assertTransferError(expected: Transfer.TransferException, body: () -> Unit) {
        assertEquals<Any>(expected, assertFailsWith<Transfer.TransferException> { body() })
    }

    @Test
    fun testInvitationCode() {
        val invitation = Transfer.Invitation()
        val code = invitation.code
        assertTrue(code.startsWith("hidemine-transfer:1:"))
        assertEquals(20 + 43, code.length)
        assertTrue(code.substring(20).all { it.isLetterOrDigit() || it == '-' || it == '_' })
        assertContentEquals(invitation.publicKey, Transfer.publicKey(fromCode = code))
        assertContentEquals(invitation.publicKey, Transfer.publicKey(fromCode = "\n  $code \t\n"))
        assertNull(Transfer.publicKey(fromCode = "hidemine-transfer:1:abc"))
        assertNull(Transfer.publicKey(fromCode = "hidemine-transfer:2:" + code.substring(20)))
        assertNull(Transfer.publicKey(fromCode = code + "AAAA"))
        assertNull(Transfer.publicKey(fromCode = code.dropLast(1) + "!"))
        assertNull(Transfer.publicKey(fromCode = "nonsense"))

        // Kept and taken back.
        val kept = Transfer.Invitation(rawRepresentation = invitation.rawRepresentation)
        assertEquals(code, kept.code)
        assertFailsWith<CryptoException.IncorrectKeySize> { Transfer.Invitation(rawRepresentation = ByteArray(31)) }

        // RFC 4648 base64url without padding.
        assertEquals("-_8", Transfer.base64URL(byteArrayOf(0xFB.toByte(), 0xFF.toByte())))
        assertContentEquals(byteArrayOf(0xFB.toByte(), 0xFF.toByte()), Transfer.data(base64URL = "-_8"))
        assertNull(Transfer.data(base64URL = "a"))
    }

    @Test
    fun testOpensAHandMadeFile() {
        val invitation = Transfer.Invitation()
        val content = SecureRandom.data(BlobCipher.chunkSize + 10)
        val thumb = "thumb".toByteArray()
        val manifest = (
            """{"name":"Trav\/el","unknown":{"x":1},"items":[""" +
                """{"id":"d","name":"Scans","isFolder":true,"createdAt":786000000.5,"modifiedAt":786000000.5,"offset":0,"length":0,"parentID":null},""" +
                """{"id":"f","parentID":"d","name":"a\/b.bin","isFolder":false,"createdAt":0,"modifiedAt":1,"offset":0,""" +
                """"length":${content.size},"thumbOffset":${content.size},"thumbLength":5,"pixelWidth":612,"pixelHeight":792,"duration":null,"more":true}]}"""
            ).toByteArray()
        val file = transfer(invitation, content + thumb + manifest + length(manifest.size.toLong()), "fine.hidemine")
        assertTrue(Transfer.isTransfer(file))
        val header = file.readBytes().copyOf(91)
        assertEquals("HMTRANSFER", String(header, 0, 10, Charsets.US_ASCII))
        assertEquals(1, header[10].toInt())
        assertContentEquals(invitation.publicKey, header.copyOfRange(43, 75))

        Transfer.open(file, invitation = invitation, combination = P(0, 1, 6), parameters = fast).use { pkg ->
            assertEquals("Trav/el", pkg.name)
            assertEquals(Transfer.Summary(files = 1, folders = 1, bytes = content.size.toLong()), pkg.summary)
            val item = pkg.manifest.items[1]
            assertEquals("a/b.bin", item.name)
            assertEquals("d", item.parentID)
            assertEquals(Timestamp(0.0), item.createdAt)
            assertEquals(612, item.pixelWidth)
            assertNull(item.duration)
            assertNull(pkg.manifest.items[0].parentID)
            assertContentEquals(content, pkg.reader.read(offset = item.offset, length = item.length.toInt()))
            assertContentEquals(thumb, pkg.reader.read(offset = item.thumbOffset!!, length = item.thumbLength!!))
        }
    }

    @Test
    fun testOpeningRefusesWhatItCannotOpen() {
        val invitation = Transfer.Invitation()
        val near = """{"items":[{"id":"f","name":"near.bin","isFolder":false,"createdAt":0,"modifiedAt":0,"offset":0,"length":3}]}""".toByteArray()
        val body = "abc".toByteArray() + near + length(near.size.toLong())
        val file = transfer(invitation, body, "near.hidemine")

        assertTransferError(Transfer.TransferException.WrongCombination()) {
            Transfer.open(file, invitation = invitation, combination = P(0, 1, 7), parameters = fast)
        }
        assertTransferError(Transfer.TransferException.NotForThisDevice()) {
            Transfer.open(file, invitation = Transfer.Invitation(), combination = P(0, 1, 6), parameters = fast)
        }
        val newer = transfer(invitation, body, "newer.hidemine", version = 2)
        assertTransferError(Transfer.TransferException.UnsupportedVersion()) {
            Transfer.open(newer, invitation = invitation, combination = P(0, 1, 6), parameters = fast)
        }
        // A sender key of low order makes no shared secret.
        val lowOrder = transfer(invitation, body, "low.hidemine", sender = ByteArray(32))
        assertTransferError(Transfer.TransferException.NotATransfer()) {
            Transfer.open(lowOrder, invitation = invitation, combination = P(0, 1, 6), parameters = fast)
        }
        // Cut short: the last chunk is gone, or the header is all there is.
        val bytes = file.readBytes()
        val cut = File(root, "cut.hidemine").also { it.writeBytes(bytes.copyOf(bytes.size - 20)) }
        assertFailsWith<Exception> { Transfer.open(cut, invitation = invitation, combination = P(0, 1, 6), parameters = fast) }
        val header = File(root, "header.hidemine").also { it.writeBytes(bytes.copyOf(91)) }
        assertTransferError(Transfer.TransferException.NotATransfer()) {
            Transfer.open(header, invitation = invitation, combination = P(0, 1, 6), parameters = fast)
        }
        val plain = File(root, "plain.txt").also { it.writeBytes("just some text, long enough to be a header if it were one".repeat(3).toByteArray()) }
        assertFalse(Transfer.isTransfer(plain))
        assertTransferError(Transfer.TransferException.NotATransfer()) {
            Transfer.open(plain, invitation = invitation, combination = P(0, 1, 6), parameters = fast)
        }
        assertTransferError(Transfer.TransferException.NotATransfer()) {
            Transfer.open(File(root, "missing"), invitation = invitation, combination = P(0, 1, 6), parameters = fast)
        }
        assertFalse(Transfer.isTransfer(File(root, "missing")))

        Transfer.open(file, invitation = invitation, combination = P(0, 1, 6), parameters = fast).use { assertEquals(1, it.summary.files) }
    }

    /** Port of VaultTests.testTransferRefusesLengthsThatDoNotFit, which needs no vault. */
    @Test
    fun testTransferRefusesLengthsThatDoNotFit() {
        val invitation = Transfer.Invitation()
        // A length beyond what a signed 64-bit number holds.
        val huge = transfer(invitation, "x".toByteArray() + length(-1L), "huge.hidemine")
        assertTransferError(Transfer.TransferException.NotATransfer()) {
            Transfer.open(huge, invitation = invitation, combination = P(0, 1, 6), parameters = fast)
        }
        // A well-formed manifest whose file lies past the end of the content.
        val manifest = """{"items":[{"id":"f","name":"far.bin","isFolder":false,"createdAt":0,"modifiedAt":0,"offset":9223372036854775000,"length":5000}]}""".toByteArray()
        val far = transfer(invitation, "abc".toByteArray() + manifest + length(manifest.size.toLong()), "far.hidemine")
        assertTransferError(Transfer.TransferException.NotATransfer()) {
            Transfer.open(far, invitation = invitation, combination = P(0, 1, 6), parameters = fast)
        }
        // The same manifest pointing at the three bytes that are there opens.
        val near = """{"items":[{"id":"f","name":"near.bin","isFolder":false,"createdAt":0,"modifiedAt":0,"offset":0,"length":3}]}""".toByteArray()
        val fine = transfer(invitation, "abc".toByteArray() + near + length(near.size.toLong()), "near.hidemine")
        Transfer.open(fine, invitation = invitation, combination = P(0, 1, 6), parameters = fast).use { pkg ->
            assertEquals(1, pkg.summary.files)
        }
    }

    @Test
    fun testManifestRules() {
        fun item(id: String, parent: String? = null, folder: Boolean = false, offset: Long = 0, length: Long = 0, thumbOffset: Long? = null, thumbLength: Int? = null) =
            Transfer.Manifest.Item(
                id = id, parentID = parent, name = id, isFolder = folder, createdAt = Timestamp(0.0), modifiedAt = Timestamp(0.0),
                offset = offset, length = length, thumbOffset = thumbOffset, thumbLength = thumbLength,
            )
        fun wellFormed(vararg items: Transfer.Manifest.Item, end: Long = 100) = Transfer.Manifest(null, items.toList()).isWellFormed(end)

        assertTrue(wellFormed(item("d", folder = true), item("f", parent = "d", length = 100), item("g", parent = "d", offset = 50, length = 50, thumbOffset = 0, thumbLength = 100)))
        // An ID twice, a parent that is not a folder or comes later.
        assertFalse(wellFormed(item("a"), item("a")))
        assertFalse(wellFormed(item("a"), item("b", parent = "a")))
        assertFalse(wellFormed(item("b", parent = "d"), item("d", folder = true)))
        // Ranges outside the content.
        assertFalse(wellFormed(item("a", offset = 1, length = 100)))
        assertFalse(wellFormed(item("a", offset = -1, length = 1)))
        assertFalse(wellFormed(item("a", length = -1)))
        assertFalse(wellFormed(item("a", thumbOffset = 99, thumbLength = 2)))
        // Sizes that overflow when added up.
        val big = Long.MAX_VALUE / 2 + 1
        assertFalse(wellFormed(item("a", length = big), item("b", length = big), end = Long.MAX_VALUE))
        assertTrue(wellFormed(item("a", length = big), end = Long.MAX_VALUE))

        // Written as Swift's JSONEncoder writes it, absent optionals left out, and read back.
        val manifest = Transfer.Manifest("Trips", listOf(item("d", folder = true), item("f", parent = "d", length = 3, thumbOffset = 3, thumbLength = 2)))
        val json = String(manifest.encoded())
        assertTrue(json.contains(""""name":"Trips""""))
        assertFalse(json.contains("pixelWidth"))
        assertFalse(json.contains("null"))
        assertEquals(manifest, Transfer.Manifest.decode(manifest.encoded()))
        // Required keys must be there.
        assertFailsWith<JsonException> { Transfer.Manifest.decode("""{"items":[{"id":"f","name":"x","isFolder":false,"createdAt":0,"modifiedAt":0,"offset":0}]}""".toByteArray()) }
        assertFailsWith<JsonException> { Transfer.Manifest.decode("""{"name":"x"}""".toByteArray()) }
    }

    @Test
    fun testFileKey() {
        // android.md 3.8: HKDF(shared ‖ Argon2id(pattern, salt, "hidemine/v1/transfer"), salt, info ‖ sender ‖ receiver).
        val shared = ByteArray(32) { 5 }
        val salt = ByteArray(16) { 6 }
        val sender = ByteArray(32) { 7 }
        val receiver = ByteArray(32) { 8 }
        val patternKey = BouncyCastleArgon2.argon2id(P(0, 1, 6).keyMaterial, salt, ByteArray(0), "hidemine/v1/transfer".toByteArray(), fast, 32)
        val expected = HKDF.deriveKey(shared + patternKey, salt = salt, info = "hidemine/v1/transfer".toByteArray() + sender + receiver, length = 32)
        assertContentEquals(expected, Transfer.fileKey(shared, P(0, 1, 6), salt, sender, receiver, fast))
    }

    @Test
    fun testSendAndReceiveThroughAVault() {
        val environment = VaultEnvironment(
            local = BlobStore(File(root, "local")), cloud = null,
            installSecrets = listOf(ByteArray(32) { 9 }), kdf = fast,
        )
        val vault = Vault.open(combination = P(0, 1, 6), environment = environment)
        vault.name = "Travel"
        val folder = vault.createFolder(name = "Scans", parentID = null)
        val big = SecureRandom.data(BlobCipher.chunkSize + 77)
        vault.importData(big, name = "big.bin", parentID = folder.id)
        vault.importData("small".toByteArray(), name = "a.txt", parentID = null)
        assertEquals(Transfer.Summary(files = 2, folders = 1, bytes = big.size + 5L), Transfer.summary(of = vault))

        val invitation = Transfer.Invitation()
        val file = File(root, "Travel.hidemine")
        val fractions = ArrayList<Double>()
        Transfer.export(vault, combination = P(0, 1, 6), forCode = invitation.code, to = file, parameters = fast) { fractions.add(it) }
        assertEquals(1.0, fractions.last())
        assertTrue(fractions.zipWithNext().all { (a, b) -> a <= b })
        // Low-order and malformed codes are refused.
        assertTransferError(Transfer.TransferException.InvalidCode()) {
            Transfer.export(vault, P(0, 1, 6), Transfer.codePrefix + Transfer.base64URL(ByteArray(32)), File(root, "x"), fast)
        }
        assertTransferError(Transfer.TransferException.InvalidCode()) {
            Transfer.export(vault, P(0, 1, 6), "nonsense", File(root, "x"), fast)
        }

        val there = Vault.open(
            combination = P(2, 3, 8),
            environment = environment.copy(local = BlobStore(File(root, "there"))),
        )
        Transfer.open(file, invitation = invitation, combination = P(0, 1, 6), parameters = fast).use { pkg ->
            assertEquals("Travel", pkg.name)
            // Folders before what is in them, and before files.
            assertEquals(listOf("Scans", "a.txt", "big.bin"), pkg.manifest.items.map { it.name })
            assertEquals(2, Transfer.receive(pkg, into = there, folderName = "Received"))
        }
        assertEquals("Travel", there.name)
        val received = there.allEntries().associateBy { it.name }
        assertNotNull(received["Scans"])
        assertEquals(received["Scans"]!!.id, received["big.bin"]!!.parentID)
        there.reader(received["big.bin"]!!.id).use { assertContentEquals(big, it.readAll()) }
    }
}

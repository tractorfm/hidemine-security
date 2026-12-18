package fm.tractor.hidemine.core

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

private fun P(vararg indices: Int): Combination =
    Combination(indices = indices.toList()) ?: fail("Invalid test pattern ${indices.toList()}")

/** Port of ReferenceAndInboxTests (HideMineCoreTests.swift). */
class ReferenceAndInboxTests {
    private val roots = ArrayList<File>()

    @AfterTest
    fun tearDown() {
        for (root in roots) {
            root.walkTopDown().forEach { it.setWritable(true) }
            root.deleteRecursively()
        }
    }

    private fun temporaryDirectory(prefix: String): File =
        Files.createTempDirectory(prefix).toFile().also { roots.add(it) }

    @Test
    fun testVaultNameAndPaths() {
        val root = temporaryDirectory("hm-")
        val environment = VaultEnvironment(
            local = BlobStore(File(root, "local")), cloud = null,
            installSecrets = listOf(ByteArray(32) { 9 }), kdf = KDFParameters(memoryKiB = 256, iterations = 1, parallelism = 1),
        )
        val vault = Vault.open(combination = P(0, 1, 6), environment = environment)
        val trips = vault.createFolder(name = "Trips", parentID = null)
        val lisbon = vault.createFolder(name = "Lisbon", parentID = trips.id)
        val top = vault.importData("a".toByteArray(), name = "top.jpg", parentID = null)
        val deep = vault.importData("b".toByteArray(), name = "My Photo (1).jpg", parentID = lisbon.id)

        vault.name = "  Family  "
        assertEquals("Family", Vault.open(combination = P(0, 1, 6), environment = environment).name)
        vault.name = " "
        assertNull(vault.name)

        assertEquals("top.jpg", vault.relativePath(to = top.id, fromFolder = null))
        assertEquals("Trips/Lisbon/My Photo (1).jpg", vault.relativePath(to = deep.id, fromFolder = null))
        assertEquals("Lisbon/My Photo (1).jpg", vault.relativePath(to = deep.id, fromFolder = trips.id))
        assertEquals("../../top.jpg", vault.relativePath(to = top.id, fromFolder = lisbon.id))
        assertEquals("My Photo (1).jpg", vault.relativePath(to = deep.id, fromFolder = lisbon.id))

        assertEquals(top.id, vault.entry(atPath = "top.jpg", relativeTo = null)?.id)
        assertEquals(top.id, vault.entry(atPath = "../../TOP.JPG", relativeTo = lisbon.id)?.id)
        assertEquals(deep.id, vault.entry(atPath = "Lisbon/My Photo (1).jpg", relativeTo = trips.id)?.id)
        assertEquals(deep.id, vault.entry(atPath = "/Trips/Lisbon/My Photo (1).jpg", relativeTo = lisbon.id)?.id)
        assertNull(vault.entry(atPath = "missing.jpg", relativeTo = null))
        assertNull(vault.entry(atPath = "../top.jpg", relativeTo = null))
        assertNull(vault.entry(atPath = "top.jpg/x", relativeTo = null))
    }

    @Test
    fun testEmbedsRoundTrip() {
        val document = MarkdownDocument(
            listOf(
                MarkdownBlock(MarkdownBlock.Kind.Paragraph, "Before"),
                MarkdownBlock(MarkdownBlock.Kind.Embed(path = "Trips/My Photo (1).jpg"), "Sunset"),
                MarkdownBlock(MarkdownBlock.Kind.Embed(path = "../clip.mov"), ""),
                MarkdownBlock(MarkdownBlock.Kind.Paragraph, "![not an embed"),
                MarkdownBlock(MarkdownBlock.Kind.Paragraph, "See ![inline](x.jpg) here"),
            ),
        )
        val text = MarkdownCodec.serialize(document)
        assertTrue(text.contains("![Sunset](Trips/My%20Photo%20%281%29.jpg)"), text)
        assertEquals(document, MarkdownCodec.parse(text))
        assertEquals(MarkdownBlock.Kind.Paragraph, MarkdownCodec.parse("![web](https://example.com/a.png)").blocks.firstOrNull()?.kind)
    }

    @Test
    fun testSealingTellsAFileThatCannotBeReadFromAnInboxThatCannotBeWritten() {
        // Permissions do not hold back the superuser.
        if (System.getProperty("user.name") == "root") return
        val root = temporaryDirectory("hm-inbox-")
        val inbox = SealedInbox(File(root, "inbox"))
        inbox.installPublicKey(SealedInbox.generateKeyPair().publicKey)

        // Missing, and there but not a file that reads.
        assertEquals(SealedInbox.InboxException.Unreadable(), assertFailsWith<SealedInbox.InboxException> {
            inbox.seal(fileAt = File(root, "missing"), name = "a")
        })
        assertEquals(SealedInbox.InboxException.Unreadable(), assertFailsWith<SealedInbox.InboxException> {
            inbox.seal(fileAt = root, name = "a")
        })
        assertEquals(0, inbox.pendingCount)
        assertEquals(listOf("public.key"), inbox.directory.list()!!.toList())

        val file = File(root, "a.txt")
        file.writeBytes("a".toByteArray())
        Files.setPosixFilePermissions(inbox.directory.toPath(), PosixFilePermissions.fromString("r-xr-xr-x"))
        val error = assertFailsWith<Exception> { inbox.seal(fileAt = file, name = "a") }
        assertNotEquals<Any>(SealedInbox.InboxException.Unreadable(), error)
        Files.setPosixFilePermissions(inbox.directory.toPath(), PosixFilePermissions.fromString("rwxr-xr-x"))
        inbox.seal(fileAt = file, name = "a")
    }

    @Test
    fun testSealedInbox() {
        val directory = File(temporaryDirectory("hm-inbox-"), "inbox")
        val inbox = SealedInbox(directory)
        assertFalse(inbox.isReady)
        assertFailsWith<Exception> { inbox.seal(data = "x".toByteArray(), name = "x.txt") }

        val keys = SealedInbox.generateKeyPair()
        assertContentEquals(keys.publicKey, SealedInbox.publicKey(forPrivateKey = keys.privateKey))
        inbox.installPublicKey(keys.publicKey)
        assertTrue(inbox.isReady)

        val big = SecureRandom.data(BlobCipher.chunkSize + 99)
        val source = File(directory, "source.bin")
        source.writeBytes(big)
        val picture = SecureRandom.data(2 * BlobCipher.chunkSize)
        inbox.seal(fileAt = source, name = "SECRET-NAME.mov")
        inbox.seal(data = "hello".toByteArray(), name = "note.txt", vault = "VAULT-ID", folder = "FOLDER-ID")
        inbox.seal(data = picture, name = "picture.png")
        source.delete()
        assertEquals(3, inbox.pendingCount)

        // Nothing readable at rest, and a different key sees nothing.
        for (name in directory.list()!!) {
            val bytes = File(directory, name).readBytes()
            assertFalse(bytes.contains("SECRET-NAME".toByteArray()))
            assertFalse(bytes.contains("hello".toByteArray()))
            assertFalse(bytes.contains("VAULT-ID".toByteArray()))
        }
        assertTrue(inbox.pendingItems(privateKey = SealedInbox.generateKeyPair().privateKey).isEmpty())

        val items = inbox.pendingItems(privateKey = keys.privateKey)
        assertEquals(setOf("SECRET-NAME.mov", "note.txt", "picture.png"), items.map { it.name }.toSet())
        val movie = items.firstOrNull { it.name == "SECRET-NAME.mov" } ?: fail("no movie")
        assertNull(movie.vault)
        val note = items.firstOrNull { it.name == "note.txt" } ?: fail("no note")
        assertEquals("VAULT-ID", note.vault)
        assertEquals("FOLDER-ID", note.folder)
        val restored = File(directory, "restored.bin")
        inbox.open(movie, privateKey = keys.privateKey, to = restored)
        assertContentEquals(big, restored.readBytes())
        restored.delete()
        inbox.open(items.firstOrNull { it.name == "picture.png" } ?: fail("no picture"), privateKey = keys.privateKey, to = restored)
        assertContentEquals(picture, restored.readBytes())
        restored.delete()

        // Past its lifetime an item is not opened, even when it was listed before.
        val old = SealedInbox.Item(id = movie.id, name = movie.name, receivedAt = Timestamp.now() + (-SealedInbox.lifetime - 1))
        assertTrue(SealedInbox.hasExpired(old))
        assertFalse(SealedInbox.hasExpired(movie))
        assertEquals(SealedInbox.InboxException.Expired(), assertFailsWith<SealedInbox.InboxException> {
            inbox.open(old, privateKey = keys.privateKey, to = restored)
        })

        inbox.remove(movie)
        assertEquals(2, inbox.pendingCount)
        inbox.removeExpired()
        assertEquals(2, inbox.pendingCount)
        inbox.removeItems(olderThan = -1.0)
        assertEquals(0, inbox.pendingCount)
        inbox.seal(data = "again".toByteArray(), name = "again.txt")
        inbox.removeAll()
        assertEquals(0, inbox.pendingCount)
        assertTrue(inbox.isReady)
    }

    // Beyond the Swift tests: the format of android.md 3.9.

    @Test
    fun testItemFormat() {
        val directory = temporaryDirectory("hm-inbox-")
        val inbox = SealedInbox(directory)
        val keys = SealedInbox.generateKeyPair()
        inbox.installPublicKey(keys.publicKey)
        assertContentEquals(keys.publicKey, File(directory, "public.key").readBytes())
        val id = inbox.seal(data = "content".toByteArray(), name = "a/b.txt", vault = "V")

        // <id>.meta: the ephemeral public key, then a blob of JSON under the shared key.
        val meta = File(directory, "$id.meta").readBytes()
        val ephemeral = meta.copyOfRange(0, 32)
        val key = HKDF.deriveKey(
            X25519.sharedSecret(keys.privateKey, ephemeral), salt = ephemeral + keys.publicKey,
            info = "hidemine/v1/inbox".toByteArray(), length = 32,
        )
        val fields = Json.Fields(Json.parseObject(BlobCipher.decrypt(meta.copyOfRange(32, meta.size), key)))
        assertEquals("a/b.txt", fields.string("name"))
        assertEquals("V", fields.string("vault"))
        assertFalse(fields.has("folder"))
        assertTrue(Timestamp.now().seconds - fields.double("receivedAt") in 0.0..60.0)
        // <id>.item: a blob under the same key.
        assertContentEquals("content".toByteArray(), BlobCipher.decrypt(File(directory, "$id.item").readBytes(), key))

        // A drop box item written the way Swift writes its metadata reads here.
        val receivedAt = Timestamp.now().seconds - 10.5
        val swiftMetadata = """{"receivedAt":$receivedAt,"name":"x\/y.png","folder":"F","future":[1]}""".toByteArray()
        val ephemeralKey = X25519.generatePrivateKey()
        val ephemeralPublic = X25519.publicKey(ephemeralKey)
        val sharedKey = HKDF.deriveKey(
            X25519.sharedSecret(ephemeralKey, keys.publicKey), salt = ephemeralPublic + keys.publicKey,
            info = "hidemine/v1/inbox".toByteArray(), length = 32,
        )
        val other = BlobID.random()
        File(directory, "$other.item").writeBytes(BlobCipher.encrypt("swift".toByteArray(), sharedKey))
        File(directory, "$other.meta").writeBytes(ephemeralPublic + BlobCipher.encrypt(swiftMetadata, sharedKey))
        val listed = inbox.pendingItems(keys.privateKey)
        assertEquals(setOf(id, other), listed.map { it.id }.toSet())
        assertEquals(SealedInbox.Item(id = other, name = "x/y.png", receivedAt = Timestamp(receivedAt), folder = "F"), listed.first { it.id == other })
        val restored = File(directory, "restored")
        inbox.open(listed.first { it.id == other }, keys.privateKey, restored)
        assertContentEquals("swift".toByteArray(), restored.readBytes())
        inbox.removeAll()
    }

    @Test
    fun testLowOrderKeysAreRefused() {
        // The all-zero point and the order-4 point (RFC 7748) give the all-zero secret.
        val zero = ByteArray(32)
        val one = ByteArray(32).also { it[0] = 1 }
        for (point in listOf(zero, one)) {
            assertFailsWith<CryptoException.KeyAgreementFailed> { X25519.sharedSecret(X25519.generatePrivateKey(), point) }
        }
        assertFailsWith<CryptoException.IncorrectKeySize> { X25519.publicKey(ByteArray(31)) }
    }

    @Test
    fun testX25519MatchesRFC7748() {
        // RFC 7748 section 6.1.
        val alicePrivate = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".hexToBytes()
        val alicePublic = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a".hexToBytes()
        val bobPrivate = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb".hexToBytes()
        val bobPublic = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f".hexToBytes()
        assertContentEquals(alicePublic, X25519.publicKey(alicePrivate))
        assertContentEquals(bobPublic, X25519.publicKey(bobPrivate))
        val shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742".hexToBytes()
        assertContentEquals(shared, X25519.sharedSecret(alicePrivate, bobPublic))
        assertContentEquals(shared, X25519.sharedSecret(bobPrivate, alicePublic))
    }
}

private fun ByteArray.contains(part: ByteArray): Boolean {
    if (part.isEmpty()) return true
    outer@ for (i in 0..size - part.size) {
        for (j in part.indices) if (this[i + j] != part[j]) continue@outer
        return true
    }
    return false
}

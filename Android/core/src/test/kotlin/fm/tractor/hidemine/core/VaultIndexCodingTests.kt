package fm.tractor.hidemine.core

import org.junit.Test
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The index as bytes (android.md 3.6): what Swift's `PropertyListEncoder` writes is read here,
 * and what is written here has the keys and types Swift's `PropertyListDecoder` requires.
 */
class VaultIndexCodingTests {
    private fun entry(id: String, name: String, at: Timestamp) = VaultEntry(
        id = id, parentID = null, name = name, isFolder = false, size = 12,
        createdAt = at, modifiedAt = at, addedAt = at, blobID = "b$id", key = ByteArray(32) { 5 },
    )

    @Test
    fun testDatesSurviveAReadAndAWriteExactly() {
        // Seconds since 2001 with every bit of the Double in use, as `Date()` gives them.
        val dates = listOf(
            Timestamp(786_643_200.123456789), Timestamp(0.1 + 0.2), Timestamp(-12_345.678901), Timestamp(1e9 / 3),
            Timestamp(Math.nextUp(786_643_200.0)), Timestamp.now(), Timestamp.distantPast,
        )
        val index = VaultIndex(
            kind = VaultKind.REGULAR, createdAt = dates[0],
            entries = dates.mapIndexed { n, date -> entry("$n", "f$n.txt", date) }.associateBy { it.id },
            addedFromInbox = mapOf("item" to dates[2]),
        )
        val encoded = index.encoded()
        val decoded = VaultIndex.decode(encoded)
        assertEquals(dates[0].seconds.toRawBits(), decoded.createdAt.seconds.toRawBits())
        for ((n, date) in dates.withIndex()) {
            val read = assertNotNull(decoded.entries["$n"])
            assertEquals(date.seconds.toRawBits(), read.createdAt.seconds.toRawBits())
            assertEquals(date.seconds.toRawBits(), read.modifiedAt.seconds.toRawBits())
            assertEquals(date.seconds.toRawBits(), read.addedAt.seconds.toRawBits())
        }
        assertEquals(dates[2].seconds.toRawBits(), decoded.addedFromInbox?.get("item")?.seconds?.toRawBits())
        assertEquals(index.entries, decoded.entries)
        // Written again, it is the same bytes.
        assertTrue(encoded.contentEquals(decoded.encoded()))
    }

    @Test
    fun testWhatSwiftWroteIsReadAndWrittenAgainAsSwiftReadsIt() {
        val hex = assertNotNull(javaClass.getResource("/swift-vault-index.hex")).readText().trim()
        val swift = hex.hexToBytes()
        val index = VaultIndex.decode(swift)
        assertEquals(1, index.version)
        assertEquals(VaultKind.PRIMARY, index.kind)
        assertEquals(786643200.123456789.toRawBits(), index.createdAt.seconds.toRawBits())
        assertEquals("Reise nach Zürich 🏔", index.name)
        assertEquals("0123456789abcdef0123456789abcdef", index.identity)
        assertEquals(listOf("aa", "bb"), index.formerIdentities)
        assertEquals(VaultPreferences(viewMode = ViewMode.GALLERY, sortKey = SortKey.NAME, sortAscending = true), index.preferences)
        assertEquals(listOf(ByteArray(32) { 7 }.toHex()), index.folded?.map { it.toHex() })
        assertEquals(20, index.removed?.size)
        assertEquals((-12345.678901).toRawBits(), index.addedFromInbox?.get("item")?.seconds?.toRawBits())
        assertEquals(listOf(VaultIndex.Incoming(blob = "b1", device = "phone")), index.incoming)
        assertEquals(VaultIndex.Earlier(locator = "loc", linkAt = StorageLocation.LOCAL, linkDevice = "phone", linkHolds = byteArrayOf(1, 2, 3)), index.supersedes)
        val leftover = assertNotNull(index.unretired?.single())
        assertEquals("s", leftover.stray?.locator)
        assertEquals(StorageLocation.CLOUD, leftover.location)
        assertNull(leftover.device)
        assertEquals(17, index.entries.size)
        val folder = assertNotNull(index.entries["%032x".format(1000)])
        assertEquals("Папка", folder.name)
        assertTrue(folder.isFolder)
        assertNull(folder.blobID)
        assertNull(folder.duration)
        for (n in 1 until 17) {
            val file = assertNotNull(index.entries["%032x".format(1000 + n)])
            assertEquals(folder.id, file.parentID)
            assertEquals("file $n.jpg", file.name)
            assertEquals(n * 5_000_000_000L, file.size)
            assertEquals((n * 0.1 + 0.2).toRawBits(), file.createdAt.seconds.toRawBits())
            assertEquals((1e9 / 3).toRawBits(), file.modifiedAt.seconds.toRawBits())
            assertEquals(4032, file.pixelWidth)
            assertEquals(70000, file.pixelHeight)
            assertEquals(if (n % 2 == 0) 3.0 else 2.5, file.duration)
            assertEquals(ByteArray(32) { n.toByte() }.toHex(), file.key?.toHex())
        }

        // Written here, read here: the same index.
        val written = index.encoded()
        val again = VaultIndex.decode(written)
        assertEquals(index.entries, again.entries)
        assertEquals(index.name, again.name)
        assertEquals(index.unretired, again.unretired)
        assertEquals(index.supersedes, again.supersedes)
        assertEquals(index.incoming, again.incoming)
        assertEquals(index.removed, again.removed)
        // For a check by hand with Swift's decoder: core/build/kotlin-vault-index.hex.
        File("build").takeIf { it.isDirectory }?.let { File(it, "kotlin-vault-index.hex").writeText(written.toHex()) }
    }

    @Test
    fun testEveryKeySwiftRequiresIsWrittenWithItsType() {
        val at = Timestamp(1.5)
        val index = VaultIndex(
            kind = VaultKind.REGULAR, createdAt = at,
            entries = mapOf("e" to entry("e", "a.mov", at).copy(duration = 9.0, pixelWidth = 3)),
        )
        val root = BinaryPlist.decode(index.encoded()) as Map<*, *>
        // Required even when they hold their defaults; optionals without a value are left out.
        assertEquals(
            setOf("version", "kind", "createdAt", "entries", "preferences", "pressureVaultConfigured", "identity", "formerIdentities"),
            root.keys,
        )
        assertEquals(1L, root["version"])
        assertEquals("regular", root["kind"])
        assertEquals(false, root["pressureVaultConfigured"])
        assertEquals(emptyList<Any>(), root["formerIdentities"])
        assertEquals(mapOf("viewMode" to "gallery", "sortKey" to "date", "sortAscending" to false), root["preferences"])
        val fields = (root["entries"] as Map<*, *>)["e"] as Map<*, *>
        assertEquals(
            setOf("id", "name", "isFolder", "size", "createdAt", "modifiedAt", "addedAt", "blobID", "key", "pixelWidth", "duration"),
            fields.keys,
        )
        // A whole duration is still a real; sizes and pixels are integers; dates are dates.
        assertEquals(9.0, fields["duration"])
        assertTrue(fields["duration"] is Double)
        assertEquals(3L, fields["pixelWidth"])
        assertEquals(12L, fields["size"])
        assertTrue(fields["createdAt"] is Timestamp)
        assertTrue(fields["key"] is ByteArray)
    }

    @Test
    fun testANewerVersionIsRefusedBeforeAnythingElseIsRead() {
        val newer = BinaryPlist.encode(mapOf("version" to 2L, "entries" to "something this version cannot make sense of"))
        assertFailsWith<VaultException.NewerVersion> { VaultIndex.decode(newer) }
        val broken = BinaryPlist.encode(mapOf("version" to 1L, "entries" to "nonsense"))
        assertFailsWith<BinaryPlist.FormatException> { VaultIndex.decode(broken) }
        assertFailsWith<BinaryPlist.FormatException> { VaultIndex.decode("bplist00 but not really".toByteArray()) }
        assertFailsWith<BinaryPlist.FormatException> { VaultIndex.decode(ByteArray(64)) }
    }

    @Test
    fun testKeysThisVersionDoesNotKnowAreIgnored() {
        @Suppress("UNCHECKED_CAST")
        val root = LinkedHashMap(BinaryPlist.decode(VaultIndex(kind = VaultKind.DECOY).encoded()) as Map<String, Any>)
        root["somethingNew"] = listOf(1L, "two", Timestamp(3.0))
        val index = VaultIndex.decode(BinaryPlist.encode(root))
        assertEquals(VaultKind.DECOY, index.kind)
        assertFalse(index.encoded().toHex().contains("somethingNew".toByteArray().toHex()))
    }

    @Test
    fun testLongStringsAndCollectionsAndLargeIntegers() {
        val text = "x".repeat(300) + "ü".repeat(20)
        val value = mapOf(
            "long" to text, "many" to List(300) { it.toLong() }, "big" to Long.MAX_VALUE, "negative" to -5L,
            "data" to ByteArray(70000) { it.toByte() }, "float" to Double.NaN, "true" to true,
        )
        @Suppress("UNCHECKED_CAST")
        val read = BinaryPlist.decode(BinaryPlist.encode(value)) as Map<String, Any>
        assertEquals(text, read["long"])
        assertEquals(List(300) { it.toLong() }, read["many"])
        assertEquals(Long.MAX_VALUE, read["big"])
        assertEquals(-5L, read["negative"])
        assertTrue((read["data"] as ByteArray).contentEquals(ByteArray(70000) { it.toByte() }))
        assertTrue((read["float"] as Double).isNaN())
        assertEquals(true, read["true"])
    }
}

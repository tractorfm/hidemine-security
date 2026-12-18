package fm.tractor.hidemine.core

import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DriveKeyFileTests {
    private val older = DriveKeyFile.Secret("001733412000-9f86d081884c7d659a2feaa0c55ad015", ByteArray(32) { 1 })
    private val newer = DriveKeyFile.Secret("001765000000-0123456789abcdef0123456789abcdef", ByteArray(32) { 2 })
    private val newest = DriveKeyFile.Secret(InstallSecret.accountName(unixSeconds = 1_800_000_000), ByteArray(32) { 3 })

    @Test
    fun testRoundTripThroughTheSealedFile() {
        val phrase = RecoveryPhrase.generate()
        val file = DriveKeyFile(
            secrets = listOf(newer, older),
            pressure = DriveKeyFile.Pressure.of(P(0, 1, 6), Timestamp(786643200.0)),
        )
        // Oldest first, whatever the order given.
        assertEquals(listOf(older, newer), file.secrets)
        val sealed = file.sealed(RecoveryPhrase.recoveryKey(phrase))
        val read = DriveKeyFile.open(sealed, RecoveryPhrase.recoveryKey(phrase))
        assertEquals(file, read)
        assertContentEquals(byteArrayOf(0, 1, 6), read.pressure!!.pattern)
        assertEquals(P(0, 1, 6), read.pressure!!.combination)

        // Another phrase does not open it.
        assertFailsWith<CryptoException.AuthenticationFailed> {
            DriveKeyFile.open(sealed, RecoveryPhrase.recoveryKey(RecoveryPhrase.generate()))
        }
    }

    @Test
    fun testFormat() {
        val file = DriveKeyFile(secrets = listOf(older), pressure = DriveKeyFile.Pressure(null, Timestamp(786643200.5)))
        val json = Json.Fields(Json.parseObject(file.encoded()))
        assertEquals(1, json.int("version"))
        val secret = json.objects("secrets").single()
        assertEquals(older.account, secret.string("account"))
        assertEquals(Base64.getEncoder().encodeToString(ByteArray(32) { 1 }), secret.string("secret"))
        val pressure = json.fields("pressure")
        // Removed: there, with a null pattern.
        assertTrue(pressure.map.containsKey("pattern"))
        assertNull(pressure.optionalString("pattern"))
        assertEquals(786643200.5, pressure.double("changedAt"))
        // No pressure entry until one is set.
        assertFalse(Json.parseObject(DriveKeyFile(secrets = listOf(older)).encoded()).containsKey("pressure"))

        // The example of android.md 3.11 reads.
        val example = """
            {
              "version": 1,
              "secrets": [
                { "account": "001733412000-9f86d081884c7d659a2feaa0c55ad015", "secret": "${Base64.getEncoder().encodeToString(ByteArray(32) { 1 })}" }
              ],
              "pressure": { "pattern": "${Base64.getEncoder().encodeToString(byteArrayOf(0, 6, 12, 13))}", "changedAt": 786643200.0 }
            }
        """.trimIndent()
        val read = DriveKeyFile.decode(example.toByteArray())
        assertEquals(listOf(older), read.secrets)
        assertContentEquals(byteArrayOf(0, 6, 12, 13), read.pressure!!.pattern)
        assertEquals(Timestamp(786643200.0), read.pressure!!.changedAt)
    }

    @Test
    fun testMerge() {
        val mine = DriveKeyFile(
            secrets = listOf(newer),
            pressure = DriveKeyFile.Pressure(byteArrayOf(0, 1, 6), Timestamp(100.0)),
        )
        val theirs = DriveKeyFile(
            secrets = listOf(older, DriveKeyFile.Secret(newer.account, ByteArray(32) { 9 })),
            pressure = DriveKeyFile.Pressure(null, Timestamp(200.0)),
        )
        val merged = mine.merged(with = theirs)
        // The union by account, oldest first; an account both have keeps this file's entry.
        assertEquals(listOf(older, newer), merged.secrets)
        // The later pressure entry: here, its removal.
        assertEquals(DriveKeyFile.Pressure(null, Timestamp(200.0)), merged.pressure)
        // The other way round: the same accounts and pressure, their entry for the shared account.
        val reversed = theirs.merged(with = mine)
        assertEquals(merged.secrets.map { it.account }, reversed.secrets.map { it.account })
        assertContentEquals(ByteArray(32) { 9 }, reversed.secrets[1].secret)
        assertEquals(merged.pressure, reversed.pressure)

        // Merging is never a way to lose a secret.
        val withPhone = merged.merged(secrets = mapOf(newest.account to newest.secret))
        assertEquals(listOf(older, newer, newest), withPhone.secrets)
        assertEquals(withPhone, withPhone.merged(with = DriveKeyFile()))

        // An earlier pressure change does not win; a later one does.
        assertEquals(merged.pressure, merged.withPressure(byteArrayOf(1, 2, 7), Timestamp(150.0)).pressure)
        assertContentEquals(byteArrayOf(1, 2, 7), merged.withPressure(byteArrayOf(1, 2, 7), Timestamp(250.0)).pressure!!.pattern)
        // Pressure set on one side only.
        assertEquals(mine.pressure, DriveKeyFile(secrets = listOf(older)).merged(with = mine).pressure)
        assertEquals(mine.pressure, mine.merged(with = DriveKeyFile(secrets = listOf(older))).pressure)
    }

    @Test
    fun testUnknownKeysAreKept() {
        val text = """
            {"version":1,"future":{"a":[1,2]},"secrets":[{"account":"${older.account}","secret":"${Base64.getEncoder().encodeToString(older.secret)}","label":"Pixel"}],
             "pressure":{"pattern":null,"changedAt":5,"by":"iPhone"},"note":"x"}
        """.trimIndent()
        val read = DriveKeyFile.decode(text.toByteArray())
        val written = Json.parseObject(read.encoded())
        assertEquals(mapOf("a" to listOf(1L, 2L)), written["future"])
        assertEquals("x", written["note"])
        val secret = Json.Fields(written).objects("secrets").single()
        assertEquals("Pixel", secret.string("label"))
        assertEquals("iPhone", Json.Fields(written).fields("pressure").string("by"))
        assertEquals(read, DriveKeyFile.decode(read.encoded()))
        // Kept through a merge as well.
        val merged = read.merged(with = DriveKeyFile(secrets = listOf(newer), unknownKeys = mapOf("other" to true, "note" to "y")))
        val mergedJson = Json.parseObject(merged.encoded())
        assertEquals("x", mergedJson["note"])
        assertEquals(true, mergedJson["other"])
    }

    @Test
    fun testANewerVersionIsReadButNotWritten() {
        val text = """{"version":2,"secrets":[{"account":"${older.account}","secret":"${Base64.getEncoder().encodeToString(older.secret)}"}],"shape":"new"}"""
        val read = DriveKeyFile.decode(text.toByteArray())
        assertEquals(2, read.version)
        assertEquals(listOf(older), read.secrets)
        assertFalse(read.isWritable)
        assertEquals(DriveKeyFile.DriveKeyFileException.NewerVersion(2), assertFailsWith<DriveKeyFile.DriveKeyFileException> { read.encoded() })
        // Merged into a file of this version, the result is still not written over the newer one.
        assertFalse(DriveKeyFile(secrets = listOf(newer)).merged(with = read).isWritable)
    }

    @Test
    fun testMalformedFilesAreRefused() {
        val good = Base64.getEncoder().encodeToString(ByteArray(32))
        for (text in listOf(
            "not json", "[]", """{"secrets":[]}""", """{"version":"1","secrets":[]}""", """{"version":1}""",
            """{"version":1,"secrets":[{"account":"a"}]}""",
            """{"version":1,"secrets":[{"account":"a","secret":"${Base64.getEncoder().encodeToString(ByteArray(31))}"}]}""",
            """{"version":1,"secrets":[{"account":"a","secret":"%%%"}]}""",
            """{"version":1,"secrets":[{"account":"a","secret":"$good"}],"pressure":{"pattern":null}}""",
            """{"version":0,"secrets":[]}""",
        )) {
            assertFailsWith<DriveKeyFile.DriveKeyFileException.Malformed>(text) { DriveKeyFile.decode(text.toByteArray()) }
        }
    }

    @Test
    fun testAccountNames() {
        assertEquals("001733412000-9f86d081884c7d659a2feaa0c55ad015", InstallSecret.accountName(1733412000, "9f86d081884c7d659a2feaa0c55ad015"))
        val name = InstallSecret.accountName()
        assertTrue(Regex("[0-9]{12}-[0-9a-f]{32}").matches(name), name)
        val secrets = mapOf(newer.account to newer.secret, older.account to older.secret, "x" to ByteArray(31))
        assertEquals(listOf(older.secret.toList(), newer.secret.toList()), InstallSecret.oldestFirst(secrets).map { it.toList() })
    }
}

private fun P(vararg indices: Int): Combination = Combination(indices = indices.toList())!!

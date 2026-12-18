package fm.tractor.hidemine.core

import org.junit.AfterClass
import org.junit.BeforeClass
import org.junit.Test
import java.io.File
import java.math.BigDecimal
import java.math.MathContext
import java.math.RoundingMode
import java.nio.file.Files
import java.text.Normalizer
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.abs
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * What the two fixture suites share (docs/android.md, section 4): reading `fixtures.json`,
 * reading the files beside it the way a reader on any platform has to, and the tests that compare
 * the two. `IOSFixtureTests` runs them on `Core/Tests/Fixtures/ios/` (written by the Swift core),
 * `AndroidFixtureTests` on `Core/Tests/Fixtures/android/` (written by this core).
 *
 * The derive functions are ports of `FixtureDerive` in Core/Tests/HideMineCoreTests/FixtureTests.swift
 * and return what `fixtures.json` records, as parsed JSON (maps, lists, strings, numbers,
 * booleans; an absent optional is left out). The tests compare the whole of it with what was
 * recorded, number for number: dates and doubles bit for bit.
 */
internal abstract class FixtureSuite(private val folder: String) {
    protected val directory: File get() = File(fixturesRoot, folder)

    protected fun fixtures(): JsonObject = loaded.getOrPut(folder) {
        val file = File(directory, "fixtures.json")
        if (!file.isFile) throw FixtureError("No fixtures at ${file.path}. ${regenerateHint()}")
        val fixtures = FixtureJson.read(file)
        assertEquals(1L, fixtures.long("format"))
        fixtures
    }

    /** How to write the fixtures this suite reads. */
    protected abstract fun regenerateHint(): String

    @Test
    fun everyFileIsListed() {
        assertJsonEquals(fixtures()["files"], FixtureDerive.files(directory), "files")
    }

    @Test
    fun argon2id() {
        val cases = fixtures().objects("argon2id")
        assertEquals(FixtureInputs.rfc9106Tag, cases.first().string("tag"), "The first case is the RFC 9106 vector")
        assertTrue(cases.any { kdf(it.obj("parameters")) == KDFParameters.v1 }, "One case uses the real v1 parameters")
        for (recorded in cases) {
            val derived = FixtureDerive.argon2(
                name = recorded.string("name"), password = recorded.bytes("password"), salt = recorded.bytes("salt"),
                secret = recorded.bytes("secret"), associatedData = recorded.bytes("associatedData"),
                parameters = kdf(recorded.obj("parameters")),
            )
            assertJsonEquals(recorded, derived, "argon2id[${recorded.string("name")}]")
        }
    }

    @Test
    fun keyDerivation() {
        val recorded = fixtures().obj("keyDerivation")
        assertEquals(KDFParameters.v1, kdf(recorded.obj("parameters")))
        val derived = FixtureDerive.keyDerivation(
            secret = recorded.bytes("installSecret"), patterns = recorded.objects("cases").map { it.ints("pattern") },
            parameters = KDFParameters.v1,
        )
        assertJsonEquals(recorded, derived, "keyDerivation")
    }

    @Test
    fun blobs() {
        val blobs = fixtures().objects("blobs")
        assertEquals(FixtureInputs.blobSizes.map { it.toLong() }, blobs.map { it.long("plainSize") })
        for (recorded in blobs) {
            val derived = FixtureDerive.blob(
                path = recorded.string("path"), directory = directory, key = recorded.bytes("key"),
                writtenBy = recorded.string("writtenBy"),
            )
            assertJsonEquals(recorded, derived, recorded.string("path"))
        }
    }

    @Test
    fun store() {
        val recorded = fixtures().obj("store")
        val parameters = kdf(recorded.obj("parameters"))
        assertEquals(KDFParameters.v1, parameters)
        val secret = recorded.bytes("installSecret")
        val pattern = recorded.ints("pattern")
        val derived = FixtureDerive.store(recorded.string("path"), directory, secret, pattern, parameters)
        FixtureCheck.store(derived)
        // The comments say how each entry was made; nothing in the files does.
        val comments = recorded.objects("entries").associate { it.string("id") to it["comment"] }
        val entries = derived.objects("entries").map { entry -> LinkedHashMap(entry).also { it["comment"] = comments[entry.string("id")] } }
        val withComments = LinkedHashMap(derived).also { it["entries"] = entries }
        assertEquals(recorded.objects("entries").map { it.string("id") }, entries.map { it.string("id") }, "entries, in order of their paths")
        assertJsonEquals(recorded, withComments, "store")

        // Opened as the app opens it, on a copy: opening may store the index again, and the
        // committed files are to stay as they are.
        val copy = Files.createTempDirectory("hm-fixture-store-").toFile()
        try {
            File(directory, recorded.string("path")).copyRecursively(copy, overwrite = true)
            val environment = VaultEnvironment(
                local = BlobStore(copy), cloud = null, installSecrets = listOf(secret), kdf = parameters,
                deviceID = "fixture-check",
            )
            val vault = Vault.open(FixtureInputs.combination(pattern), environment)
            val index = recorded.obj("index")
            assertTrue(vault.isPersisted)
            assertEquals(index.string("kind"), vault.kind.rawValue)
            assertEquals(index.stringOrNull("name"), vault.name)
            assertEquals(index.string("identity"), vault.identity)
            assertSameDouble(index.double("createdAt"), vault.createdAt.seconds, "createdAt")
            val preferences = index.obj("preferences")
            assertEquals(preferences.string("viewMode"), vault.preferences.viewMode.rawValue)
            assertEquals(preferences.string("sortKey"), vault.preferences.sortKey.rawValue)
            assertEquals(preferences.boolean("sortAscending"), vault.preferences.sortAscending)
            assertEquals(index.boolean("pressureVaultConfigured"), vault.pressureVaultConfigured)
            val records = recorded.objects("entries")
            assertEquals(records.size, vault.allEntries().size)
            for (record in records) {
                val path = record.string("path")
                val entry = vault.entry(record.string("id")) ?: fail("$path is missing")
                assertEquals(path, vault.path(to = entry.id).joinToString("/") { it.name })
                assertEquals(record.string("name"), entry.name, path)
                assertEquals(record.stringOrNull("parentID"), entry.parentID, path)
                assertEquals(record.boolean("isFolder"), entry.isFolder, path)
                assertEquals(record.string("category"), entry.category.rawValue, path)
                assertEquals(record.long("size"), entry.size, path)
                assertSameDouble(record.double("createdAt"), entry.createdAt.seconds, "$path createdAt")
                assertSameDouble(record.double("modifiedAt"), entry.modifiedAt.seconds, "$path modifiedAt")
                assertSameDouble(record.double("addedAt"), entry.addedAt.seconds, "$path addedAt")
                assertEquals(record.intOrNull("pixelWidth"), entry.pixelWidth, path)
                assertEquals(record.intOrNull("pixelHeight"), entry.pixelHeight, path)
                assertEquals(record.doubleOrNull("duration"), entry.duration, path)
                assertEquals(record.boolean("hasThumbnail"), entry.hasThumbnail, path)
                if (entry.isFolder) continue
                assertEquals(record.string("sha256"), sha256Hex(vault.data(entry.id)), path)
                assertEquals(record.stringOrNull("thumbSHA256"), vault.thumbnailData(entry.id)?.let(::sha256Hex), path)
                // Read a piece at a time, as the viewer and the transfer writer read it.
                vault.reader(entry.id).use { reader ->
                    assertEquals(record.long("size"), reader.plainSize, path)
                    assertEquals(record.string("sha256"), sha256Hex(reader.readAll()), path)
                }
            }
        } finally {
            copy.deleteRecursively()
        }
    }

    @Test
    fun transfer() {
        val fixtures = fixtures()
        val recorded = fixtures.obj("transfer")
        val parameters = kdf(recorded.obj("parameters"))
        assertEquals(KDFParameters.v1, parameters)
        val pattern = recorded.ints("pattern")
        val derived = FixtureDerive.transfer(
            recorded.string("path"), directory, recorded.bytes("invitationPrivateKey"), pattern, parameters,
        )
        assertJsonEquals(recorded, derived, "transfer")
        FixtureCheck.transfer(recorded, fixtures.obj("store"))
        val invitation = Transfer.Invitation(recorded.bytes("invitationPrivateKey"))
        assertEquals(recorded.string("receiverPublicKey"), Transfer.publicKey(fromCode = recorded.string("code"))?.toHex())

        // Received as the app receives it: into an empty hideout, at its top level, which takes
        // the package's name.
        val root = Files.createTempDirectory("hm-fixture-receive-").toFile()
        try {
            val environment = VaultEnvironment(
                local = BlobStore(root), cloud = null, installSecrets = listOf(ByteArray(32) { 1 }),
                kdf = KDFParameters(memoryKiB = 256, iterations = 1, parallelism = 1),
            )
            val receiver = Vault.open(FixtureInputs.combination(listOf(0, 1, 6)), environment)
            val items = recorded.objects("items")
            val files = items.filter { !it.boolean("isFolder") }
            Transfer.open(File(directory, recorded.string("path")), invitation, FixtureInputs.combination(pattern), parameters).use { pkg ->
                assertEquals(recorded.stringOrNull("name"), pkg.name)
                assertEquals(Transfer.Summary(files = files.size, folders = items.size - files.size, bytes = files.sumOf { it.long("length") }), pkg.summary)
                assertEquals(files.size, Transfer.receive(pkg, into = receiver, folderName = "Received"))
            }
            assertEquals(recorded.stringOrNull("name"), receiver.name)
            assertEquals(items.size, receiver.allEntries().size)
            val byID = items.associateBy { it.string("id") }
            for (item in items) {
                val names = ArrayList<String>()
                names.add(item.string("name"))
                var parent = item.stringOrNull("parentID")
                while (parent != null) {
                    val folder = byID[parent] ?: break
                    names.add(0, folder.string("name"))
                    parent = folder.stringOrNull("parentID")
                }
                val path = names.joinToString("/")
                val entry = receiver.entry(atPath = path, relativeTo = null) ?: fail("$path was not received")
                assertEquals(item.boolean("isFolder"), entry.isFolder, path)
                // A received folder is dated when it is received (`Vault.commitStaged`); a file keeps
                // its dates.
                if (entry.isFolder) continue
                assertSameDouble(item.double("createdAt"), entry.createdAt.seconds, "$path createdAt")
                assertSameDouble(item.double("modifiedAt"), entry.modifiedAt.seconds, "$path modifiedAt")
                assertEquals(item.long("length"), entry.size, path)
                assertEquals(item.intOrNull("pixelWidth"), entry.pixelWidth, path)
                assertEquals(item.intOrNull("pixelHeight"), entry.pixelHeight, path)
                assertEquals(item.doubleOrNull("duration"), entry.duration, path)
                assertEquals(item.string("sha256"), sha256Hex(receiver.data(entry.id)), path)
                assertEquals(item.stringOrNull("thumbSHA256"), receiver.thumbnailData(entry.id)?.let(::sha256Hex), path)
            }
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun strength() {
        val cases = fixtures().objects("strength")
        assertTrue(cases.size >= 20, "${cases.size} strength cases")
        for (recorded in cases) {
            val pattern = recorded.ints("pattern")
            assertJsonEquals(recorded, FixtureDerive.strength(pattern), "strength$pattern")
            assertEquals(recorded.boolean("valid"), Combination(pattern) != null, "$pattern")
        }
    }

    @Test
    fun markdown() {
        val cases = fixtures().objects("markdown")
        assertTrue(cases.isNotEmpty())
        for (recorded in cases) {
            assertJsonEquals(recorded, FixtureDerive.markdown(recorded.string("input")), "markdown ${Json.write(recorded.string("input"))}")
        }
    }

    @Test
    fun sealedInbox() {
        val recorded = fixtures().obj("sealedInbox")
        val derived = FixtureDerive.inbox(recorded.string("path"), directory, recorded.bytes("recipientPrivateKey"))
        assertJsonEquals(recorded, derived, "sealedInbox")
        assertTrue(recorded.objects("items").isNotEmpty())
    }

    companion object {
        /** `Core/Tests/Fixtures`, which the build passes in. */
        val fixturesRoot: File
            get() = File(
                System.getProperty("hidemine.fixtures")
                    ?: throw FixtureError("The system property hidemine.fixtures is not set (see Android/core/build.gradle.kts)"),
            )

        private val loaded = ConcurrentHashMap<String, JsonObject>()
        private var previousArgon2: Argon2? = null

        /**
         * Every derivation here uses the real v1 parameters, many of them twice over (the app's
         * function and the same thing spelled out). Each distinct one is computed once.
         */
        @BeforeClass
        @JvmStatic
        fun rememberDerivations() {
            previousArgon2 = KeyDerivation.argon2
            KeyDerivation.argon2 = RememberingArgon2(BouncyCastleArgon2)
        }

        @AfterClass
        @JvmStatic
        fun forgetDerivations() {
            previousArgon2?.let { KeyDerivation.argon2 = it }
            previousArgon2 = null
        }
    }
}

/** BouncyCastle's Argon2id, each distinct derivation computed once. */
private class RememberingArgon2(private val inner: Argon2) : Argon2 {
    private val results = ConcurrentHashMap<String, ByteArray>()

    override fun argon2id(
        password: ByteArray, salt: ByteArray, secret: ByteArray, associatedData: ByteArray,
        parameters: KDFParameters, outputLength: Int,
    ): ByteArray {
        val key = listOf(password.toHex(), salt.toHex(), secret.toHex(), associatedData.toHex(), parameters.toString(), outputLength.toString())
            .joinToString("|")
        val result = results.getOrPut(key) { inner.argon2id(password.copyOf(), salt, secret.copyOf(), associatedData, parameters, outputLength) }
        // Callers wipe what they are given.
        return result.copyOf()
    }
}

internal class FixtureError(message: String) : Exception(message)

// MARK: - Fixed inputs

/** Port of `FixtureInputs` (FixtureTests.swift). */
internal object FixtureInputs {
    const val rfc9106Tag = "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"

    val installSecret: ByteArray get() = ByteArray(32) { it.toByte() }
    val storePattern = listOf(6, 12, 8, 14, 18)
    val invitationKey: ByteArray get() = labelled("transfer-invitation")
    val inboxKey: ByteArray get() = labelled("inbox-recipient")

    val blobSizes = listOf(
        0, 1, BlobCipher.chunkSize - 1, BlobCipher.chunkSize, BlobCipher.chunkSize + 1, 3 * BlobCipher.chunkSize,
    )
    const val plaintextRule = "byte i is i % 251"

    fun blobKey(size: Int): ByteArray = labelled("blob-key/$size")

    /** 32 bytes that stand for a key: the SHA-256 of a label. */
    fun labelled(label: String): ByteArray = Hash.sha256("hidemine-fixture/$label".toByteArray())

    fun plaintext(count: Int): ByteArray = ByteArray(count) { (it % 251).toByte() }

    fun combination(pattern: List<Int>): Combination =
        Combination(pattern) ?: throw FixtureError("Not a valid pattern: $pattern")

    /** Every dot, row by row, turning at each end. */
    val snake = listOf(0, 1, 2, 3, 4, 9, 8, 7, 6, 5, 10, 11, 12, 13, 14, 19, 18, 17, 16, 15, 20, 21, 22, 23, 24)

    /**
     * A pattern of the greatest length allowed, found by a search that tries knight's moves first
     * (they are seldom collinear with anything drawn before). The same search as Swift's.
     */
    fun longest(): List<Int> {
        val length = Combination.maximumPoints
        val combination = Combination()
        var budget = 1_000_000
        fun isKnightMove(a: GridPoint, b: GridPoint): Boolean {
            val dx = abs(a.x - b.x)
            val dy = abs(a.y - b.y)
            return (dx == 1 && dy == 2) || (dx == 2 && dy == 1)
        }
        fun extend(): Boolean {
            if (combination.count == length) return combination.isComplete
            budget -= 1
            val last = combination.points.lastOrNull()
            if (budget <= 0 || last == null) return false
            val candidates = (0 until 25).mapNotNull { GridPoint(index = it) }
                .sortedWith(compareBy({ if (isKnightMove(last, it)) 0 else 1 }, { it.index }))
            for (point in candidates) {
                if (combination.append(point) != null) continue
                if (extend()) return true
                combination.removeLast()
            }
            return false
        }
        combination.append(GridPoint(x = 0, y = 0))
        if (!extend()) throw FixtureError("No pattern of $length dots found")
        return combination.points.map { it.index }
    }

    fun keyPatterns(longest: List<Int>): List<List<Int>> =
        listOf(listOf(0, 1, 6), listOf(0, 6, 12, 13), storePattern, listOf(7, 20, 3, 14, 11, 23, 9, 16), snake, longest)

    fun strengthPatterns(longest: List<Int>): List<List<Int>> {
        val tooLong = longest + (if (longest.last() == 12) 0 else 12)
        return listOf(
            // Incomplete: too few dots, or no turn.
            listOf(), listOf(0, 1), listOf(0, 1, 2), listOf(1, 7, 13, 19),
            // Short and simple.
            listOf(0, 1, 6), listOf(12, 7, 8), listOf(0, 1, 2, 7, 12), listOf(0, 6, 12, 13), storePattern,
            // Crossings, revisited dots, jumps in one direction twice.
            listOf(0, 24, 20, 4), listOf(0, 4, 24, 0), listOf(2, 10, 22, 14, 2), listOf(0, 7, 14, 21), listOf(6, 7, 12, 11, 6, 1),
            listOf(0, 24, 4, 20, 2, 22, 10, 14),
            // Long ones.
            listOf(7, 20, 3, 14, 11, 23, 9, 16), listOf(11, 2, 23, 4, 15, 8, 21, 12, 3, 19, 10, 17), snake, longest,
            // Refused: doubling back, the same dot twice, off the grid, overlapping, too long.
            listOf(0, 2, 1), listOf(3, 3), listOf(0, 1, 25), listOf(0, 2, 7, 6, 1, 3), tooLong,
        )
    }

    val markdown: List<String> = listOf(
        "",
        "Just a line of text",
        "# One\n## Two\n### Three\n#### Four is a paragraph\n#NoSpace",
        "- dash\n* star\n+ plus\n-no space",
        "1. one\n2) two\n10. ten\n1234567890. ten digits\n3.no space",
        "- [ ] open\n- [x] done\n- [X] Done\n* [ ] star open\n* [x] star done\n+ [ ] plus is a bullet",
        "> quoted\n>\n>no space",
        "```\nlet x = 1\n  indented\n\n# not a heading\n```\nafter",
        "```swift\nunclosed",
        "**bold** *italic* _under_ __strong__ ~~strike~~ `code`",
        "***both*** and **bold *nested* italic** and *a **b** c*",
        "2 * 3 = 6, snake_case_name, a ** b, ~~ not ~~, **open",
        "\\*not italic\\* \\# hash \\\\ backslash \\_ under \\` tick",
        "\\# Not a heading\n\\- not a bullet\n1\\. not a list\n\\> not a quote",
        "![Sunset](Trips/My%20Photo%20%281%29.jpg)\n![](../clip.mov)\n![web](https://example.com/a.png)\nSee ![inline](x.jpg) here",
        "Windows\r\nline endings\r\n",
        "Ends with a newline\n",
        "Привет, **мир**! 日本語の*テキスト* 🎉 ~~эмодзи 😀~~ `код`",
        "Ticks: `a` and `` and `unclosed",
        "  leading spaces\n\n\ntrailing spaces  ",
        "** spaced bold ** and * spaced italic *",
    )
}

// MARK: - Reading what the files hold

/**
 * Port of `FixtureDerive` (FixtureTests.swift): each function reads files the way a reader on
 * any platform has to, and returns what `fixtures.json` records for them.
 */
internal object FixtureDerive {
    fun files(directory: File): List<JsonObject> =
        directory.walkTopDown().filter { it.isFile }
            .map { it.relativeTo(directory).invariantSeparatorsPath }
            .filter { it != "fixtures.json" && !it.substringAfterLast('/').startsWith(".") }
            .sortedWith(SwiftOrder)
            .map { path ->
                val data = File(directory, path).readBytes()
                fixtureRecord("path" to path, "size" to data.size.toLong(), "sha256" to sha256Hex(data))
            }
            .toList()

    /** Argon2id straight from BouncyCastle, which the JVM tests use for the reference C code. */
    fun argon2(
        name: String, password: ByteArray, salt: ByteArray, secret: ByteArray, associatedData: ByteArray,
        parameters: KDFParameters,
    ): JsonObject {
        val tag = BouncyCastleArgon2.argon2id(password.copyOf(), salt, secret.copyOf(), associatedData, parameters, 32)
        return fixtureRecord(
            "name" to name, "version" to 0x13, "password" to password.toHex(), "salt" to salt.toHex(),
            "secret" to secret.toHex(), "associatedData" to associatedData.toHex(), "parameters" to kdfRecord(parameters),
            "tagLength" to tag.size, "tag" to tag.toHex(),
        )
    }

    /** Section 3.3, both through the app's functions and as the section writes it. */
    fun keyDerivation(secret: ByteArray, patterns: List<List<Int>>, parameters: KDFParameters): JsonObject {
        val salt = Hash.sha256("hidemine/v1/salt".toByteArray() + secret).copyOf(16)
        val associated = "hidemine/v1/master"
        val cases = patterns.map { pattern ->
            val combination = FixtureInputs.combination(pattern)
            val master = KeyDerivation.masterKey(combination, secret, parameters)
            val spelledOut = KeyDerivation.argon2id(
                password = combination.keyMaterial, salt = salt, secret = secret,
                associatedData = associated.toByteArray(), parameters = parameters, outputLength = 32,
            )
            if (!master.contentEquals(spelledOut)) throw FixtureError("masterKey differs from section 3.3")
            val keys = VaultKeys.fromMaster(master)
            val locator = HKDF.deriveKey(master, info = "hidemine/v1/locator".toByteArray(), length = 16)
            if (locator.toHex() != keys.locator) throw FixtureError("The locator differs from section 3.3")
            val indexKey = HKDF.deriveKey(master, info = "hidemine/v1/index".toByteArray(), length = 32)
            if (!indexKey.contentEquals(keys.indexKey)) throw FixtureError("The index key differs from section 3.3")
            val link = Vault.link(keys)
            fixtureRecord(
                "pattern" to pattern, "keyMaterial" to combination.keyMaterial.toHex(), "masterKey" to master.toHex(),
                "locator" to keys.locator, "indexKey" to keys.indexKey.toHex(),
                "changeLinkLocator" to link.locator, "changeLinkKey" to link.key.toHex(),
            )
        }
        return fixtureRecord(
            "installSecret" to secret.toHex(), "argon2Salt" to salt.toHex(), "associatedData" to associated,
            "parameters" to kdfRecord(parameters), "cases" to cases,
        )
    }

    fun blob(path: String, directory: File, key: ByteArray, writtenBy: String): JsonObject {
        val file = File(directory, path)
        val sealed = file.readBytes()
        val plaintext = BlobCipher.decrypt(sealed, key)
        if (!plaintext.contentEquals(FixtureInputs.plaintext(plaintext.size))) {
            throw FixtureError("$path does not hold ${FixtureInputs.plaintextRule}")
        }
        if (BlobCipher.plainSize(forCipherSize = sealed.size.toLong()) != plaintext.size.toLong()) {
            throw FixtureError("$path: the plaintext size does not follow from the file size")
        }
        checkRandomAccess(file, key, plaintext, path)
        val salt = sealed.copyOf(16)
        val chunks = maxOf(1, (plaintext.size + BlobCipher.chunkSize - 1) / BlobCipher.chunkSize)
        return fixtureRecord(
            "path" to path, "key" to key.toHex(), "salt" to salt.toHex(), "subkey" to BlobCipher.subkey(key, salt).toHex(),
            "plainSize" to plaintext.size.toLong(), "cipherSize" to sealed.size.toLong(), "chunks" to chunks,
            "plaintext" to FixtureInputs.plaintextRule, "plainSHA256" to sha256Hex(plaintext), "writtenBy" to writtenBy,
        )
    }

    /**
     * Ranges read with `BlobCipher.Reader`, which decrypts only the chunks a range touches:
     * every chunk boundary from either side and across it, the ends, past the end, and a range
     * that spans whole chunks.
     */
    private fun checkRandomAccess(file: File, key: ByteArray, plaintext: ByteArray, path: String) {
        val size = plaintext.size.toLong()
        val chunk = BlobCipher.chunkSize.toLong()
        BlobCipher.Reader(file, key).use { reader ->
            if (reader.plainSize != size) throw FixtureError("$path: the reader sees ${reader.plainSize} bytes")
            if (!reader.readAll().contentEquals(plaintext)) throw FixtureError("$path reads differently a piece at a time")
            val ranges = ArrayList<Pair<Long, Int>>()
            ranges += listOf(0L to 1, 0L to 17, size - 1 to 1, size - 5 to 10, size to 1, size + 100 to 3, 1L to (size + 10).toInt())
            var boundary = chunk
            while (boundary <= size) {
                ranges += listOf(boundary - 1 to 1, boundary - 1 to 2, boundary to 1, boundary - 300 to 600, boundary - 7 to (chunk + 14).toInt())
                boundary += chunk
            }
            if (size > 2 * chunk) ranges += (chunk / 2) to (2 * chunk).toInt()
            // Out of order, so that the reader's cached chunk is not always the one needed.
            for ((offset, length) in (ranges.reversed() + ranges).filter { it.first >= 0 }) {
                val read = reader.read(offset, length)
                val start = minOf(offset, size)
                val end = maxOf(start, minOf(size, offset + length))
                val expected = plaintext.copyOfRange(start.toInt(), end.toInt())
                if (!read.contentEquals(expected)) {
                    throw FixtureError("$path: ${read.size} bytes at $offset (of $length asked) differ from the plaintext")
                }
            }
        }
    }

    fun store(path: String, directory: File, secret: ByteArray, pattern: List<Int>, parameters: KDFParameters): JsonObject {
        val root = File(directory, path)
        val master = KeyDerivation.masterKey(FixtureInputs.combination(pattern), secret, parameters)
        val keys = VaultKeys.fromMaster(master)
        val plain = BlobCipher.decrypt(File(root, keys.locator).readBytes(), keys.indexKey)
        if (!plain.copyOf(8).contentEquals("bplist00".toByteArray())) throw FixtureError("The index is not a binary property list")
        val index = VaultIndex.decode(plain)
        val plist = BinaryPlist.decode(plain) as? Map<*, *> ?: throw FixtureError("The index is not a dictionary")
        val plistEntries = plist["entries"] as? Map<*, *> ?: throw FixtureError("The index has no entries dictionary")
        val entries = index.entries.values.map { entry ->
            val keysOfEntry = (plistEntries[entry.id] as? Map<*, *>)?.keys?.map { it as String }?.sortedWith(SwiftOrder) ?: emptyList()
            entryRecord(entry, index.entries, keysOfEntry, root)
        }.sortedWith { a, b -> SwiftOrder.compare(a.string("path"), b.string("path")) }
        val blobs = (root.list() ?: throw FixtureError("Cannot list $root")).filter { !it.startsWith(".") }.sortedWith(SwiftOrder)
        val preferences = index.preferences
        return fixtureRecord(
            "path" to path, "installSecret" to secret.toHex(), "pattern" to pattern, "parameters" to kdfRecord(parameters),
            "masterKey" to master.toHex(), "locator" to keys.locator, "indexKey" to keys.indexKey.toHex(),
            "indexSHA256" to sha256Hex(plain), "blobs" to blobs,
            "index" to fixtureRecord(
                "plistKeys" to plist.keys.map { it as String }.sortedWith(SwiftOrder), "version" to index.version,
                "kind" to index.kind.rawValue, "name" to index.name, "createdAt" to index.createdAt.seconds,
                "identity" to index.identity, "formerIdentities" to index.formerIdentities,
                "pressureVaultConfigured" to index.pressureVaultConfigured,
                "preferences" to fixtureRecord(
                    "viewMode" to preferences.viewMode.rawValue, "sortKey" to preferences.sortKey.rawValue,
                    "sortAscending" to preferences.sortAscending,
                ),
                "removed" to index.removed,
            ),
            "entries" to entries,
        )
    }

    private fun entryRecord(entry: VaultEntry, entries: Map<String, VaultEntry>, plistKeys: List<String>, root: File): JsonObject {
        val names = ArrayList<String>()
        names.add(entry.name)
        var parent = entry.parentID
        while (parent != null) {
            val folder = entries[parent] ?: break
            names.add(0, folder.name)
            parent = folder.parentID
        }
        fun open(blob: String?, key: ByteArray?): ByteArray? {
            if (blob == null || key == null) return null
            return BlobCipher.decrypt(File(root, blob).readBytes(), key)
        }
        val contents = open(entry.blobID, entry.key)
        val thumbnail = open(entry.thumbBlobID, entry.thumbKey)
        val thumbnailSize = thumbnail?.let { FixtureMedia.pixelSize(it) }
        return fixtureRecord(
            "id" to entry.id, "parentID" to entry.parentID, "path" to names.joinToString("/"), "name" to entry.name,
            "isFolder" to entry.isFolder, "category" to entry.category.rawValue, "size" to entry.size,
            "createdAt" to entry.createdAt.seconds, "modifiedAt" to entry.modifiedAt.seconds, "addedAt" to entry.addedAt.seconds,
            "blobID" to entry.blobID, "key" to entry.key?.toHex(), "sha256" to contents?.let(::sha256Hex),
            "hasThumbnail" to entry.hasThumbnail, "thumbBlobID" to entry.thumbBlobID, "thumbKey" to entry.thumbKey?.toHex(),
            "thumbSize" to thumbnail?.size, "thumbSHA256" to thumbnail?.let(::sha256Hex),
            "thumbPixelWidth" to thumbnailSize?.first, "thumbPixelHeight" to thumbnailSize?.second,
            "pixelWidth" to entry.pixelWidth, "pixelHeight" to entry.pixelHeight, "duration" to entry.duration,
            "plistKeys" to plistKeys,
        )
    }

    /**
     * Section 3.8: the key spelled out, the whole body decrypted with it, and the manifest read
     * by `Transfer.open`.
     */
    fun transfer(path: String, directory: File, invitationKey: ByteArray, pattern: List<Int>, parameters: KDFParameters): JsonObject {
        val url = File(directory, path)
        val invitation = Transfer.Invitation(invitationKey)
        val combination = FixtureInputs.combination(pattern)
        val file = url.readBytes()
        val headerSize = Transfer.headerSize
        if (headerSize != 91 || file.size <= headerSize) throw FixtureError("$path is too short")
        val magic = file.copyOfRange(0, 10)
        val sender = file.copyOfRange(11, 43)
        val receiver = file.copyOfRange(43, 75)
        val salt = file.copyOfRange(75, 91)
        val shared = X25519.sharedSecret(invitation.privateKey, sender)
        val info = "hidemine/v1/transfer".toByteArray()
        val patternKey = KeyDerivation.argon2id(
            password = combination.keyMaterial, salt = salt, secret = ByteArray(0), associatedData = info,
            parameters = parameters, outputLength = 32,
        )
        val fileKey = HKDF.deriveKey(shared + patternKey, salt = salt, info = info + sender + receiver, length = 32)
        val appKey = Transfer.fileKey(
            shared = shared.copyOf(), combination = combination, salt = salt, sender = sender, receiver = receiver,
            parameters = parameters,
        )
        if (!appKey.contentEquals(fileKey)) throw FixtureError("Transfer.fileKey differs from section 3.8")

        val body = BlobCipher.decrypt(file.copyOfRange(headerSize, file.size), fileKey)
        return Transfer.open(url, invitation, combination, parameters).use { pkg ->
            if (body.size.toLong() != pkg.reader.plainSize) throw FixtureError("The body sizes differ")
            var manifestLength = 0L
            for (byte in body.copyOfRange(body.size - 8, body.size)) manifestLength = (manifestLength shl 8) or (byte.toLong() and 0xff)
            val contentEnd = body.size - 8 - manifestLength.toInt()
            val manifest = body.copyOfRange(contentEnd, body.size - 8)
            fun slice(offset: Long, length: Long): ByteArray = body.copyOfRange(offset.toInt(), (offset + length).toInt())
            val items = pkg.manifest.items.map { item ->
                val thumbnail = if (item.thumbOffset != null && item.thumbLength != null) slice(item.thumbOffset, item.thumbLength.toLong()) else null
                fixtureRecord(
                    "id" to item.id, "parentID" to item.parentID, "name" to item.name, "isFolder" to item.isFolder,
                    "createdAt" to item.createdAt.seconds, "modifiedAt" to item.modifiedAt.seconds,
                    "offset" to item.offset, "length" to item.length, "thumbOffset" to item.thumbOffset,
                    "thumbLength" to item.thumbLength, "pixelWidth" to item.pixelWidth, "pixelHeight" to item.pixelHeight,
                    "duration" to item.duration,
                    "sha256" to (if (item.isFolder) null else sha256Hex(slice(item.offset, item.length))),
                    "thumbSHA256" to thumbnail?.let(::sha256Hex),
                )
            }
            fixtureRecord(
                "path" to path, "invitationPrivateKey" to invitationKey.toHex(), "invitationPublicKey" to invitation.publicKey.toHex(),
                "code" to invitation.code, "pattern" to pattern, "parameters" to kdfRecord(parameters), "headerSize" to headerSize,
                "magic" to String(magic, Charsets.UTF_8), "version" to (file[10].toInt() and 0xff),
                "senderPublicKey" to sender.toHex(), "receiverPublicKey" to receiver.toHex(), "salt" to salt.toHex(),
                "sharedSecret" to shared.toHex(), "patternKey" to patternKey.toHex(), "fileKey" to fileKey.toHex(),
                "plainSize" to body.size.toLong(), "chunks" to maxOf(1, (body.size + BlobCipher.chunkSize - 1) / BlobCipher.chunkSize),
                "contentEnd" to contentEnd.toLong(), "manifestLength" to manifestLength.toInt(),
                "manifestSHA256" to sha256Hex(manifest), "manifestJSON" to String(manifest, Charsets.UTF_8),
                "name" to pkg.name, "items" to items,
            )
        }
    }

    /** Dot by dot, as the pattern screen takes them: the first one refused, and why. */
    fun strength(pattern: List<Int>): JsonObject {
        val combination = Combination()
        fun refused(offset: Int, reason: String) = fixtureRecord(
            "pattern" to pattern, "valid" to false, "rejectedAt" to offset, "rejection" to reason,
        )
        for ((offset, index) in pattern.withIndex()) {
            val point = GridPoint(index = index) ?: return refused(offset, "outOfBounds")
            val error = combination.append(point)
            if (error != null) return refused(offset, swiftCaseName(error.name))
        }
        val strength = CombinationStrength(combination)
        return fixtureRecord(
            "pattern" to pattern, "valid" to true, "keyMaterial" to combination.keyMaterial.toHex(),
            "isComplete" to combination.isComplete, "directionChanges" to combination.directionChanges,
            "selfIntersections" to combination.selfIntersections, "bits" to strength.bits,
            "level" to swiftCaseName(strength.level.name), "hints" to strength.hints.map { swiftCaseName(it.name) },
        )
    }

    fun markdown(input: String): JsonObject {
        val document = MarkdownCodec.parse(input)
        val serialized = MarkdownCodec.serialize(document)
        val blocks = document.blocks.map { block ->
            val kind = block.kind
            fixtureRecord(
                "kind" to when (kind) {
                    is MarkdownBlock.Kind.Paragraph -> "paragraph"
                    is MarkdownBlock.Kind.Heading -> "heading"
                    is MarkdownBlock.Kind.Bullet -> "bullet"
                    is MarkdownBlock.Kind.Numbered -> "numbered"
                    is MarkdownBlock.Kind.Task -> "task"
                    is MarkdownBlock.Kind.Quote -> "quote"
                    is MarkdownBlock.Kind.Code -> "code"
                    is MarkdownBlock.Kind.Embed -> "embed"
                },
                "level" to (kind as? MarkdownBlock.Kind.Heading)?.level,
                "done" to (kind as? MarkdownBlock.Kind.Task)?.done,
                "path" to (kind as? MarkdownBlock.Kind.Embed)?.path,
                "text" to block.text,
                "runs" to block.runs.map {
                    fixtureRecord("text" to it.text, "bold" to it.bold, "italic" to it.italic, "strike" to it.strike, "code" to it.code)
                },
            )
        }
        return fixtureRecord(
            "input" to input, "blocks" to blocks, "serialized" to serialized,
            "reparsedEqual" to (MarkdownCodec.parse(serialized) == document),
        )
    }

    /**
     * Section 3.9, spelled out: an item is never read here through `SealedInbox`, which would
     * refuse it a day after it was sealed.
     */
    fun inbox(path: String, directory: File, recipientPrivateKey: ByteArray): JsonObject {
        val folder = File(directory, path)
        val published = File(folder, "public.key").readBytes()
        if (!published.contentEquals(X25519.publicKey(recipientPrivateKey))) throw FixtureError("public.key is not the recipient's")
        val ids = (folder.list() ?: throw FixtureError("Cannot list $folder"))
            .filter { it.endsWith(".meta") }.map { it.dropLast(5) }.sortedWith(SwiftOrder)
        val items = ids.map { id ->
            val sealedMetadata = File(folder, "$id.meta").readBytes()
            if (sealedMetadata.size <= 32) throw FixtureError("$id.meta is too short")
            val ephemeral = sealedMetadata.copyOf(32)
            val shared = X25519.sharedSecret(recipientPrivateKey, ephemeral)
            val key = HKDF.deriveKey(shared, salt = ephemeral + published, info = "hidemine/v1/inbox".toByteArray(), length = 32)
            val json = BlobCipher.decrypt(sealedMetadata.copyOfRange(32, sealedMetadata.size), key)
            val metadata = Json.Fields(Json.parseObject(json))
            val contents = BlobCipher.decrypt(File(folder, "$id.item").readBytes(), key)
            fixtureRecord(
                "id" to id, "ephemeralPublicKey" to ephemeral.toHex(), "key" to key.toHex(),
                "metadataJSON" to String(json, Charsets.UTF_8), "name" to metadata.string("name"),
                "receivedAt" to metadata.double("receivedAt"), "vault" to metadata.optionalString("vault"),
                "folder" to metadata.optionalString("folder"), "plainSize" to contents.size.toLong(),
                "plainSHA256" to sha256Hex(contents),
            )
        }
        return fixtureRecord(
            "path" to path, "recipientPrivateKey" to recipientPrivateKey.toHex(), "recipientPublicKey" to published.toHex(),
            "items" to items,
        )
    }

    /** `TOO_SHORT` → `tooShort`: how Swift prints the case of an enum. */
    private fun swiftCaseName(name: String): String {
        val words = name.lowercase().split('_')
        return words.first() + words.drop(1).joinToString("") { it.replaceFirstChar(Char::uppercaseChar) }
    }
}

// MARK: - Checks that hold between sections

/** Port of `FixtureCheck` (FixtureTests.swift). */
internal object FixtureCheck {
    /**
     * The store holds the index and every blob the index lists, and nothing else; every parent
     * is a folder of the hideout.
     */
    fun store(store: JsonObject) {
        val entries = store.objects("entries")
        val listed = (listOf(store.string("locator")) + entries.flatMap { listOfNotNull(it.stringOrNull("blobID"), it.stringOrNull("thumbBlobID")) }).toSet()
        val blobs = store.strings("blobs").toSet()
        if (listed != blobs) throw FixtureError("Store holds ${blobs.sorted()}, the index lists ${listed.sorted()}")
        val folders = entries.filter { it.boolean("isFolder") }.map { it.string("id") }.toSet()
        for (entry in entries) {
            val parent = entry.stringOrNull("parentID") ?: continue
            if (parent !in folders) throw FixtureError("${entry.string("path")} is in something that is not a folder")
        }
    }

    /**
     * The transfer file holds what the hideout holds, every folder before what is in it, in the
     * order section 3.8 gives: breadth first, in each folder the folders first, then by name.
     */
    fun transfer(transfer: JsonObject, store: JsonObject) {
        val items = transfer.objects("items")
        val storeEntries = store.objects("entries")
        if (transfer.stringOrNull("name") != store.obj("index").stringOrNull("name") || items.size != storeEntries.size) {
            throw FixtureError("The transfer file does not hold the hideout")
        }
        val entries = storeEntries.associateBy { it.string("id") }
        val seen = HashSet<String>()
        for (item in items) {
            val name = item.string("name")
            val entry = entries[item.string("id")] ?: throw FixtureError("$name is not in the hideout")
            val parent = item.stringOrNull("parentID")
            if (parent != null && parent !in seen) throw FixtureError("$name comes before its folder")
            seen.add(item.string("id"))
            val same = entry.string("name") == name && entry.stringOrNull("parentID") == parent &&
                entry.boolean("isFolder") == item.boolean("isFolder") &&
                entry.double("createdAt") == item.double("createdAt") && entry.double("modifiedAt") == item.double("modifiedAt") &&
                entry.intOrNull("pixelWidth") == item.intOrNull("pixelWidth") &&
                entry.intOrNull("pixelHeight") == item.intOrNull("pixelHeight") &&
                entry.doubleOrNull("duration") == item.doubleOrNull("duration") &&
                entry.stringOrNull("sha256") == item.stringOrNull("sha256") &&
                entry.stringOrNull("thumbSHA256") == item.stringOrNull("thumbSHA256") &&
                (item.boolean("isFolder") || entry.long("size") == item.long("length"))
            if (!same) throw FixtureError("$name in the transfer file differs from the hideout's")
        }
        val order = ArrayList<String>()
        val parents = ArrayDeque<String?>()
        parents.addLast(null)
        while (parents.isNotEmpty()) {
            val parent = parents.removeFirst()
            val children = storeEntries.filter { it.stringOrNull("parentID") == parent }.sortedWith { a, b ->
                val byKind = (if (a.boolean("isFolder")) 0 else 1).compareTo(if (b.boolean("isFolder")) 0 else 1)
                if (byKind != 0) byKind else SwiftOrder.compare(a.string("name"), b.string("name"))
            }
            order += children.map { it.string("id") }
            children.filter { it.boolean("isFolder") }.forEach { parents.addLast(it.string("id")) }
        }
        if (order != items.map { it.string("id") }) throw FixtureError("The transfer file lists its items in another order than section 3.8 gives")
    }
}

// MARK: - fixtures.json

internal typealias JsonObject = Map<String, Any?>

/** A record as `fixtures.json` holds it: a key whose value is null is left out, as Swift's `JSONEncoder` leaves out nil. */
internal fun fixtureRecord(vararg pairs: Pair<String, Any?>): LinkedHashMap<String, Any?> {
    val record = LinkedHashMap<String, Any?>()
    for ((key, value) in pairs) if (value != null) record[key] = value
    return record
}

internal fun kdfRecord(parameters: KDFParameters): JsonObject = fixtureRecord(
    "memoryKiB" to parameters.memoryKiB, "iterations" to parameters.iterations, "parallelism" to parameters.parallelism,
)

internal fun kdf(record: JsonObject) = KDFParameters(
    memoryKiB = record.int("memoryKiB"), iterations = record.int("iterations"), parallelism = record.int("parallelism"),
)

private fun JsonObject.value(key: String): Any = this[key] ?: throw FixtureError("$key is missing")

internal fun JsonObject.string(key: String): String = value(key) as? String ?: throw FixtureError("$key is not a string")
internal fun JsonObject.stringOrNull(key: String): String? = this[key]?.let { string(key) }
internal fun JsonObject.strings(key: String): List<String> = (value(key) as List<*>).map { it as String }
internal fun JsonObject.boolean(key: String): Boolean = value(key) as? Boolean ?: throw FixtureError("$key is not a boolean")
internal fun JsonObject.long(key: String): Long = when (val v = value(key)) {
    is Long -> v
    is Int -> v.toLong()
    else -> throw FixtureError("$key is not an integer: $v")
}
internal fun JsonObject.int(key: String): Int = Math.toIntExact(long(key))
internal fun JsonObject.intOrNull(key: String): Int? = this[key]?.let { int(key) }
internal fun JsonObject.double(key: String): Double = (value(key) as? Number)?.toDouble() ?: throw FixtureError("$key is not a number")
internal fun JsonObject.doubleOrNull(key: String): Double? = this[key]?.let { double(key) }
internal fun JsonObject.bytes(key: String): ByteArray = string(key).hexToBytes()
internal fun JsonObject.ints(key: String): List<Int> = (value(key) as List<*>).map { Math.toIntExact((it as Number).toLong()) }

@Suppress("UNCHECKED_CAST")
internal fun JsonObject.obj(key: String): JsonObject = value(key) as? JsonObject ?: throw FixtureError("$key is not an object")

@Suppress("UNCHECKED_CAST")
internal fun JsonObject.objects(key: String): List<JsonObject> = (value(key) as List<*>).map { it as JsonObject }

/** Reads `fixtures.json` and writes it as Swift's `JSONEncoder` does with `[.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]`. */
internal object FixtureJson {
    fun read(file: File): JsonObject = Json.parseObject(file.readBytes())

    fun write(value: Any?): String = StringBuilder().also {
        write(value, it, 0)
        it.append('\n')
    }.toString()

    private fun write(value: Any?, out: StringBuilder, depth: Int) {
        when (value) {
            null -> out.append("null")
            is String -> string(value, out)
            is Boolean -> out.append(if (value) "true" else "false")
            is Int, is Long -> out.append(value.toString())
            is Double -> out.append(number(value))
            is Map<*, *> -> {
                val entries = value.entries.filter { it.value != null }.sortedWith { a, b -> SwiftOrder.compare(a.key as String, b.key as String) }
                out.append("{\n")
                entries.forEachIndexed { i, entry ->
                    indent(out, depth + 1)
                    string(entry.key as String, out)
                    out.append(" : ")
                    write(entry.value, out, depth + 1)
                    out.append(if (i < entries.size - 1) ",\n" else "\n")
                }
                if (entries.isEmpty()) out.append('\n')
                indent(out, depth)
                out.append('}')
            }
            is List<*> -> {
                out.append("[\n")
                value.forEachIndexed { i, element ->
                    indent(out, depth + 1)
                    write(element, out, depth + 1)
                    out.append(if (i < value.size - 1) ",\n" else "\n")
                }
                if (value.isEmpty()) out.append('\n')
                indent(out, depth)
                out.append(']')
            }
            else -> throw FixtureError("Cannot write ${value::class.java.name} to fixtures.json")
        }
    }

    private fun indent(out: StringBuilder, depth: Int) {
        repeat(depth) { out.append("  ") }
    }

    private fun string(value: String, out: StringBuilder) {
        out.append('"')
        for (c in value) {
            when {
                c == '"' -> out.append("\\\"")
                c == '\\' -> out.append("\\\\")
                c == '\n' -> out.append("\\n")
                c == '\r' -> out.append("\\r")
                c == '\t' -> out.append("\\t")
                c == '\b' -> out.append("\\b")
                c == '\u000C' -> out.append("\\f")
                c < ' ' -> out.append(String.format(java.util.Locale.ROOT, "\\u%04x", c.code))
                else -> out.append(c)
            }
        }
        out.append('"')
    }

    /** The shortest decimal that reads back as the same double, as Swift writes one; whole ones without a fraction. */
    fun number(value: Double): String {
        if (!value.isFinite()) throw FixtureError("$value is not a JSON number")
        if (value == Math.rint(value) && abs(value) < 9.007199254740992E15) return value.toLong().toString()
        for (precision in 1..17) {
            val decimal = BigDecimal(value).round(MathContext(precision, RoundingMode.HALF_EVEN))
            if (decimal.toDouble() == value) return decimal.stripTrailingZeros().toPlainString()
        }
        return BigDecimal(value).toPlainString()
    }
}

/**
 * Compares a record with what was recorded, down to every value: the same keys (an absent key
 * and a null are the same, as for Swift's optionals), the same strings and booleans, and the same
 * numbers (a whole number reads as an integer; a double has to be the same double).
 */
internal fun assertJsonEquals(expected: Any?, actual: Any?, path: String) {
    when {
        expected is Map<*, *> -> {
            if (actual !is Map<*, *>) fail("$path: expected an object, got $actual")
            val expectedKeys = expected.filterValues { it != null }.keys.map { it as String }.toSortedSet()
            val actualKeys = actual.filterValues { it != null }.keys.map { it as String }.toSortedSet()
            assertEquals(expectedKeys, actualKeys, "$path: keys")
            for (key in expectedKeys) assertJsonEquals(expected[key], actual[key], "$path.$key")
        }
        expected is List<*> -> {
            if (actual !is List<*>) fail("$path: expected a list, got $actual")
            assertEquals(expected.size, actual.size, "$path: number of elements")
            for (i in expected.indices) assertJsonEquals(expected[i], actual[i], "$path[$i]")
        }
        expected is Number -> {
            if (actual !is Number) fail("$path: expected $expected, got $actual")
            val integral = { n: Number -> n is Long || n is Int || n is Short || n is Byte }
            if (integral(expected) && integral(actual)) {
                assertEquals(expected.toLong(), actual.toLong(), path)
            } else {
                assertSameDouble(expected.toDouble(), actual.toDouble(), path)
                if (expected is Double && expected != Math.rint(expected) && integral(actual)) fail("$path: expected $expected, got the integer $actual")
            }
        }
        else -> assertEquals(expected, actual, path)
    }
}

/** The same double, bit for bit. */
internal fun assertSameDouble(expected: Double?, actual: Double?, message: String) {
    if (expected == null || actual == null) {
        assertEquals(expected, actual, message)
        return
    }
    assertTrue(
        java.lang.Double.doubleToLongBits(expected) == java.lang.Double.doubleToLongBits(actual),
        "$message: expected ${FixtureJson.number(expected)} (${expected.toRawBits().toString(16)}), got ${FixtureJson.number(actual)} (${actual.toRawBits().toString(16)})",
    )
}

/** Swift's `String <`: by Unicode scalars of the canonically composed text. */
internal object SwiftOrder : Comparator<String> {
    override fun compare(a: String, b: String): Int {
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
}

internal fun sha256Hex(data: ByteArray): String = Hash.sha256(data).toHex()

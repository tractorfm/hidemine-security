package fm.tractor.hidemine.core

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RecoveryPhraseTests {
    /** The 16-byte vectors of BIP-39's reference implementation (trezor/python-mnemonic, vectors.json). */
    private val vectors = listOf(
        "00000000000000000000000000000000" to "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f" to "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "80808080808080808080808080808080" to "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        "ffffffffffffffffffffffffffffffff" to "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
        "9e885d952ad362caeb4efe34a8e91bd2" to "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
        "c0ba5a8e914111210f2bd131f3d5e08d" to "scheme spot photo card baby mountain device kick cradle pact join borrow",
        "23db8160a31d3e0dca3688ed941adbf3" to "cat swing flag economy stadium alone churn speed unique patch report train",
        "f30f8c1da665478f49b001d94c5fc452" to "vessel ladder alter error federal sibling chat ability sun glass valve picture",
    )

    @Test
    fun testWordList() {
        val list = RecoveryPhrase.wordlist
        assertEquals(2048, list.size)
        assertEquals("abandon", list.first())
        assertEquals("zoo", list.last())
        // The official file, byte for byte.
        assertEquals(
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
            Hash.sha256((list.joinToString("\n") + "\n").toByteArray()).toHex(),
        )
        assertEquals(list.size, list.map { it.take(RecoveryPhrase.distinctPrefixLength) }.toSet().size)
    }

    @Test
    fun testBIP39Vectors() {
        for ((entropy, phrase) in vectors) {
            assertEquals(phrase.split(" "), RecoveryPhrase.words(entropy.hexToBytes()), entropy)
            assertContentEquals(entropy.hexToBytes(), RecoveryPhrase.entropy(phrase.split(" ")), phrase)
            assertContentEquals(entropy.hexToBytes(), RecoveryPhrase.entropy(phrase), phrase)
        }
    }

    @Test
    fun testRoundTripOfRandomPhrases() {
        repeat(200) {
            val entropy = RecoveryPhrase.generate()
            val words = RecoveryPhrase.words(entropy)
            assertEquals(12, words.size)
            assertContentEquals(entropy, RecoveryPhrase.entropy(words))
        }
    }

    @Test
    fun testTypedWordsAreCompleted() {
        // Upper case, extra spaces and the first four letters of each word.
        val typed = "  OZON drill\tgrab FIBE curt grac pudd than crui elde eigh picn \n"
        assertContentEquals("9e885d952ad362caeb4efe34a8e91bd2".hexToBytes(), RecoveryPhrase.entropy(typed))
        // Separated by a no-break space and an ideographic space, as some keyboards type them.
        assertContentEquals(
            "00000000000000000000000000000000".hexToBytes(),
            RecoveryPhrase.entropy(List(11) { "abandon" }.joinToString("\u00A0") + "\u3000about"),
        )
        assertEquals("abandon", RecoveryPhrase.word(forTyped = "aban"))
        assertEquals("add", RecoveryPhrase.word(forTyped = "add"))
        assertEquals("address", RecoveryPhrase.word(forTyped = "addr"))
        // Too short to stand for one word, and not a word.
        assertNull(RecoveryPhrase.word(forTyped = "ab"))
        assertNull(RecoveryPhrase.word(forTyped = "xyzw"))
        assertEquals(listOf("abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse"), RecoveryPhrase.completions("ab"))
        assertEquals(listOf("zone", "zoo"), RecoveryPhrase.completions("zo"))
        assertEquals(listOf("add", "addict", "address"), RecoveryPhrase.completions("Add"))
        assertTrue(RecoveryPhrase.completions("").isEmpty())
        assertTrue(RecoveryPhrase.completions("qz").isEmpty())
    }

    @Test
    fun testWrongPhrasesAreRefused() {
        val words = vectors[4].second.split(" ")
        assertEquals(
            RecoveryPhrase.RecoveryPhraseException.WrongWordCount(11),
            assertFailsWith<RecoveryPhrase.RecoveryPhraseException> { RecoveryPhrase.entropy(words.dropLast(1)) },
        )
        assertEquals(
            RecoveryPhrase.RecoveryPhraseException.UnknownWord(2, "grabz"),
            assertFailsWith<RecoveryPhrase.RecoveryPhraseException> {
                RecoveryPhrase.entropy(words.toMutableList().also { it[2] = "grabz" })
            },
        )
        // A real word in the wrong place: the checksum tells.
        var refused = 0
        for (replacement in listOf("abandon", "zoo", "legal", "winner", "thank")) {
            val changed = words.toMutableList().also { it[5] = replacement }
            try {
                RecoveryPhrase.entropy(changed)
            } catch (e: RecoveryPhrase.RecoveryPhraseException.WrongChecksum) {
                refused += 1
            }
        }
        // 4 bits of checksum: a wrong word gets through once in 16.
        assertTrue(refused >= 4, "refused $refused of 5")
        // Swapping two words.
        val swapped = words.toMutableList().also { val w = it[0]; it[0] = it[1]; it[1] = w }
        assertFailsWith<RecoveryPhrase.RecoveryPhraseException.WrongChecksum> { RecoveryPhrase.entropy(swapped) }
    }

    @Test
    fun testRecoveryKey() {
        val entropy = "00000000000000000000000000000000".hexToBytes()
        assertContentEquals(
            HKDF.deriveKey(entropy, info = "hidemine/v1/recovery".toByteArray(), length = 32),
            RecoveryPhrase.recoveryKey(entropy),
        )
        assertEquals(32, RecoveryPhrase.recoveryKey(RecoveryPhrase.generate()).size)
    }
}

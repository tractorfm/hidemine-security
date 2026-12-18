package fm.tractor.hidemine.core

/**
 * The recovery phrase (android.md 3.11): 16 random bytes written as 12 words in the encoding of
 * BIP-39. The bytes are followed by the first 4 bits of their SHA-256 and cut into 11-bit numbers,
 * each the index of a word in BIP-39's English list of 2048. Only this encoding is taken from
 * BIP-39, not its seed derivation. The words are English lower case whatever the app's language.
 *
 * The phrase keys the Drive key file: [recoveryKey].
 */
object RecoveryPhrase {
    const val byteCount = 16
    const val wordCount = 12

    /** How many first letters tell every word of the list apart. */
    const val distinctPrefixLength = 4

    sealed class RecoveryPhraseException(message: String) : Exception(message) {
        /** Not 12 words. */
        class WrongWordCount(val count: Int) : RecoveryPhraseException("Expected $wordCount words, got $count")

        /** A word, by its position from 0, that is not in the list. */
        class UnknownWord(val index: Int, val word: String) : RecoveryPhraseException("Unknown word ${index + 1}: $word")

        /** Every word is in the list, but they do not belong together: a word is wrong. */
        class WrongChecksum : RecoveryPhraseException("The words do not belong together")

        override fun equals(other: Any?): Boolean = when (this) {
            is WrongWordCount -> other is WrongWordCount && other.count == count
            is UnknownWord -> other is UnknownWord && other.index == index && other.word == word
            is WrongChecksum -> other is WrongChecksum
        }

        override fun hashCode(): Int = this::class.hashCode()
    }

    /** BIP-39's English list: 2048 words, sorted, the first four letters of each unique. */
    val wordlist: List<String> by lazy {
        val stream = RecoveryPhrase::class.java.getResourceAsStream("bip39-english.txt")
            ?: error("bip39-english.txt is missing from the resources")
        val words = stream.use { it.readBytes() }.toString(Charsets.UTF_8).split('\n').map { it.trim() }.filter { it.isNotEmpty() }
        check(words.size == 2048) { "The word list has ${words.size} words" }
        words
    }

    private val indexOfWord: Map<String, Int> by lazy { wordlist.withIndex().associate { it.value to it.index } }

    /** New random phrase bytes. */
    fun generate(): ByteArray = SecureRandom.data(byteCount)

    /** The 12 words for 16 bytes. */
    fun words(entropy: ByteArray): List<String> {
        require(entropy.size == byteCount) { "A phrase is $byteCount bytes" }
        val checksum = Hash.sha256(entropy)[0].toInt() and 0xff
        // 132 bits: the 128 of the bytes, then the top 4 of the checksum.
        val bits = BooleanArray(byteCount * 8 + 4)
        for (i in 0 until byteCount * 8) bits[i] = (entropy[i / 8].toInt() shr (7 - i % 8)) and 1 == 1
        for (i in 0 until 4) bits[byteCount * 8 + i] = (checksum shr (7 - i)) and 1 == 1
        return List(wordCount) { word ->
            var index = 0
            for (bit in 0 until 11) index = (index shl 1) or (if (bits[word * 11 + bit]) 1 else 0)
            wordlist[index]
        }
    }

    /**
     * The 16 bytes of 12 words. Each word is a whole word of the list, in any case, or its first
     * four letters or more. Refuses a wrong number of words, a word not in the list, and words
     * whose checksum does not match, before anything is tried with them.
     */
    fun entropy(words: List<String>): ByteArray {
        if (words.size != wordCount) throw RecoveryPhraseException.WrongWordCount(words.size)
        val indices = words.mapIndexed { position, typed ->
            val word = word(forTyped = typed) ?: throw RecoveryPhraseException.UnknownWord(position, typed)
            indexOfWord.getValue(word)
        }
        val bits = BooleanArray(wordCount * 11)
        for ((position, index) in indices.withIndex()) {
            for (bit in 0 until 11) bits[position * 11 + bit] = (index shr (10 - bit)) and 1 == 1
        }
        val entropy = ByteArray(byteCount)
        for (i in 0 until byteCount * 8) {
            if (bits[i]) entropy[i / 8] = (entropy[i / 8].toInt() or (1 shl (7 - i % 8))).toByte()
        }
        var stated = 0
        for (i in 0 until 4) stated = (stated shl 1) or (if (bits[byteCount * 8 + i]) 1 else 0)
        val checksum = (Hash.sha256(entropy)[0].toInt() and 0xff) shr 4
        if (stated != checksum) throw RecoveryPhraseException.WrongChecksum()
        return entropy
    }

    /** The bytes of a phrase as typed: words separated by any whitespace. */
    fun entropy(phrase: String): ByteArray = entropy(split(phrase))

    /** The words of typed text, in lower case, separated by any Unicode whitespace. */
    fun split(phrase: String): List<String> {
        val words = ArrayList<String>()
        val current = StringBuilder()
        var i = 0
        while (i <= phrase.length) {
            val cp = if (i < phrase.length) phrase.codePointAt(i) else ' '.code
            if (isUnicodeWhitespace(cp)) {
                if (current.isNotEmpty()) words.add(current.toString().lowercase())
                current.setLength(0)
            } else {
                current.appendCodePoint(cp)
            }
            i += if (i < phrase.length) Character.charCount(cp) else 1
        }
        return words
    }

    /** The list's words that start with what was typed, for completion. Empty for nothing typed. */
    fun completions(prefix: String): List<String> {
        val typed = prefix.trimmingScalars(::isUnicodeWhitespace).lowercase()
        if (typed.isEmpty()) return emptyList()
        // The list is sorted: the matches are one run.
        var low = 0
        var high = wordlist.size
        while (low < high) {
            val middle = (low + high) / 2
            if (wordlist[middle] < typed) low = middle + 1 else high = middle
        }
        val result = ArrayList<String>()
        var i = low
        while (i < wordlist.size && wordlist[i].startsWith(typed)) result.add(wordlist[i++])
        return result
    }

    /**
     * The word that what was typed stands for: the word itself, or the one word that starts with
     * the first four letters or more. Null if it stands for none, or for more than one.
     */
    fun word(forTyped: String): String? {
        val typed = forTyped.trimmingScalars(::isUnicodeWhitespace).lowercase()
        if (typed in indexOfWord) return typed
        if (typed.length < distinctPrefixLength) return null
        return completions(typed).singleOrNull()
    }

    /** The key the Drive key file is sealed under: HKDF(the 16 bytes, "hidemine/v1/recovery"). */
    fun recoveryKey(entropy: ByteArray): ByteArray {
        require(entropy.size == byteCount) { "A phrase is $byteCount bytes" }
        return HKDF.deriveKey(entropy, info = "${KeyDerivation.version}/recovery".toByteArray(), length = 32)
    }
}

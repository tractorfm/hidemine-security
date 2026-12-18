package fm.tractor.hidemine.core

import java.text.CollationElementIterator
import java.text.Collator
import java.text.RuleBasedCollator
import java.util.Locale

/**
 * The order of Foundation's `localizedStandardCompare`, which the Finder and the iOS app sort
 * names by (android.md 3.6): numbers compared as numbers ("file2" before "file10"), letters
 * compared without regard to case or accents first, and only then lower case before upper case
 * ("a" < "ä" < "Ä" < "apple"). White space comes before punctuation and symbols, those before
 * numbers, and numbers before letters, as in ICU's root order; letters are ordered by the
 * collator of the current locale. Of two names that differ only in leading zeros, the one with
 * fewer comes first.
 *
 * A key is made once per name ([key]); comparing keys is cheap.
 */
internal class NaturalOrder(locale: Locale = Locale.getDefault()) {
    private val collator: RuleBasedCollator? =
        (Collator.getInstance(locale) as? RuleBasedCollator)?.also {
            it.strength = Collator.TERTIARY
            it.decomposition = Collator.CANONICAL_DECOMPOSITION
        }

    class Key internal constructor(
        val text: String,
        /** Classes and weights: a white space, a symbol, a number or a letter each. */
        internal val primary: List<Element>,
        internal val secondary: IntArray,
        internal val tertiary: IntArray,
        internal val leadingZeros: Int,
    )

    internal class Element(val kind: Int, val weight: Int, val digits: String? = null)

    fun key(text: String): Key {
        val primary = ArrayList<Element>()
        val secondary = ArrayList<Int>()
        val tertiary = ArrayList<Int>()
        var zeros = 0
        var index = 0
        while (index < text.length) {
            val cp = text.codePointAt(index)
            when {
                isDigit(cp) -> {
                    val digits = StringBuilder()
                    var end = index
                    while (end < text.length && isDigit(text.codePointAt(end))) {
                        val point = text.codePointAt(end)
                        digits.append(Character.digit(point, 10))
                        end += Character.charCount(point)
                    }
                    var start = 0
                    while (start < digits.length - 1 && digits[start] == '0') start++
                    zeros += start
                    primary.add(Element(NUMBER, 0, digits.substring(start)))
                    index = end
                }
                isLetter(cp) -> {
                    var end = index
                    while (end < text.length) {
                        val point = text.codePointAt(end)
                        if (!isLetter(point) || isDigit(point)) break
                        end += Character.charCount(point)
                    }
                    letters(text.substring(index, end), primary, secondary, tertiary)
                    index = end
                }
                Character.isWhitespace(cp) || Character.isSpaceChar(cp) -> {
                    primary.add(Element(SPACE, cp))
                    index += Character.charCount(cp)
                }
                else -> {
                    val rank = punctuation.indexOf(cp.toChar()).takeIf { cp < 0x10000 && it >= 0 } ?: (punctuation.length + cp)
                    primary.add(Element(SYMBOL, rank))
                    index += Character.charCount(cp)
                }
            }
        }
        return Key(text, primary, secondary.toIntArray(), tertiary.toIntArray(), zeros)
    }

    private fun letters(run: String, primary: MutableList<Element>, secondary: MutableList<Int>, tertiary: MutableList<Int>) {
        val collator = collator
        if (collator == null) {
            for (ch in run) {
                primary.add(Element(LETTER, ch.lowercaseChar().code))
                tertiary.add(if (ch.isUpperCase()) 1 else 0)
            }
            return
        }
        val elements = collator.getCollationElementIterator(run)
        while (true) {
            val element = elements.next()
            if (element == CollationElementIterator.NULLORDER) break
            val first = CollationElementIterator.primaryOrder(element)
            if (first != 0) primary.add(Element(LETTER, first))
            val second = CollationElementIterator.secondaryOrder(element).toInt()
            val third = CollationElementIterator.tertiaryOrder(element).toInt()
            if (first != 0 || second != 0) secondary.add(second)
            if (first != 0 || second != 0 || third != 0) tertiary.add(third)
        }
    }

    fun compare(a: Key, b: Key): Int {
        val count = minOf(a.primary.size, b.primary.size)
        for (i in 0 until count) {
            val x = a.primary[i]
            val y = b.primary[i]
            if (x.kind != y.kind) return x.kind.compareTo(y.kind)
            val order = if (x.kind == NUMBER) {
                val p = x.digits!!
                val q = y.digits!!
                if (p.length != q.length) p.length.compareTo(q.length) else p.compareTo(q)
            } else {
                x.weight.compareTo(y.weight)
            }
            if (order != 0) return order
        }
        if (a.primary.size != b.primary.size) return a.primary.size.compareTo(b.primary.size)
        compareArrays(a.secondary, b.secondary).let { if (it != 0) return it }
        compareArrays(a.tertiary, b.tertiary).let { if (it != 0) return it }
        if (a.leadingZeros != b.leadingZeros) return a.leadingZeros.compareTo(b.leadingZeros)
        return a.text.compareTo(b.text)
    }

    fun compare(a: String, b: String): Int = compare(key(a), key(b))

    private fun compareArrays(a: IntArray, b: IntArray): Int {
        for (i in 0 until minOf(a.size, b.size)) {
            if (a[i] != b[i]) return a[i].compareTo(b[i])
        }
        return a.size.compareTo(b.size)
    }

    private companion object {
        const val SPACE = 1
        const val SYMBOL = 2
        const val NUMBER = 3
        const val LETTER = 4

        /** ICU's root order of the common punctuation and symbols; others follow by code point. */
        const val punctuation = "_-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$"

        fun isDigit(cp: Int) = Character.getType(cp) == Character.DECIMAL_DIGIT_NUMBER.toInt()

        fun isLetter(cp: Int): Boolean = when (Character.getType(cp)) {
            Character.UPPERCASE_LETTER.toInt(), Character.LOWERCASE_LETTER.toInt(), Character.TITLECASE_LETTER.toInt(),
            Character.MODIFIER_LETTER.toInt(), Character.OTHER_LETTER.toInt(), Character.NON_SPACING_MARK.toInt(),
            Character.COMBINING_SPACING_MARK.toInt(), Character.ENCLOSING_MARK.toInt() -> true
            else -> false
        }
    }
}

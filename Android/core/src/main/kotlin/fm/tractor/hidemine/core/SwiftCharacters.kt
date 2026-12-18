package fm.tractor.hidemine.core

/**
 * Swift's `Character`: an extended grapheme cluster (Unicode UAX #29), for the code that walks
 * text the way Swift does. A keycap emoji such as `*️⃣` is one character there, not an asterisk
 * followed by more, and the note parser has to agree on that to read a note the same way.
 *
 * The rules implemented: CR LF, controls, Hangul syllable sequences, Extend and ZWJ, spacing
 * marks, emoji ZWJ sequences, pairs of regional indicators (flags). Not implemented: Prepend
 * and the Indic conjunct rule (GB9c), which only concern scripts whose clusters never hold the
 * ASCII markers the parser looks for.
 */
internal fun String.swiftCharacters(): List<String> {
    val result = ArrayList<String>(length)
    var start = 0
    var index = 0
    var previous = -1
    var previousBreak = BreakClass.OTHER
    // Emoji ZWJ sequences (GB11) and regional indicator pairs (GB12, GB13).
    var pictographicRun = false
    var regionalCount = 0
    while (index < length) {
        val cp = codePointAt(index)
        val type = breakClass(cp)
        if (previous >= 0 && isBoundary(previousBreak, type, isExtendedPictographic(cp), pictographicRun, regionalCount)) {
            result.add(substring(start, index))
            start = index
            regionalCount = 0
        }
        if (type == BreakClass.REGIONAL_INDICATOR) regionalCount += 1 else regionalCount = 0
        // True while the text so far ends in ExtPict Extend* (ZWJ).
        pictographicRun = when {
            isExtendedPictographic(cp) -> true
            type == BreakClass.EXTEND -> pictographicRun && previousBreak != BreakClass.ZWJ
            type == BreakClass.ZWJ -> pictographicRun && previousBreak != BreakClass.ZWJ
            else -> false
        }
        previous = cp
        previousBreak = type
        index += Character.charCount(cp)
    }
    if (start < length) result.add(substring(start))
    return result
}

/** The first Unicode scalar of a character, which Swift's character properties look at. */
private fun String.firstScalar(): Int = if (isEmpty()) 0 else codePointAt(0)

/** `Character.isWhitespace`: the Unicode White_Space property of the first scalar. */
internal fun String.isSwiftWhitespace(): Boolean = isUnicodeWhitespace(firstScalar())

/** `Character.isLetter`: the Alphabetic property of the first scalar. */
internal fun String.isSwiftLetter(): Boolean = isNotEmpty() && Character.isAlphabetic(firstScalar())

/** `Character.isNumber`: the first scalar has a numeric type. */
internal fun String.isSwiftNumber(): Boolean {
    if (isEmpty()) return false
    return when (Character.getType(firstScalar())) {
        Character.DECIMAL_DIGIT_NUMBER.toInt(), Character.LETTER_NUMBER.toInt(), Character.OTHER_NUMBER.toInt() -> true
        else -> false
    }
}

/** A single ASCII digit, as `$0.isASCII && $0.isNumber` finds it. */
internal fun String.isAsciiDigit(): Boolean = length == 1 && this[0] in '0'..'9'

internal fun isUnicodeWhitespace(cp: Int): Boolean =
    cp in 0x09..0x0D || cp == 0x20 || cp == 0x85 || cp == 0xA0 || cp == 0x1680 || cp in 0x2000..0x200A ||
        cp == 0x2028 || cp == 0x2029 || cp == 0x202F || cp == 0x205F || cp == 0x3000

/** Foundation's `CharacterSet.whitespaces`: space separators, tab, and the zero width space. */
internal fun isFoundationWhitespace(cp: Int): Boolean =
    cp == 0x09 || cp == 0x200B || Character.getType(cp) == Character.SPACE_SEPARATOR.toInt()

/** Foundation's `CharacterSet.whitespacesAndNewlines`. */
internal fun isFoundationWhitespaceOrNewline(cp: Int): Boolean =
    isFoundationWhitespace(cp) || cp in 0x0A..0x0D || cp == 0x85 || cp == 0x2028 || cp == 0x2029

/** `trimmingCharacters(in:)`, by scalars as Foundation does. */
internal fun String.trimmingScalars(test: (Int) -> Boolean): String {
    var start = 0
    while (start < length) {
        val cp = codePointAt(start)
        if (!test(cp)) break
        start += Character.charCount(cp)
    }
    var end = length
    while (end > start) {
        val cp = codePointBefore(end)
        if (!test(cp)) break
        end -= Character.charCount(cp)
    }
    return substring(start, end)
}

private enum class BreakClass { CR, LF, CONTROL, EXTEND, ZWJ, REGIONAL_INDICATOR, SPACING_MARK, L, V, T, LV, LVT, OTHER }

private fun breakClass(cp: Int): BreakClass {
    when (cp) {
        0x0D -> return BreakClass.CR
        0x0A -> return BreakClass.LF
        0x200D -> return BreakClass.ZWJ
        0x200C -> return BreakClass.EXTEND
    }
    if (cp in 0x1F1E6..0x1F1FF) return BreakClass.REGIONAL_INDICATOR
    // Emoji modifiers, tags (subdivision flags), half-width katakana voiced marks.
    if (cp in 0x1F3FB..0x1F3FF || cp in 0xE0020..0xE007F || cp == 0xFF9E || cp == 0xFF9F) return BreakClass.EXTEND
    if (cp in 0x1100..0x115F || cp in 0xA960..0xA97C) return BreakClass.L
    if (cp in 0x1160..0x11A7 || cp in 0xD7B0..0xD7C6) return BreakClass.V
    if (cp in 0x11A8..0x11FF || cp in 0xD7CB..0xD7FB) return BreakClass.T
    if (cp in 0xAC00..0xD7A3) return if ((cp - 0xAC00) % 28 == 0) BreakClass.LV else BreakClass.LVT
    if (cp == 0x0E33 || cp == 0x0EB3) return BreakClass.SPACING_MARK
    return when (Character.getType(cp)) {
        Character.NON_SPACING_MARK.toInt(), Character.ENCLOSING_MARK.toInt() -> BreakClass.EXTEND
        Character.COMBINING_SPACING_MARK.toInt() -> BreakClass.SPACING_MARK
        Character.CONTROL.toInt(), Character.LINE_SEPARATOR.toInt(), Character.PARAGRAPH_SEPARATOR.toInt(),
        Character.FORMAT.toInt(), Character.SURROGATE.toInt(),
        -> BreakClass.CONTROL
        else -> BreakClass.OTHER
    }
}

private fun isBoundary(
    before: BreakClass, after: BreakClass, afterIsPictographic: Boolean, pictographicRun: Boolean, regionalCount: Int,
): Boolean {
    if (before == BreakClass.CR && after == BreakClass.LF) return false // GB3
    if (before == BreakClass.CR || before == BreakClass.LF || before == BreakClass.CONTROL) return true // GB4
    if (after == BreakClass.CR || after == BreakClass.LF || after == BreakClass.CONTROL) return true // GB5
    if (before == BreakClass.L && after in setOf(BreakClass.L, BreakClass.V, BreakClass.LV, BreakClass.LVT)) return false // GB6
    if ((before == BreakClass.LV || before == BreakClass.V) && (after == BreakClass.V || after == BreakClass.T)) return false // GB7
    if ((before == BreakClass.LVT || before == BreakClass.T) && after == BreakClass.T) return false // GB8
    if (after == BreakClass.EXTEND || after == BreakClass.ZWJ) return false // GB9
    if (after == BreakClass.SPACING_MARK) return false // GB9a
    if (before == BreakClass.ZWJ && pictographicRun && afterIsPictographic) return false // GB11
    if (before == BreakClass.REGIONAL_INDICATOR && after == BreakClass.REGIONAL_INDICATOR) return regionalCount % 2 == 0 // GB12, GB13
    return true
}

/** Extended_Pictographic, by the ranges emoji live in. Only consulted right after a ZWJ. */
private fun isExtendedPictographic(cp: Int): Boolean =
    cp == 0x00A9 || cp == 0x00AE || cp == 0x203C || cp == 0x2049 || cp == 0x2122 || cp == 0x2139 ||
        cp in 0x2194..0x21AA || cp in 0x231A..0x23FF || cp == 0x24C2 || cp in 0x25AA..0x25FE ||
        cp in 0x2600..0x27BF || cp in 0x2934..0x2935 || cp in 0x2B05..0x2B55 || cp == 0x3030 || cp == 0x303D ||
        cp == 0x3297 || cp == 0x3299 ||
        (cp in 0x1F000..0x1FAFF && cp !in 0x1F1E6..0x1F1FF && cp !in 0x1F3FB..0x1F3FF) || cp in 0x1FC00..0x1FFFD

package fm.tractor.hidemine.core

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/**
 * Port of Markdown.swift: a small, lossless-for-what-it-supports Markdown model used by the note
 * editor (android.md 3.10).
 *
 * Supported: headings (#, ##, ###), bullet lists, numbered lists, task lists, block quotes,
 * fenced code blocks, embedded media (`![caption](path)` on a line of its own), and inline bold,
 * italic, strikethrough and code.
 *
 * Text is walked by Swift characters (grapheme clusters, [swiftCharacters]), as the Swift code
 * does, so that a note is read and written back the same on both platforms.
 */
data class MarkdownDocument(val blocks: List<MarkdownBlock> = emptyList())

data class MarkdownBlock(val kind: Kind, val runs: List<MarkdownRun>) {
    constructor(kind: Kind, text: String) : this(kind, if (text.isEmpty()) emptyList() else listOf(MarkdownRun(text)))

    sealed class Kind {
        data object Paragraph : Kind()
        data class Heading(val level: Int) : Kind()
        data object Bullet : Kind()
        data object Numbered : Kind()
        data class Task(val done: Boolean) : Kind()
        data object Quote : Kind()
        data object Code : Kind()

        /** A reference to another file, by path. The block's text is the caption. */
        data class Embed(val path: String) : Kind()
    }

    val text: String get() = runs.joinToString("") { it.text }
}

data class MarkdownRun(
    val text: String,
    val bold: Boolean = false,
    val italic: Boolean = false,
    val strike: Boolean = false,
    val code: Boolean = false,
) {
    internal fun sameStyle(other: MarkdownRun): Boolean =
        bold == other.bold && italic == other.italic && strike == other.strike && code == other.code
}

object MarkdownCodec {
    // Parsing

    fun parse(source: String): MarkdownDocument {
        val blocks = ArrayList<MarkdownBlock>()
        var codeLines: MutableList<String>? = null
        val lines = source.replace("\r\n", "\n").split("\n")

        for (line in lines) {
            if (hasPrefix(line, "```")) {
                val open = codeLines
                if (open != null) {
                    blocks.add(MarkdownBlock(MarkdownBlock.Kind.Code, open.joinToString("\n")))
                    codeLines = null
                } else {
                    codeLines = ArrayList()
                }
                continue
            }
            if (codeLines != null) {
                codeLines.add(line)
                continue
            }
            blocks.add(parseLine(line))
        }
        codeLines?.let { blocks.add(MarkdownBlock(MarkdownBlock.Kind.Code, it.joinToString("\n"))) }
        // A trailing newline in the file is not an extra empty paragraph.
        val last = blocks.lastOrNull()
        if (blocks.size > 1 && last != null && last.kind == MarkdownBlock.Kind.Paragraph && last.runs.isEmpty()) {
            blocks.removeAt(blocks.size - 1)
        }
        return MarkdownDocument(blocks)
    }

    /** `![caption](path)` alone on a line. The path may be percent-encoded. */
    private fun parseEmbed(line: String): MarkdownBlock? {
        val trimmed = line.trimmingScalars(::isFoundationWhitespace)
        if (!hasPrefix(trimmed, "![") || !hasSuffix(trimmed, ")")) return null
        val chars = trimmed.swiftCharacters()
        var split = -1
        for (k in 0 until chars.size - 1) {
            if (chars[k] == "]" && chars[k + 1] == "(") {
                split = k
                break
            }
        }
        if (split < 0) return null
        val caption = chars.subList(2, split).joinToString("")
        val rawPath = chars.subList(split + 2, chars.size - 1).joinToString("")
        if (rawPath.isEmpty() || caption.contains("]") || rawPath.contains("(")) return null
        // Only references to files are embeds; web addresses stay ordinary text.
        if (rawPath.contains("://")) return null
        return MarkdownBlock(MarkdownBlock.Kind.Embed(path = removingPercentEncoding(rawPath) ?: rawPath), caption)
    }

    private fun parseLine(line: String): MarkdownBlock {
        parseEmbed(line)?.let { return it }
        for (level in 3 downTo 1) {
            val marker = "#".repeat(level) + " "
            if (hasPrefix(line, marker)) {
                return MarkdownBlock(MarkdownBlock.Kind.Heading(level), parseInline(dropFirst(line, marker.length)))
            }
        }
        for ((marker, done) in listOf("- [ ] " to false, "- [x] " to true, "- [X] " to true, "* [ ] " to false, "* [x] " to true)) {
            if (hasPrefix(line, marker)) {
                return MarkdownBlock(MarkdownBlock.Kind.Task(done), parseInline(dropFirst(line, marker.length)))
            }
        }
        for (marker in listOf("- ", "* ", "+ ")) {
            if (hasPrefix(line, marker)) {
                return MarkdownBlock(MarkdownBlock.Kind.Bullet, parseInline(dropFirst(line, 2)))
            }
        }
        if (hasPrefix(line, "> ")) {
            return MarkdownBlock(MarkdownBlock.Kind.Quote, parseInline(dropFirst(line, 2)))
        }
        if (line == ">") return MarkdownBlock(MarkdownBlock.Kind.Quote, emptyList<MarkdownRun>())
        val chars = line.swiftCharacters()
        val digits = chars.takeWhile { it.isAsciiDigit() }.size
        if (digits in 1..9) {
            val rest = chars.subList(digits, chars.size).joinToString("")
            if (hasPrefix(rest, ". ") || hasPrefix(rest, ") ")) {
                return MarkdownBlock(MarkdownBlock.Kind.Numbered, parseInline(dropFirst(rest, 2)))
            }
        }
        return MarkdownBlock(MarkdownBlock.Kind.Paragraph, parseInline(line))
    }

    /** Splits a line into styled runs. Unmatched markers are kept as literal text. */
    internal fun parseInline(text: String): List<MarkdownRun> {
        val chars = text.swiftCharacters()
        val runs = ArrayList<MarkdownRun>()
        val buffer = StringBuilder()
        var bold = false
        var italic = false
        var strike = false
        var i = 0

        fun flush(code: Boolean = false) {
            if (buffer.isEmpty()) return
            append(MarkdownRun(buffer.toString(), bold = bold, italic = italic, strike = strike, code = code), runs)
            buffer.setLength(0)
        }

        fun hasCloser(marker: List<String>, start: Int): Boolean {
            if (start >= chars.size) return false
            var j = start
            while (j + marker.size <= chars.size) {
                if (chars[j] == "\\") {
                    j += 2
                    continue
                }
                if (chars.subList(j, j + marker.size) == marker) {
                    // The closing marker must follow content, not whitespace.
                    return j > start && !chars[j - 1].isSwiftWhitespace()
                }
                j += 1
            }
            return false
        }

        fun matches(marker: List<String>): Boolean =
            i + marker.size <= chars.size && chars.subList(i, i + marker.size) == marker

        fun isWordChar(index: Int): Boolean =
            index >= 0 && index < chars.size && (chars[index].isSwiftLetter() || chars[index].isSwiftNumber())

        while (i < chars.size) {
            val c = chars[i]
            if (c == "\\" && i + 1 < chars.size && chars[i + 1].length == 1 && "\\`*_~#>-+[]().!".contains(chars[i + 1][0])) {
                buffer.append(chars[i + 1])
                i += 2
                continue
            }
            if (c == "`") {
                var close = -1
                for (k in i + 1 until chars.size) {
                    if (chars[k] == "`") {
                        close = k
                        break
                    }
                }
                if (close > i + 1) {
                    flush()
                    for (k in i + 1 until close) buffer.append(chars[k])
                    flush(code = true)
                    i = close + 1
                    continue
                }
            }
            if (matches(listOf("*", "*")) || matches(listOf("_", "_"))) {
                val marker = listOf(c, c)
                if (bold) {
                    flush(); bold = false; i += 2; continue
                } else if (i + 2 < chars.size && !chars[i + 2].isSwiftWhitespace() && hasCloser(marker, i + 2)) {
                    flush(); bold = true; i += 2; continue
                }
            }
            if (matches(listOf("~", "~"))) {
                if (strike) {
                    flush(); strike = false; i += 2; continue
                } else if (i + 2 < chars.size && !chars[i + 2].isSwiftWhitespace() && hasCloser(listOf("~", "~"), i + 2)) {
                    flush(); strike = true; i += 2; continue
                }
            }
            if (c == "*" || c == "_") {
                // Underscores inside words (snake_case) are literal.
                val intraword = c == "_" && isWordChar(i - 1) && isWordChar(i + 1)
                if (!intraword) {
                    if (italic) {
                        flush(); italic = false; i += 1; continue
                    } else if (i + 1 < chars.size && !chars[i + 1].isSwiftWhitespace() && chars[i + 1] != c &&
                        hasCloser(listOf(c), i + 1)
                    ) {
                        flush(); italic = true; i += 1; continue
                    }
                }
            }
            buffer.append(c)
            i += 1
        }
        flush()
        return runs
    }

    private fun append(run: MarkdownRun, runs: MutableList<MarkdownRun>) {
        val last = runs.lastOrNull()
        if (last != null && last.sameStyle(run)) {
            runs[runs.size - 1] = last.copy(text = last.text + run.text)
        } else {
            runs.add(run)
        }
    }

    // Serialising

    fun serialize(document: MarkdownDocument): String {
        val lines = ArrayList<String>()
        var number = 0
        for (block in document.blocks) {
            if (block.kind == MarkdownBlock.Kind.Numbered) number += 1 else number = 0
            when (val kind = block.kind) {
                MarkdownBlock.Kind.Paragraph -> lines.add(serializeInline(block.runs, escapeLineStart = true))
                is MarkdownBlock.Kind.Heading -> lines.add("#".repeat(minOf(3, maxOf(1, kind.level))) + " " + serializeInline(block.runs))
                MarkdownBlock.Kind.Bullet -> lines.add("- " + serializeInline(block.runs))
                MarkdownBlock.Kind.Numbered -> lines.add("$number. " + serializeInline(block.runs))
                is MarkdownBlock.Kind.Task -> lines.add((if (kind.done) "- [x] " else "- [ ] ") + serializeInline(block.runs))
                MarkdownBlock.Kind.Quote -> lines.add("> " + serializeInline(block.runs))
                MarkdownBlock.Kind.Code -> {
                    lines.add("```")
                    lines.add(block.text)
                    lines.add("```")
                }
                is MarkdownBlock.Kind.Embed -> {
                    val encoded = addingPercentEncoding(kind.path)
                    val caption = block.text.replace("]", "")
                    lines.add("![$caption]($encoded)")
                }
            }
        }
        return lines.joinToString("\n") + "\n"
    }

    internal fun serializeInline(runs: List<MarkdownRun>, escapeLineStart: Boolean = false): String {
        var output = StringBuilder()
        for (run in runs) {
            if (run.text.isEmpty()) continue
            if (run.code) {
                output.append("`").append(run.text.replace("`", "'")).append("`")
                continue
            }
            // Markers must hug the text, so surrounding whitespace stays outside them.
            val chars = run.text.swiftCharacters()
            val leading = chars.takeWhile { it.isSwiftWhitespace() }.size
            val trailing = chars.asReversed().takeWhile { it.isSwiftWhitespace() }.size
            val coreStart = leading
            val coreEnd = chars.size - trailing
            if (coreStart >= coreEnd) {
                output.append(run.text)
                continue
            }
            var marker = ""
            if (run.bold) marker += "**"
            if (run.italic) marker += "*"
            if (run.strike) marker += "~~"
            val closing = marker.reversed()
            output.append(chars.subList(0, leading).joinToString(""))
                .append(marker)
                .append(escape(chars.subList(coreStart, coreEnd)))
                .append(closing)
                .append(chars.subList(coreEnd, chars.size).joinToString(""))
        }
        if (escapeLineStart) output = StringBuilder(escapeBlockMarker(output.toString()))
        return output.toString()
    }

    private fun escape(chars: List<String>): String {
        val result = StringBuilder()
        for (c in chars) {
            if (c.length == 1 && "\\`*_~".contains(c[0])) result.append("\\")
            result.append(c)
        }
        return result.toString()
    }

    /** Keeps a plain paragraph from being read back as a heading, list item or quote. */
    private fun escapeBlockMarker(line: String): String {
        for (marker in listOf("# ", "## ", "### ", "- ", "+ ", "> ", "```", "![")) {
            if (hasPrefix(line, marker)) return "\\" + line
        }
        val chars = line.swiftCharacters()
        val digits = chars.takeWhile { it.isAsciiDigit() }.size
        if (digits > 0) {
            val rest = chars.subList(digits, chars.size).joinToString("")
            if (hasPrefix(rest, ". ") || hasPrefix(rest, ") ")) {
                return chars.subList(0, digits).joinToString("") + "\\" + rest
            }
        }
        return line
    }

    // Swift string operations, by characters

    /** `String.hasPrefix` for an ASCII prefix: the first characters are exactly the prefix's. */
    private fun hasPrefix(text: String, prefix: String): Boolean {
        if (!text.startsWith(prefix)) return false
        if (text.length == prefix.length) return true
        // The prefix must end on a character boundary: "*" followed by a combining mark is
        // another character than "*".
        return text.swiftCharacters().take(prefix.length).joinToString("") == prefix
    }

    private fun hasSuffix(text: String, suffix: String): Boolean {
        if (!text.endsWith(suffix)) return false
        val chars = text.swiftCharacters()
        return chars.size >= suffix.length && chars.subList(chars.size - suffix.length, chars.size).joinToString("") == suffix
    }

    /** `String(text.dropFirst(count))`, by characters. */
    private fun dropFirst(text: String, count: Int): String {
        val chars = text.swiftCharacters()
        return if (count >= chars.size) "" else chars.subList(count, chars.size).joinToString("")
    }

    /** Foundation's `CharacterSet.urlPathAllowed` without `(` and `)`. */
    private const val pathAllowed =
        "!$&'*+,-./0123456789:;=@ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz~"

    /** `addingPercentEncoding(withAllowedCharacters:)`: UTF-8 bytes, upper-case hex. */
    private fun addingPercentEncoding(text: String): String {
        val result = StringBuilder()
        for (byte in text.toByteArray(Charsets.UTF_8)) {
            val value = byte.toInt() and 0xff
            if (value < 0x80 && pathAllowed.indexOf(value.toChar()) >= 0) {
                result.append(value.toChar())
            } else {
                result.append('%').append("0123456789ABCDEF"[value ushr 4]).append("0123456789ABCDEF"[value and 0xf])
            }
        }
        return result.toString()
    }

    /**
     * `removingPercentEncoding`: null when a `%` is not followed by two hex digits or when the
     * bytes are not UTF-8. `+` stays as it is.
     */
    internal fun removingPercentEncoding(text: String): String? {
        val bytes = text.toByteArray(Charsets.UTF_8)
        val output = java.io.ByteArrayOutputStream(bytes.size)
        var i = 0
        while (i < bytes.size) {
            val b = bytes[i]
            if (b == '%'.code.toByte()) {
                if (i + 2 >= bytes.size) return null
                val high = Character.digit(bytes[i + 1].toInt().toChar(), 16)
                val low = Character.digit(bytes[i + 2].toInt().toChar(), 16)
                if (high < 0 || low < 0 || bytes[i + 1] < 0 || bytes[i + 2] < 0) return null
                output.write(high * 16 + low)
                i += 3
            } else {
                output.write(b.toInt())
                i += 1
            }
        }
        return try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(output.toByteArray()))
                .toString()
        } catch (e: CharacterCodingException) {
            null
        }
    }
}

package fm.tractor.hidemine.core

/** JSON that does not parse, or does not hold what was expected. */
class JsonException(message: String) : Exception(message) {
    override fun equals(other: Any?): Boolean = other is JsonException && other.message == message
    override fun hashCode(): Int = message.hashCode()
}

/**
 * A minimal JSON reader and writer (RFC 8259), with no dependencies, for the JSON the two apps
 * exchange: a transfer's manifest, the drop box's metadata, the Drive key file.
 *
 * Parsed values are `Map<String, Any?>` (in the order of the text), `List<Any?>`, `String`,
 * `Long` (a number without fraction or exponent that fits) or `Double` (any other number),
 * `Boolean` and `null`. As Swift's `JSONDecoder` does, a key that appears twice keeps its first
 * value.
 *
 * Written text is what Swift's `JSONDecoder` reads: integers as integers, a `Double` with every
 * digit it needs to read back the same (a whole one as an integer, as `JSONEncoder` writes it),
 * `/` escaped as `\/` as `JSONEncoder` does. NaN and infinities are refused, as there.
 */
object Json {
    fun parse(text: String): Any? = Parser(text).parseDocument()

    fun parse(data: ByteArray): Any? {
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
        val text = try {
            decoder.decode(java.nio.ByteBuffer.wrap(data)).toString()
        } catch (e: java.nio.charset.CharacterCodingException) {
            throw JsonException("Not UTF-8")
        }
        return parse(text)
    }

    /** Parses text whose top level must be an object. */
    fun parseObject(data: ByteArray): Map<String, Any?> =
        asObject(parse(data)) ?: throw JsonException("Expected an object")

    fun write(value: Any?): String = StringBuilder().also { writeValue(value, it) }.toString()

    fun encode(value: Any?): ByteArray = write(value).toByteArray(Charsets.UTF_8)

    @Suppress("UNCHECKED_CAST")
    fun asObject(value: Any?): Map<String, Any?>? = value as? Map<String, Any?>

    /**
     * Typed access to an object's fields, with the rules of Swift's `JSONDecoder`: a required
     * field that is missing or null, or a field of the wrong type, is an error; an optional one
     * may be missing or null. Integers accept a number with a zero fraction (`3.0`), doubles any
     * number. Keys that are not asked for are ignored.
     */
    class Fields(val map: Map<String, Any?>) {
        private fun missing(key: String): Nothing = throw JsonException("Missing $key")
        private fun wrong(key: String): Nothing = throw JsonException("Wrong type for $key")

        fun has(key: String): Boolean = map[key] != null

        fun string(key: String): String = optionalString(key) ?: missing(key)
        fun optionalString(key: String): String? = when (val v = map[key]) {
            null -> null
            is String -> v
            else -> wrong(key)
        }

        fun long(key: String): Long = optionalLong(key) ?: missing(key)
        fun optionalLong(key: String): Long? = when (val v = map[key]) {
            null -> null
            is Long -> v
            is Double -> {
                if (v.isNaN() || v.isInfinite() || v != Math.floor(v) || v < -9.223372036854776E18 || v >= 9.223372036854776E18) {
                    wrong(key)
                }
                v.toLong()
            }
            else -> wrong(key)
        }

        fun int(key: String): Int = optionalInt(key) ?: missing(key)
        fun optionalInt(key: String): Int? = optionalLong(key)?.let {
            if (it < Int.MIN_VALUE || it > Int.MAX_VALUE) wrong(key)
            it.toInt()
        }

        fun double(key: String): Double = optionalDouble(key) ?: missing(key)
        fun optionalDouble(key: String): Double? = when (val v = map[key]) {
            null -> null
            is Long -> v.toDouble()
            is Double -> v
            else -> wrong(key)
        }

        fun boolean(key: String): Boolean = optionalBoolean(key) ?: missing(key)
        fun optionalBoolean(key: String): Boolean? = when (val v = map[key]) {
            null -> null
            is Boolean -> v
            else -> wrong(key)
        }

        fun list(key: String): List<Any?> = optionalList(key) ?: missing(key)
        fun optionalList(key: String): List<Any?>? = when (val v = map[key]) {
            null -> null
            is List<*> -> v
            else -> wrong(key)
        }

        fun fields(key: String): Fields = optionalFields(key) ?: missing(key)
        fun optionalFields(key: String): Fields? = when (val v = map[key]) {
            null -> null
            is Map<*, *> -> Fields(asObject(v)!!)
            else -> wrong(key)
        }

        /** Each element of a list, which must be objects. */
        fun objects(key: String): List<Fields> = list(key).map {
            Fields(asObject(it) ?: wrong(key))
        }
    }

    // Writing

    private fun writeValue(value: Any?, out: StringBuilder) {
        when (value) {
            null -> out.append("null")
            is String -> writeString(value, out)
            is Boolean -> out.append(if (value) "true" else "false")
            is Int, is Long, is Short, is Byte -> out.append(value.toString())
            is Double -> writeDouble(value, out)
            is Float -> writeDouble(value.toDouble(), out)
            is Map<*, *> -> {
                out.append('{')
                var first = true
                for ((key, element) in value) {
                    if (key !is String) throw JsonException("Object keys must be strings")
                    if (!first) out.append(',')
                    first = false
                    writeString(key, out)
                    out.append(':')
                    writeValue(element, out)
                }
                out.append('}')
            }
            is Iterable<*> -> {
                out.append('[')
                var first = true
                for (element in value) {
                    if (!first) out.append(',')
                    first = false
                    writeValue(element, out)
                }
                out.append(']')
            }
            is Array<*> -> writeValue(value.asList(), out)
            else -> throw JsonException("Cannot write ${value::class.java.name} as JSON")
        }
    }

    private fun writeDouble(value: Double, out: StringBuilder) {
        if (value.isNaN() || value.isInfinite()) throw JsonException("$value is not a JSON number")
        if (value == Math.floor(value) && Math.abs(value) < 9.007199254740992E15) {
            // Whole: as Swift writes it, without a fraction.
            if (value == 0.0 && 1.0 / value < 0) out.append("-0") else out.append(value.toLong())
        } else {
            // Text that reads back as the same double, plain in the usual range ("786000000.5"),
            // with an exponent outside it ("1.0E20", "1.5E-7", both valid JSON).
            val text = value.toString()
            val magnitude = Math.abs(value)
            if (magnitude >= 1e-5 && magnitude < 1e16 && text.contains('E')) {
                out.append(java.math.BigDecimal(text).toPlainString())
            } else {
                out.append(text)
            }
        }
    }

    private fun writeString(value: String, out: StringBuilder) {
        out.append('"')
        var i = 0
        while (i < value.length) {
            val c = value[i]
            when (c) {
                '"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '/' -> out.append("\\/")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                '\b' -> out.append("\\b")
                '\u000C' -> out.append("\\f")
                else -> when {
                    c < ' ' -> out.append("\\u").append(String.format(java.util.Locale.ROOT, "%04x", c.code))
                    c.isHighSurrogate() && i + 1 < value.length && value[i + 1].isLowSurrogate() -> {
                        out.append(c).append(value[i + 1])
                        i++
                    }
                    // A lone surrogate cannot be written as UTF-8; escaped, the text stays valid.
                    c.isSurrogate() -> out.append("\\u").append(String.format(java.util.Locale.ROOT, "%04x", c.code))
                    else -> out.append(c)
                }
            }
            i++
        }
        out.append('"')
    }

    // Reading

    private class Parser(private val text: String) {
        private var index = 0

        fun parseDocument(): Any? {
            skipWhitespace()
            val value = parseValue(0)
            skipWhitespace()
            if (index != text.length) fail("Unexpected text after the value")
            return value
        }

        private fun fail(message: String): Nothing = throw JsonException("$message at $index")

        private fun skipWhitespace() {
            while (index < text.length) {
                when (text[index]) {
                    ' ', '\t', '\n', '\r' -> index++
                    else -> return
                }
            }
        }

        private fun parseValue(depth: Int): Any? {
            if (depth > 512) fail("Too deeply nested")
            if (index >= text.length) fail("Unexpected end")
            return when (val c = text[index]) {
                '{' -> parseObject(depth)
                '[' -> parseArray(depth)
                '"' -> parseString()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                else -> if (c == '-' || c in '0'..'9') parseNumber() else fail("Unexpected character")
            }
        }

        private fun literal(word: String, value: Any?): Any? {
            if (!text.startsWith(word, index)) fail("Unexpected word")
            index += word.length
            return value
        }

        private fun parseObject(depth: Int): Map<String, Any?> {
            index++ // {
            val result = LinkedHashMap<String, Any?>()
            skipWhitespace()
            if (index < text.length && text[index] == '}') {
                index++
                return result
            }
            while (true) {
                skipWhitespace()
                if (index >= text.length || text[index] != '"') fail("Expected a key")
                val key = parseString()
                skipWhitespace()
                if (index >= text.length || text[index] != ':') fail("Expected ':'")
                index++
                skipWhitespace()
                val value = parseValue(depth + 1)
                if (!result.containsKey(key)) result[key] = value
                skipWhitespace()
                if (index >= text.length) fail("Unexpected end")
                when (text[index]) {
                    ',' -> index++
                    '}' -> {
                        index++
                        return result
                    }
                    else -> fail("Expected ',' or '}'")
                }
            }
        }

        private fun parseArray(depth: Int): List<Any?> {
            index++ // [
            val result = ArrayList<Any?>()
            skipWhitespace()
            if (index < text.length && text[index] == ']') {
                index++
                return result
            }
            while (true) {
                skipWhitespace()
                result.add(parseValue(depth + 1))
                skipWhitespace()
                if (index >= text.length) fail("Unexpected end")
                when (text[index]) {
                    ',' -> index++
                    ']' -> {
                        index++
                        return result
                    }
                    else -> fail("Expected ',' or ']'")
                }
            }
        }

        private fun parseString(): String {
            index++ // opening quote
            val out = StringBuilder()
            while (true) {
                if (index >= text.length) fail("Unterminated string")
                val c = text[index++]
                when {
                    c == '"' -> return out.toString()
                    c == '\\' -> {
                        if (index >= text.length) fail("Unterminated escape")
                        when (val e = text[index++]) {
                            '"' -> out.append('"')
                            '\\' -> out.append('\\')
                            '/' -> out.append('/')
                            'b' -> out.append('\b')
                            'f' -> out.append('\u000C')
                            'n' -> out.append('\n')
                            'r' -> out.append('\r')
                            't' -> out.append('\t')
                            'u' -> {
                                if (index + 4 > text.length) fail("Short \\u escape")
                                var code = 0
                                for (k in 0 until 4) {
                                    val digit = Character.digit(text[index + k], 16)
                                    if (digit < 0) fail("Bad \\u escape")
                                    code = code * 16 + digit
                                }
                                index += 4
                                out.append(code.toChar())
                            }
                            else -> fail("Unknown escape \\$e")
                        }
                    }
                    c < ' ' -> fail("Control character in string")
                    else -> out.append(c)
                }
            }
        }

        private fun parseNumber(): Any {
            val start = index
            if (text[index] == '-') index++
            if (index >= text.length) fail("Bad number")
            if (text[index] == '0') {
                index++
            } else if (text[index] in '1'..'9') {
                while (index < text.length && text[index] in '0'..'9') index++
            } else {
                fail("Bad number")
            }
            var integral = true
            if (index < text.length && text[index] == '.') {
                integral = false
                index++
                if (index >= text.length || text[index] !in '0'..'9') fail("Bad number")
                while (index < text.length && text[index] in '0'..'9') index++
            }
            if (index < text.length && (text[index] == 'e' || text[index] == 'E')) {
                integral = false
                index++
                if (index < text.length && (text[index] == '+' || text[index] == '-')) index++
                if (index >= text.length || text[index] !in '0'..'9') fail("Bad number")
                while (index < text.length && text[index] in '0'..'9') index++
            }
            val literal = text.substring(start, index)
            if (integral && literal != "-0") literal.toLongOrNull()?.let { return it }
            val value = literal.toDouble()
            if (value.isInfinite()) fail("Number out of range")
            return value
        }
    }
}

package fm.tractor.hidemine.core

import java.io.ByteArrayOutputStream

/**
 * The binary property list format (`bplist00`) that Swift's `PropertyListEncoder` writes with
 * `.binary` and `PropertyListDecoder` reads: the vault index (android.md 3.6).
 *
 * Only what an index needs is supported. Values are plain Kotlin objects:
 *
 * | plist      | Kotlin                                  |
 * |------------|-----------------------------------------|
 * | dict       | `Map<String, Any>`                      |
 * | array, set | `List<Any>`                             |
 * | string     | `String` (written as ASCII or UTF-16BE) |
 * | integer    | `Long` (`Int` is accepted when writing) |
 * | real       | `Double`                                |
 * | bool       | `Boolean`                               |
 * | date       | [Timestamp]                             |
 * | data       | `ByteArray`                             |
 *
 * This is written here rather than taken from dd-plist because dd-plist keeps a date as a
 * `java.util.Date`, which holds milliseconds: a date written on iOS would come back changed
 * after one read and write. Here a date is the Double that is stored, bit for bit.
 */
internal object BinaryPlist {
    class FormatException(message: String) : Exception(message)

    private val magic = "bplist00".toByteArray(Charsets.US_ASCII)
    private const val trailerSize = 32

    // Writing

    fun encode(root: Any): ByteArray = Writer().write(root)

    private class Writer {
        /** Objects in the order they are written; collections hold the numbers of their members. */
        private val objects = ArrayList<Any>()
        /** Scalars written once and referred to wherever they recur, as CoreFoundation does. */
        private val unique = HashMap<Any, Int>()

        private class Collection(val isDict: Boolean, val refs: IntArray)

        private data class DataKey(val hex: String)
        private data class DateKey(val bits: Long)
        private data class RealKey(val bits: Long)

        fun write(root: Any): ByteArray {
            val top = add(root)
            val refSize = sizeFor(objects.size.toLong() - 1)
            val body = ByteArrayOutputStream()
            body.write(magic)
            val offsets = LongArray(objects.size)
            for ((number, item) in objects.withIndex()) {
                offsets[number] = body.size().toLong()
                writeObject(body, item, refSize)
            }
            val tableOffset = body.size().toLong()
            val offsetSize = sizeFor(tableOffset)
            for (offset in offsets) writeSized(body, offset, offsetSize)
            // Trailer: 6 unused bytes, sort version, the two sizes, then three 8-byte numbers.
            repeat(6) { body.write(0) }
            body.write(offsetSize)
            body.write(refSize)
            writeSized(body, objects.size.toLong(), 8)
            writeSized(body, top.toLong(), 8)
            writeSized(body, tableOffset, 8)
            return body.toByteArray()
        }

        private fun add(value: Any): Int {
            val key: Any? = when (value) {
                is String -> value
                is Long -> value
                is Int -> value.toLong()
                is Boolean -> value
                is Double -> RealKey(value.toRawBits())
                is Timestamp -> DateKey(value.seconds.toRawBits())
                is ByteArray -> DataKey(value.toHex())
                else -> null
            }
            if (key != null) {
                unique[key]?.let { return it }
                val number = objects.size
                objects.add(if (value is Int) value.toLong() else value)
                unique[key] = number
                return number
            }
            return when (value) {
                is Map<*, *> -> {
                    val number = objects.size
                    objects.add(Unit) // reserved; replaced below
                    val keys = value.keys.map { it as? String ?: throw IllegalArgumentException("A dictionary key must be a string") }
                    val keyRefs = keys.map { add(it) }
                    val valueRefs = keys.map { add(value[it] ?: throw IllegalArgumentException("No value for $it")) }
                    objects[number] = Collection(isDict = true, refs = (keyRefs + valueRefs).toIntArray())
                    number
                }
                is List<*> -> {
                    val number = objects.size
                    objects.add(Unit)
                    val refs = value.map { add(it ?: throw IllegalArgumentException("Null in an array")) }
                    objects[number] = Collection(isDict = false, refs = refs.toIntArray())
                    number
                }
                else -> throw IllegalArgumentException("Cannot write ${value::class} to a property list")
            }
        }

        private fun writeObject(out: ByteArrayOutputStream, item: Any, refSize: Int) {
            when (item) {
                is Boolean -> out.write(if (item) 0x09 else 0x08)
                is Long -> writeInteger(out, item)
                is Double -> {
                    out.write(0x23)
                    writeSized(out, item.toRawBits(), 8)
                }
                is Timestamp -> {
                    out.write(0x33)
                    writeSized(out, item.seconds.toRawBits(), 8)
                }
                is ByteArray -> {
                    writeMarker(out, 0x40, item.size)
                    out.write(item)
                }
                is String -> {
                    if (item.all { it.code < 0x80 }) {
                        writeMarker(out, 0x50, item.length)
                        out.write(item.toByteArray(Charsets.US_ASCII))
                    } else {
                        // The count is of UTF-16 code units.
                        writeMarker(out, 0x60, item.length)
                        out.write(item.toByteArray(Charsets.UTF_16BE))
                    }
                }
                is Collection -> {
                    if (item.isDict) {
                        writeMarker(out, 0xD0, item.refs.size / 2)
                    } else {
                        writeMarker(out, 0xA0, item.refs.size)
                    }
                    for (ref in item.refs) writeSized(out, ref.toLong(), refSize)
                }
                else -> throw IllegalStateException()
            }
        }

        /**
         * Non-negative values below 2^31 in 1, 2 or 4 bytes, everything else in 8 (signed), so
         * that a reader that takes 4-byte integers as signed and one that takes them as unsigned
         * agree.
         */
        private fun writeInteger(out: ByteArrayOutputStream, value: Long) {
            when {
                value in 0..0xFF -> { out.write(0x10); writeSized(out, value, 1) }
                value in 0..0xFFFF -> { out.write(0x11); writeSized(out, value, 2) }
                value in 0..Int.MAX_VALUE.toLong() -> { out.write(0x12); writeSized(out, value, 4) }
                else -> { out.write(0x13); writeSized(out, value, 8) }
            }
        }

        private fun writeMarker(out: ByteArrayOutputStream, type: Int, count: Int) {
            if (count < 15) {
                out.write(type or count)
            } else {
                out.write(type or 0x0F)
                writeInteger(out, count.toLong())
            }
        }

        private fun sizeFor(value: Long): Int = when {
            value < 0x100 -> 1
            value < 0x10000 -> 2
            value < 0x100000000L -> 4
            else -> 8
        }

        private fun writeSized(out: ByteArrayOutputStream, value: Long, size: Int) {
            for (i in size - 1 downTo 0) out.write(((value ushr (8 * i)) and 0xFF).toInt())
        }
    }

    // Reading

    /** Throws [FormatException] for anything that is not a well-formed binary property list. */
    fun decode(bytes: ByteArray): Any = Reader(bytes).read()

    private class Reader(private val bytes: ByteArray) {
        private var offsetSize = 0
        private var refSize = 0
        private var objectCount = 0
        private var tableOffset = 0
        /** Objects being read, to refuse a collection that contains itself. */
        private val reading = HashSet<Int>()

        fun read(): Any {
            if (bytes.size < magic.size + trailerSize) fail("Too short")
            if (!bytes.copyOfRange(0, 6).contentEquals(magic.copyOfRange(0, 6))) fail("Not a binary property list")
            val trailer = bytes.size - trailerSize
            offsetSize = byte(trailer + 6)
            refSize = byte(trailer + 7)
            val count = sized(trailer + 8, 8)
            val top = sized(trailer + 16, 8)
            val table = sized(trailer + 24, 8)
            if (offsetSize !in 1..8 || refSize !in 1..8) fail("Bad sizes")
            if (count <= 0 || count > Int.MAX_VALUE || top < 0 || top >= count) fail("Bad counts")
            if (table < magic.size || table + count * offsetSize > trailer) fail("Bad offset table")
            objectCount = count.toInt()
            tableOffset = table.toInt()
            return value(top.toInt())
        }

        private fun fail(message: String): Nothing = throw FormatException(message)

        private fun byte(at: Int): Int {
            if (at < 0 || at >= bytes.size) fail("Out of bounds")
            return bytes[at].toInt() and 0xFF
        }

        private fun sized(at: Int, size: Int): Long {
            if (at < 0 || size < 0 || at.toLong() + size > bytes.size) fail("Out of bounds")
            var value = 0L
            for (i in 0 until size) value = (value shl 8) or (bytes[at + i].toLong() and 0xFF)
            return value
        }

        private fun offset(number: Int): Int {
            if (number < 0 || number >= objectCount) fail("Bad object reference")
            val value = sized(tableOffset + number * offsetSize, offsetSize)
            if (value < magic.size || value >= tableOffset) fail("Bad object offset")
            return value.toInt()
        }

        /** The count of a collection, string or data, and where its contents start. */
        private fun count(marker: Int, at: Int): Pair<Int, Int> {
            val low = marker and 0x0F
            if (low != 0x0F) return low to at + 1
            val intMarker = byte(at + 1)
            if (intMarker and 0xF0 != 0x10) fail("Bad count")
            val size = 1 shl (intMarker and 0x0F)
            if (size > 8) fail("Bad count")
            val value = sized(at + 2, size)
            if (value < 0 || value > Int.MAX_VALUE) fail("Bad count")
            return value.toInt() to at + 2 + size
        }

        private fun value(number: Int): Any {
            val at = offset(number)
            val marker = byte(at)
            return when (marker and 0xF0) {
                0x00 -> when (marker) {
                    0x08 -> false
                    0x09 -> true
                    else -> fail("Unsupported value")
                }
                0x10 -> {
                    val size = 1 shl (marker and 0x0F)
                    when (size) {
                        1, 2, 4 -> sized(at + 1, size)
                        8 -> sized(at + 1, 8)
                        // A 128-bit integer: only the low 64 bits can be held, and only when the
                        // rest is the sign of them.
                        16 -> {
                            val high = sized(at + 1, 8)
                            val low = sized(at + 9, 8)
                            if (high != (low shr 63)) fail("Integer too large")
                            low
                        }
                        else -> fail("Bad integer")
                    }
                }
                0x20 -> when (marker and 0x0F) {
                    2 -> Float.fromBits(sized(at + 1, 4).toInt()).toDouble()
                    3 -> Double.fromBits(sized(at + 1, 8))
                    else -> fail("Bad real")
                }
                0x30 -> {
                    if (marker != 0x33) fail("Bad date")
                    Timestamp(Double.fromBits(sized(at + 1, 8)))
                }
                0x40 -> {
                    val (count, start) = count(marker, at)
                    if (start.toLong() + count > tableOffset) fail("Out of bounds")
                    bytes.copyOfRange(start, start + count)
                }
                0x50 -> {
                    val (count, start) = count(marker, at)
                    if (start.toLong() + count > tableOffset) fail("Out of bounds")
                    String(bytes, start, count, Charsets.US_ASCII)
                }
                0x60 -> {
                    val (count, start) = count(marker, at)
                    if (start.toLong() + count * 2L > tableOffset) fail("Out of bounds")
                    String(bytes, start, count * 2, Charsets.UTF_16BE)
                }
                0x70 -> {
                    // UTF-8 strings, which some writers use.
                    val (count, start) = count(marker, at)
                    if (start.toLong() + count > tableOffset) fail("Out of bounds")
                    String(bytes, start, count, Charsets.UTF_8)
                }
                0xA0, 0xC0 -> collection(number) {
                    val (count, start) = count(marker, at)
                    if (start.toLong() + count.toLong() * refSize > tableOffset) fail("Out of bounds")
                    List(count) { i -> value(ref(start + i * refSize)) }
                }
                0xD0 -> collection(number) {
                    val (count, start) = count(marker, at)
                    if (start.toLong() + count.toLong() * 2 * refSize > tableOffset) fail("Out of bounds")
                    val result = LinkedHashMap<String, Any>(count * 2)
                    for (i in 0 until count) {
                        val key = value(ref(start + i * refSize)) as? String ?: fail("A key that is not a string")
                        result[key] = value(ref(start + (count + i) * refSize))
                    }
                    result
                }
                else -> fail("Unsupported value")
            }
        }

        private fun ref(at: Int): Int {
            val value = sized(at, refSize)
            if (value >= objectCount) fail("Bad object reference")
            return value.toInt()
        }

        private fun <T> collection(number: Int, body: () -> T): T {
            if (!reading.add(number) || reading.size > 512) fail("A collection that contains itself")
            try {
                return body()
            } finally {
                reading.remove(number)
            }
        }
    }
}

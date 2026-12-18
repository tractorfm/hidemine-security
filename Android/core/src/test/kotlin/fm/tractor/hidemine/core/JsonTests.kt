package fm.tractor.hidemine.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class JsonTests {
    @Test
    fun testParsesEveryKindOfValue() {
        val value = Json.parse(
            """ {"s":"a\/b\"\\\n\u00e9\ud83d\ude00","i":42,"n":-7,"big":9223372036854775807,"bigger":9223372036854775808,
               "d":786000000.5,"e":1e3,"z":-0,"t":true,"f":false,"null":null,"list":[1,[2],{}],"o":{"k":"v"}} """,
        )
        val map = Json.asObject(value)!!
        assertEquals("a/b\"\\\né\uD83D\uDE00", map["s"])
        assertEquals(42L, map["i"])
        assertEquals(-7L, map["n"])
        assertEquals(Long.MAX_VALUE, map["big"])
        assertEquals(9.223372036854775808E18, map["bigger"])
        assertEquals(786000000.5, map["d"])
        assertEquals(1000.0, map["e"])
        assertEquals(-0.0, map["z"])
        assertEquals(true, map["t"])
        assertEquals(false, map["f"])
        assertTrue(map.containsKey("null"))
        assertNull(map["null"])
        assertEquals(listOf(1L, listOf(2L), emptyMap<String, Any?>()), map["list"])
        assertEquals(mapOf("k" to "v"), map["o"])
        // In the order of the text.
        assertEquals(listOf("s", "i", "n", "big", "bigger", "d", "e", "z", "t", "f", "null", "list", "o"), map.keys.toList())
    }

    @Test
    fun testFirstOfTwoEqualKeysWinsAsInSwift() {
        assertEquals(mapOf("a" to 1L), Json.parse("""{"a":1,"a":2}"""))
    }

    @Test
    fun testRefusesWhatIsNotJson() {
        for (text in listOf(
            "", "{", "[1,]", "{\"a\":1,}", "01", "1.", ".5", "+1", "-", "1e", "\"\\x\"", "\"\u0001\"", "nul", "true false",
            "{a:1}", "'a'", "NaN", "Infinity", "[1 2]", "\"\\u12\"", "1e400",
        )) {
            assertFailsWith<JsonException>(text) { Json.parse(text) }
        }
        assertFailsWith<JsonException> { Json.parse(byteArrayOf(0x22, 0xC3.toByte(), 0x28, 0x22)) }
    }

    @Test
    fun testWritesWhatSwiftReads() {
        val written = Json.write(
            linkedMapOf(
                "s" to "a/b\"\\\n\u0001é\uD83D\uDE00", "i" to 5, "l" to 9007199254740993L, "whole" to 786643200.0,
                "half" to 786000000.5, "tiny" to 1.5e-7, "huge" to 1e20, "neg0" to -0.0, "b" to true, "n" to null,
                "list" to listOf(1, "x"), "o" to mapOf("k" to listOf<Any>()),
            ),
        )
        assertEquals(
            """{"s":"a\/b\"\\\n\u0001é""" + "\uD83D\uDE00" +
                """","i":5,"l":9007199254740993,"whole":786643200,"half":786000000.5,"tiny":1.5E-7,"huge":1.0E20,"neg0":-0,"b":true,"n":null,"list":[1,"x"],"o":{"k":[]}}""",
            written,
        )
        // Reads back the same.
        val read = Json.asObject(Json.parse(written))!!
        assertEquals(786643200.0, Json.Fields(read).double("whole"))
        assertEquals(1.5e-7, read["tiny"])
        assertEquals(1e20, read["huge"])
        assertFailsWith<JsonException> { Json.write(Double.NaN) }
        assertFailsWith<JsonException> { Json.write(listOf(Double.POSITIVE_INFINITY)) }
        // A lone surrogate is escaped rather than written as invalid UTF-8.
        assertEquals("\"\\ud800\"", Json.write("\uD800"))
    }

    @Test
    fun testDoublesKeepEveryDigit() {
        val values = listOf(0.1, 1.0 / 3.0, 786000000.123456789, 9007199254740993.0, 4.9e-324, Double.MAX_VALUE, -2.5e-300, 12345678.9)
        for (value in values) {
            assertEquals(value, Json.Fields(Json.asObject(Json.parse(Json.write(mapOf("v" to value))))!!).double("v"), "$value")
        }
    }

    @Test
    fun testFieldsFollowJSONDecoderRules() {
        val fields = Json.Fields(
            Json.asObject(Json.parse("""{"i":3.0,"f":3.5,"e":3e2,"s":"x","n":null,"b":true,"o":{"x":1},"l":[{"y":2}],"big":5000000000}"""))!!,
        )
        assertEquals(3L, fields.long("i"))
        assertEquals(300, fields.int("e"))
        assertFailsWith<JsonException> { fields.long("f") }
        assertEquals(3.5, fields.double("f"))
        assertNull(fields.optionalString("n"))
        assertNull(fields.optionalString("missing"))
        assertFailsWith<JsonException> { fields.string("n") }
        assertFailsWith<JsonException> { fields.string("missing") }
        assertFailsWith<JsonException> { fields.string("i") }
        assertFailsWith<JsonException> { fields.boolean("i") }
        assertFailsWith<JsonException> { fields.double("b") }
        assertFailsWith<JsonException> { fields.int("big") }
        assertEquals(5000000000L, fields.long("big"))
        assertEquals(1L, fields.fields("o").long("x"))
        assertEquals(2L, fields.objects("l").single().long("y"))
        assertFailsWith<JsonException> { fields.objects("o") }
    }
}

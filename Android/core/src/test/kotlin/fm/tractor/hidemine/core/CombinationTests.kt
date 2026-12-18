package fm.tractor.hidemine.core

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/** A pattern from dot indices; fails the test if it breaks a rule. */
private fun P(vararg indices: Int): Combination =
    Combination(indices = indices.toList()) ?: fail("Invalid test pattern ${indices.toList()}")

/** Port of CombinationTests (HideMineCoreTests.swift). */
class CombinationTests {
    @Test
    fun testNeedsThreePointsAndATurn() {
        assertFalse(P(0, 1).isComplete)
        // Three dots on one straight line have no change of direction.
        assertFalse(P(0, 1, 2).isComplete)
        assertFalse(P(0, 6, 12, 24).isComplete)
        assertTrue(P(0, 1, 6).isComplete)
        assertEquals(1, P(0, 1, 6).directionChanges)
    }

    @Test
    fun testRejectsRepeatingLastPoint() {
        val pattern = P(0, 1)
        assertEquals(Combination.AppendError.REPEATS_LAST_POINT, pattern.append(GridPoint(x = 1, y = 0)))
        assertEquals(2, pattern.count)
    }

    @Test
    fun testRejectsDoublingBack() {
        val pattern = P(0, 2)
        assertEquals(Combination.AppendError.OVERLAPS_EXISTING_SEGMENT, pattern.append(GridPoint(x = 1, y = 0)))
        assertEquals(Combination.AppendError.OVERLAPS_EXISTING_SEGMENT, pattern.append(GridPoint(x = 0, y = 0)))
    }

    @Test
    fun testRejectsPartialOverlapOfEarlierSegment() {
        // 0 -> 2 along the top row, away, then back along part of the top row.
        var pattern = P(0, 2, 7, 6, 1)
        assertEquals(Combination.AppendError.OVERLAPS_EXISTING_SEGMENT, pattern.append(GridPoint(x = 3, y = 0)))
        // Coming back to the end of the old segment from outside only touches it at one point.
        pattern = P(0, 2, 7, 8, 3)
        assertNull(pattern.validateAppend(GridPoint(x = 2, y = 0)))
        assertEquals(Combination.AppendError.OVERLAPS_EXISTING_SEGMENT, pattern.validateAppend(GridPoint(x = 1, y = 0)))
    }

    @Test
    fun testTouchingAtASinglePointIsAllowed() {
        // Collinear continuation in a later segment that only shares an endpoint.
        val pattern = P(0, 1, 6, 7, 2)
        assertNull(pattern.validateAppend(GridPoint(x = 3, y = 0)))
        assertNull(pattern.validateAppend(GridPoint(x = 1, y = 0)))
        assertEquals(Combination.AppendError.OVERLAPS_EXISTING_SEGMENT, pattern.validateAppend(GridPoint(x = 0, y = 0)))
        assertNull(pattern.append(GridPoint(x = 4, y = 0)))
    }

    @Test
    fun testCrossingAndRevisitingAreAllowed() {
        // An X: the diagonals cross at the centre.
        val cross = P(0, 24, 20, 4)
        assertTrue(cross.isComplete)
        assertEquals(1, cross.selfIntersections)
        // A closed triangle returns to its first dot.
        assertTrue(P(0, 4, 24, 0).isComplete)
    }

    @Test
    fun testSkippingDotsMakesADifferentCombination() {
        assertFalse(P(0, 2, 12).keyMaterial.contentEquals(P(0, 1, 2, 12).keyMaterial))
    }

    @Test
    fun testOutOfBounds() {
        val pattern = Combination()
        assertEquals(Combination.AppendError.OUT_OF_BOUNDS, pattern.append(GridPoint(x = 5, y = 0)))
        assertNull(GridPoint(index = 25))
    }

    @Test
    fun testStrengthOrdering() {
        assertEquals(CombinationStrength.Level.TOO_SHORT, CombinationStrength(P(0, 1)).level)
        val simple = CombinationStrength(P(0, 1, 2, 7, 12))
        val complex = CombinationStrength(P(7, 20, 3, 14, 11, 23, 9, 16))
        assertEquals(CombinationStrength.Level.WEAK, simple.level)
        assertEquals(CombinationStrength.Level.STRONG, complex.level)
        assertTrue(complex.bits > simple.bits)
        assertTrue(simple.hints.contains(CombinationStrength.Hint.SKIP_DOTS))
        assertTrue(simple.hints.contains(CombinationStrength.Hint.AVOID_CORNER_START))
        assertTrue(complex.hints.isEmpty())
    }

    // Beyond the Swift tests

    @Test
    fun testKeyMaterialIsTheDotIndices() {
        // android.md 3.1: [0, 6, 12, 13] is 00 06 0C 0D.
        assertContentEquals(byteArrayOf(0x00, 0x06, 0x0C, 0x0D), P(0, 6, 12, 13).keyMaterial)
    }

    @Test
    fun testTooLongAndCopy() {
        // Any 40 dots that keep to the rules: the first allowed one in a fixed order each time.
        val pattern = Combination()
        var step = 0
        while (pattern.count < Combination.maximumPoints) {
            val next = (0 until 25).map { GridPoint(index = (it * 7 + step) % 25)!! }
                .first { pattern.validateAppend(it) == null }
            assertNull(pattern.append(next))
            step += 3
        }
        val extra = (0 until 25).map { GridPoint(index = it)!! }.first { it != pattern.points.last() }
        assertEquals(Combination.AppendError.TOO_LONG, pattern.validateAppend(extra))
        val copy = pattern.copy()
        assertEquals(pattern, copy)
        copy.removeLast()
        assertEquals(Combination.maximumPoints, pattern.count)
        assertEquals(Combination.maximumPoints - 1, copy.count)
        assertEquals(pattern.points.size, Combination(pattern.points.map { it.index })!!.count)
    }

    @Test
    fun testHintsForPatternsInSwiftOrder() {
        // Values computed by the Swift implementation's rules, step by step.
        val corner = CombinationStrength(P(0, 1, 6))
        assertEquals(CombinationStrength.Level.WEAK, corner.level)
        assertEquals(2.0 + 3.0 + 3.0, corner.bits)
        assertEquals(
            listOf(
                CombinationStrength.Hint.ADD_MORE_POINTS, CombinationStrength.Hint.SKIP_DOTS,
                CombinationStrength.Hint.ADD_TURNS, CombinationStrength.Hint.AVOID_CORNER_START,
            ),
            corner.hints,
        )
        assertEquals(listOf(CombinationStrength.Hint.ADD_TURNS), CombinationStrength(P(0, 1, 2)).hints)
        assertEquals(listOf(CombinationStrength.Hint.ADD_MORE_POINTS), CombinationStrength(Combination()).hints)
    }

    // What the Swift implementation scores for these patterns (generated by running
    // Combination.swift): the same bits, to the last binary digit, the same level and hints in the
    // same order.

    private class Strength(
        val indices: List<Int>, val level: String, val bits: Double, val hints: String,
        val directionChanges: Int, val selfIntersections: Int,
    )

    private fun swiftName(name: String): String =
        name.lowercase().split('_').mapIndexed { i, part -> if (i == 0) part else part.replaceFirstChar { it.uppercase() } }.joinToString("")

    @Test
    fun testStrengthAsSwiftComputesIt() {
        for (case in strengths) {
            val combination = Combination(indices = case.indices)!!
            val strength = CombinationStrength(combination)
            assertEquals(case.level, swiftName(strength.level.name), "level of ${case.indices}")
            assertEquals(case.bits, strength.bits, "bits of ${case.indices}")
            assertEquals(case.hints, strength.hints.joinToString(",") { swiftName(it.name) }, "hints of ${case.indices}")
            assertEquals(case.directionChanges, combination.directionChanges)
            assertEquals(case.selfIntersections, combination.selfIntersections)
        }
    }

    private val strengths = listOf(
        Strength(listOf(0, 1), "tooShort", 0.0, "addMorePoints", 0, 0),
        Strength(listOf(0, 1, 2), "tooShort", 0.0, "addTurns", 0, 0),
        Strength(listOf(0, 1, 6), "weak", 8.0, "addMorePoints,skipDots,addTurns,avoidCornerStart", 1, 0),
        Strength(listOf(0, 1, 2, 7, 12), "weak", 10.0, "addMorePoints,skipDots,addTurns,avoidCornerStart,crossTheLine", 1, 0),
        Strength(listOf(7, 20, 3, 14, 11, 23, 9, 16), "strong", 37.14, "", 6, 9),
        Strength(listOf(0, 24, 20, 4), "weak", 14.099999999999998, "addMorePoints,addTurns,avoidCornerStart", 2, 1),
        Strength(listOf(0, 4, 24, 0), "weak", 14.599999999999998, "addMorePoints,addTurns,avoidCornerStart", 2, 1),
        Strength(listOf(12, 6, 0, 1, 2, 8, 14, 18, 22, 16, 10), "good", 24.64, "skipDots,crossTheLine", 4, 0),
        Strength(listOf(6, 8, 18, 16, 6), "good", 21.04, "addMorePoints", 3, 1),
        Strength(listOf(2, 7, 12, 17, 22, 23, 18, 13, 8, 3), "fair", 19.64, "skipDots,addTurns,crossTheLine", 2, 0),
        Strength(listOf(0, 6, 12, 18, 24, 19, 14, 9, 4), "weak", 14.0, "skipDots,addTurns,avoidCornerStart,crossTheLine", 1, 0),
        Strength(listOf(1, 13, 3, 19, 6, 10, 16, 0, 4, 15, 7, 14), "strong", 50.73999999999999, "", 10, 18),
        Strength(listOf(9, 10, 24, 19), "fair", 16.799999999999997, "addMorePoints,addTurns", 2, 0),
        Strength(listOf(24, 8, 9, 20, 10, 17, 11, 22, 2, 10), "strong", 40.21999999999999, "", 8, 10),
        Strength(listOf(1, 23, 13), "weak", 13.02, "addMorePoints,addTurns", 1, 0),
        Strength(listOf(12, 8, 15, 7, 18, 19, 14, 20, 6, 5, 12, 22), "strong", 49.63999999999999, "", 10, 11),
        Strength(listOf(9, 21, 7), "weak", 13.02, "addMorePoints,addTurns", 1, 0),
        Strength(listOf(15, 23, 18, 8, 20, 3), "good", 23.599999999999994, "", 3, 2),
        Strength(listOf(5, 11, 3, 9, 5, 19, 7, 12, 21, 13, 11), "strong", 44.8, "", 9, 18),
        Strength(listOf(16, 14, 23, 1, 0, 23, 10, 19, 18, 11, 1), "strong", 49.49999999999999, "", 9, 19),
        Strength(listOf(24, 19, 9, 3, 0, 5, 19, 0, 18, 16, 14, 20, 24, 5), "strong", 54.69999999999999, "", 11, 25),
        Strength(listOf(8, 7, 11, 23, 16, 10, 24, 13, 9, 19), "strong", 38.68, "", 8, 1),
        Strength(listOf(11, 2, 24, 3, 17), "good", 23.66, "addMorePoints", 3, 1),
        Strength(listOf(20, 14, 10, 22, 20, 15, 24, 12, 8, 14, 23, 13), "strong", 46.739999999999995, "", 10, 18),
        Strength(listOf(3, 5, 20, 22), "fair", 16.82, "addMorePoints,addTurns", 2, 0),
        Strength(listOf(10, 21, 9, 2, 7, 1), "good", 23.6, "crossTheLine", 4, 0),
        Strength(listOf(22, 9, 19, 13, 18, 0, 4), "strong", 28.62, "", 5, 3),
        Strength(listOf(21, 19, 2, 16, 23, 3, 6, 15, 21, 2), "strong", 46.5, "", 8, 11),
        Strength(listOf(4, 22, 20, 13, 21, 5, 18, 13, 8, 19, 20), "strong", 44.07999999999999, "", 8, 20),
        Strength(listOf(15, 8, 24), "weak", 13.799999999999999, "addMorePoints,addTurns", 1, 0),
        Strength(listOf(22, 24, 12, 13, 14), "fair", 16.24, "addMorePoints,addTurns,crossTheLine", 2, 0),
        Strength(listOf(2, 15, 0, 4, 11, 8, 5, 17, 24, 6), "strong", 43.959999999999994, "", 8, 12),
        Strength(listOf(7, 9, 1), "weak", 13.02, "addMorePoints,addTurns", 1, 0),
        Strength(listOf(9, 22, 4, 10, 21, 20, 6, 1, 19, 22, 1, 20), "strong", 54.57999999999999, "", 10, 18),
        Strength(listOf(3, 7, 19, 11), "fair", 16.02, "addMorePoints,addTurns", 2, 0),
        Strength(listOf(9, 1, 0, 13, 12, 8, 4), "good", 25.199999999999996, "", 4, 2),
        Strength(listOf(2, 5, 1, 16, 23), "good", 21.3, "addMorePoints", 3, 1),
        Strength(listOf(10, 8, 6, 0, 10, 7, 16, 6), "strong", 35.779999999999994, "", 6, 9),
        Strength(listOf(19, 0, 22, 15, 6, 7, 24, 21, 14), "strong", 40.919999999999995, "", 7, 9),
        Strength(listOf(16, 9, 6, 3, 1, 21, 7, 23, 20, 0, 16), "strong", 49.03999999999999, "", 9, 11),
        Strength(listOf(21, 1, 18, 23, 10, 3), "good", 27.18, "", 4, 3),
        Strength(listOf(13, 18, 9, 12, 23, 21, 3), "strong", 31.159999999999997, "", 5, 2),
        Strength(listOf(7, 0, 1, 16, 9, 20, 19, 2, 20, 3, 24, 4, 6), "strong", 58.95999999999999, "", 11, 25),
        Strength(listOf(22, 8, 20, 17, 14, 4, 23, 18, 19, 7), "strong", 39.38, "", 7, 7),
        Strength(listOf(16, 0, 17, 1, 5, 16), "strong", 28.46, "", 4, 3),
        Strength(listOf(1, 9, 24, 2, 4, 10), "good", 27.980000000000004, "", 4, 3),
        Strength(listOf(10, 20, 13, 0), "fair", 17.6, "addMorePoints,addTurns", 2, 0),
        Strength(listOf(23, 13, 8, 21, 24, 18, 21, 11, 24, 14, 17), "strong", 45.16, "", 8, 16),
        Strength(listOf(19, 11, 12), "weak", 12.219999999999999, "addMorePoints,addTurns", 1, 0),
        Strength(listOf(13, 22, 17, 21, 10, 23, 18), "strong", 29.379999999999995, "", 5, 3),
        Strength(listOf(1, 22, 15, 5, 7, 15, 23, 1, 21, 3, 14, 8), "strong", 53.31999999999999, "", 10, 19),
        Strength(listOf(3, 11, 23), "weak", 12.239999999999998, "addMorePoints,addTurns", 1, 0),
        Strength(listOf(12, 17, 5, 21, 7, 5, 4, 9, 16, 7, 24, 5), "strong", 53.8, "", 10, 22),
        Strength(listOf(7, 24, 12, 11, 6, 14, 24, 21), "strong", 33.7, "", 6, 5),
        Strength(listOf(20, 23, 13, 7, 2, 23, 5), "good", 26.48, "avoidCornerStart", 5, 5),
        Strength(listOf(13, 16, 21, 15, 6), "fair", 19.799999999999997, "addMorePoints,crossTheLine", 3, 0),
        Strength(listOf(23, 18, 3, 1), "weak", 13.04, "addMorePoints,addTurns", 1, 0),
        Strength(listOf(18, 24, 22, 7, 20, 22, 6, 18, 15, 7, 0, 13, 23), "strong", 56.05999999999999, "", 11, 25),
        Strength(listOf(20, 1, 2, 23, 15, 16, 2, 14, 3), "strong", 37.2, "", 7, 6),
    )
}

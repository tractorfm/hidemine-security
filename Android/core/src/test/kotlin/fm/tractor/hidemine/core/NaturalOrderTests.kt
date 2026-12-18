package fm.tractor.hidemine.core

import org.junit.Test
import java.util.Locale
import kotlin.test.assertEquals

/** The order of names, against what Foundation's `localizedStandardCompare` gives (en_US). */
class NaturalOrderTests {
    @Test
    fun testNamesSortAsLocalizedStandardCompareSortsThem() {
        // Sorted on macOS with `localizedStandardCompare`.
        val swift = listOf(
            "_x", "-x", "1.5", "1.10", "9", "10", "a", "ä", "Ä", "apple", "b", "B", "eclair", "Éclair",
            "file 2", "file1", "File1", "file2", "file02", "file2a", "file10", "photo 2.jpg", "photo 10.jpg",
            "photo.jpg", "z", "Zebra",
        )
        val order = NaturalOrder(Locale.US)
        for (seed in 0 until 5) {
            val shuffled = swift.shuffled(java.util.Random(seed.toLong()))
            assertEquals(swift, shuffled.sortedWith { a, b -> order.compare(a, b) })
        }
    }
}

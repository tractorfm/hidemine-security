package fm.tractor.hidemine.core

import kotlin.math.abs

/** A dot on the combination grid. `x` is the column, `y` the row, both zero-based from the top-left. */
data class GridPoint(val x: Int, val y: Int) {
    val index: Int get() = y * Combination.gridSize + x

    internal val isInBounds: Boolean
        get() = x >= 0 && y >= 0 && x < Combination.gridSize && y < Combination.gridSize

    companion object {
        /** Swift's `init?(index:)`: the dot at a row-major index (0...24), or null outside the grid. */
        operator fun invoke(index: Int): GridPoint? {
            if (index < 0 || index >= Combination.gridSize * Combination.gridSize) return null
            return GridPoint(x = index % Combination.gridSize, y = index / Combination.gridSize)
        }
    }
}

/**
 * A secret combination: an ordered sequence of tapped dots forming a broken line (android.md 3.1).
 *
 * Rules:
 * - at least three taps,
 * - at least one change of direction,
 * - the line may cross itself and revisit dots, but no two segments may overlap
 *   (share more than a single point), which also rules out doubling back.
 *
 * The tap sequence itself is the secret: `A → C` and `A → B → C` are different combinations
 * even when `B` lies on the straight line between `A` and `C`.
 *
 * Swift's `Combination` is a value type; this one is mutable, so take a [copy] before handing
 * it to something that must not see later taps. Equal when the dots are.
 */
class Combination() {
    enum class AppendError {
        OUT_OF_BOUNDS,
        REPEATS_LAST_POINT,
        OVERLAPS_EXISTING_SEGMENT,
        TOO_LONG,
    }

    private val mutablePoints = ArrayList<GridPoint>()
    val points: List<GridPoint> get() = mutablePoints

    val isEmpty: Boolean get() = mutablePoints.isEmpty()
    val count: Int get() = mutablePoints.size

    fun copy(): Combination = Combination().also { it.mutablePoints.addAll(mutablePoints) }

    fun validateAppend(point: GridPoint): AppendError? {
        if (!point.isInBounds) return AppendError.OUT_OF_BOUNDS
        val last = mutablePoints.lastOrNull() ?: return null
        if (last == point) return AppendError.REPEATS_LAST_POINT
        if (mutablePoints.size >= maximumPoints) return AppendError.TOO_LONG
        for (i in 0 until mutablePoints.size - 1) {
            if (segmentsOverlap(mutablePoints[i], mutablePoints[i + 1], last, point)) {
                return AppendError.OVERLAPS_EXISTING_SEGMENT
            }
        }
        return null
    }

    /** Appends a dot. Returns null on success or the rule that rejected the tap. */
    fun append(point: GridPoint): AppendError? {
        validateAppend(point)?.let { return it }
        mutablePoints.add(point)
        return null
    }

    fun removeLast() {
        if (mutablePoints.isNotEmpty()) mutablePoints.removeAt(mutablePoints.size - 1)
    }

    fun removeAll() {
        mutablePoints.clear()
    }

    /** Number of times the line changes direction between consecutive segments. */
    val directionChanges: Int
        get() {
            if (mutablePoints.size < 3) return 0
            var changes = 0
            for (i in 1 until mutablePoints.size - 1) {
                val a = direction(mutablePoints[i - 1], mutablePoints[i])
                val b = direction(mutablePoints[i], mutablePoints[i + 1])
                if (a != b) changes += 1
            }
            return changes
        }

    /** True when the combination satisfies every rule and can be used as a key. */
    val isComplete: Boolean
        get() = mutablePoints.size >= minimumPoints && directionChanges >= 1

    /** Number of places where non-adjacent segments cross or touch. */
    val selfIntersections: Int
        get() {
            if (mutablePoints.size < 4) return 0
            var total = 0
            for (i in 0 until mutablePoints.size - 1) {
                for (j in (i + 2) until maxOf(i + 2, mutablePoints.size - 1)) {
                    if (j >= mutablePoints.size - 1) continue
                    if (segmentsIntersect(mutablePoints[i], mutablePoints[i + 1], mutablePoints[j], mutablePoints[j + 1])) {
                        total += 1
                    }
                }
            }
            return total
        }

    /** Canonical byte encoding fed to the key derivation function: one byte per dot, its index. */
    val keyMaterial: ByteArray
        get() = ByteArray(mutablePoints.size) { mutablePoints[it].index.toByte() }

    override fun equals(other: Any?): Boolean = other is Combination && other.mutablePoints == mutablePoints

    override fun hashCode(): Int = mutablePoints.hashCode()

    override fun toString(): String = "Combination(${mutablePoints.map { it.index }})"

    companion object {
        const val gridSize = 5
        const val minimumPoints = 3
        const val maximumPoints = 40

        /**
         * Swift's `init?(indices:)`: builds a combination from dot indices (row-major, 0...24).
         * Returns null if any rule is broken on the way.
         */
        operator fun invoke(indices: List<Int>): Combination? {
            val combination = Combination()
            for (index in indices) {
                val point = GridPoint(index = index) ?: return null
                if (combination.append(point) != null) return null
            }
            return combination
        }

        // Geometry

        /** Direction of a segment reduced to its smallest integer step. */
        internal fun direction(a: GridPoint, b: GridPoint): GridPoint {
            val dx = b.x - a.x
            val dy = b.y - a.y
            val divisor = maxOf(1, gcd(abs(dx), abs(dy)))
            return GridPoint(x = dx / divisor, y = dy / divisor)
        }

        private fun gcd(a: Int, b: Int): Int {
            var x = a
            var y = b
            while (y != 0) {
                val r = x % y
                x = y
                y = r
            }
            return x
        }

        private fun cross(o: GridPoint, a: GridPoint, b: GridPoint): Int =
            (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x)

        /** True when two segments are collinear and share more than a single point. */
        internal fun segmentsOverlap(a: GridPoint, b: GridPoint, c: GridPoint, d: GridPoint): Boolean {
            if (cross(a, b, c) != 0 || cross(a, b, d) != 0) return false
            val dx = b.x - a.x
            val dy = b.y - a.y
            // Project everything on the first segment; it spans [0, |ab|^2].
            fun t(p: GridPoint): Int = (p.x - a.x) * dx + (p.y - a.y) * dy
            val length = dx * dx + dy * dy
            val lo = minOf(t(c), t(d))
            val hi = maxOf(t(c), t(d))
            return maxOf(0, lo) < minOf(length, hi)
        }

        /** True when two segments share at least one point. */
        internal fun segmentsIntersect(a: GridPoint, b: GridPoint, c: GridPoint, d: GridPoint): Boolean {
            fun sign(v: Int): Int = if (v > 0) 1 else if (v < 0) -1 else 0
            fun onSegment(p: GridPoint, q: GridPoint, r: GridPoint): Boolean =
                minOf(p.x, q.x) <= r.x && r.x <= maxOf(p.x, q.x) && minOf(p.y, q.y) <= r.y && r.y <= maxOf(p.y, q.y)
            val d1 = sign(cross(c, d, a))
            val d2 = sign(cross(c, d, b))
            val d3 = sign(cross(a, b, c))
            val d4 = sign(cross(a, b, d))
            if (d1 != d2 && d3 != d4) return true
            if (d1 == 0 && onSegment(c, d, a)) return true
            if (d2 == 0 && onSegment(c, d, b)) return true
            if (d3 == 0 && onSegment(a, b, c)) return true
            if (d4 == 0 && onSegment(a, b, d)) return true
            return false
        }
    }
}

// Strength estimation

/**
 * A rough estimate of how hard a combination is to guess.
 *
 * The estimate models an attacker who tries short, corner-anchored, neighbour-to-neighbour
 * shapes first (the way people usually draw unlock patterns) before anything else.
 */
class CombinationStrength(combination: Combination) {
    /** Ordered as in Swift (`rawValue` 0...4), so `<` compares them the same way. */
    enum class Level(val rawValue: Int) {
        TOO_SHORT(0), WEAK(1), FAIR(2), GOOD(3), STRONG(4),
    }

    enum class Hint {
        ADD_MORE_POINTS,
        ADD_TURNS,
        SKIP_DOTS,
        AVOID_CORNER_START,
        CROSS_THE_LINE,
    }

    val level: Level

    /** Estimated guessing entropy in bits. */
    val bits: Double
    val hints: List<Hint>

    init {
        val points = combination.points
        val first = points.firstOrNull()
        if (!combination.isComplete || first == null) {
            level = Level.TOO_SHORT
            bits = 0.0
            hints = listOf(if (points.size < Combination.minimumPoints) Hint.ADD_MORE_POINTS else Hint.ADD_TURNS)
        } else {
            val last = Combination.gridSize - 1
            val startsInCorner = (first.x == 0 || first.x == last) && (first.y == 0 || first.y == last)
            var estimate = if (startsInCorner) 2.0 else 4.64

            var jumps = 0
            var previousDirection: GridPoint? = null
            val visited = hashSetOf(first)
            for (i in 1 until points.size) {
                val from = points[i - 1]
                val to = points[i]
                val direction = Combination.direction(from, to)
                val reach = maxOf(abs(to.x - from.x), abs(to.y - from.y))
                val isNeighbour = reach == 1
                val isStraightLine = direction.x == 0 || direction.y == 0 || abs(direction.x) == abs(direction.y)

                var step: Double
                if (isNeighbour) {
                    step = 3.0
                } else if (isStraightLine) {
                    step = 3.8
                    jumps += 1
                } else {
                    step = 4.58
                    jumps += 1
                }
                if (previousDirection != null && previousDirection == direction) {
                    step = if (isNeighbour) 1.0 else 1.6
                }
                if (!visited.add(to)) step += 0.5
                estimate += step
                previousDirection = direction
            }

            val turns = combination.directionChanges
            val crossings = combination.selfIntersections
            estimate += minOf(2.0, crossings.toDouble() * 0.7)

            bits = estimate
            level = when {
                estimate < 15 -> Level.WEAK
                estimate < 21 -> Level.FAIR
                estimate < 28 -> Level.GOOD
                else -> Level.STRONG
            }

            val suggestions = ArrayList<Hint>()
            if (level < Level.STRONG) {
                if (points.size < 6) suggestions.add(Hint.ADD_MORE_POINTS)
                if (jumps == 0) suggestions.add(Hint.SKIP_DOTS)
                if (turns < 3) suggestions.add(Hint.ADD_TURNS)
                if (startsInCorner) suggestions.add(Hint.AVOID_CORNER_START)
                if (crossings == 0 && points.size >= 5) suggestions.add(Hint.CROSS_THE_LINE)
            }
            hints = suggestions
        }
    }

    override fun equals(other: Any?): Boolean =
        other is CombinationStrength && other.level == level && other.bits == bits && other.hints == hints

    override fun hashCode(): Int = (level.hashCode() * 31 + bits.hashCode()) * 31 + hints.hashCode()

    override fun toString(): String = "CombinationStrength(level=$level, bits=$bits, hints=$hints)"
}

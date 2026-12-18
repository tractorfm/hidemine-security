package fm.tractor.hidemine.core

import java.time.Instant

/**
 * A point in time as Swift's `Date` holds it: seconds since 2001-01-01 00:00:00 UTC, as a
 * Double, at full precision. Property lists store dates this way, and Swift's JSONEncoder
 * writes them as this number, so keeping the Double avoids any rounding when an index or a
 * manifest written on iOS is read and written again here.
 */
@JvmInline
value class Timestamp(val seconds: Double) : Comparable<Timestamp> {
    override fun compareTo(other: Timestamp): Int = seconds.compareTo(other.seconds)

    /** Unix time in milliseconds. */
    val epochMillis: Long get() = Math.round((seconds + UNIX_OFFSET) * 1000.0)

    val unixSeconds: Double get() = seconds + UNIX_OFFSET

    fun toInstant(): Instant {
        val unix = seconds + UNIX_OFFSET
        val whole = Math.floor(unix)
        return Instant.ofEpochSecond(whole.toLong(), ((unix - whole) * 1e9).toLong())
    }

    operator fun plus(seconds: Double) = Timestamp(this.seconds + seconds)
    operator fun minus(other: Timestamp): Double = seconds - other.seconds

    companion object {
        /** Seconds between 1970-01-01 and 2001-01-01. */
        const val UNIX_OFFSET = 978_307_200.0

        fun now(): Timestamp {
            val instant = Instant.now()
            return Timestamp(instant.epochSecond - UNIX_OFFSET + instant.nano / 1e9)
        }

        fun fromEpochMillis(millis: Long) = Timestamp(millis / 1000.0 - UNIX_OFFSET)

        fun fromUnixSeconds(seconds: Double) = Timestamp(seconds - UNIX_OFFSET)

        val distantPast = Timestamp(-63_114_076_800.0)
    }
}

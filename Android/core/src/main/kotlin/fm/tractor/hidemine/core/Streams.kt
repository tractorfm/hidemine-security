package fm.tractor.hidemine.core

import java.io.InputStream

/**
 * Swift's `FileHandle.read(upToCount:)`: reads until `upToCount` bytes are in or the stream
 * ends, so a shorter result means the end was reached (`InputStream.read` alone may return
 * fewer bytes at any time). Empty at the end of the stream. `readNBytes` would do the same but
 * is not on Android before API 33.
 */
fun InputStream.read(upToCount: Int): ByteArray {
    require(upToCount >= 0)
    val buffer = ByteArray(upToCount)
    var filled = 0
    while (filled < upToCount) {
        val count = read(buffer, filled, upToCount - filled)
        if (count < 0) break
        filled += count
    }
    return if (filled == upToCount) buffer else buffer.copyOf(filled)
}

/**
 * Swift's `Data.write(to:options: .atomic)`: written to a temporary file beside it, then moved
 * into place in one step, so the file is never seen half written.
 */
internal fun java.io.File.writeBytesAtomically(data: ByteArray) {
    val directory = absoluteFile.parentFile
    val temporary = java.io.File.createTempFile(".$name-", ".tmp", directory)
    try {
        java.io.FileOutputStream(temporary).use { output ->
            output.write(data)
            output.fd.sync()
        }
        try {
            java.nio.file.Files.move(
                temporary.toPath(), toPath(),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE, java.nio.file.StandardCopyOption.REPLACE_EXISTING,
            )
        } catch (e: java.nio.file.AtomicMoveNotSupportedException) {
            java.nio.file.Files.move(temporary.toPath(), toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING)
        }
    } finally {
        temporary.delete()
    }
}

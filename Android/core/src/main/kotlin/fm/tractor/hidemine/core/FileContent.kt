package fm.tractor.hidemine.core

import com.dd.plist.BinaryPropertyListParser
import com.dd.plist.NSArray
import com.dd.plist.NSData
import com.dd.plist.NSDictionary
import com.dd.plist.NSObject
import com.dd.plist.NSString
import com.dd.plist.UID

/** Port of FileContent.swift: what a file is, told from its content, for files that arrive without a usable name. */
object FileContent {
    /**
     * The usual extension for a file starting with `forHead` (its first 16 bytes or more), for the
     * common kinds of pictures, videos and documents. Null when it is none of them.
     */
    fun fileExtension(forHead: ByteArray): String? {
        val bytes = forHead.copyOf(minOf(16, forHead.size))
        if (bytes.size < 12) return null
        fun ascii(from: Int, to: Int): String = String(bytes, from, to - from, Charsets.ISO_8859_1)
        fun startsWith(vararg prefix: Int): Boolean = prefix.indices.all { (bytes[it].toInt() and 0xff) == prefix[it] }
        if (startsWith(0xFF, 0xD8, 0xFF)) return "jpg"
        if (startsWith(0x89, 0x50, 0x4E, 0x47)) return "png"
        if (ascii(0, 4) == "GIF8") return "gif"
        if (ascii(0, 4) == "%PDF") return "pdf"
        if (ascii(0, 4) == "RIFF" && ascii(8, 12) == "WEBP") return "webp"
        if (ascii(4, 8) == "ftyp") {
            return when (ascii(8, 12)) {
                "heic", "heix", "mif1", "msf1", "heim", "heis" -> "heic"
                "avif" -> "avif"
                "qt  " -> "mov"
                "M4A " -> "m4a"
                else -> "mp4"
            }
        }
        return null
    }

    /**
     * Some iOS apps share a picture as a UIImage object rather than as a file, and what arrives is
     * that object archived (`NSKeyedArchiver`): a property list with the picture's own bytes
     * inside. Returns those bytes (as the picture was encoded, nothing is re-encoded), or null for
     * anything else.
     *
     * Only the picture's bytes are read: the root object must be of the class `UIImage`, and its
     * `UIImageData` an `NSData`. Nothing else in the archive is looked at. On Android shared
     * content does not arrive this way; this is kept so both cores agree.
     */
    fun archivedImageData(data: ByteArray): ByteArray? {
        if (data.size < 8 || String(data, 0, 8, Charsets.ISO_8859_1) != "bplist00") return null
        val root = try {
            BinaryPropertyListParser.parse(data)
        } catch (e: Exception) {
            return null
        } as? NSDictionary ?: return null
        val objects = root.objectForKey("\$objects") as? NSArray ?: return null
        val top = root.objectForKey("\$top") as? NSDictionary ?: return null

        fun resolve(reference: NSObject?): NSObject? {
            val uid = reference as? UID ?: return null
            var index = 0L
            for (byte in uid.bytes) index = (index shl 8) or (byte.toLong() and 0xff)
            if (index <= 0 || index >= objects.count()) return null // 0 is "$null"
            return objects.objectAtIndex(index.toInt())
        }

        fun className(objectDictionary: NSDictionary): String? =
            ((resolve(objectDictionary.objectForKey("\$class")) as? NSDictionary)?.objectForKey("\$classname") as? NSString)?.content

        val image = resolve(top.objectForKey("root")) as? NSDictionary ?: return null
        if (className(image) != "UIImage") return null
        val bytes = when (val stored = resolve(image.objectForKey("UIImageData"))) {
            is NSData -> stored.bytes()
            is NSDictionary -> {
                if (className(stored) !in setOf("NSData", "NSMutableData")) return null
                (stored.objectForKey("NS.data") as? NSData)?.bytes() ?: return null
            }
            else -> return null
        }
        if (fileExtension(forHead = bytes) == null) return null
        return bytes
    }

    /**
     * The archive is at most this large to be looked into; a shared picture is well below it.
     * The picture taken out of it is held in memory.
     */
    const val archiveSizeLimit = 64 * 1024 * 1024
}

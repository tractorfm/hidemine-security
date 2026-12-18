package fm.tractor.hidemine.core

import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull

class FileContentTests {
    @Test
    fun testExtensionsFromTheFirstBytes() {
        fun head(vararg bytes: Int, ascii: String = ""): ByteArray =
            (bytes.map { it.toByte() }.toByteArray() + ascii.toByteArray(Charsets.ISO_8859_1)).copyOf(16)
        assertEquals("jpg", FileContent.fileExtension(forHead = head(0xFF, 0xD8, 0xFF, 0xE0)))
        assertEquals("png", FileContent.fileExtension(forHead = head(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)))
        assertEquals("gif", FileContent.fileExtension(forHead = head(ascii = "GIF89a")))
        assertEquals("pdf", FileContent.fileExtension(forHead = head(ascii = "%PDF-1.7")))
        assertEquals("webp", FileContent.fileExtension(forHead = head(ascii = "RIFF\u0000\u0000\u0000\u0000WEBPVP8 ")))
        assertEquals("heic", FileContent.fileExtension(forHead = head(0, 0, 0, 0x18, ascii = "ftypheic")))
        assertEquals("heic", FileContent.fileExtension(forHead = head(0, 0, 0, 0x18, ascii = "ftypmif1")))
        assertEquals("avif", FileContent.fileExtension(forHead = head(0, 0, 0, 0x18, ascii = "ftypavif")))
        assertEquals("mov", FileContent.fileExtension(forHead = head(0, 0, 0, 0x14, ascii = "ftypqt  ")))
        assertEquals("m4a", FileContent.fileExtension(forHead = head(0, 0, 0, 0x20, ascii = "ftypM4A ")))
        assertEquals("mp4", FileContent.fileExtension(forHead = head(0, 0, 0, 0x20, ascii = "ftypisom")))
        assertNull(FileContent.fileExtension(forHead = head(ascii = "hello, world")))
        // Fewer than 12 bytes say nothing.
        assertNull(FileContent.fileExtension(forHead = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte())))
    }

    /** From VaultTests.testAPictureSharedAsAnArchivedObjectIsUnwrapped, with archives made by Foundation. */
    @Test
    fun testAPictureSharedAsAnArchivedObjectIsUnwrapped() {
        // As UIKit archives a UIImage: the encoded picture under "UIImageData", with other objects
        // beside it (a trait collection) that are not needed to get it out. Made by NSKeyedArchiver
        // with the test's FakeUIImage and FakeTraits.
        val png = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A) + ByteArray(300) { 1 }
        val archive = Base64.getDecoder().decode(
            "YnBsaXN0MDDUAQIDBAUGBwpYJHZlcnNpb25ZJGFyY2hpdmVyVCR0b3BYJG9iamVjdHMSAAGGoF8QD05TS2V5ZWRBcmNoaXZlctEI" +
            "CVRyb290gAGmCwwVFhodVSRudWxs1A0ODxAREhMUViRjbGFzc1tVSUltYWdlRGF0YV8QElVJSW1hZ2VPcmllbnRhdGlvbl8QFlVJ" +
            "SW1hZ2VUcmFpdENvbGxlY3Rpb26ABYACEAGAA08RATSJUE5HDQoaCgEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB" +
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB" +
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB" +
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB" +
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAdIXDRgZVXNjYWxlI0AIAAAAAAAAgATRGxxaJGNsYXNzbmFt" +
            "ZV8QEVVJVHJhaXRDb2xsZWN0aW9u0RseV1VJSW1hZ2UACAARABoAJAApADIANwBJAEwAUQBTAFoAYABpAHAAfACRAKoArACuALAA" +
            "sgHqAe8B9QH+AgACAwIOAiICJQAAAAAAAAIBAAAAAAAAAB8AAAAAAAAAAAAAAAAAAAIt",
        )
        assertContentEquals(png, FileContent.archivedImageData(archive))
        assertEquals("png", FileContent.fileExtension(forHead = png))
        assertEquals("jpg", FileContent.fileExtension(forHead = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte()) + ByteArray(12)))
        // Anything else is left alone.
        assertNull(FileContent.archivedImageData(png))
        // PropertyListSerialization's binary ["a": 1].
        assertNull(FileContent.archivedImageData(Base64.getDecoder().decode("YnBsaXN0MDDRAQJRYRABCAsNAAAAAAAAAQEAAAAAAAAAAwAAAAAAAAAAAAAAAAAAAA8=")))
        assertNull(FileContent.archivedImageData("bplist00 but not really".toByteArray()))
        // The same archive with another class at the root.
        val notAnImage = String(archive, Charsets.ISO_8859_1).replace("WUIImage", "WUIImagf").toByteArray(Charsets.ISO_8859_1)
        assertNull(FileContent.archivedImageData(notAnImage))
    }
}

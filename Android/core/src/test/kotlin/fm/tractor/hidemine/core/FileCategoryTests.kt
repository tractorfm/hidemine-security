package fm.tractor.hidemine.core

import kotlin.test.Test
import kotlin.test.assertEquals

class FileCategoryTests {
    @Test
    fun testSpecialCasesComeFirst() {
        assertEquals(FileCategory.NOTE, FileCategory.of("Shopping.md"))
        assertEquals(FileCategory.NOTE, FileCategory.of("a.markdown"))
        assertEquals(FileCategory.NOTE, FileCategory.of("a.TXT"))
        assertEquals(FileCategory.NOTE, FileCategory.of("a.text"))
        assertEquals(FileCategory.PDF, FileCategory.of("Passport.PDF"))
        // Plain text by type, but a table.
        assertEquals(FileCategory.OTHER, FileCategory.of("budget.csv"))
        assertEquals(FileCategory.OTHER, FileCategory.of("no extension"))
    }

    @Test
    fun testTypesAsIOSKnowsThem() {
        val expected = mapOf(
            "photo.HEIC" to FileCategory.IMAGE, "a.heif" to FileCategory.IMAGE, "a.avif" to FileCategory.IMAGE,
            "a.webp" to FileCategory.IMAGE, "a.jpg" to FileCategory.IMAGE, "a.jpeg" to FileCategory.IMAGE,
            "a.png" to FileCategory.IMAGE, "a.gif" to FileCategory.IMAGE, "a.dng" to FileCategory.IMAGE,
            "a.cr3" to FileCategory.IMAGE, "a.svg" to FileCategory.IMAGE, "a.psd" to FileCategory.IMAGE,
            "clip.mov" to FileCategory.VIDEO, "a.mp4" to FileCategory.VIDEO, "a.m4v" to FileCategory.VIDEO,
            "a.3gp" to FileCategory.VIDEO, "a.webm" to FileCategory.VIDEO, "a.avi" to FileCategory.VIDEO,
            // An MPEG transport stream to iOS, not TypeScript.
            "a.ts" to FileCategory.VIDEO,
            "song.mp3" to FileCategory.AUDIO, "a.m4a" to FileCategory.AUDIO, "a.wav" to FileCategory.AUDIO,
            "a.flac" to FileCategory.AUDIO, "a.opus" to FileCategory.AUDIO, "a.ogg" to FileCategory.AUDIO,
            "a.swift" to FileCategory.NOTE, "a.py" to FileCategory.NOTE, "a.js" to FileCategory.NOTE,
            "a.java" to FileCategory.NOTE, "a.c" to FileCategory.NOTE, "a.sh" to FileCategory.NOTE,
            "a.log" to FileCategory.NOTE, "a.tsv" to FileCategory.NOTE,
            // Text to iOS, but not plain text.
            "a.json" to FileCategory.OTHER, "a.html" to FileCategory.OTHER, "a.xml" to FileCategory.OTHER,
            "a.rtf" to FileCategory.OTHER, "a.yaml" to FileCategory.OTHER,
            // Not known to iOS without an app that declares them.
            "a.mkv" to FileCategory.OTHER, "a.sql" to FileCategory.OTHER,
            "a.docx" to FileCategory.OTHER, "a.zip" to FileCategory.OTHER, "a.hidemine" to FileCategory.OTHER,
        )
        for ((name, category) in expected) assertEquals(category, FileCategory.of(name), name)
    }

    @Test
    fun testExtensionAsFoundationFindsIt() {
        // NSString.pathExtension, as probed on macOS.
        val expected = mapOf(
            ".txt" to "", "a." to "", "a.b.c" to "c", "a. b" to "", "file.tar.gz" to "gz", "a.tx t" to "",
            "a.TXT" to "TXT", ".." to "", "." to "", "a..b" to "b", "noext" to "", ".hidden.md" to "md",
            "a.b/" to "b", "x.ü" to "ü", "a.b-c" to "b-c", "a.b‮c" to "", "a/.x" to "", "a/b.c" to "c",
        )
        for ((name, ext) in expected) assertEquals(ext, FileCategory.pathExtension(name), name)
        assertEquals(FileCategory.OTHER, FileCategory.of(".md"))
        assertEquals(FileCategory.NOTE, FileCategory.of(".hidden.md"))
    }

    @Test
    fun testRawValues() {
        assertEquals(
            listOf("folder", "image", "pdf", "video", "audio", "note", "other"),
            FileCategory.entries.map { it.rawValue },
        )
        for (category in FileCategory.entries) assertEquals(category, FileCategory.fromRawValue(category.rawValue))
    }
}

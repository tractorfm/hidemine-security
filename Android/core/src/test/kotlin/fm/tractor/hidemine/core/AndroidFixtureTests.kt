package fm.tractor.hidemine.core

import org.junit.BeforeClass
import java.awt.BasicStroke
import java.awt.Color
import java.awt.Graphics2D
import java.awt.RenderingHints
import java.awt.geom.Ellipse2D
import java.awt.geom.Path2D
import java.awt.geom.Rectangle2D
import java.awt.image.BufferedImage
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.attribute.FileTime
import java.util.Locale
import java.util.UUID
import javax.imageio.IIOImage
import javax.imageio.ImageIO
import javax.imageio.ImageWriteParam

/**
 * The Android half of the fixtures that prove the iOS and Android apps agree (docs/android.md,
 * section 4, step 3).
 *
 * `cd Android && HM_WRITE_FIXTURES=1 ./gradlew :core:test --tests '*AndroidFixtureTests' --rerun`
 * writes `Core/Tests/Fixtures/android/` anew from fixed inputs, with this core's own code, and
 * `fixtures.json` beside the files in the schema of the iOS set, saying what each of them must
 * decode to. The tests ([FixtureSuite]) then check what was written; the Swift core checks it
 * too (Core/Tests/HideMineCoreTests/AndroidFixtureTests.swift).
 *
 * Without the variable nothing is written: the same tests read the committed files and check
 * that this code still decodes them as `fixtures.json` says.
 *
 * Where a format takes randomness (a blob's salt, the names and keys a vault makes, the sending
 * key of a transfer, the ephemeral key of a drop-box item), the files differ each time they are
 * written; `fixtures.json` records what came out. Every key derivation uses the real v1
 * parameters. The JVM has no ImageIO of Apple's nor a video encoder: the pictures and thumbnails
 * are JPEGs made with `javax.imageio`, the PDF is written out as text, and the video is a stand-in
 * that only starts like an MP4.
 */
internal class AndroidFixtureTests : FixtureSuite("android") {
    override fun regenerateHint() = "Write them with: ${AndroidFixtureWriter.regenerate}"

    companion object {
        @BeforeClass
        @JvmStatic
        fun writeIfRequested() {
            if (AndroidFixtureWriter.isRequested) AndroidFixtureWriter.write(File(fixturesRoot, "android"))
        }
    }
}

internal object AndroidFixtureWriter {
    const val regenerate = "cd Android && HM_WRITE_FIXTURES=1 ./gradlew :core:test --tests '*AndroidFixtureTests' --rerun"
    private const val about =
        "Written by the Android core (Android/core/src/test/kotlin/fm/tractor/hidemine/core/AndroidFixtureTests.kt) " +
            "for docs/android.md section 4, in the schema of the iOS set. Hex is lowercase. Dates are seconds since " +
            "2001-01-01 00:00:00 UTC. Paths are relative to this folder. A key that is absent has no value. Copy Store " +
            "before opening it as a vault: opening may write to it."

    /** `HM_WRITE_FIXTURES`, passed in by the build as a system property (and read directly when run otherwise). */
    val isRequested: Boolean
        get() {
            val value = System.getProperty("hidemine.writeFixtures")?.takeIf { it.isNotEmpty() }
                ?: System.getenv("HM_WRITE_FIXTURES") ?: ""
            return value.isNotEmpty() && value != "0"
        }

    fun write(directory: File) {
        if (directory.exists()) directory.deleteRecursively()
        if (!directory.mkdirs()) throw FixtureError("Cannot create $directory")
        val scratch = Files.createTempDirectory("hm-fixtures-").toFile()
        try {
            write(directory, scratch)
        } finally {
            scratch.deleteRecursively()
        }
    }

    private fun write(directory: File, scratch: File) {
        val v1 = KDFParameters.v1
        val argon2id = listOf(
            FixtureDerive.argon2(
                name = "RFC 9106 section 5.3 (Argon2id)", password = ByteArray(32) { 1 }, salt = ByteArray(16) { 2 },
                secret = ByteArray(8) { 3 }, associatedData = ByteArray(12) { 4 },
                parameters = KDFParameters(memoryKiB = 32, iterations = 3, parallelism = 4),
            ),
            FixtureDerive.argon2(
                name = "v1 parameters, no secret, as for a transfer file", password = byteArrayOf(0, 1, 6),
                salt = ByteArray(16) { 0xA5.toByte() }, secret = ByteArray(0),
                associatedData = "hidemine/v1/transfer".toByteArray(), parameters = v1,
            ),
        )
        if (argon2id[0]["tag"] != FixtureInputs.rfc9106Tag) throw FixtureError("Argon2id does not give the RFC 9106 tag")

        val longest = FixtureInputs.longest()
        val keyDerivation = FixtureDerive.keyDerivation(FixtureInputs.installSecret, FixtureInputs.keyPatterns(longest), v1)

        File(directory, "blobs").mkdirs()
        val blobs = FixtureInputs.blobSizes.map { size ->
            val path = "blobs/$size"
            val key = FixtureInputs.blobKey(size)
            val plaintext = FixtureInputs.plaintext(size)
            val writtenBy = if (size > 2 * BlobCipher.chunkSize) {
                // The way files are added: streamed from a file, a chunk at a time.
                val source = File(scratch, "plain-$size")
                source.writeBytes(plaintext)
                BlobCipher.encryptFile(at = source, to = File(directory, path), key = key)
                "BlobCipher.encryptFile"
            } else {
                File(directory, path).writeBytes(BlobCipher.encrypt(plaintext, key))
                "BlobCipher.encrypt"
            }
            FixtureDerive.blob(path, directory, key, writtenBy)
        }

        val built = AndroidStoreBuilder.build(File(directory, "Store"), scratch)
        val derivedStore = FixtureDerive.store("Store", directory, FixtureInputs.installSecret, FixtureInputs.storePattern, v1)
        val store = LinkedHashMap(derivedStore).also { record ->
            record["entries"] = derivedStore.objects("entries").map { entry ->
                LinkedHashMap(entry).also { it["comment"] = built.comments[entry.string("id")] }
            }
        }
        FixtureCheck.store(store)
        if (built.vault.allEntries().map { it.id }.toSet() != store.objects("entries").map { it.string("id") }.toSet()) {
            throw FixtureError("The stored index lists other entries than the vault")
        }

        val invitation = Transfer.Invitation(FixtureInputs.invitationKey)
        Transfer.export(
            built.vault, FixtureInputs.combination(FixtureInputs.storePattern), forCode = invitation.code,
            to = File(directory, "transfer.hidemine"), parameters = v1,
        )
        val transfer = FixtureDerive.transfer("transfer.hidemine", directory, FixtureInputs.invitationKey, FixtureInputs.storePattern, v1)
        FixtureCheck.transfer(transfer, store)
        if (transfer.int("chunks") <= 1) throw FixtureError("The transfer file should span more than one chunk")

        val strength = FixtureInputs.strengthPatterns(longest).map(FixtureDerive::strength)
        val markdown = FixtureInputs.markdown.map(FixtureDerive::markdown)

        val inbox = SealedInbox(File(directory, "inbox"))
        inbox.installPublicKey(SealedInbox.publicKey(forPrivateKey = FixtureInputs.inboxKey))
        inbox.seal(
            data = "Сообщение с Android 🤖\nsecond line\n".toByteArray(), name = "Заметка 🤖.txt",
            vault = built.vault.identity, folder = built.photosFolder,
        )
        val shared = File(scratch, "shared.jpg")
        shared.writeBytes(FixtureMedia.jpeg(width = 320, height = 240, seed = 5))
        inbox.seal(fileAt = shared, name = "IMG_0002.JPG")
        val sealedInbox = FixtureDerive.inbox("inbox", directory, FixtureInputs.inboxKey)
        val items = sealedInbox.objects("items")
        val listed = inbox.pendingItems(FixtureInputs.inboxKey)
        val same = listed.size == items.size && listed.all { item ->
            items.any {
                it.string("id") == item.id && it.string("name") == item.name && it.double("receivedAt") == item.receivedAt.seconds &&
                    it.stringOrNull("vault") == item.vault && it.stringOrNull("folder") == item.folder
            }
        }
        if (!same) throw FixtureError("The drop box lists other items than were read from its files")

        val fixtures = fixtureRecord(
            "format" to 1, "about" to about, "regenerate" to regenerate, "files" to FixtureDerive.files(directory),
            "argon2id" to argon2id, "keyDerivation" to keyDerivation, "blobs" to blobs, "store" to store,
            "transfer" to transfer, "strength" to strength, "markdown" to markdown, "sealedInbox" to sealedInbox,
        )
        File(directory, "fixtures.json").writeText(FixtureJson.write(fixtures))
    }
}

/** Makes the hideout in `Store` with the vault's own operations, the way the app would. */
private object AndroidStoreBuilder {
    class Built(val vault: Vault, val comments: Map<String, String>, val photosFolder: String)

    const val hideoutName = "Семейный архив 👨‍👩‍👧 家族"

    val note = """
        # Заметки с Android 📝

        Plain **bold**, *italic*, ~~strike~~ and `code`.

        - [ ] 日本語のタスク
        - [x] готово
        1. first
        2. second

        > اقتباس بالعربية

        ```
        val x = 1
        ```

        ![Фото](Фото/IMG_0001.jpg)
    """.trimIndent() + "\n"

    fun build(root: File, scratch: File): Built {
        val environment = VaultEnvironment(
            local = BlobStore(root), cloud = null, installSecrets = listOf(FixtureInputs.installSecret), kdf = KDFParameters.v1,
            deviceID = "fixture-device",
        )
        val vault = Vault.open(FixtureInputs.combination(FixtureInputs.storePattern), environment)
        vault.claim(VaultKind.PRIMARY)
        vault.name = hideoutName
        if (vault.name != hideoutName) throw FixtureError("The hideout's name was not stored")
        val preferences = VaultPreferences(viewMode = ViewMode.LIST, sortKey = SortKey.SIZE, sortAscending = true)
        vault.preferences = preferences
        if (vault.preferences != preferences) throw FixtureError("The preferences were not stored")

        val comments = LinkedHashMap<String, String>()
        fun describe(entry: VaultEntry, comment: String): VaultEntry {
            comments[entry.id] = comment
            return entry
        }

        val documents = describe(vault.createFolder("Documents", parentID = null), "folder at the top level")
        val scans = describe(vault.createFolder("Scans", parentID = documents.id), "folder in a folder")
        val year = describe(vault.createFolder("2024", parentID = scans.id), "folder three levels down")
        val old = vault.createFolder("Old folder", parentID = documents.id)
        describe(vault.rename(old.id, to = "Архив (old)"), "folder made as \"Old folder\", then renamed: the same id")
        val photos = describe(vault.createFolder("Фото", parentID = null), "folder with a Cyrillic name")
        val party = describe(vault.createFolder("🎉 Party", parentID = photos.id), "folder whose name starts with an emoji")
        val family = describe(
            vault.createFolder("家族 👨‍👩‍👧", parentID = photos.id),
            "folder with a Japanese name and an emoji of several scalars joined by ZWJ",
        )

        // A photo, and a second picture added under the same name to the same folder.
        val photo = FixtureMedia.picture(width = 640, height = 480, seed = 1)
        val photoFile = place(FixtureMedia.encodeJPEG(photo, 0.9f), "IMG_0001.jpg", scratch, modifiedAtUnix = 1_714_566_900) // 2024-05-01 12:35:00 UTC
        describe(
            vault.importFile(
                at = photoFile, name = "IMG_0001.jpg", parentID = photos.id,
                metadata = ImportMetadata(
                    createdAt = Timestamp.fromUnixSeconds(1_714_566_896.25), thumbnail = FixtureMedia.thumbnail(photo),
                    pixelWidth = 640, pixelHeight = 480,
                ),
            ),
            "photo, JPEG 640×480 made with javax.imageio; thumbnail (longest side 360, quality 0.72) made the same way",
        )
        val portrait = FixtureMedia.picture(width = 480, height = 640, seed = 2)
        val portraitFile = place(FixtureMedia.encodeJPEG(portrait, 0.9f), "IMG_0001.jpg", scratch, modifiedAtUnix = 1_714_567_200) // 2024-05-01 12:40:00 UTC
        val second = vault.importFile(
            at = portraitFile, name = "IMG_0001.jpg", parentID = photos.id,
            metadata = ImportMetadata(
                createdAt = Timestamp.fromUnixSeconds(1_714_567_200.0), thumbnail = FixtureMedia.thumbnail(portrait),
                pixelWidth = 480, pixelHeight = 640,
            ),
        )
        if (second.name != "IMG_0001 2.jpg") throw FixtureError("The second IMG_0001.jpg was named ${second.name}")
        describe(second, "photo, JPEG 480×640, added as IMG_0001.jpg to the same folder: the vault named it IMG_0001 2.jpg")

        // A video: a stand-in, as there is no video encoder on the JVM.
        val videoFile = place(FixtureMedia.movie(), "День рождения 🎂.mp4", scratch, modifiedAtUnix = 1_718_476_260)
        describe(
            vault.importFile(
                at = videoFile, name = "День рождения 🎂.mp4", parentID = party.id,
                metadata = ImportMetadata(
                    createdAt = Timestamp.fromUnixSeconds(1_718_476_200.5), // 2024-06-15 18:30:00.5 UTC
                    thumbnail = FixtureMedia.encodeJPEG(FixtureMedia.picture(width = 320, height = 180, seed = 3), 0.72f),
                    pixelWidth = 1920, pixelHeight = 1080, duration = 12.5,
                ),
            ),
            "stand-in for a video (an MP4 ftyp box, then text; no frames) with a thumbnail, pixel size and duration",
        )

        // A PDF, renamed after it was added.
        val pdfFile = place(FixtureMedia.pdf(), "scan.pdf", scratch, modifiedAtUnix = 1_700_470_800) // 2023-11-20 09:00:00 UTC
        val pdf = vault.importFile(
            at = pdfFile, name = "scan.pdf", parentID = year.id,
            metadata = ImportMetadata(
                createdAt = Timestamp.fromUnixSeconds(1_700_470_800.0), thumbnail = FixtureMedia.thumbnail(FixtureMedia.pdfPage()),
                pixelWidth = 612, pixelHeight = 792,
            ),
        )
        describe(
            vault.rename(pdf.id, to = "Паспорт 🛂.pdf"),
            "PDF, one US Letter page written out as text, added as scan.pdf and renamed: the same id; its thumbnail is the page drawn with java.awt",
        )

        // A note, with a thumbnail handed over with it.
        describe(
            vault.importData(
                note.toByteArray(), name = "Заметки 日本語 📝.md", parentID = null,
                metadata = ImportMetadata(
                    createdAt = Timestamp.fromUnixSeconds(1_704_164_645.125), // 2024-01-02 03:04:05.125 UTC
                    thumbnail = FixtureMedia.notePage(),
                ),
            ),
            "note (Markdown) at the top level; its thumbnail is a generated JPEG passed as ImportMetadata.thumbnail",
        )
        describe(
            vault.importData(
                "مرحبا من Android 👋\n".toByteArray(), name = "رسالة 💌.txt", parentID = family.id,
                metadata = ImportMetadata(createdAt = Timestamp.fromUnixSeconds(1_735_689_600.75)), // 2025-01-01 00:00:00.75 UTC
            ),
            "text with an Arabic (right-to-left) name, no thumbnail",
        )

        describe(vault.importData(ByteArray(0), name = "empty.txt", parentID = documents.id), "empty file, no thumbnail")
        val dataFile = place(FixtureInputs.plaintext(1_000_000), "data.bin", scratch, modifiedAtUnix = 1_704_067_200) // 2024-01-01 00:00:00 UTC
        describe(
            vault.importFile(
                at = dataFile, name = "data.bin", parentID = documents.id,
                metadata = ImportMetadata(createdAt = Timestamp.fromUnixSeconds(1_704_067_200.0)),
            ),
            "1,000,000 bytes (byte i is i % 251), no thumbnail: makes the transfer file longer than one chunk",
        )

        // Deleted again: what is gone is listed in `removed`.
        val trash = vault.createFolder("Trash", parentID = null)
        vault.importData("temporary".toByteArray(), name = "delete me.txt", parentID = trash.id)
        vault.delete(listOf(trash.id))

        return Built(vault, comments, photos.id)
    }

    /** Writes `data` as a file named `name` in a folder of its own, last modified at `modifiedAtUnix`. */
    private fun place(data: ByteArray, name: String, scratch: File, modifiedAtUnix: Long): File {
        val folder = File(scratch, UUID.randomUUID().toString())
        folder.mkdirs()
        val file = File(folder, name)
        file.writeBytes(data)
        Files.setLastModifiedTime(file.toPath(), FileTime.fromMillis(modifiedAtUnix * 1000))
        return file
    }
}

// MARK: - Pictures, a stand-in video and a PDF

internal object FixtureMedia {
    init {
        // No window system is needed to draw into an image.
        System.setProperty("java.awt.headless", "true")
    }

    fun jpeg(width: Int, height: Int, seed: Int, quality: Float = 0.9f): ByteArray =
        encodeJPEG(picture(width, height, seed), quality)

    /** A sky, a sun and hills; `seed` moves the sun and shifts the colours. */
    fun picture(width: Int, height: Int, seed: Int): BufferedImage {
        val image = BufferedImage(width, height, BufferedImage.TYPE_INT_RGB)
        val g = image.createGraphics()
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
            paint(g, width, height, seed)
        } finally {
            g.dispose()
        }
        return image
    }

    private fun paint(g: Graphics2D, width: Int, height: Int, seed: Int) {
        val w = width.toDouble()
        val h = height.toDouble()
        val shift = (seed % 5) / 10.0
        val bands = 12
        for (band in 0 until bands) {
            val t = band.toDouble() / (bands - 1)
            g.color = Color((0.2 + 0.6 * t).toFloat(), (0.35 + shift).toFloat(), (0.95 - 0.5 * t).toFloat())
            g.fill(Rectangle2D.Double(0.0, h * band / bands, w, h / bands + 1))
        }
        val sun = minOf(w, h) * 0.22
        g.color = Color(1f, 0.85f, 0.2f)
        g.fill(Ellipse2D.Double((w - sun) * (0.15 + (seed % 15) / 20.0), h * 0.4 - sun, sun, sun))
        g.color = Color(0.1f, (0.4 + shift / 2).toFloat(), 0.15f)
        val hills = Path2D.Double()
        hills.moveTo(0.0, h)
        hills.lineTo(0.0, h * 0.65)
        hills.curveTo(w * 0.3, h * 0.45, w * 0.6, h * 0.9, w, h * 0.7)
        hills.lineTo(w, h)
        hills.closePath()
        g.fill(hills)
    }

    /** A thumbnail as section 3.7 makes one: the longest side at most 360 pixels, JPEG at quality 0.72. */
    fun thumbnail(image: BufferedImage): ByteArray {
        val scale = minOf(1.0, 360.0 / maxOf(image.width, image.height))
        val width = maxOf(1, Math.round(image.width * scale).toInt())
        val height = maxOf(1, Math.round(image.height * scale).toInt())
        val scaled = BufferedImage(width, height, BufferedImage.TYPE_INT_RGB)
        val g = scaled.createGraphics()
        try {
            g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR)
            g.drawImage(image, 0, 0, width, height, null)
        } finally {
            g.dispose()
        }
        return encodeJPEG(scaled, 0.72f)
    }

    /** A page of a note, as a thumbnail: lines of "text" on white. */
    fun notePage(): ByteArray {
        val width = 270
        val height = 360
        val image = BufferedImage(width, height, BufferedImage.TYPE_INT_RGB)
        val g = image.createGraphics()
        try {
            g.color = Color.WHITE
            g.fillRect(0, 0, width, height)
            g.color = Color(0.15f, 0.15f, 0.2f)
            g.fillRect(20, 32, 160, 18)
            g.color = Color(0.55f, 0.55f, 0.6f)
            for (line in 0 until 12) g.fillRect(20, 82 + line * 22, 230 - (line * 37) % 90, 8)
        } finally {
            g.dispose()
        }
        return encodeJPEG(image, 0.72f)
    }

    /** The page of [pdf], drawn: its thumbnail is made from this. */
    fun pdfPage(): BufferedImage {
        val image = BufferedImage(612, 792, BufferedImage.TYPE_INT_RGB)
        val g = image.createGraphics()
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON)
            g.color = Color.WHITE
            g.fillRect(0, 0, 612, 792)
            // PDF space has y up; the image has y down.
            fun rect(x: Int, y: Int, w: Int, h: Int) = g.fillRect(x, 792 - y - h, w, h)
            g.color = Color(0.12f, 0.2f, 0.45f)
            rect(0, 692, 612, 100)
            g.color = Color(0.85f, 0.88f, 0.92f)
            rect(56, 470, 160, 200)
            g.color = Color(0.3f, 0.3f, 0.35f)
            for (line in 0 until 8) rect(240, 650 - line * 24, 300 - (line * 41) % 120, 10)
            g.color = Color(0.6f, 0.1f, 0.1f)
            g.stroke = BasicStroke(3f)
            g.draw(Ellipse2D.Double(400.0, 792.0 - 260, 140.0, 140.0))
        } finally {
            g.dispose()
        }
        return image
    }

    /** One US Letter page with the shapes of [pdfPage], written out by hand. */
    fun pdf(): ByteArray {
        val content = buildString {
            append("0.12 0.2 0.45 rg 0 692 612 100 re f\n")
            append("0.85 0.88 0.92 rg 56 470 160 200 re f\n")
            append("0.3 0.3 0.35 rg\n")
            for (line in 0 until 8) append("240 ${650 - line * 24} ${300 - (line * 41) % 120} 10 re f\n")
            append("0.6 0.1 0.1 RG 3 w\n")
            append("540 190 m 540 228.66 508.66 260 470 260 c 431.34 260 400 228.66 400 190 c\n")
            append("400 151.34 431.34 120 470 120 c 508.66 120 540 151.34 540 190 c S\n")
            append("BT /F1 24 Tf 1 1 1 rg 56 730 Td (HideMine fixture from Android) Tj ET\n")
        }
        val objects = listOf(
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
            "<< /Length ${content.length} >>\nstream\n${content}endstream",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            "<< /Title (Scan) /Producer (HideMine Android fixtures) >>",
        )
        val out = StringBuilder("%PDF-1.4\n")
        val offsets = ArrayList<Int>()
        objects.forEachIndexed { i, body ->
            offsets += out.length
            out.append("${i + 1} 0 obj\n$body\nendobj\n")
        }
        val xref = out.length
        out.append("xref\n0 ${objects.size + 1}\n0000000000 65535 f \n")
        for (offset in offsets) out.append(String.format(Locale.ROOT, "%010d 00000 n \n", offset))
        out.append("trailer\n<< /Size ${objects.size + 1} /Root 1 0 R /Info ${objects.size} 0 R >>\nstartxref\n$xref\n%%EOF\n")
        return out.toString().toByteArray(Charsets.US_ASCII)
    }

    /** Not a movie: an MP4 `ftyp` box, then a `free` box with a line of text. */
    fun movie(): ByteArray {
        val out = ByteArrayOutputStream()
        fun box(type: String, body: ByteArray) {
            val size = 8 + body.size
            out.write(byteArrayOf((size ushr 24).toByte(), (size ushr 16).toByte(), (size ushr 8).toByte(), size.toByte()))
            out.write(type.toByteArray(Charsets.US_ASCII))
            out.write(body)
        }
        box("ftyp", "isom".toByteArray(Charsets.US_ASCII) + byteArrayOf(0, 0, 2, 0) + "isommp41".toByteArray(Charsets.US_ASCII))
        box("free", "Not a real movie: the JVM that wrote the Android fixtures has no video encoder.".toByteArray(Charsets.US_ASCII))
        return out.toByteArray()
    }

    fun encodeJPEG(image: BufferedImage, quality: Float): ByteArray {
        val writer = ImageIO.getImageWritersByFormatName("jpeg").next()
        try {
            val parameters = writer.defaultWriteParam
            parameters.compressionMode = ImageWriteParam.MODE_EXPLICIT
            parameters.compressionQuality = quality
            val bytes = ByteArrayOutputStream()
            val stream = ImageIO.createImageOutputStream(bytes) ?: throw FixtureError("No image output stream")
            stream.use {
                writer.output = it
                writer.write(null, IIOImage(image, null, null), parameters)
            }
            return bytes.toByteArray()
        } finally {
            writer.dispose()
        }
    }

    /** Width and height of an encoded picture, as its header gives them. */
    fun pixelSize(image: ByteArray): Pair<Int, Int>? {
        val input = ImageIO.createImageInputStream(ByteArrayInputStream(image)) ?: return null
        input.use {
            val readers = ImageIO.getImageReaders(it)
            if (!readers.hasNext()) return null
            val reader = readers.next()
            try {
                reader.setInput(it, true, true)
                return reader.getWidth(0) to reader.getHeight(0)
            } catch (e: IOException) {
                return null
            } finally {
                reader.dispose()
            }
        }
    }
}

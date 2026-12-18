package fm.tractor.hidemine.core

/**
 * Port of `FileCategory` (VaultIndex.swift): what kind of file a name stands for, by its
 * extension (android.md 3.6). Raw values are Swift's, as stored and sorted on ("type" sorts by
 * `rawValue + "." + extension`).
 */
enum class FileCategory(val rawValue: String) {
    FOLDER("folder"), IMAGE("image"), PDF("pdf"), VIDEO("video"), AUDIO("audio"), NOTE("note"), OTHER("other");

    companion object {
        fun fromRawValue(rawValue: String): FileCategory? = entries.firstOrNull { it.rawValue == rawValue }

        fun of(fileName: String): FileCategory {
            val ext = pathExtension(fileName).lowercase()
            when (ext) {
                "md", "markdown", "txt", "text" -> return NOTE
                "pdf" -> return PDF
                // Plain text by type, but a table: it is shown as one rather than opened in the note editor.
                "csv" -> return OTHER
            }
            if (ext.isEmpty()) return OTHER
            return lookedUp(ext)
        }

        /**
         * `NSString.pathExtension`: what follows the last `.` of the last path component, or
         * empty when there is none, when the dot starts the component (".profile"), or when what
         * follows contains a space, a `/` or a bidirectional control character (which Foundation
         * refuses as an extension). Not lowercased.
         */
        fun pathExtension(fileName: String): String {
            val component = fileName.trimEnd('/').substringAfterLast('/')
            val dot = component.lastIndexOf('.')
            if (dot <= 0) return ""
            val ext = component.substring(dot + 1)
            if (ext.isEmpty() || ext.any { it in invalidExtensionCharacters }) return ""
            return ext
        }

        private val invalidExtensionCharacters = setOf(
            ' ', '/', '\u061c', '\u200e', '\u200f', '\u202a', '\u202b', '\u202c', '\u202d', '\u202e',
            '\u2066', '\u2067', '\u2068', '\u2069',
        )

        /** iOS asks the UTType tree (image, pdf, movie or video, audio, plain text); this is its answer. */
        internal fun lookedUp(ext: String): FileCategory = byExtension[ext] ?: OTHER

        /**
         * What `UTType(filenameExtension:)` on iOS (26.1 simulator) makes of every extension the
         * system declares and of a long list of common ones, run through Swift's
         * `FileCategory.lookedUp(extension:)`. Anything not listed is `OTHER` there too. The
         * extensions handled before the lookup (md, markdown, txt, text, pdf, csv) are left out.
         * Note "ts" is MPEG transport stream (video), not TypeScript, as on iOS.
         */
        private val byExtension: Map<String, FileCategory> = hashMapOf(
        // image: 81
        "3fr" to IMAGE, "ai" to IMAGE, "arw" to IMAGE, "avci" to IMAGE, "avcs" to IMAGE,
        "avif" to IMAGE, "axr" to IMAGE, "bmp" to IMAGE, "cr2" to IMAGE, "cr3" to IMAGE,
        "crw" to IMAGE, "dcm" to IMAGE, "dcr" to IMAGE, "dib" to IMAGE, "dicom" to IMAGE,
        "dng" to IMAGE, "drawing" to IMAGE, "dxo" to IMAGE, "efx" to IMAGE, "erf" to IMAGE,
        "exr" to IMAGE, "fff" to IMAGE, "fpx" to IMAGE, "gif" to IMAGE, "heic" to IMAGE,
        "heics" to IMAGE, "heif" to IMAGE, "heifs" to IMAGE, "hif" to IMAGE, "icns" to IMAGE,
        "ico" to IMAGE, "iiq" to IMAGE, "j2c" to IMAGE, "j2k" to IMAGE, "jfx" to IMAGE,
        "jp2" to IMAGE, "jpe" to IMAGE, "jpeg" to IMAGE, "jpf" to IMAGE, "jpg" to IMAGE,
        "jpx" to IMAGE, "jxl" to IMAGE, "minc" to IMAGE, "mnc" to IMAGE, "mos" to IMAGE,
        "mpo" to IMAGE, "mrw" to IMAGE, "nef" to IMAGE, "nefx" to IMAGE, "nrw" to IMAGE,
        "odi" to IMAGE, "orf" to IMAGE, "ori" to IMAGE, "oti" to IMAGE, "pct" to IMAGE,
        "pef" to IMAGE, "pic" to IMAGE, "pict" to IMAGE, "pictclipping" to IMAGE, "png" to IMAGE,
        "pntg" to IMAGE, "psb" to IMAGE, "psd" to IMAGE, "pwl" to IMAGE, "qti" to IMAGE,
        "qtif" to IMAGE, "raf" to IMAGE, "raw" to IMAGE, "rw2" to IMAGE, "rwl" to IMAGE,
        "sgi" to IMAGE, "sr2" to IMAGE, "srf" to IMAGE, "srw" to IMAGE, "svg" to IMAGE,
        "svgz" to IMAGE, "tga" to IMAGE, "tif" to IMAGE, "tiff" to IMAGE, "webp" to IMAGE,
        "xbm" to IMAGE,
        // video: 38
        "3g2" to VIDEO, "3gp" to VIDEO, "3gp2" to VIDEO, "3gpp" to VIDEO, "avi" to VIDEO,
        "cel" to VIDEO, "dif" to VIDEO, "dv" to VIDEO, "f4a" to VIDEO, "f4b" to VIDEO,
        "f4p" to VIDEO, "f4v" to VIDEO, "flc" to VIDEO, "fli" to VIDEO, "flv" to VIDEO,
        "m15" to VIDEO, "m2v" to VIDEO, "m4v" to VIDEO, "m75" to VIDEO, "mov" to VIDEO,
        "mp4" to VIDEO, "mpe" to VIDEO, "mpeg" to VIDEO, "mpg" to VIDEO, "mpg4" to VIDEO,
        "mxf" to VIDEO, "qt" to VIDEO, "rm" to VIDEO, "rmvb" to VIDEO, "sdv" to VIDEO,
        "ts" to VIDEO, "vfw" to VIDEO, "webm" to VIDEO, "wm" to VIDEO, "wmp" to VIDEO,
        "wmv" to VIDEO, "wmx" to VIDEO, "wvx" to VIDEO,
        // audio: 47
        "aa" to AUDIO, "aac" to AUDIO, "aax" to AUDIO, "ac3" to AUDIO, "adts" to AUDIO,
        "aif" to AUDIO, "aifc" to AUDIO, "aiff" to AUDIO, "amr" to AUDIO, "au" to AUDIO,
        "bwf" to AUDIO, "caf" to AUDIO, "cdda" to AUDIO, "dls" to AUDIO, "eac3" to AUDIO,
        "ec3" to AUDIO, "flac" to AUDIO, "kar" to AUDIO, "latm" to AUDIO, "loas" to AUDIO,
        "m4a" to AUDIO, "m4b" to AUDIO, "m4p" to AUDIO, "m4r" to AUDIO, "mid" to AUDIO,
        "midi" to AUDIO, "mp2" to AUDIO, "mp3" to AUDIO, "mpga" to AUDIO, "oga" to AUDIO,
        "ogg" to AUDIO, "opus" to AUDIO, "qta" to AUDIO, "ra" to AUDIO, "ram" to AUDIO,
        "sd2" to AUDIO, "sf2" to AUDIO, "smf" to AUDIO, "snd" to AUDIO, "ul" to AUDIO,
        "ulaw" to AUDIO, "ulw" to AUDIO, "w64" to AUDIO, "wav" to AUDIO, "wave" to AUDIO,
        "wax" to AUDIO, "wma" to AUDIO,
        // note: 97
        "ada" to NOTE, "adb" to NOTE, "ads" to NOTE, "applescript" to NOTE, "bash" to NOTE,
        "c" to NOTE, "c++" to NOTE, "cc" to NOTE, "cp" to NOTE, "cpp" to NOTE, "crash" to NOTE,
        "csh" to NOTE, "cxx" to NOTE, "defs" to NOTE, "diff" to NOTE, "dlyan" to NOTE,
        "exp" to NOTE, "f" to NOTE, "f77" to NOTE, "f90" to NOTE, "f95" to NOTE, "for" to NOTE,
        "gmk" to NOTE, "gpurestart" to NOTE, "h" to NOTE, "h++" to NOTE, "hang" to NOTE,
        "hh" to NOTE, "hp" to NOTE, "hpp" to NOTE, "hxx" to NOTE, "i" to NOTE, "ii" to NOTE,
        "iig" to NOTE, "inl" to NOTE, "ipp" to NOTE, "jav" to NOTE, "java" to NOTE,
        "javascript" to NOTE, "js" to NOTE, "jscript" to NOTE, "ksh" to NOTE, "l" to NOTE,
        "lid" to NOTE, "ll" to NOTE, "lm" to NOTE, "lmm" to NOTE, "log" to NOTE, "lpp" to NOTE,
        "lxx" to NOTE, "m" to NOTE, "m3u" to NOTE, "m3u8" to NOTE, "mak" to NOTE, "make" to NOTE,
        "mi" to NOTE, "mig" to NOTE, "mii" to NOTE, "mjs" to NOTE, "mk" to NOTE, "mm" to NOTE,
        "mxi" to NOTE, "mxif" to NOTE, "panic" to NOTE, "pas" to NOTE, "patch" to NOTE,
        "pch" to NOTE, "pch++" to NOTE, "ph3" to NOTE, "ph4" to NOTE, "php" to NOTE,
        "php3" to NOTE, "php4" to NOTE, "phtml" to NOTE, "pl" to NOTE, "pm" to NOTE, "py" to NOTE,
        "r" to NOTE, "rb" to NOTE, "rbw" to NOTE, "s" to NOTE, "scpt" to NOTE, "sh" to NOTE,
        "shutdownstall" to NOTE, "spin" to NOTE, "swift" to NOTE, "swiftinterface" to NOTE,
        "tcsh" to NOTE, "tsv" to NOTE, "usda" to NOTE, "y" to NOTE, "ym" to NOTE, "ymm" to NOTE,
        "ypp" to NOTE, "yxx" to NOTE, "yy" to NOTE, "zsh" to NOTE,
        )
    }
}

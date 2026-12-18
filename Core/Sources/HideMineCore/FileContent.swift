import Foundation

/// What a file is, told from its content, for files that arrive without a usable name.
public enum FileContent {
    /// The usual extension for a file starting with `head` (its first 16 bytes or more), for the
    /// common kinds of pictures, videos and documents. Nil when it is none of them.
    public static func fileExtension(forHead head: Data) -> String? {
        let bytes = [UInt8](head.prefix(16))
        guard bytes.count >= 12 else { return nil }
        func ascii(_ range: Range<Int>) -> String { String(decoding: bytes[range], as: UTF8.self) }
        if bytes.starts(with: [0xFF, 0xD8, 0xFF]) { return "jpg" }
        if bytes.starts(with: [0x89, 0x50, 0x4E, 0x47]) { return "png" }
        if ascii(0..<4) == "GIF8" { return "gif" }
        if ascii(0..<4) == "%PDF" { return "pdf" }
        if ascii(0..<4) == "RIFF", ascii(8..<12) == "WEBP" { return "webp" }
        if ascii(4..<8) == "ftyp" {
            switch ascii(8..<12) {
            case "heic", "heix", "mif1", "msf1", "heim", "heis": return "heic"
            case "avif": return "avif"
            case "qt  ": return "mov"
            case "M4A ": return "m4a"
            default: return "mp4"
            }
        }
        return nil
    }

    /// Some apps share a picture as a UIImage object rather than as a file, and what arrives is
    /// that object archived: a property list with the picture's own bytes inside. Returns those
    /// bytes (as the picture was encoded, nothing is re-encoded), or nil for anything else.
    ///
    /// Only the picture's bytes are decoded. The archive is read with secure coding, as a class of
    /// this module standing in for UIImage, so nothing else in it is ever turned into an object.
    public static func archivedImageData(_ data: Data) -> Data? {
        guard data.starts(with: Array("bplist00".utf8)),
              let unarchiver = try? NSKeyedUnarchiver(forReadingFrom: data) else { return nil }
        unarchiver.requiresSecureCoding = true
        unarchiver.setClass(ArchivedImage.self, forClassName: "UIImage")
        let image = unarchiver.decodeObject(of: ArchivedImage.self, forKey: NSKeyedArchiveRootObjectKey)
        unarchiver.finishDecoding()
        guard let bytes = image?.data, fileExtension(forHead: bytes) != nil else { return nil }
        return bytes
    }

    /// The archive is at most this large to be looked into; a shared picture is well below it.
    /// The picture taken out of it is held in memory, and the share extension that does this has
    /// little of it (around 120 MB).
    public static let archiveSizeLimit = 64 * 1024 * 1024
}

/// Stands in for UIImage when an archived one is read: it takes the encoded picture and nothing else.
@objc(HMArchivedImage)
private final class ArchivedImage: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }
    let data: Data?

    init?(coder: NSCoder) {
        data = coder.decodeObject(of: NSData.self, forKey: "UIImageData") as Data?
        super.init()
    }

    func encode(with coder: NSCoder) {}
}

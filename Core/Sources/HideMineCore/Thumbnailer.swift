import AVFoundation
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

/// Produces small JPEG previews with ImageIO, which downsamples while decoding and never
/// loads the full-size bitmap.
public enum Thumbnailer {
    public struct Result {
        public let jpeg: Data
        /// Pixel size of the original.
        public let width: Int
        public let height: Int
        public var duration: Double?
        public var createdAt: Date?
    }

    public static let defaultMaxPixel = 360

    public static func thumbnail(forFileAt url: URL, name: String, maxPixel: Int = defaultMaxPixel) -> Result? {
        switch FileCategory.of(fileName: name) {
        case .image:
            guard let source = CGImageSourceCreateWithURL(url as CFURL, nil) else { return nil }
            return image(from: source, maxPixel: maxPixel)
        case .pdf:
            guard let document = CGPDFDocument(url as CFURL) else { return nil }
            return pdf(document, maxPixel: maxPixel)
        case .video:
            return video(at: url, maxPixel: maxPixel)
        default:
            return nil
        }
    }

    public static func thumbnail(for data: Data, name: String, maxPixel: Int = defaultMaxPixel) -> Result? {
        switch FileCategory.of(fileName: name) {
        case .image:
            guard let source = CGImageSourceCreateWithData(data as CFData, nil) else { return nil }
            return image(from: source, maxPixel: maxPixel)
        case .pdf:
            guard let provider = CGDataProvider(data: data as CFData),
                  let document = CGPDFDocument(provider) else { return nil }
            return pdf(document, maxPixel: maxPixel)
        default:
            return nil
        }
    }

    // MARK: Images

    private static func image(from source: CGImageSource, maxPixel: Int) -> Result? {
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceCreateThumbnailWithTransform: true,
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceThumbnailMaxPixelSize: maxPixel,
        ]
        guard let thumbnail = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary),
              let jpeg = encode(thumbnail) else { return nil }

        let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any] ?? [:]
        var width = properties[kCGImagePropertyPixelWidth] as? Int ?? thumbnail.width
        var height = properties[kCGImagePropertyPixelHeight] as? Int ?? thumbnail.height
        if let orientation = properties[kCGImagePropertyOrientation] as? Int, orientation >= 5 {
            swap(&width, &height)
        }
        var created: Date?
        if let exif = properties[kCGImagePropertyExifDictionary] as? [CFString: Any],
           let stamp = exif[kCGImagePropertyExifDateTimeOriginal] as? String {
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.dateFormat = "yyyy:MM:dd HH:mm:ss"
            created = formatter.date(from: stamp)
        }
        return Result(jpeg: jpeg, width: width, height: height, duration: nil, createdAt: created)
    }

    // MARK: PDF

    private static func pdf(_ document: CGPDFDocument, maxPixel: Int) -> Result? {
        guard let page = document.page(at: 1) else { return nil }
        var box = page.getBoxRect(.cropBox)
        if box.isEmpty { box = page.getBoxRect(.mediaBox) }
        let rotated = page.rotationAngle % 180 != 0
        let pageSize = rotated ? CGSize(width: box.height, height: box.width) : box.size
        guard pageSize.width > 0, pageSize.height > 0 else { return nil }
        let scale = CGFloat(maxPixel) / max(pageSize.width, pageSize.height)
        let size = CGSize(width: (pageSize.width * scale).rounded(), height: (pageSize.height * scale).rounded())
        guard let context = CGContext(
            data: nil, width: Int(size.width), height: Int(size.height), bitsPerComponent: 8, bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue
        ) else { return nil }
        context.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
        context.fill(CGRect(origin: .zero, size: size))
        context.concatenate(page.getDrawingTransform(
            .cropBox, rect: CGRect(origin: .zero, size: size), rotate: 0, preserveAspectRatio: true
        ))
        context.drawPDFPage(page)
        guard let image = context.makeImage(), let jpeg = encode(image) else { return nil }
        return Result(jpeg: jpeg, width: Int(pageSize.width), height: Int(pageSize.height), duration: nil, createdAt: nil)
    }

    // MARK: Video

    private static func video(at url: URL, maxPixel: Int) -> Result? {
        let asset = AVURLAsset(url: url)
        let generator = AVAssetImageGenerator(asset: asset)
        generator.appliesPreferredTrackTransform = true
        generator.maximumSize = CGSize(width: maxPixel, height: maxPixel)
        let duration = CMTimeGetSeconds(asset.duration)
        let time = CMTime(seconds: duration.isFinite ? min(1, duration / 2) : 0, preferredTimescale: 600)
        guard let image = try? generator.copyCGImage(at: time, actualTime: nil), let jpeg = encode(image) else {
            return nil
        }
        var size = CGSize(width: image.width, height: image.height)
        if let track = asset.tracks(withMediaType: .video).first {
            let natural = track.naturalSize.applying(track.preferredTransform)
            size = CGSize(width: abs(natural.width), height: abs(natural.height))
        }
        var created: Date?
        if let item = asset.creationDate { created = item.dateValue }
        return Result(
            jpeg: jpeg, width: Int(size.width), height: Int(size.height),
            duration: duration.isFinite ? duration : nil, createdAt: created
        )
    }

    // MARK: Encoding

    /// JPEG has no transparency. An image that carries an alpha channel is flattened onto white
    /// first; handed over as it is, the encoder drops the channel and complains about it.
    private static func opaque(_ image: CGImage) -> CGImage {
        switch image.alphaInfo {
        case .none, .noneSkipFirst, .noneSkipLast: return image
        default: break
        }
        guard let context = CGContext(
            data: nil, width: image.width, height: image.height, bitsPerComponent: 8, bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue
        ) else { return image }
        let bounds = CGRect(x: 0, y: 0, width: image.width, height: image.height)
        context.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
        context.fill(bounds)
        context.draw(image, in: bounds)
        return context.makeImage() ?? image
    }

    private static func encode(_ image: CGImage) -> Data? {
        let image = opaque(image)
        let data = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(
            data, UTType.jpeg.identifier as CFString, 1, nil
        ) else { return nil }
        CGImageDestinationAddImage(destination, image, [kCGImageDestinationLossyCompressionQuality: 0.72] as CFDictionary)
        return CGImageDestinationFinalize(destination) ? data as Data : nil
    }
}

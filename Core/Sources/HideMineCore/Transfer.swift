import CryptoKit
import Foundation

/// Moving what a vault holds to another device, in one file.
///
/// The receiving device makes a key pair for the one transfer (`Invitation`) and shows its public
/// half as a code. The sending device reads the code and encrypts for it, with a key pair of its
/// own made for this file, and with the vault's combination: the key of the file is derived from
/// both the X25519 agreement and an Argon2id key of the combination. So the file opens only on
/// the device that showed the code, and there only with the combination. The device's own
/// installation secret is not part of it: it does not leave the device it belongs to.
///
/// Layout: a header in the clear (`HMTRANSFER`, a version byte, the sender's public key, the
/// receiver's public key, a random salt), then one blob (`BlobCipher`) holding the contents one
/// after the other, the thumbnails, and at the end a manifest that says where each is and the
/// length of the manifest in its last eight bytes.
public enum Transfer {
    public static let fileExtension = "hidemine"
    /// The type the app declares for the file.
    public static let typeIdentifier = "fm.tractor.hidemine.transfer"

    static let magic = Data("HMTRANSFER".utf8)
    static let version: UInt8 = 1
    static let saltSize = 16
    static let keySize = 32
    static var headerSize: Int { magic.count + 1 + keySize * 2 + saltSize }
    static let codePrefix = "hidemine-transfer:1:"

    public enum TransferError: Error, Equatable {
        /// Not a transfer file, or one cut short.
        case notATransfer
        /// Made by a newer version of the app.
        case unsupportedVersion
        /// Made for another device's code, or for this device's code of another time.
        case notForThisDevice
        /// The combination does not open it.
        case wrongCombination
        /// The code is not one the app shows.
        case invalidCode
    }

    // MARK: The receiving device's code

    /// The receiving device's half: a key pair for one transfer.
    public struct Invitation {
        public let privateKey: Curve25519.KeyAgreement.PrivateKey

        public init() { privateKey = Curve25519.KeyAgreement.PrivateKey() }

        public init(rawRepresentation: Data) throws {
            privateKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: rawRepresentation)
        }

        public var rawRepresentation: Data { privateKey.rawRepresentation }

        /// What the receiving device shows, as a QR code or as text.
        public var code: String { Transfer.codePrefix + Transfer.base64URL(privateKey.publicKey.rawRepresentation) }
    }

    /// The public key in a code, if it is one.
    public static func publicKey(fromCode code: String) -> Curve25519.KeyAgreement.PublicKey? {
        let trimmed = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix(codePrefix), let data = data(base64URL: String(trimmed.dropFirst(codePrefix.count))),
              data.count == keySize else { return nil }
        return try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: data)
    }

    // MARK: What a file holds

    struct Manifest: Codable {
        var name: String?
        var items: [Item]

        /// Checked before anything is received: every piece lies within the content (which ends
        /// where the manifest begins), each item appears once, every parent is a folder listed
        /// before it, and the sizes add up without overflowing.
        func isWellFormed(contentEnd: Int64) -> Bool {
            func fits(_ offset: Int64, _ length: Int64) -> Bool {
                offset >= 0 && length >= 0 && offset <= contentEnd && length <= contentEnd - offset
            }
            var seen = Set<String>()
            var folders = Set<String>()
            var total: Int64 = 0
            for item in items {
                guard seen.insert(item.id).inserted else { return false }
                if let parent = item.parentID, !folders.contains(parent) { return false }
                if item.isFolder {
                    folders.insert(item.id)
                    continue
                }
                guard fits(item.offset, item.length) else { return false }
                if let offset = item.thumbOffset, let length = item.thumbLength {
                    guard let wide = Int64(exactly: length), fits(offset, wide) else { return false }
                }
                let (sum, overflow) = total.addingReportingOverflow(item.length)
                guard !overflow else { return false }
                total = sum
            }
            return true
        }

        struct Item: Codable {
            var id: String
            var parentID: String?
            var name: String
            var isFolder: Bool
            var createdAt: Date
            var modifiedAt: Date
            var offset: Int64
            var length: Int64
            var thumbOffset: Int64?
            var thumbLength: Int?
            var pixelWidth: Int?
            var pixelHeight: Int?
            var duration: Double?
        }
    }

    public struct Summary: Equatable {
        public let files: Int
        public let folders: Int
        public let bytes: Int64
    }

    public static func summary(of vault: Vault) -> Summary {
        let entries = vault.allEntries()
        let files = entries.filter { !$0.isFolder }
        return Summary(files: files.count, folders: entries.count - files.count, bytes: files.reduce(0) { $0 + $1.size })
    }

    // MARK: Sending

    /// Writes everything `vault` holds into a transfer file at `url`, for the device whose code
    /// this is. `progress` goes from 0 to 1.
    public static func export(
        _ vault: Vault, combination: Combination, forCode code: String, to url: URL,
        parameters: KDFParameters = .v1, progress: ((Double) -> Void)? = nil
    ) throws {
        guard let target = publicKey(fromCode: code) else { throw TransferError.invalidCode }
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let salt = SecureRandom.data(count: saltSize)
        let key = try fileKey(
            shared: try ephemeral.sharedSecretFromKeyAgreement(with: target), combination: combination, salt: salt,
            sender: ephemeral.publicKey.rawRepresentation, receiver: target.rawRepresentation, parameters: parameters
        )
        let header = magic + Data([version]) + ephemeral.publicKey.rawRepresentation + target.rawRepresentation + salt

        // Folders first, each before what is in it, so that the receiver can make them in order.
        let all = vault.allEntries()
        var ordered: [VaultEntry] = []
        var parents: [String?] = [nil]
        while !parents.isEmpty {
            let parent = parents.removeFirst()
            let children = all.filter { $0.parentID == parent }.sorted { ($0.isFolder ? 0 : 1, $0.name) < ($1.isFolder ? 0 : 1, $1.name) }
            ordered += children
            parents += children.filter(\.isFolder).map { Optional($0.id) }
        }
        let total = max(1, ordered.reduce(Int64(0)) { $0 + $1.size })
        let stream = ContentStream(vault: vault, entries: ordered, name: vault.name) { written in
            progress?(min(1, Double(written) / Double(total)))
        }
        _ = try BlobCipher.encrypt(to: url, key: key, progress: nil, header: header) { try stream.next() }
        progress?(1)
    }

    /// Hands the contents over in pieces of the blob cipher's chunk size: each file's bytes, then
    /// the thumbnails, then the manifest and its length. Offsets are taken as it goes.
    private final class ContentStream {
        private let vault: Vault
        private let entries: [VaultEntry]
        private let name: String?
        private let progress: (Int64) -> Void
        private var items: [Manifest.Item] = []
        private var pending = Data()
        private var position: Int64 = 0
        private var contentBytes: Int64 = 0
        private var index = 0
        private var reader: BlobCipher.Reader?
        private var readOffset: Int64 = 0
        private var phase = Phase.contents

        private enum Phase { case contents, thumbnails, manifest, done }

        init(vault: Vault, entries: [VaultEntry], name: String?, progress: @escaping (Int64) -> Void) {
            self.vault = vault
            self.entries = entries
            self.name = name
            self.progress = progress
        }

        func next() throws -> Data {
            while pending.count < BlobCipher.chunkSize, let piece = try nextPiece() {
                pending.append(piece)
            }
            let chunk = pending.prefix(BlobCipher.chunkSize)
            pending = Data(pending.dropFirst(chunk.count))
            return Data(chunk)
        }

        private func nextPiece() throws -> Data? {
            switch phase {
            case .contents:
                if let reader {
                    if readOffset < reader.plainSize {
                        let piece = try reader.read(offset: readOffset, length: BlobCipher.chunkSize)
                        readOffset += Int64(piece.count)
                        position += Int64(piece.count)
                        contentBytes += Int64(piece.count)
                        progress(contentBytes)
                        return piece
                    }
                    self.reader = nil
                    index += 1
                    return Data()
                }
                guard index < entries.count else {
                    phase = .thumbnails
                    index = 0
                    return Data()
                }
                let entry = entries[index]
                items.append(Manifest.Item(
                    id: entry.id, parentID: entry.parentID, name: entry.name, isFolder: entry.isFolder,
                    createdAt: entry.createdAt, modifiedAt: entry.modifiedAt, offset: position, length: 0,
                    pixelWidth: entry.pixelWidth, pixelHeight: entry.pixelHeight, duration: entry.duration
                ))
                if entry.isFolder {
                    index += 1
                    return Data()
                }
                let opened = try vault.reader(for: entry.id)
                items[items.count - 1].length = opened.plainSize
                reader = opened
                readOffset = 0
                return Data()
            case .thumbnails:
                guard index < entries.count else {
                    phase = .manifest
                    return Data()
                }
                defer { index += 1 }
                guard let thumbnail = vault.thumbnailData(for: entries[index].id), !thumbnail.isEmpty else { return Data() }
                items[index].thumbOffset = position
                items[index].thumbLength = thumbnail.count
                position += Int64(thumbnail.count)
                return thumbnail
            case .manifest:
                phase = .done
                let encoded = try JSONEncoder().encode(Manifest(name: name, items: items))
                var length = UInt64(encoded.count).bigEndian
                return encoded + Data(bytes: &length, count: 8)
            case .done:
                return nil
            }
        }
    }

    // MARK: Receiving

    /// A transfer file opened with its key: what it holds, ready to be received.
    public final class Package {
        public let name: String?
        let manifest: Manifest
        let reader: BlobCipher.Reader

        init(manifest: Manifest, reader: BlobCipher.Reader) {
            name = manifest.name
            self.manifest = manifest
            self.reader = reader
        }

        public var summary: Summary {
            let files = manifest.items.filter { !$0.isFolder }
            return Summary(files: files.count, folders: manifest.items.count - files.count, bytes: files.reduce(0) { $0 + $1.length })
        }
    }

    /// True for a file that starts like a transfer file.
    public static func isTransfer(_ url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        return (try? handle.read(upToCount: magic.count)) == magic
    }

    /// Opens a transfer file with this device's invitation and the combination.
    public static func open(
        _ url: URL, invitation: Invitation, combination: Combination, parameters: KDFParameters = .v1
    ) throws -> Package {
        guard let handle = try? FileHandle(forReadingFrom: url) else { throw TransferError.notATransfer }
        let header = (try? handle.read(upToCount: headerSize)) ?? Data()
        try? handle.close()
        guard header.count == headerSize, header.prefix(magic.count) == magic else { throw TransferError.notATransfer }
        var cursor = magic.count
        guard header[header.startIndex + cursor] == version else { throw TransferError.unsupportedVersion }
        cursor += 1
        let sender = header.subdata(in: header.startIndex + cursor ..< header.startIndex + cursor + keySize)
        cursor += keySize
        let receiver = header.subdata(in: header.startIndex + cursor ..< header.startIndex + cursor + keySize)
        cursor += keySize
        let salt = header.subdata(in: header.startIndex + cursor ..< header.startIndex + cursor + saltSize)
        guard receiver == invitation.privateKey.publicKey.rawRepresentation else { throw TransferError.notForThisDevice }
        guard let senderKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: sender) else {
            throw TransferError.notATransfer
        }
        let key = try fileKey(
            shared: try invitation.privateKey.sharedSecretFromKeyAgreement(with: senderKey), combination: combination,
            salt: salt, sender: sender, receiver: receiver, parameters: parameters
        )
        let reader: BlobCipher.Reader
        do {
            reader = try BlobCipher.Reader(url: url, key: key, offset: Int64(headerSize))
        } catch {
            throw TransferError.notATransfer
        }
        // The last eight bytes say how long the manifest before them is. A wrong key fails here,
        // on the first chunk that is read.
        let lengthData: Data
        do {
            lengthData = try reader.read(offset: reader.plainSize - 8, length: 8)
        } catch CryptoError.authenticationFailed {
            throw TransferError.wrongCombination
        } catch {
            throw TransferError.notATransfer
        }
        guard lengthData.count == 8 else { throw TransferError.notATransfer }
        let stated = lengthData.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        // Converted exactly: a length that doesn't fit is a damaged file, not a crash.
        guard let length = Int64(exactly: stated), let count = Int(exactly: stated),
              length > 0, length <= reader.plainSize - 8 else { throw TransferError.notATransfer }
        let contentEnd = reader.plainSize - 8 - length
        let encoded = try reader.read(offset: contentEnd, length: count)
        guard let manifest = try? JSONDecoder().decode(Manifest.self, from: encoded),
              manifest.isWellFormed(contentEnd: contentEnd) else { throw TransferError.notATransfer }
        return Package(manifest: manifest, reader: reader)
    }

    /// Adds what the package holds to `vault`, in `parentID`, folders and all. Returns how many
    /// files were added. `progress` goes from 0 to 1. Each file is read back and compared as it
    /// is added, like everything a vault takes in.
    ///
    /// All or nothing: if anything fails, what this call has added is deleted again before the
    /// error is passed on, so that trying once more doesn't add anything twice.
    @discardableResult
    /// Adds what the package holds to `vault`: at its top level if the vault is empty (which then
    /// takes the package's name, if it has none), otherwise into a new folder named `folderName`.
    /// All or nothing: every file is encrypted into storage first, each read back and compared,
    /// and then the entries, their folders and the name are added in one write of the index.
    /// If anything fails, nothing is added and what was stored is taken away again, so that
    /// receiving again adds each file once. Returns how many files were added.
    public static func receive(
        _ package: Package, into vault: Vault, folderName: String, progress: ((Double) -> Void)? = nil
    ) throws -> Int {
        let items = package.manifest.items
        let total = max(1, items.reduce(Int64(0)) { $0 + ($1.isFolder ? 0 : $1.length) })
        var done: Int64 = 0
        var staged: [Vault.StagedFile] = []
        var entries: [Vault.StagedEntry] = []
        // Noted before anything is stored, so that nothing is left that no index knows of.
        let reserved = try vault.beginStaging(count: items.filter { !$0.isFolder }.count)
        do {
            for item in items {
                var thumbnail: Data?
                if !item.isFolder, let offset = item.thumbOffset, let length = item.thumbLength, length > 0 {
                    thumbnail = try package.reader.read(offset: offset, length: length)
                }
                var position: Int64 = 0
                let file = item.isFolder ? nil : try vault.stage(reserved[staged.count], thumbnail: thumbnail) {
                    guard position < item.length else { return Data() }
                    let piece = try package.reader.read(
                        offset: item.offset + position, length: Int(min(Int64(BlobCipher.chunkSize), item.length - position))
                    )
                    guard !piece.isEmpty else { throw TransferError.notATransfer }
                    position += Int64(piece.count)
                    progress?(min(1, Double(done + position) / Double(total)))
                    return piece
                }
                if let file { staged.append(file) }
                entries.append(Vault.StagedEntry(
                    key: item.id, parent: item.parentID, name: item.name, file: file,
                    createdAt: item.createdAt, modifiedAt: item.modifiedAt,
                    pixelWidth: item.pixelWidth, pixelHeight: item.pixelHeight, duration: item.duration
                ))
                if !item.isFolder { done += item.length }
            }
        } catch {
            vault.discardStaged(staged, reserved: reserved)
            throw error
        }
        let added = try vault.commitStaged(entries, reserved: reserved, name: package.name, folderName: folderName)
        progress?(1)
        return added
    }

    // MARK: Keys

    static func fileKey(
        shared: SharedSecret, combination: Combination, salt: Data, sender: Data, receiver: Data, parameters: KDFParameters
    ) throws -> SymmetricKey {
        var combinationKey = try KeyDerivation.argon2id(
            password: [UInt8](combination.keyMaterial), salt: [UInt8](salt), secret: [],
            associatedData: [UInt8]((KeyDerivation.version + "/transfer").utf8), parameters: parameters, outputLength: 32
        )
        defer { combinationKey.resetBytes(in: 0..<combinationKey.count) }
        var material = shared.withUnsafeBytes { Data($0) } + Data(combinationKey)
        defer { material.resetBytes(in: 0..<material.count) }
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: material), salt: salt,
            info: Data((KeyDerivation.version + "/transfer").utf8) + sender + receiver, outputByteCount: 32
        )
    }

    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func data(base64URL text: String) -> Data? {
        var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64 += "=" }
        return Data(base64Encoded: base64)
    }
}

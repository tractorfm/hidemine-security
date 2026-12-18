import CryptoKit
import Foundation

/// A drop box for files on their way into a vault.
///
/// The share extension can add to it but cannot read it: every item is encrypted to a public key
/// whose private half exists only in the main app's Keychain. Items wait here, unreadable, until the
/// user opens a vault in the app and adds them to it. Nothing waits longer than `lifetime`.
public final class SealedInbox {
    public struct Item: Equatable {
        public let id: String
        public let name: String
        public let receivedAt: Date
        /// For an item the app kept for one vault: that vault's identity, and the folder in it.
        public var vault: String?
        public var folder: String?

        public init(id: String, name: String, receivedAt: Date, vault: String? = nil, folder: String? = nil) {
            self.id = id
            self.name = name
            self.receivedAt = receivedAt
            self.vault = vault
            self.folder = folder
        }

        /// After this it is never shown, opened or added.
        public var expiresAt: Date { receivedAt.addingTimeInterval(SealedInbox.lifetime) }
    }

    public enum InboxError: Error, Equatable {
        case notReady
        case malformed
        /// It waited longer than `lifetime`.
        case expired
        /// The file to be sealed could not be read. Nothing is said about the inbox itself.
        case unreadable
    }

    private struct Metadata: Codable {
        var name: String
        var receivedAt: Date
        var vault: String?
        var folder: String?
    }

    /// How long an item may wait. Older ones are never listed or opened, and are deleted by
    /// `removeExpired`.
    public static let lifetime: TimeInterval = 24 * 3600

    public let directory: URL
    private let fileManager = FileManager.default
    private static let keySize = 32
    private var publicKeyURL: URL { directory.appendingPathComponent("public.key") }

    public init(directory: URL) {
        self.directory = directory
    }

    // MARK: Keys (main app)

    /// A new key pair. The private key belongs in the Keychain; the public key goes to `installPublicKey`.
    public static func generateKeyPair() -> (privateKey: Data, publicKey: Data) {
        let key = Curve25519.KeyAgreement.PrivateKey()
        return (key.rawRepresentation, key.publicKey.rawRepresentation)
    }

    public static func publicKey(forPrivateKey privateKey: Data) throws -> Data {
        try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey).publicKey.rawRepresentation
    }

    /// Makes the inbox usable by publishing the public key next to it.
    public func installPublicKey(_ publicKey: Data) throws {
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        if (try? Data(contentsOf: publicKeyURL)) != publicKey {
            try publicKey.write(to: publicKeyURL, options: .atomic)
        }
    }

    /// True once the main app has run and published its key.
    public var isReady: Bool {
        ((try? Data(contentsOf: publicKeyURL))?.count ?? 0) == Self.keySize
    }

    // MARK: Sealing (share extension)

    private func sharedKey(ephemeral: Curve25519.KeyAgreement.PrivateKey, recipient: Data) throws -> SymmetricKey {
        let recipientKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: recipient)
        let secret = try ephemeral.sharedSecretFromKeyAgreement(with: recipientKey)
        return secret.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: ephemeral.publicKey.rawRepresentation + recipient,
            sharedInfo: Data((KeyDerivation.version + "/inbox").utf8), outputByteCount: 32
        )
    }

    private func recipientKey() throws -> Data {
        guard let key = try? Data(contentsOf: publicKeyURL), key.count == Self.keySize else { throw InboxError.notReady }
        return key
    }

    /// Encrypts a file into the inbox with constant memory. `vault` and `folder` name where an
    /// item the app keeps aside itself belongs; an item without them is placed by the user.
    /// Returns the item's identifier, with which it can be withdrawn again (`remove(id:)`). Throws
    /// `unreadable` when it is the file that is at fault, rather than the inbox.
    @discardableResult
    public func seal(fileAt url: URL, name: String, vault: String? = nil, folder: String? = nil) throws -> String {
        guard let input = try? FileHandle(forReadingFrom: url) else { throw InboxError.unreadable }
        defer { try? input.close() }
        return try seal(name: name, vault: vault, folder: folder) {
            do {
                return try input.read(upToCount: BlobCipher.chunkSize) ?? Data()
            } catch {
                throw InboxError.unreadable
            }
        }
    }

    /// Encrypts data in memory into the inbox, one chunk at a time, so that no second copy of it
    /// is made.
    @discardableResult
    public func seal(data: Data, name: String, vault: String? = nil, folder: String? = nil) throws -> String {
        var offset = data.startIndex
        return try seal(name: name, vault: vault, folder: folder) {
            let end = data.index(offset, offsetBy: BlobCipher.chunkSize, limitedBy: data.endIndex) ?? data.endIndex
            defer { offset = end }
            return data.subdata(in: offset..<end)
        }
    }

    private func seal(name: String, vault: String?, folder: String?, nextChunk: () throws -> Data) throws -> String {
        let recipient = try recipientKey()
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let key = try sharedKey(ephemeral: ephemeral, recipient: recipient)
        let id = BlobID.random()
        let item = directory.appendingPathComponent(id + ".item")
        do {
            _ = try BlobCipher.encrypt(to: item, key: key, progress: nil, nextChunk: nextChunk)
            try writeMetadata(id: id, name: name, vault: vault, folder: folder, ephemeral: ephemeral, key: key)
        } catch {
            try? fileManager.removeItem(at: item)
            throw error
        }
        return id
    }

    /// The metadata file is written last, so an item only counts once it is complete.
    private func writeMetadata(
        id: String, name: String, vault: String?, folder: String?, ephemeral: Curve25519.KeyAgreement.PrivateKey, key: SymmetricKey
    ) throws {
        let metadata = try JSONEncoder().encode(Metadata(name: name, receivedAt: Date(), vault: vault, folder: folder))
        let sealed = ephemeral.publicKey.rawRepresentation + (try BlobCipher.encrypt(metadata, key: key))
        try sealed.write(to: directory.appendingPathComponent(id + ".meta"), options: .atomic)
    }

    // MARK: Opening (main app)

    /// Number of complete items waiting. Needs no key.
    public var pendingCount: Int {
        ((try? fileManager.contentsOfDirectory(atPath: directory.path)) ?? []).filter { $0.hasSuffix(".meta") }.count
    }

    private func key(for id: String, privateKey: Data) throws -> (SymmetricKey, Data) {
        let sealed = try Data(contentsOf: directory.appendingPathComponent(id + ".meta"))
        guard sealed.count > Self.keySize else { throw InboxError.malformed }
        let ephemeralPublic = sealed.prefix(Self.keySize)
        let own = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
        let secret = try own.sharedSecretFromKeyAgreement(
            with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephemeralPublic)
        )
        let key = secret.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: Data(ephemeralPublic) + own.publicKey.rawRepresentation,
            sharedInfo: Data((KeyDerivation.version + "/inbox").utf8), outputByteCount: 32
        )
        return (key, Data(sealed.dropFirst(Self.keySize)))
    }

    /// Everything waiting that has not expired, oldest first. Items that cannot be read with this
    /// key are skipped.
    public func pendingItems(privateKey: Data) -> [Item] {
        let names = (try? fileManager.contentsOfDirectory(atPath: directory.path)) ?? []
        return names.filter { $0.hasSuffix(".meta") }.compactMap { file -> Item? in
            let id = String(file.dropLast(5))
            guard let (key, sealed) = try? key(for: id, privateKey: privateKey),
                  let plain = try? BlobCipher.decrypt(sealed, key: key),
                  let metadata = try? JSONDecoder().decode(Metadata.self, from: plain) else { return nil }
            let item = Item(id: id, name: metadata.name, receivedAt: metadata.receivedAt, vault: metadata.vault, folder: metadata.folder)
            return Self.hasExpired(item) ? nil : item
        }
        .sorted { $0.receivedAt < $1.receivedAt }
    }

    public static func hasExpired(_ item: Item, now: Date = Date()) -> Bool {
        now > item.expiresAt
    }

    /// Decrypts an item to `destination`, unless it has expired since it was listed.
    public func open(_ item: Item, privateKey: Data, to destination: URL) throws {
        guard !Self.hasExpired(item) else { throw InboxError.expired }
        let (key, _) = try key(for: item.id, privateKey: privateKey)
        try BlobCipher.decryptFile(at: directory.appendingPathComponent(item.id + ".item"), to: destination, key: key)
    }

    public func remove(_ item: Item) {
        remove(id: item.id)
    }

    /// Withdraws an item. The metadata goes first, so that it stops counting at once.
    public func remove(id: String) {
        try? fileManager.removeItem(at: directory.appendingPathComponent(id + ".meta"))
        try? fileManager.removeItem(at: directory.appendingPathComponent(id + ".item"))
    }

    /// Deletes what has waited longer than `lifetime`. Needs no key: the age is taken from the
    /// files, so the share extension can do it too.
    public func removeExpired() {
        removeItems(olderThan: Self.lifetime)
    }

    func removeItems(olderThan age: TimeInterval) {
        let cutoff = Date().addingTimeInterval(-age)
        for name in (try? fileManager.contentsOfDirectory(atPath: directory.path)) ?? []
        where name.hasSuffix(".item") || name.hasSuffix(".meta") {
            let url = directory.appendingPathComponent(name)
            let modified = (try? fileManager.attributesOfItem(atPath: url.path))?[.modificationDate] as? Date
            if let modified, modified < cutoff { try? fileManager.removeItem(at: url) }
        }
    }

    /// Discards everything waiting.
    public func removeAll() {
        for name in (try? fileManager.contentsOfDirectory(atPath: directory.path)) ?? []
        where name.hasSuffix(".item") || name.hasSuffix(".meta") {
            try? fileManager.removeItem(at: directory.appendingPathComponent(name))
        }
    }
}

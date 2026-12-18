import CryptoKit
import Foundation

/// Chunked authenticated encryption for blobs of any size.
///
/// Layout: `salt (16 bytes) || chunk 0 || chunk 1 || ...` where every chunk is
/// `AES-256-GCM ciphertext || tag (16 bytes)` of up to `chunkSize` plaintext bytes.
///
/// - A fresh random salt per write derives a one-time subkey (HKDF-SHA256), so a key is never
///   reused across writes and counter nonces are safe.
/// - The nonce carries the chunk index and a "final chunk" flag, so chunks cannot be reordered,
///   dropped or truncated without failing authentication.
/// - Chunks are independent, which allows streaming with constant memory and random access.
///
/// A blob has no header or magic bytes: it is indistinguishable from random data.
public enum BlobCipher {
    public static let chunkSize = 1 << 20
    static let saltSize = 16
    static let tagSize = 16
    static var sealedChunkSize: Int { chunkSize + tagSize }

    public typealias Progress = (_ processedPlainBytes: Int64) -> Void

    // MARK: Keys and nonces

    static func subkey(_ key: SymmetricKey, salt: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: key,
            salt: salt,
            info: Data((KeyDerivation.version + "/blob").utf8),
            outputByteCount: 32
        )
    }

    static func nonce(index: UInt64, isFinal: Bool) -> AES.GCM.Nonce {
        var bytes = [UInt8](repeating: 0, count: 12)
        bytes[3] = isFinal ? 1 : 0
        var bigEndian = index.bigEndian
        withUnsafeBytes(of: &bigEndian) { source in
            for i in 0..<8 { bytes[4 + i] = source[i] }
        }
        // 12 bytes is always a valid AES-GCM nonce.
        return try! AES.GCM.Nonce(data: bytes)
    }

    public static func randomKey() -> SymmetricKey {
        SymmetricKey(size: .bits256)
    }

    // MARK: Sizes

    /// Plaintext size of a blob given its size on disk, or nil if the size is not valid.
    public static func plainSize(forCipherSize cipherSize: Int64) -> Int64? {
        let body = cipherSize - Int64(saltSize)
        guard body >= Int64(tagSize) else { return nil }
        let sealed = Int64(sealedChunkSize)
        let chunks = max(1, (body + sealed - 1) / sealed)
        let plain = body - chunks * Int64(tagSize)
        return plain >= 0 ? plain : nil
    }

    // MARK: In-memory

    public static func encrypt(_ plaintext: Data, key: SymmetricKey) throws -> Data {
        let salt = SecureRandom.data(count: saltSize)
        let sub = subkey(key, salt: salt)
        let chunkCount = max(1, (plaintext.count + chunkSize - 1) / chunkSize)
        var output = Data(capacity: saltSize + plaintext.count + chunkCount * tagSize)
        output.append(salt)
        let base = plaintext.startIndex
        for i in 0..<chunkCount {
            let start = base + i * chunkSize
            let end = min(plaintext.endIndex, start + chunkSize)
            let box = try AES.GCM.seal(
                plaintext[start..<end],
                using: sub,
                nonce: nonce(index: UInt64(i), isFinal: i == chunkCount - 1)
            )
            output.append(box.ciphertext)
            output.append(box.tag)
        }
        return output
    }

    public static func decrypt(_ blob: Data, key: SymmetricKey) throws -> Data {
        guard let plainSize = plainSize(forCipherSize: Int64(blob.count)) else { throw CryptoError.malformedBlob }
        let base = blob.startIndex
        let sub = subkey(key, salt: blob[base..<(base + saltSize)])
        var output = Data(capacity: Int(plainSize))
        var offset = base + saltSize
        var index: UInt64 = 0
        repeat {
            let end = min(blob.endIndex, offset + sealedChunkSize)
            output.append(try open(blob[offset..<end], key: sub, index: index, isFinal: end == blob.endIndex))
            offset = end
            index += 1
        } while offset < blob.endIndex
        return output
    }

    private static func open(_ sealed: Data, key: SymmetricKey, index: UInt64, isFinal: Bool) throws -> Data {
        guard sealed.count >= tagSize else { throw CryptoError.malformedBlob }
        let split = sealed.endIndex - tagSize
        do {
            let box = try AES.GCM.SealedBox(
                nonce: nonce(index: index, isFinal: isFinal),
                ciphertext: sealed[sealed.startIndex..<split],
                tag: sealed[split..<sealed.endIndex]
            )
            return try AES.GCM.open(box, using: key)
        } catch {
            throw CryptoError.authenticationFailed
        }
    }

    // MARK: Streaming

    /// Encrypts a file to `destination` with constant memory. Returns the plaintext size.
    @discardableResult
    public static func encryptFile(
        at source: URL, to destination: URL, key: SymmetricKey, progress: Progress? = nil
    ) throws -> Int64 {
        let input = try FileHandle(forReadingFrom: source)
        defer { try? input.close() }
        return try encrypt(to: destination, key: key, progress: progress) {
            try input.read(upToCount: chunkSize) ?? Data()
        }
    }

    /// Encrypts chunks produced by `nextChunk` (each exactly `chunkSize` bytes except the last,
    /// empty to signal the end). Returns the plaintext size. `header` is written in front of the
    /// blob as it is (a transfer file's, see `Transfer`); a blob of a vault has none.
    static func encrypt(
        to destination: URL, key: SymmetricKey, progress: Progress?, header: Data = Data(), nextChunk: () throws -> Data
    ) throws -> Int64 {
        FileManager.default.createFile(atPath: destination.path, contents: nil)
        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }
        if !header.isEmpty { try output.write(contentsOf: header) }

        let salt = SecureRandom.data(count: saltSize)
        let sub = subkey(key, salt: salt)
        try output.write(contentsOf: salt)

        var total: Int64 = 0
        var index: UInt64 = 0
        var current = try nextChunk()
        while true {
            let finished: Bool = try autoreleasepool {
                let next = current.count == chunkSize ? try nextChunk() : Data()
                let isFinal = next.isEmpty
                let box = try AES.GCM.seal(current, using: sub, nonce: nonce(index: index, isFinal: isFinal))
                try output.write(contentsOf: box.ciphertext)
                try output.write(contentsOf: box.tag)
                total += Int64(current.count)
                index += 1
                current = next
                return isFinal
            }
            progress?(total)
            if finished { break }
        }
        return total
    }

    /// Decrypts a blob file to `destination` with constant memory.
    public static func decryptFile(
        at source: URL, to destination: URL, key: SymmetricKey, progress: Progress? = nil
    ) throws {
        FileManager.default.createFile(atPath: destination.path, contents: nil)
        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }
        try decryptChunks(at: source, key: key) { chunk, total in
            try output.write(contentsOf: chunk)
            progress?(total)
        }
    }

    /// Re-encrypts a blob under a new key without ever writing plaintext to disk.
    public static func reencryptFile(
        at source: URL, oldKey: SymmetricKey, to destination: URL, newKey: SymmetricKey,
        progress: Progress? = nil
    ) throws {
        let reader = try Reader(url: source, key: oldKey)
        var index = 0
        _ = try encrypt(to: destination, key: newKey, progress: progress) {
            guard index < reader.chunkCount else { return Data() }
            defer { index += 1 }
            return try reader.chunk(index)
        }
    }

    private static func decryptChunks(
        at source: URL, key: SymmetricKey, handler: (_ chunk: Data, _ totalPlain: Int64) throws -> Void
    ) throws {
        let reader = try Reader(url: source, key: key)
        var total: Int64 = 0
        for index in 0..<reader.chunkCount {
            try autoreleasepool {
                let chunk = try reader.chunk(index)
                total += Int64(chunk.count)
                try handler(chunk, total)
            }
        }
    }

    // MARK: Random access

    /// Reads and authenticates arbitrary byte ranges of an encrypted blob file.
    public final class Reader {
        public let plainSize: Int64
        let chunkCount: Int
        private let handle: FileHandle
        private let key: SymmetricKey
        private let cipherSize: Int64
        /// Where the blob starts in the file: after a header, in a transfer file.
        private let base: Int64
        private let lock = NSLock()
        private var cachedIndex = -1
        private var cachedChunk = Data()

        public convenience init(url: URL, key: SymmetricKey) throws {
            try self.init(url: url, key: key, offset: 0)
        }

        init(url: URL, key: SymmetricKey, offset: Int64) throws {
            handle = try FileHandle(forReadingFrom: url)
            let size = Int64(try handle.seekToEnd()) - offset
            guard offset >= 0, size > 0, let plain = BlobCipher.plainSize(forCipherSize: size) else {
                try? handle.close()
                throw CryptoError.malformedBlob
            }
            base = offset
            cipherSize = size
            plainSize = plain
            chunkCount = max(1, Int((plain + Int64(BlobCipher.chunkSize) - 1) / Int64(BlobCipher.chunkSize)))
            try handle.seek(toOffset: UInt64(offset))
            let salt = try handle.read(upToCount: BlobCipher.saltSize) ?? Data()
            guard salt.count == BlobCipher.saltSize else {
                try? handle.close()
                throw CryptoError.malformedBlob
            }
            self.key = BlobCipher.subkey(key, salt: salt)
        }

        deinit { try? handle.close() }

        /// Decrypted contents of one chunk. The most recent chunk is cached.
        func chunk(_ index: Int) throws -> Data {
            lock.lock()
            defer { lock.unlock() }
            if index == cachedIndex { return cachedChunk }
            guard index >= 0, index < chunkCount else { throw CryptoError.malformedBlob }
            let offset = Int64(BlobCipher.saltSize) + Int64(index) * Int64(BlobCipher.sealedChunkSize)
            let length = Int(min(Int64(BlobCipher.sealedChunkSize), cipherSize - offset))
            try handle.seek(toOffset: UInt64(base + offset))
            let sealed = try handle.read(upToCount: length) ?? Data()
            guard sealed.count == length else { throw CryptoError.malformedBlob }
            let plain = try BlobCipher.open(
                sealed, key: key, index: UInt64(index), isFinal: index == chunkCount - 1
            )
            cachedIndex = index
            cachedChunk = plain
            return plain
        }

        /// Decrypted bytes in `offset ..< offset + length`, clamped to the end of the blob.
        public func read(offset: Int64, length: Int) throws -> Data {
            guard offset >= 0, length > 0, offset < plainSize else { return Data() }
            let end = min(plainSize, offset + Int64(length))
            var result = Data(capacity: Int(end - offset))
            var position = offset
            while position < end {
                let index = Int(position / Int64(BlobCipher.chunkSize))
                let chunk = try chunk(index)
                let inChunk = Int(position - Int64(index) * Int64(BlobCipher.chunkSize))
                let take = min(chunk.count - inChunk, Int(end - position))
                guard take > 0 else { throw CryptoError.malformedBlob }
                let start = chunk.startIndex + inChunk
                result.append(chunk[start..<(start + take)])
                position += Int64(take)
            }
            return result
        }

        public func readAll() throws -> Data {
            try read(offset: 0, length: Int(plainSize))
        }
    }
}

import CArgon2
import CryptoKit
import Foundation

public enum CryptoError: Error, Equatable {
    case keyDerivationFailed(Int32)
    case malformedBlob
    case authenticationFailed
    case randomGenerationFailed
}

/// Argon2id cost parameters. Changing them changes every derived key, so they are versioned.
public struct KDFParameters: Equatable, Sendable {
    public var memoryKiB: UInt32
    public var iterations: UInt32
    public var parallelism: UInt32

    public init(memoryKiB: UInt32, iterations: UInt32, parallelism: UInt32) {
        self.memoryKiB = memoryKiB
        self.iterations = iterations
        self.parallelism = parallelism
    }

    /// 128 MiB, 4 passes, 4 lanes: twice the memory and more passes than the RFC 9106 low-memory
    /// recommendation, while still fitting in memory on every device that runs iOS 15.
    public static let v1 = KDFParameters(memoryKiB: 128 * 1024, iterations: 4, parallelism: 4)
}

public enum KeyDerivation {
    static let version = "hidemine/v1"

    /// Derives the 256-bit vault master key from a combination.
    ///
    /// The combination alone has limited entropy, so two things stand between an attacker and a
    /// brute-force search: the memory-hard Argon2id function, and a random 256-bit installation
    /// secret (kept in the Keychain) that is mixed in as the Argon2 secret value. Without that
    /// secret the stored data cannot be attacked at all, whatever the combination is.
    public static func masterKey(
        combination: Combination,
        installSecret: Data,
        parameters: KDFParameters = .v1
    ) throws -> SymmetricKey {
        var output = try argon2id(
            password: [UInt8](combination.keyMaterial),
            salt: [UInt8](SHA256.hash(data: Data((version + "/salt").utf8) + installSecret).prefix(16)),
            secret: [UInt8](installSecret),
            associatedData: [UInt8]((version + "/master").utf8),
            parameters: parameters,
            outputLength: 32
        )
        defer { output.resetBytes(in: 0..<output.count) }
        return SymmetricKey(data: output)
    }

    /// Raw Argon2id, exposed so the vendored implementation can be checked against published test vectors.
    static func argon2id(
        password: [UInt8], salt: [UInt8], secret: [UInt8], associatedData: [UInt8],
        parameters: KDFParameters, outputLength: Int
    ) throws -> [UInt8] {
        var password = password, salt = salt, secret = secret, associated = associatedData
        var output = [UInt8](repeating: 0, count: outputLength)
        defer {
            password.resetBytes(in: 0..<password.count)
            secret.resetBytes(in: 0..<secret.count)
        }
        let status: Int32 = output.withUnsafeMutableBufferPointer { out in
            password.withUnsafeMutableBufferPointer { pwd in
                salt.withUnsafeMutableBufferPointer { saltBuffer in
                    secret.withUnsafeMutableBufferPointer { secretBuffer in
                        associated.withUnsafeMutableBufferPointer { ad in
                            var context = argon2_context(
                                out: out.baseAddress, outlen: UInt32(out.count),
                                pwd: pwd.baseAddress, pwdlen: UInt32(pwd.count),
                                salt: saltBuffer.baseAddress, saltlen: UInt32(saltBuffer.count),
                                secret: secretBuffer.baseAddress, secretlen: UInt32(secretBuffer.count),
                                ad: ad.baseAddress, adlen: UInt32(ad.count),
                                t_cost: parameters.iterations, m_cost: parameters.memoryKiB,
                                lanes: parameters.parallelism, threads: parameters.parallelism,
                                version: UInt32(ARGON2_VERSION_13.rawValue),
                                allocate_cbk: nil, free_cbk: nil, flags: 0
                            )
                            return argon2id_ctx(&context)
                        }
                    }
                }
            }
        }
        guard status == ARGON2_OK.rawValue else { throw CryptoError.keyDerivationFailed(status) }
        return output
    }
}

/// Keys derived from a vault master key.
struct VaultKeys {
    /// Name of the blob holding the encrypted vault index. Only derivable with the combination.
    let locator: String
    /// Key that encrypts the vault index.
    let indexKey: SymmetricKey

    init(locator: String, indexKey: SymmetricKey) {
        self.locator = locator
        self.indexKey = indexKey
    }

    init(master: SymmetricKey) {
        let locatorKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: master,
            info: Data((KeyDerivation.version + "/locator").utf8),
            outputByteCount: BlobID.byteCount
        )
        locator = locatorKey.withUnsafeBytes { BlobID.string(from: Data($0)) }
        indexKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: master,
            info: Data((KeyDerivation.version + "/index").utf8),
            outputByteCount: 32
        )
    }
}

/// Blob names are 128-bit values rendered as hex. Index blobs and content blobs are named the same way,
/// so nothing on disk tells them apart.
public enum BlobID {
    static let byteCount = 16

    static func string(from data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    public static func random() -> String {
        string(from: SecureRandom.data(count: byteCount))
    }
}

public enum SecureRandom {
    public static func data(count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        precondition(status == errSecSuccess, "System random number generator failed")
        return Data(bytes)
    }
}

private extension Array where Element == UInt8 {
    /// Overwrites the bytes with zeros so key material does not linger in freed memory.
    mutating func resetBytes(in range: Range<Int>) {
        for index in range { self[index] = 0 }
    }
}

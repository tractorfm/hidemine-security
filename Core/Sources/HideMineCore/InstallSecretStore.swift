import Foundation
import Security

public enum SecretStoreError: Error, Equatable {
    case keychain(OSStatus)
}

/// Keeps the random 256-bit installation secret in the Keychain.
///
/// The secret is what makes stored vaults impossible to attack offline: every vault key is derived
/// from the combination *and* this value. It is stored as a synchronizable item so that iCloud
/// Keychain (end-to-end encrypted) carries it to the user's other devices together with iCloud vaults,
/// and it travels with encrypted device backups.
///
/// Each secret gets its own Keychain item instead of sharing one slot. If two devices create a secret
/// before iCloud Keychain has synchronised, both survive and vaults made with either stay reachable;
/// a shared slot would let one silently overwrite the other and orphan its vaults.
public struct KeychainSecretStore {
    public let service: String

    public init(service: String) {
        self.service = service
    }

    /// All known secrets, oldest first.
    public func load() throws -> [Data] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
            kSecReturnData as String: true,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let items = result as? [[String: Any]] else {
            throw SecretStoreError.keychain(status)
        }
        return items
            .compactMap { item -> (String, Data)? in
                guard let account = item[kSecAttrAccount as String] as? String,
                      let data = item[kSecValueData as String] as? Data, data.count == 32 else { return nil }
                return (account, data)
            }
            .sorted { $0.0 < $1.0 }
            .map(\.1)
    }

    /// Returns the existing secrets, creating the first one when none exist.
    public func loadOrCreate() throws -> [Data] {
        let existing = try load()
        if !existing.isEmpty { return existing }

        let secret = SecureRandom.data(count: 32)
        // The account sorts by creation time, so every device agrees on which secret is the oldest.
        let account = String(format: "%012d-%@", Int(Date().timeIntervalSince1970), BlobID.random())
        var attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrLabel as String: "HideMine",
            kSecValueData as String: secret,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock,
            kSecAttrSynchronizable as String: true,
        ]
        var status = SecItemAdd(attributes as CFDictionary, nil)
        if status != errSecSuccess {
            // Synchronizable items can be refused (e.g. restricted Keychain); keep the secret on this device.
            attributes[kSecAttrSynchronizable as String] = false
            status = SecItemAdd(attributes as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw SecretStoreError.keychain(status) }
        return [secret]
    }

    /// Deletes every secret, on this device and (through iCloud Keychain) everywhere else.
    /// Without it no vault can ever be decrypted again.
    public func destroy() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SecretStoreError.keychain(status)
        }
    }
}

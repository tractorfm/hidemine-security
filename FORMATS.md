# HideMine Cryptographic & Storage Formats (`hidemine/v1`)

This document specifies the exact cryptographic primitives, key hierarchy, and on-disk binary formats implemented identically in Swift ([`Core/Sources/HideMineCore/`](Core/Sources/HideMineCore/)) and Kotlin ([`Android/core/src/main/kotlin/fm/tractor/hidemine/core/`](Android/core/src/main/kotlin/fm/tractor/hidemine/core/)).

Cross-platform byte-for-byte test fixtures live in [`Core/Tests/Fixtures/ios/`](Core/Tests/Fixtures/ios/) and [`Core/Tests/Fixtures/android/`](Core/Tests/Fixtures/android/) and are verified by both test suites on every run.

---

## 1. Pattern Encoding (`Combination`)

A hideout pattern is drawn or tapped on a **5 × 5 grid of dots** (indices `0..24`, row-major). A valid pattern connects at least 3 distinct dots with at least one direction change; segments may cross without overlapping.

`combination.keyMaterial` encodes the ordered dot indices as raw bytes (`1 byte` per dot).

---

## 2. Master Key Derivation (`KeyDerivation`)

Version string: `version = "hidemine/v1"`.

Each installation generates a random 256-bit `installSecret` (stored in the iOS Keychain — synced end-to-end encrypted via iCloud Keychain when iCloud is enabled — or protected by the Android Keystore and sealed with a user-held 12-word recovery phrase when Google Drive sync is enabled).

```text
salt = SHA256("hidemine/v1/salt" || installSecret)[0..<16]

masterKey (32 bytes) = Argon2id(
    password       = combination.keyMaterial,
    salt           = salt,
    secret         = installSecret,
    associatedData = "hidemine/v1/master",
    memoryKiB      = 131072,   // 128 MiB
    iterations     = 4,
    parallelism    = 4,
    version        = 0x13      // Argon2 v1.3 (RFC 9106)
)
```

From `masterKey`, two independent 256-bit / 128-bit values are derived via **HKDF-SHA256**:

```text
locator  (16 bytes, lowercase hex) = HKDF-SHA256(ikm = masterKey, info = "hidemine/v1/locator", L = 16)
indexKey (32 bytes)                = HKDF-SHA256(ikm = masterKey, info = "hidemine/v1/index",   L = 32)
```

- `locator` is the filename of the hideout's encrypted index blob. Because content blobs and index blobs share the exact same 32-character random-looking hex naming scheme (`BlobID`) in a flat directory, there is **no master list of hideouts** and no "wrong pattern" screen.
- Any valid pattern that does not match an existing `locator` opens an empty hideout without writing anything to storage until the user adds an item.

---

## 3. Headerless Chunked Blob Cipher (`BlobCipher`)

Every index, imported file, thumbnail, and note is encrypted as a headerless blob with its own 256-bit key:

- **Layout:** `salt (16 bytes) || chunk_0 || chunk_1 || ... || chunk_{n-1}`
- **Chunk plaintext size:** up to `1 MiB` (`1,048,576` bytes).
- **One-time subkey per write:**
  ```text
  subkey (32 bytes) = HKDF-SHA256(ikm = blobKey, salt = salt, info = "hidemine/v1/blob", L = 32)
  ```
- **Per-chunk 12-byte AES-256-GCM nonce:**
  ```text
  bytes[0..2]  = 0x00, 0x00, 0x00
  bytes[3]     = isFinal ? 0x01 : 0x00
  bytes[4..11] = uint64_be(chunkIndex)
  ```
- **Sealed chunk:** `AES-256-GCM ciphertext || 16-byte authentication tag`.
- **Properties:** No magic header or version bytes on disk (indistinguishable from random data); chunks cannot be reordered, dropped, or truncated without failing GCM authentication; supports constant-memory streaming encryption/decryption and random-access media playback in memory.

---

## 4. Vault Index (`VaultIndex`)

Each hideout's folder tree, filenames, timestamps, media metadata, and per-file random 256-bit keys are serialized as a **binary property list** (encoded via `PropertyListEncoder` on Apple platforms and `dd-plist` on Kotlin/JVM) and encrypted with `BlobCipher` under `indexKey` at filename `locator`.

---

## 5. Share Extension Drop Box (`SealedInbox`)

Files shared into HideMine from other apps are encrypted immediately using an **X25519** public key (`public.key`) published by the main app; the corresponding private key lives only in the main app's Keychain/Keystore.

- Each shared item is encrypted with an ephemeral X25519 key agreement + `BlobCipher` (AES-256-GCM), so the Share Extension can write to the inbox without being able to read any existing hideout or previously queued items.
- Unassigned items expire automatically after `24 hours`.

---

## 6. Cross-Platform Encrypted Transfers (`.hidemine`, `Transfer`)

Device-to-device hideout transfers bind the archive to both a one-time receiving device key pair and the hideout's pattern (without exporting the sender's `installSecret`):

- **Invitation code (QR / text):** `hidemine-transfer:1:<base64url(receiverPublicKey)>`
- **Clear header:** `HMTRANSFER` (10 bytes) || `version` (`0x01`, 1 byte) || `senderPublicKey` (32 bytes, ephemeral X25519) || `receiverPublicKey` (32 bytes, X25519) || `salt` (16 bytes).
- **Archive key:** Derived from both the X25519 shared secret and an Argon2id key derived from the hideout pattern.
- **Payload:** A single `BlobCipher`-encrypted stream containing file payloads, thumbnails, a JSON manifest (`Manifest`), and the manifest's 8-byte length trailer.

---

## 7. Android Google Drive Recovery Phrase (`RecoveryPhrase` & `DriveKeyFile`)

On Android, optional Google Drive sync stores encrypted blobs in the user's private Google Drive app data folder. Because Android has no iCloud Keychain equivalent, the `installSecret` is sealed in a file named `key` using a user-held **12-word BIP-39 English recovery phrase** (16 bytes of entropy + 4-bit SHA-256 checksum):

```text
recoveryKey (32 bytes) = HKDF-SHA256(ikm = entropy_16_bytes, info = "hidemine/v1/recovery", L = 32)
```

The `key` file is encrypted with `BlobCipher` under `recoveryKey`. Neither Google nor Holy Traction OÜ can decrypt it without the 12 words.

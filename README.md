# HideMine — Security Architecture & Threat Model

**[Website](https://hidemine.app)** · **[App Store (iPhone & iPad)](https://apps.apple.com/app/id6841241818)** · **[Security Page](https://hidemine.app/security/)** · **[Privacy Policy](https://hidemine.app/privacy/)** · **[Privacy Guides](https://hidemine.app/articles/)**

[HideMine](https://hidemine.app) is an encrypted vault app for iPhone and iPad (with Android coming soon) designed around **zero-knowledge local encryption** and **plausible deniability**. It stores photos, videos, PDFs, scanned documents, audio recordings, and formatted Markdown notes inside pattern-locked encrypted hideouts — with **no user account** and **no developer content servers**.

This repository documents HideMine's cryptographic design, storage format, Keychain usage, and honest threat model.

---

## 1. Key Derivation (Argon2id + Device Secret)

Each hideout is opened by drawing or tapping a pattern on a **5 × 5 grid of dots** (at least 3 dots with a direction change; lines may cross, not overlap).

- **KDF algorithm:** **Argon2id** (RFC 9106) with `v1` parameters:
  - Memory: **128 MiB** (`memoryKiB = 131072`)
  - Iterations: **4** (`t_cost = 4`)
  - Parallelism: **4 lanes** (`parallelism = 4`)
- **Device secret:** Key derivation mixes your pattern with a random per-install secret stored in the **iOS Keychain** (synced end-to-end encrypted via **iCloud Keychain** when iCloud is enabled). On Android, this secret is protected by the **Android Keystore** and, if you opt into Google Drive sync, sealed with a 12-word recovery phrase that only you hold.
- **Why this matters:** Raw encrypted files copied from storage or iCloud cannot be brute-forced offline against patterns without first obtaining the Keychain secret.
- **No stored patterns:** Regular hideout patterns are never written to disk or Keychain. The sole exception is an optional **pressure (decoy) hideout**, whose pattern is stored in Keychain (`kSecAttrAccessibleWhenUnlocked`, or `ThisDeviceOnly` for device-only hideouts) so the app can trigger decoy-specific options such as Face ID unlock or a 30-minute lockout of other hideouts.

---

## 2. Key Hierarchy & Per-File Encryption

From the Argon2id master output, HideMine uses **HKDF-SHA256** to derive separate keys for:

- **Hideout locator:** Identifies which encrypted index belongs to the pattern.
- **Hideout encryption keys:** Protect the hideout's index, folder tree, filenames, thumbnails, and file keys.

Every imported file, thumbnail, and note receives its own **random 256-bit key** and a **fresh random salt per write** (used with HKDF-SHA256 to derive a one-time subkey so nonces and keys are never reused).

- **Cipher:** **AES-256-GCM** in **1 MiB (`1,048,576`-byte) authenticated chunks**, each carrying a 16-byte GCM authentication tag.
- **Tamper detection & in-memory playback:** Every chunk is verified on read. Photos, PDFs, and videos stream and decrypt on the fly in memory without writing unencrypted plaintext copies to storage.

---

## 3. Plausible Deniability & Obfuscated Storage

- **No master index and no "wrong pattern" screen:** HideMine stores no list of existing hideouts. Any valid pattern that has never been used derives a fresh locator and opens an empty hideout. Nothing is written to storage for an empty hideout until you add a file.
- **Randomly named blocks:** Files, thumbnails, and indexes are stored as flat blocks with random identifiers. Inspecting the storage directory does not reveal how many hideouts exist or which block belongs to which hideout.
- **Playable game disguise (HideMine Pro):** With **Open as a Game** enabled, the app launches as a real, playable game of Snake rather than a lock screen; flipping the device face down and back reveals the 5 × 5 pattern grid. Alternate **Snake** and **Dots** app icons are also available.

---

## 4. Storage, Sync & Encrypted Transfers

- **Local-only or personal iCloud:** Each hideout can be kept strictly on-device (100% offline) or stored in your personal iCloud storage, and moved between the two anytime in Settings. Only encrypted blocks are uploaded to iCloud; the device secret syncs end-to-end encrypted via iCloud Keychain.
- **Share Extension:** Items shared from Photos, Files, or other apps via the iOS Share sheet are sealed immediately with AES-256-GCM (protected by `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` keys) and held temporarily until you assign them to a hideout; unfinished items are cleared automatically.
- **Encrypted device-to-device transfers (HideMine Pro):** Sending a hideout creates an encrypted transfer file bound to a one-time QR code scanned on the receiving device. The file opens only on that receiving device and only with the hideout's pattern (works across iPhone, iPad, and Android).

---

## 5. Honest Threat Model & Limitations

We prefer documenting limits upfront rather than overpromising:

- **No password recovery:** Because patterns are never stored on our servers or your device, nobody — including us or Apple — can recover a hideout if you forget its pattern.
- **Storage footprint is visible:** Plausible deniability protects against someone looking at your phone in person, not against a forensic audit. iOS **Settings › General › iPhone Storage** still reports the app's total encrypted storage size.
- **Short patterns are weaker:** Argon2id slows guessing down, but a simple 3-dot pattern can still be guessed by someone holding your unlocked phone with time to try.
- **Device-only hideouts are deleted with the app:** Uninstalling HideMine permanently deletes hideouts not stored in iCloud (or Google Drive on Android).
- **Analytics disclosure:** HideMine shows no ads and never sends vault contents anywhere. The app includes Google Analytics for Firebase and AppsFlyer to measure installs and app opens (asking once on iOS before accessing the advertising identifier). Full details are in the [Privacy Policy](https://hidemine.app/privacy/).

---

## Further Reading

- [HideMine Security Architecture](https://hidemine.app/security/)
- [Best Photo Vault Apps for iPhone: Keepsafe vs HideMine](https://hidemine.app/articles/photo-vault-apps-compared/)
- [Offline Photo Vault for iPhone: No Account, No Subscription](https://hidemine.app/articles/offline-no-account-photo-vault-iphone/)
- [Decoy Photo Vault on iPhone: Plausible Deniability Guide](https://hidemine.app/articles/decoy-photo-vault-plausible-deniability-iphone/)
- [Vault App Icons on iPhone: Hide or Disguise a Photo Vault](https://hidemine.app/articles/vault-app-icons-iphone/)

Questions or security reports: `hey@hidemine.app`

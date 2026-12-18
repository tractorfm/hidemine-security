# HideMine — Open-Source Encryption Core & Security Architecture

**[Website](https://hidemine.app)** · **[App Store (iPhone & iPad)](https://apps.apple.com/app/id6841241818)** · **[Google Play (Android)](https://play.google.com/store/apps/details?id=fm.tractor.hidemine)** · **[Security Page](https://hidemine.app/security/)** · **[Privacy Policy](https://hidemine.app/privacy/)**

[HideMine](https://hidemine.app) is an encrypted vault app for **iPhone, iPad, and Android** built by **Holy Traction OÜ** (Estonia) around **zero-knowledge local encryption** and **plausible deniability**. It stores photos, videos, PDFs, scanned documents, audio recordings, and Markdown notes inside pattern-locked encrypted hideouts — with **no user account** and **no developer content servers**.

This repository publishes **HideMine's complete encryption and storage core** in both **Swift** (iOS/iPadOS) and **Kotlin** (Android), together with cross-platform binary test fixtures so anyone can inspect, audit, and independently verify the exact cryptography shipped in the apps.

---

## What Is Open Source in This Repository

| Directory | Contents | Dependencies |
|---|---|---|
| [`Core/`](Core/) | Swift Package (`HideMineCore`) + unmodified RFC 9106 reference [`CArgon2`](Core/Sources/CArgon2/) (`P-H-C/phc-winner-argon2`, tag `20190702`) + 186 XCTest unit & fixture tests | Apple CryptoKit + `CArgon2` only. **Zero networking or third-party SDKs.** |
| [`Android/core/`](Android/core/) | Pure JVM Kotlin port (`fm.tractor.hidemine.core`) of the entire encryption, vault index, transfer, sealed inbox, and BIP-39 Drive recovery core + full JUnit test suite | BouncyCastle + `dd-plist` only. **Zero Android SDK or analytics dependencies.** |
| [`Core/Tests/Fixtures/`](Core/Tests/Fixtures/) | Shared binary fixtures produced by both iOS (`ios/`) and Android (`android/`) verifying byte-for-byte cross-platform cryptographic compatibility | — |
| [`FORMATS.md`](FORMATS.md) | Full specification of the `hidemine/v1` KDF, HKDF domain separation, headerless chunked AES-256-GCM blobs, `.hidemine` transfers, and BIP-39 Drive key sealing | — |

The proprietary app UI, platform wrappers, and paywall remain closed source; every cryptographic operation, key derivation, blob cipher, vault index codec, and encrypted transfer format lives inside `HideMineCore` and is published here under the [Apache 2.0 License](LICENSE).

---

## Verify & Run Tests Yourself

### Swift (macOS / Xcode)

```bash
cd Core
swift test
```

This compiles `CArgon2` and `HideMineCore` from source and runs **186 tests**, including RFC 9106 Argon2id vectors, `BlobCipher` tamper/truncation/reordering checks, `Vault` merge & concurrency suites, and cross-platform verification against both `Core/Tests/Fixtures/ios/` and `Core/Tests/Fixtures/android/`.

### Kotlin / JVM (JDK 17+)

```bash
cd Android
./gradlew :core:test
```

Runs the full Kotlin core test suite on a standard JVM (no Android SDK required) and cross-verifies against the exact same Swift-generated fixtures in `Core/Tests/Fixtures/ios/`.

---

## Cryptographic Summary

See [`FORMATS.md`](FORMATS.md) for exact byte layouts and domain strings.

1. **Key Derivation (`KeyDerivation.swift` / `KeyDerivation.kt`):**
   - **Argon2id** (RFC 9106, v1.3) with `v1` cost parameters: **128 MiB memory** (`memoryKiB = 131072`), **4 iterations** (`t_cost = 4`), **4 parallel lanes** (`parallelism = 4`).
   - Mixes the 5 × 5 dot-grid pattern with a random 256-bit per-install secret kept in the **iOS Keychain** (synced end-to-end encrypted via iCloud Keychain when iCloud is enabled) or **Android Keystore** (sealed with a user-held 12-word BIP-39 recovery phrase if Google Drive sync is enabled).
   - Sensitive password, secret, and output buffers are zeroed immediately after derivation.
2. **Per-File Chunked Authenticated Encryption (`BlobCipher.swift` / `BlobCipher.kt`):**
   - **AES-256-GCM** in **1 MiB (`1,048,576`-byte) chunks**, each authenticated with a 16-byte GCM tag.
   - Every item gets its own random 256-bit key and a fresh 16-byte random salt per write (`HKDF-SHA256` one-time subkey).
   - Nonces encode the chunk index and a `final` bit to prevent chunk reordering, dropping, or truncation.
   - Blobs carry **no header or magic bytes** on disk — they are indistinguishable from random data.
3. **Plausible Deniability (`Vault.swift` / `Vault.kt`):**
   - `HKDF-SHA256` derives both the 128-bit hex `locator` filename and `indexKey` from the Argon2id master key.
   - No master list of hideouts exists and there is no "wrong pattern" screen: any valid unused pattern opens an empty hideout without writing anything to storage until a file is added.
   - Optional **pressure (decoy) hideout** and playable **Snake** game disguise (Pro).
4. **Encrypted Transfers & Share Inbox (`Transfer.swift`, `SealedInbox.swift`):**
   - Cross-platform `.hidemine` transfers combine ephemeral **X25519** key agreement (bound to a one-time QR invitation on the receiving device) with the hideout's Argon2id pattern key — the sender's device secret never leaves the device.
   - Items sent via the Share menu are immediately sealed to the main app's X25519 public key and auto-expire after 24 hours if unassigned.

---

## Network & Telemetry Boundary (Straight Disclosure)

We draw a hard architectural boundary between **your vault** and **basic app attribution**:

- **Zero-knowledge, offline-first vault layer:** `HideMineCore` contains **zero networking code** and **zero analytics or advertising SDKs**. Creating, opening, browsing, editing, encrypting, or using decoy hideouts works **100% offline in Airplane Mode**.
- **What is NEVER collected or transmitted:** Zero hideout contents, filenames, folder trees, item counts, hideout counts, unlock patterns, unlock/decoy events, or user accounts ever leave your device (except encrypted blobs synced directly to your own iCloud or Google Drive if you opt in).
- **What online services exist in the app shell (outside `HideMineCore`):** HideMine displays **no ads** and has **personalized advertising disabled**. The app shell includes Google Analytics for Firebase and AppsFlyer strictly to measure coarse, pseudonymous installs and subscription purchases. On iOS, App Tracking Transparency (ATT) is requested once; if you decline, the advertising identifier (IDFA) is never accessed. Full details are in the [Privacy Policy](https://hidemine.app/privacy/).

---

## Honest Threat Model & Limitations

We prefer documenting limits upfront rather than overpromising:

- **No password recovery:** Because patterns are never stored on our servers or your device, nobody — including us, Apple, or Google — can recover a hideout if you forget its pattern.
- **Storage footprint is visible:** Plausible deniability protects against casual or coerced in-person inspection, not against a forensic audit. System storage settings still show HideMine's total encrypted storage size.
- **Short patterns are weaker:** Argon2id slows guessing down, but a short 3-dot pattern can still be guessed by someone holding your unlocked phone with time to try.
- **Device-only hideouts are deleted with the app:** Uninstalling HideMine permanently deletes hideouts that are not synced to your personal iCloud or Google Drive.

---

## Security Contact

Security reports, audits, or questions: `hey@hidemine.app`
Built by **Holy Traction OÜ** (Estonia).

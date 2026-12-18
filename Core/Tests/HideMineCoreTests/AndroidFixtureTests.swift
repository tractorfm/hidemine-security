import Foundation
import XCTest

/// The Android half of the fixtures that prove the iOS and Android apps agree (docs/android.md,
/// section 4, step 3), read by this core.
///
/// `Core/Tests/Fixtures/android/` is written by the Kotlin core
/// (Android/core/src/test/kotlin/fm/tractor/hidemine/core/AndroidFixtureTests.kt), with its own
/// vault, blob cipher, transfer export and drop box, and its `fixtures.json` is in the schema of
/// the iOS set. These tests are the iOS set's (`FixtureChecks`, in FixtureTests.swift): every
/// file is opened with this code and every recorded value compared, the hideout opened as the app
/// opens it and the transfer file received into a vault of this core.
///
/// Nothing is written here. The Android fixtures are written anew with:
/// `cd Android && HM_WRITE_FIXTURES=1 ./gradlew :core:test --tests '*AndroidFixtureTests' --rerun`
final class AndroidFixtureTests: XCTestCase {
    static let directory = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("Fixtures/android", isDirectory: true)

    static let regenerate = "cd Android && HM_WRITE_FIXTURES=1 ./gradlew :core:test --tests '*AndroidFixtureTests' --rerun"

    private func checks() throws -> FixtureChecks {
        try FixtureChecks(directory: Self.directory, regenerate: Self.regenerate)
    }

    func testEveryFileIsListed() throws { try checks().everyFileIsListed() }
    func testArgon2id() throws { try checks().argon2id() }
    func testKeyDerivation() throws { try checks().keyDerivation() }
    func testBlobs() throws { try checks().blobs() }
    func testStore() throws { try checks().store() }
    func testTransfer() throws { try checks().transfer() }
    func testStrength() throws { try checks().strength() }
    func testMarkdown() throws { try checks().markdown() }
    func testSealedInbox() throws { try checks().sealedInbox() }
}

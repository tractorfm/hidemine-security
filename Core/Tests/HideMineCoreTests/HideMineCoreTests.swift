import CryptoKit
import XCTest
@testable import HideMineCore

private func P(_ indices: Int...) -> Combination {
    guard let pattern = Combination(indices: indices) else {
        XCTFail("Invalid test pattern \(indices)")
        return Combination()
    }
    return pattern
}

final class CombinationTests: XCTestCase {
    func testNeedsThreePointsAndATurn() {
        XCTAssertFalse(P(0, 1).isComplete)
        // Three dots on one straight line have no change of direction.
        XCTAssertFalse(P(0, 1, 2).isComplete)
        XCTAssertFalse(P(0, 6, 12, 24).isComplete)
        XCTAssertTrue(P(0, 1, 6).isComplete)
        XCTAssertEqual(P(0, 1, 6).directionChanges, 1)
    }

    func testRejectsRepeatingLastPoint() {
        var pattern = P(0, 1)
        XCTAssertEqual(pattern.append(GridPoint(x: 1, y: 0)), .repeatsLastPoint)
        XCTAssertEqual(pattern.count, 2)
    }

    func testRejectsDoublingBack() {
        var pattern = P(0, 2)
        XCTAssertEqual(pattern.append(GridPoint(x: 1, y: 0)), .overlapsExistingSegment)
        XCTAssertEqual(pattern.append(GridPoint(x: 0, y: 0)), .overlapsExistingSegment)
    }

    func testRejectsPartialOverlapOfEarlierSegment() {
        // 0 -> 2 along the top row, away, then back along part of the top row.
        var pattern = P(0, 2, 7, 6, 1)
        XCTAssertEqual(pattern.append(GridPoint(x: 3, y: 0)), .overlapsExistingSegment)
        // Coming back to the end of the old segment from outside only touches it at one point.
        pattern = P(0, 2, 7, 8, 3)
        XCTAssertNil(pattern.validateAppend(GridPoint(x: 2, y: 0)))
        XCTAssertEqual(pattern.validateAppend(GridPoint(x: 1, y: 0)), .overlapsExistingSegment)
    }

    func testTouchingAtASinglePointIsAllowed() {
        // Collinear continuation in a later segment that only shares an endpoint.
        var pattern = P(0, 1, 6, 7, 2)
        XCTAssertNil(pattern.validateAppend(GridPoint(x: 3, y: 0)))
        XCTAssertNil(pattern.validateAppend(GridPoint(x: 1, y: 0)))
        XCTAssertEqual(pattern.validateAppend(GridPoint(x: 0, y: 0)), .overlapsExistingSegment)
        XCTAssertNil(pattern.append(GridPoint(x: 4, y: 0)))
    }

    func testCrossingAndRevisitingAreAllowed() {
        // An X: the diagonals cross at the centre.
        let cross = P(0, 24, 20, 4)
        XCTAssertTrue(cross.isComplete)
        XCTAssertEqual(cross.selfIntersections, 1)
        // A closed triangle returns to its first dot.
        XCTAssertTrue(P(0, 4, 24, 0).isComplete)
    }

    func testSkippingDotsMakesADifferentCombination() {
        XCTAssertNotEqual(P(0, 2, 12).keyMaterial, P(0, 1, 2, 12).keyMaterial)
    }

    func testOutOfBounds() {
        var pattern = Combination()
        XCTAssertEqual(pattern.append(GridPoint(x: 5, y: 0)), .outOfBounds)
        XCTAssertNil(GridPoint(index: 25))
    }

    func testStrengthOrdering() {
        XCTAssertEqual(CombinationStrength(combination: P(0, 1)).level, .tooShort)
        let simple = CombinationStrength(combination: P(0, 1, 2, 7, 12))
        let complex = CombinationStrength(combination: P(7, 20, 3, 14, 11, 23, 9, 16))
        XCTAssertEqual(simple.level, .weak)
        XCTAssertEqual(complex.level, .strong)
        XCTAssertGreaterThan(complex.bits, simple.bits)
        XCTAssertTrue(simple.hints.contains(.skipDots))
        XCTAssertTrue(simple.hints.contains(.avoidCornerStart))
        XCTAssertTrue(complex.hints.isEmpty)
    }
}

final class CryptoTests: XCTestCase {
    func testArgon2idMatchesRFC9106Vector() throws {
        let tag = try KeyDerivation.argon2id(
            password: [UInt8](repeating: 1, count: 32), salt: [UInt8](repeating: 2, count: 16),
            secret: [UInt8](repeating: 3, count: 8), associatedData: [UInt8](repeating: 4, count: 12),
            parameters: KDFParameters(memoryKiB: 32, iterations: 3, parallelism: 4), outputLength: 32
        )
        let hex = tag.map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(hex, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
    }

    func testMasterKeyDependsOnPatternAndSecret() throws {
        let fast = KDFParameters(memoryKiB: 256, iterations: 1, parallelism: 1)
        let secretA = Data(repeating: 7, count: 32)
        let secretB = Data(repeating: 8, count: 32)
        let a = try KeyDerivation.masterKey(combination: P(0, 1, 6), installSecret: secretA, parameters: fast)
        let again = try KeyDerivation.masterKey(combination: P(0, 1, 6), installSecret: secretA, parameters: fast)
        let otherPattern = try KeyDerivation.masterKey(combination: P(0, 1, 7), installSecret: secretA, parameters: fast)
        let otherSecret = try KeyDerivation.masterKey(combination: P(0, 1, 6), installSecret: secretB, parameters: fast)
        XCTAssertEqual(a, again)
        XCTAssertNotEqual(a, otherPattern)
        XCTAssertNotEqual(a, otherSecret)
    }

    func testProductionKDFCost() throws {
        let start = Date()
        _ = try KeyDerivation.masterKey(combination: P(0, 1, 6), installSecret: Data(repeating: 7, count: 32))
        let elapsed = Date().timeIntervalSince(start)
        print("Argon2id v1 parameters: \(Int(elapsed * 1000)) ms")
        XCTAssertLessThan(elapsed, 5)
    }

    func testRoundTripAtChunkBoundaries() throws {
        let key = BlobCipher.randomKey()
        let chunk = BlobCipher.chunkSize
        for size in [0, 1, 15, chunk - 1, chunk, chunk + 1, 2 * chunk, 2 * chunk + 123] {
            let plain = SecureRandom.data(count: size)
            let sealed = try BlobCipher.encrypt(plain, key: key)
            XCTAssertEqual(BlobCipher.plainSize(forCipherSize: Int64(sealed.count)), Int64(size))
            XCTAssertEqual(try BlobCipher.decrypt(sealed, key: key), plain, "size \(size)")
        }
    }

    func testEncryptionIsRandomised() throws {
        let key = BlobCipher.randomKey()
        let plain = Data("same".utf8)
        XCTAssertNotEqual(try BlobCipher.encrypt(plain, key: key), try BlobCipher.encrypt(plain, key: key))
    }

    func testTamperingAndWrongKeyAreDetected() throws {
        let key = BlobCipher.randomKey()
        let chunk = BlobCipher.chunkSize
        let sealed = try BlobCipher.encrypt(SecureRandom.data(count: 2 * chunk + 10), key: key)

        var flipped = sealed
        flipped[40] ^= 1
        XCTAssertThrowsError(try BlobCipher.decrypt(flipped, key: key))
        XCTAssertThrowsError(try BlobCipher.decrypt(sealed, key: BlobCipher.randomKey()))

        // Dropping the last chunk leaves a well-formed stream whose new last chunk lacks the final flag.
        let truncated = sealed.prefix(16 + 2 * (chunk + 16))
        XCTAssertThrowsError(try BlobCipher.decrypt(Data(truncated), key: key))

        // Swapping two full chunks breaks their position binding.
        var swapped = Data(sealed.prefix(16))
        swapped.append(sealed[(16 + chunk + 16)..<(16 + 2 * (chunk + 16))])
        swapped.append(sealed[16..<(16 + chunk + 16)])
        swapped.append(sealed[(16 + 2 * (chunk + 16))...])
        XCTAssertThrowsError(try BlobCipher.decrypt(swapped, key: key))

        XCTAssertThrowsError(try BlobCipher.decrypt(Data(count: 20), key: key))
    }

    func testStreamingMatchesInMemoryAndSupportsRandomAccess() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let chunk = BlobCipher.chunkSize
        for size in [0, 5, chunk, 3 * chunk + 777] {
            let plain = SecureRandom.data(count: size)
            let source = directory.appendingPathComponent("plain-\(size)")
            let sealedURL = directory.appendingPathComponent("sealed-\(size)")
            let restored = directory.appendingPathComponent("restored-\(size)")
            try plain.write(to: source)

            let key = BlobCipher.randomKey()
            XCTAssertEqual(try BlobCipher.encryptFile(at: source, to: sealedURL, key: key), Int64(size))
            XCTAssertEqual(try BlobCipher.decrypt(Data(contentsOf: sealedURL), key: key), plain)
            try BlobCipher.decryptFile(at: sealedURL, to: restored, key: key)
            XCTAssertEqual(try Data(contentsOf: restored), plain)

            let reader = try BlobCipher.Reader(url: sealedURL, key: key)
            XCTAssertEqual(reader.plainSize, Int64(size))
            XCTAssertEqual(try reader.readAll(), plain)
            if size > chunk {
                let offset = chunk - 100
                XCTAssertEqual(try reader.read(offset: Int64(offset), length: 300), plain[offset..<(offset + 300)])
                XCTAssertEqual(try reader.read(offset: Int64(size - 10), length: 500), plain.suffix(10))
            }

            let rekeyed = directory.appendingPathComponent("rekeyed-\(size)")
            let newKey = BlobCipher.randomKey()
            try BlobCipher.reencryptFile(at: sealedURL, oldKey: key, to: rekeyed, newKey: newKey)
            XCTAssertEqual(try BlobCipher.decrypt(Data(contentsOf: rekeyed), key: newKey), plain)
        }
    }
}

/// Reads that wait for iCloud. A store in iCloud with only the placeholder iCloud leaves for an
/// item it has not brought down yet (as older systems name it) makes a read wait, as on a device
/// where the hideout has not downloaded.
final class CloudWaitTests: XCTestCase {
    private var root: URL!
    private var store: BlobStore!
    private var heard: [Bool] = []
    private let id = "0123456789abcdef0123456789abcdef"

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("hm-wait-" + UUID().uuidString)
        store = try BlobStore(root: root, isUbiquitous: true)
        try Data().write(to: root.appendingPathComponent(".\(id).icloud"))
        heard = []
        store.onDownloadWait = { [unowned self] waiting in self.heard.append(waiting) }
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: root)
    }

    func testAReadThatRunsOutOfTimeSaysItWaited() {
        let started = Date()
        XCTAssertThrowsError(try store.ensureAvailable(id, timeout: 0.5)) { XCTAssertEqual($0 as? StoreError, .downloadTimedOut) }
        XCTAssertGreaterThanOrEqual(Date().timeIntervalSince(started), 0.5)
        XCTAssertEqual(heard, [true, false])
    }

    func testAReadStopsWaitingAtOnceWhenTheStoreGivesUp() {
        store.givesUpWaiting = { true }
        let started = Date()
        XCTAssertThrowsError(try store.read(id)) { XCTAssertEqual($0 as? StoreError, .downloadTimedOut) }
        store.fetchLatest(id)
        XCTAssertLessThan(Date().timeIntervalSince(started), 1)
        XCTAssertEqual(heard, [true, false, true, false])
    }

    func testAVaultWaitsForItsICloudCopyWithoutHoldingIt() throws {
        let local = try BlobStore(root: root.appendingPathComponent("local"))
        let environment = VaultEnvironment(
            local: local, cloud: nil, installSecrets: [Data(repeating: 7, count: 32)],
            kdf: KDFParameters(memoryKiB: 256, iterations: 1, parallelism: 1), awaitsCloud: true
        )
        let vault = try Vault.open(combination: P(0, 1, 6), environment: environment)
        // Nothing of it in iCloud: nothing to wait for.
        XCTAssertTrue(vault.awaitCloudCopy(in: store, timeout: 0.3))
        XCTAssertEqual(heard, [])
        // Its index listed in iCloud, but not here yet.
        let master = try KeyDerivation.masterKey(
            combination: P(0, 1, 6), installSecret: environment.installSecrets[0], parameters: environment.kdf
        )
        try Data().write(to: root.appendingPathComponent(".\(VaultKeys(master: master).locator).icloud"))
        XCTAssertFalse(vault.awaitCloudCopy(in: store, timeout: 0.3))
        XCTAssertEqual(heard, [true, false])
    }

    func testABlobOnTheDeviceIsReadWithoutWaiting() throws {
        let other = "fedcba9876543210fedcba9876543210"
        try store.write(Data([1, 2, 3]), id: other)
        XCTAssertEqual(try store.read(other), Data([1, 2, 3]))
        store.fetchLatest(other)
        XCTAssertEqual(heard, [])
    }
}

final class VaultTests: XCTestCase {
    private var root: URL!
    private var environment: VaultEnvironment!

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("hm-" + UUID().uuidString)
        environment = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("local")),
            cloud: try BlobStore(root: root.appendingPathComponent("cloud")),
            installSecrets: [Data(repeating: 9, count: 32)],
            kdf: KDFParameters(memoryKiB: 256, iterations: 1, parallelism: 1)
        )
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: root)
    }

    private func open(_ pattern: Combination, new: StorageLocation = .local) throws -> Vault {
        try Vault.open(combination: pattern, environment: environment, newVaultLocation: new)
    }

    private func writeSource(_ data: Data, name: String = "source.bin") throws -> URL {
        let url = root.appendingPathComponent(name)
        try data.write(to: url)
        return url
    }

    func testUnknownCombinationOpensAnEmptyVaultWithoutTouchingDisk() throws {
        let vault = try open(P(0, 1, 6))
        XCTAssertFalse(vault.isPersisted)
        XCTAssertTrue(vault.isEmpty)
        XCTAssertEqual(vault.kind, .regular)
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertThrowsError(try open(P(0, 1, 2)))
    }

    func testImportPersistsAndReopens() throws {
        let content = SecureRandom.data(count: BlobCipher.chunkSize + 4242)
        let source = try writeSource(content)
        let vault = try open(P(0, 1, 6))
        let entry = try vault.importFile(
            at: source, name: "photo.jpg", parentID: nil,
            metadata: ImportMetadata(thumbnail: Data("thumb".utf8), pixelWidth: 10, pixelHeight: 20)
        )
        XCTAssertTrue(vault.isPersisted)
        XCTAssertEqual(entry.size, Int64(content.count))
        XCTAssertEqual(entry.category, .image)
        // Index + content + thumbnail.
        XCTAssertEqual(environment.local.blobCount, 3)

        let reopened = try open(P(0, 1, 6))
        XCTAssertTrue(reopened.isPersisted)
        let entries = reopened.entries(in: nil)
        XCTAssertEqual(entries.map(\.name), ["photo.jpg"])
        XCTAssertEqual(try reopened.data(for: entry.id), content)
        XCTAssertEqual(reopened.thumbnailData(for: entry.id), Data("thumb".utf8))
        XCTAssertEqual(try reopened.reader(for: entry.id).read(offset: 10, length: 5), content[10..<15])

        // A different combination sees nothing of it.
        let other = try open(P(0, 1, 7))
        XCTAssertTrue(other.isEmpty)
        XCTAssertFalse(other.isPersisted)
    }

    func testImportSaysWhatWasReadFromTheFile() throws {
        let content = SecureRandom.data(count: BlobCipher.chunkSize + 77)
        let source = try writeSource(content)
        let vault = try open(P(0, 1, 6))
        let imported = try vault.importFileWithFingerprint(at: source, name: "a.bin", parentID: nil)
        XCTAssertEqual(
            imported.source, FileFingerprint(size: Int64(content.count), sha256: Data(SHA256.hash(data: content)))
        )
        XCTAssertEqual(try FileFingerprint(ofFileAt: source), imported.source)
        XCTAssertEqual(try vault.data(for: imported.entry.id), content)
    }

    /// An original is deleted only while it still holds what was copied from it: an edit made
    /// after the copy exists nowhere else.
    func testOriginalIsRemovedOnlyWhileItHoldsWhatWasCopied() throws {
        let content = Data("the version that was copied".utf8)
        let vault = try open(P(0, 1, 6))

        // Untouched since the copy: it goes.
        let untouched = try writeSource(content, name: "untouched.txt")
        let first = try vault.importFileWithFingerprint(at: untouched, name: "untouched.txt", parentID: nil)
        XCTAssertEqual(OriginalFile.remove(untouched, ifStill: first.source), .removed)
        XCTAssertFalse(FileManager.default.fileExists(atPath: untouched.path))

        // Replaced after the copy by something just as long: it stays, with the new bytes.
        let replaced = try writeSource(content, name: "replaced.txt")
        let second = try vault.importFileWithFingerprint(at: replaced, name: "replaced.txt", parentID: nil)
        let edit = Data("the version nobody copied!!".utf8)
        XCTAssertEqual(edit.count, content.count)
        try edit.write(to: replaced)
        XCTAssertEqual(OriginalFile.remove(replaced, ifStill: second.source), .changed)
        XCTAssertEqual(try Data(contentsOf: replaced), edit)
        XCTAssertEqual(try vault.data(for: second.entry.id), content)

        // Added to after the copy: it stays.
        let longer = try writeSource(content, name: "longer.txt")
        let third = try vault.importFileWithFingerprint(at: longer, name: "longer.txt", parentID: nil)
        try (content + Data("!".utf8)).write(to: longer)
        XCTAssertEqual(OriginalFile.remove(longer, ifStill: third.source), .changed)
        XCTAssertEqual(try Data(contentsOf: longer), content + Data("!".utf8))

        // Gone already: there is nothing to delete, and it is not reported as removed.
        let gone = root.appendingPathComponent("gone.txt")
        XCTAssertEqual(OriginalFile.remove(gone, ifStill: first.source), .failed)
    }

    /// A resource fork is data beside a file's contents. The vault gets the contents only, so
    /// an original that has one is kept, whatever is done to the fork after the copy.
    func testOriginalWithAResourceForkIsKept() throws {
        let content = Data("contents".utf8)
        let source = try writeSource(content, name: "with-fork.txt")
        let vault = try open(P(0, 1, 6))
        let imported = try vault.importFileWithFingerprint(at: source, name: "with-fork.txt", parentID: nil)
        XCTAssertEqual(OriginalFile.resourceForkSize(of: source), 0)

        let fork = Data("only in the fork".utf8)
        let written = fork.withUnsafeBytes { bytes in
            setxattr(source.path, XATTR_RESOURCEFORK_NAME, bytes.baseAddress, bytes.count, 0, 0)
        }
        try XCTSkipIf(written != 0, "This volume keeps no resource forks")
        XCTAssertEqual(OriginalFile.resourceForkSize(of: source), fork.count)
        // The contents still match what was copied: only the fork gives it away.
        XCTAssertEqual(try FileFingerprint(ofFileAt: source), imported.source)

        XCTAssertEqual(OriginalFile.remove(source, ifStill: imported.source), .holdsMore)
        XCTAssertEqual(try Data(contentsOf: source), content)
        XCTAssertEqual(OriginalFile.resourceForkSize(of: source), fork.count)
    }

    // MARK: Transfer

    /// Another device: its own stores and its own installation secret.
    private func otherDevice() throws -> VaultEnvironment {
        let other = root.appendingPathComponent("other-device")
        return VaultEnvironment(
            local: try BlobStore(root: other.appendingPathComponent("local")), cloud: nil,
            installSecrets: [Data(repeating: 7, count: 32)], kdf: environment.kdf
        )
    }

    func testTransferMovesAVaultToAnotherDevice() throws {
        let vault = try open(P(0, 1, 6))
        vault.name = "Travel"
        let folder = try vault.createFolder(name: "Scans", parentID: nil)
        let inner = try vault.createFolder(name: "2026", parentID: folder.id)
        let big = SecureRandom.data(count: BlobCipher.chunkSize * 2 + 4321)
        let small = Data("a note".utf8)
        let photo = try vault.importFile(
            at: try writeSource(big, name: "big.bin"), name: "Passport.jpg", parentID: inner.id,
            metadata: ImportMetadata(createdAt: Date(timeIntervalSince1970: 1_000_000), thumbnail: Data("thumb".utf8), pixelWidth: 40, pixelHeight: 30)
        )
        _ = try vault.importData(small, name: "Note.txt", parentID: nil)

        // The receiving device shows its code; the sending device writes the file for it.
        let invitation = Transfer.Invitation()
        XCTAssertNotNil(Transfer.publicKey(fromCode: invitation.code))
        let file = root.appendingPathComponent("Travel.hidemine")
        var reported: [Double] = []
        try Transfer.export(vault, combination: P(0, 1, 6), forCode: invitation.code, to: file, parameters: environment.kdf) {
            reported.append($0)
        }
        XCTAssertEqual(reported.last, 1)
        XCTAssertTrue(Transfer.isTransfer(file))
        // Nothing of the contents is readable in the file.
        let raw = try Data(contentsOf: file)
        XCTAssertNil(raw.range(of: small))
        XCTAssertNil(raw.range(of: Data("Passport".utf8)))

        let package = try Transfer.open(file, invitation: invitation, combination: P(0, 1, 6), parameters: environment.kdf)
        XCTAssertEqual(package.name, "Travel")
        XCTAssertEqual(package.summary, Transfer.Summary(files: 2, folders: 2, bytes: Int64(big.count + small.count)))

        // On the other device the same combination opens a vault of its own, empty until now.
        let there = try Vault.open(combination: P(0, 1, 6), environment: try otherDevice())
        XCTAssertTrue(there.isEmpty)
        XCTAssertEqual(try Transfer.receive(package, into: there, folderName: "Received"), 2)
        let reopened = try Vault.open(combination: P(0, 1, 6), environment: try otherDevice())
        XCTAssertEqual(reopened.name, "Travel", "An empty hideout takes the name of the one received")
        let scans = try XCTUnwrap(reopened.entries(in: nil).first { $0.name == "Scans" })
        let year = try XCTUnwrap(reopened.entries(in: scans.id).first { $0.name == "2026" })
        let received = try XCTUnwrap(reopened.entries(in: year.id).first)
        XCTAssertEqual(received.name, "Passport.jpg")
        XCTAssertEqual(try reopened.data(for: received.id), big)
        XCTAssertEqual(reopened.thumbnailData(for: received.id), Data("thumb".utf8))
        XCTAssertEqual(received.createdAt, photo.createdAt)
        XCTAssertEqual(received.pixelWidth, 40)
        let note = try XCTUnwrap(reopened.entries(in: nil).first { $0.name == "Note.txt" })
        XCTAssertEqual(try reopened.data(for: note.id), small)
    }

    func testTransferOpensOnlyWithItsDeviceAndCombination() throws {
        let vault = try open(P(0, 1, 6))
        _ = try vault.importData(Data("x".utf8), name: "x.txt", parentID: nil)
        let invitation = Transfer.Invitation()
        let file = root.appendingPathComponent("x.hidemine")
        try Transfer.export(vault, combination: P(0, 1, 6), forCode: invitation.code, to: file, parameters: environment.kdf)

        XCTAssertThrowsError(try Transfer.open(file, invitation: invitation, combination: P(0, 1, 7), parameters: environment.kdf)) {
            XCTAssertEqual($0 as? Transfer.TransferError, .wrongCombination)
        }
        XCTAssertThrowsError(try Transfer.open(file, invitation: Transfer.Invitation(), combination: P(0, 1, 6), parameters: environment.kdf)) {
            XCTAssertEqual($0 as? Transfer.TransferError, .notForThisDevice)
        }
        // A device that keeps its invitation across a restart still opens it.
        let kept = try Transfer.Invitation(rawRepresentation: invitation.rawRepresentation)
        XCTAssertNoThrow(try Transfer.open(file, invitation: kept, combination: P(0, 1, 6), parameters: environment.kdf))

        // Anything changed in the file is noticed.
        var tampered = try Data(contentsOf: file)
        tampered[tampered.count - 20] ^= 0x01
        let broken = root.appendingPathComponent("broken.hidemine")
        try tampered.write(to: broken)
        XCTAssertThrowsError(try Transfer.open(broken, invitation: invitation, combination: P(0, 1, 6), parameters: environment.kdf))

        let plain = try writeSource(Data("not a transfer".utf8), name: "plain.hidemine")
        XCTAssertFalse(Transfer.isTransfer(plain))
        XCTAssertThrowsError(try Transfer.open(plain, invitation: invitation, combination: P(0, 1, 6), parameters: environment.kdf)) {
            XCTAssertEqual($0 as? Transfer.TransferError, .notATransfer)
        }
        XCTAssertNil(Transfer.publicKey(fromCode: "hidemine-transfer:1:abc"))
        XCTAssertThrowsError(try Transfer.export(vault, combination: P(0, 1, 6), forCode: "nonsense", to: file, parameters: environment.kdf))
    }

    /// A receive that fails part of the way leaves nothing behind, so trying again adds each file once.
    func testTransferReceiveIsAllOrNothing() throws {
        let vault = try open(P(0, 1, 6))
        // The first file fills the first chunk of the transfer file, the second the next three.
        let first = SecureRandom.data(count: BlobCipher.chunkSize)
        let second = SecureRandom.data(count: BlobCipher.chunkSize * 3)
        _ = try vault.importData(first, name: "a.bin", parentID: nil)
        _ = try vault.importData(second, name: "b.bin", parentID: nil)
        let invitation = Transfer.Invitation()
        let file = root.appendingPathComponent("two.hidemine")
        try Transfer.export(vault, combination: P(0, 1, 6), forCode: invitation.code, to: file, parameters: environment.kdf)

        // Damaged in the middle, inside the second file: it opens (the manifest is at the end),
        // the first file is received, the second fails.
        var damaged = try Data(contentsOf: file)
        damaged[damaged.count / 2] ^= 0x01
        let broken = root.appendingPathComponent("broken.hidemine")
        try damaged.write(to: broken)
        let there = try Vault.open(combination: P(0, 1, 6), environment: try otherDevice())
        let package = try Transfer.open(broken, invitation: invitation, combination: P(0, 1, 6), parameters: environment.kdf)
        XCTAssertThrowsError(try Transfer.receive(package, into: there, folderName: "Received"))
        XCTAssertTrue(there.entries(in: nil).isEmpty, "What was received before the failure is gone again")

        // Received again, whole: each file once.
        let intact = try Transfer.open(file, invitation: invitation, combination: P(0, 1, 6), parameters: environment.kdf)
        XCTAssertEqual(try Transfer.receive(intact, into: there, folderName: "Received"), 2)
        let reopened = try Vault.open(combination: P(0, 1, 6), environment: try otherDevice())
        XCTAssertEqual(reopened.entries(in: nil).map(\.name).sorted(), ["a.bin", "b.bin"])
    }

    /// Storage that stops taking writes as the last file is being stored, and can't remove
    /// anything either, so what was stored can't be taken away: still nothing is added, the
    /// hideout keeps what it had and its name, and receiving again adds each file once.
    func testTransferReceiveAddsNothingWhenStorageFailsAndCannotBeCleared() throws {
        let vault = try open(P(0, 1, 6))
        vault.name = "Trip"
        _ = try vault.importData(SecureRandom.data(count: BlobCipher.chunkSize + 10), name: "a.txt", parentID: nil)
        _ = try vault.importData(Data("b".utf8), name: "b.txt", parentID: nil)
        let invitation = Transfer.Invitation()
        let file = root.appendingPathComponent("trip.hidemine")
        try Transfer.export(vault, combination: P(0, 1, 6), forCode: invitation.code, to: file, parameters: environment.kdf)

        for holdsSomething in [true, false] {
            let device = try otherDevice()
            let there = try Vault.open(combination: P(0, 1, 6), environment: device)
            if holdsSomething { _ = try there.importData(Data("mine".utf8), name: "a.txt", parentID: nil) }
            let stored = Set(try FileManager.default.contentsOfDirectory(atPath: device.local.root.path))
            let package = try Transfer.open(file, invitation: invitation, combination: P(0, 1, 6), parameters: environment.kdf)
            XCTAssertThrowsError(try Transfer.receive(package, into: there, folderName: "Received") { fraction in
                // The last piece is read: from here on nothing is written or removed.
                if fraction >= 1 { device.local.fault = { _, _ in true } }
            })
            device.local.fault = nil
            XCTAssertNotEqual(Set(try FileManager.default.contentsOfDirectory(atPath: device.local.root.path)), stored)
            let after = try Vault.open(combination: P(0, 1, 6), environment: device)
            // What the transfer stored was on record, and goes once storage lets it.
            XCTAssertEqual(Set(try FileManager.default.contentsOfDirectory(atPath: device.local.root.path)), stored)
            XCTAssertEqual(after.allEntries().map(\.name), holdsSomething ? ["a.txt"] : [])
            XCTAssertNil(after.name, "The name comes with what is received, or not at all")

            XCTAssertEqual(try Transfer.receive(package, into: after, folderName: "Received"), 2)
            let reopened = try Vault.open(combination: P(0, 1, 6), environment: device)
            let names = reopened.allEntries().filter { !$0.isFolder }.map(\.name).sorted()
            XCTAssertEqual(names, holdsSomething ? ["a.txt", "a.txt", "b.txt"] : ["a.txt", "b.txt"])
            if holdsSomething {
                let folder = try XCTUnwrap(reopened.entries(in: nil).first { $0.isFolder })
                XCTAssertEqual(folder.name, "Received")
                XCTAssertEqual(reopened.entries(in: folder.id).map(\.name).sorted(), ["a.txt", "b.txt"])
                XCTAssertNil(reopened.name)
            } else {
                XCTAssertEqual(reopened.name, "Trip")
            }
            try? FileManager.default.removeItem(at: root.appendingPathComponent("other-device"))
        }
    }

    /// Files stored for a transfer are added in one write of the index, with their folders and
    /// the hideout's name. When that write fails, none of it is there.
    func testStagedFilesAreAddedInOneWriteOfTheIndex() throws {
        for holdsSomething in [true, false] {
            let vault = try open(P(0, 1, 6))
            if holdsSomething { _ = try vault.importData(Data("mine".utf8), name: "a.txt", parentID: nil) }
            func stage(into vault: Vault) throws -> (entries: [Vault.StagedEntry], reserved: [Vault.StagedSlot]) {
                let reserved = try vault.beginStaging(count: 2)
                let a = try vault.stage(reserved[0], thumbnail: Data("t".utf8)) { Data() }
                var given = false
                let b = try vault.stage(reserved[1], thumbnail: nil) {
                    defer { given = true }
                    return given ? Data() : Data("b".utf8)
                }
                let date = Date(timeIntervalSince1970: 1_000_000)
                return ([
                    Vault.StagedEntry(key: "f", parent: nil, name: "Folder", file: nil, createdAt: date, modifiedAt: date),
                    Vault.StagedEntry(key: "a", parent: "f", name: "a.txt", file: a, createdAt: date, modifiedAt: date),
                    Vault.StagedEntry(key: "b", parent: nil, name: "b.txt", file: b, createdAt: date, modifiedAt: date),
                ], reserved)
            }
            let before = Set(try FileManager.default.contentsOfDirectory(atPath: environment.local.root.path))
            let staged = try stage(into: vault)
            // Everything is stored; now the index can't be written, nor anything removed.
            environment.local.fault = { _, _ in true }
            XCTAssertThrowsError(try vault.commitStaged(staged.entries, reserved: staged.reserved, name: "Trip", folderName: "Received"))
            environment.local.fault = nil
            XCTAssertEqual(vault.allEntries().map(\.name), holdsSomething ? ["a.txt"] : [])
            XCTAssertNil(vault.name)
            // What was stored is on record, and taken away when the hideout is opened again.
            let reopened = try open(P(0, 1, 6))
            XCTAssertEqual(reopened.allEntries().map(\.name), holdsSomething ? ["a.txt"] : [])
            XCTAssertNil(reopened.name)
            XCTAssertEqual(Set(try FileManager.default.contentsOfDirectory(atPath: environment.local.root.path)), before)

            let again = try stage(into: reopened)
            XCTAssertEqual(try reopened.commitStaged(again.entries, reserved: again.reserved, name: "Trip", folderName: "Received"), 2)
            let after = try open(P(0, 1, 6))
            let top = holdsSomething ? try XCTUnwrap(after.entries(in: nil).first { $0.name == "Received" }).id : nil
            XCTAssertEqual(after.name, holdsSomething ? nil : "Trip")
            let folder = try XCTUnwrap(after.entries(in: top).first { $0.name == "Folder" })
            XCTAssertEqual(after.entries(in: folder.id).map(\.name), ["a.txt"])
            let b = try XCTUnwrap(after.entries(in: top).first { $0.name == "b.txt" })
            XCTAssertEqual(try after.data(for: b.id), Data("b".utf8))
            XCTAssertEqual(b.createdAt, Date(timeIntervalSince1970: 1_000_000))
            try after.destroy()
        }
    }

    /// What a transfer stores is on record before it is stored. Opening the hideout again while
    /// the transfer runs leaves it alone; when the app was closed half-way, the next opening
    /// takes it away. Nothing is left that no index knows of. On the device and in iCloud.
    func testWhatAnUnfinishedTransferStoredGoesWhenTheHideoutIsOpenedAgain() throws {
        func contents(_ store: BlobStore) throws -> Set<String> {
            Set(try FileManager.default.contentsOfDirectory(atPath: store.root.path))
        }
        func once(_ text: String) -> () -> Data {
            var given = false
            return {
                defer { given = true }
                return given ? Data() : Data(text.utf8)
            }
        }
        let date = Date(timeIntervalSince1970: 1_000_000)
        for location in [StorageLocation.local, .cloud] {
            let store = location == .cloud ? try XCTUnwrap(environment.cloud) : environment.local
            for holdsSomething in [true, false] {
                let baseline = try contents(store)
                let vault = try open(P(0, 1, 6), new: location)
                if holdsSomething { _ = try vault.importData(Data("mine".utf8), name: "a.txt", parentID: nil) }
                let before = try contents(store)

                // Opened again meanwhile: what is being stored stays, and is added.
                var reserved = try vault.beginStaging(count: 1)
                let file = try vault.stage(reserved[0], thumbnail: Data("t".utf8), nextChunk: once("b"))
                _ = try open(P(0, 1, 6))
                let entry = Vault.StagedEntry(key: "b", parent: nil, name: "b.txt", file: file, createdAt: date, modifiedAt: date)
                XCTAssertEqual(try vault.commitStaged([entry], reserved: reserved, name: nil, folderName: "Received"), 1)
                let added = try contents(store)
                XCTAssertEqual(added.subtracting(before).count, holdsSomething ? 2 : 3, "The file and its thumbnail (and the index)")

                // Cut short: the app is closed once the first of two files is stored.
                reserved = try vault.beginStaging(count: 2)
                _ = try vault.stage(reserved[0], thumbnail: Data("t".utf8), nextChunk: once("c"))
                XCTAssertEqual(try contents(store).subtracting(added).count, 2)
                Vault.releaseStaging(reserved.flatMap(\.blobs))
                let reopened = try open(P(0, 1, 6))
                XCTAssertEqual(try contents(store), added, "\(location)")
                let names = reopened.allEntries().filter { !$0.isFolder }.map(\.name).sorted()
                XCTAssertEqual(names, holdsSomething ? ["a.txt", "b.txt"] : ["b.txt"])
                let b = try XCTUnwrap(reopened.allEntries().first { $0.name == "b.txt" })
                XCTAssertEqual(try reopened.data(for: b.id), Data("b".utf8))
                try reopened.destroy()
                XCTAssertEqual(try contents(store), baseline)
            }
        }
    }

    /// A transfer cut short on the device while iCloud was unreachable, and iCloud back before the
    /// hideout is opened again: folding the device's copy into iCloud takes away what the transfer
    /// stored. While that will not go, the device's copy keeps its note of it, and a later opening
    /// takes it away.
    func testWhatATransferStoredOfflineGoesWhenTheDeviceCopyIsFoldedIntoICloud() throws {
        for removable in [true, false] {
            let inCloud = try open(P(0, 1, 6), new: .cloud)
            _ = try inCloud.importData(Data("first".utf8), name: "a.txt", parentID: nil)
            let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
            let split = try Vault.open(combination: P(0, 1, 6), environment: offline)
            _ = try split.importData(Data("second".utf8), name: "b.txt", parentID: nil)

            // The app is closed once the file is stored.
            let reserved = try split.beginStaging(count: 1)
            var given = false
            _ = try split.stage(reserved[0], thumbnail: Data("t".utf8)) {
                defer { given = true }
                return given ? Data() : Data("c".utf8)
            }
            Vault.releaseStaging(reserved.flatMap(\.blobs))
            XCTAssertEqual(environment.local.blobCount, 4, "The index, b.txt, and the staged file and its thumbnail")

            if !removable { environment.local.fault = { operation, id in operation == .remove && id == reserved[0].blobID } }
            let joined = try open(P(0, 1, 6))
            environment.local.fault = nil
            XCTAssertEqual(joined.location, .cloud)
            XCTAssertEqual(joined.allEntries().map(\.name).sorted(), ["a.txt", "b.txt"])
            if !removable {
                XCTAssertTrue(environment.local.exists(reserved[0].blobID), "Still noted by the device's copy")
                XCTAssertEqual(try open(P(0, 1, 6)).allEntries().map(\.name).sorted(), ["a.txt", "b.txt"])
            }
            XCTAssertEqual(environment.local.blobCount, 0, "Nothing is left on the device")
            try open(P(0, 1, 6)).destroy()
        }
    }

    /// A receive on the device that finishes while another handle of the hideout is folding the
    /// device's copy into iCloud: what it reported as received is kept, and reads back.
    func testATransferThatFinishesDuringAMergeIntoICloudKeepsWhatItReceived() throws {
        let inCloud = try open(P(0, 1, 6), new: .cloud)
        try inCloud.claim(as: .primary)
        let cloud = try XCTUnwrap(environment.cloud)
        let cloudIndex = try indexBlob(in: cloud)
        _ = try inCloud.importData(Data("first".utf8), name: "a.txt", parentID: nil)
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let split = try Vault.open(combination: P(0, 1, 6), environment: offline)
        let second = try XCTUnwrap(try split.importData(Data("second".utf8), name: "b.txt", parentID: nil).blobID)

        // The receive has stored its file, and is paused before adding it.
        let reserved = try split.beginStaging(count: 1)
        var given = false
        let file = try split.stage(reserved[0], thumbnail: nil) {
            defer { given = true }
            return given ? Data() : Data("received".utf8)
        }
        let date = Date(timeIntervalSince1970: 1_000_000)
        let entry = Vault.StagedEntry(key: "c", parent: nil, name: "c.txt", file: file, createdAt: date, modifiedAt: date)

        // Another handle folds the device's copy into iCloud. As it stores the merged index (what
        // the device holds is copied by then), the receive goes on and adds the file.
        var added: Int?
        cloud.fault = { [unowned cloud] operation, id in
            if added == nil, operation == .write, id == cloudIndex, cloud.exists(second) {
                added = try? split.commitStaged([entry], reserved: reserved, name: nil, folderName: "Received")
            }
            return false
        }
        let joined = try open(P(0, 1, 6))
        cloud.fault = nil
        XCTAssertEqual(added, 1, "The receive reported the file as added")
        XCTAssertEqual(joined.location, .cloud)

        let reopened = try open(P(0, 1, 6))
        XCTAssertEqual(reopened.allEntries().filter { !$0.isFolder }.map(\.name).sorted(), ["a.txt", "b.txt", "c.txt"])
        let received = try XCTUnwrap(reopened.allEntries().first { $0.name == "c.txt" })
        XCTAssertEqual(try reopened.data(for: received.id), Data("received".utf8))
        XCTAssertEqual(environment.local.blobCount, 0, "Nothing is left on the device")
    }

    /// Taking back a transfer of many files tries each name once, in the one store they went to.
    func testTakingBackManyStagedFilesRemovesEachOnce() throws {
        let vault = try open(P(0, 1, 6))
        _ = try vault.importData(Data("mine".utf8), name: "a.txt", parentID: nil)
        let before = environment.local.blobCount
        let reserved = try vault.beginStaging(count: 64)
        let date = Date(timeIntervalSince1970: 1_000_000)
        let entries = try reserved.enumerated().map { number, slot in
            var given = false
            let file = try vault.stage(slot, thumbnail: nil) {
                defer { given = true }
                return given ? Data() : Data("\(number)".utf8)
            }
            return Vault.StagedEntry(key: "\(number)", parent: nil, name: "\(number).txt", file: file, createdAt: date, modifiedAt: date)
        }
        // The index can't be written; removing works, and is counted.
        var removals = 0
        environment.local.fault = { operation, _ in
            guard operation == .remove else { return true }
            removals += 1
            return false
        }
        XCTAssertThrowsError(try vault.commitStaged(entries, reserved: reserved, name: nil, folderName: "Received"))
        environment.local.fault = nil
        XCTAssertEqual(removals, 2 * 64, "Each file's name and its thumbnail's, once")
        XCTAssertEqual(environment.local.blobCount, before)
        XCTAssertEqual(vault.allEntries().map(\.name), ["a.txt"])
    }

    /// A transfer file that says its manifest is longer than anything can be, or whose manifest
    /// points outside the file, is refused as damaged, without a crash and before anything is added.
    func testTransferRefusesLengthsThatDoNotFit() throws {
        let invitation = Transfer.Invitation()
        func transfer(content: Data, named name: String) throws -> URL {
            let ephemeral = Curve25519.KeyAgreement.PrivateKey()
            let salt = SecureRandom.data(count: Transfer.saltSize)
            let sender = ephemeral.publicKey.rawRepresentation
            let receiver = invitation.privateKey.publicKey.rawRepresentation
            let key = try Transfer.fileKey(
                shared: try ephemeral.sharedSecretFromKeyAgreement(with: invitation.privateKey.publicKey), combination: P(0, 1, 6),
                salt: salt, sender: sender, receiver: receiver, parameters: environment.kdf
            )
            let url = root.appendingPathComponent(name)
            var pieces = [content]
            _ = try BlobCipher.encrypt(
                to: url, key: key, progress: nil, header: Transfer.magic + Data([Transfer.version]) + sender + receiver + salt
            ) { pieces.isEmpty ? Data() : pieces.removeFirst() }
            return url
        }
        func length(_ value: UInt64) -> Data { withUnsafeBytes(of: value.bigEndian) { Data($0) } }

        // A length beyond what a signed 64-bit number holds.
        let huge = try transfer(content: Data("x".utf8) + length(UInt64.max), named: "huge.hidemine")
        XCTAssertThrowsError(try Transfer.open(huge, invitation: invitation, combination: P(0, 1, 6), parameters: environment.kdf)) {
            XCTAssertEqual($0 as? Transfer.TransferError, .notATransfer)
        }
        // A well-formed manifest whose file lies past the end of the content.
        let manifest = Data("""
        {"items":[{"id":"f","name":"far.bin","isFolder":false,"createdAt":0,"modifiedAt":0,"offset":9223372036854775000,"length":5000}]}
        """.utf8)
        let far = try transfer(content: Data("abc".utf8) + manifest + length(UInt64(manifest.count)), named: "far.hidemine")
        XCTAssertThrowsError(try Transfer.open(far, invitation: invitation, combination: P(0, 1, 6), parameters: environment.kdf)) {
            XCTAssertEqual($0 as? Transfer.TransferError, .notATransfer)
        }
        // The same manifest pointing at the three bytes that are there opens.
        let near = Data("""
        {"items":[{"id":"f","name":"near.bin","isFolder":false,"createdAt":0,"modifiedAt":0,"offset":0,"length":3}]}
        """.utf8)
        let fine = try transfer(content: Data("abc".utf8) + near + length(UInt64(near.count)), named: "near.hidemine")
        let package = try Transfer.open(fine, invitation: invitation, combination: P(0, 1, 6), parameters: environment.kdf)
        XCTAssertEqual(package.summary.files, 1)
    }

    func testNothingOnDiskRevealsContent() throws {
        let marker = Data("TOP-SECRET-MARKER-0123456789".utf8)
        let vault = try open(P(0, 1, 6))
        try vault.importData(marker, name: "TOP-SECRET-NAME.txt", parentID: nil)
        for name in try FileManager.default.contentsOfDirectory(atPath: environment.local.root.path) {
            XCTAssertFalse(name.contains("SECRET"))
            let bytes = try Data(contentsOf: environment.local.root.appendingPathComponent(name))
            XCTAssertNil(bytes.range(of: marker))
            XCTAssertNil(bytes.range(of: Data("TOP-SECRET-NAME".utf8)))
            XCTAssertNil(bytes.range(of: Data("bplist".utf8)))
        }
    }

    func testEmptiedRegularVaultIsRemovedButPrimaryAndDecoyStay() throws {
        let regular = try open(P(0, 1, 6))
        let entry = try regular.importData(Data("x".utf8), name: "a.txt", parentID: nil)
        XCTAssertEqual(environment.local.blobCount, 2)
        try regular.delete(ids: [entry.id])
        XCTAssertFalse(regular.isPersisted)
        XCTAssertEqual(environment.local.blobCount, 0)

        let primary = try open(P(5, 6, 11))
        try primary.claim(as: .primary)
        let decoy = try open(P(10, 11, 16))
        try decoy.claim(as: .decoy)
        XCTAssertEqual(environment.local.blobCount, 2)
        let note = try primary.importData(Data("x".utf8), name: "a.txt", parentID: nil)
        try primary.delete(ids: [note.id])
        XCTAssertEqual(environment.local.blobCount, 2)
        XCTAssertEqual(try open(P(5, 6, 11)).kind, .primary)
        XCTAssertEqual(try open(P(10, 11, 16)).kind, .decoy)
    }

    func testFoldersNamesMoveAndRecursiveDelete() throws {
        let vault = try open(P(0, 1, 6))
        let folder = try vault.createFolder(name: "Docs", parentID: nil)
        let sub = try vault.createFolder(name: "Taxes", parentID: folder.id)
        let a = try vault.importData(Data("a".utf8), name: "note.md", parentID: nil)
        let b = try vault.importData(Data("b".utf8), name: "note.md", parentID: nil)
        XCTAssertEqual(b.name, "note 2.md")
        XCTAssertEqual(try vault.createFolder(name: "docs", parentID: nil).name, "docs 2")

        try vault.move(ids: [a.id, b.id], to: sub.id)
        XCTAssertEqual(Set(vault.entries(in: sub.id).map(\.name)), ["note.md", "note 2.md"])
        XCTAssertEqual(vault.path(to: sub.id).map(\.name), ["Docs", "Taxes"])
        XCTAssertThrowsError(try vault.move(ids: [folder.id], to: sub.id))
        XCTAssertThrowsError(try vault.createFolder(name: " / ", parentID: "missing"))

        XCTAssertEqual(try vault.rename(id: a.id, to: "renamed.md").name, "renamed.md")
        XCTAssertEqual(try vault.rename(id: a.id, to: "note 2.md").name, "note 2 2.md")

        let before = environment.local.blobCount
        try vault.delete(ids: [folder.id])
        XCTAssertEqual(vault.entries(in: nil).map(\.name), ["docs 2"])
        XCTAssertEqual(environment.local.blobCount, before - 2)
    }

    func testUpdateDataReplacesBlob() throws {
        let vault = try open(P(0, 1, 6))
        let note = try vault.importData(Data("v1".utf8), name: "n.md", parentID: nil)
        let count = environment.local.blobCount
        try vault.updateData(Data("version two".utf8), for: note.id)
        XCTAssertEqual(environment.local.blobCount, count)
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: note.id), Data("version two".utf8))
    }

    func testReplaceContentsFromFile() throws {
        let vault = try open(P(0, 1, 6))
        let original = try vault.importData(Data(count: 5000), name: "clip.mov", parentID: nil, metadata: ImportMetadata(
            thumbnail: Data("old".utf8), pixelWidth: 100, pixelHeight: 50, duration: 9
        ))
        let blobsBefore = environment.local.blobCount
        let edited = SecureRandom.data(count: BlobCipher.chunkSize + 77)
        let source = try writeSource(edited, name: "edited.mov")
        let updated = try vault.replaceContents(of: original.id, withFileAt: source, metadata: ImportMetadata(
            thumbnail: Data("new".utf8), pixelWidth: 50, pixelHeight: 50, duration: 4
        ), newName: "clip.m4a")
        XCTAssertEqual(updated.id, original.id)
        XCTAssertEqual(updated.name, "clip.m4a")
        XCTAssertEqual(updated.size, Int64(edited.count))
        XCTAssertEqual(updated.duration, 4)
        XCTAssertEqual(updated.pixelWidth, 50)
        XCTAssertEqual(environment.local.blobCount, blobsBefore, "The old content and preview are gone")
        let reopened = try open(P(0, 1, 6))
        XCTAssertEqual(try reopened.data(for: original.id), edited)
        XCTAssertEqual(reopened.thumbnailData(for: original.id), Data("new".utf8))
        XCTAssertThrowsError(try vault.replaceContents(of: "missing", withFileAt: source))
    }

    func testChangeCombinationReencryptsEverything() throws {
        let content = SecureRandom.data(count: 300_000)
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let file = try vault.importData(content, name: "doc.pdf", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8)))
        let folder = try vault.createFolder(name: "F", parentID: nil)
        let before = Set(try FileManager.default.contentsOfDirectory(atPath: environment.local.root.path))

        // A combination that already opens another vault is refused.
        let occupied = try open(P(2, 3, 8))
        try occupied.importData(Data("x".utf8), name: "x.txt", parentID: nil)
        XCTAssertThrowsError(try vault.changeCombination(to: P(2, 3, 8))) { XCTAssertEqual($0 as? VaultError, .combinationInUse) }
        XCTAssertThrowsError(try vault.changeCombination(to: P(0, 1, 6))) { XCTAssertEqual($0 as? VaultError, .combinationInUse) }

        var lastProgress = 0.0
        try vault.changeCombination(to: P(20, 21, 16, 4)) { lastProgress = $0 }
        XCTAssertEqual(lastProgress, 1)

        // Every blob of this vault was replaced by a differently named, differently keyed one.
        let after = Set(try FileManager.default.contentsOfDirectory(atPath: environment.local.root.path))
        XCTAssertEqual(after.intersection(before).count, 0)

        let old = try open(P(0, 1, 6))
        XCTAssertFalse(old.isPersisted)
        let moved = try open(P(20, 21, 16, 4))
        XCTAssertEqual(moved.kind, .primary)
        XCTAssertEqual(try moved.data(for: file.id), content)
        XCTAssertEqual(moved.thumbnailData(for: file.id), Data("t".utf8))
        XCTAssertNotNil(moved.entry(id: folder.id))
        XCTAssertEqual(try vault.data(for: file.id), content)
    }

    func testRelocateBetweenLocalAndCloud() throws {
        let vault = try open(P(0, 1, 6))
        let file = try vault.importData(Data("cloud me".utf8), name: "a.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8)))
        try vault.relocate(to: .cloud)
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(environment.cloud?.blobCount, 3)

        let reopened = try open(P(0, 1, 6))
        XCTAssertEqual(reopened.location, .cloud)
        XCTAssertEqual(try reopened.data(for: file.id), Data("cloud me".utf8))
        try reopened.relocate(to: .local)
        XCTAssertEqual(environment.cloud?.blobCount, 0)
        XCTAssertEqual(try open(P(0, 1, 6)).location, .local)

        // New vaults honour the requested default location.
        let fresh = try open(P(3, 4, 9), new: .cloud)
        try fresh.importData(Data("x".utf8), name: "x.txt", parentID: nil)
        XCTAssertEqual(environment.cloud?.blobCount, 2)
    }

    func testDestroyAndDestroyAll() throws {
        let a = try open(P(0, 1, 6))
        try a.importData(Data("a".utf8), name: "a.txt", parentID: nil)
        let b = try open(P(2, 3, 8))
        try b.claim(as: .decoy)
        try b.importData(Data("b".utf8), name: "b.txt", parentID: nil)
        try a.destroy()
        XCTAssertEqual(environment.local.blobCount, 2)
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
        try environment.destroyAllData()
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)

        // A store that is known but not in use yet is emptied too, and counts when it cannot be.
        let pending = try BlobStore(root: root.appendingPathComponent("pending"))
        try pending.write(Data("x".utf8), id: "0a")
        pending.fault = { operation, _ in operation == .remove }
        XCTAssertThrowsError(try environment.destroyAllData(alsoIn: pending)) { XCTAssertEqual($0 as? VaultError, .deletionIncomplete) }
        pending.fault = nil
        try environment.destroyAllData(alsoIn: pending)
        XCTAssertEqual(pending.blobCount, 0)
    }

    /// The only blob of a kept, empty vault is its index.
    private func indexBlob(in store: BlobStore) throws -> String {
        let names = try FileManager.default.contentsOfDirectory(atPath: store.root.path)
        XCTAssertEqual(names.count, 1)
        return try XCTUnwrap(names.first)
    }

    func testAFailedSaveLeavesTheOriginalReadable() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let picture = try vault.importData(Data("picture".utf8), name: "a.jpg", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8)))
        let note = try vault.importData(Data("note".utf8), name: "n.md", parentID: nil)
        let other = try vault.importData(Data("other".utf8), name: "o.txt", parentID: nil)
        let stored = environment.local.blobCount

        // The index cannot be written: every kind of edit fails and leaves no trace.
        environment.local.fault = { operation, id in operation == .write && id == index }
        let edited = try writeSource(Data("edited picture".utf8))
        XCTAssertThrowsError(try vault.replaceContents(of: picture.id, withFileAt: edited, newName: "b.jpg"))
        XCTAssertThrowsError(try vault.updateData(Data("edited note".utf8), for: note.id))
        XCTAssertThrowsError(try vault.importData(Data("new".utf8), name: "new.txt", parentID: nil))
        XCTAssertThrowsError(try vault.rename(id: note.id, to: "renamed.md"))
        XCTAssertThrowsError(try vault.createFolder(name: "F", parentID: nil))
        XCTAssertThrowsError(try vault.delete(ids: [other.id]))
        XCTAssertThrowsError(try vault.changeCombination(to: P(2, 3, 8)))
        XCTAssertEqual(vault.entry(id: picture.id)?.name, "a.jpg")
        XCTAssertEqual(vault.entries(in: nil).count, 3)
        XCTAssertEqual(environment.local.blobCount, stored, "Nothing may be left behind or taken away")

        // An unrelated edit that does succeed must not record any of the failed ones.
        environment.local.fault = nil
        try vault.rename(id: other.id, to: "still here.txt")
        let reopened = try open(P(0, 1, 6))
        XCTAssertEqual(try reopened.data(for: picture.id), Data("picture".utf8))
        XCTAssertEqual(reopened.thumbnailData(for: picture.id), Data("t".utf8))
        XCTAssertEqual(try reopened.data(for: note.id), Data("note".utf8))
        XCTAssertEqual(try reopened.data(for: other.id), Data("other".utf8))
        XCTAssertEqual(Set(reopened.entries(in: nil).map(\.name)), ["a.jpg", "n.md", "still here.txt"])
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted, "The combination was not changed")
    }

    func testAVaultOpenedWithoutICloudIsJoinedWithItsICloudCopy() throws {
        let inCloud = try open(P(0, 1, 6), new: .cloud)
        try inCloud.claim(as: .primary)
        let folder = try inCloud.createFolder(name: "Trips", parentID: nil)
        let first = try inCloud.importData(Data("first".utf8), name: "a.txt", parentID: folder.id)
        try inCloud.importData(Data("top".utf8), name: "a.txt", parentID: nil)
        let cloud = try XCTUnwrap(environment.cloud)

        // iCloud is not reachable: the combination opens what looks like a new, empty vault.
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let empty = try Vault.open(combination: P(0, 1, 6), environment: offline, newVaultLocation: .cloud)
        XCTAssertFalse(empty.isPersisted)
        XCTAssertThrowsError(try empty.relocate(to: .cloud))
        // When iCloud arrives the open vault shows what was there all along, and can be moved.
        XCTAssertTrue(try empty.attachCloud(cloud, newVaultLocation: .cloud))
        XCTAssertEqual(try empty.data(for: first.id), Data("first".utf8))
        XCTAssertEqual(empty.kind, .primary)
        XCTAssertEqual(empty.location, .cloud)

        // Something is added before iCloud arrives: a second index for the same combination.
        let split = try Vault.open(combination: P(0, 1, 6), environment: offline)
        let second = try split.importData(Data("second".utf8), name: "a.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8)))
        XCTAssertEqual(environment.local.blobCount, 3)
        XCTAssertTrue(try split.attachCloud(cloud))
        XCTAssertEqual(split.location, .cloud)
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(try split.data(for: first.id), Data("first".utf8))
        XCTAssertEqual(try split.data(for: second.id), Data("second".utf8))
        XCTAssertEqual(split.thumbnailData(for: second.id), Data("t".utf8))
        XCTAssertEqual(split.entry(id: second.id)?.name, "a 2.txt", "Names stay unique within a folder")
        try split.relocate(to: .local)
        try split.relocate(to: .cloud)

        // The same thing found at the next opening instead of while open.
        let again = try Vault.open(combination: P(0, 1, 6), environment: offline)
        let third = try again.importData(Data("third".utf8), name: "c.txt", parentID: nil)
        let joined = try open(P(0, 1, 6))
        XCTAssertEqual(joined.location, .cloud)
        XCTAssertEqual(joined.kind, .primary)
        XCTAssertEqual(joined.fileCount, 4)
        XCTAssertEqual(try joined.data(for: third.id), Data("third".utf8))
        XCTAssertEqual(try joined.data(for: second.id), Data("second".utf8))
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(try open(P(0, 1, 6)).fileCount, 4)

        // A vault that was never in iCloud just learns that iCloud is there.
        let plain = try Vault.open(combination: P(3, 4, 9), environment: offline)
        try plain.importData(Data("x".utf8), name: "x.txt", parentID: nil)
        XCTAssertFalse(try plain.attachCloud(cloud, newVaultLocation: .cloud))
        XCTAssertEqual(plain.location, .local)
        try plain.relocate(to: .cloud)
        XCTAssertEqual(try open(P(3, 4, 9)).location, .cloud)
    }

    func testICloudArrivingLateIsLookedThroughUnderEveryInstallSecret() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let inCloud = try open(P(0, 1, 6), new: .cloud)
        let first = try inCloud.importData(Data("first".utf8), name: "a.txt", parentID: nil)
        // A second secret appears and sorts first, and iCloud is not there yet.
        let secrets = [Data(repeating: 1, count: 32), environment.installSecrets[0]]
        environment = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: secrets, kdf: environment.kdf)

        let late = try Vault.open(combination: P(0, 1, 6), environment: offline)
        XCTAssertFalse(late.isPersisted)
        XCTAssertTrue(try late.attachCloud(cloud))
        XCTAssertEqual(try late.data(for: first.id), Data("first".utf8))
        XCTAssertEqual(late.location, .cloud)
        // It goes on under the secret it was found with.
        try late.changeCombination(to: P(2, 3, 8))
        XCTAssertEqual(try open(P(2, 3, 8)).data(for: first.id), Data("first".utf8))
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)

        // What was added before iCloud came joins it there, under that secret too.
        let split = try Vault.open(combination: P(2, 3, 8), environment: offline)
        let second = try split.importData(Data("second".utf8), name: "b.txt", parentID: nil)
        XCTAssertTrue(try split.attachCloud(cloud))
        XCTAssertEqual(split.fileCount, 2)
        XCTAssertEqual(environment.local.blobCount, 0)
        let joined = try open(P(2, 3, 8))
        XCTAssertEqual(try joined.data(for: first.id), Data("first".utf8))
        XCTAssertEqual(try joined.data(for: second.id), Data("second".utf8))

        // A combination changed before iCloud came leads to nothing the old one did.
        let changed = try Vault.open(combination: P(2, 3, 8), environment: offline)
        try changed.changeCombination(to: P(4, 5, 10))
        XCTAssertFalse(try changed.attachCloud(cloud))
        XCTAssertTrue(changed.isEmpty)
    }

    func testDeletionSaysWhenDataIsStillThere() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)

        // The index cannot be removed: the vault is still there, and says so.
        environment.local.fault = { operation, id in operation == .remove && id == index }
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: file.id), Data("secret".utf8))
        XCTAssertThrowsError(try vault.relocate(to: .cloud)) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        XCTAssertEqual(vault.location, .local)
        XCTAssertEqual(environment.cloud?.blobCount, 2, "The copy stored in iCloud stays, to be folded in at the next opening")
        XCTAssertThrowsError(try environment.destroyAllData()) { XCTAssertEqual($0 as? VaultError, .deletionIncomplete) }

        // A file's data cannot be removed: the vault is gone, but not everything left storage.
        let again = try open(P(0, 1, 6))
        try again.importData(Data("more".utf8), name: "b.txt", parentID: nil)
        environment.local.fault = { operation, id in operation == .remove && id != index }
        XCTAssertThrowsError(try again.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionIncomplete) }
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
        environment.local.fault = nil
        try environment.destroyAllData()

        // An emptied vault whose index cannot be removed must not keep listing what was deleted.
        let regular = try open(P(2, 3, 8))
        let only = try regular.importData(Data("x".utf8), name: "x.txt", parentID: nil)
        environment.local.fault = { operation, _ in operation == .remove }
        try regular.delete(ids: [only.id])
        XCTAssertTrue(try open(P(2, 3, 8)).isEmpty)

        // The old combination must not keep opening the list of files after a change.
        environment.local.fault = nil
        let rekeyed = try open(P(3, 4, 9))
        try rekeyed.claim(as: .decoy)
        let kept = try rekeyed.importData(Data("kept".utf8), name: "k.txt", parentID: nil)
        environment.local.fault = { operation, _ in operation == .remove }
        try rekeyed.changeCombination(to: P(10, 11, 16))
        environment.local.fault = nil
        XCTAssertTrue(try open(P(3, 4, 9)).isEmpty)
        XCTAssertEqual(try open(P(10, 11, 16)).data(for: kept.id), Data("kept".utf8))
    }

    func testAFailedICloudMergeLeavesTheDeviceVaultReadable() throws {
        let inCloud = try open(P(0, 1, 6), new: .cloud)
        try inCloud.claim(as: .primary)
        let cloud = try XCTUnwrap(environment.cloud)
        let cloudIndex = try indexBlob(in: cloud)
        let first = try inCloud.importData(Data("first".utf8), name: "a.txt", parentID: nil)

        // Opened while iCloud is unreachable, and something is added on the device.
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let split = try Vault.open(combination: P(0, 1, 6), environment: offline)
        let second = try split.importData(Data("second".utf8), name: "b.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8)))
        let onDevice = environment.local.blobCount
        let inICloud = cloud.blobCount

        // iCloud arrives, but the merged index cannot be written there.
        cloud.fault = { operation, id in operation == .write && id == cloudIndex }
        XCTAssertThrowsError(try split.attachCloud(cloud))
        XCTAssertEqual(split.location, .local)
        XCTAssertEqual(try split.data(for: second.id), Data("second".utf8))
        XCTAssertEqual(split.thumbnailData(for: second.id), Data("t".utf8))
        XCTAssertEqual(environment.local.blobCount, onDevice, "The device keeps everything until the merge is stored")
        XCTAssertEqual(cloud.blobCount, inICloud, "Nothing is left behind in iCloud")
        XCTAssertEqual(try Vault.open(combination: P(0, 1, 6), environment: offline).data(for: second.id), Data("second".utf8))
        // Found at opening instead, it fails the same way and harms nothing.
        XCTAssertThrowsError(try open(P(0, 1, 6)))
        XCTAssertEqual(try Vault.open(combination: P(0, 1, 6), environment: offline).data(for: second.id), Data("second".utf8))
        XCTAssertEqual(environment.local.blobCount, onDevice)

        // Once iCloud can be written, the same open vault joins it.
        cloud.fault = nil
        XCTAssertTrue(try split.attachCloud(cloud))
        XCTAssertEqual(split.location, .cloud)
        XCTAssertEqual(try split.data(for: first.id), Data("first".utf8))
        XCTAssertEqual(try split.data(for: second.id), Data("second".utf8))
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(try open(P(0, 1, 6)).fileCount, 2)
    }

    /// A vault in iCloud holding "first" whose device copy, holding "second", has been folded in
    /// but could not be cleaned up: the device's index could be neither removed nor emptied, so
    /// it is still there with its blobs.
    private func mergedLeavingTheDeviceCopy(
        _ combination: Combination
    ) throws -> (vault: Vault, first: VaultEntry, second: VaultEntry, offline: VaultEnvironment, index: String) {
        let inCloud = try open(combination, new: .cloud)
        try inCloud.claim(as: .primary)
        let index = try indexBlob(in: try XCTUnwrap(environment.cloud))
        let first = try inCloud.importData(Data("first".utf8), name: "a.txt", parentID: nil)
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let split = try Vault.open(combination: combination, environment: offline)
        let second = try split.importData(Data("second".utf8), name: "b.txt", parentID: nil)

        environment.local.fault = { _, id in id == index }
        let joined = try open(combination)
        environment.local.fault = nil
        XCTAssertEqual(joined.location, .cloud)
        XCTAssertEqual(joined.fileCount, 2)
        XCTAssertEqual(environment.local.blobCount, 2, "The device's index and its one file are still there")
        return (joined, first, second, offline, index)
    }

    func testAVaultDeletedAfterAMergeLeftACopyBehindDoesNotReopen() throws {
        let (vault, first, second, offline, index) = try mergedLeavingTheDeviceCopy(P(0, 1, 6))
        XCTAssertEqual(try Vault.open(combination: P(0, 1, 6), environment: offline).data(for: second.id), Data("second".utf8))

        // While the vault's own index cannot be removed, nothing at all is deleted: not the copy
        // on the device either, which holds a file of its own by now.
        let copy = try Vault.open(combination: P(0, 1, 6), environment: offline)
        let only = try copy.importData(Data("only on the device".utf8), name: "c.txt", parentID: nil)
        let cloud = try XCTUnwrap(environment.cloud)
        cloud.fault = { operation, id in operation == .remove && id == index }
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        cloud.fault = nil
        XCTAssertEqual(try vault.data(for: first.id), Data("first".utf8), "Nothing was deleted")
        XCTAssertEqual(try Vault.open(combination: P(0, 1, 6), environment: offline).data(for: only.id), Data("only on the device".utf8))

        // While the copy on the device cannot be removed, the vault is not reported as deleted:
        // its own part is gone, and it goes on as the copy that is still there.
        environment.local.fault = { _, id in id == index }
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        environment.local.fault = nil
        XCTAssertEqual(cloud.blobCount, 0)
        XCTAssertEqual(vault.location, .local)
        XCTAssertNil(vault.entry(id: first.id))
        XCTAssertEqual(try vault.data(for: second.id), Data("second".utf8))
        XCTAssertEqual(try vault.data(for: only.id), Data("only on the device".utf8))

        try vault.destroy()
        XCTAssertFalse(try Vault.open(combination: P(0, 1, 6), environment: offline).isPersisted, "The device copy must not open again")
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(environment.cloud?.blobCount, 0)
    }

    func testACopyLeftBehindByAMergeIsNotFoldedInTwice() throws {
        let (vault, first, second, _, _) = try mergedLeavingTheDeviceCopy(P(0, 1, 6))
        // What is deleted or changed in iCloud afterwards must not come back from the old copy.
        try vault.delete(ids: [second.id])
        try vault.updateData(Data("first, changed".utf8), for: first.id)

        let reopened = try open(P(0, 1, 6))
        XCTAssertNil(reopened.entry(id: second.id))
        XCTAssertEqual(reopened.fileCount, 1)
        XCTAssertEqual(try reopened.data(for: first.id), Data("first, changed".utf8))
        XCTAssertEqual(environment.local.blobCount, 0, "The old copy is cleared away")
        XCTAssertEqual(try open(P(0, 1, 6)).fileCount, 1)
    }

    func testAnEditMadeOnACopyLeftBehindByAMergeIsKept() throws {
        let (_, first, second, offline, _) = try mergedLeavingTheDeviceCopy(P(0, 1, 6))
        // Offline again, the copy on the device is opened and a file in it is changed.
        let copy = try Vault.open(combination: P(0, 1, 6), environment: offline)
        try copy.updateData(Data("second, newer on the device".utf8), for: second.id)
        let third = try copy.importData(Data("third".utf8), name: "c.txt", parentID: nil)

        // Back online both versions of the changed file are there, and nothing else is lost.
        let reopened = try open(P(0, 1, 6))
        XCTAssertEqual(reopened.location, .cloud)
        XCTAssertEqual(reopened.fileCount, 4)
        XCTAssertEqual(try reopened.data(for: first.id), Data("first".utf8))
        XCTAssertEqual(try reopened.data(for: second.id), Data("second".utf8))
        XCTAssertEqual(try reopened.data(for: third.id), Data("third".utf8))
        let other = try XCTUnwrap(reopened.allEntries().first { $0.name == "b 2.txt" })
        XCTAssertEqual(try reopened.data(for: other.id), Data("second, newer on the device".utf8))
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(try open(P(0, 1, 6)).fileCount, 4)
    }

    func testACopyFoldedInMoreThanOnceNeverSharesItsDataBetweenTwoItems() throws {
        let (_, _, second, offline, index) = try mergedLeavingTheDeviceCopy(P(0, 1, 6))
        let stuck: (BlobStore.Operation, String) -> Bool = { _, id in id == index }

        // Offline, a file is changed in the copy; folded in, both versions are kept. The copy
        // cannot be cleared away this time either.
        try Vault.open(combination: P(0, 1, 6), environment: offline).updateData(Data("second, newer".utf8), for: second.id)
        environment.local.fault = stuck
        XCTAssertEqual(try open(P(0, 1, 6)).fileCount, 3)
        environment.local.fault = nil

        // Something unrelated changes in the copy, so it is folded in once more.
        try Vault.open(combination: P(0, 1, 6), environment: offline).importData(Data("unrelated".utf8), name: "z.txt", parentID: nil)
        environment.local.fault = stuck
        let joined = try open(P(0, 1, 6))
        environment.local.fault = nil
        XCTAssertEqual(joined.fileCount, 4, "The newer version must not be brought in a second time")

        // Deleting the newer version leaves everything else readable.
        let newer = try XCTUnwrap(joined.allEntries().first { $0.name == "b 2.txt" })
        XCTAssertEqual(try joined.data(for: newer.id), Data("second, newer".utf8))
        try joined.delete(ids: [newer.id])
        for entry in joined.allEntries() { XCTAssertNoThrow(try joined.data(for: entry.id), entry.name) }
        XCTAssertEqual(try joined.data(for: second.id), Data("second".utf8))
        XCTAssertEqual(joined.fileCount, 3)
    }

    func testAMoveToICloudThatCannotTakeTheDevicesIndexAwayLeavesBothCopiesWhole() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8)))
        let cloud = try XCTUnwrap(environment.cloud)

        // The index at the source cannot be removed. The one just stored in iCloud is not taken
        // away again: another device may have saved to it by then.
        environment.local.fault = { operation, id in operation == .remove && id == index }
        var withdrawing = false
        cloud.fault = { operation, id in
            if operation == .remove, id == index { withdrawing = true }
            return false
        }
        XCTAssertFalse(vault.hasCopyInCloud)
        XCTAssertThrowsError(try vault.relocate(to: .cloud)) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        XCTAssertFalse(withdrawing)
        environment.local.fault = nil
        cloud.fault = nil
        XCTAssertEqual(vault.location, .local)
        XCTAssertTrue(vault.hasCopyInCloud, "Which is what the user is told with the failure")
        XCTAssertEqual(try vault.data(for: file.id), Data("secret".utf8))

        // Seen without the device's copy, the destination is whole, not a list of missing files.
        let elsewhere = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("elsewhere")), cloud: cloud,
            installSecrets: environment.installSecrets, kdf: environment.kdf
        )
        let there = try Vault.open(combination: P(0, 1, 6), environment: elsewhere)
        XCTAssertEqual(try there.data(for: file.id), Data("secret".utf8))
        XCTAssertEqual(there.thumbnailData(for: file.id), Data("t".utf8))

        // The move is tried again and fails earlier this time: its index cannot be stored. The
        // copy that was already at the destination must stay whole.
        cloud.fault = { operation, id in operation == .write && id == index }
        XCTAssertThrowsError(try vault.relocate(to: .cloud))
        cloud.fault = nil
        XCTAssertEqual(vault.location, .local)
        XCTAssertEqual(try vault.data(for: file.id), Data("secret".utf8))
        let still = try Vault.open(combination: P(0, 1, 6), environment: elsewhere)
        XCTAssertEqual(try still.data(for: file.id), Data("secret".utf8))
        XCTAssertEqual(still.thumbnailData(for: file.id), Data("t".utf8))

        // Tried again once more, everything reaches iCloud, but the device's own index can be
        // neither removed nor emptied. A hideout that still opens on the device has not moved.
        environment.local.fault = { _, id in id == index }
        XCTAssertThrowsError(try vault.relocate(to: .cloud)) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        environment.local.fault = nil
        XCTAssertEqual(vault.location, .local)
        XCTAssertEqual(try vault.data(for: file.id), Data("secret".utf8))
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        XCTAssertEqual(try Vault.open(combination: P(0, 1, 6), environment: offline).data(for: file.id), Data("secret".utf8))

        // A third try goes through, leaving one copy with nothing extra.
        let added = try vault.importData(Data("added since".utf8), name: "b.txt", parentID: nil)
        try vault.relocate(to: .cloud)
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(cloud.blobCount, 4)
        XCTAssertFalse(vault.hasCopyInCloud, "It is the vault that is in iCloud now, not a copy")
        let joined = try open(P(0, 1, 6))
        XCTAssertEqual(joined.location, .cloud)
        XCTAssertEqual(joined.fileCount, 2)
        XCTAssertEqual(try joined.data(for: file.id), Data("secret".utf8))
        XCTAssertEqual(try joined.data(for: added.id), Data("added since".utf8))
    }

    func testMovingAgainKeepsWhatWasAddedToTheCopyAtTheDestination() throws {
        // A vault in iCloud whose move to the device could take neither index away.
        let vault = try open(P(0, 1, 6), new: .cloud)
        try vault.claim(as: .primary)
        let cloud = try XCTUnwrap(environment.cloud)
        let index = try indexBlob(in: cloud)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        cloud.fault = { operation, id in operation == .remove && id == index }
        var withdrawing = false
        environment.local.fault = { operation, id in
            guard id == index else { return false }
            if operation == .remove { withdrawing = true }
            return withdrawing
        }
        XCTAssertThrowsError(try vault.relocate(to: .local)) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        cloud.fault = nil
        environment.local.fault = nil
        XCTAssertEqual(vault.location, .cloud)

        // The copy on the device is used on its own, offline, and gains a file.
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let added = try Vault.open(combination: P(0, 1, 6), environment: offline)
            .importData(Data("only in the copy".utf8), name: "b.txt", parentID: nil)

        // The move is tried again from the vault in iCloud, and this time it goes through.
        try vault.relocate(to: .local)
        XCTAssertEqual(vault.location, .local)
        XCTAssertEqual(try vault.data(for: file.id), Data("secret".utf8))
        XCTAssertEqual(try vault.data(for: added.id), Data("only in the copy".utf8))
        XCTAssertEqual(cloud.blobCount, 0)
        XCTAssertEqual(environment.local.blobCount, 3)
        let reopened = try open(P(0, 1, 6))
        XCTAssertEqual(reopened.location, .local)
        XCTAssertEqual(reopened.fileCount, 2)
        XCTAssertEqual(try reopened.data(for: added.id), Data("only in the copy".utf8))
    }

    func testTwoCopiesLeftByAMoveBecomeOneVaultWhenBothAreInView() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8)))
        let cloud = try XCTUnwrap(environment.cloud)
        environment.local.fault = { operation, id in operation == .remove && id == index }
        var withdrawing = false
        cloud.fault = { operation, id in
            guard id == index else { return false }
            if operation == .remove { withdrawing = true }
            return withdrawing
        }
        XCTAssertThrowsError(try vault.relocate(to: .cloud)) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        environment.local.fault = nil
        cloud.fault = nil

        let joined = try open(P(0, 1, 6))
        XCTAssertEqual(joined.fileCount, 1)
        XCTAssertEqual(try joined.data(for: file.id), Data("secret".utf8))
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(cloud.blobCount, 3)
    }

    /// A vault whose change of combination was taken back while storage refused every removal and
    /// every write from then on, so that an index is left under the new combination too.
    private func leftOpeningWithBoth(
        _ old: Combination, _ new: Combination, inCloud: Bool = false
    ) throws -> (vault: Vault, file: VaultEntry, index: String, stray: String, link: String) {
        let store = inCloud ? try XCTUnwrap(environment.cloud) : environment.local
        let before = Set(try FileManager.default.contentsOfDirectory(atPath: store.root.path))
        let vault = try open(old, new: inCloud ? .cloud : .local)
        try vault.claim(as: .primary)
        let index = try XCTUnwrap(Set(try FileManager.default.contentsOfDirectory(atPath: store.root.path)).subtracting(before).first)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)

        var retiring = false
        // The last thing written before the old index is to go is the index for the new combination.
        // The last things written before the old index is to go are the blob holding the key
        // back to it and then the index for the new combination.
        var written: [String] = []
        store.fault = { operation, id in
            if operation == .remove, id == index { retiring = true }
            if !retiring, operation == .write, id != index { written.append(id) }
            return retiring
        }
        XCTAssertThrowsError(try vault.changeCombination(to: new)) { XCTAssertEqual($0 as? VaultError, .bothCombinationsOpen) }
        XCTAssertTrue(try open(new).isPersisted, "This is the state the error reports")
        XCTAssertEqual(try vault.data(for: file.id), Data("secret".utf8))
        store.fault = nil
        let stray = try XCTUnwrap(written.last)
        let link = try XCTUnwrap(written.dropLast().last)
        return (vault, file, index, stray, link)
    }

    func testAnIndexLeftUnderTheNewCombinationIsRemovedAsSoonAsStorageAllows() throws {
        // By the next change saved in the open vault.
        let (first, file, _, _, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        try first.rename(id: file.id, to: "b.txt")
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted, "The new combination must open nothing")
        XCTAssertEqual(try open(P(0, 1, 6)).entry(id: file.id)?.name, "b.txt")

        // By the next opening, even though nothing could be written once storage began to fail:
        // what was about to be written had been noted before.
        let (_, other, _, _, _) = try leftOpeningWithBoth(P(5, 6, 11), P(7, 8, 13))
        let reopened = try open(P(5, 6, 11))
        XCTAssertFalse(try open(P(7, 8, 13)).isPersisted)
        XCTAssertEqual(try reopened.data(for: other.id), Data("secret".utf8))

        // By trying the change again, which then goes through.
        let (third, last, _, _, _) = try leftOpeningWithBoth(P(10, 11, 16), P(12, 13, 18))
        try third.changeCombination(to: P(12, 13, 18))
        XCTAssertFalse(try open(P(10, 11, 16)).isPersisted)
        XCTAssertEqual(try open(P(12, 13, 18)).data(for: last.id), Data("secret".utf8))
    }

    func testCleaningUpAfterACombinationChangeNeverTouchesAVaultMadeLater() throws {
        let (_, file, index, _, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // At the next opening the stray index is removed, but the vault cannot save that it was.
        environment.local.fault = { operation, id in operation == .write && id == index }
        _ = try open(P(0, 1, 6))
        environment.local.fault = nil
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)

        // The combination is free again, and a new vault is made under it.
        let fresh = try open(P(2, 3, 8))
        let mine = try fresh.importData(Data("another vault".utf8), name: "x.txt", parentID: nil)

        // The first vault still carries its note. It must see that what is there now is not
        // what the note was about.
        let original = try open(P(0, 1, 6))
        XCTAssertEqual(try open(P(2, 3, 8)).data(for: mine.id), Data("another vault".utf8))
        XCTAssertThrowsError(try original.changeCombination(to: P(2, 3, 8))) { XCTAssertEqual($0 as? VaultError, .combinationInUse) }
        XCTAssertEqual(try open(P(2, 3, 8)).data(for: mine.id), Data("another vault".utf8))
        try original.destroy()
        XCTAssertEqual(try open(P(2, 3, 8)).data(for: mine.id), Data("another vault".utf8))
        XCTAssertEqual(try open(P(2, 3, 8)).fileCount, 1)
        _ = file
    }

    func testTheCopyLeftByAnUnfinishedCombinationChangeOpensTheOriginal() throws {
        let (_, file, _, stray, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // Storage still will not let the stray index go, and the hideout is used through the new
        // combination. Both indexes list the same files: an edit must not pull one from under
        // the other.
        environment.local.fault = { _, id in id == stray }
        let viaNew = try open(P(2, 3, 8))
        try viaNew.updateData(Data("changed through the new combination".utf8), for: file.id)
        let added = try viaNew.importData(Data("added through it".utf8), name: "b.txt", parentID: nil)
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: file.id), Data("changed through the new combination".utf8))
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: added.id), Data("added through it".utf8))
        XCTAssertEqual(try open(P(2, 3, 8)).data(for: file.id), Data("changed through the new combination".utf8))
        environment.local.fault = nil

        // Once storage allows, the stray index goes and one combination is left.
        _ = try open(P(0, 1, 6))
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)
        let original = try open(P(0, 1, 6))
        XCTAssertEqual(original.fileCount, 2)
        for entry in original.allEntries() { XCTAssertNoThrow(try original.data(for: entry.id), entry.name) }
    }

    func testTheCopyLeftByAnUnfinishedChangeLeadsToTheOriginalWhenICloudArrivesLate() throws {
        let (_, file, _, stray, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud: true)
        let cloud = try XCTUnwrap(environment.cloud)
        cloud.fault = { _, id in id == stray }

        // The new combination is entered while iCloud is away: an empty hideout, to which
        // something is added. Then iCloud arrives with the copy the change left behind.
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let late = try Vault.open(combination: P(2, 3, 8), environment: offline)
        XCTAssertFalse(late.isPersisted)
        let added = try late.importData(Data("added before iCloud came".utf8), name: "b.txt", parentID: nil)
        XCTAssertTrue(try late.attachCloud(cloud))
        try late.updateData(Data("changed through the new combination".utf8), for: file.id)
        cloud.fault = nil

        // It became the original hideout: one list of the files, with nothing pulled from under it.
        let original = try open(P(0, 1, 6))
        XCTAssertEqual(try original.data(for: file.id), Data("changed through the new combination".utf8))
        XCTAssertEqual(try original.data(for: added.id), Data("added before iCloud came".utf8))
        for entry in original.allEntries() { XCTAssertNoThrow(try original.data(for: entry.id), entry.name) }
        XCTAssertEqual(environment.local.blobCount, 0, "What was added on the device moved into the hideout")
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)
    }

    func testAnOriginalThatCannotBeReadIsNotGuessedAway() throws {
        try XCTSkipIf(getuid() == 0, "Permissions do not hold back the superuser")
        let (_, file, index, stray, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        environment.local.fault = { _, id in id == stray }
        let path = environment.local.url(for: index).path
        let restore = { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path) }
        defer { _ = restore() }

        // For a while the original's index is there but cannot be read. Whether the change
        // finished cannot be told, so the copy is not opened as a hideout of its own.
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: path)
        XCTAssertThrowsError(try open(P(2, 3, 8)))
        _ = restore()

        let viaNew = try open(P(2, 3, 8))
        try viaNew.updateData(Data("changed".utf8), for: file.id)
        environment.local.fault = nil
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: file.id), Data("changed".utf8))
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)
    }

    func testWhatWasAddedOfflineUnderTheNewCombinationJoinsTheOriginalAtTheNextOpening() throws {
        let (_, file, _, stray, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud: true)
        let cloud = try XCTUnwrap(environment.cloud)
        cloud.fault = { _, id in id == stray }

        // Offline, the new combination opens an empty hideout and a file is added to it. That
        // index on the device carries no mark; the copy in iCloud does.
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let added = try Vault.open(combination: P(2, 3, 8), environment: offline)
            .importData(Data("added offline".utf8), name: "b.txt", parentID: nil)

        // Opened again with iCloud in view, it is the original hideout, with the addition in it.
        let both = try open(P(2, 3, 8))
        XCTAssertEqual(try both.data(for: added.id), Data("added offline".utf8))
        try both.updateData(Data("changed through the new combination".utf8), for: file.id)
        cloud.fault = nil

        let original = try open(P(0, 1, 6))
        XCTAssertEqual(original.fileCount, 2)
        XCTAssertEqual(try original.data(for: file.id), Data("changed through the new combination".utf8))
        XCTAssertEqual(try original.data(for: added.id), Data("added offline".utf8))
        for entry in original.allEntries() { XCTAssertNoThrow(try original.data(for: entry.id), entry.name) }
        XCTAssertEqual(environment.local.blobCount, 0)
    }

    func testAKeyBlobThatCannotBeReadDoesNotMakeAnUnfinishedChangeLookFinished() throws {
        try XCTSkipIf(getuid() == 0, "Permissions do not hold back the superuser")
        let (_, file, _, stray, link) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        environment.local.fault = { _, id in id == stray }
        let path = environment.local.url(for: link).path
        let restore = { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path) }
        defer { _ = restore() }

        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: path)
        XCTAssertThrowsError(try open(P(2, 3, 8)), "The copy must not open as a hideout of its own")
        _ = restore()

        let viaNew = try open(P(2, 3, 8))
        try viaNew.updateData(Data("changed".utf8), for: file.id)
        environment.local.fault = nil
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: file.id), Data("changed".utf8))
    }

    func testAKeyBlobThatOutlivesAFinishedChangeIsDestroyedLater() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)

        // The change goes through, but the blob with the key to the old index can be neither
        // removed nor overwritten.
        var retired = false
        var link: String?
        environment.local.fault = { operation, id in
            if operation == .remove, id == index {
                retired = true
                return false
            }
            guard retired else { return false }
            if link == nil, operation == .remove { link = id }
            return id == link
        }
        try vault.changeCombination(to: P(2, 3, 8))
        environment.local.fault = nil
        let kept = try XCTUnwrap(link)
        XCTAssertTrue(environment.local.exists(kept), "This is the state to recover from")

        // Any later save, or the next opening, finishes the job.
        try vault.rename(id: file.id, to: "b.txt")
        XCTAssertTrue(environment.local.isAbsent(kept))
        XCTAssertEqual(environment.local.blobCount, 2)
        XCTAssertEqual(try open(P(2, 3, 8)).entry(id: file.id)?.name, "b.txt")
    }

    private func keys(_ combination: Combination, in environment: VaultEnvironment? = nil) throws -> VaultKeys {
        let environment = environment ?? self.environment!
        return VaultKeys(master: try KeyDerivation.masterKey(
            combination: combination, installSecret: environment.installSecrets[0], parameters: environment.kdf
        ))
    }

    func testAKeyBlobOnOneDeviceIsNotSettledByAnother() throws {
        let deviceA = VaultEnvironment(
            local: environment.local, cloud: environment.cloud, installSecrets: environment.installSecrets,
            kdf: environment.kdf, deviceID: "A"
        )
        let vault = try Vault.open(combination: P(0, 1, 6), environment: deviceA)
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        var retired = false
        var link: String?
        environment.local.fault = { operation, id in
            if operation == .remove, id == index {
                retired = true
                return false
            }
            guard retired else { return false }
            if link == nil, operation == .remove { link = id }
            return id == link
        }
        try vault.changeCombination(to: P(2, 3, 8))
        environment.local.fault = nil
        let kept = try XCTUnwrap(link)
        // The key blob is on device A. The hideout moves to iCloud before anything else is saved.
        try vault.relocate(to: .cloud)

        // Device B opens and changes it. Its own store has no such blob, which settles nothing.
        let deviceB = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("deviceB")), cloud: environment.cloud,
            installSecrets: environment.installSecrets, kdf: environment.kdf, deviceID: "B"
        )
        let onB = try Vault.open(combination: P(2, 3, 8), environment: deviceB)
        try onB.rename(id: file.id, to: "b.txt")
        let newKeys = try keys(P(2, 3, 8))
        let cloud = try XCTUnwrap(environment.cloud)
        let stored = try VaultIndex.decode(BlobCipher.decrypt(try cloud.read(newKeys.locator), key: newKeys.indexKey))
        XCTAssertNotNil(stored.supersedes, "The mark stays until device A has destroyed its blob")

        // On device A the next opening does it.
        _ = try Vault.open(combination: P(2, 3, 8), environment: deviceA)
        XCTAssertTrue(environment.local.isAbsent(kept))
        let after = try VaultIndex.decode(BlobCipher.decrypt(try cloud.read(newKeys.locator), key: newKeys.indexKey))
        XCTAssertNil(after.supersedes)
    }

    func testATakenBackChangeKeepsTryingToDestroyItsKeyBlob() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        // The old index can be neither removed nor emptied, so the change is taken back. The new
        // index goes, but the blob with the key to the old one can be neither removed nor
        // overwritten.
        var retiring = false
        var written: [String] = []
        environment.local.fault = { operation, id in
            if operation == .remove, id == index { retiring = true }
            if !retiring, operation == .write, id != index { written.append(id) }
            if retiring, id == index { return true }
            if retiring, written.count >= 2, id == written[written.count - 2] { return true }
            return false
        }
        XCTAssertThrowsError(try vault.changeCombination(to: P(2, 3, 8))) { XCTAssertEqual($0 as? VaultError, .combinationNotChanged) }
        environment.local.fault = nil
        let link = written[written.count - 2]
        XCTAssertTrue(environment.local.exists(link))
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)

        // The next save finishes it.
        try vault.rename(id: file.id, to: "b.txt")
        XCTAssertTrue(environment.local.isAbsent(link))
        XCTAssertEqual(try open(P(0, 1, 6)).entry(id: file.id)?.name, "b.txt")
        XCTAssertEqual(environment.local.blobCount, 2)
    }

    /// Reads, changes and writes back the index stored under `combination` in `store`.
    private func rewriteIndex(_ combination: Combination, in store: BlobStore, _ change: (inout VaultIndex) -> Void) throws {
        let keys = try keys(combination)
        var stored = try VaultIndex.decode(BlobCipher.decrypt(try store.read(keys.locator), key: keys.indexKey))
        change(&stored)
        try store.write(BlobCipher.encrypt(try stored.encoded(), key: keys.indexKey), id: keys.locator)
    }

    private func storedIndex(_ combination: Combination, in store: BlobStore) throws -> VaultIndex {
        let keys = try keys(combination)
        return try VaultIndex.decode(BlobCipher.decrypt(try store.read(keys.locator), key: keys.indexKey))
    }

    /// The blob that holds `entry`'s contents, as the index stored under `combination` in `store`
    /// lists it. A merge writes the iCloud index twice: once to note what it is about to copy,
    /// and once to store the merged index. Once this blob is in iCloud, the next write is the
    /// second of the two.
    private func contents(of entry: VaultEntry, under combination: Combination, in store: BlobStore) throws -> String {
        try XCTUnwrap(try storedIndex(combination, in: store).entries[entry.id]?.blobID)
    }

    /// A vault whose change of combination was taken back while the key blob it had written could
    /// be neither removed nor overwritten. Returns the blob's identifier.
    private func takenBackWithKeyBlobLeft(
        _ old: Combination, _ new: Combination, in environment: VaultEnvironment? = nil
    ) throws -> (vault: Vault, file: VaultEntry, link: String, fault: (BlobStore.Operation, String) -> Bool) {
        let vault = try Vault.open(combination: old, environment: environment ?? self.environment)
        try vault.claim(as: .primary)
        let index = try indexBlob(in: self.environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        var retiring = false
        var written: [String] = []
        var link: String?
        self.environment.local.fault = { operation, id in
            if operation == .remove, id == index { retiring = true }
            if !retiring, operation == .write, id != index { written.append(id) }
            if retiring, id == index { return true }
            if retiring, link == nil, written.count >= 2 { link = written[written.count - 2] }
            return id == link
        }
        XCTAssertThrowsError(try vault.changeCombination(to: new)) { XCTAssertEqual($0 as? VaultError, .combinationNotChanged) }
        let kept = try XCTUnwrap(link)
        self.environment.local.fault = nil
        return (vault, file, kept, { _, id in id == kept })
    }

    func testADamagedKeyBlobDoesNotBlockDeletion() throws {
        let (_, _, link, _) = try takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8))
        try environment.local.write(SecureRandom.data(count: 40), id: link)
        try open(P(0, 1, 6)).destroy()
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
    }

    func testANoteAboutAKeyBlobOnOneDeviceIsKeptOnAnother() throws {
        let deviceA = VaultEnvironment(
            local: environment.local, cloud: environment.cloud, installSecrets: environment.installSecrets,
            kdf: environment.kdf, deviceID: "A"
        )
        let (vault, file, link, fault) = try takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8), in: deviceA)
        environment.local.fault = fault
        try vault.relocate(to: .cloud)
        let cloud = try XCTUnwrap(environment.cloud)

        // Device B opens and changes it: its own store has no such blob, which settles nothing.
        let deviceB = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("deviceB")), cloud: cloud,
            installSecrets: environment.installSecrets, kdf: environment.kdf, deviceID: "B"
        )
        try Vault.open(combination: P(0, 1, 6), environment: deviceB).rename(id: file.id, to: "b.txt")
        XCTAssertEqual(try storedIndex(P(0, 1, 6), in: cloud).unretired?.count, 1, "The note stays for device A")

        // Device A, once storage lets it, finishes the job.
        environment.local.fault = nil
        try Vault.open(combination: P(0, 1, 6), environment: deviceA).rename(id: file.id, to: "c.txt")
        XCTAssertTrue(environment.local.isAbsent(link))
        XCTAssertNil(try storedIndex(P(0, 1, 6), in: cloud).unretired)
    }

    func testAPendingKeyBlobSurvivesAnotherChangeOfCombination() throws {
        let (vault, file, link, fault) = try takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8))
        // While the blob is still stuck, the hideout changes to yet another combination.
        environment.local.fault = fault
        try vault.changeCombination(to: P(5, 6, 11))
        environment.local.fault = nil
        XCTAssertTrue(environment.local.exists(link))

        // The blob holds the key the hideout had before; it is still recognised as its own.
        try vault.rename(id: file.id, to: "b.txt")
        XCTAssertTrue(environment.local.isAbsent(link))
        XCTAssertEqual(try open(P(5, 6, 11)).entry(id: file.id)?.name, "b.txt")
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)
    }

    func testALiveKeyBlobHoldsUpDeletion() throws {
        let (_, file, link, fault) = try takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8))
        // The blob still holds this hideout's key and cannot be destroyed: that key would open
        // anything made under the old combination later, so the hideout is not reported gone.
        environment.local.fault = fault
        let vault = try open(P(0, 1, 6))
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        environment.local.fault = nil
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: file.id), Data("secret".utf8), "Nothing was deleted")

        try open(P(0, 1, 6)).destroy()
        XCTAssertTrue(environment.local.isAbsent(link))
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
    }

    func testAKeyBlobThatCannotBeReadHoldsUpDeletion() throws {
        try XCTSkipIf(getuid() == 0, "Permissions do not hold back the superuser")
        let (_, file, link, _) = try takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8))
        // For a while the blob is there but cannot be read: it may still hold the key.
        let path = environment.local.url(for: link).path
        let restore = { try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path) }
        defer { _ = restore() }
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: path)
        XCTAssertThrowsError(try open(P(0, 1, 6)).destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        _ = restore()
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: file.id), Data("secret".utf8), "Nothing was deleted")

        try open(P(0, 1, 6)).destroy()
        XCTAssertTrue(environment.local.isAbsent(link))
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
    }

    func testTheKeyBlobOfAFinishedChangeHoldsUpDeletion() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        // The change goes through, but the blob with the key to the old index can be neither
        // removed nor overwritten: the mark on the new index is all that records it.
        var retired = false
        var link: String?
        let stuck: (BlobStore.Operation, String) -> Bool = { operation, id in
            if operation == .remove, id == index {
                retired = true
                return false
            }
            guard retired else { return false }
            if link == nil, operation == .remove { link = id }
            return id == link
        }
        environment.local.fault = stuck
        try vault.changeCombination(to: P(2, 3, 8))
        let kept = try XCTUnwrap(link)
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        environment.local.fault = nil
        XCTAssertEqual(try vault.data(for: file.id), Data("secret".utf8), "Nothing was deleted")
        XCTAssertTrue(environment.local.exists(kept))

        try vault.destroy()
        XCTAssertTrue(environment.local.isAbsent(kept))
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)
    }

    /// Lets the old index of a change go, then holds on to the next blob removed after it: the
    /// change's key blob, which can then be neither removed nor overwritten.
    private final class StuckLink {
        var id: String?
        private var retired = false

        func fault(after index: String) -> (BlobStore.Operation, String) -> Bool {
            { [self] operation, blob in
                if operation == .remove, blob == index {
                    retired = true
                    return false
                }
                guard retired else { return false }
                if id == nil, operation == .remove { id = blob }
                return blob == id
            }
        }
    }

    func testEmptyingAVaultKeepsTheRecordOfAKeyBlobStillToBeDestroyed() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        try vault.setKind(.regular)
        let link = StuckLink()
        environment.local.fault = link.fault(after: index)
        try vault.changeCombination(to: P(2, 3, 8))
        let kept = try XCTUnwrap(link.id)

        // Emptied, a regular hideout goes away, but its index is the only record of the key blob.
        try vault.delete(ids: [file.id])
        XCTAssertNil(vault.identity, "An emptied hideout keeps nothing aside")
        XCTAssertTrue(try open(P(2, 3, 8)).isPersisted, "The index stays while the key blob does")
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }

        // Once storage lets go, opening destroys the blob, and the empty hideout goes with it.
        environment.local.fault = nil
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)
        XCTAssertTrue(environment.local.isAbsent(kept))
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)
    }

    func testAnEmptiedVaultWhoseIndexStaysDoesNotGetItsIdentityBack() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        try vault.setKind(.regular)
        let identity = try XCTUnwrap(vault.identity)
        let link = StuckLink()
        environment.local.fault = link.fault(after: index)
        try vault.changeCombination(to: P(2, 3, 8))
        try vault.delete(ids: [file.id])

        // What is added under the combination next makes another vault, in this session or a later
        // one, and the record of the key blob stays with it.
        let next = try open(P(2, 3, 8))
        XCTAssertNil(next.identity)
        try next.importData(Data("y".utf8), name: "y.txt", parentID: nil)
        XCTAssertNotNil(next.identity)
        XCTAssertFalse(next.identities.contains(identity))
        XCTAssertFalse(try open(P(2, 3, 8)).identities.contains(identity))
        XCTAssertNotNil(try storedIndex(P(2, 3, 8), in: environment.local).supersedes)
        XCTAssertThrowsError(try next.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        environment.local.fault = nil
        try next.destroy()
        XCTAssertEqual(environment.local.blobCount, 0)
    }

    func testAMergeKeepsTheRecordOfTheDevicesKeyBlob() throws {
        // On this device, a change of combination whose key blob could not be destroyed.
        let cloud = try XCTUnwrap(environment.cloud)
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf, deviceID: "A")
        let here = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: environment.installSecrets, kdf: environment.kdf, deviceID: "A")
        let device = try Vault.open(combination: P(0, 1, 6), environment: offline)
        try device.claim(as: .primary)
        let deviceIndex = try indexBlob(in: environment.local)
        let mine = try device.importData(Data("mine".utf8), name: "a.txt", parentID: nil)
        let onDevice = StuckLink()
        environment.local.fault = onDevice.fault(after: deviceIndex)
        try device.changeCombination(to: P(2, 3, 8))
        let deviceLink = try XCTUnwrap(onDevice.id)

        // In iCloud, a hideout made on another device under the same combination, by a change of
        // its own whose key blob could not be destroyed either.
        let elsewhere = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("other")), cloud: cloud,
            installSecrets: environment.installSecrets, kdf: environment.kdf, deviceID: "B"
        )
        let other = try Vault.open(combination: P(4, 5, 10), environment: elsewhere, newVaultLocation: .cloud)
        try other.claim(as: .primary)
        let cloudIndex = try indexBlob(in: cloud)
        let theirs = try other.importData(Data("theirs".utf8), name: "b.txt", parentID: nil)
        let inCloud = StuckLink()
        cloud.fault = inCloud.fault(after: cloudIndex)
        try other.changeCombination(to: P(2, 3, 8))
        let cloudLink = try XCTUnwrap(inCloud.id)
        XCTAssertEqual(deviceLink, cloudLink, "Found through the same combination, in two stores")

        // The two become one, which knows of both key blobs.
        let merged = try Vault.open(combination: P(2, 3, 8), environment: here)
        XCTAssertEqual(merged.fileCount, 2)
        let stored = try storedIndex(P(2, 3, 8), in: cloud)
        XCTAssertEqual(stored.supersedes?.linkAt, .cloud)
        XCTAssertEqual(stored.unretired?.map(\.location), [.local])
        // Either one holds up deletion.
        XCTAssertThrowsError(try merged.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        cloud.fault = nil
        XCTAssertThrowsError(try merged.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        XCTAssertEqual(try merged.data(for: mine.id), Data("mine".utf8), "Nothing was deleted")
        XCTAssertEqual(try merged.data(for: theirs.id), Data("theirs".utf8))

        // The note follows the hideout to another combination, and leads to the blob from there.
        XCTAssertNoThrow(try Vault.open(combination: P(2, 3, 8), environment: here).changeCombination(to: P(6, 7, 12)))
        XCTAssertTrue(environment.local.exists(deviceLink))
        XCTAssertTrue(cloud.isAbsent(cloudLink))
        environment.local.fault = nil
        try Vault.open(combination: P(6, 7, 12), environment: here).destroy()
        XCTAssertTrue(environment.local.isAbsent(deviceLink))
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(cloud.blobCount, 0)
    }

    func testAMoveOntoACopyKeepsTheRecordOfTheDevicesKeyBlob() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        try vault.importData(Data("here".utf8), name: "a.txt", parentID: nil)
        let link = StuckLink()
        environment.local.fault = link.fault(after: index)
        try vault.changeCombination(to: P(2, 3, 8))
        let kept = try XCTUnwrap(link.id)

        // A copy of the hideout turns up in iCloud, and the open one is moved there.
        let cloud = try XCTUnwrap(environment.cloud)
        let elsewhere = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("other")), cloud: cloud,
            installSecrets: environment.installSecrets, kdf: environment.kdf
        )
        try Vault.open(combination: P(2, 3, 8), environment: elsewhere, newVaultLocation: .cloud)
            .importData(Data("there".utf8), name: "b.txt", parentID: nil)
        try vault.relocate(to: .cloud)
        XCTAssertEqual(vault.fileCount, 2)
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        XCTAssertEqual(try storedIndex(P(2, 3, 8), in: cloud).unretired?.count, 1)

        environment.local.fault = nil
        try vault.destroy()
        XCTAssertTrue(environment.local.isAbsent(kept))
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(cloud.blobCount, 0)
    }

    func testAChangeOfCombinationWaitsForTheKeyBlobOfTheLastOne() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        let link = StuckLink()
        environment.local.fault = link.fault(after: index)
        try vault.changeCombination(to: P(2, 3, 8))
        let kept = try XCTUnwrap(link.id)

        // A second change would replace the mark that records the first one's key blob.
        XCTAssertThrowsError(try vault.changeCombination(to: P(4, 5, 10))) {
            XCTAssertEqual($0 as? VaultError, .combinationNotChanged)
        }
        XCTAssertFalse(try open(P(4, 5, 10)).isPersisted)
        XCTAssertEqual(try open(P(2, 3, 8)).data(for: file.id), Data("secret".utf8))

        environment.local.fault = nil
        try vault.changeCombination(to: P(4, 5, 10))
        XCTAssertTrue(environment.local.isAbsent(kept))
        XCTAssertEqual(try open(P(4, 5, 10)).data(for: file.id), Data("secret".utf8))
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)
    }

    func testAMergedVaultAnswersToTheIdentitiesOfBothCopies() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        // Offline on this device, and on another device in iCloud, the same combination gets a
        // hideout of its own, each with its own identity.
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let here = try Vault.open(combination: P(0, 1, 6), environment: offline)
        try here.importData(Data("here".utf8), name: "a.txt", parentID: nil)
        let hereIdentity = try XCTUnwrap(here.identity)
        let elsewhere = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("other")), cloud: cloud,
            installSecrets: environment.installSecrets, kdf: environment.kdf
        )
        let there = try Vault.open(combination: P(0, 1, 6), environment: elsewhere)
        try there.claim(as: .primary)
        try there.relocate(to: .cloud)
        try there.importData(Data("there".utf8), name: "b.txt", parentID: nil)
        let thereIdentity = try XCTUnwrap(there.identity)
        XCTAssertNotEqual(hereIdentity, thereIdentity)

        let merged = try open(P(0, 1, 6))
        XCTAssertEqual(merged.fileCount, 2)
        XCTAssertEqual(merged.identities, [hereIdentity, thereIdentity])
        XCTAssertEqual(try open(P(0, 1, 6)).identities, [hereIdentity, thereIdentity])
    }

    func testAVaultHasAnIdentityOfItsOwn() throws {
        let vault = try open(P(0, 1, 6))
        XCTAssertNil(vault.identity, "Nothing stored, nothing that would find it again")
        XCTAssertTrue(vault.identities.isEmpty)
        let file = try vault.importData(Data("x".utf8), name: "x.txt", parentID: nil)
        let identity = try XCTUnwrap(vault.identity)
        XCTAssertEqual(vault.identities, [identity])
        XCTAssertEqual(try open(P(0, 1, 6)).identity, identity)
        try vault.changeCombination(to: P(2, 3, 8))
        XCTAssertEqual(try open(P(2, 3, 8)).identity, identity, "Still the same vault")

        // Emptied, a regular vault is no longer stored, and opened again it would be a new one.
        try vault.delete(ids: [file.id])
        XCTAssertNil(vault.identity)
        XCTAssertTrue(vault.identities.isEmpty)

        let next = try open(P(2, 3, 8))
        try next.importData(Data("y".utf8), name: "y.txt", parentID: nil)
        XCTAssertNotEqual(next.identity, identity, "A vault made later under the same combination is another one")
        try next.destroy()
        XCTAssertNil(next.identity)
        try next.importData(Data("z".utf8), name: "z.txt", parentID: nil)
        XCTAssertNotEqual(try open(P(2, 3, 8)).identity, identity)
    }

    func testAPictureSharedAsAnArchivedObjectIsUnwrapped() throws {
        // As UIKit archives a UIImage: the encoded picture under "UIImageData", with other
        // objects beside it that must not be needed to get it out.
        let png = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) + Data(repeating: 1, count: 300)
        let archiver = NSKeyedArchiver(requiringSecureCoding: true)
        archiver.setClassName("UIImage", for: FakeUIImage.self)
        archiver.setClassName("UITraitCollection", for: FakeTraits.self)
        archiver.encode(FakeUIImage(data: png), forKey: NSKeyedArchiveRootObjectKey)
        archiver.finishEncoding()
        let archive = archiver.encodedData

        XCTAssertEqual(FileContent.archivedImageData(archive), png)
        XCTAssertEqual(FileContent.fileExtension(forHead: png), "png")
        XCTAssertEqual(FileContent.fileExtension(forHead: Data([0xFF, 0xD8, 0xFF, 0xE0]) + Data(count: 12)), "jpg")
        // Anything else is left alone.
        XCTAssertNil(FileContent.archivedImageData(png))
        XCTAssertNil(FileContent.archivedImageData(try PropertyListSerialization.data(fromPropertyList: ["a": 1], format: .binary, options: 0)))
        XCTAssertNil(FileContent.archivedImageData(Data("bplist00 but not really".utf8)))
    }

    func testADamagedKeyBlobDoesNotMakeAnUnfinishedChangeLookFinished() throws {
        let (_, file, _, stray, link) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // The blob reads, but is not what was written: neither the key nor the retired marker.
        try environment.local.write(Data(repeating: 7, count: 80), id: link)
        environment.local.fault = { _, id in id == stray }
        XCTAssertThrowsError(try open(P(2, 3, 8)), "The copy must not open as a hideout of its own")
        environment.local.fault = nil
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: file.id), Data("secret".utf8))
    }

    func testAKeyBlobLeftBehindByAMoveIsDestroyedWhereItWasWritten() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        // The change goes through, but its key blob can be neither removed nor overwritten.
        var retired = false
        var link: String?
        environment.local.fault = { operation, id in
            if operation == .remove, id == index {
                retired = true
                return false
            }
            guard retired else { return false }
            if link == nil, operation == .remove { link = id }
            return id == link
        }
        try vault.changeCombination(to: P(2, 3, 8))
        environment.local.fault = nil
        let kept = try XCTUnwrap(link)

        // The hideout moves to iCloud before anything else is saved. The blob stays behind on
        // the device, and that is where the next save must destroy it.
        try vault.relocate(to: .cloud)
        XCTAssertTrue(environment.local.exists(kept))
        try vault.rename(id: file.id, to: "b.txt")
        XCTAssertTrue(environment.local.isAbsent(kept))
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(try open(P(2, 3, 8)).entry(id: file.id)?.name, "b.txt")
    }

    func testAKeyBlobThatOutlivesAFinishedChangeIsDestroyedAtTheNextOpening() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        var retired = false
        var link: String?
        environment.local.fault = { operation, id in
            if operation == .remove, id == index {
                retired = true
                return false
            }
            guard retired else { return false }
            if link == nil, operation == .remove { link = id }
            return id == link
        }
        try vault.changeCombination(to: P(2, 3, 8))
        environment.local.fault = nil
        let kept = try XCTUnwrap(link)

        let reopened = try open(P(2, 3, 8))
        XCTAssertTrue(environment.local.isAbsent(kept))
        XCTAssertEqual(try reopened.data(for: file.id), Data("secret".utf8))
        XCTAssertEqual(environment.local.blobCount, 2)
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
    }

    func testAMarkLeftOnAFinishedChangeNeverLeadsToAVaultMadeLater() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        // The change goes through, but the last write, which drops the new index's mark of
        // where it came from, fails.
        var retired = false
        environment.local.fault = { operation, id in
            if operation == .remove, id == index {
                retired = true
                return false
            }
            return retired && operation == .write
        }
        try vault.changeCombination(to: P(2, 3, 8))
        environment.local.fault = nil
        XCTAssertTrue(retired)

        // The new index still says where it came from, but holds no key to it, and the blob that
        // held the key during the change is gone: nothing can open what the old combination is
        // given to next.
        let newKeys = VaultKeys(master: try KeyDerivation.masterKey(
            combination: P(2, 3, 8), installSecret: environment.installSecrets[0], parameters: environment.kdf
        ))
        let stored = try VaultIndex.decode(BlobCipher.decrypt(try environment.local.read(newKeys.locator), key: newKeys.indexKey))
        XCTAssertEqual(stored.supersedes?.locator, index)
        XCTAssertEqual(environment.local.blobCount, 2, "The index and the file, and no key left lying about")

        // The old combination is free, and a new vault is made under it.
        let other = try open(P(0, 1, 6))
        XCTAssertFalse(other.isPersisted)
        let theirs = try other.importData(Data("another vault".utf8), name: "x.txt", parentID: nil)

        // Each combination opens its own vault.
        let changed = try open(P(2, 3, 8))
        XCTAssertEqual(changed.fileCount, 1)
        XCTAssertEqual(try changed.data(for: file.id), Data("secret".utf8))
        XCTAssertNil(changed.entry(id: theirs.id))
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: theirs.id), Data("another vault".utf8))
        try changed.rename(id: file.id, to: "b.txt")
        XCTAssertEqual(try open(P(2, 3, 8)).entry(id: file.id)?.name, "b.txt")
        XCTAssertEqual(try open(P(0, 1, 6)).fileCount, 1)
    }

    func testAPlaceholderLeftWhereAnIndexCouldNotBeRemovedReservesNothing() throws {
        let regular = try open(P(2, 3, 8))
        let only = try regular.importData(Data("x".utf8), name: "x.txt", parentID: nil)
        environment.local.fault = { operation, _ in operation == .remove }
        try regular.delete(ids: [only.id])
        environment.local.fault = nil
        XCTAssertEqual(environment.local.blobCount, 2, "An emptied index and the blob that could not be removed")

        // Another vault can take the combination.
        let vault = try open(P(0, 1, 6))
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        try vault.changeCombination(to: P(2, 3, 8))
        XCTAssertEqual(try open(P(2, 3, 8)).data(for: file.id), Data("secret".utf8))
        try open(P(2, 3, 8)).changeCombination(to: P(0, 1, 6))

        // And by itself it opens as a combination that was never used, and is dropped.
        environment.local.fault = { operation, _ in operation == .remove }
        let again = try open(P(5, 6, 11))
        let other = try again.importData(Data("y".utf8), name: "y.txt", parentID: nil)
        try again.delete(ids: [other.id])
        environment.local.fault = nil
        let before = environment.local.blobCount
        XCTAssertFalse(try open(P(5, 6, 11)).isPersisted)
        XCTAssertEqual(environment.local.blobCount, before - 1)
    }

    func testDeletingAVaultAlsoRemovesAnIndexLeftUnderAnotherCombination() throws {
        let (vault, _, _, _, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // While it cannot be removed, the vault is not reported as deleted.
        var writes = false
        environment.local.fault = { operation, _ in
            if operation == .write { writes = true }
            return true
        }
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        XCTAssertTrue(writes)
        XCTAssertTrue(try open(P(0, 1, 6)).isPersisted)
        environment.local.fault = nil

        try vault.destroy()
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)
        XCTAssertEqual(environment.local.blobCount, 0)
    }

    func testWhatChangesWhileAVaultMovesArrivesWithIt() throws {
        let vault = try open(P(0, 1, 6))
        let kept = try vault.importData(Data("kept".utf8), name: "a.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8)))
        let doomed = try vault.importData(Data("doomed".utf8), name: "b.txt", parentID: nil)
        try vault.importData(Data("another".utf8), name: "c.txt", parentID: nil)

        // During the copy a file is added and another is deleted.
        var late: VaultEntry?
        try vault.relocate(to: .cloud) { _ in
            guard late == nil else { return }
            late = try? vault.importData(Data("late".utf8), name: "late.txt", parentID: nil)
            try? vault.delete(ids: [doomed.id])
        }
        let added = try XCTUnwrap(late)
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(environment.cloud?.blobCount, 5, "The index, three files and a thumbnail, with nothing extra")

        let reopened = try open(P(0, 1, 6))
        XCTAssertEqual(reopened.location, .cloud)
        XCTAssertEqual(try reopened.data(for: added.id), Data("late".utf8))
        XCTAssertEqual(try reopened.data(for: kept.id), Data("kept".utf8))
        XCTAssertEqual(reopened.thumbnailData(for: kept.id), Data("t".utf8))
        XCTAssertNil(reopened.entry(id: doomed.id))
        XCTAssertEqual(reopened.fileCount, 3)
    }

    func testAStoreThatCannotBeLookedIntoIsNotTakenForEmpty() throws {
        try XCTSkipIf(getuid() == 0, "Permissions do not hold back the superuser")
        let vault = try open(P(0, 1, 6))
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        let folder = environment.local.root.path
        let restore = { try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: folder) }
        defer { _ = restore() }

        // 0: the folder cannot even be listed. 5: it can be listed but nothing can be removed.
        for permissions in [0o000, 0o555] {
            try FileManager.default.setAttributes([.posixPermissions: permissions], ofItemAtPath: folder)
            XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
            XCTAssertThrowsError(try environment.destroyAllData()) { XCTAssertEqual($0 as? VaultError, .deletionIncomplete) }
            XCTAssertFalse(environment.local.removeAll())
        }
        _ = restore()
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: file.id), Data("secret".utf8), "It was all still there")

        try vault.destroy()
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
        try environment.destroyAllData()
        XCTAssertEqual(environment.local.blobCount, 0)
        // A store whose folder is gone holds nothing.
        try FileManager.default.removeItem(atPath: folder)
        XCTAssertTrue(environment.local.removeAll())
    }

    func testACombinationChangeThatCannotRetireTheOldOneIsTakenBack() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8)))

        // The old index can be neither removed nor replaced once the new one is in place.
        var retiring = false
        environment.local.fault = { operation, id in
            guard id == index else { return false }
            if operation == .remove { retiring = true }
            return retiring
        }
        XCTAssertThrowsError(try vault.changeCombination(to: P(2, 3, 8))) { XCTAssertEqual($0 as? VaultError, .combinationNotChanged) }
        XCTAssertTrue(retiring)
        environment.local.fault = nil

        // Only one combination opens these files, and it is still the old one.
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted, "The new combination must open nothing")
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: file.id), Data("secret".utf8))
        XCTAssertEqual(try vault.data(for: file.id), Data("secret".utf8))
        XCTAssertEqual(vault.thumbnailData(for: file.id), Data("t".utf8))
        try vault.rename(id: file.id, to: "b.txt")
        XCTAssertEqual(try open(P(0, 1, 6)).entry(id: file.id)?.name, "b.txt")
        XCTAssertEqual(environment.local.blobCount, 3)

        // Once storage behaves, the change goes through.
        try vault.changeCombination(to: P(2, 3, 8))
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
        XCTAssertEqual(try open(P(2, 3, 8)).data(for: file.id), Data("secret".utf8))
    }

    func testVaultsUnderAnOlderInstallSecretStayReachable() throws {
        let vault = try open(P(0, 1, 6))
        try vault.importData(Data("old".utf8), name: "a.txt", parentID: nil)
        // A second secret appears and sorts first (e.g. created on another device).
        environment = VaultEnvironment(
            local: environment.local, cloud: environment.cloud,
            installSecrets: [Data(repeating: 1, count: 32), Data(repeating: 9, count: 32)], kdf: environment.kdf
        )
        let reopened = try open(P(0, 1, 6))
        XCTAssertTrue(reopened.isPersisted)
        XCTAssertEqual(reopened.entries(in: nil).count, 1)
    }

    // MARK: Copies under several installation secrets

    func testACopyMadeOfflineUnderOneSecretJoinsTheICloudVaultUnderAnother() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let first = try open(P(0, 1, 6), new: .cloud).importData(Data("first".utf8), name: "a.txt", parentID: nil)
        // Another secret sorts first. Opened without iCloud, the combination looks unused under
        // both, and what is added goes under that one.
        let secrets = [Data(repeating: 1, count: 32), environment.installSecrets[0]]
        environment = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: secrets, kdf: environment.kdf)
        let second = try Vault.open(combination: P(0, 1, 6), environment: offline).importData(Data("second".utf8), name: "a.txt", parentID: nil)

        // Locked and opened again, still without iCloud, which arrives while it is open.
        let reopened = try Vault.open(combination: P(0, 1, 6), environment: offline)
        XCTAssertEqual(reopened.fileCount, 1)
        XCTAssertTrue(try reopened.attachCloud(cloud))
        XCTAssertEqual(try reopened.data(for: first.id), Data("first".utf8))
        XCTAssertEqual(try reopened.data(for: second.id), Data("second".utf8))
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(cloud.blobCount, 3)

        // The same, with iCloud there at the next opening.
        let third = try Vault.open(combination: P(0, 1, 6), environment: offline).importData(Data("third".utf8), name: "c.txt", parentID: nil)
        let opened = try open(P(0, 1, 6))
        XCTAssertEqual(opened.location, .cloud)
        XCTAssertEqual(Set(opened.allEntries().map(\.id)), [first.id, second.id, third.id])
        XCTAssertEqual(try opened.data(for: third.id), Data("third".utf8))
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(cloud.blobCount, 4)
    }

    func testVaultsTwoDevicesMadeUnderTheirOwnSecretsBecomeOne() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let secrets = [Data(repeating: 1, count: 32), environment.installSecrets[0]]
        var files: [VaultEntry] = []
        for (number, secret) in secrets.enumerated() {
            let alone = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: [secret], kdf: environment.kdf)
            files.append(try Vault.open(combination: P(0, 1, 6), environment: alone, newVaultLocation: .cloud).importData(
                Data("\(number)".utf8), name: "a.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8))
            ))
        }
        environment = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        // Their index cannot be taken away at first: nothing is folded in twice.
        let stuck = try keys(P(0, 1, 6), in: VaultEnvironment(
            local: environment.local, cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf
        )).locator
        cloud.fault = { _, id in id == stuck }
        XCTAssertEqual(try open(P(0, 1, 6)).fileCount, 2)
        XCTAssertEqual(try open(P(0, 1, 6)).fileCount, 2)
        cloud.fault = nil
        let opened = try open(P(0, 1, 6))
        XCTAssertEqual(opened.fileCount, 2)
        for (number, file) in files.enumerated() {
            XCTAssertEqual(try opened.data(for: file.id), Data("\(number)".utf8))
            XCTAssertNotNil(opened.thumbnailData(for: file.id))
        }
        XCTAssertEqual(cloud.blobCount, 5, "One index, two files, two thumbnails")
        XCTAssertFalse(cloud.exists(stuck))
    }

    // MARK: iCloud on its way

    func testNothingIsGivenACombinationWhileICloudIsOnItsWay() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let regular = try open(P(2, 3, 8), new: .cloud).importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
        let waiting = VaultEnvironment(
            local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf, awaitsCloud: true
        )
        // Neither a new pressure vault nor an existing one takes a combination that may be in use.
        XCTAssertThrowsError(try Vault.open(combination: P(2, 3, 8), environment: waiting).claim(as: .decoy)) {
            XCTAssertEqual($0 as? VaultError, .cloudNotReady)
        }
        let pressure = try open(P(0, 1, 6))
        try pressure.claim(as: .decoy)
        let late = try Vault.open(combination: P(0, 1, 6), environment: waiting)
        XCTAssertThrowsError(try late.changeCombination(to: P(2, 3, 8))) { XCTAssertEqual($0 as? VaultError, .cloudNotReady) }
        XCTAssertFalse(try late.attachCloud(cloud))
        XCTAssertThrowsError(try late.changeCombination(to: P(2, 3, 8))) { XCTAssertEqual($0 as? VaultError, .combinationInUse) }
        XCTAssertNoThrow(try late.changeCombination(to: P(4, 5, 10)))
        XCTAssertEqual(try open(P(4, 5, 10)).kind, .decoy)
        XCTAssertEqual(try open(P(2, 3, 8)).kind, .regular)
        XCTAssertEqual(try open(P(2, 3, 8)).data(for: regular.id), Data("in iCloud".utf8))
        // A vault that is not a pressure vault can be set up meanwhile.
        XCTAssertNoThrow(try Vault.open(combination: P(3, 4, 9), environment: waiting).claim(as: .primary))
    }

    /// A vault kept in iCloud whose index has not come down yet is opened without iCloud, and
    /// joined with its copy there once that is here (what the lock screen does after a short wait).
    func testAVaultWhoseICloudCopyHasNotComeDownIsJoinedOnceItHas() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let file = try open(P(2, 3, 8), new: .cloud).importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
        let waiting = VaultEnvironment(
            local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf, awaitsCloud: true
        )
        let early = try Vault.open(combination: P(2, 3, 8), environment: waiting)
        XCTAssertTrue(early.awaitsCloud)
        XCTAssertTrue(early.isEmpty)
        // Something added meanwhile is kept on the device, and joins what iCloud holds.
        let added = try early.importData(Data("added".utf8), name: "b.txt", parentID: nil)
        XCTAssertTrue(early.awaitCloudCopy(in: cloud, timeout: 1))
        XCTAssertTrue(try early.attachCloud(cloud))
        XCTAssertFalse(early.awaitsCloud)
        XCTAssertFalse(early.awaitCloudCopy(in: cloud, timeout: 1), "Joined: nothing to wait for")
        XCTAssertEqual(try early.data(for: file.id), Data("in iCloud".utf8))
        XCTAssertEqual(try early.data(for: added.id), Data("added".utf8))
        XCTAssertEqual(try open(P(2, 3, 8)).fileCount, 2)
    }

    /// A pressure vault whose index has not come down from iCloud looks like any other vault until
    /// it is joined with its copy there: only then is it known to be the pressure vault. (The app
    /// keeps such a vault discreet meanwhile, and starts the pressure lock once it is known.)
    func testAPressureVaultStillInICloudIsKnownAsOneOnlyOnceJoined() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let pressure = try open(P(0, 1, 6), new: .cloud)
        try pressure.claim(as: .decoy)
        _ = try pressure.importData(Data("shopping".utf8), name: "list.md", parentID: nil)
        let waiting = VaultEnvironment(
            local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf, awaitsCloud: true
        )
        let early = try Vault.open(combination: P(0, 1, 6), environment: waiting)
        XCTAssertTrue(early.awaitsCloud)
        XCTAssertNotEqual(early.kind, .decoy, "Nothing on the device says what it is")
        XCTAssertFalse(early.isPersisted)
        XCTAssertTrue(early.awaitCloudCopy(in: cloud, timeout: 1))
        XCTAssertTrue(try early.attachCloud(cloud))
        XCTAssertEqual(early.kind, .decoy)
        XCTAssertTrue(early.isPersisted)
        XCTAssertEqual(early.fileCount, 1)
    }

    func testAnItemFromTheDropBoxIsNotedInTheWriteThatAddsIt() throws {
        let vault = try open(P(0, 1, 6))
        _ = try vault.importData(Data("photo".utf8), name: "a.jpg", parentID: nil, metadata: ImportMetadata(inboxItem: "item-1"))
        XCTAssertTrue(vault.hasAdded(inboxItem: "item-1"))
        XCTAssertFalse(vault.hasAdded(inboxItem: "item-2"))
        // A write that fails notes nothing.
        environment.local.fault = { _, _ in true }
        XCTAssertThrowsError(
            try vault.importData(Data("other".utf8), name: "b.jpg", parentID: nil, metadata: ImportMetadata(inboxItem: "item-2"))
        )
        environment.local.fault = nil
        XCTAssertFalse(vault.hasAdded(inboxItem: "item-2"))
        let reopened = try open(P(0, 1, 6))
        XCTAssertTrue(reopened.hasAdded(inboxItem: "item-1"))
        XCTAssertFalse(reopened.hasAdded(inboxItem: "item-2"))
        XCTAssertEqual(reopened.fileCount, 1)

        // Notes older than an item can wait in the drop box, and as long again, are let go.
        var index = VaultIndex(kind: .regular)
        index.noteAdded(inboxItem: "old", at: Date(timeIntervalSinceNow: -3 * SealedInbox.lifetime))
        index.noteAdded(inboxItem: "recent", at: Date(timeIntervalSinceNow: -SealedInbox.lifetime))
        index.noteAdded(inboxItem: "new")
        XCTAssertEqual(Set(index.addedFromInbox?.keys ?? [:].keys), ["recent", "new"])
    }

    func testAVaultInBothPlacesIsNotDeletedWhileICloudIsOnItsWay() throws {
        // A pressure vault on the device whose move to iCloud left a copy in each place.
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .decoy)
        let index = try indexBlob(in: environment.local)
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        let cloud = try XCTUnwrap(environment.cloud)
        environment.local.fault = { operation, id in operation == .remove && id == index }
        var withdrawing = false
        cloud.fault = { operation, id in
            guard id == index else { return false }
            if operation == .remove { withdrawing = true }
            return withdrawing
        }
        XCTAssertThrowsError(try vault.relocate(to: .cloud)) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        environment.local.fault = nil
        cloud.fault = nil
        XCTAssertTrue(environment.local.exists(index))
        XCTAssertTrue(cloud.exists(index))

        // Opened while iCloud is on its way, the copy on the device is found, and nothing goes.
        let waiting = VaultEnvironment(
            local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf, awaitsCloud: true
        )
        let early = try Vault.open(combination: P(0, 1, 6), environment: waiting)
        XCTAssertTrue(early.isPersisted)
        XCTAssertEqual(early.kind, .decoy)
        let counts = (local: environment.local.blobCount, cloud: cloud.blobCount)
        XCTAssertThrowsError(try early.destroy()) { XCTAssertEqual($0 as? VaultError, .cloudNotReady) }
        XCTAssertEqual(environment.local.blobCount, counts.local)
        XCTAssertEqual(cloud.blobCount, counts.cloud)

        // With iCloud there, it is whole, and deleting it takes both copies.
        let joined = try open(P(0, 1, 6))
        XCTAssertEqual(joined.kind, .decoy)
        XCTAssertEqual(try joined.data(for: file.id), Data("secret".utf8))
        try joined.destroy()
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(cloud.blobCount, 0)
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
    }

    func testICloudArrivingDuringAChangeOfCombinationWaitsForIt() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let secrets = [environment.installSecrets[0], Data(repeating: 1, count: 32)]
        let other = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf)
        let inCloud = try Vault.open(combination: P(0, 1, 6), environment: other, newVaultLocation: .cloud)
            .importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: secrets, kdf: environment.kdf)
        let vault = try Vault.open(combination: P(0, 1, 6), environment: offline)
        for number in 0..<3 { try vault.importData(Data("\(number)".utf8), name: "\(number).txt", parentID: nil) }

        let arrival = DispatchGroup()
        var arrived = false
        try vault.changeCombination(to: P(2, 3, 8)) { _ in
            guard !arrived else { return }
            arrived = true
            DispatchQueue.global().async(group: arrival) { _ = try? vault.attachCloud(cloud) }
            Thread.sleep(forTimeInterval: 0.3)
        }
        arrival.wait()
        XCTAssertTrue(arrived)
        func check(_ vault: Vault) throws {
            XCTAssertEqual(vault.fileCount, 3)
            for entry in vault.allEntries() { XCTAssertEqual(try vault.data(for: entry.id), Data(entry.name.prefix(1).utf8)) }
        }
        try check(vault)
        XCTAssertNotNil(vault.environment.cloud)
        environment = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        try check(try open(P(2, 3, 8)))
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: inCloud.id), Data("in iCloud".utf8))
    }

    // MARK: What cleanup notes hold

    /// True if `data` is in the index stored under `combination`.
    private func index(of combination: Combination, in store: BlobStore, holds data: Data) throws -> Bool {
        let keys = try keys(combination)
        let plain = try BlobCipher.decrypt(try store.read(keys.locator), key: keys.indexKey)
        return plain.range(of: data) != nil
    }

    func testANoteAboutAKeyBlobHoldsNoKeyToAVault() throws {
        // Taken back: the index written for the new combination is gone, its key blob is not.
        let (vault, file, link, fault) = try takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8))
        environment.local.fault = fault
        try vault.rename(id: file.id, to: "b.txt")
        XCTAssertEqual(try storedIndex(P(0, 1, 6), in: environment.local).unretired?.count, 1)
        let stray = try keys(P(2, 3, 8)).indexKey.rawData
        XCTAssertFalse(try index(of: P(0, 1, 6), in: environment.local, holds: stray))
        // Nor does what the vault is moved to next.
        try vault.changeCombination(to: P(5, 6, 11))
        XCTAssertFalse(try index(of: P(5, 6, 11), in: environment.local, holds: stray))
        XCTAssertFalse(try index(of: P(5, 6, 11), in: environment.local, holds: try keys(P(0, 1, 6)).indexKey.rawData))
        XCTAssertEqual(try storedIndex(P(5, 6, 11), in: environment.local).unretired?.count, 1)
        environment.local.fault = nil
        try vault.rename(id: file.id, to: "c.txt")
        XCTAssertTrue(environment.local.isAbsent(link))
        XCTAssertNil(try storedIndex(P(5, 6, 11), in: environment.local).unretired)
    }

    func testANoteTakenOverByAMergeHoldsNoKeyToAVault() throws {
        // On the device: a finished change to the combination, its key blob still to be destroyed.
        let cloud = try XCTUnwrap(environment.cloud)
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let vault = try Vault.open(combination: P(0, 1, 6), environment: offline)
        try vault.importData(Data("device".utf8), name: "a.txt", parentID: nil)
        let link = Vault.link(for: try keys(P(2, 3, 8))).locator
        environment.local.fault = { operation, id in id == link && (operation == .remove || self.environment.local.exists(link)) }
        try vault.changeCombination(to: P(2, 3, 8))
        XCTAssertNotNil(try storedIndex(P(2, 3, 8), in: environment.local).supersedes)
        // iCloud has a vault under the same combination, and the two become one.
        let alone = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("elsewhere")), cloud: cloud,
            installSecrets: environment.installSecrets, kdf: environment.kdf, deviceID: "elsewhere"
        )
        try Vault.open(combination: P(2, 3, 8), environment: alone, newVaultLocation: .cloud).importData(Data("cloud".utf8), name: "b.txt", parentID: nil)
        let merged = try open(P(2, 3, 8))
        XCTAssertEqual(merged.fileCount, 2)
        XCTAssertEqual(try storedIndex(P(2, 3, 8), in: cloud).unretired?.count, 1)
        // Through another change, the new index keeps the record but not the key.
        try merged.changeCombination(to: P(5, 6, 11))
        XCTAssertEqual(try storedIndex(P(5, 6, 11), in: cloud).unretired?.count, 1)
        XCTAssertFalse(try index(of: P(5, 6, 11), in: cloud, holds: try keys(P(2, 3, 8)).indexKey.rawData))
        environment.local.fault = nil
        XCTAssertEqual(try open(P(5, 6, 11)).fileCount, 2)
        XCTAssertTrue(environment.local.isAbsent(link))
    }

    func testChangingAnEmptiedVaultKeepsTheRecordOfItsKeyBlob() throws {
        let (vault, file, link, fault) = try takenBackWithKeyBlobLeft(P(0, 1, 6), P(2, 3, 8))
        // Emptied while the blob is stuck, the vault is nothing but the record of it.
        environment.local.fault = fault
        try vault.setKind(.regular)
        try vault.delete(ids: [file.id])
        XCTAssertTrue(vault.isEmpty)
        XCTAssertEqual(try storedIndex(P(0, 1, 6), in: environment.local).unretired?.count, 1)
        // The same change is tried again: the blob can be neither removed nor overwritten still.
        XCTAssertThrowsError(try vault.changeCombination(to: P(2, 3, 8)))
        XCTAssertTrue(environment.local.exists(link))
        XCTAssertFalse(try XCTUnwrap(storedIndex(P(0, 1, 6), in: environment.local).unretired).isEmpty, "The only record of the blob")

        // It can be overwritten, not removed: it goes on holding nothing.
        environment.local.fault = { operation, id in operation == .remove && id == link }
        try open(P(0, 1, 6)).changeCombination(to: P(2, 3, 8))
        XCTAssertNil(try? BlobCipher.decrypt(try environment.local.read(link), key: try keys(P(0, 1, 6)).indexKey))
        XCTAssertNotEqual(
            try BlobCipher.decrypt(try environment.local.read(link), key: Vault.link(for: try keys(P(2, 3, 8))).key),
            try keys(P(0, 1, 6)).indexKey.rawData
        )
        XCTAssertEqual(environment.local.blobCount, 1, "Only the blob that could not be removed")
    }

    // MARK: Several devices

    /// Another device with the same iCloud and the same secret.
    private func device(_ name: String) throws -> VaultEnvironment {
        VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent(name)), cloud: environment.cloud,
            installSecrets: environment.installSecrets, kdf: environment.kdf, deviceID: name
        )
    }

    func testAVaultOpenOnOneDeviceKeepsWhatAnotherAdds() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let first = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
            .importData(Data("first".utf8), name: "a.txt", parentID: nil)
        let onMac = try Vault.open(combination: P(0, 1, 6), environment: mac)
        let onPhone = try Vault.open(combination: P(0, 1, 6), environment: phone)
        let second = try onPhone.importData(Data("second".utf8), name: "b.txt", parentID: nil)
        try onPhone.delete(ids: [first.id])
        // The Mac saves what it has to what is there now.
        let third = try onMac.importData(Data("third".utf8), name: "b.txt", parentID: nil)
        XCTAssertEqual(third.name, "b 2.txt")
        XCTAssertEqual(Set(onMac.allEntries().map(\.id)), [second.id, third.id])
        XCTAssertEqual(try onMac.data(for: second.id), Data("second".utf8))
        // The phone shows it when it looks.
        XCTAssertTrue(try onPhone.refresh())
        XCTAssertFalse(try onPhone.refresh())
        XCTAssertEqual(Set(onPhone.allEntries().map(\.id)), [second.id, third.id])
        XCTAssertThrowsError(try onMac.rename(id: first.id, to: "gone.txt")) { XCTAssertEqual($0 as? VaultError, .entryNotFound) }
        XCTAssertEqual(try Vault.open(combination: P(0, 1, 6), environment: phone).fileCount, 2)
    }

    func testAVaultThatLooksNewIsNotWrittenOverOneMadeElsewhere() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let onMac = try Vault.open(combination: P(0, 1, 6), environment: mac, newVaultLocation: .cloud)
        XCTAssertFalse(onMac.isPersisted)
        let first = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
            .importData(Data("first".utf8), name: "a.txt", parentID: nil)
        try onMac.importData(Data("second".utf8), name: "b.txt", parentID: nil)
        XCTAssertEqual(onMac.fileCount, 2)
        XCTAssertEqual(try onMac.data(for: first.id), Data("first".utf8))
    }

    func testAVaultThatIsNoLongerThereIsNotWrittenAgain() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let vault = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
        let file = try vault.importData(Data("first".utf8), name: "a.txt", parentID: nil)
        let onMac = try Vault.open(combination: P(0, 1, 6), environment: mac)
        func refuses(_ message: String) {
            let blobs = environment.cloud?.blobCount
            for attempt in [
                { _ = try onMac.importData(Data("x".utf8), name: "x.txt", parentID: nil) },
                { try onMac.destroy() }, { try onMac.changeCombination(to: P(10, 11, 16)) }, { try onMac.relocate(to: .local) },
            ] as [() throws -> Void] {
                XCTAssertThrowsError(try attempt(), message) { XCTAssertEqual($0 as? VaultError, .changedElsewhere, message) }
            }
            XCTAssertEqual(environment.cloud?.blobCount, blobs, message)
        }
        let identity = onMac.identity
        try vault.changeCombination(to: P(2, 3, 8))
        refuses("given another combination")
        XCTAssertEqual(onMac.identity, identity, "What is kept for it is still found by its name")
        XCTAssertEqual(vault.identity, identity)
        // Another vault is made where it was.
        let newer = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
        try newer.importData(Data("newer".utf8), name: "n.txt", parentID: nil)
        refuses("another vault in its place")
        XCTAssertEqual(try Vault.open(combination: P(0, 1, 6), environment: phone).fileCount, 1)
        XCTAssertEqual(try Vault.open(combination: P(2, 3, 8), environment: phone).data(for: file.id), Data("first".utf8))
    }

    func testAVaultIsNotReportedDeletedWhileICloudIsGone() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let vault = try open(P(0, 1, 6), new: .cloud)
        let file = try vault.importData(Data("first".utf8), name: "a.txt", parentID: nil)
        // Signed out of iCloud: its whole folder is away.
        let away = root.appendingPathComponent("away")
        try FileManager.default.moveItem(at: cloud.root, to: away)
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? StoreError, .cloudUnavailable) }
        XCTAssertThrowsError(try vault.rename(id: file.id, to: "b.txt")) { XCTAssertEqual($0 as? StoreError, .cloudUnavailable) }
        try FileManager.default.moveItem(at: away, to: cloud.root)
        XCTAssertEqual(try vault.data(for: file.id), Data("first".utf8))
        try vault.destroy()
        XCTAssertEqual(cloud.blobCount, 0)
    }

    func testAnEditOfContentsReplacedElsewhereKeepsBoth() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let note = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
            .importData(Data("one".utf8), name: "note.md", parentID: nil)
        let onMac = try Vault.open(combination: P(0, 1, 6), environment: mac)
        let opened = try onMac.contents(of: note.id)
        XCTAssertEqual(opened.data, Data("one".utf8))
        try Vault.open(combination: P(0, 1, 6), environment: phone).updateData(Data("from the phone".utf8), for: note.id)
        // The note is still on screen on the Mac, as it was.
        var saved = try onMac.updateData(Data("from the Mac".utf8), for: note.id, editing: opened.contentID)
        XCTAssertEqual(saved.id, note.id)
        XCTAssertEqual(onMac.fileCount, 2)
        let other = try XCTUnwrap(onMac.allEntries().first { $0.id != note.id })
        XCTAssertEqual(other.name, "note 2.md")
        XCTAssertEqual(try onMac.data(for: other.id), Data("from the phone".utf8))
        // Saved again from the same screen, it replaces its own.
        saved = try onMac.updateData(Data("from the Mac, again".utf8), for: note.id, editing: saved.contentID)
        XCTAssertEqual(onMac.fileCount, 2)
        XCTAssertEqual(try onMac.data(for: note.id), Data("from the Mac, again".utf8))
        XCTAssertEqual(environment.cloud?.blobCount, 3)
    }

    /// Makes `stored` the versions iCloud keeps of an index besides the one that counts.
    private func keepAsConflict(_ stored: Data..., of combination: Combination) throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let locator = try keys(combination).locator
        var versions = stored
        cloud.conflictSource = { id in
            id == locator ? versions.map { data in
                BlobStore.Conflict(read: { data }, settle: { versions.removeAll { $0 == data } })
            } : []
        }
    }

    func testVersionsTwoDevicesStoredAtTheSameTimeBecomeOne() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let cloud = try XCTUnwrap(environment.cloud)
        let locator = try keys(P(0, 1, 6)).locator
        let onPhone = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
        let folder = try onPhone.createFolder(name: "Old", parentID: nil)
        let inside = try onPhone.importData(Data("inside".utf8), name: "i.txt", parentID: folder.id)
        let deleted = try onPhone.importData(Data("deleted".utf8), name: "d.txt", parentID: nil)
        let edited = try onPhone.importData(Data("edited".utf8), name: "e.txt", parentID: nil)
        let both = try onPhone.importData(Data("both".utf8), name: "both.txt", parentID: nil)
        let common = try cloud.read(locator)

        // The phone, without a connection.
        try onPhone.delete(ids: [folder.id, deleted.id])
        try onPhone.updateData(Data("edited on the phone".utf8), for: edited.id)
        try onPhone.updateData(Data("both, on the phone".utf8), for: both.id)
        let fromPhone = try onPhone.importData(Data("phone".utf8), name: "new.txt", parentID: nil)
        let phoneVersion = try cloud.read(locator)
        // The Mac, at the same time, from what both had before.
        try cloud.write(common, id: locator)
        let onMac = try Vault.open(combination: P(0, 1, 6), environment: mac)
        try onMac.updateData(Data("both, on the Mac".utf8), for: both.id)
        let fromMac = try onMac.importData(Data("mac".utf8), name: "new.txt", parentID: nil)
        let macVersion = try cloud.read(locator)

        // Whichever of the two iCloud lets count, and whether it is found at an opening or while
        // the vault is open, the result is the same.
        for (number, (winner, loser)) in [(macVersion, phoneVersion), (phoneVersion, macVersion)].enumerated() {
            try cloud.write(winner, id: locator)
            try keepAsConflict(loser, of: P(0, 1, 6))
            let vault = number == 0 ? try open(P(0, 1, 6)) : onMac
            if number == 1 { XCTAssertTrue(try vault.refresh()) }
            XCTAssertTrue(cloud.conflicts(of: locator).isEmpty, "Folded in, it is settled")
            let kept = try XCTUnwrap(vault.allEntries().first { $0.name == "both 2.txt" })
            XCTAssertEqual(Set(vault.allEntries().map(\.id)), [edited.id, both.id, kept.id, fromPhone.id, fromMac.id])
            XCTAssertNil(vault.entry(id: inside.id))
            XCTAssertEqual(try vault.data(for: edited.id), Data("edited on the phone".utf8))
            XCTAssertEqual(
                Set([try vault.data(for: both.id), try vault.data(for: kept.id)]),
                [Data("both, on the phone".utf8), Data("both, on the Mac".utf8)]
            )
            XCTAssertEqual(try vault.data(for: fromMac.id), Data("mac".utf8))
            XCTAssertEqual(try vault.data(for: fromPhone.id), Data("phone".utf8))
            XCTAssertEqual(Set(vault.allEntries().map(\.name)).count, 5, "Names stay unique")
            cloud.conflictSource = nil
        }
    }

    func testTwoVaultsMadeAtTheSameTimeUnderOneCombinationBecomeOne() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let cloud = try XCTUnwrap(environment.cloud)
        let locator = try keys(P(0, 1, 6)).locator
        let first = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
            .importData(Data("first".utf8), name: "a.txt", parentID: nil)
        let phoneVersion = try cloud.read(locator)
        cloud.remove(locator)
        let onMac = try Vault.open(combination: P(0, 1, 6), environment: mac, newVaultLocation: .cloud)
        let second = try onMac.importData(Data("second".utf8), name: "a.txt", parentID: nil)
        try keepAsConflict(phoneVersion, of: P(0, 1, 6))
        XCTAssertTrue(try onMac.refresh())
        XCTAssertEqual(Set(onMac.allEntries().map(\.id)), [first.id, second.id])
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: first.id), Data("first".utf8))
        XCTAssertEqual(onMac.identities.count, 2)
    }

    func testAVersionThatCannotBeReadIsNotThrownAway() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let locator = try keys(P(0, 1, 6)).locator
        let vault = try open(P(0, 1, 6), new: .cloud)
        let first = try vault.importData(Data("first".utf8), name: "a.txt", parentID: nil)
        var other = try vault.importData(Data("other".utf8), name: "b.txt", parentID: nil)
        let version = try cloud.read(locator)
        try vault.delete(ids: [first.id])
        other = try XCTUnwrap(vault.entry(id: other.id))

        var isThere = true
        var isReadable = false
        cloud.conflictSource = { id in
            id == locator && isThere ? [BlobStore.Conflict(
                read: { if isReadable { return version } else { throw StoreError.downloadTimedOut } }, settle: { isThere = false }
            )] : []
        }
        // What would take it away waits until it has been read.
        XCTAssertThrowsError(try vault.changeCombination(to: P(2, 3, 8))) { XCTAssertEqual($0 as? StoreError, .downloadTimedOut) }
        XCTAssertThrowsError(try vault.relocate(to: .local)) { XCTAssertEqual($0 as? StoreError, .downloadTimedOut) }
        try vault.delete(ids: [other.id])
        XCTAssertTrue(cloud.exists(locator), "The index stays for as long as the version does")
        XCTAssertTrue(try open(P(0, 1, 6)).isEmpty)
        XCTAssertTrue(isThere)
        isReadable = true
        XCTAssertTrue(try open(P(0, 1, 6)).isEmpty, "Everything it lists was deleted")
        XCTAssertFalse(isThere)
        XCTAssertFalse(cloud.exists(locator))
    }

    /// What a later version of the app would store in place of `sealed`.
    private func asNewerVersion(_ sealed: Data, keys: VaultKeys) throws -> Data {
        let plain = try BlobCipher.decrypt(sealed, key: keys.indexKey)
        var newer = try XCTUnwrap(PropertyListSerialization.propertyList(from: plain, format: nil) as? [String: Any])
        newer["version"] = VaultIndex.currentVersion + 1
        newer["entries"] = "something this version cannot make sense of"
        return try BlobCipher.encrypt(
            PropertyListSerialization.data(fromPropertyList: newer, format: .binary, options: 0), key: keys.indexKey
        )
    }

    func testAMergeThatCouldNotBeStoredHidesNothingAnotherDeviceStored() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let cloud = try XCTUnwrap(environment.cloud)
        let locator = try keys(P(0, 1, 6)).locator
        let onPhone = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
        try onPhone.importData(Data("first".utf8), name: "a.txt", parentID: nil)
        let onMac = try Vault.open(combination: P(0, 1, 6), environment: mac)
        let earlier = try cloud.read(locator)
        let folder = try onPhone.createFolder(name: "New", parentID: nil)
        // iCloud keeps a version besides the index, and the index cannot be written when the Mac
        // comes to fold it in.
        try keepAsConflict(earlier, of: P(0, 1, 6))
        cloud.fault = { operation, id in operation == .write && id == locator }
        XCTAssertThrowsError(try onMac.relocate(to: .local))
        cloud.fault = nil
        // What the Mac saves next is saved to what the phone stored.
        try onMac.importData(Data("second".utf8), name: "b.txt", parentID: nil)
        XCTAssertNotNil(onMac.entry(id: folder.id))
        XCTAssertNotNil(try Vault.open(combination: P(0, 1, 6), environment: phone).entry(id: folder.id))
    }

    func testTheSameEditInSeveralVersionsIsTakenInOnce() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let cloud = try XCTUnwrap(environment.cloud)
        let locator = try keys(P(0, 1, 6)).locator
        let onPhone = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
        let both = try onPhone.importData(Data("both".utf8), name: "both.txt", parentID: nil)
        let common = try cloud.read(locator)
        // Two versions from the phone, both with its edit.
        try onPhone.updateData(Data("on the phone".utf8), for: both.id, thumbnail: Data("t".utf8))
        let first = try cloud.read(locator)
        let extra = try onPhone.importData(Data("extra".utf8), name: "extra.txt", parentID: nil)
        let second = try cloud.read(locator)
        // The Mac's edit of the same file is the one that counts.
        try cloud.write(common, id: locator)
        try Vault.open(combination: P(0, 1, 6), environment: mac).updateData(Data("on the Mac".utf8), for: both.id)
        try keepAsConflict(first, second, of: P(0, 1, 6))

        let vault = try open(P(0, 1, 6))
        XCTAssertTrue(cloud.conflicts(of: locator).isEmpty)
        let kept = try XCTUnwrap(vault.allEntries().first { $0.name == "both 2.txt" })
        XCTAssertEqual(Set(vault.allEntries().map(\.id)), [both.id, kept.id, extra.id])
        XCTAssertEqual(cloud.blobCount, 5, "One index, three files and a thumbnail")
        // Each has contents of its own: deleting one takes nothing from another.
        try vault.delete(ids: [kept.id])
        XCTAssertEqual(try vault.data(for: both.id), Data("on the Mac".utf8))
        XCTAssertEqual(try vault.data(for: extra.id), Data("extra".utf8))
        XCTAssertEqual(cloud.blobCount, 3)
    }

    func testWhatAnEmptiedVersionDeletedStaysDeleted() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let cloud = try XCTUnwrap(environment.cloud)
        let locator = try keys(P(0, 1, 6)).locator
        let onPhone = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
        let folder = try onPhone.createFolder(name: "Old", parentID: nil)
        let common = try cloud.read(locator)
        // The phone deletes the last thing in the vault. Its index cannot be removed, and stays
        // with nothing in it but the record of that.
        cloud.fault = { operation, id in operation == .remove && id == locator }
        try onPhone.delete(ids: [folder.id])
        cloud.fault = nil
        let emptied = try cloud.read(locator)
        XCTAssertTrue(try storedIndex(P(0, 1, 6), in: cloud).isBlank)
        // The Mac added a file at the same time, and its version is the one that counts.
        try cloud.write(common, id: locator)
        let onMac = try Vault.open(combination: P(0, 1, 6), environment: mac)
        let added = try onMac.importData(Data("added".utf8), name: "a.txt", parentID: nil)
        try keepAsConflict(emptied, of: P(0, 1, 6))
        XCTAssertTrue(try onMac.refresh())
        XCTAssertTrue(cloud.conflicts(of: locator).isEmpty)
        XCTAssertEqual(onMac.allEntries().map(\.id), [added.id])
        XCTAssertEqual(try open(P(0, 1, 6)).allEntries().map(\.id), [added.id])

        // With nothing added, nothing is left of the vault.
        try cloud.write(common, id: locator)
        try keepAsConflict(emptied, of: P(0, 1, 6))
        XCTAssertTrue(try open(P(0, 1, 6)).isEmpty)
        XCTAssertFalse(cloud.exists(locator))
    }

    func testAnEditElsewhereDoesNotUndoARenameOrAMove() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let cloud = try XCTUnwrap(environment.cloud)
        let locator = try keys(P(0, 1, 6)).locator
        let onPhone = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
        let file = try onPhone.importData(Data("original".utf8), name: "original.txt", parentID: nil)
        let common = try cloud.read(locator)
        try onPhone.updateData(Data("edited".utf8), for: file.id)
        let edit = try cloud.read(locator)
        // The Mac renames and moves it, and its version is the one that counts.
        try cloud.write(common, id: locator)
        let onMac = try Vault.open(combination: P(0, 1, 6), environment: mac)
        let folder = try onMac.createFolder(name: "Papers", parentID: nil)
        try onMac.rename(id: file.id, to: "renamed.txt")
        try onMac.move(ids: [file.id], to: folder.id)
        try keepAsConflict(edit, of: P(0, 1, 6))

        XCTAssertTrue(try onMac.refresh())
        for vault in [onMac, try open(P(0, 1, 6))] {
            XCTAssertEqual(vault.fileCount, 1)
            let entry = try XCTUnwrap(vault.entry(id: file.id))
            XCTAssertEqual(entry.name, "renamed.txt")
            XCTAssertEqual(entry.parentID, folder.id)
            XCTAssertEqual(try vault.data(for: file.id), Data("edited".utf8))
        }
    }

    func testAKindIsNotGivenToAVaultThatArrivedMeanwhile() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let cloud = try XCTUnwrap(environment.cloud)
        let combinations = [P(0, 1, 6), P(2, 3, 8), P(3, 4, 9), P(5, 6, 11)]
        for (number, combination) in combinations.enumerated() {
            let kind: VaultKind = number < 2 ? .decoy : .primary
            // Unused when it is opened, whether it is to be kept in iCloud or on the device.
            let new = try Vault.open(combination: combination, environment: mac, newVaultLocation: number % 2 == 0 ? .cloud : .local)
            XCTAssertFalse(new.isPersisted)
            let file = try Vault.open(combination: combination, environment: phone, newVaultLocation: .cloud)
                .importData(Data("regular".utf8), name: "a.txt", parentID: nil)
            XCTAssertThrowsError(try new.claim(as: kind), "\(number)") { XCTAssertEqual($0 as? VaultError, .combinationInUse) }
            let stored = try Vault.open(combination: combination, environment: phone)
            XCTAssertEqual(stored.kind, .regular, "\(number)")
            XCTAssertEqual(try stored.data(for: file.id), Data("regular".utf8))
            XCTAssertEqual(mac.local.blobCount, 0)
        }
        // The same for a vault another device stored under a secret of its own.
        let secrets = [environment.installSecrets[0], Data(repeating: 1, count: 32)]
        let both = VaultEnvironment(local: mac.local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        let alone = VaultEnvironment(local: phone.local, cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf)
        let new = try Vault.open(combination: P(4, 5, 10), environment: both, newVaultLocation: .cloud)
        try Vault.open(combination: P(4, 5, 10), environment: alone, newVaultLocation: .cloud).importData(Data("regular".utf8), name: "a.txt", parentID: nil)
        XCTAssertThrowsError(try new.claim(as: .decoy)) { XCTAssertEqual($0 as? VaultError, .combinationInUse) }
        XCTAssertEqual(try Vault.open(combination: P(4, 5, 10), environment: alone).kind, .regular)
        // A combination that is still unused is taken.
        try Vault.open(combination: P(10, 11, 16), environment: both, newVaultLocation: .cloud).claim(as: .decoy)
        XCTAssertEqual(try Vault.open(combination: P(10, 11, 16), environment: both).kind, .decoy)
    }

    func testDeletionReadsEverythingItWouldRemoveFirst() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let keys = try keys(P(0, 1, 6))
        let vault = try open(P(0, 1, 6), new: .cloud)
        let file = try vault.importData(Data("first".utf8), name: "a.txt", parentID: nil)
        let stored = try cloud.read(keys.locator)
        let blobs = cloud.blobCount
        func refuses<Failure: Error & Equatable>(_ expected: Failure, _ message: String) {
            XCTAssertThrowsError(try vault.destroy(), message) { XCTAssertEqual($0 as? Failure, expected, message) }
            XCTAssertEqual(cloud.blobCount, blobs, message)
            XCTAssertEqual(try? cloud.read(keys.locator), stored, message)
            XCTAssertEqual(try? vault.data(for: file.id), Data("first".utf8), message)
        }
        // Another device stored a version at the same time, with a later version of the app.
        try keepAsConflict(try asNewerVersion(stored, keys: keys), of: P(0, 1, 6))
        refuses(VaultError.newerVersion, "a newer version beside the index")
        // One that cannot be read to tell.
        cloud.conflictSource = { id in
            id == keys.locator ? [BlobStore.Conflict(read: { throw StoreError.downloadTimedOut }, settle: {})] : []
        }
        refuses(StoreError.downloadTimedOut, "a version that cannot be read")
        cloud.conflictSource = nil
        // A copy on the device, left by a merge, that a later version of the app has written since.
        let copy = try asNewerVersion(stored, keys: keys)
        try environment.local.write(copy, id: keys.locator)
        refuses(VaultError.newerVersion, "a newer copy on the device")
        XCTAssertEqual(try environment.local.read(keys.locator), copy)
        environment.local.remove(keys.locator)
        // What is damaged past reading tells nothing, and goes with the rest.
        try keepAsConflict(Data(repeating: 0, count: 64), of: P(0, 1, 6))
        try vault.destroy()
        XCTAssertEqual(cloud.blobCount, 0)
    }

    /// Two vaults in iCloud under one combination, each made by a device with a secret of its
    /// own and holding one file with a thumbnail. Leaves `environment` with both secrets, and
    /// returns the index of the vault under the second one, which is the one folded into the other.
    private func twoVaultsUnderTheirOwnSecrets(_ combination: Combination) throws -> (files: [VaultEntry], copy: String, secrets: [Data]) {
        let cloud = try XCTUnwrap(environment.cloud)
        let secrets = [Data(repeating: 1, count: 32), Data(repeating: 9, count: 32)]
        var files: [VaultEntry] = []
        var copy = ""
        for (number, secret) in secrets.enumerated() {
            let alone = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: [secret], kdf: environment.kdf)
            files.append(try Vault.open(combination: combination, environment: alone, newVaultLocation: .cloud).importData(
                Data("\(number)".utf8), name: "a.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8))
            ))
            copy = try keys(combination, in: alone).locator
        }
        environment = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        return (files, copy, secrets)
    }

    func testAVaultIsNotMovedOrRekeyedFromUnderACopyThatStillListsItsFiles() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let (files, copy, secrets) = try twoVaultsUnderTheirOwnSecrets(P(0, 1, 6))
        // The copy is folded in, and its index cannot be taken away.
        cloud.fault = { _, id in id == copy }
        let vault = try open(P(0, 1, 6))
        XCTAssertEqual(vault.fileCount, 2)
        XCTAssertThrowsError(try vault.relocate(to: .local)) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        XCTAssertThrowsError(try vault.changeCombination(to: P(2, 3, 8))) { XCTAssertEqual($0 as? VaultError, .combinationNotChanged) }
        XCTAssertEqual(vault.location, .cloud)
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)
        // A device that has the other secret only still reads everything its copy lists.
        let other = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("other")), cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf
        )
        let elsewhere = try Vault.open(combination: P(0, 1, 6), environment: other)
        XCTAssertEqual(try elsewhere.data(for: files[1].id), Data("1".utf8))
        // What it adds to its copy meanwhile moves along, once storage lets go of the copy.
        cloud.fault = nil
        let third = try elsewhere.importData(Data("third".utf8), name: "c.txt", parentID: nil)
        try vault.relocate(to: .local)
        XCTAssertEqual(Set(vault.allEntries().map(\.id)), Set(files.map(\.id) + [third.id]))
        for entry in vault.allEntries() { XCTAssertNoThrow(try vault.data(for: entry.id)) }
        XCTAssertEqual(cloud.blobCount, 0)
        XCTAssertEqual(environment.local.blobCount, 6, "One index, three files, two thumbnails")
        // And the old combination opens nothing once it is changed.
        try vault.changeCombination(to: P(2, 3, 8))
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
        XCTAssertEqual(try open(P(2, 3, 8)).fileCount, 3)
    }

    func testAVaultIsNotMovedFromUnderAnIndexLeftByAChangeOfCombination() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let (vault, file, _, stray, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud: true)
        cloud.fault = { _, id in id == stray }
        XCTAssertThrowsError(try vault.relocate(to: .local)) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        XCTAssertEqual(vault.location, .cloud)
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(try open(P(2, 3, 8)).data(for: file.id), Data("secret".utf8), "It still leads to all of the vault")
        cloud.fault = nil
        try vault.relocate(to: .local)
        XCTAssertEqual(cloud.blobCount, 0)
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: file.id), Data("secret".utf8))
    }

    func testDeletingAVaultDeletesItsCopiesUnderOtherSecrets() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let (files, copy, _) = try twoVaultsUnderTheirOwnSecrets(P(0, 1, 6))
        // The copy is folded in, and its index cannot be taken away: not then, not now.
        cloud.fault = { _, id in id == copy }
        let vault = try open(P(0, 1, 6))
        XCTAssertEqual(vault.fileCount, 2)
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        // What is left is whole: the copy and all it lists.
        XCTAssertEqual(vault.allEntries().map(\.id), [files[1].id])
        XCTAssertEqual(try vault.data(for: files[1].id), Data("1".utf8))
        XCTAssertEqual(cloud.blobCount, 3, "The copy's index, its file and the thumbnail")
        let reopened = try open(P(0, 1, 6))
        XCTAssertEqual(try reopened.data(for: files[1].id), Data("1".utf8))
        XCTAssertNotNil(reopened.thumbnailData(for: files[1].id))
        cloud.fault = nil
        try reopened.destroy()
        XCTAssertEqual(cloud.blobCount, 0)
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)

        // With nothing in the way, one deletion takes both.
        let stuck = try twoVaultsUnderTheirOwnSecrets(P(2, 3, 8)).copy
        cloud.fault = { _, id in id == stuck }
        let merged = try open(P(2, 3, 8))
        cloud.fault = nil
        XCTAssertEqual(cloud.blobCount, 6, "Two indexes, two files, two thumbnails")
        try merged.destroy()
        XCTAssertEqual(cloud.blobCount, 0)
    }

    func testANoteStoredWhenAChangeIsTakenBackHoldsNoKeyToAVault() throws {
        let local = environment.local
        /// The notes of the vault as stored right now, before anything else is saved.
        func check(_ old: Combination, _ new: Combination, _ message: String) throws {
            let notes = try XCTUnwrap(storedIndex(old, in: local).unretired, message)
            XCTAssertEqual(notes.count, 1, message)
            XCTAssertNil(notes.first?.stray, message)
            XCTAssertFalse(try index(of: old, in: local, holds: try keys(new).indexKey.rawData), message)
            XCTAssertTrue(local.isAbsent(try keys(new).locator), message)
        }

        // Taken back after the new index was written: the old one could be neither removed nor
        // emptied when it was to go, and is written as usual otherwise. The blob with the key to
        // it can be written once and not touched again.
        var vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let oldIndex = try indexBlob(in: local)
        try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        var link = Vault.link(for: try keys(P(2, 3, 8))).locator
        var emptying = false
        local.fault = { operation, id in
            if id == link { return operation == .remove || local.exists(link) }
            guard id == oldIndex else { return false }
            if operation == .remove {
                emptying = true
                return true
            }
            defer { emptying = false }
            return emptying
        }
        XCTAssertThrowsError(try vault.changeCombination(to: P(2, 3, 8))) { XCTAssertEqual($0 as? VaultError, .combinationNotChanged) }
        try check(P(0, 1, 6), P(2, 3, 8), "taken back")
        // Tried again with the blob still stuck, there is still one note.
        XCTAssertThrowsError(try vault.changeCombination(to: P(2, 3, 8)))
        try check(P(0, 1, 6), P(2, 3, 8), "taken back twice")

        // The new index could not be written at all.
        vault = try open(P(3, 4, 9))
        try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        link = Vault.link(for: try keys(P(5, 6, 11))).locator
        let stray = try keys(P(5, 6, 11)).locator
        local.fault = { operation, id in
            if id == link { return operation == .remove || local.exists(link) }
            return id == stray && operation == .write
        }
        XCTAssertThrowsError(try vault.changeCombination(to: P(5, 6, 11)))
        try check(P(3, 4, 9), P(5, 6, 11), "never written")
    }

    func testAVaultReachedThroughACombinationItNeverGotAnswersToItsOwnOnly() throws {
        let (_, file, _, _, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // The combination the change was to give it leads to the vault, and the index that led
        // there goes now that storage allows.
        let reached = try open(P(2, 3, 8))
        XCTAssertEqual(try reached.data(for: file.id), Data("secret".utf8))
        // So the combination is free, and another vault is made under it.
        let fresh = try open(P(2, 3, 8))
        XCTAssertFalse(fresh.isPersisted)
        let other = try fresh.importData(Data("another vault".utf8), name: "x.txt", parentID: nil)

        // Nothing done to the first, through the handle that reached it, touches the other.
        XCTAssertThrowsError(try reached.changeCombination(to: P(2, 3, 8))) { XCTAssertEqual($0 as? VaultError, .combinationInUse) }
        try reached.relocate(to: .cloud)
        try reached.destroy()
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
        let kept = try open(P(2, 3, 8))
        XCTAssertEqual(kept.fileCount, 1)
        XCTAssertEqual(try kept.data(for: other.id), Data("another vault".utf8))
    }

    func testNothingIsDoneThroughAnIndexThatOnlyLeadsToAnotherVault() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        func refusesAll(_ vault: Vault, movingTo destination: StorageLocation, _ message: String) {
            let stored = [cloud.blobCount, vault.environment.local.blobCount]
            XCTAssertThrowsError(try vault.relocate(to: destination), message) { XCTAssertEqual($0 as? VaultError, .changedElsewhere, message) }
            XCTAssertThrowsError(try vault.changeCombination(to: P(3, 4, 9)), message) { XCTAssertEqual($0 as? VaultError, .changedElsewhere, message) }
            XCTAssertThrowsError(try vault.destroy(), message) { XCTAssertEqual($0 as? VaultError, .changedElsewhere, message) }
            XCTAssertEqual([cloud.blobCount, vault.environment.local.blobCount], stored, message)
            XCTAssertNotEqual(vault.location, destination, message)
        }

        // A vault on the Mac, where no other device sees it.
        let mac = try device("mac")
        let mine = try Vault.open(combination: P(2, 3, 8), environment: mac)
        let file = try mine.importData(Data("on the Mac".utf8), name: "m.txt", parentID: nil)
        // Elsewhere, a vault in iCloud was to get the same combination, and the change stopped
        // half-way: an index under that combination lists the other vault's files.
        let (_, theirs, _, _, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud: true)
        refusesAll(mine, movingTo: .cloud, "under the same keys, in the other store")
        XCTAssertEqual(try mine.data(for: file.id), Data("on the Mac".utf8))

        // Opened again, the combination shows all it leads to, as one vault, and that is what is
        // deleted.
        let both = try Vault.open(combination: P(2, 3, 8), environment: mac)
        XCTAssertEqual(Set(both.allEntries().map(\.id)), [file.id, theirs.id])
        for entry in both.allEntries() { XCTAssertNoThrow(try both.data(for: entry.id), entry.name) }
        XCTAssertEqual(try open(P(0, 1, 6)).identity, both.identity)
        try both.destroy()
        XCTAssertEqual(cloud.blobCount, 0)
        XCTAssertEqual(mac.local.blobCount, 0)

        // The same when that index is in the vault's own store, under another installation
        // secret, where a copy of the vault would be.
        let secrets = [Data(repeating: 1, count: 32), Data(repeating: 9, count: 32)]
        let all = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        let kept = try Vault.open(combination: P(7, 8, 13), environment: all, newVaultLocation: .cloud)
        let own = try kept.importData(Data("kept".utf8), name: "k.txt", parentID: nil)
        environment = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf)
        let (_, other, _, _, _) = try leftOpeningWithBoth(P(5, 6, 11), P(7, 8, 13), inCloud: true)
        refusesAll(kept, movingTo: .local, "under another secret, in the same store")
        XCTAssertEqual(try kept.data(for: own.id), Data("kept".utf8))
        // The vault it leads to still reads its file.
        XCTAssertEqual(try open(P(5, 6, 11)).data(for: other.id), Data("secret".utf8))
    }

    /// Two vaults under one combination and their own secrets, as above, the second folded into
    /// the first while storage would not let its index go. Another device, which has the second
    /// secret only, then adds a file to that index, and iCloud keeps the result next to it as a
    /// version stored at the same time. Returns the merged vault, the files, and that index.
    private func mergedWithAVersionArrivingLater(
        _ combination: Combination
    ) throws -> (vault: Vault, files: [VaultEntry], added: VaultEntry, copy: String, alone: VaultEnvironment) {
        let cloud = try XCTUnwrap(environment.cloud)
        let (files, copy, secrets) = try twoVaultsUnderTheirOwnSecrets(combination)
        cloud.fault = { _, id in id == copy }
        let vault = try open(combination)
        XCTAssertEqual(vault.fileCount, 2)
        cloud.fault = nil
        let alone = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("alone")), cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf
        )
        let before = try cloud.read(copy)
        let added = try Vault.open(combination: combination, environment: alone).importData(Data("third".utf8), name: "c.txt", parentID: nil)
        var versions = [try cloud.read(copy)]
        try cloud.write(before, id: copy)
        cloud.conflictSource = { id in
            id == copy ? versions.map { data in BlobStore.Conflict(read: { data }, settle: { versions.removeAll { $0 == data } }) } : []
        }
        return (vault, files, added, copy, alone)
    }

    func testAVersionThatArrivesNextToACopyAlreadyFoldedInIsFoldedInToo() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        // Found when the vault is moved.
        var (vault, files, added, copy, _) = try mergedWithAVersionArrivingLater(P(0, 1, 6))
        // What the vault destroyed meanwhile does not come back with it.
        try vault.delete(ids: [files[1].id])
        try vault.relocate(to: .local)
        XCTAssertEqual(Set(vault.allEntries().map(\.id)), [files[0].id, added.id])
        XCTAssertEqual(try vault.data(for: added.id), Data("third".utf8))
        XCTAssertEqual(cloud.blobCount, 0)
        XCTAssertTrue(cloud.conflicts(of: copy).isEmpty, "Folded in, it is settled")
        try vault.destroy()

        // Found when the vault is opened, with storage still holding on to the index.
        (vault, files, added, copy, _) = try mergedWithAVersionArrivingLater(P(2, 3, 8))
        cloud.fault = { _, id in id == copy }
        var reopened = try open(P(2, 3, 8))
        XCTAssertEqual(Set(reopened.allEntries().map(\.id)), Set(files.map(\.id) + [added.id]))
        XCTAssertEqual(try reopened.data(for: added.id), Data("third".utf8))
        // And only once.
        reopened = try open(P(2, 3, 8))
        XCTAssertEqual(reopened.fileCount, 3)
        cloud.fault = nil
        XCTAssertEqual(try open(P(2, 3, 8)).fileCount, 3)
        XCTAssertTrue(cloud.isAbsent(copy))
    }

    func testADeletionThatLeavesACopyLeavesWhatItsVersionsList() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let (vault, files, added, copy, alone) = try mergedWithAVersionArrivingLater(P(0, 1, 6))
        cloud.fault = { _, id in id == copy }
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        cloud.fault = nil
        // The index that stayed is whole, and so is what the version next to it adds to it.
        let left = try Vault.open(combination: P(0, 1, 6), environment: alone)
        XCTAssertEqual(Set(left.allEntries().map(\.id)), [files[1].id, added.id])
        for entry in left.allEntries() { XCTAssertNoThrow(try left.data(for: entry.id), entry.name) }
        XCTAssertNotNil(left.thumbnailData(for: files[1].id))
        try left.destroy()
        XCTAssertEqual(cloud.blobCount, 0)
    }

    func testACombinationIsNotChangedFromUnderAnIndexLeftByAnEarlierChange() throws {
        let local = environment.local
        let (vault, file, _, stray, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // Storage still will not let that index go. A change to a third combination would
        // replace the files it lists.
        local.fault = { _, id in id == stray }
        XCTAssertThrowsError(try vault.changeCombination(to: P(3, 4, 9))) { XCTAssertEqual($0 as? VaultError, .bothCombinationsOpen) }
        XCTAssertFalse(try open(P(3, 4, 9)).isPersisted)
        XCTAssertEqual(try open(P(2, 3, 8)).data(for: file.id), Data("secret".utf8))
        // A change to the combination it is under replaces it with the files. While it cannot
        // be written either, it goes on leading to the vault.
        XCTAssertThrowsError(try vault.changeCombination(to: P(2, 3, 8)))
        XCTAssertEqual(try open(P(2, 3, 8)).data(for: file.id), Data("secret".utf8))
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: file.id), Data("secret".utf8))
        XCTAssertEqual(try open(P(2, 3, 8)).identity, vault.identity)

        local.fault = nil
        try vault.changeCombination(to: P(3, 4, 9))
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
        XCTAssertFalse(try open(P(2, 3, 8)).isPersisted)
        XCTAssertEqual(try open(P(3, 4, 9)).data(for: file.id), Data("secret".utf8))
        XCTAssertEqual(local.blobCount, 2, "One index and one file")
    }

    func testAChangeOfCombinationTakesAlongWhatTurnedUpSinceTheVaultWasOpened() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let secrets = [Data(repeating: 1, count: 32), Data(repeating: 9, count: 32)]
        environment = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        let alone = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("alone")), cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf
        )
        // A vault on the device. While it is open, another device, which has a secret of its own
        // only, stores one in iCloud under the same combination.
        let vault = try open(P(0, 1, 6))
        let mine = try vault.importData(Data("on the device".utf8), name: "a.txt", parentID: nil)
        let theirs = try Vault.open(combination: P(0, 1, 6), environment: alone, newVaultLocation: .cloud)
            .importData(Data("in iCloud".utf8), name: "b.txt", parentID: nil)
        try vault.changeCombination(to: P(2, 3, 8))
        for reach in [environment!, alone] {
            XCTAssertFalse(try Vault.open(combination: P(0, 1, 6), environment: reach).isPersisted, "The old combination opens nothing")
            let changed = try Vault.open(combination: P(2, 3, 8), environment: reach)
            XCTAssertEqual(Set(changed.allEntries().map(\.id)), [mine.id, theirs.id])
            for entry in changed.allEntries() { XCTAssertNoThrow(try changed.data(for: entry.id), entry.name) }
        }
        XCTAssertEqual(vault.location, .cloud, "Where part of it was")
        XCTAssertEqual(environment.local.blobCount, 0)

        // The same for what was added on the device, under the same secret, while iCloud was away.
        let kept = try open(P(3, 4, 9), new: .cloud)
        let first = try kept.importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: secrets, kdf: environment.kdf)
        let second = try Vault.open(combination: P(3, 4, 9), environment: offline).importData(Data("offline".utf8), name: "b.txt", parentID: nil)
        let device = try keys(P(3, 4, 9)).locator
        // While that index cannot be taken away, the old combination would go on opening it.
        environment.local.fault = { _, id in id == device }
        XCTAssertThrowsError(try kept.changeCombination(to: P(5, 6, 11))) { XCTAssertEqual($0 as? VaultError, .combinationNotChanged) }
        XCTAssertFalse(try open(P(5, 6, 11)).isPersisted)
        XCTAssertEqual(try open(P(3, 4, 9)).fileCount, 2)
        environment.local.fault = nil
        try kept.changeCombination(to: P(5, 6, 11))
        XCTAssertFalse(try open(P(3, 4, 9)).isPersisted)
        XCTAssertFalse(try Vault.open(combination: P(3, 4, 9), environment: offline).isPersisted)
        let changed = try open(P(5, 6, 11))
        XCTAssertEqual(Set(changed.allEntries().map(\.id)), [first.id, second.id])
        for entry in changed.allEntries() { XCTAssertNoThrow(try changed.data(for: entry.id), entry.name) }
    }

    func testDeletingAVaultAlsoRemovesWhatACopyLeftUnderAnotherCombination() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let secrets = [Data(repeating: 1, count: 32), Data(repeating: 9, count: 32)]
        let both = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        let vault = try Vault.open(combination: P(0, 1, 6), environment: both, newVaultLocation: .cloud)
        try vault.importData(Data("mine".utf8), name: "m.txt", parentID: nil)
        // While it is open, a device that has the second secret only makes a vault under the
        // same combination, and a change of its combination stops half-way: an index under the
        // new one is left, and lists the same files.
        environment = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf)
        _ = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud: true)
        XCTAssertEqual(cloud.blobCount, 6, "Two indexes with a file each, the index that was left, and the key that leads back from it")
        // The note about that index is the copy's, not the vault's own.
        try vault.destroy()
        XCTAssertEqual(cloud.blobCount, 0)
        for combination in [P(0, 1, 6), P(2, 3, 8)] {
            XCTAssertFalse(try open(combination).isPersisted)
            XCTAssertFalse(try Vault.open(combination: combination, environment: both).isPersisted)
        }
    }

    func testACopyThatGotItsCombinationByAChangeGoesWithTheVaultAndItsKeyBlob() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let secrets = [Data(repeating: 1, count: 32), Data(repeating: 9, count: 32)]
        let both = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        let alone = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("alone")), cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf
        )
        let vault = try Vault.open(combination: P(2, 3, 8), environment: both, newVaultLocation: .cloud)
        try vault.importData(Data("mine".utf8), name: "m.txt", parentID: nil)
        // While it is open, a device that has the second secret only gives a vault of its own
        // this combination. The change goes through, but the blob with the key to the old index
        // can be neither removed nor overwritten: the mark on that vault's index records it.
        let theirs = try Vault.open(combination: P(0, 1, 6), environment: alone, newVaultLocation: .cloud)
        try theirs.importData(Data("theirs".utf8), name: "t.txt", parentID: nil)
        let old = try keys(P(0, 1, 6), in: alone).locator
        let link = Vault.link(for: try keys(P(2, 3, 8), in: alone)).locator
        var retired = false
        cloud.fault = { operation, id in
            if operation == .remove, id == old { retired = true }
            return retired && id == link
        }
        try theirs.changeCombination(to: P(2, 3, 8))
        XCTAssertTrue(cloud.exists(link))
        // That key would open whatever is made under the old combination next. The copy's mark
        // is the only record of it, so the copy does not go before the blob has.
        let stored = cloud.blobCount
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionFailed) }
        XCTAssertEqual(cloud.blobCount, stored)
        XCTAssertEqual(vault.fileCount, 1)
        cloud.fault = nil
        try vault.destroy()
        XCTAssertEqual(cloud.blobCount, 0)
        XCTAssertFalse(try Vault.open(combination: P(2, 3, 8), environment: alone).isPersisted)
    }

    /// Three ways for two callers on one device to take the same unused combination: both keep
    /// the vault in the same store, both find a placeholder there that cannot be removed, or
    /// one keeps it on the device and the other in iCloud.
    private func twoClaimants(_ way: Int, _ combination: Combination) throws -> (first: Vault, second: Vault, store: BlobStore, locator: String) {
        let cloud = try XCTUnwrap(environment.cloud)
        let keys = try keys(combination)
        if way == 1 {
            try environment.local.write(BlobCipher.encrypt(try VaultIndex(kind: .regular).encoded(), key: keys.indexKey), id: keys.locator)
            environment.local.fault = { operation, id in operation == .remove && id == keys.locator }
        }
        let first = try open(combination, new: way == 3 ? .cloud : .local)
        let second = try open(combination, new: way == 2 ? .cloud : .local)
        XCTAssertFalse(first.isPersisted || second.isPersisted)
        return (first, second, first.location == .cloud ? cloud : environment.local, keys.locator)
    }

    private func checkOneClaim(_ outcomes: [Result<Void, Error>], _ kinds: [VaultKind], _ combination: Combination, _ message: String) throws {
        let won = outcomes.indices.filter { if case .success = outcomes[$0] { return true } else { return false } }
        XCTAssertEqual(won.count, 1, "Exactly one gets it: \(message)")
        for (number, outcome) in outcomes.enumerated() where !won.contains(number) {
            if case .failure(let error) = outcome { XCTAssertEqual(error as? VaultError, .combinationInUse, message) }
        }
        environment.local.fault = nil
        try XCTUnwrap(environment.cloud).fault = nil
        let stored = try open(combination)
        XCTAssertTrue(stored.isPersisted, message)
        if let winner = won.first { XCTAssertEqual(stored.kind, kinds[winner], message) }
        XCTAssertEqual(environment.local.blobCount + (try XCTUnwrap(environment.cloud)).blobCount, 1, "One index, in one store: \(message)")
        try stored.destroy()
    }

    func testOfTwoCallersThatTakeACombinationAtTheSameMomentOneGetsIt() throws {
        // `turn` is which of the first caller's writes of the index the second one meets: a
        // placeholder is looked at first and written over in a second step.
        for (way, turn) in [(0, 1), (1, 1), (1, 2), (2, 1), (3, 1)] {
            // The second begins its claim at the very moment the first is about to store its own.
            var (first, second, store, locator) = try twoClaimants(way, P(0, 1, 6))
            var inner: Result<Void, Error>?
            var writes = 0
            let before = store.fault
            store.fault = { operation, id in
                if operation == .write, id == locator, inner == nil {
                    writes += 1
                    if writes == turn { inner = Result { try second.claim(as: .decoy) } }
                }
                return before?(operation, id) ?? false
            }
            let outer = Result { try first.claim(as: .primary) }
            try checkOneClaim([outer, try XCTUnwrap(inner)], [.primary, .decoy], P(0, 1, 6), "one inside the other, \(way)/\(turn)")

            // The same from two threads: one is held up just before it stores, for long enough
            // that the other would be done if nothing made it wait.
            (first, second, store, locator) = try twoClaimants(way, P(2, 3, 8))
            let reached = DispatchSemaphore(value: 0), done = DispatchSemaphore(value: 0), finished = DispatchSemaphore(value: 0)
            let guardian = NSLock()
            var seen = 0
            let earlier = store.fault
            store.fault = { operation, id in
                guardian.lock()
                if operation == .write, id == locator { seen += 1 }
                let hold = operation == .write && id == locator && seen == turn
                guardian.unlock()
                if hold {
                    reached.signal()
                    _ = done.wait(timeout: .now() + 0.3)
                }
                return earlier?(operation, id) ?? false
            }
            var slow: Result<Void, Error> = .success(())
            Thread.detachNewThread {
                slow = Result { try first.claim(as: .primary) }
                finished.signal()
            }
            reached.wait()
            let fast = Result { try second.claim(as: .decoy) }
            done.signal()
            finished.wait()
            try checkOneClaim([slow, fast], [.primary, .decoy], P(2, 3, 8), "two threads, \(way)/\(turn)")
        }
    }

    func testAVaultMadeUnderTheCombinationMeanwhileIsNeverWrittenOver() throws {
        let local = environment.local
        let cloud = try XCTUnwrap(environment.cloud)
        // By the first thing stored in a vault that was opened before the other was made.
        let early = try open(P(0, 1, 6))
        let made = try open(P(0, 1, 6)).importData(Data("made meanwhile".utf8), name: "a.txt", parentID: nil)
        let late = try early.importData(Data("stored later".utf8), name: "b.txt", parentID: nil)
        XCTAssertEqual(Set(try open(P(0, 1, 6)).allEntries().map(\.id)), [made.id, late.id])

        // Nor when the other is stored at the very moment this one is about to be.
        var locator = try keys(P(2, 3, 8)).locator
        var other: VaultEntry?
        func meanwhile(in store: BlobStore, _ make: @escaping () throws -> VaultEntry) {
            var met = false
            store.fault = { operation, id in
                if operation == .write, id == locator, !met {
                    met = true
                    other = try? make()
                }
                return false
            }
        }
        meanwhile(in: local) { try self.open(P(2, 3, 8)).importData(Data("made meanwhile".utf8), name: "a.txt", parentID: nil) }
        let racing = try open(P(2, 3, 8))
        let mine = try racing.importData(Data("stored at the same moment".utf8), name: "b.txt", parentID: nil)
        local.fault = nil
        var stored = try open(P(2, 3, 8))
        XCTAssertEqual(Set(stored.allEntries().map(\.id)), [try XCTUnwrap(other).id, mine.id])
        for entry in stored.allEntries() { XCTAssertNoThrow(try stored.data(for: entry.id), entry.name) }
        XCTAssertEqual(Set(racing.allEntries().map(\.id)), Set(stored.allEntries().map(\.id)))

        // Nor where a placeholder is, which either of them may write over: only one of them
        // writes over that, and the other finds what the first one made.
        let reserved = try keys(P(7, 8, 13))
        try local.write(BlobCipher.encrypt(try VaultIndex(kind: .regular).encoded(), key: reserved.indexKey), id: reserved.locator)
        for turn in [1, 2] {
            local.fault = { operation, id in operation == .remove && id == reserved.locator }
            let (early, late) = (try open(P(7, 8, 13)), try open(P(7, 8, 13)))
            XCTAssertFalse(early.isPersisted || late.isPersisted || local.isAbsent(reserved.locator))
            var writes = 0
            var theirs: VaultEntry?
            local.fault = { operation, id in
                if operation == .write, id == reserved.locator, theirs == nil {
                    writes += 1
                    if writes == turn { theirs = try? late.importData(Data("made meanwhile".utf8), name: "a.txt", parentID: nil) }
                }
                return operation == .remove && id == reserved.locator
            }
            let ours = try early.importData(Data("stored at the same moment".utf8), name: "b.txt", parentID: nil)
            stored = try open(P(7, 8, 13))
            XCTAssertEqual(Set(stored.allEntries().map(\.id)), [try XCTUnwrap(theirs).id, ours.id], "\(turn)")
            for entry in stored.allEntries() { XCTAssertNoThrow(try stored.data(for: entry.id), entry.name) }
            try stored.delete(ids: stored.allEntries().map(\.id))
            XCTAssertFalse(try open(P(7, 8, 13)).isPersisted)
        }
        local.fault = nil

        // By a change of combination, between finding the new one free and storing under it.
        let vault = try open(P(3, 4, 9))
        let file = try vault.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
        locator = try keys(P(5, 6, 11)).locator
        other = nil
        meanwhile(in: local) { try self.open(P(5, 6, 11)).importData(Data("made meanwhile".utf8), name: "x.txt", parentID: nil) }
        XCTAssertThrowsError(try vault.changeCombination(to: P(5, 6, 11))) { XCTAssertEqual($0 as? VaultError, .combinationInUse) }
        local.fault = nil
        stored = try open(P(5, 6, 11))
        XCTAssertEqual(stored.allEntries().map(\.id), [try XCTUnwrap(other).id])
        XCTAssertEqual(try stored.data(for: try XCTUnwrap(other).id), Data("made meanwhile".utf8))
        XCTAssertEqual(try open(P(3, 4, 9)).data(for: file.id), Data("secret".utf8))
        XCTAssertTrue(local.isAbsent(Vault.link(for: try keys(P(5, 6, 11))).locator), "Nothing leads from the other vault to this one")
        XCTAssertNil(try storedIndex(P(3, 4, 9), in: local).unretired)

        // By a move, between finding the destination free and storing there.
        let mac = try device("mac")
        locator = try keys(P(3, 4, 9)).locator
        other = nil
        meanwhile(in: cloud) {
            try Vault.open(combination: P(3, 4, 9), environment: mac, newVaultLocation: .cloud)
                .importData(Data("made meanwhile".utf8), name: "y.txt", parentID: nil)
        }
        XCTAssertThrowsError(try vault.relocate(to: .cloud)) { XCTAssertEqual($0 as? VaultError, .changedElsewhere) }
        cloud.fault = nil
        XCTAssertEqual(vault.location, .local)
        XCTAssertEqual(try vault.data(for: file.id), Data("secret".utf8))
        let arrived = try Vault.open(combination: P(3, 4, 9), environment: mac)
        XCTAssertEqual(arrived.allEntries().map(\.id), [try XCTUnwrap(other).id])
        XCTAssertEqual(try arrived.data(for: try XCTUnwrap(other).id), Data("made meanwhile".utf8))
        XCTAssertEqual(cloud.blobCount, 2, "Its index and its file")
    }

    func testTwoDevicesThatTakeACombinationAtTheSameTimeShareOneVault() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let cloud = try XCTUnwrap(environment.cloud)
        let locator = try keys(P(0, 1, 6)).locator
        let onPhone = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
        try onPhone.claim(as: .decoy)
        let first = try onPhone.importData(Data("phone".utf8), name: "a.txt", parentID: nil)
        let phoneVersion = try cloud.read(locator)
        // The Mac sees none of it yet, and iCloud then lets the Mac's index count.
        cloud.remove(locator)
        let onMac = try Vault.open(combination: P(0, 1, 6), environment: mac, newVaultLocation: .cloud)
        try onMac.claim(as: .primary)
        let second = try onMac.importData(Data("mac".utf8), name: "a.txt", parentID: nil)
        try keepAsConflict(phoneVersion, of: P(0, 1, 6))

        // The phone, whose index was set aside, finds both when it looks, and goes on from there.
        XCTAssertTrue(try onPhone.refresh())
        XCTAssertTrue(cloud.conflicts(of: locator).isEmpty)
        XCTAssertEqual(Set(onPhone.allEntries().map(\.id)), [first.id, second.id])
        XCTAssertEqual(onPhone.kind, .primary, "The kind of the one iCloud kept")
        let third = try onPhone.importData(Data("after".utf8), name: "c.txt", parentID: nil)
        XCTAssertTrue(try onMac.refresh())
        XCTAssertEqual(Set(onMac.allEntries().map(\.id)), [first.id, second.id, third.id])
        XCTAssertEqual(onMac.identity, onPhone.identity)
        XCTAssertEqual(onMac.identities.count, 2, "It answers to both")
        for entry in onMac.allEntries() { XCTAssertNoThrow(try onMac.data(for: entry.id), entry.name) }
    }

    func testWhatOneHandleStoresIsNotLostToAnother() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        for (location, combination) in [(StorageLocation.local, P(0, 1, 6)), (.cloud, P(2, 3, 8))] {
            let store = location == .local ? environment.local : cloud
            let locator = try keys(combination).locator
            // Two handles of one vault that was empty when both were opened, storing in turn.
            let first = try open(combination, new: location)
            let second = try open(combination, new: location)
            let a = try first.createFolder(name: "A", parentID: nil)
            let b = try second.createFolder(name: "B", parentID: nil)
            let c = try first.createFolder(name: "C", parentID: nil)
            XCTAssertEqual(Set(try open(combination).allEntries().map(\.name)), ["A", "B", "C"], "\(location)")
            XCTAssertEqual(Set(first.allEntries().map(\.id)), [a.id, b.id, c.id])

            // One stores at the very moment the other is about to.
            var inner: VaultEntry?
            var met = false
            store.fault = { operation, id in
                if operation == .write, id == locator, !met {
                    met = true
                    inner = try? second.createFolder(name: "D", parentID: nil)
                }
                return false
            }
            let outer = try first.createFolder(name: "E", parentID: nil)
            store.fault = nil
            XCTAssertEqual(Set(try open(combination).allEntries().map(\.name)), ["A", "B", "C", "D", "E"], "\(location)")
            XCTAssertNotNil(inner)

            // Several threads, each with a handle of its own, each adding many things.
            let handles = try (0..<4).map { _ in try open(combination) }
            DispatchQueue.concurrentPerform(iterations: handles.count) { number in
                for item in 0..<10 { _ = try? handles[number].createFolder(name: "T\(number)-\(item)", parentID: nil) }
            }
            XCTAssertEqual(try open(combination).allEntries().count, 45, "\(location)")

            // What one deleted is gone for the other, and a deleted vault is not written again.
            try second.delete(ids: [outer.id])
            XCTAssertThrowsError(try first.rename(id: outer.id, to: "F")) { XCTAssertEqual($0 as? VaultError, .entryNotFound) }
            XCTAssertEqual(first.allEntries().count, 44)
            try second.destroy()
            XCTAssertThrowsError(try first.createFolder(name: "G", parentID: nil)) { XCTAssertEqual($0 as? VaultError, .changedElsewhere) }
            XCTAssertFalse(try open(combination).isPersisted, "\(location)")
        }
    }

    func testWhatAnotherHandleStoresWhileAVaultIsMovedOrChangedIsNotSilentlyLost() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        for moving in [true, false] {
            let (old, new) = moving ? (P(0, 1, 6), P(0, 1, 6)) : (P(2, 3, 8), P(3, 4, 9))
            let first = try open(old)
            let file = try first.importData(Data("secret".utf8), name: "a.txt", parentID: nil)
            let second = try open(old)
            // The move, or the change, is held up at the moment it stores the index in its new
            // place, for long enough that the other handle would be done if nothing made it wait.
            let (store, locator) = (moving ? cloud : environment.local, try keys(new).locator)
            let reached = DispatchSemaphore(value: 0), done = DispatchSemaphore(value: 0), finished = DispatchSemaphore(value: 0)
            let guardian = NSLock()
            var held = false
            store.fault = { operation, id in
                guardian.lock()
                let hold = operation == .write && id == locator && !held
                if hold { held = true }
                guardian.unlock()
                if hold {
                    reached.signal()
                    _ = done.wait(timeout: .now() + 0.3)
                }
                return false
            }
            var outcome: Result<Void, Error> = .success(())
            Thread.detachNewThread {
                outcome = Result { moving ? try first.relocate(to: .cloud) : try first.changeCombination(to: new) }
                finished.signal()
            }
            reached.wait()
            let late = Result { try second.createFolder(name: "late", parentID: nil) }
            done.signal()
            finished.wait()
            store.fault = nil
            XCTAssertNoThrow(try outcome.get(), "\(moving)")
            // Either it was refused, or it is in the vault where the vault is now.
            let now = try open(new)
            XCTAssertEqual(try now.data(for: file.id), Data("secret".utf8))
            switch late {
            case .success(let folder): XCTAssertNotNil(now.entry(id: folder.id), "Stored, and then gone: \(moving)")
            case .failure(let error): XCTAssertEqual(error as? VaultError, .changedElsewhere, "\(moving)")
            }
            XCTAssertEqual(environment.local.blobCount + cloud.blobCount, 2, "One index and one file")
            try now.destroy()
        }
    }

    func testAnEditInAVersionOfACopyReplacesWhatTheVaultTookFromThatCopy() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let (files, copy, secrets) = try twoVaultsUnderTheirOwnSecrets(P(0, 1, 6))
        // The copy is folded in while storage will not let go of its index.
        cloud.fault = { _, id in id == copy }
        let vault = try open(P(0, 1, 6))
        XCTAssertEqual(vault.fileCount, 2)
        cloud.fault = nil
        // A device that has the second secret only then edits the file in its copy, which
        // destroys the contents both indexes list. iCloud keeps that as a version next to it.
        let alone = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("alone")), cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf
        )
        let before = try cloud.read(copy)
        try Vault.open(combination: P(0, 1, 6), environment: alone).updateData(Data("edited".utf8), for: files[1].id)
        var versions = [try cloud.read(copy)]
        try cloud.write(before, id: copy)
        cloud.conflictSource = { id in
            id == copy ? versions.map { data in BlobStore.Conflict(read: { data }, settle: { versions.removeAll { $0 == data } }) } : []
        }
        // The vault ends up with the edit in place of what it had, not next to it.
        try vault.relocate(to: .local)
        XCTAssertEqual(Set(vault.allEntries().map(\.id)), Set(files.map(\.id)))
        XCTAssertEqual(try vault.data(for: files[1].id), Data("edited".utf8))
        XCTAssertEqual(vault.entry(id: files[1].id)?.name, "a 2.txt", "Where the vault had it")
        for entry in vault.allEntries() { XCTAssertNoThrow(try vault.data(for: entry.id), entry.name) }
        XCTAssertEqual(cloud.blobCount, 0)
        try vault.relocate(to: .cloud)
        XCTAssertEqual(try open(P(0, 1, 6)).fileCount, 2)
    }

    func testAnEmptyVaultThatFindsAnIndexUnderItsCombinationBecomesWhatThatLeadsTo() throws {
        let local = environment.local
        for stuck in [false, true] {
            let (old, new) = stuck ? (P(5, 6, 11), P(7, 8, 13)) : (P(0, 1, 6), P(2, 3, 8))
            // Opened when nothing was stored under the combination.
            let empty = try open(new)
            XCTAssertFalse(empty.isPersisted)
            // Then a change that was to give another vault this combination stops half-way.
            let (_, file, _, stray, _) = try leftOpeningWithBoth(old, new)
            if stuck { local.fault = { _, id in id == stray } }
            // What is stored through the empty one goes into that vault: there is one list of
            // its files, not a second one that can be written to.
            let added = try empty.importData(Data("added".utf8), name: "b.txt", parentID: nil)
            XCTAssertEqual(Set(empty.allEntries().map(\.id)), [file.id, added.id], "\(stuck)")
            XCTAssertEqual(empty.identity, try open(old).identity)
            try empty.delete(ids: [file.id])
            let original = try open(old)
            XCTAssertEqual(original.allEntries().map(\.id), [added.id], "\(stuck)")
            XCTAssertEqual(try original.data(for: added.id), Data("added".utf8))
            local.fault = nil
            _ = try open(old)
            XCTAssertFalse(try open(new).isPersisted, "\(stuck)")
            // Nor is it given a kind as if it were unused.
            let late = try open(P(10, 11, 16))
            _ = try leftOpeningWithBoth(stuck ? P(12, 13, 18) : P(15, 16, 21), P(10, 11, 16))
            XCTAssertThrowsError(try late.claim(as: .decoy)) { XCTAssertEqual($0 as? VaultError, .combinationInUse) }
            XCTAssertEqual(late.kind, .primary, "It is the vault that index led to")
            try late.destroy()
        }
    }

    func testARetriedChangeDoesNotTakeACombinationThatIsInUseInTheOtherStore() throws {
        let mac = try device("mac")
        let (vault, file, _, stray, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // Storage still holds on to the index the change left on the device. Meanwhile another
        // device stores a vault of its own under that combination, in iCloud.
        environment.local.fault = { _, id in id == stray }
        let other = try Vault.open(combination: P(2, 3, 8), environment: mac, newVaultLocation: .cloud)
            .importData(Data("another vault".utf8), name: "x.txt", parentID: nil)
        let blobs = environment.local.blobCount
        XCTAssertThrowsError(try vault.changeCombination(to: P(2, 3, 8))) { XCTAssertEqual($0 as? VaultError, .combinationInUse) }
        XCTAssertEqual(environment.local.blobCount, blobs, "Nothing was re-encrypted for it")
        environment.local.fault = nil
        let theirs = try Vault.open(combination: P(2, 3, 8), environment: mac)
        XCTAssertEqual(theirs.allEntries().map(\.id), [other.id])
        XCTAssertEqual(try theirs.data(for: other.id), Data("another vault".utf8))
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: file.id), Data("secret".utf8))
    }

    func testAVaultReachedThroughAnotherCombinationIsOpenedWithItsOwnBeforeAllOfItIsChanged() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let secrets = [Data(repeating: 1, count: 32), Data(repeating: 9, count: 32)]
        environment = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        let alone = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("alone")), cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf
        )
        let (_, file, _, _, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        // A device that has the second secret only keeps a vault under the same combination.
        let theirs = try Vault.open(combination: P(0, 1, 6), environment: alone, newVaultLocation: .cloud)
            .importData(Data("theirs".utf8), name: "t.txt", parentID: nil)
        // Reached through the combination it was to get, the vault knows its own keys, and not
        // what its combination opens under the other secret.
        let reached = try open(P(2, 3, 8))
        XCTAssertEqual(reached.allEntries().map(\.id), [file.id])
        XCTAssertThrowsError(try reached.changeCombination(to: P(3, 4, 9))) { XCTAssertEqual($0 as? VaultError, .changedElsewhere) }
        XCTAssertThrowsError(try reached.relocate(to: .cloud)) { XCTAssertEqual($0 as? VaultError, .changedElsewhere) }
        XCTAssertThrowsError(try reached.destroy()) { XCTAssertEqual($0 as? VaultError, .changedElsewhere) }
        XCTAssertFalse(try open(P(3, 4, 9)).isPersisted)
        XCTAssertEqual(try reached.data(for: file.id), Data("secret".utf8))
        // It can still be used, and opened with its own combination it is all there, and changed
        // as a whole: the old combination then opens nothing anywhere.
        try reached.importData(Data("more".utf8), name: "m.txt", parentID: nil)
        let whole = try open(P(0, 1, 6))
        XCTAssertEqual(whole.fileCount, 3)
        try whole.changeCombination(to: P(3, 4, 9))
        for reach in [environment!, alone] {
            XCTAssertFalse(try Vault.open(combination: P(0, 1, 6), environment: reach).isPersisted)
            let changed = try Vault.open(combination: P(3, 4, 9), environment: reach)
            XCTAssertEqual(changed.fileCount, 3)
            XCTAssertNotNil(changed.entry(id: theirs.id))
            for entry in changed.allEntries() { XCTAssertNoThrow(try changed.data(for: entry.id), entry.name) }
        }
    }

    func testAHideoutKeepsItsKindWhateverAnotherIndexUnderItsCombinationSays() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let cloud = try XCTUnwrap(environment.cloud)
        // Two devices store under one combination at the same time, and iCloud lets one count.
        for (number, (kept, aside)) in [(VaultKind.regular, VaultKind.decoy), (.decoy, .regular), (.primary, .decoy)].enumerated() {
            let combination = [P(0, 1, 6), P(2, 3, 8), P(3, 4, 9)][number]
            let locator = try keys(combination).locator
            func make(_ kind: VaultKind, on device: VaultEnvironment) throws -> Vault {
                let vault = try Vault.open(combination: combination, environment: device, newVaultLocation: .cloud)
                if kind != .regular { try vault.claim(as: kind) }
                try vault.importData(Data("\(kind)".utf8), name: "a.txt", parentID: nil)
                return vault
            }
            _ = try make(aside, on: phone)
            let version = try cloud.read(locator)
            cloud.remove(locator)
            let onMac = try make(kept, on: mac)
            try keepAsConflict(version, of: combination)
            XCTAssertTrue(try onMac.refresh())
            XCTAssertTrue(cloud.conflicts(of: locator).isEmpty)
            XCTAssertEqual(onMac.fileCount, 2)
            XCTAssertEqual(onMac.kind, kept, "\(kept) with \(aside) beside it")
            XCTAssertEqual(try open(combination).kind, kept)
            cloud.conflictSource = nil
        }
        // A copy on the device is folded into the vault in iCloud, which stays what it is.
        let offline = VaultEnvironment(local: environment.local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        for (number, (kept, folded)) in [(VaultKind.regular, VaultKind.decoy), (.decoy, .regular)].enumerated() {
            let combination = [P(5, 6, 11), P(7, 8, 13)][number]
            let inCloud = try Vault.open(combination: combination, environment: mac, newVaultLocation: .cloud)
            if kept != .regular { try inCloud.claim(as: kept) }
            try inCloud.importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
            let onDevice = try Vault.open(combination: combination, environment: offline)
            if folded != .regular { try onDevice.claim(as: folded) }
            try onDevice.importData(Data("on the device".utf8), name: "b.txt", parentID: nil)
            let joined = try open(combination)
            XCTAssertEqual(joined.fileCount, 2)
            XCTAssertEqual(joined.kind, kept, "\(kept) with a \(folded) copy")
        }
    }

    func testAVaultThatTurnsOutToBeAnotherIsNotDeletedBeforeItsVersionsAreRead() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        // Opened when nothing was stored under the combination.
        let empty = try open(P(2, 3, 8), new: .cloud)
        XCTAssertFalse(empty.isPersisted)
        // Then a change that was to give another vault this combination stops half-way, and
        // another device stores a version of that vault's index which cannot be read here yet.
        let (_, file, index, _, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud: true)
        let keys = try keys(P(0, 1, 6))
        XCTAssertEqual(index, keys.locator)
        cloud.conflictSource = { id in
            id == index ? [BlobStore.Conflict(read: { throw StoreError.downloadTimedOut }, settle: {})] : []
        }
        // Deleting through the empty one is deleting that vault, version and all. While the
        // version cannot be read, nothing at all is touched.
        let stored = cloud.blobCount
        func isWhole() throws -> Bool {
            let listed = try storedIndex(P(0, 1, 6), in: cloud).entries[file.id]
            return cloud.blobCount == stored && listed?.blobID.map(cloud.exists) == true
        }
        XCTAssertThrowsError(try empty.destroy()) { XCTAssertEqual($0 as? StoreError, .downloadTimedOut) }
        XCTAssertTrue(try isWhole())
        try keepAsConflict(try asNewerVersion(try cloud.read(index), keys: keys), of: P(0, 1, 6))
        XCTAssertThrowsError(try empty.destroy()) { XCTAssertEqual($0 as? VaultError, .newerVersion) }
        XCTAssertTrue(try isWhole())
        cloud.conflictSource = nil
        try empty.destroy()
        XCTAssertEqual(cloud.blobCount, 0)
    }

    func testASaveMadeWhileAnOpeningFoldsTwoCopiesTogetherIsKept() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        for onDevice in [false, true] {
            let combination = onDevice ? P(2, 3, 8) : P(0, 1, 6)
            let locator = try keys(combination).locator
            // A vault in iCloud, and a copy of it made on the device while iCloud was away.
            let kept = try open(combination, new: .cloud)
            let first = try kept.importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
            let apart = try Vault.open(combination: combination, environment: offline)
            let second = try apart.importData(Data("on the device".utf8), name: "b.txt", parentID: nil)
            // An opening folds the two together. At the moment it is about to store the result
            // in iCloud, or to take the device's index away, something is saved to that very
            // index through a handle that was open before.
            var late: VaultEntry?
            var met = false
            let store = onDevice ? local : cloud
            store.fault = { operation, id in
                if id == locator, operation == (onDevice ? .remove : .write), !met {
                    met = true
                    late = try? (onDevice ? apart : kept).createFolder(name: "late", parentID: nil)
                }
                return false
            }
            let joined = try open(combination)
            store.fault = nil
            let folder = try XCTUnwrap(late, "\(onDevice)")
            XCTAssertEqual(Set(joined.allEntries().map(\.id)), [first.id, second.id, folder.id], "\(onDevice)")
            XCTAssertEqual(Set(try open(combination).allEntries().map(\.id)), [first.id, second.id, folder.id], "\(onDevice)")
            for entry in joined.allEntries() where !entry.isFolder { XCTAssertNoThrow(try joined.data(for: entry.id), entry.name) }
            XCTAssertEqual(local.blobCount, 0, "The device's copy is gone, with nothing left in it: \(onDevice)")
        }
    }

    func testAMoveThatLosesToAnotherMoveOfTheSameVaultLeavesItWhole() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        func check(_ outcomes: [Result<Void, Error>], _ combination: Combination, _ file: VaultEntry, _ message: String) throws {
            let moved = outcomes.filter { if case .success = $0 { return true } else { return false } }
            XCTAssertEqual(moved.count, 1, message)
            for case .failure(let error) in outcomes { XCTAssertEqual(error as? VaultError, .changedElsewhere, message) }
            cloud.fault = nil
            let vault = try open(combination)
            XCTAssertEqual(vault.location, .cloud, message)
            XCTAssertEqual(try vault.data(for: file.id), Data("secret".utf8), message)
            XCTAssertNotNil(vault.thumbnailData(for: file.id), message)
            XCTAssertEqual(cloud.blobCount, 3, "The index, the file and its thumbnail: \(message)")
            XCTAssertEqual(local.blobCount, 0, message)
            try vault.destroy()
        }
        func twoHandles(_ combination: Combination) throws -> (Vault, Vault, VaultEntry) {
            let first = try open(combination)
            let file = try first.importData(
                Data("secret".utf8), name: "a.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8))
            )
            return (first, try open(combination), file)
        }

        // The second moves the vault at the very moment the first is about to store its index
        // at the destination.
        var (first, second, file) = try twoHandles(P(0, 1, 6))
        var locator = try keys(P(0, 1, 6)).locator
        var inner: Result<Void, Error>?
        var met = false
        cloud.fault = { operation, id in
            if operation == .write, id == locator, !met {
                met = true
                inner = Result { try second.relocate(to: .cloud) }
            }
            return false
        }
        let outer = Result { try first.relocate(to: .cloud) }
        try check([outer, try XCTUnwrap(inner)], P(0, 1, 6), file, "one inside the other")

        // The same from two threads.
        (first, second, file) = try twoHandles(P(2, 3, 8))
        locator = try keys(P(2, 3, 8)).locator
        let reached = DispatchSemaphore(value: 0), done = DispatchSemaphore(value: 0), finished = DispatchSemaphore(value: 0)
        let guardian = NSLock()
        var held = false
        cloud.fault = { operation, id in
            guardian.lock()
            let hold = operation == .write && id == locator && !held
            if hold { held = true }
            guardian.unlock()
            if hold {
                reached.signal()
                _ = done.wait(timeout: .now() + 0.3)
            }
            return false
        }
        var slow: Result<Void, Error> = .success(())
        let (mover, other) = (first, second)
        Thread.detachNewThread {
            slow = Result { try mover.relocate(to: .cloud) }
            finished.signal()
        }
        reached.wait()
        let fast = Result { try other.relocate(to: .cloud) }
        done.signal()
        finished.wait()
        try check([slow, fast], P(2, 3, 8), file, "two threads")
    }

    func testAChangeThatFindsItsVaultIsAnotherOneAsksForThatToBeOpenedFirst() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let secrets = [Data(repeating: 1, count: 32), Data(repeating: 9, count: 32)]
        environment = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        let alone = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("alone")), cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf
        )
        // Opened when nothing was stored under the combination, under either secret.
        let empty = try open(P(2, 3, 8))
        XCTAssertFalse(empty.isPersisted)
        // Then a change that was to give another vault this combination stops half-way. A copy
        // of that vault is kept under the second secret.
        let (_, file, _, _, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8))
        let theirs = try Vault.open(combination: P(0, 1, 6), environment: alone, newVaultLocation: .cloud)
            .importData(Data("theirs".utf8), name: "t.txt", parentID: nil)
        // Whatever is done to the whole of what the empty one has become would leave the copy
        // out: it knows that vault's keys under one secret only.
        XCTAssertThrowsError(try empty.changeCombination(to: P(3, 4, 9))) { XCTAssertEqual($0 as? VaultError, .changedElsewhere) }
        XCTAssertThrowsError(try empty.relocate(to: .cloud)) { XCTAssertEqual($0 as? VaultError, .changedElsewhere) }
        XCTAssertThrowsError(try empty.destroy()) { XCTAssertEqual($0 as? VaultError, .changedElsewhere) }
        XCTAssertFalse(try open(P(3, 4, 9)).isPersisted)
        XCTAssertEqual(try Vault.open(combination: P(0, 1, 6), environment: alone).data(for: theirs.id), Data("theirs".utf8))
        // Opened with its own combination it is all there, and changes as a whole.
        let whole = try open(P(0, 1, 6))
        XCTAssertEqual(Set(whole.allEntries().map(\.id)), [file.id, theirs.id])
        try whole.changeCombination(to: P(3, 4, 9))
        for reach in [environment!, alone] {
            XCTAssertFalse(try Vault.open(combination: P(0, 1, 6), environment: reach).isPersisted)
            XCTAssertEqual(try Vault.open(combination: P(3, 4, 9), environment: reach).fileCount, 2)
        }
    }

    func testTheFirstThingStoredGoesWhereTheCombinationLeadsByThen() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let mac = try device("mac")
        // A vault turns up in iCloud, under the same secret, after an empty one was opened that
        // is to be kept on the device.
        var empty = try open(P(2, 3, 8))
        var theirs = try Vault.open(combination: P(2, 3, 8), environment: mac, newVaultLocation: .cloud)
            .importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
        var folder = try empty.createFolder(name: "mine", parentID: nil)
        XCTAssertEqual(Set(empty.allEntries().map(\.id)), [theirs.id, folder.id])
        XCTAssertEqual(empty.location, .cloud)
        XCTAssertEqual(environment.local.blobCount, 0)

        // The same when it is under another installation secret this device has.
        let secrets = [Data(repeating: 1, count: 32), Data(repeating: 9, count: 32)]
        environment = VaultEnvironment(local: environment.local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        let alone = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("alone")), cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf
        )
        empty = try open(P(0, 1, 6))
        theirs = try Vault.open(combination: P(0, 1, 6), environment: alone, newVaultLocation: .cloud)
            .importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
        folder = try empty.createFolder(name: "mine", parentID: nil)
        XCTAssertEqual(Set(empty.allEntries().map(\.id)), [theirs.id, folder.id])
        XCTAssertEqual(empty.identity, try Vault.open(combination: P(0, 1, 6), environment: alone).identity)
        XCTAssertEqual(environment.local.blobCount, 0)
        XCTAssertEqual(try Vault.open(combination: P(0, 1, 6), environment: alone).allEntries().count, 2)
    }

    func testTheFirstThingStoredKeepsWhatWasStoredWhileItsCopiesBecameOne() throws {
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let locator = try keys(P(0, 1, 6)).locator
        // Opened when nothing was stored under the combination.
        let empty = try open(P(0, 1, 6))
        XCTAssertFalse(empty.isPersisted)
        // Then there is a vault in iCloud, and a copy of it made on the device while iCloud was away.
        let kept = try open(P(0, 1, 6), new: .cloud)
        let first = try kept.importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
        let second = try Vault.open(combination: P(0, 1, 6), environment: offline)
            .importData(Data("on the device".utf8), name: "b.txt", parentID: nil)
        // The first thing stored through the empty one folds the two together. Once the merged
        // index is in iCloud, and the device's is about to go, something is saved to the vault
        // through the handle that was open before.
        var late: VaultEntry?
        var met = false
        local.fault = { operation, id in
            if id == locator, operation == .remove, !met {
                met = true
                late = try? kept.createFolder(name: "late", parentID: nil)
            }
            return false
        }
        let mine = try empty.createFolder(name: "mine", parentID: nil)
        local.fault = nil
        let all: Set = [first.id, second.id, try XCTUnwrap(late).id, mine.id]
        XCTAssertEqual(Set(try open(P(0, 1, 6)).allEntries().map(\.id)), all)
        XCTAssertEqual(Set(empty.allEntries().map(\.id)), all)
        XCTAssertEqual(empty.location, .cloud)
    }

    func testAPlaceholderThatBecameAVaultMeanwhileIsNotTakenAway() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        for threads in [false, true] {
            let combination = threads ? P(2, 3, 8) : P(0, 1, 6)
            let reserved = try keys(combination)
            // A placeholder in iCloud, left where an index could not be removed.
            try cloud.write(BlobCipher.encrypt(try VaultIndex(kind: .regular).encoded(), key: reserved.indexKey), id: reserved.locator)
            cloud.fault = { operation, id in operation == .remove && id == reserved.locator }
            let (mine, theirs) = (try open(combination), try open(combination, new: .cloud))
            XCTAssertFalse(mine.isPersisted || theirs.isPersisted || cloud.isAbsent(reserved.locator))
            // The first thing stored on the device finds the placeholder. At the moment it is
            // about to clear it away, another handle takes the combination for the first
            // hideout, in iCloud, and stores a folder there.
            var taken: Result<VaultEntry, Error>?
            func take() {
                taken = Result {
                    try theirs.claim(as: .primary)
                    return try theirs.createFolder(name: "theirs", parentID: nil)
                }
            }
            let guardian = NSLock()
            var met = false
            let reached = DispatchSemaphore(value: 0), done = DispatchSemaphore(value: 0)
            cloud.fault = { operation, id in
                guardian.lock()
                let first = operation == .remove && id == reserved.locator && !met
                if first { met = true }
                guardian.unlock()
                guard first else { return false }
                if threads {
                    reached.signal()
                    _ = done.wait(timeout: .now() + 5)
                } else {
                    take()
                }
                return false
            }
            var folder: Result<VaultEntry, Error>?
            if threads {
                let finished = DispatchSemaphore(value: 0)
                Thread.detachNewThread {
                    folder = Result { try mine.createFolder(name: "mine", parentID: nil) }
                    finished.signal()
                }
                reached.wait()
                take()
                done.signal()
                finished.wait()
            } else {
                folder = Result { try mine.createFolder(name: "mine", parentID: nil) }
            }
            cloud.fault = nil
            let stored = try open(combination)
            XCTAssertEqual(
                Set(stored.allEntries().map(\.id)), [try XCTUnwrap(taken).get().id, try XCTUnwrap(folder).get().id], "\(threads)"
            )
            XCTAssertEqual(stored.kind, .primary, "\(threads)")
            XCTAssertEqual(stored.location, .cloud, "\(threads)")
            XCTAssertEqual(environment.local.blobCount, 0, "\(threads)")
        }
    }

    func testWhatIsDoneToAWholeVaultMovesNothingWhileAVersionCannotBeRead() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let mac = try device("mac")
        for empty in [true, false] {
            let combination = empty ? P(0, 1, 6) : P(2, 3, 8)
            let keys = try keys(combination)
            // A vault opened when nothing was stored under the combination, or one kept on the
            // device.
            let vault = try open(combination)
            var mine: VaultEntry?
            if empty {
                mine = try Vault.open(combination: combination, environment: offline)
                    .importData(Data("on the device".utf8), name: "b.txt", parentID: nil)
            } else {
                mine = try vault.importData(Data("on the device".utf8), name: "b.txt", parentID: nil)
            }
            // Then another device makes a vault under the combination in iCloud, and a third
            // stores a version of its index that cannot be read here yet.
            let theirs = try Vault.open(combination: combination, environment: mac, newVaultLocation: .cloud)
                .importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
            cloud.conflictSource = { id in
                id == keys.locator ? [BlobStore.Conflict(read: { throw StoreError.downloadTimedOut }, settle: {})] : []
            }
            let before = (try local.read(keys.locator), try cloud.read(keys.locator), local.blobCount, cloud.blobCount)
            func isUntouched() throws -> Bool {
                try local.read(keys.locator) == before.0 && cloud.read(keys.locator) == before.1
                    && local.blobCount == before.2 && cloud.blobCount == before.3
            }
            // Deleting it, changing its combination and moving it all begin by making one vault
            // of the two, which carries the device's file into iCloud. None of them gets that
            // far: each is refused with everything where it was.
            XCTAssertThrowsError(try vault.destroy(), "\(empty)") { XCTAssertEqual($0 as? StoreError, .downloadTimedOut, "\(empty)") }
            XCTAssertTrue(try isUntouched(), "\(empty)")
            XCTAssertThrowsError(try vault.changeCombination(to: P(5, 6, 11)), "\(empty)") {
                XCTAssertEqual($0 as? StoreError, .downloadTimedOut, "\(empty)")
            }
            XCTAssertTrue(try isUntouched(), "\(empty)")
            XCTAssertThrowsError(try vault.relocate(to: .cloud), "\(empty)") { XCTAssertEqual($0 as? StoreError, .downloadTimedOut, "\(empty)") }
            XCTAssertTrue(try isUntouched(), "\(empty)")
            // The same while the version is from a later version of the app.
            try keepAsConflict(try asNewerVersion(try cloud.read(keys.locator), keys: keys), of: combination)
            XCTAssertThrowsError(try vault.destroy(), "\(empty)") { XCTAssertEqual($0 as? VaultError, .newerVersion, "\(empty)") }
            XCTAssertTrue(try isUntouched(), "\(empty)")
            XCTAssertEqual(
                try Vault.open(combination: combination, environment: offline).data(for: try XCTUnwrap(mine).id), Data("on the device".utf8)
            )
            // Once it can be read, all of it goes.
            cloud.conflictSource = nil
            try vault.destroy()
            XCTAssertEqual(local.blobCount, 0, "\(empty)")
            XCTAssertEqual(cloud.blobCount, 0, "\(empty)")
            _ = theirs
        }
    }

    func testWhatAMergeCopiedForAnIndexItDidNotStoreDoesNotStay() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let locator = try keys(P(0, 1, 6)).locator
        // A vault in iCloud, and a copy of it made on the device while iCloud was away.
        let kept = try open(P(0, 1, 6), new: .cloud)
        let first = try kept.importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
        let apart = try Vault.open(combination: P(0, 1, 6), environment: offline)
        let deleted = try apart.importData(Data("deleted meanwhile".utf8), name: "b.txt", parentID: nil)
        let second = try apart.importData(Data("on the device".utf8), name: "c.txt", parentID: nil)
        let carried = try contents(of: second, under: P(0, 1, 6), in: local)
        // An opening folds the two together, and has copied the device's files to iCloud. At
        // the moment it is about to store the merged index, both indexes are stored again: a
        // folder is added in iCloud, and one of the files is deleted on the device.
        var late: VaultEntry?
        var met = false
        cloud.fault = { operation, id in
            if id == locator, operation == .write, cloud.exists(carried), !met {
                met = true
                late = try? kept.createFolder(name: "late", parentID: nil)
                do { try apart.delete(ids: [deleted.id]) } catch { XCTFail("\(error)") }
            }
            return false
        }
        let joined = try open(P(0, 1, 6))
        cloud.fault = nil
        // The merge is made again, of what is there then. What it had copied of the deleted
        // file is in no index, and does not stay.
        XCTAssertEqual(Set(joined.allEntries().map(\.id)), [first.id, second.id, try XCTUnwrap(late).id])
        XCTAssertEqual(try joined.data(for: second.id), Data("on the device".utf8))
        XCTAssertEqual(cloud.blobCount, 3, "The index and the two files")
        XCTAssertEqual(local.blobCount, 0)
        try joined.destroy()
        XCTAssertEqual(cloud.blobCount, 0)
    }

    func testAMergeThatFailsLeavesWhatAnotherMergeOfTheSameIndexStored() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        for threads in [false, true] {
            let combination = threads ? P(2, 3, 8) : P(0, 1, 6)
            let locator = try keys(combination).locator
            // A vault in iCloud, and a copy of it made on the device while iCloud was away.
            let first = try open(combination, new: .cloud).importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
            let second = try Vault.open(combination: combination, environment: offline).importData(
                Data("on the device".utf8), name: "b.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8))
            )
            let carried = try contents(of: second, under: combination, in: local)
            // Two openings fold the two together at the same time. The first has copied the
            // device's file to iCloud and then cannot store the merged index. The second finds
            // the file in place, stores the index and takes the device's copy away.
            let guardian = NSLock()
            var met = false
            var other: Result<Vault, Error>?
            let reached = DispatchSemaphore(value: 0), done = DispatchSemaphore(value: 0)
            cloud.fault = { operation, id in
                guardian.lock()
                let isFirst = operation == .write && id == locator && cloud.exists(carried) && !met
                if isFirst { met = true }
                guardian.unlock()
                guard isFirst else { return false }
                if threads {
                    reached.signal()
                    _ = done.wait(timeout: .now() + 0.5)
                } else {
                    other = Result { try self.open(combination) }
                }
                return true
            }
            var failed: Result<Vault, Error>?
            if threads {
                let finished = DispatchSemaphore(value: 0)
                Thread.detachNewThread {
                    failed = Result { try self.open(combination) }
                    finished.signal()
                }
                reached.wait()
                other = Result { try self.open(combination) }
                done.signal()
                finished.wait()
            } else {
                failed = Result { try self.open(combination) }
            }
            cloud.fault = nil
            XCTAssertThrowsError(try XCTUnwrap(failed).get(), "\(threads)")
            let joined = try XCTUnwrap(other).get()
            for vault in [joined, try open(combination)] {
                XCTAssertEqual(Set(vault.allEntries().map(\.id)), [first.id, second.id], "\(threads)")
                XCTAssertEqual(try vault.data(for: second.id), Data("on the device".utf8), "\(threads)")
                XCTAssertEqual(vault.thumbnailData(for: second.id), Data("t".utf8), "\(threads)")
            }
            XCTAssertEqual(local.blobCount, 0, "\(threads)")
            try joined.destroy()
            XCTAssertEqual(cloud.blobCount, 0, "\(threads)")
        }
    }

    func testAnOpeningDuringAChangeOfCombinationLeavesOneVaultThatIsWhole() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let mac = try device("mac")
        // Whichever of the two the vault ends up under, that combination opens the file and
        // the other does not.
        func check(_ outcome: Result<Void, Error>, _ old: Combination, _ new: Combination, _ file: VaultEntry, _ message: String) throws {
            local.fault = nil
            cloud.fault = nil
            let (underOld, underNew) = (try open(old), try open(new))
            switch outcome {
            case .success:
                XCTAssertEqual(try underNew.data(for: file.id), Data("on the device".utf8), message)
                XCTAssertNotNil(underNew.thumbnailData(for: file.id), message)
                XCTAssertNil(underOld.entry(id: file.id), message)
            case .failure:
                XCTAssertEqual(try underOld.data(for: file.id), Data("on the device".utf8), message)
                XCTAssertNotNil(underOld.thumbnailData(for: file.id), message)
                XCTAssertFalse(underNew.isPersisted, message)
            }
        }
        // A vault on the device, open since before iCloud arrived, and one that another device
        // made under the same combination in iCloud.
        func setUp(_ combination: Combination) throws -> (Vault, VaultEntry) {
            let vault = try Vault.open(combination: combination, environment: offline)
            let file = try vault.importData(
                Data("on the device".utf8), name: "b.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8))
            )
            _ = try Vault.open(combination: combination, environment: mac, newVaultLocation: .cloud)
                .importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
            return (vault, file)
        }

        // The combination is entered again, and the two are folded together, at the moment the
        // change of combination has the key back to the old index to store, or the old index to
        // take away.
        let pairs = [(P(0, 1, 6), P(2, 3, 8)), (P(5, 6, 11), P(7, 8, 13))]
        for (number, (old, new)) in pairs.enumerated() {
            let (vault, file) = try setUp(old)
            let watched = number == 0 ? Vault.link(for: try keys(new)).locator : try keys(old).locator
            var met = false
            var opened: Result<Vault, Error>?
            local.fault = { operation, id in
                if id == watched, operation == (number == 0 ? .write : .remove), !met {
                    met = true
                    opened = Result { try self.open(old) }
                }
                return false
            }
            let outcome = Result { try vault.changeCombination(to: new) }
            XCTAssertNoThrow(try XCTUnwrap(opened).get(), "\(number)")
            try check(outcome, old, new, file, "one inside the other, \(number)")
        }

        // The same from two threads: the opening has read the device's index and is about to
        // store the merged one when the change of combination completes.
        let (old, new) = (P(10, 11, 16), P(12, 13, 18))
        let (vault, file) = try setUp(old)
        let (link, locator) = (Vault.link(for: try keys(new)).locator, try keys(old).locator)
        let guardian = NSLock()
        var (heldChange, heldOpening) = (false, false)
        let changeReached = DispatchSemaphore(value: 0), changeGo = DispatchSemaphore(value: 0)
        let openingReached = DispatchSemaphore(value: 0), openingGo = DispatchSemaphore(value: 0)
        local.fault = { operation, id in
            guardian.lock()
            let hold = operation == .write && id == link && !heldChange
            if hold { heldChange = true }
            guardian.unlock()
            if hold {
                changeReached.signal()
                _ = changeGo.wait(timeout: .now() + 5)
            }
            return false
        }
        cloud.fault = { operation, id in
            guardian.lock()
            let hold = operation == .write && id == locator && !heldOpening
            if hold { heldOpening = true }
            guardian.unlock()
            if hold {
                openingReached.signal()
                _ = openingGo.wait(timeout: .now() + 5)
            }
            return false
        }
        var outcome: Result<Void, Error> = .success(())
        var opened: Result<Vault, Error>?
        let changed = DispatchSemaphore(value: 0), joined = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            outcome = Result { try vault.changeCombination(to: new) }
            changed.signal()
        }
        changeReached.wait()
        Thread.detachNewThread {
            opened = Result { try self.open(old) }
            joined.signal()
        }
        // The opening gets as far as it can while the change is held.
        _ = openingReached.wait(timeout: .now() + 0.5)
        changeGo.signal()
        changed.wait()
        openingGo.signal()
        joined.wait()
        XCTAssertNoThrow(try XCTUnwrap(opened).get())
        try check(outcome, old, new, file, "two threads")
    }

    func testWhatIsStoredWhileAVaultIsDeletedOrEmptiedIsNotLeftBehind() throws {
        let (phone, mac) = (try device("phone"), try device("mac"))
        let cloud = try XCTUnwrap(environment.cloud)
        let locator = try keys(P(0, 1, 6)).locator
        // A vault in iCloud, open on two devices. One deletes it, and at the moment its index is
        // about to go the other stores a file in it.
        var onPhone = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
        var file = try onPhone.importData(Data("first".utf8), name: "a.txt", parentID: nil)
        var onMac = try Vault.open(combination: P(0, 1, 6), environment: mac)
        var late: VaultEntry?
        var met = false
        cloud.fault = { operation, id in
            if id == locator, operation == .remove, !met {
                met = true
                late = try? onMac.importData(Data("stored meanwhile".utf8), name: "b.txt", parentID: nil)
            }
            return false
        }
        try onPhone.destroy()
        XCTAssertNotNil(late)
        XCTAssertEqual(cloud.blobCount, 0, "What the other stored went with the vault")
        XCTAssertFalse(try Vault.open(combination: P(0, 1, 6), environment: mac).isPersisted)

        // The same when one deletes the last thing in it: the vault is not taken away from
        // under what the other has just stored.
        onPhone = try Vault.open(combination: P(0, 1, 6), environment: phone, newVaultLocation: .cloud)
        file = try onPhone.importData(Data("first".utf8), name: "a.txt", parentID: nil)
        onMac = try Vault.open(combination: P(0, 1, 6), environment: mac)
        (late, met) = (nil, false)
        try onPhone.delete(ids: [file.id])
        cloud.fault = nil
        let stored = try Vault.open(combination: P(0, 1, 6), environment: phone)
        XCTAssertEqual(stored.allEntries().map(\.id), [try XCTUnwrap(late).id])
        XCTAssertEqual(try stored.data(for: try XCTUnwrap(late).id), Data("stored meanwhile".utf8))
        XCTAssertEqual(cloud.blobCount, 2, "The index and the one file")
    }

    func testWhatAMergeCopiedStaysWhileAVersionOfTheIndexListsIt() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let mac = try device("mac")
        for readable in [true, false] {
            let combination = readable ? P(0, 1, 6) : P(2, 3, 8)
            let locator = try keys(combination).locator
            // A vault another device keeps in iCloud. What it stored last has not arrived here.
            let theirs = try Vault.open(combination: combination, environment: mac, newVaultLocation: .cloud)
            let first = try theirs.importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
            let arrived = try cloud.read(locator)
            let late = try theirs.createFolder(name: "late", parentID: nil)
            let onItsWay = try cloud.read(locator)
            try cloud.write(arrived, id: locator)
            // And a copy of the vault made on this device while iCloud was away.
            let second = try Vault.open(combination: combination, environment: offline).importData(
                Data("on the device".utf8), name: "b.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8))
            )
            let carried = try contents(of: second, under: combination, in: local)
            // An opening folds the two together, and has copied the device's file to iCloud.
            // Before it stores the merged index another opening does the same: it finds the file
            // in place, stores an index that lists it and takes the device's copy away. Then
            // what the other device stored arrives. iCloud keeps that as the index, and sets the
            // one that lists the device's file aside as a version of it.
            var met = false
            var other: Result<Vault, Error>?
            var merged = Data()
            cloud.fault = { operation, id in
                guard operation == .write, id == locator, cloud.exists(carried), !met else { return false }
                met = true
                other = Result { try self.open(combination) }
                do {
                    merged = try cloud.read(locator)
                    try cloud.write(onItsWay, id: locator)
                    if readable {
                        try self.keepAsConflict(merged, of: combination)
                    } else {
                        // Which cannot be read here yet.
                        cloud.conflictSource = { id in
                            id == locator ? [BlobStore.Conflict(read: { throw StoreError.downloadTimedOut }, settle: {})] : []
                        }
                    }
                } catch {
                    XCTFail("\(error)")
                }
                return false
            }
            let joined = try open(combination)
            cloud.fault = nil
            XCTAssertNoThrow(try XCTUnwrap(other).get(), "\(readable)")
            // The first opening finds the device's index gone and an index in iCloud that does
            // not list what it copied. It is still part of the vault: the version lists it.
            if !readable {
                XCTAssertEqual(Set(joined.allEntries().map(\.id)), [first.id, late.id])
                try keepAsConflict(merged, of: combination)
            }
            try joined.refresh()
            for vault in [joined, try open(combination)] {
                XCTAssertEqual(Set(vault.allEntries().map(\.id)), [first.id, late.id, second.id], "\(readable)")
                XCTAssertEqual(try vault.data(for: second.id), Data("on the device".utf8), "\(readable)")
                XCTAssertEqual(vault.thumbnailData(for: second.id), Data("t".utf8), "\(readable)")
            }
            XCTAssertEqual(local.blobCount, 0, "\(readable)")
            try joined.destroy()
            XCTAssertEqual(cloud.blobCount, 0, "\(readable)")
        }
    }

    func testAMoveThatIsTakenBackLeavesWhatWasStoredAtTheDestinationMeanwhile() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let mac = try device("mac")
        // The last two: iCloud keeps what was saved there as a version next to the index, which
        // itself is as the move stored it. It does so at once, or only after the first time it
        // is asked whether there are versions, when it says there are none.
        enum Arrival { case inTheIndex, asAVersion, asAVersionLater }
        let cases: [(combination: Combination, destination: StorageLocation, threads: Bool, arrival: Arrival)] = [
            (P(0, 1, 6), .cloud, false, .inTheIndex), (P(2, 3, 8), .cloud, true, .inTheIndex), (P(5, 6, 11), .local, false, .inTheIndex),
            (P(7, 8, 13), .cloud, false, .asAVersion), (P(10, 11, 16), .cloud, false, .asAVersionLater),
        ]
        for (combination, destination, threads, arrival) in cases {
            let message = "to \(destination), \(threads), \(arrival)"
            let locator = try keys(combination).locator
            let origin: StorageLocation = destination == .cloud ? .local : .cloud
            let source = destination == .cloud ? local : cloud
            // A vault in one of the two stores. Something else has the combination open that
            // sees only the other store, with nothing under the combination there so far:
            // another device for iCloud, and for this device what was opened without iCloud.
            let vault = try open(combination, new: origin)
            let first = try vault.importData(Data("first".utf8), name: "a.txt", parentID: nil)
            let elsewhere = destination == .cloud ? mac : offline
            let other = try Vault.open(combination: combination, environment: elsewhere, newVaultLocation: destination)
            // The vault moves. Its index is at the destination, and the one where it was will
            // not go. At that moment the other one stores a file in the vault it finds there.
            let guardian = NSLock()
            var met = false
            var late: Result<VaultEntry, Error>?
            source.fault = { operation, id in
                guard operation == .remove, id == locator else { return false }
                guardian.lock()
                let isFirst = !met
                met = true
                guardian.unlock()
                guard isFirst else { return true }
                func store() { late = Result { try other.importData(Data("stored meanwhile".utf8), name: "b.txt", parentID: nil) } }
                if threads {
                    let stored = DispatchSemaphore(value: 0)
                    Thread.detachNewThread {
                        store()
                        stored.signal()
                    }
                    _ = stored.wait(timeout: .now() + 5)
                } else if arrival != .inTheIndex {
                    func deliver() {
                        do {
                            let published = try cloud.read(locator)
                            store()
                            let saved = try cloud.read(locator)
                            try cloud.write(published, id: locator)
                            try self.keepAsConflict(saved, of: combination)
                        } catch {
                            XCTFail("\(error)")
                        }
                    }
                    if arrival == .asAVersion {
                        deliver()
                    } else {
                        cloud.conflictSource = { id in
                            if id == locator { deliver() }
                            return []
                        }
                    }
                } else {
                    store()
                }
                return true
            }
            XCTAssertThrowsError(try vault.relocate(to: destination), message) { XCTAssertEqual($0 as? VaultError, .deletionFailed, message) }
            source.fault = nil
            // The vault is where it was. The index the move had stored at the destination is
            // not taken away from under what was saved to it there.
            XCTAssertEqual(vault.location, origin, message)
            XCTAssertEqual(vault.hasCopyInCloud, destination == .cloud, message)
            XCTAssertEqual(try vault.data(for: first.id), Data("first".utf8), message)
            let entry = try XCTUnwrap(late).get()
            let found = try Vault.open(combination: combination, environment: elsewhere)
            XCTAssertEqual(try found.data(for: entry.id), Data("stored meanwhile".utf8), message)
            XCTAssertEqual(try found.data(for: first.id), Data("first".utf8), message)
            // With both in view the two are one vault, which holds each file once.
            let joined = try open(combination)
            XCTAssertEqual(joined.location, .cloud, message)
            XCTAssertEqual(Set(joined.allEntries().map(\.id)), [first.id, entry.id], message)
            XCTAssertEqual(try joined.data(for: first.id), Data("first".utf8), message)
            XCTAssertEqual(try joined.data(for: entry.id), Data("stored meanwhile".utf8), message)
            XCTAssertEqual(local.blobCount, 0, message)
            XCTAssertEqual(cloud.blobCount, 3, "The index and the two files, " + message)
            try joined.destroy()
            XCTAssertEqual(cloud.blobCount, 0, message)
        }
    }

    func testACombinationIsNotChangedPartWayWhileAnIndexItOpensCannotBeUsed() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let secrets = [Data(repeating: 9, count: 32), Data(repeating: 1, count: 32)]
        environment = VaultEnvironment(local: local, cloud: cloud, installSecrets: secrets, kdf: environment.kdf)
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: secrets, kdf: environment.kdf)
        let alone = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("alone")), cloud: cloud, installSecrets: [secrets[1]], kdf: environment.kdf
        )
        let mac = try device("mac")
        let (own, other) = (try keys(P(0, 1, 6)), try keys(P(0, 1, 6), in: alone))
        // A vault kept on the device, and open.
        let vault = try open(P(0, 1, 6))
        let mine = try vault.importData(Data("on the device".utf8), name: "b.txt", parentID: nil)
        // Since it was opened, another device has made a vault under the combination in iCloud,
        // and so has one that had an installation secret of its own.
        try Vault.open(combination: P(0, 1, 6), environment: mac, newVaultLocation: .cloud)
            .importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
        try Vault.open(combination: P(0, 1, 6), environment: alone, newVaultLocation: .cloud)
            .importData(Data("under another secret".utf8), name: "c.txt", parentID: nil)
        let sealed = try cloud.read(other.locator)
        let before = (try local.read(own.locator), try cloud.read(own.locator), local.blobCount, cloud.blobCount)
        func isUntouched() throws -> Bool {
            try local.read(own.locator) == before.0 && cloud.read(own.locator) == before.1
                && local.blobCount == before.2 && cloud.blobCount == before.3
        }
        // Changing the combination begins by making one vault of everything the old one opens,
        // which carries the device's file into iCloud. While one of those indexes cannot be
        // used, damaged or written by a later version of the app, it does not get that far.
        try cloud.write(Data(repeating: 0, count: 64), id: other.locator)
        XCTAssertThrowsError(try vault.changeCombination(to: P(5, 6, 11))) { XCTAssertEqual($0 as? VaultError, .corruptedIndex) }
        XCTAssertTrue(try isUntouched())
        try cloud.write(try asNewerVersion(sealed, keys: other), id: other.locator)
        XCTAssertThrowsError(try vault.changeCombination(to: P(5, 6, 11))) { XCTAssertEqual($0 as? VaultError, .newerVersion) }
        XCTAssertTrue(try isUntouched())
        // The same goes for entering the combination: it does not open, and nothing has moved.
        XCTAssertThrowsError(try open(P(0, 1, 6))) { XCTAssertEqual($0 as? VaultError, .newerVersion) }
        XCTAssertTrue(try isUntouched())
        // Nor is the vault deleted next to an index it cannot make sense of.
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .newerVersion) }
        XCTAssertTrue(try isUntouched())
        XCTAssertEqual(try Vault.open(combination: P(0, 1, 6), environment: offline).data(for: mine.id), Data("on the device".utf8))
        // Once it can be used, the three become one vault under the new combination.
        try cloud.write(sealed, id: other.locator)
        try vault.changeCombination(to: P(5, 6, 11))
        let changed = try open(P(5, 6, 11))
        XCTAssertEqual(Set(changed.allEntries().map(\.name)), ["a.txt", "b.txt", "c.txt"])
        XCTAssertEqual(try changed.data(for: mine.id), Data("on the device".utf8))
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
        XCTAssertEqual(local.blobCount, 0)
        XCTAssertEqual(cloud.blobCount, 4, "The index and the three files")
    }

    func testAChangeToACombinationInUseIsRefusedWithEverythingWhereItWas() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let mac = try device("mac")
        // The last one: the combination that is taken opens no vault of its own, only an index
        // that leads to another vault, left by a change that stopped half-way.
        let cases: [(empty: Bool, leading: Bool, old: Combination, taken: Combination, free: Combination)] = [
            (false, false, P(0, 1, 6), P(5, 6, 11), P(7, 8, 13)), (true, false, P(2, 3, 8), P(10, 11, 16), P(12, 13, 18)),
            (false, true, P(15, 16, 21), P(17, 18, 23), P(1, 2, 7)),
        ]
        for (empty, leading, old, taken, free) in cases {
            let own = try keys(old)
            // A vault kept on the device, and open. Or, opened when nothing was stored under
            // the combination: the vault was made on the device since, by something else.
            let vault = try open(old)
            let writer = empty ? try Vault.open(combination: old, environment: offline) : vault
            let mine = try writer.importData(Data("on the device".utf8), name: "b.txt", parentID: nil)
            XCTAssertEqual(vault.isPersisted, !empty)
            // Since then another device has made one under the same combination in iCloud.
            // Another combination opens a vault already.
            try Vault.open(combination: old, environment: mac, newVaultLocation: .cloud)
                .importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
            if leading {
                _ = try leftOpeningWithBoth(P(6, 7, 12), taken)
            } else {
                try open(taken).importData(Data("another vault".utf8), name: "c.txt", parentID: nil)
            }
            let before = (try local.read(own.locator), try cloud.read(own.locator), local.blobCount, cloud.blobCount)
            // Changing the combination makes one vault of the two first, which carries the
            // device's file into iCloud. A change to a combination that is taken does not get
            // that far.
            let message = "\(empty), \(leading)"
            XCTAssertThrowsError(try vault.changeCombination(to: taken), message) { XCTAssertEqual($0 as? VaultError, .combinationInUse, message) }
            XCTAssertEqual(try local.read(own.locator), before.0, message)
            XCTAssertEqual(try cloud.read(own.locator), before.1, message)
            XCTAssertEqual(local.blobCount, before.2, message)
            XCTAssertEqual(cloud.blobCount, before.3, message)
            XCTAssertEqual(vault.location, .local, message)
            XCTAssertEqual(
                try Vault.open(combination: old, environment: offline).data(for: mine.id), Data("on the device".utf8), message
            )
            // One that is free goes through, and takes both along.
            try vault.changeCombination(to: free)
            XCTAssertEqual(Set(try open(free).allEntries().map(\.name)), ["a.txt", "b.txt"], message)
            XCTAssertFalse(try open(old).isPersisted, message)
        }
    }

    func testWhatACopyTakesInWhileItsVaultIsDeletedGoesWithIt() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        for threads in [false, true] {
            let combination = threads ? P(2, 3, 8) : P(0, 1, 6)
            let locator = try keys(combination).locator
            // A vault in iCloud, open here, and a copy of it made on the device since, by
            // something that could not see iCloud.
            let vault = try open(combination, new: .cloud)
            try vault.importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
            let apart = try Vault.open(combination: combination, environment: offline)
            try apart.importData(Data("on the device".utf8), name: "b.txt", parentID: nil)
            // The vault is deleted, and the copy with it. Deletion has read what the copy lists
            // and is about to take its index away when a file is stored in the copy.
            let guardian = NSLock()
            var met = false
            var late: Result<VaultEntry, Error>?
            local.fault = { operation, id in
                guardian.lock()
                let isFirst = operation == .remove && id == locator && !met
                if isFirst { met = true }
                guardian.unlock()
                guard isFirst else { return false }
                func store() { late = Result { try apart.importData(Data("stored meanwhile".utf8), name: "c.txt", parentID: nil) } }
                if threads {
                    let stored = DispatchSemaphore(value: 0)
                    Thread.detachNewThread {
                        store()
                        stored.signal()
                    }
                    _ = stored.wait(timeout: .now() + 5)
                } else {
                    store()
                }
                return false
            }
            try vault.destroy()
            local.fault = nil
            XCTAssertNoThrow(try XCTUnwrap(late).get(), "\(threads)")
            // What the copy lists by then is looked at again, and goes with the rest.
            XCTAssertEqual(local.blobCount, 0, "\(threads)")
            XCTAssertEqual(cloud.blobCount, 0, "\(threads)")
            XCTAssertFalse(try open(combination).isPersisted, "\(threads)")
        }
    }

    func testDeletingAVaultNeverDeletesTheOneACopyOfItCameToLeadTo() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let mac = try device("mac")
        // Another vault, kept in iCloud, whose change to this combination stopped half-way. It
        // left an index under this combination that only leads to it, which has not arrived on
        // this device yet.
        let (_, theirs, _, stray, _) = try leftOpeningWithBoth(P(0, 1, 6), P(2, 3, 8), inCloud: true)
        let leading = try cloud.read(stray)
        XCTAssertTrue(cloud.remove(stray))
        // A vault on the device under that combination, and a copy of it that another device
        // made in iCloud.
        let vault = try open(P(2, 3, 8))
        try vault.importData(Data("mine".utf8), name: "b.txt", parentID: nil)
        try Vault.open(combination: P(2, 3, 8), environment: mac, newVaultLocation: .cloud)
            .importData(Data("a copy".utf8), name: "c.txt", parentID: nil)
        XCTAssertEqual(try keys(P(2, 3, 8)).locator, stray)
        // The vault is deleted. Its own index is gone and the copy's is about to go when iCloud
        // puts the index that leads to the other vault in its place.
        var met = false
        cloud.fault = { operation, id in
            if operation == .remove, id == stray, !met {
                met = true
                do { try cloud.write(leading, id: stray) } catch { XCTFail("\(error)") }
            }
            return false
        }
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .changedElsewhere) }
        cloud.fault = nil
        XCTAssertTrue(met)
        XCTAssertEqual(local.blobCount, 0, "What the vault kept on the device went")
        // The other vault was not the one to delete, and is not deleted through this handle
        // afterwards either: the handle is no vault any more.
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .changedElsewhere) }
        XCTAssertThrowsError(try vault.importData(Data("more".utf8), name: "d.txt", parentID: nil)) {
            XCTAssertEqual($0 as? VaultError, .changedElsewhere)
        }
        XCTAssertEqual(try open(P(0, 1, 6)).data(for: theirs.id), Data("secret".utf8))
    }

    func testADeletionThatLooksAgainStillSaysWhatWouldNotGo() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let locator = try keys(P(0, 1, 6)).locator
        // A vault in iCloud, open here, and a copy of it made on the device since.
        let vault = try open(P(0, 1, 6), new: .cloud)
        let first = try vault.importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
        let stuck = try XCTUnwrap(try storedIndex(P(0, 1, 6), in: cloud).entries[first.id]?.blobID)
        let apart = try Vault.open(combination: P(0, 1, 6), environment: offline)
        try apart.importData(Data("on the device".utf8), name: "b.txt", parentID: nil)
        // The vault is deleted. A file is stored in the copy at the moment its index is to go,
        // so all that is left is looked at again. Storage will not let go of the file the vault
        // kept in iCloud, whose index is gone by then.
        var met = false
        local.fault = { operation, id in
            if operation == .remove, id == locator, !met {
                met = true
                _ = try? apart.importData(Data("stored meanwhile".utf8), name: "c.txt", parentID: nil)
            }
            return false
        }
        cloud.fault = { operation, id in operation == .remove && id == stuck }
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .deletionIncomplete) }
        local.fault = nil
        cloud.fault = nil
        XCTAssertTrue(met)
        // The vault is gone, with what the copy took in. What would not go is reported.
        XCTAssertFalse(try open(P(0, 1, 6)).isPersisted)
        XCTAssertEqual(local.blobCount, 0)
        XCTAssertEqual(cloud.blobCount, 1, "The file that storage kept")
        XCTAssertTrue(cloud.exists(stuck))
    }

    func testWhatAMergeCouldNotSettleIsRememberedUntilItCanBe() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        // What holds the cleanup up: a version of the index that cannot be read yet and then
        // can, the same while the index cannot be written any more either, a version that turns
        // out to be damaged, or storage that will not let go of the file.
        enum Obstacle: CaseIterable { case unread, unwritable, damaged, refused }
        for (number, obstacle) in Obstacle.allCases.enumerated() {
            let combination = [P(0, 1, 6), P(2, 3, 8), P(5, 6, 11), P(7, 8, 13)][number]
            let locator = try keys(combination).locator
            // A vault in iCloud, and a copy of it made on the device while iCloud was away.
            let kept = try open(combination, new: .cloud)
            let first = try kept.importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
            let version = try cloud.read(locator)
            let apart = try Vault.open(combination: combination, environment: offline)
            let deleted = try apart.importData(Data("deleted meanwhile".utf8), name: "b.txt", parentID: nil)
            let second = try apart.importData(Data("on the device".utf8), name: "c.txt", parentID: nil)
            let inQuestion = try contents(of: deleted, under: combination, in: local)
            if obstacle != .refused {
                // iCloud keeps a version of the index that another device stored, and that
                // cannot be read here yet.
                cloud.conflictSource = { id in
                    id == locator ? [BlobStore.Conflict(read: { throw StoreError.downloadTimedOut }, settle: {})] : []
                }
            }
            // An opening folds the two together, and has copied the device's files to iCloud. At
            // the moment it is about to store the merged index, both indexes are stored again: a
            // folder is added in iCloud, and one of the files is deleted on the device. The
            // merge is made again, and stores an index that does not list that file.
            var late: VaultEntry?
            var (met, busy, later) = (false, false, 0)
            cloud.fault = { operation, id in
                if id == locator, operation == .write, cloud.exists(inQuestion), !met {
                    (met, busy) = (true, true)
                    late = try? kept.createFolder(name: "late", parentID: nil)
                    do { try apart.delete(ids: [deleted.id]) } catch { XCTFail("\(error)") }
                    busy = false
                    return false
                }
                if id == locator, operation == .write, met, !busy {
                    // From the moment the merged index is stored, the index cannot be written.
                    later += 1
                    if obstacle == .unwritable, later > 1 { return true }
                }
                return obstacle == .refused && operation == .remove && id == inQuestion
            }
            let joined = try open(combination)
            cloud.fault = nil
            XCTAssertEqual(later, 1, "Nothing is left to write once the merged index is stored, \(obstacle)")
            // What it had copied of the deleted file is in no index. It stays for the time
            // being: the version might list it, or storage keeps it. The index has said that it
            // was brought there since before it was.
            let listed: Set = [first.id, second.id, try XCTUnwrap(late).id]
            XCTAssertEqual(Set(joined.allEntries().map(\.id)), listed, "\(obstacle)")
            XCTAssertEqual(cloud.blobCount, 4, "The index, the two files and the one in question, \(obstacle)")
            XCTAssertEqual(local.blobCount, 0, "\(obstacle)")
            XCTAssertEqual(try storedIndex(combination, in: cloud).incoming?.map(\.blob), [inQuestion], "\(obstacle)")
            // The version can be read, and does not list it; it turns out to be damaged past
            // reading, and lists nothing; or storage lets go. The next look at the vault takes
            // the file away.
            switch obstacle {
            case .unread, .unwritable: try keepAsConflict(version, of: combination)
            case .damaged: try keepAsConflict(Data(repeating: 0, count: 64), of: combination)
            case .refused: break
            }
            try joined.refresh()
            XCTAssertEqual(Set(joined.allEntries().map(\.id)), listed, "\(obstacle)")
            XCTAssertEqual(try joined.data(for: second.id), Data("on the device".utf8), "\(obstacle)")
            XCTAssertEqual(cloud.blobCount, 3, "The index and the two files, \(obstacle)")
            XCTAssertNil(try storedIndex(combination, in: cloud).incoming, "\(obstacle)")
            try joined.destroy()
            XCTAssertEqual(cloud.blobCount, 0, "\(obstacle)")
            cloud.conflictSource = nil

            // While it is on record it also goes with the vault, whoever deletes it.
            if obstacle == .unread {
                let again = try open(P(10, 11, 16), new: .cloud)
                try again.importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
                try rewriteIndex(P(10, 11, 16), in: cloud) { $0.incoming = [VaultIndex.Incoming(blob: "0123456789abcdef0123456789abcdef", device: "another")] }
                try cloud.write(Data("brought here by a merge".utf8), id: "0123456789abcdef0123456789abcdef")
                try again.refresh()
                XCTAssertEqual(cloud.blobCount, 3, "Not this device's to take away while the vault is there")
                try again.destroy()
                XCTAssertEqual(cloud.blobCount, 0)
            }
        }
    }

    func testNothingAMergeBringsToICloudIsLeftThereUnrecorded() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let mac = try device("mac")
        // The merge cannot note what it is about to copy. Or it cannot store the merged index
        // and cannot take back what it copied, and is made again later; or the device's copy is
        // deleted before anything else happens.
        enum Course: CaseIterable { case notNoted, madeAgain, deletedSince }
        for (number, course) in Course.allCases.enumerated() {
            let combination = [P(0, 1, 6), P(2, 3, 8), P(5, 6, 11)][number]
            let locator = try keys(combination).locator
            // A vault in iCloud, and a copy of it made on the device while iCloud was away.
            let theirs = try Vault.open(combination: combination, environment: mac, newVaultLocation: .cloud)
            let first = try theirs.importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
            let apart = try Vault.open(combination: combination, environment: offline)
            let second = try apart.importData(
                Data("on the device".utf8), name: "b.txt", parentID: nil, metadata: ImportMetadata(thumbnail: Data("t".utf8))
            )
            let carried = try contents(of: second, under: combination, in: local)
            let before = try cloud.read(locator)
            // An opening is to fold the two together, and the iCloud index cannot be written
            // from the start. Or, once the device's file has been copied, the index cannot be
            // written and nothing can be removed.
            cloud.fault = { operation, id in
                if course == .notNoted { return operation == .write && id == locator }
                return cloud.exists(carried) && (operation == .remove || (operation == .write && id == locator))
            }
            XCTAssertThrowsError(try open(combination), "\(course)")
            cloud.fault = nil
            XCTAssertEqual(try Vault.open(combination: combination, environment: offline).data(for: second.id), Data("on the device".utf8))
            switch course {
            case .notNoted:
                // Nothing was copied, and nothing has changed.
                XCTAssertEqual(try cloud.read(locator), before)
                XCTAssertEqual(cloud.blobCount, 2, "The index and its file")
            case .madeAgain, .deletedSince:
                // What was copied is there, and on record in the index.
                XCTAssertEqual(cloud.blobCount, 4, "The index, its file, and the device's file with its thumbnail")
                XCTAssertEqual(try storedIndex(combination, in: cloud).incoming?.count, 2, "\(course)")
                XCTAssertEqual(Set(try Vault.open(combination: combination, environment: mac).allEntries().map(\.id)), [first.id])
            }
            if course == .deletedSince {
                // The device's copy is deleted. The next look at the vault from this device
                // takes away what was brought to iCloud for it. Another device leaves it alone:
                // seen from there, the merge may be still under way.
                try apart.destroy()
                try theirs.refresh()
                XCTAssertEqual(cloud.blobCount, 4)
                let alone = try open(combination)
                XCTAssertEqual(Set(alone.allEntries().map(\.id)), [first.id])
                XCTAssertEqual(cloud.blobCount, 2, "The index and its file")
                XCTAssertNil(try storedIndex(combination, in: cloud).incoming)
                try alone.destroy()
            } else {
                // Made again, the merge finds the file in place where it was copied, and the
                // index that lists it has no note left.
                let joined = try open(combination)
                XCTAssertEqual(Set(joined.allEntries().map(\.id)), [first.id, second.id], "\(course)")
                XCTAssertEqual(try joined.data(for: second.id), Data("on the device".utf8), "\(course)")
                XCTAssertEqual(joined.thumbnailData(for: second.id), Data("t".utf8), "\(course)")
                XCTAssertNil(try storedIndex(combination, in: cloud).incoming, "\(course)")
                XCTAssertEqual(cloud.blobCount, 4, "\(course)")
                XCTAssertEqual(local.blobCount, 0, "\(course)")
                try joined.destroy()
            }
            XCTAssertEqual(cloud.blobCount, 0, "\(course)")
            XCTAssertEqual(local.blobCount, 0, "\(course)")
        }
    }

    func testWhatAVersionFoldedInWhileAMergeCleansUpListsIsNotTakenAway() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let local = environment.local
        let offline = VaultEnvironment(local: local, cloud: nil, installSecrets: environment.installSecrets, kdf: environment.kdf)
        let mac = try device("mac")
        for threads in [false, true] {
            let combination = threads ? P(2, 3, 8) : P(0, 1, 6)
            let locator = try keys(combination).locator
            // A vault another device keeps in iCloud, and has open. What it stored last has not
            // arrived here.
            let theirs = try Vault.open(combination: combination, environment: mac, newVaultLocation: .cloud)
            let first = try theirs.importData(Data("in iCloud".utf8), name: "a.txt", parentID: nil)
            let arrived = try cloud.read(locator)
            let late = try theirs.createFolder(name: "late", parentID: nil)
            let onItsWay = try cloud.read(locator)
            try cloud.write(arrived, id: locator)
            // And a copy of the vault made on this device while iCloud was away.
            let second = try Vault.open(combination: combination, environment: offline)
                .importData(Data("on the device".utf8), name: "b.txt", parentID: nil)
            let carried = try contents(of: second, under: combination, in: local)
            // An opening folds the two together, and has copied the device's file to iCloud.
            // Another opening stores an index that lists it and takes the device's copy away,
            // and then what the other device stored arrives: iCloud keeps that as the index, and
            // the one that lists the device's file as a version of it. The first opening finds
            // an index that does not list what it copied. At the moment it asks which versions
            // there are, the other device folds that version in, and it is a version no more.
            let guardian = NSLock()
            var versions: [Data] = []
            var (met, asked) = (false, false)
            var other: Result<Vault, Error>?
            var refreshed: Result<Bool, Error>?
            let waited = DispatchSemaphore(value: 0), finished = DispatchSemaphore(value: 0)
            cloud.fault = { operation, id in
                guard operation == .write, id == locator, cloud.exists(carried), !met else { return false }
                met = true
                other = Result { try self.open(combination) }
                do {
                    let merged = try cloud.read(locator)
                    try cloud.write(onItsWay, id: locator)
                    versions = [merged]
                } catch {
                    XCTFail("\(error)")
                }
                cloud.conflictSource = { id in
                    guard id == locator else { return [] }
                    guardian.lock()
                    let isFirst = !asked
                    asked = true
                    guardian.unlock()
                    if isFirst, threads {
                        Thread.detachNewThread {
                            refreshed = Result { try theirs.refresh() }
                            waited.signal()
                            finished.signal()
                        }
                        _ = waited.wait(timeout: .now() + 0.5)
                    } else if isFirst {
                        refreshed = Result { try theirs.refresh() }
                        finished.signal()
                    }
                    guardian.lock()
                    defer { guardian.unlock() }
                    return versions.map { data in
                        BlobStore.Conflict(read: { data }, settle: {
                            guardian.lock()
                            versions.removeAll { $0 == data }
                            guardian.unlock()
                        })
                    }
                }
                return false
            }
            let joined = try open(combination)
            XCTAssertEqual(finished.wait(timeout: .now() + 10), .success, "\(threads)")
            cloud.fault = nil
            XCTAssertNoThrow(try XCTUnwrap(other).get(), "\(threads)")
            XCTAssertNoThrow(try XCTUnwrap(refreshed).get(), "\(threads)")
            // Whichever of the two came first, the index that is stored lists the file, and the
            // file is there.
            try joined.refresh()
            for vault in [joined, try open(combination), try Vault.open(combination: combination, environment: mac)] {
                XCTAssertEqual(Set(vault.allEntries().map(\.id)), [first.id, late.id, second.id], "\(threads)")
                XCTAssertEqual(try vault.data(for: second.id), Data("on the device".utf8), "\(threads)")
            }
            XCTAssertEqual(local.blobCount, 0, "\(threads)")
            try joined.destroy()
            XCTAssertEqual(cloud.blobCount, 0, "\(threads)")
            cloud.conflictSource = nil
        }
    }

    func testANewerIndexIsNeitherOpenedNorWrittenOver() throws {
        let cloud = try XCTUnwrap(environment.cloud)
        let vault = try open(P(0, 1, 6), new: .cloud)
        try vault.importData(Data("first".utf8), name: "a.txt", parentID: nil)
        let keys = try keys(P(0, 1, 6))
        let sealed = try asNewerVersion(try cloud.read(keys.locator), keys: keys)
        try cloud.write(sealed, id: keys.locator)

        XCTAssertThrowsError(try open(P(0, 1, 6))) { XCTAssertEqual($0 as? VaultError, .newerVersion) }
        // Nor by a vault that was open when another device was updated.
        XCTAssertThrowsError(try vault.importData(Data("second".utf8), name: "b.txt", parentID: nil)) {
            XCTAssertEqual($0 as? VaultError, .newerVersion)
        }
        XCTAssertThrowsError(try vault.destroy()) { XCTAssertEqual($0 as? VaultError, .newerVersion) }
        XCTAssertEqual(try cloud.read(keys.locator), sealed)
        XCTAssertThrowsError(try open(P(2, 3, 8)).changeCombination(to: P(0, 1, 6))) { XCTAssertEqual($0 as? VaultError, .combinationInUse) }
    }

    func testCorruptedIndexIsReportedNotOverwritten() throws {
        let vault = try open(P(0, 1, 6))
        try vault.claim(as: .primary)
        let name = try XCTUnwrap(FileManager.default.contentsOfDirectory(atPath: environment.local.root.path).first)
        try Data(repeating: 0, count: 64).write(to: environment.local.root.appendingPathComponent(name))
        XCTAssertThrowsError(try open(P(0, 1, 6))) { XCTAssertEqual($0 as? VaultError, .corruptedIndex) }
    }

    func testSorting() throws {
        let vault = try open(P(0, 1, 6))
        try vault.createFolder(name: "zeta", parentID: nil)
        try vault.importData(Data(count: 30), name: "b10.pdf", parentID: nil, metadata: ImportMetadata(createdAt: Date(timeIntervalSince1970: 300)))
        try vault.importData(Data(count: 10), name: "b2.jpg", parentID: nil, metadata: ImportMetadata(createdAt: Date(timeIntervalSince1970: 100)))
        try vault.importData(Data(count: 20), name: "a.md", parentID: nil, metadata: ImportMetadata(createdAt: Date(timeIntervalSince1970: 200)))
        let all = vault.entries(in: nil)
        XCTAssertEqual(all.sorted(by: .name, ascending: true).map(\.name), ["zeta", "a.md", "b2.jpg", "b10.pdf"])
        XCTAssertEqual(all.sorted(by: .date, ascending: false).map(\.name), ["zeta", "b10.pdf", "a.md", "b2.jpg"])
        XCTAssertEqual(all.sorted(by: .size, ascending: true).map(\.name), ["zeta", "b2.jpg", "a.md", "b10.pdf"])
        XCTAssertEqual(all.sorted(by: .type, ascending: true).map(\.name), ["zeta", "b2.jpg", "a.md", "b10.pdf"])
    }
}

final class ReferenceAndInboxTests: XCTestCase {
    func testVaultNameAndPaths() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("hm-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let environment = VaultEnvironment(
            local: try BlobStore(root: root.appendingPathComponent("local")), cloud: nil,
            installSecrets: [Data(repeating: 9, count: 32)], kdf: KDFParameters(memoryKiB: 256, iterations: 1, parallelism: 1)
        )
        let vault = try Vault.open(combination: P(0, 1, 6), environment: environment)
        let trips = try vault.createFolder(name: "Trips", parentID: nil)
        let lisbon = try vault.createFolder(name: "Lisbon", parentID: trips.id)
        let top = try vault.importData(Data("a".utf8), name: "top.jpg", parentID: nil)
        let deep = try vault.importData(Data("b".utf8), name: "My Photo (1).jpg", parentID: lisbon.id)

        vault.name = "  Family  "
        XCTAssertEqual(try Vault.open(combination: P(0, 1, 6), environment: environment).name, "Family")
        vault.name = " "
        XCTAssertNil(vault.name)

        XCTAssertEqual(vault.relativePath(to: top.id, fromFolder: nil), "top.jpg")
        XCTAssertEqual(vault.relativePath(to: deep.id, fromFolder: nil), "Trips/Lisbon/My Photo (1).jpg")
        XCTAssertEqual(vault.relativePath(to: deep.id, fromFolder: trips.id), "Lisbon/My Photo (1).jpg")
        XCTAssertEqual(vault.relativePath(to: top.id, fromFolder: lisbon.id), "../../top.jpg")
        XCTAssertEqual(vault.relativePath(to: deep.id, fromFolder: lisbon.id), "My Photo (1).jpg")

        XCTAssertEqual(vault.entry(atPath: "top.jpg", relativeTo: nil)?.id, top.id)
        XCTAssertEqual(vault.entry(atPath: "../../TOP.JPG", relativeTo: lisbon.id)?.id, top.id)
        XCTAssertEqual(vault.entry(atPath: "Lisbon/My Photo (1).jpg", relativeTo: trips.id)?.id, deep.id)
        XCTAssertEqual(vault.entry(atPath: "/Trips/Lisbon/My Photo (1).jpg", relativeTo: lisbon.id)?.id, deep.id)
        XCTAssertNil(vault.entry(atPath: "missing.jpg", relativeTo: nil))
        XCTAssertNil(vault.entry(atPath: "../top.jpg", relativeTo: nil))
        XCTAssertNil(vault.entry(atPath: "top.jpg/x", relativeTo: nil))
    }

    func testEmbedsRoundTrip() {
        let document = MarkdownDocument(blocks: [
            MarkdownBlock(.paragraph, "Before"),
            MarkdownBlock(.embed(path: "Trips/My Photo (1).jpg"), "Sunset"),
            MarkdownBlock(.embed(path: "../clip.mov"), ""),
            MarkdownBlock(.paragraph, "![not an embed"),
            MarkdownBlock(.paragraph, "See ![inline](x.jpg) here"),
        ])
        let text = MarkdownCodec.serialize(document)
        XCTAssertTrue(text.contains("![Sunset](Trips/My%20Photo%20%281%29.jpg)"), text)
        XCTAssertEqual(MarkdownCodec.parse(text), document)
        XCTAssertEqual(MarkdownCodec.parse("![web](https://example.com/a.png)").blocks.first?.kind, .paragraph)
    }

    func testSealingTellsAFileThatCannotBeReadFromAnInboxThatCannotBeWritten() throws {
        try XCTSkipIf(getuid() == 0, "Permissions do not hold back the superuser")
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("hm-inbox-" + UUID().uuidString)
        let inbox = SealedInbox(directory: root.appendingPathComponent("inbox"))
        try inbox.installPublicKey(SealedInbox.generateKeyPair().publicKey)
        defer {
            try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: inbox.directory.path)
            try? FileManager.default.removeItem(at: root)
        }
        // Missing, and there but not a file that reads.
        XCTAssertThrowsError(try inbox.seal(fileAt: root.appendingPathComponent("missing"), name: "a")) {
            XCTAssertEqual($0 as? SealedInbox.InboxError, .unreadable)
        }
        XCTAssertThrowsError(try inbox.seal(fileAt: root, name: "a")) {
            XCTAssertEqual($0 as? SealedInbox.InboxError, .unreadable)
        }
        XCTAssertEqual(inbox.pendingCount, 0)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: inbox.directory.path), ["public.key"])

        let file = root.appendingPathComponent("a.txt")
        try Data("a".utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o555], ofItemAtPath: inbox.directory.path)
        XCTAssertThrowsError(try inbox.seal(fileAt: file, name: "a")) {
            XCTAssertNotEqual($0 as? SealedInbox.InboxError, .unreadable)
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: inbox.directory.path)
        XCTAssertNoThrow(try inbox.seal(fileAt: file, name: "a"))
    }

    func testSealedInbox() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("hm-inbox-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let inbox = SealedInbox(directory: directory)
        XCTAssertFalse(inbox.isReady)
        XCTAssertThrowsError(try inbox.seal(data: Data("x".utf8), name: "x.txt"))

        let keys = SealedInbox.generateKeyPair()
        XCTAssertEqual(try SealedInbox.publicKey(forPrivateKey: keys.privateKey), keys.publicKey)
        try inbox.installPublicKey(keys.publicKey)
        XCTAssertTrue(inbox.isReady)

        let big = SecureRandom.data(count: BlobCipher.chunkSize + 99)
        let source = directory.appendingPathComponent("source.bin")
        try big.write(to: source)
        let picture = SecureRandom.data(count: 2 * BlobCipher.chunkSize)
        try inbox.seal(fileAt: source, name: "SECRET-NAME.mov")
        try inbox.seal(data: Data("hello".utf8), name: "note.txt", vault: "VAULT-ID", folder: "FOLDER-ID")
        try inbox.seal(data: picture, name: "picture.png")
        try FileManager.default.removeItem(at: source)
        XCTAssertEqual(inbox.pendingCount, 3)

        // Nothing readable at rest, and a different key sees nothing.
        for name in try FileManager.default.contentsOfDirectory(atPath: directory.path) {
            let bytes = try Data(contentsOf: directory.appendingPathComponent(name))
            XCTAssertNil(bytes.range(of: Data("SECRET-NAME".utf8)))
            XCTAssertNil(bytes.range(of: Data("hello".utf8)))
            XCTAssertNil(bytes.range(of: Data("VAULT-ID".utf8)))
        }
        XCTAssertTrue(inbox.pendingItems(privateKey: SealedInbox.generateKeyPair().privateKey).isEmpty)

        let items = inbox.pendingItems(privateKey: keys.privateKey)
        XCTAssertEqual(Set(items.map(\.name)), ["SECRET-NAME.mov", "note.txt", "picture.png"])
        let movie = try XCTUnwrap(items.first { $0.name == "SECRET-NAME.mov" })
        XCTAssertNil(movie.vault)
        let note = try XCTUnwrap(items.first { $0.name == "note.txt" })
        XCTAssertEqual(note.vault, "VAULT-ID")
        XCTAssertEqual(note.folder, "FOLDER-ID")
        let restored = directory.appendingPathComponent("restored.bin")
        try inbox.open(movie, privateKey: keys.privateKey, to: restored)
        XCTAssertEqual(try Data(contentsOf: restored), big)
        try FileManager.default.removeItem(at: restored)
        try inbox.open(try XCTUnwrap(items.first { $0.name == "picture.png" }), privateKey: keys.privateKey, to: restored)
        XCTAssertEqual(try Data(contentsOf: restored), picture)
        try FileManager.default.removeItem(at: restored)

        // Past its lifetime an item is not opened, even when it was listed before.
        let old = SealedInbox.Item(id: movie.id, name: movie.name, receivedAt: Date().addingTimeInterval(-SealedInbox.lifetime - 1))
        XCTAssertTrue(SealedInbox.hasExpired(old))
        XCTAssertFalse(SealedInbox.hasExpired(movie))
        XCTAssertThrowsError(try inbox.open(old, privateKey: keys.privateKey, to: restored)) {
            XCTAssertEqual($0 as? SealedInbox.InboxError, .expired)
        }

        inbox.remove(movie)
        XCTAssertEqual(inbox.pendingCount, 2)
        inbox.removeExpired()
        XCTAssertEqual(inbox.pendingCount, 2)
        inbox.removeItems(olderThan: -1)
        XCTAssertEqual(inbox.pendingCount, 0)
        try inbox.seal(data: Data("again".utf8), name: "again.txt")
        inbox.removeAll()
        XCTAssertEqual(inbox.pendingCount, 0)
        XCTAssertTrue(inbox.isReady)
    }
}

final class MarkdownTests: XCTestCase {
    func testParsesBlocksAndInlineStyles() {
        let document = MarkdownCodec.parse("""
        # Title
        Plain **bold** and *italic* with `code` and ~~gone~~.
        - one
        - [x] done
        1. first
        > quoted
        ```
        let x = 1
        ```
        """)
        XCTAssertEqual(document.blocks.map(\.kind), [
            .heading(1), .paragraph, .bullet, .task(done: true), .numbered, .quote, .code,
        ])
        XCTAssertEqual(document.blocks[1].runs, [
            MarkdownRun("Plain "), MarkdownRun("bold", bold: true), MarkdownRun(" and "),
            MarkdownRun("italic", italic: true), MarkdownRun(" with "), MarkdownRun("code", code: true),
            MarkdownRun(" and "), MarkdownRun("gone", strike: true), MarkdownRun("."),
        ])
        XCTAssertEqual(document.blocks[6].text, "let x = 1")
    }

    func testUnmatchedMarkersStayLiteral() {
        XCTAssertEqual(MarkdownCodec.parseInline("2 * 3 = 6 and snake_case_name"), [MarkdownRun("2 * 3 = 6 and snake_case_name")])
        XCTAssertEqual(MarkdownCodec.parseInline("a ** b"), [MarkdownRun("a ** b")])
    }

    func testRoundTrip() {
        let document = MarkdownDocument(blocks: [
            MarkdownBlock(.heading(2), "Shopping"),
            MarkdownBlock(kind: .paragraph, runs: [
                MarkdownRun("Mix "), MarkdownRun("bold italic", bold: true, italic: true),
                MarkdownRun(" with 2*3 and a_b "), MarkdownRun("x", strike: true),
            ]),
            MarkdownBlock(.paragraph, ""),
            MarkdownBlock(.paragraph, "# not a heading"),
            MarkdownBlock(.paragraph, "1. not a list"),
            MarkdownBlock(.bullet, "milk"),
            MarkdownBlock(.numbered, "one"),
            MarkdownBlock(.numbered, "two"),
            MarkdownBlock(.task(done: false), "todo"),
            MarkdownBlock(.quote, "said"),
            MarkdownBlock(.code, "a\n  b"),
        ])
        let text = MarkdownCodec.serialize(document)
        XCTAssertEqual(MarkdownCodec.parse(text), document)
        XCTAssertTrue(text.contains("1. one\n2. two"))
    }
}

/// Encodes like UIImage does, for the archive test.
final class FakeUIImage: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }
    let data: Data
    init(data: Data) { self.data = data }
    init?(coder: NSCoder) { return nil }
    func encode(with coder: NSCoder) {
        coder.encode(data, forKey: "UIImageData")
        coder.encode(FakeTraits(), forKey: "UIImageTraitCollection")
        coder.encode(1, forKey: "UIImageOrientation")
    }
}

final class FakeTraits: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }
    override init() {}
    init?(coder: NSCoder) { return nil }
    func encode(with coder: NSCoder) { coder.encode(3.0, forKey: "scale") }
}

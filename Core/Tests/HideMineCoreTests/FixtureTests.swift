import AVFoundation
import CoreGraphics
import CoreMedia
import CoreVideo
import CryptoKit
import Foundation
import ImageIO
import UniformTypeIdentifiers
import XCTest
@testable import HideMineCore

/// The iOS half of the fixtures that prove the iOS and Android apps agree (docs/android.md,
/// section 4, step 1).
///
/// `cd Core && HM_WRITE_FIXTURES=1 swift test --filter FixtureTests` writes
/// `Core/Tests/Fixtures/ios/` anew from fixed inputs, with the app's own code, and
/// `fixtures.json` beside the files, saying what each of them must decode to. The tests then
/// check what was written.
///
/// Without the variable nothing is written: the same tests read the committed files and check
/// that this code still decodes them as `fixtures.json` says. A change to a format then fails
/// here as well as on Android, until both apps and both fixture sets change together.
///
/// Where a format takes randomness (a blob's salt, the names and keys a vault makes, the sending
/// key of a transfer, the ephemeral key of a drop-box item), the files differ each time they are
/// written; `fixtures.json` records what came out. Every key derivation uses the real v1
/// parameters (128 MiB, 4 passes, 4 lanes): they are part of the contract.
final class FixtureTests: XCTestCase {
    static let directory = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("Fixtures/ios", isDirectory: true)

    private static var writeError: Error?

    override class func setUp() {
        super.setUp()
        guard FixtureWriter.isRequested else { return }
        do {
            try FixtureWriter.write(to: directory)
        } catch {
            writeError = error
        }
    }

    private func checks() throws -> FixtureChecks {
        if let error = Self.writeError { throw error }
        return try FixtureChecks(directory: Self.directory, regenerate: FixtureInputs.regenerate)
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

/// What is checked of a folder of fixtures, whichever app wrote it: `FixtureTests` runs it on
/// `Fixtures/ios/`, `AndroidFixtureTests` on `Fixtures/android/` (written by the Kotlin core in
/// the same schema). Each check reads the files with this code and compares what it finds with
/// what `fixtures.json` records, value for value.
struct FixtureChecks {
    let directory: URL
    private let fixtures: Fixtures

    init(directory: URL, regenerate: String) throws {
        let url = directory.appendingPathComponent("fixtures.json")
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw FixtureError("No fixtures at \(url.path). Write them with: \(regenerate)")
        }
        fixtures = try JSONDecoder().decode(Fixtures.self, from: Data(contentsOf: url))
        XCTAssertEqual(fixtures.format, 1)
        self.directory = directory
    }

    func everyFileIsListed() throws {
        XCTAssertEqual(try FixtureDerive.files(in: directory), fixtures.files)
    }

    func argon2id() throws {
        XCTAssertEqual(fixtures.argon2id.first?.tag, FixtureInputs.rfc9106Tag, "The first case is the RFC 9106 vector")
        XCTAssertTrue(fixtures.argon2id.contains { $0.parameters == KDFRecord(.v1) }, "One case uses the real v1 parameters")
        for recorded in fixtures.argon2id {
            let derived = try FixtureDerive.argon2(
                name: recorded.name, password: unhex(recorded.password), salt: unhex(recorded.salt),
                secret: unhex(recorded.secret), associatedData: unhex(recorded.associatedData),
                parameters: recorded.parameters.kdf
            )
            XCTAssertEqual(derived, recorded)
        }
    }

    func keyDerivation() throws {
        let recorded = fixtures.keyDerivation
        XCTAssertEqual(recorded.parameters, KDFRecord(.v1))
        let derived = try FixtureDerive.keyDerivation(
            secret: unhex(recorded.installSecret), patterns: recorded.cases.map(\.pattern), parameters: recorded.parameters.kdf
        )
        XCTAssertEqual(derived, recorded)
    }

    func blobs() throws {
        XCTAssertEqual(fixtures.blobs.map(\.plainSize), FixtureInputs.blobSizes.map { Int64($0) })
        for recorded in fixtures.blobs {
            let derived = try FixtureDerive.blob(
                path: recorded.path, in: directory, key: unhex(recorded.key), writtenBy: recorded.writtenBy
            )
            XCTAssertEqual(derived, recorded)
        }
    }

    func store() throws {
        let recorded = fixtures.store
        XCTAssertEqual(recorded.parameters, KDFRecord(.v1))
        let secret = try unhex(recorded.installSecret)
        var derived = try FixtureDerive.store(
            path: recorded.path, in: directory, secret: secret, pattern: recorded.pattern, parameters: recorded.parameters.kdf
        )
        try FixtureCheck.store(derived)
        for index in derived.entries.indices {
            derived.entries[index].comment = recorded.entries.first { $0.id == derived.entries[index].id }?.comment
        }
        XCTAssertEqual(derived.masterKey, recorded.masterKey)
        XCTAssertEqual(derived.locator, recorded.locator)
        XCTAssertEqual(derived.indexKey, recorded.indexKey)
        XCTAssertEqual(derived.indexSHA256, recorded.indexSHA256)
        XCTAssertEqual(derived.blobs, recorded.blobs)
        XCTAssertEqual(derived.index, recorded.index)
        XCTAssertEqual(derived.entries.map(\.id), recorded.entries.map(\.id))
        for (mine, theirs) in zip(derived.entries, recorded.entries) {
            XCTAssertEqual(mine, theirs, mine.path)
        }

        // Opened as the app opens it, on a copy: opening may store the index again, and the
        // committed files are to stay as they are.
        let copy = FileManager.default.temporaryDirectory.appendingPathComponent("hm-fixture-store-" + UUID().uuidString)
        try FileManager.default.copyItem(at: directory.appendingPathComponent(recorded.path), to: copy)
        defer { try? FileManager.default.removeItem(at: copy) }
        let environment = VaultEnvironment(
            local: try BlobStore(root: copy), cloud: nil, installSecrets: [secret], kdf: recorded.parameters.kdf,
            deviceID: "fixture-check"
        )
        let vault = try Vault.open(combination: FixtureInputs.combination(recorded.pattern), environment: environment)
        XCTAssertTrue(vault.isPersisted)
        XCTAssertEqual(vault.kind.rawValue, recorded.index.kind)
        XCTAssertEqual(vault.name, recorded.index.name)
        XCTAssertEqual(vault.identity, recorded.index.identity)
        XCTAssertEqual(vault.createdAt.timeIntervalSinceReferenceDate, recorded.index.createdAt)
        XCTAssertEqual(vault.preferences.viewMode.rawValue, recorded.index.preferences.viewMode)
        XCTAssertEqual(vault.preferences.sortKey.rawValue, recorded.index.preferences.sortKey)
        XCTAssertEqual(vault.preferences.sortAscending, recorded.index.preferences.sortAscending)
        XCTAssertEqual(vault.pressureVaultConfigured, recorded.index.pressureVaultConfigured)
        XCTAssertEqual(vault.allEntries().count, recorded.entries.count)
        for record in recorded.entries {
            guard let entry = vault.entry(id: record.id) else {
                XCTFail("\(record.path) is missing")
                continue
            }
            XCTAssertEqual(vault.path(to: record.id).map(\.name).joined(separator: "/"), record.path)
            XCTAssertEqual(entry.name, record.name)
            XCTAssertEqual(entry.parentID, record.parentID)
            XCTAssertEqual(entry.isFolder, record.isFolder)
            XCTAssertEqual(entry.category.rawValue, record.category)
            XCTAssertEqual(entry.size, record.size)
            XCTAssertEqual(entry.createdAt.timeIntervalSinceReferenceDate, record.createdAt)
            XCTAssertEqual(entry.modifiedAt.timeIntervalSinceReferenceDate, record.modifiedAt)
            XCTAssertEqual(entry.addedAt.timeIntervalSinceReferenceDate, record.addedAt)
            XCTAssertEqual(entry.pixelWidth, record.pixelWidth)
            XCTAssertEqual(entry.pixelHeight, record.pixelHeight)
            XCTAssertEqual(entry.duration, record.duration)
            XCTAssertEqual(entry.hasThumbnail, record.hasThumbnail)
            guard !record.isFolder else { continue }
            XCTAssertEqual(sha256Hex(try vault.data(for: record.id)), record.sha256, record.path)
            XCTAssertEqual(vault.thumbnailData(for: record.id).map(sha256Hex), record.thumbSHA256, record.path)
        }
    }

    func transfer() throws {
        let recorded = fixtures.transfer
        XCTAssertEqual(recorded.parameters, KDFRecord(.v1))
        let derived = try FixtureDerive.transfer(
            path: recorded.path, in: directory, invitationKey: unhex(recorded.invitationPrivateKey),
            pattern: recorded.pattern, parameters: recorded.parameters.kdf
        )
        XCTAssertEqual(derived, recorded)
        try FixtureCheck.transfer(recorded, matches: fixtures.store)
        let invitation = try Transfer.Invitation(rawRepresentation: unhex(recorded.invitationPrivateKey))
        XCTAssertEqual(Transfer.publicKey(fromCode: recorded.code)?.rawRepresentation, try unhex(recorded.receiverPublicKey))

        // Received as the app receives it: into an empty hideout, at its top level, which takes
        // the package's name.
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("hm-fixture-receive-" + UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let environment = VaultEnvironment(
            local: try BlobStore(root: root), cloud: nil, installSecrets: [Data(repeating: 1, count: 32)],
            kdf: KDFParameters(memoryKiB: 256, iterations: 1, parallelism: 1)
        )
        let receiver = try Vault.open(combination: FixtureInputs.combination([0, 1, 6]), environment: environment)
        let package = try Transfer.open(
            directory.appendingPathComponent(recorded.path), invitation: invitation,
            combination: FixtureInputs.combination(recorded.pattern), parameters: recorded.parameters.kdf
        )
        let files = recorded.items.filter { !$0.isFolder }
        XCTAssertEqual(package.name, recorded.name)
        XCTAssertEqual(try Transfer.receive(package, into: receiver, folderName: "Received"), files.count)
        XCTAssertEqual(receiver.name, recorded.name)
        XCTAssertEqual(receiver.allEntries().count, recorded.items.count)
        let byID = Dictionary(uniqueKeysWithValues: recorded.items.map { ($0.id, $0) })
        for item in recorded.items {
            var names = [item.name]
            var parent = item.parentID
            while let id = parent, let folder = byID[id] {
                names.insert(folder.name, at: 0)
                parent = folder.parentID
            }
            let path = names.joined(separator: "/")
            guard let entry = receiver.entry(atPath: path, relativeTo: nil) else {
                XCTFail("\(path) was not received")
                continue
            }
            XCTAssertEqual(entry.isFolder, item.isFolder)
            // A received folder is dated when it is received (`Vault.commitStaged`); a file keeps
            // its dates.
            guard !item.isFolder else { continue }
            XCTAssertEqual(entry.createdAt.timeIntervalSinceReferenceDate, item.createdAt, path)
            XCTAssertEqual(entry.modifiedAt.timeIntervalSinceReferenceDate, item.modifiedAt, path)
            XCTAssertEqual(entry.size, item.length, path)
            XCTAssertEqual(entry.pixelWidth, item.pixelWidth, path)
            XCTAssertEqual(entry.pixelHeight, item.pixelHeight, path)
            XCTAssertEqual(entry.duration, item.duration, path)
            XCTAssertEqual(sha256Hex(try receiver.data(for: entry.id)), item.sha256, path)
            XCTAssertEqual(receiver.thumbnailData(for: entry.id).map(sha256Hex), item.thumbSHA256, path)
        }
    }

    func strength() throws {
        XCTAssertGreaterThanOrEqual(fixtures.strength.count, 20)
        for recorded in fixtures.strength {
            XCTAssertEqual(FixtureDerive.strength(recorded.pattern), recorded)
            XCTAssertEqual(Combination(indices: recorded.pattern) != nil, recorded.valid, "\(recorded.pattern)")
        }
    }

    func markdown() throws {
        XCTAssertFalse(fixtures.markdown.isEmpty)
        for recorded in fixtures.markdown {
            XCTAssertEqual(FixtureDerive.markdown(recorded.input), recorded)
        }
    }

    func sealedInbox() throws {
        let recorded = fixtures.sealedInbox
        XCTAssertFalse(recorded.items.isEmpty)
        let derived = try FixtureDerive.inbox(
            path: recorded.path, in: directory, recipientPrivateKey: unhex(recorded.recipientPrivateKey)
        )
        XCTAssertEqual(derived, recorded)
    }
}

// MARK: - fixtures.json

private struct Fixtures: Codable {
    var format: Int
    var about: String
    var regenerate: String
    var files: [FileRecord]
    var argon2id: [Argon2Case]
    var keyDerivation: KeyDerivationFixture
    var blobs: [BlobFixture]
    var store: StoreFixture
    var transfer: TransferFixture
    var strength: [StrengthCase]
    var markdown: [MarkdownCase]
    var sealedInbox: InboxFixture
}

private struct FileRecord: Codable, Equatable {
    var path: String
    var size: Int64
    var sha256: String
}

private struct KDFRecord: Codable, Equatable {
    var memoryKiB: UInt32
    var iterations: UInt32
    var parallelism: UInt32
}

extension KDFRecord {
    init(_ parameters: KDFParameters) {
        self.init(memoryKiB: parameters.memoryKiB, iterations: parameters.iterations, parallelism: parameters.parallelism)
    }

    var kdf: KDFParameters {
        KDFParameters(memoryKiB: memoryKiB, iterations: iterations, parallelism: parallelism)
    }
}

private struct Argon2Case: Codable, Equatable {
    var name: String
    var version: Int
    var password: String
    var salt: String
    var secret: String
    var associatedData: String
    var parameters: KDFRecord
    var tagLength: Int
    var tag: String
}

private struct KeyDerivationFixture: Codable, Equatable {
    var installSecret: String
    var argon2Salt: String
    var associatedData: String
    var parameters: KDFRecord
    var cases: [KeyCase]
}

private struct KeyCase: Codable, Equatable {
    var pattern: [Int]
    var keyMaterial: String
    var masterKey: String
    var locator: String
    var indexKey: String
    var changeLinkLocator: String
    var changeLinkKey: String
}

private struct BlobFixture: Codable, Equatable {
    var path: String
    var key: String
    var salt: String
    var subkey: String
    var plainSize: Int64
    var cipherSize: Int64
    var chunks: Int
    var plaintext: String
    var plainSHA256: String
    var writtenBy: String
}

private struct StoreFixture: Codable, Equatable {
    var path: String
    var installSecret: String
    var pattern: [Int]
    var parameters: KDFRecord
    var masterKey: String
    var locator: String
    var indexKey: String
    var indexSHA256: String
    var blobs: [String]
    var index: IndexRecord
    var entries: [EntryRecord]
}

private struct IndexRecord: Codable, Equatable {
    var plistKeys: [String]
    var version: Int
    var kind: String
    var name: String?
    var createdAt: Double
    var identity: String
    var formerIdentities: [String]
    var pressureVaultConfigured: Bool
    var preferences: PreferencesRecord
    var removed: [String]?
}

private struct PreferencesRecord: Codable, Equatable {
    var viewMode: String
    var sortKey: String
    var sortAscending: Bool
}

private struct EntryRecord: Codable, Equatable {
    var id: String
    var parentID: String?
    var path: String
    var name: String
    var isFolder: Bool
    var category: String
    var size: Int64
    var createdAt: Double
    var modifiedAt: Double
    var addedAt: Double
    var blobID: String?
    var key: String?
    var sha256: String?
    var hasThumbnail: Bool
    var thumbBlobID: String?
    var thumbKey: String?
    var thumbSize: Int?
    var thumbSHA256: String?
    var thumbPixelWidth: Int?
    var thumbPixelHeight: Int?
    var pixelWidth: Int?
    var pixelHeight: Int?
    var duration: Double?
    var plistKeys: [String]
    var comment: String?
}

private struct TransferFixture: Codable, Equatable {
    var path: String
    var invitationPrivateKey: String
    var invitationPublicKey: String
    var code: String
    var pattern: [Int]
    var parameters: KDFRecord
    var headerSize: Int
    var magic: String
    var version: Int
    var senderPublicKey: String
    var receiverPublicKey: String
    var salt: String
    var sharedSecret: String
    var patternKey: String
    var fileKey: String
    var plainSize: Int64
    var chunks: Int
    var contentEnd: Int64
    var manifestLength: Int
    var manifestSHA256: String
    var manifestJSON: String
    var name: String?
    var items: [TransferItemRecord]
}

private struct TransferItemRecord: Codable, Equatable {
    var id: String
    var parentID: String?
    var name: String
    var isFolder: Bool
    var createdAt: Double
    var modifiedAt: Double
    var offset: Int64
    var length: Int64
    var thumbOffset: Int64?
    var thumbLength: Int?
    var pixelWidth: Int?
    var pixelHeight: Int?
    var duration: Double?
    var sha256: String?
    var thumbSHA256: String?
}

private struct StrengthCase: Codable, Equatable {
    var pattern: [Int]
    var valid: Bool
    var rejectedAt: Int?
    var rejection: String?
    var keyMaterial: String?
    var isComplete: Bool?
    var directionChanges: Int?
    var selfIntersections: Int?
    var bits: Double?
    var level: String?
    var hints: [String]?
}

private struct MarkdownCase: Codable, Equatable {
    var input: String
    var blocks: [BlockRecord]
    var serialized: String
    var reparsedEqual: Bool
}

private struct BlockRecord: Codable, Equatable {
    var kind: String
    var level: Int?
    var done: Bool?
    var path: String?
    var text: String
    var runs: [RunRecord]
}

private struct RunRecord: Codable, Equatable {
    var text: String
    var bold: Bool
    var italic: Bool
    var strike: Bool
    var code: Bool
}

private struct InboxFixture: Codable, Equatable {
    var path: String
    var recipientPrivateKey: String
    var recipientPublicKey: String
    var items: [InboxItemRecord]
}

private struct InboxItemRecord: Codable, Equatable {
    var id: String
    var ephemeralPublicKey: String
    var key: String
    var metadataJSON: String
    var name: String
    var receivedAt: Double
    var vault: String?
    var folder: String?
    var plainSize: Int64
    var plainSHA256: String
}

// MARK: - Fixed inputs

private enum FixtureInputs {
    static let regenerate = "cd Core && HM_WRITE_FIXTURES=1 swift test --filter FixtureTests"
    static let about = """
        Written by the iOS core (Core/Tests/HideMineCoreTests/FixtureTests.swift) for docs/android.md section 4. \
        Hex is lowercase. Dates are seconds since 2001-01-01 00:00:00 UTC. Paths are relative to this folder. \
        A key that is absent has no value. Copy Store before opening it as a vault: opening may write to it.
        """
    static let rfc9106Tag = "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"

    static let installSecret = Data((0..<32).map { UInt8($0) })
    static let storePattern = [6, 12, 8, 14, 18]
    static let hideoutName = "Путешествия ✈️ Travel"
    static let invitationKey = labelled("transfer-invitation")
    static let inboxKey = labelled("inbox-recipient")

    static let blobSizes = [0, 1, BlobCipher.chunkSize - 1, BlobCipher.chunkSize, BlobCipher.chunkSize + 1, 3 * BlobCipher.chunkSize]
    static let plaintextRule = "byte i is i % 251"

    static func blobKey(size: Int) -> Data { labelled("blob-key/\(size)") }

    /// 32 bytes that stand for a key: the SHA-256 of a label.
    static func labelled(_ label: String) -> Data {
        Data(SHA256.hash(data: Data("hidemine-fixture/\(label)".utf8)))
    }

    static func plaintext(count: Int) -> Data {
        Data((0..<count).lazy.map { UInt8($0 % 251) })
    }

    static func combination(_ pattern: [Int]) throws -> Combination {
        guard let combination = Combination(indices: pattern) else { throw FixtureError("Not a valid pattern: \(pattern)") }
        return combination
    }

    /// Every dot, row by row, turning at each end.
    static let snake = [0, 1, 2, 3, 4, 9, 8, 7, 6, 5, 10, 11, 12, 13, 14, 19, 18, 17, 16, 15, 20, 21, 22, 23, 24]

    /// A pattern of the greatest length allowed, found by a search that tries knight's moves first
    /// (they are seldom collinear with anything drawn before).
    static func longest() throws -> [Int] {
        let length = Combination.maximumPoints
        var combination = Combination()
        var budget = 1_000_000
        func isKnightMove(_ a: GridPoint, _ b: GridPoint) -> Bool {
            let dx = abs(a.x - b.x), dy = abs(a.y - b.y)
            return (dx == 1 && dy == 2) || (dx == 2 && dy == 1)
        }
        func extend() -> Bool {
            if combination.count == length { return combination.isComplete }
            budget -= 1
            guard budget > 0, let last = combination.points.last else { return false }
            let candidates = (0..<25).compactMap(GridPoint.init(index:)).sorted {
                (isKnightMove(last, $0) ? 0 : 1, $0.index) < (isKnightMove(last, $1) ? 0 : 1, $1.index)
            }
            for point in candidates where combination.append(point) == nil {
                if extend() { return true }
                combination.removeLast()
            }
            return false
        }
        combination.append(GridPoint(x: 0, y: 0))
        guard extend() else { throw FixtureError("No pattern of \(length) dots found") }
        return combination.points.map(\.index)
    }

    static func keyPatterns(longest: [Int]) -> [[Int]] {
        [[0, 1, 6], [0, 6, 12, 13], storePattern, [7, 20, 3, 14, 11, 23, 9, 16], snake, longest]
    }

    static func strengthPatterns(longest: [Int]) -> [[Int]] {
        let tooLong = longest + [longest.last == 12 ? 0 : 12]
        return [
            // Incomplete: too few dots, or no turn.
            [], [0, 1], [0, 1, 2], [1, 7, 13, 19],
            // Short and simple.
            [0, 1, 6], [12, 7, 8], [0, 1, 2, 7, 12], [0, 6, 12, 13], storePattern,
            // Crossings, revisited dots, jumps in one direction twice.
            [0, 24, 20, 4], [0, 4, 24, 0], [2, 10, 22, 14, 2], [0, 7, 14, 21], [6, 7, 12, 11, 6, 1],
            [0, 24, 4, 20, 2, 22, 10, 14],
            // Long ones.
            [7, 20, 3, 14, 11, 23, 9, 16], [11, 2, 23, 4, 15, 8, 21, 12, 3, 19, 10, 17], snake, longest,
            // Refused: doubling back, the same dot twice, off the grid, overlapping, too long.
            [0, 2, 1], [3, 3], [0, 1, 25], [0, 2, 7, 6, 1, 3], tooLong,
        ]
    }

    static let markdown: [String] = [
        "",
        "Just a line of text",
        "# One\n## Two\n### Three\n#### Four is a paragraph\n#NoSpace",
        "- dash\n* star\n+ plus\n-no space",
        "1. one\n2) two\n10. ten\n1234567890. ten digits\n3.no space",
        "- [ ] open\n- [x] done\n- [X] Done\n* [ ] star open\n* [x] star done\n+ [ ] plus is a bullet",
        "> quoted\n>\n>no space",
        "```\nlet x = 1\n  indented\n\n# not a heading\n```\nafter",
        "```swift\nunclosed",
        "**bold** *italic* _under_ __strong__ ~~strike~~ `code`",
        "***both*** and **bold *nested* italic** and *a **b** c*",
        "2 * 3 = 6, snake_case_name, a ** b, ~~ not ~~, **open",
        "\\*not italic\\* \\# hash \\\\ backslash \\_ under \\` tick",
        "\\# Not a heading\n\\- not a bullet\n1\\. not a list\n\\> not a quote",
        "![Sunset](Trips/My%20Photo%20%281%29.jpg)\n![](../clip.mov)\n![web](https://example.com/a.png)\nSee ![inline](x.jpg) here",
        "Windows\r\nline endings\r\n",
        "Ends with a newline\n",
        "Привет, **мир**! 日本語の*テキスト* 🎉 ~~эмодзи 😀~~ `код`",
        "Ticks: `a` and `` and `unclosed",
        "  leading spaces\n\n\ntrailing spaces  ",
        "** spaced bold ** and * spaced italic *",
    ]

    static let note = """
        # Заметки 📝

        Plain **bold**, *italic*, ~~strike~~ and `code`.

        - [ ] 日本語のタスク
        - [x] done
        1. first
        2. second

        > Цитата

        ```
        let x = 1
        ```

        """
}

// MARK: - Writing

private enum FixtureWriter {
    static var isRequested: Bool {
        let value = ProcessInfo.processInfo.environment["HM_WRITE_FIXTURES"] ?? ""
        return !value.isEmpty && value != "0"
    }

    static func write(to directory: URL) throws {
        let fileManager = FileManager.default
        if fileManager.fileExists(atPath: directory.path) { try fileManager.removeItem(at: directory) }
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        let scratch = fileManager.temporaryDirectory.appendingPathComponent("hm-fixtures-" + UUID().uuidString, isDirectory: true)
        try fileManager.createDirectory(at: scratch, withIntermediateDirectories: true)
        defer { try? fileManager.removeItem(at: scratch) }

        let argon2id = [
            try FixtureDerive.argon2(
                name: "RFC 9106 section 5.3 (Argon2id)", password: Data(repeating: 1, count: 32),
                salt: Data(repeating: 2, count: 16), secret: Data(repeating: 3, count: 8),
                associatedData: Data(repeating: 4, count: 12), parameters: KDFParameters(memoryKiB: 32, iterations: 3, parallelism: 4)
            ),
            try FixtureDerive.argon2(
                name: "v1 parameters, no secret, as for a transfer file", password: Data([0, 1, 6]),
                salt: Data(repeating: 0xA5, count: 16), secret: Data(),
                associatedData: Data("hidemine/v1/transfer".utf8), parameters: .v1
            ),
        ]
        guard argon2id[0].tag == FixtureInputs.rfc9106Tag else { throw FixtureError("Argon2id does not give the RFC 9106 tag") }

        let longest = try FixtureInputs.longest()
        let keyDerivation = try FixtureDerive.keyDerivation(
            secret: FixtureInputs.installSecret, patterns: FixtureInputs.keyPatterns(longest: longest), parameters: .v1
        )

        try fileManager.createDirectory(at: directory.appendingPathComponent("blobs"), withIntermediateDirectories: true)
        var blobs: [BlobFixture] = []
        for size in FixtureInputs.blobSizes {
            let path = "blobs/\(size)"
            let key = FixtureInputs.blobKey(size: size)
            let plaintext = FixtureInputs.plaintext(count: size)
            let writtenBy: String
            if size > 2 * BlobCipher.chunkSize {
                // The way files are added: streamed from a file, a chunk at a time.
                let source = scratch.appendingPathComponent("plain-\(size)")
                try plaintext.write(to: source)
                try BlobCipher.encryptFile(at: source, to: directory.appendingPathComponent(path), key: SymmetricKey(data: key))
                writtenBy = "BlobCipher.encryptFile"
            } else {
                try BlobCipher.encrypt(plaintext, key: SymmetricKey(data: key)).write(to: directory.appendingPathComponent(path))
                writtenBy = "BlobCipher.encrypt"
            }
            blobs.append(try FixtureDerive.blob(path: path, in: directory, key: key, writtenBy: writtenBy))
        }

        let built = try FixtureStoreBuilder.build(at: directory.appendingPathComponent("Store"), scratch: scratch)
        var store = try FixtureDerive.store(
            path: "Store", in: directory, secret: FixtureInputs.installSecret, pattern: FixtureInputs.storePattern, parameters: .v1
        )
        for index in store.entries.indices {
            store.entries[index].comment = built.comments[store.entries[index].id]
        }
        try FixtureCheck.store(store)
        guard Set(built.vault.allEntries().map(\.id)) == Set(store.entries.map(\.id)) else {
            throw FixtureError("The stored index lists other entries than the vault")
        }

        let invitation = try Transfer.Invitation(rawRepresentation: FixtureInputs.invitationKey)
        try Transfer.export(
            built.vault, combination: FixtureInputs.combination(FixtureInputs.storePattern), forCode: invitation.code,
            to: directory.appendingPathComponent("transfer.hidemine"), parameters: .v1
        )
        let transfer = try FixtureDerive.transfer(
            path: "transfer.hidemine", in: directory, invitationKey: FixtureInputs.invitationKey,
            pattern: FixtureInputs.storePattern, parameters: .v1
        )
        try FixtureCheck.transfer(transfer, matches: store)
        guard transfer.chunks > 1 else { throw FixtureError("The transfer file should span more than one chunk") }

        let strength = FixtureInputs.strengthPatterns(longest: longest).map(FixtureDerive.strength)
        let markdown = FixtureInputs.markdown.map(FixtureDerive.markdown)

        let inboxFolder = directory.appendingPathComponent("inbox", isDirectory: true)
        let inbox = SealedInbox(directory: inboxFolder)
        try inbox.installPublicKey(SealedInbox.publicKey(forPrivateKey: FixtureInputs.inboxKey))
        try inbox.seal(
            data: Data("Сообщение для ящика 📬\nsecond line\n".utf8), name: "Заметка 📬.txt",
            vault: built.vault.identity, folder: built.photosFolder
        )
        let shared = scratch.appendingPathComponent("shared.jpg")
        try FixtureMedia.jpeg(width: 320, height: 240, seed: 5).write(to: shared)
        try inbox.seal(fileAt: shared, name: "IMG_0002.JPG")
        let sealedInbox = try FixtureDerive.inbox(path: "inbox", in: directory, recipientPrivateKey: FixtureInputs.inboxKey)
        let listed = inbox.pendingItems(privateKey: FixtureInputs.inboxKey)
        guard listed.count == sealedInbox.items.count, listed.allSatisfy({ item in
            sealedInbox.items.contains {
                $0.id == item.id && $0.name == item.name && $0.receivedAt == item.receivedAt.timeIntervalSinceReferenceDate
                    && $0.vault == item.vault && $0.folder == item.folder
            }
        }) else { throw FixtureError("The drop box lists other items than were read from its files") }

        let fixtures = Fixtures(
            format: 1, about: FixtureInputs.about, regenerate: FixtureInputs.regenerate,
            files: try FixtureDerive.files(in: directory), argon2id: argon2id, keyDerivation: keyDerivation, blobs: blobs,
            store: store, transfer: transfer, strength: strength, markdown: markdown, sealedInbox: sealedInbox
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        var json = try encoder.encode(fixtures)
        json.append(0x0A)
        try json.write(to: directory.appendingPathComponent("fixtures.json"))
    }
}

/// Makes the hideout in `Store` with the vault's own operations, the way the app would.
private enum FixtureStoreBuilder {
    struct Built {
        let vault: Vault
        let comments: [String: String]
        let photosFolder: String
    }

    static func build(at root: URL, scratch: URL) throws -> Built {
        let environment = VaultEnvironment(
            local: try BlobStore(root: root), cloud: nil, installSecrets: [FixtureInputs.installSecret], kdf: .v1,
            deviceID: "fixture-device"
        )
        let vault = try Vault.open(combination: FixtureInputs.combination(FixtureInputs.storePattern), environment: environment)
        try vault.claim(as: .primary)
        vault.name = FixtureInputs.hideoutName
        guard vault.name == FixtureInputs.hideoutName else { throw FixtureError("The hideout's name was not stored") }
        var preferences = VaultPreferences()
        preferences.viewMode = .list
        preferences.sortKey = .name
        preferences.sortAscending = true
        vault.preferences = preferences
        guard vault.preferences == preferences else { throw FixtureError("The preferences were not stored") }

        var comments: [String: String] = [:]
        func describe(_ entry: VaultEntry, _ comment: String) { comments[entry.id] = comment }

        let documents = try vault.createFolder(name: "Documents", parentID: nil)
        describe(documents, "folder at the top level")
        let scans = try vault.createFolder(name: "Scans", parentID: documents.id)
        describe(scans, "folder in a folder")
        let year = try vault.createFolder(name: "2024", parentID: scans.id)
        describe(year, "folder three levels down")
        let old = try vault.createFolder(name: "Old folder", parentID: documents.id)
        describe(try vault.rename(id: old.id, to: "Архив (old)"), "folder made as \"Old folder\", then renamed: the same id")
        let photos = try vault.createFolder(name: "Фото", parentID: nil)
        describe(photos, "folder with a Cyrillic name")
        let party = try vault.createFolder(name: "🎉 Party", parentID: photos.id)
        describe(party, "folder whose name starts with an emoji")

        // A photo, and a second picture added under the same name to the same folder.
        let photoURL = try place(
            FixtureMedia.jpeg(width: 640, height: 480, seed: 1), named: "IMG_0001.jpg", in: scratch,
            modifiedAt: Date(timeIntervalSince1970: 1_714_566_900) // 2024-05-01 12:35:00 UTC
        )
        describe(try vault.importFile(
            at: photoURL, name: "IMG_0001.jpg", parentID: photos.id,
            metadata: metadata(thumbnail(photoURL, name: "IMG_0001.jpg"), createdAt: Date(timeIntervalSince1970: 1_714_566_896.25))
        ), "photo, JPEG 640×480; thumbnail and pixel size made by Thumbnailer")
        let portraitURL = try place(
            FixtureMedia.jpeg(width: 480, height: 640, seed: 2), named: "IMG_0001.jpg", in: scratch,
            modifiedAt: Date(timeIntervalSince1970: 1_714_567_200) // 2024-05-01 12:40:00 UTC
        )
        describe(try vault.importFile(
            at: portraitURL, name: "IMG_0001.jpg", parentID: photos.id,
            metadata: metadata(thumbnail(portraitURL, name: "IMG_0001.jpg"), createdAt: Date(timeIntervalSince1970: 1_714_567_200))
        ), "photo, JPEG 480×640, added as IMG_0001.jpg to the same folder: the vault named it IMG_0001 2.jpg")

        // A video.
        let movieURL = scratch.appendingPathComponent("movie.mov")
        var movie: (data: Data, result: Thumbnailer.Result)?
        if (try? FixtureMedia.movie(to: movieURL, width: 320, height: 240, frames: 15, framesPerSecond: 10)) != nil,
           let result = Thumbnailer.thumbnail(forFileAt: movieURL, name: "movie.mov") {
            movie = (try Data(contentsOf: movieURL), result)
        }
        let videoName = "День рождения 🎂.mov"
        let videoCreated = Date(timeIntervalSince1970: 1_718_476_200.5) // 2024-06-15 18:30:00.5 UTC
        let videoModified = Date(timeIntervalSince1970: 1_718_476_260)
        if let movie {
            let url = try place(movie.data, named: videoName, in: scratch, modifiedAt: videoModified)
            describe(try vault.importFile(
                at: url, name: videoName, parentID: party.id, metadata: metadata(movie.result, createdAt: videoCreated)
            ), "video, H.264 320×240, 15 frames at 10 per second, made with AVAssetWriter; thumbnail, pixel size and duration made by Thumbnailer")
        } else {
            // No encoder here: a stand-in with the details a video has. What counts is its entry.
            let url = try place(
                Data("Not a real movie: no video encoder was available when the fixtures were written.".utf8),
                named: videoName, in: scratch, modifiedAt: videoModified
            )
            describe(try vault.importFile(
                at: url, name: videoName, parentID: party.id,
                metadata: ImportMetadata(
                    createdAt: videoCreated, thumbnail: try FixtureMedia.jpeg(width: 320, height: 180, seed: 3, quality: 0.72),
                    pixelWidth: 1920, pixelHeight: 1080, duration: 12.5
                )
            ), "stand-in for a video (the bytes are not a movie) with a thumbnail, pixel size and duration")
        }

        // A PDF, renamed after it was added.
        let pdfURL = try place(
            FixtureMedia.pdf(), named: "scan.pdf", in: scratch,
            modifiedAt: Date(timeIntervalSince1970: 1_700_470_800) // 2023-11-20 09:00:00 UTC
        )
        let pdf = try vault.importFile(
            at: pdfURL, name: "scan.pdf", parentID: year.id,
            metadata: metadata(thumbnail(pdfURL, name: "scan.pdf"), createdAt: Date(timeIntervalSince1970: 1_700_470_800))
        )
        describe(try vault.rename(id: pdf.id, to: "Паспорт 🛂.pdf"), "PDF, one US Letter page, added as scan.pdf and renamed: the same id; thumbnail and page size made by Thumbnailer")

        // A note. The app makes no thumbnail for one; this one has a JPEG handed over with it.
        describe(try vault.importData(
            Data(FixtureInputs.note.utf8), name: "Заметки 日本語 📝.md", parentID: nil,
            metadata: ImportMetadata(
                createdAt: Date(timeIntervalSince1970: 1_704_164_645.125), // 2024-01-02 03:04:05.125 UTC
                thumbnail: try FixtureMedia.notePage()
            )
        ), "note (Markdown) at the top level; its thumbnail is a generated JPEG passed as ImportMetadata.thumbnail")

        describe(try vault.importData(Data(), name: "empty.txt", parentID: documents.id), "empty file, no thumbnail")
        let dataURL = try place(
            FixtureInputs.plaintext(count: 1_000_000), named: "data.bin", in: scratch,
            modifiedAt: Date(timeIntervalSince1970: 1_704_067_200) // 2024-01-01 00:00:00 UTC
        )
        describe(try vault.importFile(
            at: dataURL, name: "data.bin", parentID: documents.id,
            metadata: ImportMetadata(createdAt: Date(timeIntervalSince1970: 1_704_067_200))
        ), "1,000,000 bytes (byte i is i % 251), no thumbnail: makes the transfer file longer than one chunk")

        // Deleted again: what is gone is listed in `removed`.
        let trash = try vault.createFolder(name: "Trash", parentID: nil)
        try vault.importData(Data("temporary".utf8), name: "delete me.txt", parentID: trash.id)
        try vault.delete(ids: [trash.id])

        return Built(vault: vault, comments: comments, photosFolder: photos.id)
    }

    /// Writes `data` as a file named `name` in a folder of its own, dated `modifiedAt`.
    private static func place(_ data: Data, named name: String, in scratch: URL, modifiedAt: Date) throws -> URL {
        let folder = scratch.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let url = folder.appendingPathComponent(name)
        try data.write(to: url)
        try FileManager.default.setAttributes(
            [.modificationDate: modifiedAt, .creationDate: modifiedAt], ofItemAtPath: url.path
        )
        return url
    }

    private static func thumbnail(_ url: URL, name: String) throws -> Thumbnailer.Result {
        guard let result = Thumbnailer.thumbnail(forFileAt: url, name: name) else { throw FixtureError("No thumbnail for \(name)") }
        return result
    }

    private static func metadata(_ result: Thumbnailer.Result, createdAt: Date) -> ImportMetadata {
        ImportMetadata(
            createdAt: createdAt, thumbnail: result.jpeg, pixelWidth: result.width, pixelHeight: result.height,
            duration: result.duration
        )
    }
}

// MARK: - Reading what the files hold

/// Each function reads files the way a reader on any platform has to, and returns what
/// `fixtures.json` records for them. The writer records its result; the tests compare it with
/// what was recorded.
private enum FixtureDerive {
    static func files(in directory: URL) throws -> [FileRecord] {
        let fileManager = FileManager.default
        guard let paths = fileManager.subpaths(atPath: directory.path) else { throw FixtureError("Cannot list \(directory.path)") }
        return try paths.filter { path in
            var isDirectory: ObjCBool = false
            return path != "fixtures.json" && !(path as NSString).lastPathComponent.hasPrefix(".")
                && fileManager.fileExists(atPath: directory.appendingPathComponent(path).path, isDirectory: &isDirectory)
                && !isDirectory.boolValue
        }
        .sorted()
        .map { path in
            let data = try Data(contentsOf: directory.appendingPathComponent(path))
            return FileRecord(path: path, size: Int64(data.count), sha256: sha256Hex(data))
        }
    }

    static func argon2(
        name: String, password: Data, salt: Data, secret: Data, associatedData: Data, parameters: KDFParameters
    ) throws -> Argon2Case {
        let tag = try KeyDerivation.argon2id(
            password: [UInt8](password), salt: [UInt8](salt), secret: [UInt8](secret),
            associatedData: [UInt8](associatedData), parameters: parameters, outputLength: 32
        )
        return Argon2Case(
            name: name, version: 0x13, password: hex(password), salt: hex(salt), secret: hex(secret),
            associatedData: hex(associatedData), parameters: KDFRecord(parameters), tagLength: tag.count, tag: hex(tag)
        )
    }

    /// Section 3.3, both through the app's functions and as the section writes it.
    static func keyDerivation(secret: Data, patterns: [[Int]], parameters: KDFParameters) throws -> KeyDerivationFixture {
        let salt = Data(SHA256.hash(data: Data("hidemine/v1/salt".utf8) + secret).prefix(16))
        let associated = "hidemine/v1/master"
        let cases = try patterns.map { pattern -> KeyCase in
            let combination = try FixtureInputs.combination(pattern)
            let master = try KeyDerivation.masterKey(combination: combination, installSecret: secret, parameters: parameters)
            let spelledOut = try KeyDerivation.argon2id(
                password: [UInt8](combination.keyMaterial), salt: [UInt8](salt), secret: [UInt8](secret),
                associatedData: [UInt8](associated.utf8), parameters: parameters, outputLength: 32
            )
            guard hex(master) == hex(spelledOut) else { throw FixtureError("masterKey differs from section 3.3") }
            let keys = VaultKeys(master: master)
            let locator = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: master, info: Data("hidemine/v1/locator".utf8), outputByteCount: 16
            )
            guard hex(locator) == keys.locator else { throw FixtureError("The locator differs from section 3.3") }
            let link = Vault.link(for: keys)
            return KeyCase(
                pattern: pattern, keyMaterial: hex(combination.keyMaterial), masterKey: hex(master), locator: keys.locator,
                indexKey: hex(keys.indexKey), changeLinkLocator: link.locator, changeLinkKey: hex(link.key)
            )
        }
        return KeyDerivationFixture(
            installSecret: hex(secret), argon2Salt: hex(salt), associatedData: associated,
            parameters: KDFRecord(parameters), cases: cases
        )
    }

    static func blob(path: String, in directory: URL, key: Data, writtenBy: String) throws -> BlobFixture {
        let url = directory.appendingPathComponent(path)
        let sealed = try Data(contentsOf: url)
        let symmetric = SymmetricKey(data: key)
        let plaintext = try BlobCipher.decrypt(sealed, key: symmetric)
        guard plaintext == FixtureInputs.plaintext(count: plaintext.count) else {
            throw FixtureError("\(path) does not hold \(FixtureInputs.plaintextRule)")
        }
        guard BlobCipher.plainSize(forCipherSize: Int64(sealed.count)) == Int64(plaintext.count),
              try BlobCipher.Reader(url: url, key: symmetric).readAll() == plaintext else {
            throw FixtureError("\(path) reads differently a piece at a time")
        }
        let salt = sealed.prefix(16)
        return BlobFixture(
            path: path, key: hex(key), salt: hex(salt), subkey: hex(BlobCipher.subkey(symmetric, salt: Data(salt))),
            plainSize: Int64(plaintext.count), cipherSize: Int64(sealed.count),
            chunks: max(1, (plaintext.count + BlobCipher.chunkSize - 1) / BlobCipher.chunkSize),
            plaintext: FixtureInputs.plaintextRule, plainSHA256: sha256Hex(plaintext), writtenBy: writtenBy
        )
    }

    static func store(path: String, in directory: URL, secret: Data, pattern: [Int], parameters: KDFParameters) throws -> StoreFixture {
        let root = directory.appendingPathComponent(path, isDirectory: true)
        let master = try KeyDerivation.masterKey(
            combination: FixtureInputs.combination(pattern), installSecret: secret, parameters: parameters
        )
        let keys = VaultKeys(master: master)
        let plain = try BlobCipher.decrypt(Data(contentsOf: root.appendingPathComponent(keys.locator)), key: keys.indexKey)
        guard plain.starts(with: Data("bplist00".utf8)) else { throw FixtureError("The index is not a binary property list") }
        let index = try VaultIndex.decode(plain)
        guard let plist = try PropertyListSerialization.propertyList(from: plain, options: [], format: nil) as? [String: Any],
              let plistEntries = plist["entries"] as? [String: [String: Any]] else {
            throw FixtureError("The index has no entries dictionary")
        }
        let entries = try index.entries.values.map { entry in
            try entryRecord(
                entry, among: index.entries, plistKeys: (plistEntries[entry.id]?.keys).map { $0.sorted() } ?? [], root: root
            )
        }
        .sorted { $0.path < $1.path }
        let blobs = try FileManager.default.contentsOfDirectory(atPath: root.path).filter { !$0.hasPrefix(".") }.sorted()
        let preferences = index.preferences
        return StoreFixture(
            path: path, installSecret: hex(secret), pattern: pattern, parameters: KDFRecord(parameters),
            masterKey: hex(master), locator: keys.locator, indexKey: hex(keys.indexKey), indexSHA256: sha256Hex(plain),
            blobs: blobs,
            index: IndexRecord(
                plistKeys: plist.keys.sorted(), version: index.version, kind: index.kind.rawValue, name: index.name,
                createdAt: index.createdAt.timeIntervalSinceReferenceDate, identity: index.identity,
                formerIdentities: index.formerIdentities, pressureVaultConfigured: index.pressureVaultConfigured,
                preferences: PreferencesRecord(
                    viewMode: preferences.viewMode.rawValue, sortKey: preferences.sortKey.rawValue,
                    sortAscending: preferences.sortAscending
                ),
                removed: index.removed
            ),
            entries: entries
        )
    }

    private static func entryRecord(
        _ entry: VaultEntry, among entries: [String: VaultEntry], plistKeys: [String], root: URL
    ) throws -> EntryRecord {
        var names = [entry.name]
        var parent = entry.parentID
        while let id = parent, let folder = entries[id] {
            names.insert(folder.name, at: 0)
            parent = folder.parentID
        }
        func open(_ blob: String?, _ key: Data?) throws -> Data? {
            guard let blob, let key else { return nil }
            return try BlobCipher.decrypt(Data(contentsOf: root.appendingPathComponent(blob)), key: SymmetricKey(data: key))
        }
        let contents = try open(entry.blobID, entry.key)
        let thumbnail = try open(entry.thumbBlobID, entry.thumbKey)
        let thumbnailSize = thumbnail.flatMap(FixtureMedia.pixelSize)
        return EntryRecord(
            id: entry.id, parentID: entry.parentID, path: names.joined(separator: "/"), name: entry.name,
            isFolder: entry.isFolder, category: entry.category.rawValue, size: entry.size,
            createdAt: entry.createdAt.timeIntervalSinceReferenceDate,
            modifiedAt: entry.modifiedAt.timeIntervalSinceReferenceDate,
            addedAt: entry.addedAt.timeIntervalSinceReferenceDate,
            blobID: entry.blobID, key: entry.key.map { hex($0) }, sha256: contents.map(sha256Hex),
            hasThumbnail: entry.hasThumbnail, thumbBlobID: entry.thumbBlobID, thumbKey: entry.thumbKey.map { hex($0) },
            thumbSize: thumbnail?.count, thumbSHA256: thumbnail.map(sha256Hex),
            thumbPixelWidth: thumbnailSize?.width, thumbPixelHeight: thumbnailSize?.height,
            pixelWidth: entry.pixelWidth, pixelHeight: entry.pixelHeight, duration: entry.duration,
            plistKeys: plistKeys, comment: nil
        )
    }

    /// Section 3.8: the key spelled out, the whole body decrypted with it, and the manifest read
    /// by `Transfer.open`.
    static func transfer(
        path: String, in directory: URL, invitationKey: Data, pattern: [Int], parameters: KDFParameters
    ) throws -> TransferFixture {
        let url = directory.appendingPathComponent(path)
        let invitation = try Transfer.Invitation(rawRepresentation: invitationKey)
        let combination = try FixtureInputs.combination(pattern)
        let file = try Data(contentsOf: url)
        let headerSize = Transfer.headerSize
        guard headerSize == 91, file.count > headerSize else { throw FixtureError("\(path) is too short") }
        let magic = file.subdata(in: 0..<10)
        let sender = file.subdata(in: 11..<43)
        let receiver = file.subdata(in: 43..<75)
        let salt = file.subdata(in: 75..<91)
        let shared = try invitation.privateKey.sharedSecretFromKeyAgreement(
            with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: sender)
        )
        let sharedBytes = shared.withUnsafeBytes { Data($0) }
        let info = Data("hidemine/v1/transfer".utf8)
        let patternKey = Data(try KeyDerivation.argon2id(
            password: [UInt8](combination.keyMaterial), salt: [UInt8](salt), secret: [],
            associatedData: [UInt8](info), parameters: parameters, outputLength: 32
        ))
        let fileKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: sharedBytes + patternKey), salt: salt, info: info + sender + receiver,
            outputByteCount: 32
        )
        let appKey = try Transfer.fileKey(
            shared: shared, combination: combination, salt: salt, sender: sender, receiver: receiver, parameters: parameters
        )
        guard hex(appKey) == hex(fileKey) else { throw FixtureError("Transfer.fileKey differs from section 3.8") }

        let body = try BlobCipher.decrypt(file.subdata(in: headerSize..<file.count), key: fileKey)
        let package = try Transfer.open(url, invitation: invitation, combination: combination, parameters: parameters)
        guard Int64(body.count) == package.reader.plainSize else { throw FixtureError("The body sizes differ") }
        let manifestLength = Int(body.suffix(8).reduce(UInt64(0)) { $0 << 8 | UInt64($1) })
        let contentEnd = body.count - 8 - manifestLength
        let manifest = body.subdata(in: contentEnd..<(body.count - 8))
        func slice(_ offset: Int64, _ length: Int64) -> Data {
            body.subdata(in: Int(offset)..<Int(offset + length))
        }
        let items = package.manifest.items.map { item -> TransferItemRecord in
            var thumbnail: Data?
            if let offset = item.thumbOffset, let length = item.thumbLength { thumbnail = slice(offset, Int64(length)) }
            return TransferItemRecord(
                id: item.id, parentID: item.parentID, name: item.name, isFolder: item.isFolder,
                createdAt: item.createdAt.timeIntervalSinceReferenceDate,
                modifiedAt: item.modifiedAt.timeIntervalSinceReferenceDate,
                offset: item.offset, length: item.length, thumbOffset: item.thumbOffset, thumbLength: item.thumbLength,
                pixelWidth: item.pixelWidth, pixelHeight: item.pixelHeight, duration: item.duration,
                sha256: item.isFolder ? nil : sha256Hex(slice(item.offset, item.length)),
                thumbSHA256: thumbnail.map(sha256Hex)
            )
        }
        return TransferFixture(
            path: path, invitationPrivateKey: hex(invitationKey),
            invitationPublicKey: hex(invitation.privateKey.publicKey.rawRepresentation), code: invitation.code,
            pattern: pattern, parameters: KDFRecord(parameters), headerSize: headerSize,
            magic: String(decoding: magic, as: UTF8.self), version: Int(file[10]),
            senderPublicKey: hex(sender), receiverPublicKey: hex(receiver), salt: hex(salt),
            sharedSecret: hex(sharedBytes), patternKey: hex(patternKey), fileKey: hex(fileKey),
            plainSize: Int64(body.count), chunks: max(1, (body.count + BlobCipher.chunkSize - 1) / BlobCipher.chunkSize),
            contentEnd: Int64(contentEnd), manifestLength: manifestLength, manifestSHA256: sha256Hex(manifest),
            manifestJSON: String(decoding: manifest, as: UTF8.self), name: package.name, items: items
        )
    }

    /// Dot by dot, as the pattern screen takes them: the first one refused, and why.
    static func strength(_ pattern: [Int]) -> StrengthCase {
        var combination = Combination()
        func refused(at offset: Int, _ reason: String) -> StrengthCase {
            StrengthCase(pattern: pattern, valid: false, rejectedAt: offset, rejection: reason)
        }
        for (offset, index) in pattern.enumerated() {
            guard let point = GridPoint(index: index) else { return refused(at: offset, "outOfBounds") }
            if let error = combination.append(point) { return refused(at: offset, "\(error)") }
        }
        let strength = CombinationStrength(combination: combination)
        return StrengthCase(
            pattern: pattern, valid: true, keyMaterial: hex(combination.keyMaterial), isComplete: combination.isComplete,
            directionChanges: combination.directionChanges, selfIntersections: combination.selfIntersections,
            bits: strength.bits, level: "\(strength.level)", hints: strength.hints.map { "\($0)" }
        )
    }

    static func markdown(_ input: String) -> MarkdownCase {
        let document = MarkdownCodec.parse(input)
        let serialized = MarkdownCodec.serialize(document)
        let blocks = document.blocks.map { block -> BlockRecord in
            var record = BlockRecord(
                kind: "", text: block.text,
                runs: block.runs.map { RunRecord(text: $0.text, bold: $0.bold, italic: $0.italic, strike: $0.strike, code: $0.code) }
            )
            switch block.kind {
            case .paragraph: record.kind = "paragraph"
            case .heading(let level):
                record.kind = "heading"
                record.level = level
            case .bullet: record.kind = "bullet"
            case .numbered: record.kind = "numbered"
            case .task(let done):
                record.kind = "task"
                record.done = done
            case .quote: record.kind = "quote"
            case .code: record.kind = "code"
            case .embed(let path):
                record.kind = "embed"
                record.path = path
            }
            return record
        }
        return MarkdownCase(
            input: input, blocks: blocks, serialized: serialized, reparsedEqual: MarkdownCodec.parse(serialized) == document
        )
    }

    /// Section 3.9, spelled out: an item is never read here through `SealedInbox`, which would
    /// refuse it a day after it was sealed.
    static func inbox(path: String, in directory: URL, recipientPrivateKey: Data) throws -> InboxFixture {
        struct Metadata: Decodable {
            var name: String
            var receivedAt: Double
            var vault: String?
            var folder: String?
        }
        let folder = directory.appendingPathComponent(path, isDirectory: true)
        let own = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: recipientPrivateKey)
        let published = try Data(contentsOf: folder.appendingPathComponent("public.key"))
        guard published == own.publicKey.rawRepresentation else { throw FixtureError("public.key is not the recipient's") }
        let ids = try FileManager.default.contentsOfDirectory(atPath: folder.path)
            .filter { $0.hasSuffix(".meta") }.map { String($0.dropLast(5)) }.sorted()
        let items = try ids.map { id -> InboxItemRecord in
            let sealedMetadata = try Data(contentsOf: folder.appendingPathComponent(id + ".meta"))
            guard sealedMetadata.count > 32 else { throw FixtureError("\(id).meta is too short") }
            let ephemeral = sealedMetadata.prefix(32)
            let shared = try own.sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephemeral))
            let key = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: shared.withUnsafeBytes { Data($0) }),
                salt: Data(ephemeral) + published, info: Data("hidemine/v1/inbox".utf8), outputByteCount: 32
            )
            let json = try BlobCipher.decrypt(Data(sealedMetadata.dropFirst(32)), key: key)
            let metadata = try JSONDecoder().decode(Metadata.self, from: json)
            let contents = try BlobCipher.decrypt(Data(contentsOf: folder.appendingPathComponent(id + ".item")), key: key)
            return InboxItemRecord(
                id: id, ephemeralPublicKey: hex(ephemeral), key: hex(key), metadataJSON: String(decoding: json, as: UTF8.self),
                name: metadata.name, receivedAt: metadata.receivedAt, vault: metadata.vault, folder: metadata.folder,
                plainSize: Int64(contents.count), plainSHA256: sha256Hex(contents)
            )
        }
        return InboxFixture(
            path: path, recipientPrivateKey: hex(recipientPrivateKey), recipientPublicKey: hex(published), items: items
        )
    }
}

// MARK: - Checks that hold between sections

private enum FixtureCheck {
    /// The store holds the index and every blob the index lists, and nothing else; every parent
    /// is a folder of the hideout.
    static func store(_ store: StoreFixture) throws {
        let listed = Set([store.locator] + store.entries.flatMap { [$0.blobID, $0.thumbBlobID].compactMap { $0 } })
        guard listed == Set(store.blobs) else {
            throw FixtureError("Store holds \(store.blobs.sorted()), the index lists \(listed.sorted())")
        }
        let folders = Set(store.entries.filter(\.isFolder).map(\.id))
        for entry in store.entries where entry.parentID.map({ !folders.contains($0) }) ?? false {
            throw FixtureError("\(entry.path) is in something that is not a folder")
        }
    }

    /// The transfer file holds what the hideout holds, every folder before what is in it.
    static func transfer(_ transfer: TransferFixture, matches store: StoreFixture) throws {
        guard transfer.name == store.index.name, transfer.items.count == store.entries.count else {
            throw FixtureError("The transfer file does not hold the hideout")
        }
        let entries = Dictionary(uniqueKeysWithValues: store.entries.map { ($0.id, $0) })
        var seen = Set<String>()
        for item in transfer.items {
            guard let entry = entries[item.id] else { throw FixtureError("\(item.name) is not in the hideout") }
            guard item.parentID.map({ seen.contains($0) }) ?? true else { throw FixtureError("\(item.name) comes before its folder") }
            seen.insert(item.id)
            let same = entry.name == item.name && entry.parentID == item.parentID && entry.isFolder == item.isFolder
                && entry.createdAt == item.createdAt && entry.modifiedAt == item.modifiedAt
                && entry.pixelWidth == item.pixelWidth && entry.pixelHeight == item.pixelHeight
                && entry.duration == item.duration && entry.sha256 == item.sha256 && entry.thumbSHA256 == item.thumbSHA256
                && (item.isFolder || entry.size == item.length)
            guard same else { throw FixtureError("\(item.name) in the transfer file differs from the hideout's") }
        }
    }
}

// MARK: - Pictures, a video and a PDF

private enum FixtureMedia {
    static func jpeg(width: Int, height: Int, seed: Int, quality: Double = 0.9) throws -> Data {
        guard let context = CGContext(
            data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue
        ) else { throw FixtureError("No bitmap context") }
        paint(context, width: width, height: height, seed: seed)
        guard let image = context.makeImage() else { throw FixtureError("No image") }
        return try encodeJPEG(image, quality: quality)
    }

    /// A page of a note, as a thumbnail: lines of "text" on white, JPEG at the thumbnail quality.
    static func notePage() throws -> Data {
        let width = 270, height = 360
        guard let context = CGContext(
            data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue
        ) else { throw FixtureError("No bitmap context") }
        context.setFillColor(red: 1, green: 1, blue: 1, alpha: 1)
        context.fill(CGRect(x: 0, y: 0, width: width, height: height))
        context.setFillColor(red: 0.15, green: 0.15, blue: 0.2, alpha: 1)
        context.fill(CGRect(x: 20, y: height - 50, width: 160, height: 18))
        for line in 0..<12 {
            context.setFillColor(red: 0.55, green: 0.55, blue: 0.6, alpha: 1)
            context.fill(CGRect(x: 20, y: height - 90 - line * 22, width: 230 - (line * 37) % 90, height: 8))
        }
        guard let image = context.makeImage() else { throw FixtureError("No image") }
        return try encodeJPEG(image, quality: 0.72)
    }

    /// A sky, a sun and hills; `seed` moves the sun and shifts the colours.
    static func paint(_ context: CGContext, width: Int, height: Int, seed: Int) {
        let w = CGFloat(width), h = CGFloat(height), shift = CGFloat(seed % 5) / 10
        let bands = 12
        for band in 0..<bands {
            let t = CGFloat(band) / CGFloat(bands - 1)
            context.setFillColor(red: 0.2 + 0.6 * t, green: 0.35 + shift, blue: 0.95 - 0.5 * t, alpha: 1)
            context.fill(CGRect(x: 0, y: h * CGFloat(band) / CGFloat(bands), width: w, height: h / CGFloat(bands) + 1))
        }
        let sun = min(w, h) * 0.22
        context.setFillColor(red: 1, green: 0.85, blue: 0.2, alpha: 1)
        context.fillEllipse(in: CGRect(x: (w - sun) * (0.15 + CGFloat(seed % 15) / 20), y: h * 0.6, width: sun, height: sun))
        context.setFillColor(red: 0.1, green: 0.4 + shift / 2, blue: 0.15, alpha: 1)
        context.move(to: CGPoint(x: 0, y: 0))
        context.addLine(to: CGPoint(x: 0, y: h * 0.35))
        context.addCurve(
            to: CGPoint(x: w, y: h * 0.3), control1: CGPoint(x: w * 0.3, y: h * 0.55), control2: CGPoint(x: w * 0.6, y: h * 0.1)
        )
        context.addLine(to: CGPoint(x: w, y: 0))
        context.closePath()
        context.fillPath()
    }

    static func encodeJPEG(_ image: CGImage, quality: Double) throws -> Data {
        let data = NSMutableData()
        guard let destination = CGImageDestinationCreateWithData(data as CFMutableData, UTType.jpeg.identifier as CFString, 1, nil) else {
            throw FixtureError("No JPEG encoder")
        }
        CGImageDestinationAddImage(destination, image, [kCGImageDestinationLossyCompressionQuality: quality] as CFDictionary)
        guard CGImageDestinationFinalize(destination) else { throw FixtureError("JPEG encoding failed") }
        return data as Data
    }

    static func pixelSize(_ image: Data) -> (width: Int, height: Int)? {
        guard let source = CGImageSourceCreateWithData(image as CFData, nil),
              let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = properties[kCGImagePropertyPixelWidth] as? Int,
              let height = properties[kCGImagePropertyPixelHeight] as? Int else { return nil }
        return (width, height)
    }

    /// One US Letter page with a few shapes.
    static func pdf() throws -> Data {
        let data = NSMutableData()
        var box = CGRect(x: 0, y: 0, width: 612, height: 792)
        guard let consumer = CGDataConsumer(data: data as CFMutableData),
              let context = CGContext(consumer: consumer, mediaBox: &box, nil) else { throw FixtureError("No PDF context") }
        context.beginPDFPage(nil)
        context.setFillColor(red: 0.12, green: 0.2, blue: 0.45, alpha: 1)
        context.fill(CGRect(x: 0, y: 692, width: 612, height: 100))
        context.setFillColor(red: 0.85, green: 0.88, blue: 0.92, alpha: 1)
        context.fill(CGRect(x: 56, y: 470, width: 160, height: 200))
        context.setFillColor(red: 0.3, green: 0.3, blue: 0.35, alpha: 1)
        for line in 0..<8 {
            context.fill(CGRect(x: 240, y: 650 - line * 24, width: 300 - (line * 41) % 120, height: 10))
        }
        context.setStrokeColor(red: 0.6, green: 0.1, blue: 0.1, alpha: 1)
        context.setLineWidth(3)
        context.strokeEllipse(in: CGRect(x: 400, y: 120, width: 140, height: 140))
        context.endPDFPage()
        context.closePDF()
        return data as Data
    }

    /// A short H.264 QuickTime movie, `frames` frames long.
    static func movie(to url: URL, width: Int, height: Int, frames: Int, framesPerSecond: Int32) throws {
        try? FileManager.default.removeItem(at: url)
        let writer = try AVAssetWriter(outputURL: url, fileType: .mov)
        let input = AVAssetWriterInput(mediaType: .video, outputSettings: [
            AVVideoCodecKey: AVVideoCodecType.h264,
            AVVideoWidthKey: width,
            AVVideoHeightKey: height,
        ])
        input.expectsMediaDataInRealTime = false
        let adaptor = AVAssetWriterInputPixelBufferAdaptor(assetWriterInput: input, sourcePixelBufferAttributes: [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA,
            kCVPixelBufferWidthKey as String: width,
            kCVPixelBufferHeightKey as String: height,
        ])
        guard writer.canAdd(input) else { throw FixtureError("The movie writer takes no video") }
        writer.add(input)
        guard writer.startWriting() else { throw FixtureError("The movie writer did not start: \(String(describing: writer.error))") }
        writer.startSession(atSourceTime: .zero)
        for frame in 0..<frames {
            let deadline = Date().addingTimeInterval(10)
            while !input.isReadyForMoreMediaData {
                guard Date() < deadline else { throw FixtureError("The movie writer stalled") }
                Thread.sleep(forTimeInterval: 0.01)
            }
            var made: CVPixelBuffer?
            guard let pool = adaptor.pixelBufferPool,
                  CVPixelBufferPoolCreatePixelBuffer(nil, pool, &made) == kCVReturnSuccess, let buffer = made else {
                throw FixtureError("No pixel buffer")
            }
            CVPixelBufferLockBaseAddress(buffer, [])
            if let context = CGContext(
                data: CVPixelBufferGetBaseAddress(buffer), width: width, height: height, bitsPerComponent: 8,
                bytesPerRow: CVPixelBufferGetBytesPerRow(buffer), space: CGColorSpaceCreateDeviceRGB(),
                bitmapInfo: CGImageAlphaInfo.noneSkipFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue
            ) {
                paint(context, width: width, height: height, seed: frame)
            }
            CVPixelBufferUnlockBaseAddress(buffer, [])
            guard adaptor.append(buffer, withPresentationTime: CMTime(value: CMTimeValue(frame), timescale: framesPerSecond)) else {
                throw FixtureError("A frame was refused: \(String(describing: writer.error))")
            }
        }
        input.markAsFinished()
        writer.endSession(atSourceTime: CMTime(value: CMTimeValue(frames), timescale: framesPerSecond))
        let finished = DispatchSemaphore(value: 0)
        writer.finishWriting { finished.signal() }
        guard finished.wait(timeout: .now() + 30) == .success, writer.status == .completed else {
            throw FixtureError("The movie was not finished: \(String(describing: writer.error))")
        }
    }
}

// MARK: - Helpers

private struct FixtureError: Error, CustomStringConvertible {
    let description: String

    init(_ description: String) {
        self.description = description
    }
}

private func hex<Bytes: ContiguousBytes>(_ bytes: Bytes) -> String {
    bytes.withUnsafeBytes { buffer in buffer.map { String(format: "%02x", $0) }.joined() }
}

private func unhex(_ text: String) throws -> Data {
    guard text.count % 2 == 0 else { throw FixtureError("Odd number of hex digits: \(text)") }
    var data = Data(capacity: text.count / 2)
    var index = text.startIndex
    while index < text.endIndex {
        let next = text.index(index, offsetBy: 2)
        guard let byte = UInt8(text[index..<next], radix: 16) else { throw FixtureError("Not hex: \(text)") }
        data.append(byte)
        index = next
    }
    return data
}

private func sha256Hex(_ data: Data) -> String {
    hex(SHA256.hash(data: data))
}

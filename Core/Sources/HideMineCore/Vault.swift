import CryptoKit
import Foundation

public enum VaultError: Error, Equatable {
    case incompleteCombination
    case combinationInUse
    case entryNotFound
    case notAFile
    case invalidName
    case invalidDestination
    case cloudUnavailable
    case verificationFailed
    case corruptedIndex
    /// The index was written by a later version of the app. Nothing is changed.
    case newerVersion
    /// What is stored is no longer this vault: another device deleted or emptied it, moved it to
    /// its own storage, or gave it another combination. Nothing is changed. Also thrown when the
    /// vault has to be opened again before something can be done to all of it: an index its
    /// combination opens turned out to lead to another vault, or the vault was reached through
    /// such an index and does not know every place its own combination opens.
    case changedElsewhere
    /// iCloud has not arrived on this device yet, so whether a combination is free cannot be told.
    case cloudNotReady
    /// Data that should have been removed is still in storage and still readable.
    case deletionFailed
    /// The keys are gone, so nothing can be read any more, but some encrypted data is still in storage.
    case deletionIncomplete
    /// The old combination could not be retired, so the change was taken back: the vault opens
    /// with the old combination only, as before.
    case combinationNotChanged
    /// As above, but storage would not let go of the index written for the new combination
    /// either: until it does, both combinations open the vault. Also thrown before a change is
    /// begun, while an index that an earlier one left under another combination is still there.
    case bothCombinationsOpen
    /// Everything stored was erased, but the installation secret is still in the Keychain.
    case secretNotRemoved
}

/// Where vault data lives and the secret that binds it to this installation.
public struct VaultEnvironment {
    public let local: BlobStore
    public var cloud: BlobStore?
    /// Installation secrets, oldest first. Normally exactly one; see `InstallSecretStore`.
    public let installSecrets: [Data]
    public var kdf: KDFParameters
    /// Tells this device's store apart from other devices' when a note in a vault kept in iCloud
    /// refers to "the device". Random, kept on the device, never synchronised.
    public let deviceID: String
    /// True while there is an iCloud store that has not arrived on this device. What it holds is
    /// unknown until then.
    public var awaitsCloud: Bool

    public init(
        local: BlobStore, cloud: BlobStore?, installSecrets: [Data], kdf: KDFParameters = .v1,
        deviceID: String = "", awaitsCloud: Bool = false
    ) {
        precondition(!installSecrets.isEmpty, "At least one installation secret is required")
        self.local = local
        self.cloud = cloud
        self.installSecrets = installSecrets
        self.kdf = kdf
        self.deviceID = deviceID
        self.awaitsCloud = awaitsCloud
    }

    func store(for location: StorageLocation) throws -> BlobStore {
        switch location {
        case .local: return local
        case .cloud:
            guard let cloud else { throw VaultError.cloudUnavailable }
            return cloud
        }
    }

    /// Permanently removes every blob of every vault, on this device and in iCloud. Every store is
    /// always attempted; throws if anything is still there afterwards.
    ///
    /// `pending` is an iCloud store that is known but not in use yet because its folder has not
    /// arrived on this device. It is emptied if it can be reached now; if it cannot, what it holds
    /// is unknown and counts as still there.
    public func destroyAllData(alsoIn pending: BlobStore? = nil) throws {
        let localGone = local.removeAll()
        let cloudGone = cloud?.removeAll() ?? true
        let pendingGone = pending.map { $0.prepareForUse() && $0.removeAll() } ?? true
        guard localGone, cloudGone, pendingGone else { throw VaultError.deletionIncomplete }
    }
}

/// Optional details recorded when a file is added.
public struct ImportMetadata {
    public var createdAt: Date?
    public var thumbnail: Data?
    public var pixelWidth: Int?
    public var pixelHeight: Int?
    public var duration: Double?
    /// The drop-box item (`SealedInbox`) this is added from, if any. Noted in the same write of
    /// the index as the file, so that the item is never added again (`Vault.hasAdded`).
    public var inboxItem: String?

    public init(
        createdAt: Date? = nil, thumbnail: Data? = nil,
        pixelWidth: Int? = nil, pixelHeight: Int? = nil, duration: Double? = nil, inboxItem: String? = nil
    ) {
        self.createdAt = createdAt
        self.thumbnail = thumbnail
        self.pixelWidth = pixelWidth
        self.pixelHeight = pixelHeight
        self.duration = duration
        self.inboxItem = inboxItem
    }
}

/// An unlocked vault. Holds the keys in memory for as long as it is referenced.
///
/// Safe to use from any thread. Heavy work (encryption, file IO) runs on the caller's thread,
/// so call mutating methods off the main thread.
public final class Vault {
    /// The stores this vault can live in. iCloud may join after the vault was opened; see `attachCloud`.
    public var environment: VaultEnvironment { withLock { _environment } }

    private let lock = NSRecursiveLock()
    /// Held for the whole of an operation that decides, or depends on, which store and which keys
    /// the vault has: re-keying, moving, joining iCloud, deleting. Taken before `lock`, never
    /// while holding it.
    private let operations = NSRecursiveLock()
    private var _environment: VaultEnvironment
    private var keys: VaultKeys
    private var index: VaultIndex
    private var installSecret: Data
    private var _location: StorageLocation
    private var _isPersisted: Bool
    /// The hash of the index as it was last read from or written to storage here. Anything else
    /// found there was stored since, by another device or by another handle of this vault, and
    /// the index is written only over what hashes to this. For a vault with nothing stored yet:
    /// the hash of a placeholder seen where its index is to go, which may be written over.
    private var lastStored: Data?
    /// What a combination opens under one installation secret.
    private typealias Candidate = (secret: Data, keys: VaultKeys)
    /// What this vault's combination opens under each installation secret. A copy of the vault
    /// can turn up under any of them when iCloud arrives. The vault's own keys are among them.
    private var candidates: [Candidate]

    private init(
        environment: VaultEnvironment, keys: VaultKeys, index: VaultIndex,
        installSecret: Data, location: StorageLocation, isPersisted: Bool, candidates: [Candidate]
    ) {
        self._environment = environment
        self.keys = keys
        self.index = index
        self.installSecret = installSecret
        self._location = location
        self._isPersisted = isPersisted
        self.candidates = candidates
    }

    /// Encodes and decodes a small index once and throws it away.
    ///
    /// The first time a process encodes or decodes an index, the Swift runtime builds the type
    /// information for it, which takes many times longer than any later use. Called once in the
    /// background at launch, this keeps that cost away from the first save, which can happen on
    /// the main thread, and from the first unlock.
    public static func warmUp() {
        var index = VaultIndex(kind: .regular)
        let now = Date()
        let entry = VaultEntry(
            id: BlobID.random(), parentID: nil, name: "x", isFolder: false, size: 0,
            createdAt: now, modifiedAt: now, addedAt: now
        )
        index.entries[entry.id] = entry
        if let data = try? index.encoded() { _ = try? VaultIndex.decode(data) }
    }

    // MARK: Opening

    /// Opens the vault that belongs to `combination`.
    ///
    /// Every valid combination opens a vault. If nothing is stored under the combination yet, an empty
    /// vault is returned that only touches the disk once something is added to it.
    public static func open(
        combination: Combination, environment: VaultEnvironment, newVaultLocation: StorageLocation = .local
    ) throws -> Vault {
        guard combination.isComplete else { throw VaultError.incompleteCombination }
        let candidates = try Vault.candidates(for: combination, in: environment)
        if let found = try find(candidates, in: environment) {
            let vault = Vault(
                environment: environment, keys: found.keys, index: found.index,
                installSecret: found.secret, location: found.location, isPersisted: true, candidates: found.candidates
            )
            vault.withLock {
                vault.lastStored = found.stamp
                vault.finish(found)
            }
            vault.foldConflicts()
            return vault
        }

        let location: StorageLocation = (newVaultLocation == .cloud && environment.cloud != nil) ? .cloud : .local
        return Vault(
            environment: environment, keys: candidates[0].keys, index: VaultIndex(kind: .regular),
            installSecret: candidates[0].secret, location: location, isPersisted: false, candidates: candidates
        )
    }

    private static func candidates(for combination: Combination, in environment: VaultEnvironment) throws -> [Candidate] {
        try environment.installSecrets.map { secret in
            let master = try KeyDerivation.masterKey(combination: combination, installSecret: secret, parameters: environment.kdf)
            return (secret, VaultKeys(master: master))
        }
    }

    /// What is stored under a combination, as one vault.
    private struct Found {
        var secret: Data
        var keys: VaultKeys
        var index: VaultIndex
        /// The hash of the stored bytes that `index` was read from, or was stored as. The vault is
        /// written only over those: anything else there by then was stored since the lookup.
        var stamp: Data
        var location: StorageLocation
        /// A mark was dropped from the index, which has yet to be stored without it.
        var staleMark: Bool
        /// What the vault's own combination opens; see `Vault.candidates`.
        var candidates: [Candidate] = []
    }

    /// Looks in every store under every installation secret, and folds what is found into one
    /// vault: into the copy in iCloud if there is one (the one under the oldest secret), since
    /// that is the one other devices see.
    ///
    /// There can be a copy under more than one secret when devices made their secrets before
    /// iCloud Keychain had carried them across, or when a vault kept in iCloud was opened without
    /// it and something was added to what then looked like a new vault.
    ///
    /// Every index this is going to read is read once before any of them is folded into another
    /// (see `requireUsable`).
    private static func find(_ candidates: [Candidate], in environment: VaultEnvironment) throws -> Found? {
        try requireUsable(candidates, in: environment)
        var copies = try candidates.compactMap { try lookUp($0, in: environment) }
        guard !copies.isEmpty else { return nil }
        var vault = copies.remove(at: copies.firstIndex { $0.location == .cloud } ?? 0)
        // A vault reached through an index that only led to it (left by a change that was to
        // give it this combination, and did not complete) is not this combination's. Once that
        // index is gone the combination is free, and whatever is made under it then is no part
        // of the vault: the vault answers to its own keys only.
        let isOwn = candidates.contains { $0.keys.locator == vault.keys.locator }
        vault.candidates = isOwn ? candidates : [(vault.secret, vault.keys)]
        let store = try environment.store(for: vault.location)
        for copy in copies {
            var versions: [Version] = []
            if copy.location == .cloud {
                // Versions of it that other devices stored go when its index does. While one of
                // them cannot be read, the copy is left for another opening.
                versions = conflicts(of: copy.keys, in: store)
                guard versions.count == store.conflicts(of: copy.keys.locator).count else { continue }
            }
            (vault.index, vault.stamp) = try merge(
                from: environment.store(for: copy.location), under: copy.keys, into: store, under: vault.keys,
                by: environment.deviceID, versions: versions
            )
            // They are in the vault now, and need not keep their index from going.
            versions.forEach { $0.version.settle() }
        }
        return vault
    }

    /// A lookup reads the indexes a combination opens one after another, and has folded the ones
    /// before into each other, which carries files from the device into iCloud, by the time it
    /// comes to one it cannot use: damaged, written by a later version of the app, or not to be
    /// read now. So all of them are read here first, and such an index stops the lookup with
    /// everything where it was. Whoever looks a combination up gets this: an opening, a vault
    /// that iCloud arrives for, the first thing stored in a new one, and a change of combination,
    /// which makes one vault of everything the old one opens.
    ///
    /// With no more than one index under the combination there is nothing to fold, and the
    /// lookup reads that one itself.
    private static func requireUsable(_ candidates: [Candidate], in environment: VaultEnvironment) throws {
        let stores = [environment.local, environment.cloud].compactMap { $0 }
        var seen = Set<String>()
        let all = candidates.map(\.keys).filter { seen.insert($0.locator).inserted }
        guard all.reduce(0, { count, keys in count + stores.filter { $0.exists(keys.locator) }.count }) > 1 else { return }
        for keys in all {
            environment.cloud?.fetchLatest(keys.locator)
            var isMarked = false
            for store in stores where store.exists(keys.locator) {
                if try decode(try store.read(keys.locator), keys: keys).supersedes != nil { isMarked = true }
            }
            // An index left by a change of combination that did not complete leads to the one
            // it was made from, which is then read in its place.
            guard isMarked, let original = try unfinishedChange(behind: keys, in: environment), seen.insert(original.locator).inserted else { continue }
            environment.cloud?.fetchLatest(original.locator)
            for store in stores where store.exists(original.locator) { _ = try decode(try store.read(original.locator), keys: original) }
        }
    }

    /// What a combination opens under one installation secret.
    private static func lookUp(_ candidate: Candidate, in environment: VaultEnvironment) throws -> Found? {
        var keys = candidate.keys
        var staleMark = false
        environment.cloud?.fetchLatest(keys.locator)
        // A placeholder left where an index could not be removed stands for no vault. It is
        // dropped if storage allows now, and written over when the combination is used again.
        var onDevice = try liveIndex(keys: keys, in: environment.local)
        var inCloud = try environment.cloud.flatMap { try liveIndex(keys: keys, in: $0) }
        // An index made on the device under this combination while the marked copy in iCloud
        // could not be seen. It is no reason to overlook the mark, and it is folded into the
        // original below.
        var stranded = false
        if onDevice?.index.supersedes != nil || inCloud?.index.supersedes != nil {
            if let original = try unfinishedChange(behind: keys, in: environment) {
                // This combination was to replace another, and the change did not complete:
                // both indexes exist and list the same files. Opened as a vault of its own,
                // this copy would delete data the other still lists. It opens the other.
                if let device = onDevice, device.index.supersedes == nil { stranded = true }
                keys = original
                environment.cloud?.fetchLatest(keys.locator)
                onDevice = try liveIndex(keys: keys, in: environment.local)
                inCloud = try environment.cloud.flatMap { try liveIndex(keys: keys, in: $0) }
            } else {
                // The change did complete. The mark goes once the key that was kept for it
                // has been destroyed; while that cannot be done it stays, so that the next
                // opening tries again. Each index has a mark of its own: they can be about
                // two changes, with the key blobs in different stores.
                if let mark = onDevice?.index.supersedes, settleLink(for: keys, mark: mark, in: environment) == .done {
                    onDevice?.index.supersedes = nil
                    staleMark = true
                }
                if let mark = inCloud?.index.supersedes, settleLink(for: keys, mark: mark, in: environment) == .done {
                    inCloud?.index.supersedes = nil
                    staleMark = true
                }
            }
        }
        var found: Found
        switch (onDevice, inCloud) {
        case (nil, nil): return nil
        case (let stored?, nil):
            found = Found(secret: candidate.secret, keys: keys, index: stored.index, stamp: stored.stamp, location: .local, staleMark: staleMark)
        case (nil, let stored?):
            found = Found(secret: candidate.secret, keys: keys, index: stored.index, stamp: stored.stamp, location: .cloud, staleMark: staleMark)
        case (_?, let cloud?):
            var merged = try merge(from: environment.local, under: keys, into: environment.cloud!, under: keys, by: environment.deviceID)
            // The merge works from what is stored, where a mark that was dropped just now still is.
            if cloud.index.supersedes == nil { merged.index.supersedes = nil }
            found = Found(secret: candidate.secret, keys: keys, index: merged.index, stamp: merged.stamp, location: .cloud, staleMark: staleMark)
        }
        if stranded, found.location == .cloud, let cloud = environment.cloud {
            let dropped = found.index.supersedes == nil
            (found.index, found.stamp) = try merge(
                from: environment.local, under: candidate.keys, into: cloud, under: keys, by: environment.deviceID
            )
            if dropped { found.index.supersedes = nil }
        }
        return found
    }

    /// Finishes what is left to do for a vault that was just found. Call with the lock held.
    private func finish(_ found: Found) {
        retireLeftovers()
        if found.staleMark { try? persist() }
    }

    private static func storedIndex(keys: VaultKeys, in store: BlobStore) throws -> VaultIndex? {
        guard store.exists(keys.locator) else { return nil }
        do {
            return try decode(try store.read(keys.locator), keys: keys)
        } catch let error as StoreError {
            throw error
        }
    }

    private static func decode(_ sealed: Data, keys: VaultKeys) throws -> VaultIndex {
        do {
            return try VaultIndex.decode(try BlobCipher.decrypt(sealed, key: keys.indexKey))
        } catch VaultError.newerVersion {
            throw VaultError.newerVersion
        } catch {
            throw VaultError.corruptedIndex
        }
    }

    /// What a stored index holds, or nil when it is damaged past telling. One written by a later
    /// version of the app is not damaged, and throws.
    private static func inspect(_ sealed: Data, keys: VaultKeys) throws -> VaultIndex? {
        do {
            return try decode(sealed, keys: keys)
        } catch VaultError.newerVersion {
            throw VaultError.newerVersion
        } catch {
            return nil
        }
    }

    private static func hash(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    /// An index as it is stored: what it holds, and the hash of its stored bytes.
    private typealias Stored = (index: VaultIndex, stamp: Data)

    /// The index stored under `keys`, unless it is only a placeholder, which is then removed. One
    /// that has another device's version next to it, still to be folded in, is not only that.
    ///
    /// A placeholder is removed only while it is still the one that was read: a vault can be made
    /// over it at any moment, by another handle or another device. What is there then is looked
    /// at again.
    private static func liveIndex(keys: VaultKeys, in store: BlobStore) throws -> Stored? {
        for _ in 0..<5 {
            guard store.exists(keys.locator) else { return nil }
            let sealed = try store.read(keys.locator)
            let index = try decode(sealed, keys: keys)
            let stamp = hash(sealed)
            guard index.isBlank, store.conflicts(of: keys.locator).isEmpty else { return (index, stamp) }
            if store.remove(keys.locator, expecting: stamp) || store.isAbsent(keys.locator) { return nil }
            // Still the placeholder, which storage will not let go of: it stands for no vault.
            if (try? store.read(keys.locator)).map(hash) == stamp { return nil }
        }
        throw VaultError.changedElsewhere
    }

    /// For an index marked as written for a new combination: the keys of the index it was made
    /// from, if that one is still there and still notes this very index (by the hash of its
    /// bytes) as unfinished business. Anything else under the old combination, such as a vault
    /// made there later, is not it.
    private static func unfinishedChange(behind keys: VaultKeys, in environment: VaultEnvironment) throws -> VaultKeys? {
        let stores = [environment.local, environment.cloud].compactMap { $0 }
        for store in stores {
            guard let copy = try storedIndex(keys: keys, in: store), let earlier = copy.supersedes else { continue }
            // Nothing left where the earlier index was: the change completed, there is nothing
            // to lead to and nothing of it to protect.
            guard stores.contains(where: { !$0.isAbsent(earlier.locator) }) else { continue }
            // The key to the earlier index is kept in a blob of its own while the change is
            // unfinished. No blob, or one that says it was retired, means the change is done.
            // Anything else that does not read as the key leaves the question open, and the
            // opening fails rather than guess.
            let originalKey: Data
            switch try linkState(link(for: keys), in: store) {
            case .absent, .retired:
                continue
            case .key(let key):
                originalKey = key
            case .damaged:
                throw VaultError.corruptedIndex
            }
            let stamp = hash(try store.read(keys.locator))
            let original = VaultKeys(locator: earlier.locator, indexKey: SymmetricKey(data: originalKey))
            // An earlier index that is there but cannot be read leaves the question open, and the
            // error is passed on: opening this copy on a guess would let two indexes of the same
            // files be written to side by side.
            for candidate in stores where !candidate.isAbsent(original.locator) {
                guard let index = try storedIndex(keys: original, in: candidate) else { continue }
                if (index.unretired ?? []).contains(where: { $0.stray?.locator == keys.locator && $0.stray?.stamp == stamp }) { return original }
            }
        }
        return nil
    }

    /// Where the key to the earlier index is kept while a change of combination is unfinished,
    /// and the key that blob is sealed with. Both follow from the new combination's index key, so
    /// whoever enters the new combination finds it, and nothing has to be written into an index.
    typealias Link = (locator: String, key: SymmetricKey)

    static func link(for keys: VaultKeys) -> Link {
        func derive(_ purpose: String, _ count: Int) -> SymmetricKey {
            HKDF<SHA256>.deriveKey(
                inputKeyMaterial: keys.indexKey, info: Data((KeyDerivation.version + purpose).utf8), outputByteCount: count
            )
        }
        let locator = derive("/change-link", BlobID.byteCount).withUnsafeBytes { BlobID.string(from: Data($0)) }
        return (locator, derive("/change-link-key", 32))
    }

    /// What a key blob, once retired but not removable, holds instead of the key. It is sealed
    /// with the blob's own key, so that a retired blob can be told from a damaged one.
    private static let retiredLink = Data((KeyDerivation.version + "/change-link/retired").utf8)

    private enum LinkState {
        case absent, retired
        case key(Data)
        /// Reads, but is not something this app wrote there.
        case damaged
    }

    /// What a key blob holds. Throws when it is there but cannot be read.
    private static func linkState(_ link: Link, in store: BlobStore) throws -> LinkState {
        if store.isAbsent(link.locator) { return .absent }
        let sealed = try store.read(link.locator)
        guard let plain = try? BlobCipher.decrypt(sealed, key: link.key) else { return .damaged }
        if plain == retiredLink { return .retired }
        return plain.count == 32 ? .key(plain) : .damaged
    }

    /// Where cleaning up a key blob stands.
    private enum LinkCleanup {
        /// Nothing of it left to do.
        case done
        /// The blob may still hold the key: it holds this vault's key and could not be
        /// destroyed, or it is there and could not be read. That key opens whatever is later made
        /// under the combination it was derived from, so the vault is not gone while it stays.
        case held
        /// Cannot be settled from here: the blob is in another device's own store or in a store
        /// that is away, or it holds nothing anyone could read. Tried again later.
        case later
    }

    /// Makes the blob holding the key to the earlier index useless: removed, or, where it cannot
    /// be removed, overwritten with the retired marker.
    @discardableResult
    private static func destroyLink(_ link: Link, in store: BlobStore) -> Bool {
        if store.remove(link.locator) { return true }
        guard let marker = try? BlobCipher.encrypt(retiredLink, key: link.key) else { return false }
        return (try? store.write(marker, id: link.locator)) != nil
    }

    /// Destroys the key blob a mark refers to, in the store it was written to. Anything but
    /// `.done` keeps the mark, so that the attempt is repeated.
    private static func settleLink(for keys: VaultKeys, mark: VaultIndex.Earlier, in environment: VaultEnvironment) -> LinkCleanup {
        // A blob on a device is settled by that device only; on any other this would look into a
        // different store, find nothing there, and drop the mark too early.
        if mark.linkAt == .local, mark.linkDevice != environment.deviceID { return .later }
        guard let store = try? environment.store(for: mark.linkAt) else { return .later }
        return destroyLink(link(for: keys), in: store) ? .done : .held
    }

    /// Whether `keys` open a vault in `store`. An index that cannot be read counts as one.
    private static func isTaken(_ keys: VaultKeys, in store: BlobStore) -> Bool {
        guard !store.isAbsent(keys.locator) else { return false }
        guard let index = try? storedIndex(keys: keys, in: store) else { return true }
        return !index.isBlank || !store.conflicts(of: keys.locator).isEmpty
    }

    /// One combination, one vault. A second index for the same keys appears on the device when a
    /// vault kept in iCloud is opened while iCloud is unreachable and something is added to what
    /// then looks like an empty vault. Left alone, the device copy would hide the iCloud one, so the
    /// two are folded into the iCloud vault: nothing from either is dropped. The same is done with
    /// a copy made under another installation secret, which has keys of its own (`deviceKeys`) and
    /// can be in either store.
    ///
    /// The device keeps everything until the merged index is safely in iCloud: blobs are copied
    /// over, the merged index is written, and only then are the device's index and blobs removed.
    /// If it fails part-way, both vaults are as they were and it can simply be tried again.
    ///
    /// Nothing is copied to iCloud without a record of it. The blobs about to be copied are
    /// noted in the iCloud index first (see `VaultIndex.incoming`), and the write that stores
    /// the merged index, which lists them, takes the note away again. A blob that is still
    /// noted afterwards was copied for an index that did not get stored. It goes as soon as it
    /// can be told that no version of the index lists it (see `settleIncoming`), whatever became
    /// of this merge, and with the vault at the latest.
    ///
    /// If the device's index can be neither removed nor emptied afterwards, it stays as a working
    /// copy. The iCloud index remembers which device index it took in, so finding the same one
    /// again later only finishes the cleaning up: what was changed or deleted in iCloud since is
    /// not brought back. A device copy that was itself changed in the meantime is folded in again,
    /// and where both hold different contents for the same file, both versions are kept.
    ///
    /// `versions` are versions of the device's index that other devices stored at the same time.
    /// They are folded into it first, and count towards what was taken in: a version that turns
    /// up later makes the same index something new to fold in.
    ///
    /// Both indexes are read from storage here, whatever the caller has seen of them, and the
    /// result is what the vault is afterwards, with the hash of its stored bytes.
    ///
    /// One merge runs at a time in this process, and none while a move, a change of combination
    /// or a deletion is at the step that settles which index lists what (see `inTurn`).
    private static func merge(
        from deviceStore: BlobStore, under own: VaultKeys, into cloudStore: BlobStore, under keys: VaultKeys,
        by deviceID: String, versions: [Version] = []
    ) throws -> Stored {
        try inTurn {
            // Blobs this merge has copied to iCloud.
            var copied = Set<String>()
            do {
                var merged = try merge(
                    from: deviceStore, under: own, into: cloudStore, under: keys, by: deviceID, versions: versions, copied: &copied
                )
                // What was copied for an index that was then not stored, because either index had
                // been stored again by then, and that the one stored in the end does not list, is
                // no part of the vault.
                if let settled = settleIncoming(notedBy: deviceID, under: keys, in: cloudStore) { merged = settled }
                return merged
            } catch {
                if cloudStore.isAbsent(keys.locator) {
                    // No index, no vault, and no note: what was copied for it is nobody's.
                    copied.forEach { cloudStore.remove($0) }
                } else {
                    settleIncoming(notedBy: deviceID, under: keys, in: cloudStore)
                }
                throw error
            }
        }
    }

    private static func merge(
        from deviceStore: BlobStore, under own: VaultKeys, into cloudStore: BlobStore, under keys: VaultKeys,
        by deviceID: String, versions: [Version], copied: inout Set<String>
    ) throws -> Stored {
        // Both indexes are read here, and neither is written or taken away unless it is still
        // what was read: something else that has the vault open may store either of them at
        // any moment. When that happened, the merge is made again, of what is there then.
        for _ in 0..<5 {
            guard !cloudStore.isAbsent(keys.locator) else { throw VaultError.changedElsewhere }
            let sealedCloud = try cloudStore.read(keys.locator)
            let cloud = try decode(sealedCloud, keys: keys)
            guard !deviceStore.isAbsent(own.locator) else { return (cloud, hash(sealedCloud)) }
            let sealedDevice = try deviceStore.read(own.locator)
            let base = hash(sealedDevice)
            var device = try decode(sealedDevice, keys: own)
            for version in versions { device = fold(version.index, storedUnder: own, into: device) }
            // The index alone, and the index with the versions next to it.
            let stamp = versions.isEmpty
                ? base : hash(([base] + versions.map(\.stamp).sorted { $0.lexicographicallyPrecedes($1) }).reduce(Data(), +))

            var merged: Stored = (cloud, hash(sealedCloud))
            if cloud.folded?.contains(stamp) != true {
                if deviceStore === cloudStore {
                    // One store holds the blobs of both, so the two are lists of the same
                    // blobs, like versions of one index: contents either of them destroyed
                    // are gone for both, and a blob is taken in once.
                    merged.index = fold(device, storedUnder: own, into: cloud)
                } else {
                    takeDetails(of: device, storedUnder: own, into: &merged.index)
                    // One blob belongs to one entry: deleting either of two that shared it
                    // would break the other. A device entry whose blob iCloud already lists
                    // was folded in before.
                    var listed = Set(merged.index.entries.values.compactMap(\.blobID))
                    // Contents the vault has destroyed since it last took this index in stay
                    // destroyed.
                    let removed = Set(merged.index.removed ?? [])
                    // What the device holds of them and iCloud does not.
                    var wanted: [String] = []
                    // Folders first, so that a file's folder is known to exist by the time the
                    // file arrives.
                    for entry in device.entries.values.sorted(by: { $0.isFolder && !$1.isFolder }) {
                        var entry = entry
                        if let blob = entry.blobID, removed.contains(blob) { continue }
                        if let blob = entry.blobID, !listed.insert(blob).inserted { continue }
                        if let existing = merged.index.entries[entry.id] {
                            // The same item is in both. With the same contents there is nothing
                            // to add; with different ones the device's version is kept next to
                            // iCloud's.
                            guard !entry.isFolder else { continue }
                            entry.id = BlobID.random()
                            if entry.thumbBlobID == existing.thumbBlobID {
                                entry.thumbBlobID = nil
                                entry.thumbKey = nil
                            }
                        }
                        if let parent = entry.parentID, merged.index.entries[parent] == nil, device.entries[parent] == nil { entry.parentID = nil }
                        entry.name = uniqueName(entry.name, in: entry.parentID, excluding: entry.id, among: merged.index.entries)
                        // A blob iCloud already holds under this name is the same blob.
                        wanted += entry.blobIDs.filter { deviceStore.exists($0) && !cloudStore.exists($0) }
                        merged.index.entries[entry.id] = entry
                    }
                    merged.index.forgetRemovedIfListed()
                    // They are noted in the index as it is before the first of them is copied, so
                    // that whatever becomes of this merge, what it brought here is on record.
                    let noted = Set((cloud.incoming ?? []).filter { $0.device == deviceID }.map(\.blob))
                    let fresh = unique(wanted).filter { !noted.contains($0) }
                    if !fresh.isEmpty {
                        var ahead = cloud
                        ahead.incoming = (cloud.incoming ?? []) + fresh.map { VaultIndex.Incoming(blob: $0, device: deviceID) }
                        let sealed = try BlobCipher.encrypt(try ahead.encoded(), key: keys.indexKey)
                        guard try cloudStore.replace(sealed, id: keys.locator, expecting: merged.stamp) else { continue }
                        merged.stamp = hash(sealed)
                        merged.index.incoming = ahead.incoming
                    }
                    for blob in unique(wanted) {
                        copied.insert(blob)
                        try cloudStore.copy(blob, from: deviceStore)
                    }
                }
                // The index that lists a blob needs no note of it: the two change in one write.
                let stored = Set(merged.index.entries.values.flatMap(\.blobIDs))
                merged.index.incoming?.removeAll { stored.contains($0.blob) }
                if merged.index.incoming?.isEmpty == true { merged.index.incoming = nil }
                merged.index.folded = Array(unique((merged.index.folded ?? []) + unique([base, stamp])).suffix(VaultIndex.foldedLimit))
                let sealed = try BlobCipher.encrypt(try merged.index.encoded(), key: keys.indexKey)
                // Nothing is stored for a device index that is no longer the one that was read:
                // what it listed may have gone elsewhere since, or been deleted.
                guard (try? deviceStore.read(own.locator)).map(hash) == base else { continue }
                guard try cloudStore.replace(sealed, id: keys.locator, expecting: merged.stamp) else { continue }
                merged.stamp = hash(sealed)
            }
            guard deviceStore !== cloudStore else {
                // Within one store the blobs are the vault's own by now. Only the index goes.
                if retire(own, in: deviceStore, ifStill: base) == .changed { continue }
                return merged
            }
            // An index that an unfinished change of combination left on the device lists the same
            // blobs. It goes before they do; while it will not, the device's copy stays whole.
            guard retireStrays(notedIn: device, from: deviceStore) else { return merged }
            // What a transfer on this device stored there, noted by the device's index but not
            // listed, would be on record nowhere once that index is gone. It goes first; while
            // some of it is still being stored, or will not go, the device's copy stays whole and
            // keeps the note.
            switch removeUnlisted(notedBy: deviceID, in: device, storedAs: base, under: own, from: deviceStore) {
            case .changed:
                // A transfer may have listed what it stored by now: made again, of what is there.
                continue
            case .kept:
                return merged
            case .done:
                break
            }
            switch retire(own, in: deviceStore, ifStill: base) {
            case .changed:
                continue
            case .gone:
                // The device's blobs go only once its index no longer lists them, and one that
                // the vault lists only once iCloud holds it.
                let listed = Set(merged.index.entries.values.flatMap(\.blobIDs))
                for blob in device.entries.values.flatMap(\.blobIDs) {
                    if listed.contains(blob), deviceStore.exists(blob), !cloudStore.exists(blob) {
                        guard (try? cloudStore.copy(blob, from: deviceStore)) != nil else { continue }
                    }
                    deviceStore.remove(blob)
                }
            case .vanished:
                // Something else took it away, and answers for what it listed.
                break
            case .stuck:
                // It keeps its blobs, so that it goes on working offline.
                break
            }
            return merged
        }
        throw VaultError.changedElsewhere
    }

    /// Whatever takes blobs away because no index lists them, or stores an index and then takes
    /// away what it was made from, does that in turn with the others in this process: merges,
    /// and the step of a move, a change of combination or a deletion that settles which index
    /// lists what. Between looking at an index and removing what it does not list, none of the
    /// others stores one that does. Taken last, after a handle's lock and the gate of its index.
    private static func inTurn<T>(_ body: () throws -> T) rethrows -> T {
        turns.lock()
        defer { turns.unlock() }
        return try body()
    }

    private static let turns = NSRecursiveLock()

    /// Takes away what merges on this device brought into `store` for the vault under `keys`
    /// and that is no part of it (see `VaultIndex.incoming`): still noted, and listed neither by
    /// the index nor by a version of it that another device stored at the same time and that is
    /// still to be folded in. An index a merge stored can have become such a version since. The
    /// note of what went is taken out of the index, and so is the note of what is listed after
    /// all.
    ///
    /// The index that counts is the one stored at this moment, whoever stored it: a version
    /// can have been folded in since a merge last looked, by another handle of the vault or by
    /// another device, and what was copied is listed then. So it is read here, and nothing goes
    /// unless it is still what was read once the versions have been looked at too.
    ///
    /// While a version cannot be read, what it may list stays, and so does what storage will
    /// not let go of. Both stay noted, so this can be done again: whenever the vault is looked
    /// at, until nothing is noted. Returns the index as stored here, if a note was taken out.
    @discardableResult
    private static func settleIncoming(notedBy deviceID: String, under keys: VaultKeys, in store: BlobStore) -> Stored? {
        for _ in 0..<3 {
            guard !store.isAbsent(keys.locator), let sealed = try? store.read(keys.locator),
                  var index = try? decode(sealed, keys: keys) else { return nil }
            let own = (index.incoming ?? []).filter { $0.device == deviceID && !isStaging($0.blob) }
            guard !own.isEmpty else { return nil }
            let stamp = hash(sealed)
            let listed = Set(index.entries.values.flatMap(\.blobIDs))
            var settled = Set(own.filter { listed.contains($0.blob) })
            let adrift = own.filter { !listed.contains($0.blob) }
            if !adrift.isEmpty, let kept = blobsKept(by: index, under: keys, in: store) {
                guard (try? store.read(keys.locator)).map(hash) == stamp else { continue }
                for note in adrift where !kept.contains(note.blob) && store.remove(note.blob) { settled.insert(note) }
            }
            guard !settled.isEmpty else { return nil }
            index.incoming?.removeAll(where: settled.contains)
            if index.incoming?.isEmpty == true { index.incoming = nil }
            guard let resealed = try? BlobCipher.encrypt(index.encoded(), key: keys.indexKey) else { return nil }
            // If this cannot be stored the note outlives the blob, and is dropped the next time.
            if (try? store.replace(resealed, id: keys.locator, expecting: stamp)) == true { return (index, hash(resealed)) }
        }
        return nil
    }

    /// Every blob that is part of the vault whose index, stored under `keys` in `store`, holds
    /// `index`: what that lists, and what it will list once the versions that other devices
    /// stored next to it at the same time are folded in (see `fold`). What such a version added
    /// belongs to the vault before any index that counts says so.
    ///
    /// Nil while that cannot be told, because a version cannot be read now or is from a later
    /// version of the app: nothing is taken from under one of those.
    private static func blobsKept(by index: VaultIndex, under keys: VaultKeys, in store: BlobStore) -> Set<String>? {
        var kept = Set(index.entries.values.flatMap(\.blobIDs))
        var whole = index
        for version in store.conflicts(of: keys.locator) {
            guard let sealed = try? version.read() else { return nil }
            do {
                // One that is damaged past reading lists nothing that could be read again.
                guard let listed = try inspect(sealed, keys: keys) else { continue }
                whole = fold(listed, storedUnder: keys, into: whole)
            } catch {
                return nil
            }
            kept.formUnion(whole.entries.values.flatMap(\.blobIDs))
        }
        return kept
    }

    /// The same for the index that is stored under `keys` in `store` now, whatever it holds:
    /// nothing when there is none. Nil also while that index cannot be read.
    private static func blobsKept(under keys: VaultKeys, in store: BlobStore) -> Set<String>? {
        guard !store.isAbsent(keys.locator) else { return [] }
        guard let sealed = try? store.read(keys.locator) else { return nil }
        do {
            // Damaged past reading, it lists nothing itself; the versions next to it may.
            return blobsKept(by: try inspect(sealed, keys: keys) ?? VaultIndex(kind: .regular), under: keys, in: store)
        } catch {
            return nil
        }
    }

    /// Removes the indexes that an unfinished change of combination left in `store`, as noted in
    /// `index`, each only while it is still the one the note was written for. Returns false
    /// while one of them stays, or cannot be read to tell.
    private static func retireStrays(notedIn index: VaultIndex, from store: BlobStore) -> Bool {
        for stray in (index.unretired ?? []).compactMap(\.stray) where !store.isAbsent(stray.locator) {
            guard let sealed = try? store.read(stray.locator) else { return false }
            // Something else is under that combination by now, which is not this vault's.
            guard hash(sealed) == stray.stamp else { continue }
            let keys = VaultKeys(locator: stray.locator, indexKey: SymmetricKey(data: stray.indexKey))
            if retire(keys, in: store, ifStill: stray.stamp) == .stuck { return false }
        }
        return true
    }

    private enum Cleanup {
        /// Nothing noted is left that no index lists.
        case done
        /// Some of it is still being stored by a transfer in this process, a version of the
        /// index can't be read to tell, or storage will not let go of it.
        case kept
        /// The index has been stored again since it was read: what it noted may be listed now.
        case changed
    }

    /// Removes from `store` what this device noted as brought in for the index stored there under
    /// `keys`, which holds `index` as read when it was what `stamp` is the hash of (see
    /// `VaultIndex.incoming`), and that neither it nor a version of it lists.
    ///
    /// A transfer lets go of what it stored (`releaseStaging`) only once the index that lists it
    /// is written. So what is still being stored is looked at first, and the index after: a
    /// transfer that had let go by the first look had written the index before the second, and
    /// one that had not is left alone.
    private static func removeUnlisted(
        notedBy deviceID: String, in index: VaultIndex, storedAs stamp: Data, under keys: VaultKeys, from store: BlobStore
    ) -> Cleanup {
        let noted = (index.incoming ?? []).filter { $0.device == deviceID }.map(\.blob)
        guard !noted.isEmpty else { return .done }
        guard !noted.contains(where: isStaging) else { return .kept }
        guard (try? store.read(keys.locator)).map(hash) == stamp else { return .changed }
        guard let kept = blobsKept(by: index, under: keys, in: store) else { return .kept }
        var removedAll = true
        for blob in unique(noted) where !kept.contains(blob) && !store.remove(blob) { removedAll = false }
        return removedAll ? .done : .kept
    }

    private enum Retirement {
        /// Removed or emptied here.
        case gone
        /// It was not there any more: something else took it away.
        case vanished
        /// Storage would neither remove nor empty it.
        case stuck
        /// It has been stored again since it was read.
        case changed
    }

    /// As `retire`, for an index that something else may store again at any moment: it is removed
    /// or emptied only while it is still what `stamp` is the hash of.
    private static func retire(_ keys: VaultKeys, in store: BlobStore, ifStill stamp: Data) -> Retirement {
        func isChanged() -> Bool { !store.isAbsent(keys.locator) && (try? store.read(keys.locator)).map(hash) != stamp }
        if store.remove(keys.locator, expecting: stamp) { return .gone }
        if store.isAbsent(keys.locator) { return .vanished }
        if isChanged() { return .changed }
        if let blank = try? BlobCipher.encrypt(VaultIndex(kind: .regular).encoded(), key: keys.indexKey),
           (try? store.replace(blank, id: keys.locator, expecting: stamp)) == true { return .gone }
        if store.isAbsent(keys.locator) { return .vanished }
        return isChanged() ? .changed : .stuck
    }

    /// What two indexes that become one say about the vault itself, besides its contents.
    private static func takeDetails(of other: VaultIndex, storedUnder own: VaultKeys, into merged: inout VaultIndex) {
        // The kind is that of the index that counts, whatever the other one is: a hideout with
        // things in it does not become a pressure hideout because another index said so. Only an
        // index with nothing in it, which stands for no vault of its own, has no kind to keep.
        if merged.isVacant { merged.kind = other.kind }
        merged.pressureVaultConfigured = merged.pressureVaultConfigured || other.pressureVaultConfigured
        merged.name = merged.name ?? other.name
        // A copy that had a name of its own may have things kept for it under that name. One with
        // nothing in it has not: it is given another name every time it is stored.
        if !other.isVacant {
            merged.formerIdentities = Set(merged.formerIdentities + other.formerIdentities + [other.identity])
                .subtracting([merged.identity]).sorted()
        }
        merged.createdAt = min(merged.createdAt, other.createdAt)
        merged.removed = Array(unique((other.removed ?? []) + (merged.removed ?? [])).suffix(VaultIndex.removedLimit))
        merged.folded = Array(unique((other.folded ?? []) + (merged.folded ?? [])).suffix(VaultIndex.foldedLimit))
        let added = (other.addedFromInbox ?? [:]).merging(merged.addedFromInbox ?? [:]) { max($0, $1) }
        merged.addedFromInbox = added.isEmpty ? nil : added
        var notes = other.unretired ?? []
        if let mark = other.supersedes, mark != merged.supersedes {
            // That index is about to go, and its mark is the only record of a key blob still to be
            // destroyed. It is carried as a note, which leads to the blob whatever keys the merged
            // index is stored under, next to a mark that index may have itself.
            let link = link(for: own)
            notes.append(VaultIndex.Leftover(
                stray: nil, location: mark.linkAt, device: mark.linkDevice,
                linkLocator: link.locator, linkKey: link.key.rawData, linkHolds: mark.linkHolds
            ))
        }
        notes.removeAll { (merged.unretired ?? []).contains($0) }
        if !notes.isEmpty { merged.unretired = (merged.unretired ?? []) + notes }
    }

    private static func unique<T: Hashable>(_ items: [T]) -> [T] {
        var seen = Set<T>()
        return items.filter { seen.insert($0).inserted }
    }

    /// Folds a version of the index that another device stored at the same time into the one that
    /// counts. Both are lists of blobs in the same store, so nothing is copied.
    ///
    /// What either of them destroyed goes, what either of them added stays, and contents replaced
    /// on one side only are the replaced ones. Contents replaced on both sides are kept in both
    /// versions. Where an item is, and what it is called, is as in the index that counts.
    ///
    /// A version with nothing in it is folded in like any other: what it records as destroyed
    /// was destroyed.
    private static func fold(_ other: VaultIndex, storedUnder keys: VaultKeys, into index: VaultIndex) -> VaultIndex {
        var merged = index
        takeDetails(of: other, storedUnder: keys, into: &merged)
        // What was brought in for either is in the store both are in.
        let incoming = unique((merged.incoming ?? []) + (other.incoming ?? []))
        merged.incoming = incoming.isEmpty ? nil : incoming
        let removed = Set(merged.removed ?? [])
        func isStale(_ entry: VaultEntry) -> Bool { removed.contains(entry.blobID ?? entry.id) }

        // Contents the other side replaced go. The item itself stays where this index has it,
        // under the name it has here, and takes the new contents below.
        var places: [String: (parentID: String?, name: String)] = [:]
        for entry in merged.entries.values where !entry.isFolder && isStale(entry) {
            places[entry.id] = (entry.parentID, entry.name)
            merged.entries[entry.id] = nil
        }
        // One blob belongs to one entry: deleting either of two that shared it would break the
        // other. Several versions can hold the same edit, and it is taken in once.
        var listed = Set(merged.entries.values.flatMap(\.blobIDs))
        // Folders first, so that a file's folder is known to exist by the time the file arrives.
        for entry in other.entries.values.sorted(by: { $0.isFolder && !$1.isFolder }) where entry.isFolder || !isStale(entry) {
            var entry = entry
            if let blob = entry.blobID, !listed.insert(blob).inserted { continue }
            if let thumbnail = entry.thumbBlobID, !listed.insert(thumbnail).inserted {
                entry.thumbBlobID = nil
                entry.thumbKey = nil
            }
            if merged.entries[entry.id] != nil {
                // The same item with other contents here (a folder is the same folder).
                guard !entry.isFolder else { continue }
                entry.id = BlobID.random()
            } else if let place = places[entry.id] {
                entry.parentID = place.parentID
                entry.name = place.name
            }
            if let parent = entry.parentID, merged.entries[parent] == nil, other.entries[parent] == nil { entry.parentID = nil }
            entry.name = uniqueName(entry.name, in: entry.parentID, excluding: entry.id, among: merged.entries)
            merged.entries[entry.id] = entry
        }
        // A folder that was deleted goes, unless the other side put something into it.
        while true {
            let used = Set(merged.entries.values.compactMap(\.parentID))
            let emptied = merged.entries.values.filter { $0.isFolder && isStale($0) && !used.contains($0.id) }
            if emptied.isEmpty { break }
            emptied.forEach { merged.entries[$0.id] = nil }
        }
        merged.forgetRemovedIfListed()
        return merged
    }

    /// A version of an index that another device stored at the same time as the one that counts:
    /// what it holds, and the hash of its stored bytes.
    private typealias Version = (version: BlobStore.Conflict, index: VaultIndex, stamp: Data)

    /// The versions of an index that iCloud keeps because two devices stored it at the same time.
    /// One that cannot be read now, or is from a later version of the app, is left out, and stays
    /// where it is for another time. They may have to be downloaded: not with the lock held.
    private static func conflicts(of keys: VaultKeys, in store: BlobStore) -> [Version] {
        store.conflicts(of: keys.locator).compactMap { version in
            guard let sealed = try? version.read(), let index = try? decode(sealed, keys: keys) else { return nil }
            return (version, index, hash(sealed))
        }
    }

    /// Folds such versions into this vault. Returns false when that could not be stored; nothing
    /// has changed then.
    @discardableResult
    private func foldConflicts() -> Bool {
        let (store, keys) = withLock { (_location == .cloud ? _environment.cloud : nil, self.keys) }
        guard let store else {
            // On the device there are no versions to fold in, but there can be notes to settle.
            if let here = withLock({ try? _environment.store(for: _location) }) { settleIncoming(under: keys, in: here) }
            return true
        }
        let conflicts = Vault.conflicts(of: keys, in: store)
        guard !conflicts.isEmpty else {
            settleIncoming(under: keys, in: store)
            return true
        }
        // Stored in turn with whatever takes blobs away because no index lists them (see
        // `inTurn`): a merge that has looked at the index and its versions to tell what it may
        // remove is not overtaken by a version that is folded in and then gone.
        let folded = withIndex { Vault.inTurn { () -> Bool in
            guard _location == .cloud, self.keys.locator == keys.locator else { return false }
            // What is stored now is taken in first, and stays taken in should the rest fail: the
            // vault is then exactly what is stored, which is what the next change is made to.
            // That can be another vault's index, with this vault's own next to it as one of the
            // versions: two devices each made a vault under the combination at the same moment.
            do { try catchUp(among: conflicts.map(\.index)) } catch { return false }
            // A vault with nothing stored yet can have turned out to be another one just now.
            guard _location == .cloud, self.keys.locator == keys.locator else { return false }
            let before = index
            do {
                for conflict in conflicts { index = Vault.fold(conflict.index, storedUnder: keys, into: index) }
                try persist()
            } catch {
                index = before
                return false
            }
            conflicts.forEach { $0.version.settle() }
            // An index that stood for nothing but these versions can go now.
            if index.isBlank { try? persist() }
            return true
        } }
        if folded { settleIncoming(under: keys, in: store) }
        return folded
    }

    /// Takes away what a merge on this device brought into iCloud for this vault, or a transfer
    /// on this device stored for it in either place, and that could not be settled at the time:
    /// a version of the index could not be read to tell whether it lists it, storage would not
    /// let go of it, or the merge or the transfer did not get that far (see
    /// `Vault.settleIncoming`). `store` is the one the vault is in. Not to be called with the
    /// lock held.
    private func settleIncoming(under keys: VaultKeys, in store: BlobStore) {
        let isNoted = withLock {
            (try? _environment.store(for: _location)) === store && self.keys.locator == keys.locator
                && (index.incoming ?? []).contains { $0.device == _environment.deviceID && !Vault.isStaging($0.blob) }
        }
        guard isNoted else { return }
        withIndex { Vault.inTurn {
            guard (try? _environment.store(for: _location)) === store, self.keys.locator == keys.locator, _isPersisted else { return }
            // What it stored is taken in like anything else that was stored meanwhile.
            guard Vault.settleIncoming(notedBy: _environment.deviceID, under: keys, in: store) != nil else { return }
            try? catchUp()
            // An index that stood for nothing but what was noted can go now.
            if index.isBlank { try? persist() }
        } }
    }

    /// The same, for when the index is about to leave iCloud, and those versions would go with it.
    private func requireNoConflicts() throws {
        foldConflicts()
        let (store, locator) = withLock { (_location == .cloud ? _environment.cloud : nil, keys.locator) }
        guard store?.conflicts(of: locator).isEmpty ?? true else { throw StoreError.downloadTimedOut }
    }

    /// Tells an open vault that iCloud has become reachable. If the vault turns out to exist in
    /// iCloud its contents are taken from there (and merged with anything added in the meantime);
    /// returns true when what the vault shows has changed.
    @discardableResult
    /// For a vault opened without iCloud (`awaitsCloud`): waits up to `timeout` for iCloud to bring
    /// down its copies of the index, without holding the vault. True once there is nothing left
    /// to wait for, so that `attachCloud` will not wait; false when one has not come down, or
    /// the vault is joined already.
    public func awaitCloudCopy(in store: BlobStore, timeout: TimeInterval) -> Bool {
        let wanted = withLock { _environment.cloud == nil && _location == .local ? candidates : nil }
        guard let wanted else { return false }
        for candidate in wanted where store.exists(candidate.keys.locator) {
            guard (try? store.ensureAvailable(candidate.keys.locator, timeout: timeout)) != nil else { return false }
        }
        return true
    }

    public func attachCloud(_ store: BlobStore, newVaultLocation: StorageLocation = .local) throws -> Bool {
        // Reading iCloud's copy of the index can wait a long time for a download. That is done
        // before the vault is held, so that whatever else uses it meanwhile (the list on screen
        // among them) is not kept waiting.
        let wanted = withLock { _environment.cloud == nil && _location == .local ? candidates : [] }
        for candidate in wanted where store.exists(candidate.keys.locator) {
            try store.ensureAvailable(candidate.keys.locator)
            store.fetchLatest(candidate.keys.locator)
        }
        let joined = try exclusively {
            try withLock { () -> Bool in
                guard _environment.cloud == nil else { return false }
                var reach = _environment
                reach.cloud = store
                reach.awaitsCloud = false
                guard _location == .local else {
                    _environment = reach
                    return false
                }
                // The combination is looked up again as at opening, under every secret, now that
                // iCloud can be seen. If that fails the vault stays as it was, without iCloud, so
                // that calling this again tries again.
                let found = try Vault.find(candidates, in: reach)
                _environment = reach
                guard let found else {
                    if !_isPersisted, newVaultLocation == .cloud { _location = .cloud }
                    return false
                }
                adopt(found)
                return found.location == .cloud
            }
        }
        if joined { foldConflicts() }
        return joined
    }

    /// Makes the vault what a lookup of its combination found. Call with the lock held.
    private func adopt(_ found: Found) {
        index = found.index
        keys = found.keys
        installSecret = found.secret
        candidates = found.candidates
        _location = found.location
        _isPersisted = true
        // Stored over only while that is still what is there: anything stored since the lookup,
        // by another handle or another device, is taken in first.
        lastStored = found.stamp
        finish(found)
    }

    /// Looks the combination up again as at opening, in every store and under every installation
    /// secret: a copy of the vault may have turned up since. What is found becomes one vault by
    /// the rules of an opening, in iCloud if any of it is there. Versions of a copy may have to
    /// be downloaded: not to be called with the lock held.
    private func reunite() throws {
        let (cloud, wanted) = withLock { (_environment.cloud, candidates) }
        if let cloud {
            for candidate in wanted where cloud.exists(candidate.keys.locator) {
                try cloud.ensureAvailable(candidate.keys.locator)
                cloud.fetchLatest(candidate.keys.locator)
            }
        }
        try withLock {
            try catchUp()
            guard let found = try Vault.find(candidates, in: _environment) else { return }
            adopt(found)
        }
        foldConflicts()
    }

    /// Takes in what other devices have stored of this vault since it was last read here. Returns
    /// true when what the vault shows has changed. Waits for a download if need be: not for the
    /// main thread.
    @discardableResult
    public func refresh() throws -> Bool {
        let (store, locator, entries, name) = withLock {
            (_location == .cloud ? _environment.cloud : nil, keys.locator, index.entries, index.name)
        }
        guard let store else { return false }
        store.fetchLatest(locator)
        // Versions stored at the same time come first: this vault's own index may be one of them,
        // set aside for a vault another device made under the combination at the same moment.
        foldConflicts()
        try withLock { try catchUp() }
        return withLock { index.entries != entries || index.name != name }
    }

    // MARK: State

    public var kind: VaultKind { withLock { index.kind } }
    public var location: StorageLocation { withLock { _location } }
    /// False for a brand-new vault that has nothing stored on disk yet.
    public var isPersisted: Bool { withLock { _isPersisted } }
    /// Opened while iCloud was still on its way (`VaultEnvironment.awaitsCloud`), and not joined
    /// with it since: what is kept in iCloud can't be seen from here yet, so not finding something
    /// says nothing about whether it is there.
    public var awaitsCloud: Bool { withLock { _environment.awaitsCloud } }
    public var isEmpty: Bool { withLock { index.entries.isEmpty } }
    public var createdAt: Date { withLock { index.createdAt } }

    public var preferences: VaultPreferences {
        get { withLock { index.preferences } }
        set {
            withLock {
                guard index.preferences != newValue else { return }
                try? save { index.preferences = newValue }
            }
        }
    }

    /// The name the user gave this vault, if any. Setting an empty name clears it.
    public var name: String? {
        get { withLock { index.name } }
        set {
            withLock {
                try? save { index.name = Vault.cleanedName(newValue) }
            }
        }
    }

    /// A name as it is kept: trimmed, at most 60 characters, nil when nothing is left.
    static func cleanedName(_ name: String?) -> String? {
        guard let cleaned = name?.trimmingCharacters(in: .whitespacesAndNewlines), !cleaned.isEmpty else { return nil }
        return String(cleaned.prefix(60))
    }

    /// A random name for this vault, stable for as long as it exists, for something outside it
    /// that has to refer to it. Nil while nothing of the vault is stored, or only cleanup is
    /// (a regular vault that is new, or was emptied): opened again, it would be a new vault with
    /// another name.
    public var identity: String? {
        withLock { _isPersisted && !index.isVacant ? index.identity : nil }
    }

    /// Every name this vault answers to: its own and those of copies merged into it.
    public var identities: Set<String> {
        withLock { _isPersisted && !index.isVacant ? Set([index.identity] + index.formerIdentities) : [] }
    }

    /// True on a primary vault from which a pressure vault has been set up.
    public var pressureVaultConfigured: Bool { withLock { index.pressureVaultConfigured } }

    public func markPressureVaultConfigured(_ configured: Bool) throws {
        try save { index.pressureVaultConfigured = configured }
    }

    /// Stores this vault, which has to be new, as a primary or pressure vault: one that is kept
    /// even when empty.
    ///
    /// Its combination has to be unused, and that is settled here, in the step that stores it:
    /// a vault may have been stored under it since this one was opened. One claim at a time
    /// looks in both stores and stores its index, which is made only where there is none (or
    /// over a placeholder that is still the one that was seen). So of two callers on one device
    /// one succeeds, wherever each of them keeps the vault. Throws `combinationInUse` otherwise,
    /// and changes nothing of what is stored.
    ///
    /// Two devices that each claim the combination before either sees the other both succeed.
    /// iCloud then keeps one index and sets the other aside as a version of it, and the two are
    /// folded into one vault like any other pair stored at the same time (see `fold`): it has
    /// the kind and name of the one iCloud kept, holds what both hold, and answers to both.
    ///
    /// A pressure vault is not made while iCloud is on its way: a vault kept there under the same
    /// combination would become part of it.
    public func claim(as kind: VaultKind) throws {
        // One claim at a time, from the look in both stores to the stored index: a caller that
        // keeps the vault on the device and one that keeps it in iCloud write to different
        // places, and neither write would stop the other.
        Vault.claims.lock()
        defer { Vault.claims.unlock() }
        let wanted = Set(withLock { candidates.map(\.keys.locator) })
        // Other threads wait above. This is a claim begun from inside another one, on its thread.
        guard Vault.claiming.isDisjoint(with: wanted) else { throw VaultError.combinationInUse }
        Vault.claiming.formUnion(wanted)
        defer { Vault.claiming.subtract(wanted) }
        try withLock {
            if kind == .decoy, _environment.awaitsCloud { throw VaultError.cloudNotReady }
            try save {
                // `save` has just taken in what iCloud holds under these keys by now.
                guard !_isPersisted else { throw VaultError.combinationInUse }
                let stores = [_environment.local, _environment.cloud].compactMap { $0 }
                for candidate in candidates {
                    for store in stores where Vault.isTaken(candidate.keys, in: store) { throw VaultError.combinationInUse }
                }
                index.kind = kind
            }
        }
    }

    /// Held by the one claim that is under way in this process; see `claim`.
    private static let claims = NSRecursiveLock()
    /// What the combination being claimed opens. Only touched with `claims` held.
    private static var claiming = Set<String>()

    /// Changes what kind of vault this is, whatever it holds. The app never does: it gives a kind
    /// to a new vault only, with `claim`.
    func setKind(_ kind: VaultKind) throws {
        try save { index.kind = kind }
    }

    public var fileCount: Int { withLock { index.entries.values.filter { !$0.isFolder }.count } }
    public var totalSize: Int64 { withLock { index.entries.values.reduce(0) { $0 + $1.size } } }

    // MARK: Reading the tree

    public func entry(id: String) -> VaultEntry? {
        withLock { index.entries[id] }
    }

    public func entries(in parentID: String?) -> [VaultEntry] {
        withLock { index.entries.values.filter { $0.parentID == parentID } }
    }

    public func allEntries() -> [VaultEntry] {
        withLock { Array(index.entries.values) }
    }

    public func allFolders() -> [VaultEntry] {
        withLock { index.entries.values.filter(\.isFolder) }
    }

    /// Folders from the root down to (and including) `id`.
    public func path(to id: String?) -> [VaultEntry] {
        withLock {
            var result: [VaultEntry] = []
            var cursor = id
            while let current = cursor, let entry = index.entries[current] {
                result.insert(entry, at: 0)
                cursor = entry.parentID
            }
            return result
        }
    }

    /// Path of an entry relative to a folder, in the form used by references inside notes:
    /// `photo.jpg`, `Trips/photo.jpg`, `../photo.jpg`.
    public func relativePath(to id: String, fromFolder folderID: String?) -> String? {
        withLock {
            guard index.entries[id] != nil else { return nil }
            let target = path(to: id).map(\.name)
            let base = path(to: folderID).map(\.name)
            var shared = 0
            while shared < base.count, shared < target.count - 1, base[shared] == target[shared] { shared += 1 }
            let up = Array(repeating: "..", count: base.count - shared)
            return (up + target[shared...]).joined(separator: "/")
        }
    }

    /// Resolves a reference written in a note. A leading `/` starts at the top of the vault;
    /// otherwise the path is relative to `folderID`. Names are matched case-insensitively.
    public func entry(atPath path: String, relativeTo folderID: String?) -> VaultEntry? {
        withLock {
            var current: String? = path.hasPrefix("/") ? nil : folderID
            let parts = path.split(separator: "/").map(String.init).filter { $0 != "." && !$0.isEmpty }
            guard !parts.isEmpty else { return nil }
            var found: VaultEntry?
            for (offset, part) in parts.enumerated() {
                if part == ".." {
                    guard let here = current, let folder = index.entries[here] else { return nil }
                    current = folder.parentID
                    found = nil
                    continue
                }
                guard let match = index.entries.values.first(where: {
                    $0.parentID == current && $0.name.compare(part, options: .caseInsensitive) == .orderedSame
                }) else { return nil }
                found = match
                if offset < parts.count - 1 {
                    guard match.isFolder else { return nil }
                    current = match.id
                }
            }
            return found
        }
    }

    /// Number of direct children of a folder.
    public func childCount(of id: String) -> Int {
        withLock { index.entries.values.reduce(0) { $0 + ($1.parentID == id ? 1 : 0) } }
    }

    // MARK: Reading content

    public func data(for id: String) throws -> Data {
        let (entry, store) = try fileEntry(id)
        guard let blobID = entry.blobID, let key = entry.key else { throw VaultError.notAFile }
        return try BlobCipher.decrypt(try store.read(blobID), key: SymmetricKey(data: key))
    }

    /// A file's contents and what `contentID` says they are, for an edit of them that is stored
    /// later (see `updateData`).
    public func contents(of id: String) throws -> (data: Data, contentID: String?) {
        let (entry, store) = try fileEntry(id)
        guard let blobID = entry.blobID, let key = entry.key else { throw VaultError.notAFile }
        return (try BlobCipher.decrypt(try store.read(blobID), key: SymmetricKey(data: key)), blobID)
    }

    public func thumbnailData(for id: String) -> Data? {
        guard let (entry, store) = try? fileEntry(id),
              let blobID = entry.thumbBlobID, let key = entry.thumbKey,
              let sealed = try? store.read(blobID) else { return nil }
        return try? BlobCipher.decrypt(sealed, key: SymmetricKey(data: key))
    }

    /// Random-access reader over a file's decrypted contents; nothing is written to disk.
    public func reader(for id: String) throws -> BlobCipher.Reader {
        let (entry, store) = try fileEntry(id)
        guard let blobID = entry.blobID, let key = entry.key else { throw VaultError.notAFile }
        try store.ensureAvailable(blobID)
        return try BlobCipher.Reader(url: store.url(for: blobID), key: SymmetricKey(data: key))
    }

    /// Writes a decrypted copy of a file to `destination`. Only used for explicit export.
    public func export(id: String, to destination: URL, progress: BlobCipher.Progress? = nil) throws {
        let (entry, store) = try fileEntry(id)
        guard let blobID = entry.blobID, let key = entry.key else { throw VaultError.notAFile }
        try store.ensureAvailable(blobID)
        try BlobCipher.decryptFile(
            at: store.url(for: blobID), to: destination, key: SymmetricKey(data: key), progress: progress
        )
        try? FileManager.default.setAttributes(
            [.creationDate: entry.createdAt, .modificationDate: entry.modifiedAt], ofItemAtPath: destination.path
        )
    }

    private func fileEntry(_ id: String) throws -> (VaultEntry, BlobStore) {
        try withLock {
            guard let entry = index.entries[id] else { throw VaultError.entryNotFound }
            guard !entry.isFolder else { throw VaultError.notAFile }
            return (entry, try environment.store(for: _location))
        }
    }

    // MARK: Adding content

    @discardableResult
    public func createFolder(name: String, parentID: String?) throws -> VaultEntry {
        let cleaned = try Vault.sanitized(name)
        return try save {
            try requireFolder(parentID)
            let now = Date()
            let entry = VaultEntry(
                id: BlobID.random(), parentID: parentID,
                name: uniqueName(cleaned, in: parentID, excluding: nil), isFolder: true, size: 0,
                createdAt: now, modifiedAt: now, addedAt: now
            )
            index.entries[entry.id] = entry
            return entry
        }
    }

    /// Encrypts the file at `url` into the vault. The encrypted copy is read back and compared with
    /// the source before the entry is recorded, so a successful return means the data is safely stored.
    @discardableResult
    public func importFile(
        at url: URL, name: String, parentID: String?, metadata: ImportMetadata = ImportMetadata(),
        progress: BlobCipher.Progress? = nil
    ) throws -> VaultEntry {
        try importFileWithFingerprint(
            at: url, name: name, parentID: parentID, metadata: metadata, progress: progress
        ).entry
    }

    /// As `importFile`, and also returns what was read from the file: its length and its digest.
    /// The encrypted copy was compared with exactly that, so the file may be deleted afterwards
    /// only while it still matches it (`OriginalFile.remove`).
    public func importFileWithFingerprint(
        at url: URL, name: String, parentID: String?, metadata: ImportMetadata = ImportMetadata(),
        progress: BlobCipher.Progress? = nil
    ) throws -> (entry: VaultEntry, source: FileFingerprint) {
        let cleaned = try Vault.sanitized(name)
        let store = try withLock { try environment.store(for: _location) }
        let key = BlobCipher.randomKey()
        let temporary = store.temporaryURL()
        defer { try? FileManager.default.removeItem(at: temporary) }

        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        var sourceHash = SHA256()
        let size = try BlobCipher.encrypt(to: temporary, key: key, progress: progress) {
            let chunk = try input.read(upToCount: BlobCipher.chunkSize) ?? Data()
            sourceHash.update(data: chunk)
            return chunk
        }
        let digest = sourceHash.finalize()
        try Vault.verify(blobAt: temporary, key: key, expected: digest, size: size)

        let attributes = try? FileManager.default.attributesOfItem(atPath: url.path)
        let fileCreated = attributes?[.creationDate] as? Date
        let fileModified = attributes?[.modificationDate] as? Date
        let entry = try commit(
            temporary: temporary, key: key, size: size, name: cleaned, parentID: parentID,
            createdAt: metadata.createdAt ?? fileCreated ?? Date(),
            modifiedAt: fileModified ?? metadata.createdAt ?? Date(),
            metadata: metadata, store: store
        )
        return (entry, FileFingerprint(size: size, sha256: Data(digest)))
    }

    /// Encrypts what `nextChunk` hands over (each exactly `BlobCipher.chunkSize` bytes except
    /// the last, empty at the end) into the vault, without it ever being on disk unencrypted. Read
    /// back and compared like everything else that is added. Used for what arrives in a transfer.
    public func importStream(
        name: String, parentID: String?, metadata: ImportMetadata = ImportMetadata(), modifiedAt: Date? = nil,
        progress: BlobCipher.Progress? = nil, nextChunk: () throws -> Data
    ) throws -> VaultEntry {
        let cleaned = try Vault.sanitized(name)
        let store = try withLock { try environment.store(for: _location) }
        let key = BlobCipher.randomKey()
        let temporary = store.temporaryURL()
        defer { try? FileManager.default.removeItem(at: temporary) }
        var hash = SHA256()
        let size = try BlobCipher.encrypt(to: temporary, key: key, progress: progress) {
            let chunk = try nextChunk()
            hash.update(data: chunk)
            return chunk
        }
        try Vault.verify(blobAt: temporary, key: key, expected: hash.finalize(), size: size)
        let now = Date()
        return try commit(
            temporary: temporary, key: key, size: size, name: cleaned, parentID: parentID,
            createdAt: metadata.createdAt ?? now, modifiedAt: modifiedAt ?? now, metadata: metadata, store: store
        )
    }

    // MARK: Many at once

    /// A file encrypted into storage, read back and compared, but not in the index yet: see
    /// `stage` and `commitStaged`.
    struct StagedFile {
        let blobID: String
        let key: SymmetricKey
        let size: Int64
        let thumbBlobID: String?
        let thumbKey: Data?
        let store: BlobStore

        var blobs: [String] { [blobID, thumbBlobID].compactMap { $0 } }
    }

    /// The names a file is staged under, chosen and noted before it is written (see
    /// `beginStaging`). The thumbnail's is noted whether or not there is one.
    struct StagedSlot {
        let blobID: String
        let thumbBlobID: String

        var blobs: [String] { [blobID, thumbBlobID] }
    }

    /// One entry of `commitStaged`: a folder (`file` nil), or a staged file. `parent` is the
    /// `key` of a folder listed before it, or nil for the top of what is added.
    struct StagedEntry {
        let key: String
        let parent: String?
        let name: String
        let file: StagedFile?
        let createdAt: Date
        let modifiedAt: Date
        var pixelWidth: Int?
        var pixelHeight: Int?
        var duration: Double?
    }

    /// Chooses the names of `count` files about to be staged, and notes them in the index
    /// (`VaultIndex.incoming`) in one write, before the first of them is stored. Whatever becomes
    /// of the transfer (it fails, storage will not let go of what it stored, the app is closed
    /// half-way), what it stored is on record: `commitStaged` drops the note in the write that
    /// lists the files, and `discardStaged` once they are gone. What is still noted after that
    /// goes the next time the vault is opened on this device (`settleIncoming`), or with the
    /// vault when it is deleted. Until then it is the transfer's, and nothing in this process
    /// takes it away (`isStaging`).
    func beginStaging(count: Int) throws -> [StagedSlot] {
        let slots = (0..<count).map { _ in StagedSlot(blobID: BlobID.random(), thumbBlobID: BlobID.random()) }
        guard !slots.isEmpty else { return [] }
        let blobs = slots.flatMap(\.blobs)
        Vault.holdStaging(blobs)
        do {
            try save {
                let device = _environment.deviceID
                index.incoming = (index.incoming ?? []) + blobs.map { VaultIndex.Incoming(blob: $0, device: device) }
            }
        } catch {
            Vault.releaseStaging(blobs)
            throw error
        }
        return slots
    }

    /// Encrypts what `nextChunk` hands over (as for `importStream`) into storage under the names
    /// of `slot` (see `beginStaging`), without adding it to the index: `commitStaged` adds many
    /// such files at once, or `discardStaged` takes them away.
    func stage(_ slot: StagedSlot, thumbnail: Data?, nextChunk: () throws -> Data) throws -> StagedFile {
        let store = try withLock { try environment.store(for: _location) }
        let key = BlobCipher.randomKey()
        let temporary = store.temporaryURL()
        defer { try? FileManager.default.removeItem(at: temporary) }
        var hash = SHA256()
        let size = try BlobCipher.encrypt(to: temporary, key: key, progress: nil) {
            let chunk = try nextChunk()
            hash.update(data: chunk)
            return chunk
        }
        try Vault.verify(blobAt: temporary, key: key, expected: hash.finalize(), size: size)
        try store.commit(temporary, as: slot.blobID)
        var thumbBlobID: String?
        var thumbKey: Data?
        if let thumbnail {
            let key = BlobCipher.randomKey()
            // Written whole or not at all, like the file itself.
            if (try? store.write(BlobCipher.encrypt(thumbnail, key: key), id: slot.thumbBlobID)) != nil {
                thumbBlobID = slot.thumbBlobID
                thumbKey = key.rawData
            }
        }
        return StagedFile(
            blobID: slot.blobID, key: key, size: size, thumbBlobID: thumbBlobID, thumbKey: thumbKey, store: store
        )
    }

    /// Adds staged files, and the folders they go in, in one write of the index: all of them are
    /// there afterwards, or, if it throws, none (what was staged is then taken away). They go at
    /// the top level of a vault that is empty, which takes `name` if it has none, and otherwise
    /// into a new folder named `folderName`, so that nothing is mixed into what was there. Both
    /// are decided as the index is written. Returns how many files were added. `reserved` is
    /// what `beginStaging` gave: their note goes in the same write.
    func commitStaged(_ entries: [StagedEntry], reserved: [StagedSlot], name: String?, folderName: String) throws -> Int {
        let files = entries.compactMap(\.file)
        let noted = Set(reserved.flatMap(\.blobs))
        do {
            let total = try save {
                for file in files { try settle(file.blobs, writtenTo: file.store) }
                // The index that lists them needs no note of them. A name no file took holds nothing.
                index.incoming?.removeAll { noted.contains($0.blob) }
                if index.incoming?.isEmpty == true { index.incoming = nil }
                let now = Date()
                var top: String?
                if index.entries.isEmpty {
                    if index.name == nil, let name = Vault.cleanedName(name) { index.name = name }
                } else {
                    let folder = VaultEntry(
                        id: BlobID.random(), parentID: nil,
                        name: uniqueName(try Vault.sanitized(folderName), in: nil, excluding: nil), isFolder: true, size: 0,
                        createdAt: now, modifiedAt: now, addedAt: now
                    )
                    index.entries[folder.id] = folder
                    top = folder.id
                }
                var made: [String: String] = [:]
                var added = 0
                for entry in entries {
                    let parent = entry.parent.flatMap { made[$0] } ?? top
                    let name = uniqueName(try Vault.sanitized(entry.name), in: parent, excluding: nil)
                    let item: VaultEntry
                    if let file = entry.file {
                        item = VaultEntry(
                            id: BlobID.random(), parentID: parent, name: name, isFolder: false, size: file.size,
                            createdAt: entry.createdAt, modifiedAt: entry.modifiedAt, addedAt: now,
                            blobID: file.blobID, key: file.key.rawData, thumbBlobID: file.thumbBlobID, thumbKey: file.thumbKey,
                            pixelWidth: entry.pixelWidth, pixelHeight: entry.pixelHeight, duration: entry.duration
                        )
                        added += 1
                    } else {
                        item = VaultEntry(
                            id: BlobID.random(), parentID: parent, name: name, isFolder: true, size: 0,
                            createdAt: now, modifiedAt: now, addedAt: now
                        )
                    }
                    index.entries[item.id] = item
                    made[entry.key] = item.id
                }
                return added
            }
            Vault.releaseStaging(Array(noted))
            return total
        } catch {
            discardStaged(files, reserved: reserved)
            throw error
        }
    }

    /// Takes staged files away again, and the note of them (`beginStaging`) with them. What
    /// can't be removed now stays noted, and goes once a later opening finds it can.
    func discardStaged(_ files: [StagedFile], reserved: [StagedSlot]) {
        defer { Vault.releaseStaging(reserved.flatMap(\.blobs)) }
        // Where they were stored, and where the vault is now, should it have moved since: each
        // store once, however many files went to it.
        var stores: [BlobStore] = []
        for store in withLock({ [try? _environment.store(for: _location)] }).compactMap({ $0 }) + files.map(\.store)
            where !stores.contains(where: { $0 === store }) {
            stores.append(store)
        }
        let gone = Set(reserved.flatMap(\.blobs).filter { blob in stores.allSatisfy { $0.remove(blob) } })
        guard !gone.isEmpty else { return }
        try? save {
            index.incoming?.removeAll { gone.contains($0.blob) }
            if index.incoming?.isEmpty == true { index.incoming = nil }
        }
    }

    /// Blobs a transfer in this process is staging (`beginStaging`). Noted in the index like
    /// anything else brought in, but not adrift while the transfer runs: another handle of the
    /// vault, or iCloud catching up, does not take them away from under it.
    private static var staging = Set<String>()
    private static let stagingLock = NSLock()

    static func holdStaging(_ blobs: [String]) {
        stagingLock.lock()
        defer { stagingLock.unlock() }
        staging.formUnion(blobs)
    }

    static func releaseStaging(_ blobs: [String]) {
        stagingLock.lock()
        defer { stagingLock.unlock() }
        staging.subtract(blobs)
    }

    private static func isStaging(_ blob: String) -> Bool {
        stagingLock.lock()
        defer { stagingLock.unlock() }
        return staging.contains(blob)
    }

    /// Encrypts in-memory data (a note, a camera capture) into the vault.
    @discardableResult
    public func importData(
        _ data: Data, name: String, parentID: String?, metadata: ImportMetadata = ImportMetadata()
    ) throws -> VaultEntry {
        let cleaned = try Vault.sanitized(name)
        let store = try withLock { try environment.store(for: _location) }
        let key = BlobCipher.randomKey()
        let temporary = store.temporaryURL()
        defer { try? FileManager.default.removeItem(at: temporary) }
        try BlobCipher.encrypt(data, key: key).write(to: temporary)
        try Vault.verify(
            blobAt: temporary, key: key, expected: SHA256.hash(data: data), size: Int64(data.count)
        )
        let now = Date()
        return try commit(
            temporary: temporary, key: key, size: Int64(data.count), name: cleaned, parentID: parentID,
            createdAt: metadata.createdAt ?? now, modifiedAt: now, metadata: metadata, store: store
        )
    }

    private func commit(
        temporary: URL, key: SymmetricKey, size: Int64, name: String, parentID: String?,
        createdAt: Date, modifiedAt: Date, metadata: ImportMetadata, store: BlobStore
    ) throws -> VaultEntry {
        let blobID = BlobID.random()
        try store.commit(temporary, as: blobID)
        var thumbBlobID: String?
        var thumbKey: Data?
        if let thumbnail = metadata.thumbnail {
            let key = BlobCipher.randomKey()
            let id = BlobID.random()
            if (try? store.write(BlobCipher.encrypt(thumbnail, key: key), id: id)) != nil {
                thumbBlobID = id
                thumbKey = key.rawData
            }
        }
        let blobs = [blobID, thumbBlobID].compactMap { $0 }
        do {
            return try save {
                try requireFolder(parentID)
                try settle(blobs, writtenTo: store)
                let entry = VaultEntry(
                    id: BlobID.random(), parentID: parentID,
                    name: uniqueName(name, in: parentID, excluding: nil), isFolder: false, size: size,
                    createdAt: createdAt, modifiedAt: modifiedAt, addedAt: Date(),
                    blobID: blobID, key: key.rawData, thumbBlobID: thumbBlobID, thumbKey: thumbKey,
                    pixelWidth: metadata.pixelWidth, pixelHeight: metadata.pixelHeight, duration: metadata.duration
                )
                index.entries[entry.id] = entry
                if let item = metadata.inboxItem { index.noteAdded(inboxItem: item) }
                return entry
            }
        } catch {
            discard(blobs, writtenTo: store)
            throw error
        }
    }

    /// Whether the contents of the drop-box item `id` were added to this vault (see
    /// `ImportMetadata.inboxItem`). Such an item is only to be taken out of the drop box.
    public func hasAdded(inboxItem id: String) -> Bool {
        withLock { index.addedFromInbox?[id] != nil }
    }

    /// Replaces a file with the contents of the file at `url` (used after editing a picture, a video
    /// or a recording). The new copy is verified against `url` before the old one is destroyed.
    /// `contentID` is as for `updateData`.
    @discardableResult
    public func replaceContents(
        of id: String, withFileAt url: URL, editing contentID: String? = nil,
        metadata: ImportMetadata = ImportMetadata(), newName: String? = nil,
        progress: BlobCipher.Progress? = nil
    ) throws -> VaultEntry {
        let (_, store) = try fileEntry(id)
        let key = BlobCipher.randomKey()
        let temporary = store.temporaryURL()
        defer { try? FileManager.default.removeItem(at: temporary) }
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        var sourceHash = SHA256()
        let size = try BlobCipher.encrypt(to: temporary, key: key, progress: progress) {
            let chunk = try input.read(upToCount: BlobCipher.chunkSize) ?? Data()
            sourceHash.update(data: chunk)
            return chunk
        }
        try Vault.verify(blobAt: temporary, key: key, expected: sourceHash.finalize(), size: size)
        let blobID = BlobID.random()
        try store.commit(temporary, as: blobID)

        var thumbBlobID: String?
        var thumbKey: Data?
        if let thumbnail = metadata.thumbnail {
            let key = BlobCipher.randomKey()
            let id = BlobID.random()
            if (try? store.write(BlobCipher.encrypt(thumbnail, key: key), id: id)) != nil {
                thumbBlobID = id
                thumbKey = key.rawData
            }
        }
        let blobs = [blobID, thumbBlobID].compactMap { $0 }
        do {
            let (updated, replaced): (VaultEntry, [String]) = try save {
                guard var entry = index.entries[id] else { throw VaultError.entryNotFound }
                try settle(blobs, writtenTo: store)
                if let newName {
                    entry.name = uniqueName(try Vault.sanitized(newName), in: entry.parentID, excluding: id)
                }
                let replaced = makeRoom(for: entry, editing: contentID)
                entry.blobID = blobID
                entry.key = key.rawData
                entry.thumbBlobID = thumbBlobID
                entry.thumbKey = thumbKey
                entry.size = size
                entry.modifiedAt = Date()
                entry.pixelWidth = metadata.pixelWidth
                entry.pixelHeight = metadata.pixelHeight
                entry.duration = metadata.duration
                index.entries[id] = entry
                return (entry, replaced)
            }
            // Only now that the index no longer mentions them.
            discard(replaced, writtenTo: store)
            return updated
        } catch {
            discard(blobs, writtenTo: store)
            throw error
        }
    }

    /// Replaces a file's contents (used when a note is edited). The old blob is destroyed.
    ///
    /// `contentID` says which contents were edited. If they have been replaced since, on another
    /// device, what is there now stays as an item of its own: the edit was not made to that.
    @discardableResult
    public func updateData(
        _ data: Data, for id: String, editing contentID: String? = nil,
        thumbnail: Data? = nil, pixelWidth: Int? = nil, pixelHeight: Int? = nil
    ) throws -> VaultEntry {
        let (_, store) = try fileEntry(id)
        let key = BlobCipher.randomKey()
        let blobID = BlobID.random()
        try store.write(BlobCipher.encrypt(data, key: key), id: blobID)
        var thumbBlobID: String?
        var thumbKey: Data?
        if let thumbnail {
            let key = BlobCipher.randomKey()
            let id = BlobID.random()
            if (try? store.write(BlobCipher.encrypt(thumbnail, key: key), id: id)) != nil {
                thumbBlobID = id
                thumbKey = key.rawData
            }
        }
        let blobs = [blobID, thumbBlobID].compactMap { $0 }
        do {
            let (updated, replaced): (VaultEntry, [String]) = try save {
                guard var entry = index.entries[id] else { throw VaultError.entryNotFound }
                try settle(blobs, writtenTo: store)
                let replaced = makeRoom(for: entry, editing: contentID)
                entry.blobID = blobID
                entry.key = key.rawData
                entry.thumbBlobID = thumbBlobID
                entry.thumbKey = thumbKey
                entry.size = Int64(data.count)
                entry.modifiedAt = Date()
                if let pixelWidth { entry.pixelWidth = pixelWidth }
                if let pixelHeight { entry.pixelHeight = pixelHeight }
                index.entries[id] = entry
                return (entry, replaced)
            }
            // Only now that the index no longer mentions them.
            discard(replaced, writtenTo: store)
            return updated
        } catch {
            discard(blobs, writtenTo: store)
            throw error
        }
    }

    /// Called when the contents of `entry` are about to be replaced by an edit of `contentID`.
    /// Returns the blobs to be destroyed: none when they are not the ones that were edited, which
    /// get an entry of their own. Call inside a `save`.
    private func makeRoom(for entry: VaultEntry, editing contentID: String?) -> [String] {
        guard let contentID, entry.blobID != contentID else {
            index.noteRemoved([entry.blobID].compactMap { $0 })
            return entry.blobIDs
        }
        var other = entry
        other.id = BlobID.random()
        other.name = uniqueName(entry.name, in: entry.parentID, excluding: nil)
        index.entries[other.id] = other
        return []
    }

    // MARK: Organising

    @discardableResult
    public func rename(id: String, to name: String) throws -> VaultEntry {
        let cleaned = try Vault.sanitized(name)
        return try save {
            guard var entry = index.entries[id] else { throw VaultError.entryNotFound }
            entry.name = uniqueName(cleaned, in: entry.parentID, excluding: id)
            index.entries[id] = entry
            return entry
        }
    }

    public func move(ids: [String], to parentID: String?) throws {
        try save {
            try requireFolder(parentID)
            let destinationPath = Set(path(to: parentID).map(\.id))
            for id in ids {
                guard var entry = index.entries[id] else { continue }
                // A folder cannot be moved into itself or one of its descendants.
                if entry.isFolder && destinationPath.contains(id) { throw VaultError.invalidDestination }
                guard entry.parentID != parentID else { continue }
                entry.name = uniqueName(entry.name, in: parentID, excluding: id)
                entry.parentID = parentID
                index.entries[id] = entry
            }
        }
    }

    /// Permanently deletes entries (folders with everything inside them). There is no trash.
    public func delete(ids: [String]) throws {
        let (store, blobs): (BlobStore, [String]) = try save {
            var doomed = Set<String>()
            var queue = ids
            while let id = queue.popLast() {
                guard index.entries[id] != nil, doomed.insert(id).inserted else { continue }
                queue.append(contentsOf: index.entries.values.filter { $0.parentID == id }.map(\.id))
            }
            let blobs = doomed.flatMap { index.entries[$0]?.blobIDs ?? [] }
            let store = try _environment.store(for: _location)
            for entry in doomed.compactMap({ index.entries[$0] }) { index.noteRemoved([entry.blobID ?? entry.id]) }
            for id in doomed { index.entries[id] = nil }
            return (store, blobs)
        }
        // The index, which held their keys, no longer lists them; what is left is unreadable.
        blobs.forEach { store.remove($0) }
    }

    // MARK: Whole-vault operations

    /// Re-keys the vault to a new combination and re-encrypts every blob under fresh keys.
    ///
    /// Files are converted one at a time, so only one file's worth of extra space is needed and an
    /// interruption leaves the vault fully usable under the old combination. If it throws, the
    /// vault still belongs to the old combination.
    ///
    /// Not done while iCloud is on its way: what it holds under the new combination cannot be
    /// seen, and would become part of this vault when iCloud arrives.
    public func changeCombination(to combination: Combination, progress: ((Double) -> Void)? = nil) throws {
        guard combination.isComplete else { throw VaultError.incompleteCombination }
        // Held throughout: the store and the installation secret the vault has now are the ones
        // it has at the end.
        try exclusively {
            let environment = withLock { _environment }
            guard !environment.awaitsCloud else { throw VaultError.cloudNotReady }
            // A combination that is taken is refused first of all: before what the old one
            // opens is made one vault, and, for a vault with nothing stored yet, before it is
            // settled what its combination leads to. Either can carry files from the device
            // into iCloud. The same is asked again further down, of what was stored since.
            let newCandidates = try Vault.candidates(for: combination, in: environment)
            try requireFree(newCandidates, in: environment)
            try asWhole { try rekey(to: newCandidates, progress: progress) }
        }
        progress?(1)
    }

    /// Throws `combinationInUse` when the combination the vault is to get opens anything,
    /// under any installation secret and in either store: a vault, an index that only leads to
    /// one, or something that cannot be read to tell. Only what an earlier attempt of this
    /// vault's left there is not counted. That is noted, by its place and the hash of its
    /// bytes, in an index the vault's own combination opens, and is settled by the change
    /// itself. Nothing is changed by looking. Not to be called with the lock held.
    private func requireFree(_ newCandidates: [Candidate], in environment: VaultEnvironment) throws {
        var left: [VaultIndex.Leftover.Stray] = []
        for place in withLock({ places() }) where place.store.exists(place.keys.locator) {
            guard let sealed = try? place.store.read(place.keys.locator), let listed = try? Vault.decode(sealed, keys: place.keys) else { continue }
            left += (listed.unretired ?? []).compactMap(\.stray)
        }
        for candidate in newCandidates {
            for store in [environment.local, environment.cloud].compactMap({ $0 }) where Vault.isTaken(candidate.keys, in: store) {
                let stamp = (try? store.read(candidate.keys.locator)).map(Vault.hash)
                guard left.contains(where: { $0.locator == candidate.keys.locator && $0.stamp == stamp }) else { throw VaultError.combinationInUse }
            }
        }
    }

    private func rekey(to newCandidates: [Candidate], progress: ((Double) -> Void)?) throws {
        guard !withLock({ _environment.awaitsCloud }) else { throw VaultError.cloudNotReady }
        try withLock {
            try requireEveryCandidate()
            try requireNoIndexOfAnotherVault()
        }
        // Everything the old combination opens changes with it, so it is one vault first: a copy
        // in the other store, or under another installation secret, may have turned up since the
        // vault was opened. Left out, it would go on opening with the old combination.
        try reunite()
        // What was found may have made the vault another one than it was a moment ago, so the
        // same is asked of that, before anything of it is replaced.
        try withLock {
            try requireEveryCandidate()
            try requireNoIndexOfAnotherVault()
        }
        let (environment, secret) = withLock { (_environment, installSecret) }
        guard let newKeys = newCandidates.first(where: { $0.secret == secret })?.keys else { throw VaultError.combinationNotChanged }
        try requireNoConflicts()
        // What an earlier attempt left behind is removed first. What cannot be removed, but is
        // still verifiably that index, is replaced below.
        let ownLeftovers = try withIndex { () throws -> [String] in
            try catchUp()
            // A copy that storage would not let go of still opens with the old combination.
            do { try requireNoCopies(everywhere: true) } catch VaultError.deletionFailed { throw VaultError.combinationNotChanged }
            // The key blob of the previous change goes first: this change's mark would replace
            // the one that records it, and nothing else leads to it.
            if index.supersedes != nil { dropMark() }
            if index.supersedes != nil { throw VaultError.combinationNotChanged }
            return try strays(besides: newKeys)
        }
        let store = try withLock { try environment.store(for: _location) }
        // The new combination must not open an existing vault, under any installation secret
        // and in either store. Only what an earlier attempt of this vault's left is not counted:
        // that very index, in the vault's own store, for as long as it is what the note about
        // it says. The same locator in the other store is another vault's.
        func checkFree(besides own: [String]) throws {
            for candidate in newCandidates {
                for other in [environment.local, environment.cloud].compactMap({ $0 }) {
                    if other === store, own.contains(candidate.keys.locator) { continue }
                    if Vault.isTaken(candidate.keys, in: other) { throw VaultError.combinationInUse }
                }
            }
        }
        try checkFree(besides: ownLeftovers)

        let files = withLock { index.entries.values.filter { !$0.isFolder } }
        let totalBytes = max(1, files.reduce(Int64(0)) { $0 + $1.size })
        var doneBytes: Int64 = 0

        for file in files {
            guard let oldBlob = file.blobID, let oldKey = file.key else { continue }
            // Deleted or replaced on another device in the meantime.
            guard withLock({ index.entries[file.id]?.blobID == oldBlob }) else { continue }
            try store.ensureAvailable(oldBlob)
            let newKey = BlobCipher.randomKey()
            let newBlob = BlobID.random()
            let temporary = store.temporaryURL()
            defer { try? FileManager.default.removeItem(at: temporary) }
            let base = doneBytes
            try BlobCipher.reencryptFile(
                at: store.url(for: oldBlob), oldKey: SymmetricKey(data: oldKey), to: temporary, newKey: newKey
            ) { processed in
                progress?(Double(base + processed) / Double(totalBytes))
            }
            try store.commit(temporary, as: newBlob)

            var newThumbBlob: String?
            var newThumbKey: Data?
            if let thumbBlob = file.thumbBlobID, let thumbKey = file.thumbKey,
               let sealed = try? store.read(thumbBlob),
               let plain = try? BlobCipher.decrypt(sealed, key: SymmetricKey(data: thumbKey)) {
                let key = BlobCipher.randomKey()
                let id = BlobID.random()
                if (try? store.write(BlobCipher.encrypt(plain, key: key), id: id)) != nil {
                    newThumbBlob = id
                    newThumbKey = key.rawData
                }
            }

            let newBlobs = [newBlob, newThumbBlob].compactMap { $0 }
            do {
                let replaced = try save { () -> Bool in
                    guard var entry = index.entries[file.id], entry.blobID == oldBlob else { return false }
                    index.noteRemoved([oldBlob])
                    entry.blobID = newBlob
                    entry.key = newKey.rawData
                    entry.thumbBlobID = newThumbBlob
                    entry.thumbKey = newThumbKey
                    index.entries[file.id] = entry
                    return true
                }
                (replaced ? file.blobIDs : newBlobs).forEach { store.remove($0) }
            } catch {
                discard(newBlobs, writtenTo: store)
                throw error
            }
            doneBytes += file.size
            progress?(Double(doneBytes) / Double(totalBytes))
        }

        try requireNoConflicts()
        // From here to the end nothing else in this process folds an index into another: a
        // merge that took the old index now would take the new one's files with it.
        try withIndex { try Vault.inTurn {
            try catchUp()
            try requireNoIndexOfAnotherVault()
            do { try requireNoCopies(everywhere: true) } catch VaultError.deletionFailed { throw VaultError.combinationNotChanged }
            try checkFree(besides: try strays(besides: newKeys))
            let oldKeys = keys
            let leftovers = index.unretired
            guard _isPersisted, !index.isBlank else {
                // Nothing worth storing: only the keys change, and no index stays behind. What
                // is there goes only while it is what was read just now: a vault stored there
                // since, by another device, is not this one.
                if _isPersisted {
                    if let known = lastStored {
                        if Vault.retire(oldKeys, in: store, ifStill: known) == .changed { throw VaultError.changedElsewhere }
                    } else {
                        _ = Vault.retire(oldKeys, in: store)
                    }
                }
                keys = newKeys
                candidates = newCandidates
                _isPersisted = false
                lastStored = nil
                return
            }
            // An index an earlier attempt left under this very combination, and its key blob, are
            // replaced now. What is in another store is not written to, so its note stays. Until
            // they have been replaced the notes are kept as they are, and an otherwise empty vault
            // that still has one is not treated as having nothing to store.
            let link = Vault.link(for: newKeys)
            let others = (leftovers ?? []).filter { $0.linkLocator != link.locator || !isInCurrentStore($0) }

            // The new index is prepared first, so that the vault can note exactly what it is
            // about to write (where, and the hash of those bytes) before any of it exists. If
            // every later step fails, the note is already stored and the stray index is found
            // and removed when storage allows; nothing depends on a write made after the fault.
            // The new index names the one it is made from. Until that one is gone, entering the
            // new combination opens the old index, so there is one list of these files however
            // far the change got.
            // The key that opens the old index is not written into the new one. It goes into a
            // small blob of its own, found through the new combination and destroyed as soon as
            // the change is settled either way, so that it cannot outlast the change inside an
            // index that stays.
            let linkHolds = Vault.hash(oldKeys.indexKey.rawData)
            let device = _location == .local ? _environment.deviceID : nil
            var successor = index
            successor.unretired = others.isEmpty ? nil : others
            successor.supersedes = VaultIndex.Earlier(
                locator: oldKeys.locator, linkAt: _location, linkDevice: device, linkHolds: linkHolds
            )
            // Nothing older was ever stored under the new combination.
            successor.removed = nil
            let sealed = try BlobCipher.encrypt(try successor.encoded(), key: newKeys.indexKey)
            let note = VaultIndex.Leftover(
                stray: VaultIndex.Leftover.Stray(
                    locator: newKeys.locator, indexKey: newKeys.indexKey.rawData, stamp: Vault.hash(sealed)
                ),
                location: _location, device: device,
                linkLocator: link.locator, linkKey: link.key.rawData, linkHolds: linkHolds
            )
            // The note as it is kept once that index is not there: with what it takes to destroy
            // the key blob, and no key to an index.
            var keyOnly = note
            keyOnly.stray = nil
            index.unretired = others + [note]
            // Neither the key blob nor the new index is written over anything but what an earlier
            // attempt of this vault's left there, or a placeholder: a vault made under the new
            // combination since it was found free, or another vault's change to it, stays.
            let earlier = (leftovers ?? []).first {
                $0.stray?.locator == newKeys.locator && isInCurrentStore($0) && state(of: $0) == .stray
            }?.stray
            let vouched = Set((leftovers ?? []).filter { $0.linkLocator == link.locator && isInCurrentStore($0) }.map(\.linkHolds) + [linkHolds])
            var linkWritten = false
            do {
                try persist()
                let sealedKey = try BlobCipher.encrypt(oldKeys.indexKey.rawData, key: link.key)
                switch try Vault.linkState(link, in: store) {
                case .absent:
                    guard try store.create(sealedKey, id: link.locator) else { throw VaultError.combinationInUse }
                case .key(let held) where !vouched.contains(Vault.hash(held)):
                    throw VaultError.combinationInUse
                case .key, .retired, .damaged:
                    try store.write(sealedKey, id: link.locator)
                }
                linkWritten = true
                do {
                    let known = earlier?.stamp ?? Vault.placeholder(under: newKeys, in: store)
                    try Vault.create(sealed, under: newKeys.locator, in: store, over: known)
                } catch VaultError.changedElsewhere {
                    throw VaultError.combinationInUse
                }
            } catch {
                // The new index was not written. An index an earlier attempt left there is still
                // what it was, then, and keeps its note and the key blob that leads back from it.
                // Otherwise the note stays for as long as the blob may hold the key.
                if earlier != nil, !store.isAbsent(newKeys.locator) {
                    index.unretired = leftovers
                } else if !linkWritten || Vault.destroyLink(link, in: store) {
                    index.unretired = leftovers
                } else {
                    index.unretired = Vault.unique((leftovers ?? []) + [keyOnly])
                }
                try? persist()
                throw error
            }
            let oldStored = lastStored
            keys = newKeys
            lastStored = Vault.hash(sealed)
            index.unretired = successor.unretired
            // The old combination must stop opening a list of these files. Its note goes with it,
            // and the new index no longer needs to say where it came from. The old index goes
            // only while it is still the one the new index was made from: stored again since, or
            // taken away by something else, it is not this change's to remove, and what took it
            // may have taken the files along.
            if oldStored.map({ Vault.retire(oldKeys, in: store, ifStill: $0) == .gone }) ?? Vault.retire(oldKeys, in: store) {
                candidates = newCandidates
                index.removed = nil
                // The change is done. The mark on the new index is dropped only once the key
                // kept for it has been destroyed; otherwise it stays, and with it the reason to
                // try again at every save and at the next opening.
                if Vault.destroyLink(link, in: store) {
                    try? persist()
                } else {
                    index.supersedes = successor.supersedes
                }
                return
            }
            // It still does, so the change is taken back rather than leaving two combinations
            // that open the same files: the old index is current (every step above was saved to
            // it), and the one just written for the new combination is withdrawn.
            keys = oldKeys
            lastStored = oldStored
            // Withdrawn only while it is what was just written. Anything else there is not it.
            if Vault.retire(newKeys, in: store, ifStill: Vault.hash(sealed)) != .stuck {
                // The stray index is gone. The blob with the key to this index goes too; while it
                // cannot be, the note stays, and the attempt is repeated at every save.
                index.unretired = Vault.destroyLink(link, in: store) ? leftovers : Vault.unique((leftovers ?? []) + [keyOnly])
                try? persist()
                throw VaultError.combinationNotChanged
            }
            // Storage lets go of neither, so for now each combination opens an index. The note
            // stays: the stray one is removed after any later change, when the vault is next
            // opened, or when the change is tried again.
            index.unretired = others + [note]
            throw VaultError.bothCombinationsOpen
        } }
    }

    /// Makes the index stored under `keys` stop listing anything: it is removed, or, when it cannot
    /// be removed, replaced by an empty one. Returns false when neither worked.
    private static func retire(_ keys: VaultKeys, in store: BlobStore) -> Bool {
        if store.remove(keys.locator) { return true }
        guard let blank = try? BlobCipher.encrypt(VaultIndex(kind: .regular).encoded(), key: keys.indexKey) else { return false }
        return (try? store.write(blank, id: keys.locator)) != nil
    }

    /// The hash of a placeholder stored under `keys`: an index that stands for no vault, left
    /// where one could not be removed. Nil when nothing is there, or something else is.
    private static func placeholder(under keys: VaultKeys, in store: BlobStore) -> Data? {
        guard !store.isAbsent(keys.locator), let sealed = try? store.read(keys.locator),
              let index = try? decode(sealed, keys: keys), index.isBlank,
              store.conflicts(of: keys.locator).isEmpty else { return nil }
        return hash(sealed)
    }

    /// Stores an index where the vault has none yet. It is made there in a single step, and is
    /// never written over another: whatever turned up under the locator since it was looked at
    /// stays, and `changedElsewhere` is thrown. Only what hashes to `known` is written over: a
    /// placeholder, or an index of this vault's own that is being replaced.
    private static func create(_ sealed: Data, under locator: String, in store: BlobStore, over known: Data?) throws {
        if try store.create(sealed, id: locator) { return }
        guard let known, try store.replace(sealed, id: locator, expecting: known) else { throw VaultError.changedElsewhere }
    }

    private enum LeftoverState {
        /// Still the index the note was written for.
        case stray
        /// Nothing is there any more, or something else is: not this vault's to touch.
        case settled
        /// The store is not reachable from here (iCloud is away).
        case unreachable
        /// Something is there, but it cannot be read to tell what.
        case unknown
    }

    /// Whether a note is about the store the vault is in now. Call with the lock held.
    private func isInCurrentStore(_ leftover: VaultIndex.Leftover) -> Bool {
        leftover.location == _location && (_location == .cloud || leftover.device == _environment.deviceID)
    }

    /// What a note points at now. A locator can come to hold another vault, made later under that
    /// combination, so the stored bytes are compared with the hash taken when the note was written.
    private func state(of leftover: VaultIndex.Leftover) -> LeftoverState {
        // Only a key blob is left: there is no index to remove.
        guard let stray = leftover.stray else { return .settled }
        // Another device's own store cannot be looked into from here.
        if leftover.location == .local, leftover.device != _environment.deviceID { return .unreachable }
        guard let store = try? _environment.store(for: leftover.location) else { return .unreachable }
        if store.isAbsent(stray.locator) { return .settled }
        guard let sealed = try? store.read(stray.locator) else { return .unknown }
        return Vault.hash(sealed) == stray.stamp ? .stray : .settled
    }

    /// For a vault whose change of combination completed while the key kept for it could not be
    /// destroyed: tries again, and drops the mark from the index once it is gone. Call with the
    /// lock held.
    private func dropMark() {
        guard let mark = index.supersedes, Vault.settleLink(for: keys, mark: mark, in: _environment) == .done else { return }
        index.supersedes = nil
        try? persist()
    }

    /// Destroys the key blob a note refers to, if it still holds this vault's key. Nothing is left
    /// to do when it is gone, retired, or holds someone else's key (a later change to that
    /// combination, which is not this vault's to touch). Call with the lock held.
    private func retireLink(of leftover: VaultIndex.Leftover) -> LinkCleanup {
        if leftover.location == .local, leftover.device != _environment.deviceID { return .later }
        guard let store = try? _environment.store(for: leftover.location) else { return .later }
        let link = (locator: leftover.linkLocator, key: SymmetricKey(data: leftover.linkKey))
        let state: LinkState
        do {
            state = try Vault.linkState(link, in: store)
        } catch {
            // It is there and could not be read: it may still hold this vault's key.
            return .held
        }
        switch state {
        case .absent, .retired:
            return .done
        case .key(let key):
            guard Vault.hash(key) == leftover.linkHolds else { return .done }
            return Vault.destroyLink(link, in: store) ? .done : .held
        case .damaged:
            return .later
        }
    }

    /// Keeps a note while its key blob is not done with; one that may still hold the key also
    /// holds up deletion. The index is gone by now, so the note keeps no key to it: that key would
    /// open whatever vault is made under the combination next.
    private func settleLink(of leftover: VaultIndex.Leftover, into remaining: inout [VaultIndex.Leftover], allGone: inout Bool) {
        var leftover = leftover
        leftover.stray = nil
        switch retireLink(of: leftover) {
        case .done: break
        case .held:
            remaining.append(leftover)
            allGone = false
        case .later:
            remaining.append(leftover)
        }
    }

    /// Removes the indexes noted in `unretired` from storage, and forgets notes that no longer
    /// point at one. Returns false while a store that can be reached may still hold one. Call
    /// with the lock held.
    @discardableResult
    private func retireLeftovers() -> Bool {
        guard let leftovers = index.unretired, !leftovers.isEmpty else { return true }
        let (remaining, allGone) = retire(leftovers)
        if remaining != leftovers {
            index.unretired = remaining.isEmpty ? nil : remaining
            // If this cannot be saved the note outlives the index it was about, and is dropped
            // the next time, when it is found to point at nothing or at something else.
            if _isPersisted { try? persist() }
        }
        return allGone
    }

    /// Removes the indexes that `leftovers` note, and the key blobs kept for them. Returns the
    /// notes that are still needed, and false while a store that can be reached may still hold
    /// one of those indexes or keys. The notes can be any index's: the stores and this device
    /// are all that is used of the vault. Call with the lock held.
    private func retire(_ leftovers: [VaultIndex.Leftover]) -> (remaining: [VaultIndex.Leftover], allGone: Bool) {
        var remaining: [VaultIndex.Leftover] = []
        var allGone = true
        for leftover in leftovers {
            switch state(of: leftover) {
            case .settled:
                // The index is gone; a key blob that went with it may not have. The note stays
                // until it has.
                settleLink(of: leftover, into: &remaining, allGone: &allGone)
            case .unreachable:
                remaining.append(leftover)
            case .unknown:
                remaining.append(leftover)
                allGone = false
            case .stray:
                // Removed only while it is still that index: a vault can be made under the
                // combination at any moment, and is then not this vault's to touch.
                if let stray = leftover.stray, let store = try? _environment.store(for: leftover.location),
                   Vault.retire(
                       VaultKeys(locator: stray.locator, indexKey: SymmetricKey(data: stray.indexKey)), in: store, ifStill: stray.stamp
                   ) != .stuck {
                    settleLink(of: leftover, into: &remaining, allGone: &allGone)
                    continue
                }
                remaining.append(leftover)
                allGone = false
            }
        }
        return (Vault.unique(remaining), allGone)
    }

    /// An index that a change of combination left behind lists the vault's files as well, and
    /// goes on opening for as long as storage will not let it go. Before those files are
    /// replaced, every such index in the vault's store has to be gone, except one under `keys`,
    /// the combination the vault is about to get: that one is replaced with the files. Returns
    /// the locators of those that are still verifiably what was left; throws
    /// `bothCombinationsOpen` while there is one under another combination. Call with the lock
    /// held.
    private func strays(besides keys: VaultKeys) throws -> [String] {
        retireLeftovers()
        let left = (index.unretired ?? []).filter { isInCurrentStore($0) && $0.stray != nil && state(of: $0) != .settled }
        guard left.allSatisfy({ $0.stray?.locator == keys.locator }) else { throw VaultError.bothCombinationsOpen }
        return left.filter { state(of: $0) == .stray }.compactMap(\.stray?.locator)
    }

    /// Versions of an index that other devices stored at the same time go with it, or hold up
    /// what is done to the whole vault. Throws while one of them cannot be read (it may have to
    /// be downloaded), or is from a later version of the app: next to any index the vault's
    /// combination opens, in either store, and next to the index one of those only leads to.
    /// For a vault with nothing stored yet, which is about to become what those indexes are,
    /// the same goes for the indexes themselves. Nothing is changed by looking. Not to be called
    /// with the lock held.
    private func requireReadableVersions() throws {
        let (environment, persisted, reach) = withLock { (_environment, _isPersisted, places().map(\.keys)) }
        var seen = Set<String>()
        var all = reach.filter { seen.insert($0.locator).inserted }
        if !persisted {
            // A vault with nothing stored yet becomes whatever its combination leads to.
            for keys in all {
                if let original = try Vault.unfinishedChange(behind: keys, in: environment), seen.insert(original.locator).inserted {
                    all.append(original)
                }
            }
        }
        for keys in all {
            for store in [environment.local, environment.cloud].compactMap({ $0 }) {
                if !persisted, store.exists(keys.locator) { _ = try Vault.decode(try store.read(keys.locator), keys: keys) }
                for version in store.conflicts(of: keys.locator) {
                    guard let sealed = try? version.read() else { throw StoreError.downloadTimedOut }
                    _ = try Vault.inspect(sealed, keys: keys)
                }
            }
        }
    }

    /// Something a vault's combination opens can be an index that only leads to another vault:
    /// left by a change that was to give that vault this combination, and did not complete. It
    /// lists the other vault's files, which are not this one's to move, replace or delete, so
    /// it is never treated as a copy of this vault. Throws `changedElsewhere` while one is in
    /// reach, or while one cannot be told from a copy: opening the combination again makes one
    /// vault of the two, as it does for whoever enters it. Call with the lock held.
    private func requireNoIndexOfAnotherVault() throws {
        let store = try _environment.store(for: _location)
        for place in places() where !(place.store === store && place.keys.locator == keys.locator) {
            guard place.store.exists(place.keys.locator), (try? place.store.ensureAvailable(place.keys.locator, timeout: 5)) != nil,
                  let sealed = try? place.store.read(place.keys.locator),
                  let listed = try? Vault.decode(sealed, keys: place.keys), listed.supersedes != nil else { continue }
            let original: VaultKeys?
            do {
                original = try Vault.unfinishedChange(behind: place.keys, in: _environment)
            } catch {
                throw VaultError.changedElsewhere
            }
            if original != nil { throw VaultError.changedElsewhere }
        }
    }

    /// A vault that was reached through an index that only led to it knows its own keys, and not
    /// what its combination opens under the other installation secrets: a copy there would be
    /// left out of whatever is done to the whole vault. Throws `changedElsewhere` then: the
    /// vault is to be opened again, with its own combination. Call with the lock held.
    private func requireEveryCandidate() throws {
        guard candidates.count >= _environment.installSecrets.count else { throw VaultError.changedElsewhere }
    }

    /// Copies of the vault made under another installation secret are folded into it when it is
    /// opened, and their indexes removed. One that storage would not let go of then still lists
    /// the vault's blobs, and another may have been made since. Before those blobs are moved
    /// away, every such index in the vault's store has to be gone: it would go on listing data
    /// that is no longer there.
    ///
    /// Folds in what there is and removes it. Throws `deletionFailed` while one stays. Versions
    /// of a copy may have to be downloaded: not to be called with the lock held.
    private func absorbCopies() throws {
        let (store, others) = try withLock {
            (try _environment.store(for: _location), candidates.filter { $0.secret != installSecret })
        }
        for other in others where !store.isAbsent(other.keys.locator) {
            // While one of its versions cannot be read, the copy cannot be taken away.
            let versions = Vault.conflicts(of: other.keys, in: store)
            guard versions.count == store.conflicts(of: other.keys.locator).count else { throw StoreError.downloadTimedOut }
            try withIndex {
                try catchUp()
                guard try Vault.liveIndex(keys: other.keys, in: store) != nil else { return }
                // Stored by the merge itself.
                (index, lastStored) = try Vault.merge(
                    from: store, under: other.keys, into: store, under: keys, by: _environment.deviceID, versions: versions
                )
                _isPersisted = true
                // The versions are in the vault now, and need not keep their index from going.
                versions.forEach { $0.version.settle() }
                guard try Vault.liveIndex(keys: other.keys, in: store) == nil else { throw VaultError.deletionFailed }
            }
        }
    }

    /// Throws `deletionFailed` while another index that the vault's combination opens is still
    /// there: one under another installation secret in the vault's store or, with `everywhere`,
    /// any in either store. One that cannot be looked at counts as there. Call with the lock
    /// held.
    private func requireNoCopies(everywhere: Bool = false) throws {
        let store = try _environment.store(for: _location)
        for place in places() where !(place.store === store && place.keys.locator == keys.locator) {
            guard everywhere || place.store === store, !place.store.isAbsent(place.keys.locator) else { continue }
            guard place.store.exists(place.keys.locator) else { throw VaultError.deletionFailed }
            try place.store.ensureAvailable(place.keys.locator, timeout: 5)
            guard try Vault.liveIndex(keys: place.keys, in: place.store) == nil else { throw VaultError.deletionFailed }
        }
    }

    /// An index that a change of combination left behind lists the vault's blobs as well. Throws
    /// `deletionFailed` while one is in the vault's store and cannot be removed. Call with the
    /// lock held.
    private func requireNoStrays() throws {
        retireLeftovers()
        let stuck = (index.unretired ?? []).contains { isInCurrentStore($0) && $0.stray != nil && state(of: $0) != .settled }
        if stuck { throw VaultError.deletionFailed }
    }

    /// Moves the whole vault between this device and iCloud. Data is copied and checked before the
    /// originals are removed.
    ///
    /// A move to iCloud that cannot take the device's index away fails with the vault still on
    /// the device, and leaves what it stored in iCloud (see `hasCopyInCloud`).
    public func relocate(to destination: StorageLocation, progress: ((Double) -> Void)? = nil) throws {
        try asWhole { try move(to: destination, progress: progress) }
    }

    /// True for a vault kept on this device while its combination opens something in iCloud as
    /// well: the copy that a move to iCloud stored there and could not finish with, or a vault
    /// another device made under the combination. The next time the combination is opened with
    /// both in view, the two become one vault, kept in iCloud, so whoever was just told that a
    /// move failed should hear about this too.
    ///
    /// Reads what is stored in iCloud, which can wait for a download: not for the main thread.
    public var hasCopyInCloud: Bool {
        let (cloud, reach) = withLock {
            (_location == .local && _isPersisted ? _environment.cloud : nil, places().filter { $0.location == .cloud }.map(\.keys))
        }
        guard let cloud else { return false }
        return reach.contains { Vault.isTaken($0, in: cloud) }
    }

    private func move(to destination: StorageLocation, progress: ((Double) -> Void)?) throws {
        // Where the vault is comes first: one with nothing stored yet may have turned out to be
        // a vault that is kept elsewhere.
        try withIndex { try catchUp() }
        try requireNoConflicts()
        let source = try withLock { try environment.store(for: _location) }
        let target = try environment.store(for: destination)
        guard withLock({ _location != destination }) else { return }
        guard isPersisted else {
            withLock { _location = destination }
            return
        }
        // Nothing is moved that may be another vault's, or while part of this one is out of sight.
        try withLock {
            try requireEveryCandidate()
            try requireNoIndexOfAnotherVault()
        }
        // No other index may go on listing what is about to leave this store.
        try absorbCopies()
        try withLock {
            try requireNoCopies()
            try requireNoStrays()
        }

        // A copy of the vault can already be at the destination, left by an earlier move that
        // could take neither index away, and it may have been used since. It is never written
        // over. The two are folded together first, by the rules of a merge, so that nothing
        // either of them holds is lost.
        let arrived = try withIndex { () -> Bool in
            guard try Vault.liveIndex(keys: keys, in: target) != nil else { return false }
            if destination == .cloud {
                let merged = try Vault.merge(from: source, under: keys, into: target, under: keys, by: _environment.deviceID)
                // A move is done when the vault no longer opens where it was. If the device's
                // index could not be taken away, the vault stays on the device and the move is
                // reported as failed; iCloud now holds everything too, and knows which device
                // index it took in.
                guard try Vault.liveIndex(keys: keys, in: source) == nil else { throw VaultError.deletionFailed }
                (index, lastStored) = merged
                _location = .cloud
                return true
            }
            // The vault is in iCloud and the copy on the device: the copy is folded into the
            // vault, which then moves as usual. The copy has to be gone before that.
            (index, lastStored) = try Vault.merge(from: target, under: keys, into: source, under: keys, by: _environment.deviceID)
            guard try Vault.liveIndex(keys: keys, in: target) == nil else { throw VaultError.deletionFailed }
            return false
        }
        if arrived {
            progress?(1)
            return
        }

        // Everything of the vault that this move has put at the destination.
        var copied = Set<String>()
        // Copies an index at the destination still lists, should that index outlast a failed move.
        var listed = Set<String>()
        func bring(_ blob: String) throws {
            copied.insert(blob)
            try target.copy(blob, from: source)
        }
        do {
            // The bulk is copied without holding the vault up.
            let blobs = withLock { index.entries.values.flatMap(\.blobIDs) }
            for (offset, blob) in blobs.enumerated() {
                do {
                    try bring(blob)
                } catch {
                    // Deleted or replaced in the meantime: there is nothing to move.
                    guard withLock({ index.entries.values.contains { $0.blobIDs.contains(blob) } }) else { continue }
                    throw error
                }
                progress?(Double(offset + 1) / Double(blobs.count + 1))
            }
            try requireNoConflicts()
            try withIndex { try Vault.inTurn {
                // Another device may have changed the vault meanwhile, or made one at the
                // destination under the same combination, which is not written over.
                try catchUp()
                try requireNoIndexOfAnotherVault()
                guard try Vault.liveIndex(keys: keys, in: target) == nil else { throw VaultError.changedElsewhere }
                // A placeholder that could not be removed stands for no vault, and is written over.
                let placeholder = Vault.placeholder(under: keys, in: target)
                try requireNoCopies()
                try requireNoStrays()
                // Whatever was added or replaced while that ran follows now, with changes held
                // off, so the index published at the destination lists nothing that is not there.
                // So does what another move of the same vault, which did not get this far, took
                // away again on its way out.
                let current = Set(index.entries.values.flatMap(\.blobIDs))
                for blob in current where !copied.contains(blob) || !target.exists(blob) { try bring(blob) }
                let (origin, stored) = (_location, lastStored)
                // What a merge brought in where the vault was (see `VaultIndex.incoming`) is
                // about that store, and does not travel in the index: it goes with what is left
                // behind there. Except what a transfer that is under way here is storing: that
                // follows the vault when the transfer is done (see `settle`), and so does its note.
                let incoming = index.incoming
                let staging = (incoming ?? []).filter { Vault.isStaging($0.blob) }
                index.incoming = staging.isEmpty ? nil : staging
                _location = destination
                do {
                    // Made there, not written over a vault that arrived this very moment.
                    try persist(creating: true, over: placeholder)
                } catch {
                    (_location, lastStored) = (origin, stored)
                    index.incoming = incoming
                    throw error
                }
                let published = lastStored
                // The index goes from where the vault was only while it is still the one that
                // was just stored at the destination: stored again since, it holds something
                // the new one does not.
                let isGone = stored.map { source.remove(keys.locator, expecting: $0) } ?? source.remove(keys.locator)
                guard isGone || source.isAbsent(keys.locator) else {
                    // The vault stays where it was, and the move is reported as failed.
                    let isSame = stored == nil || (try? source.read(keys.locator)).map(Vault.hash) == stored
                    (_location, lastStored) = (origin, stored)
                    index.incoming = incoming
                    // A copy on the device is taken away again, while it is still the index that
                    // was just stored there: only this app writes there, and looking and removing
                    // are one step. If it will not go, its blobs stay with it: a second copy that
                    // is whole can be folded back in later, one that lists missing data cannot.
                    //
                    // A copy in iCloud stays. Another device may have opened it and saved to it
                    // by now, and iCloud can hand that over at any moment, as a new index or as
                    // a version next to the one that is there: nothing looked at here says it
                    // has not. It is whole, with all it lists (see below), and the two copies
                    // become one vault the next time the combination is opened, as any two do.
                    if destination == .local, published.map({ Vault.retire(keys, in: target, ifStill: $0) }) == .stuck { listed = current }
                    throw isSame ? VaultError.deletionFailed : VaultError.changedElsewhere
                }
                // What was deleted or replaced meanwhile is no part of the vault any more.
                copied.subtracting(current).forEach { target.remove($0) }
                incoming?.filter { !Vault.isStaging($0.blob) }.forEach { source.remove($0.blob) }
            } }
        } catch {
            // What an index at the destination lists stays there: this move's own, where it could
            // not be withdrawn, or one that another handle put there by moving the same vault or
            // by folding it into one that was there. While that index cannot be read, nothing is
            // taken from under it. None is stored between the look and the removal.
            let locator = withLock { keys }
            Vault.inTurn {
                if !target.isAbsent(locator.locator) {
                    // Nor from under a version of it that is still to be folded in.
                    if let published = try? Vault.storedIndex(keys: locator, in: target),
                       let kept = Vault.blobsKept(by: published, under: locator, in: target) {
                        listed.formUnion(kept)
                    } else {
                        listed = copied
                    }
                }
                copied.subtracting(listed).forEach { target.remove($0) }
            }
            throw error
        }
        copied.forEach { source.remove($0) }
        progress?(1)
    }

    /// Permanently deletes this vault and everything in it: every index its combination opens,
    /// under any installation secret and in either store, and all that they list.
    ///
    /// Everything that would go is read first. While any of it was written by a later version of
    /// the app, or cannot be read to tell, nothing is deleted. What is damaged past reading does
    /// not hold deletion up.
    ///
    /// Not done while iCloud is on its way (`awaitsCloud`): a copy kept there can't be reached
    /// yet and would outlive the deletion. A move to iCloud that failed half-way leaves one in
    /// each place, so finding the vault on the device doesn't settle that.
    public func destroy() throws {
        try exclusively {
            guard !withLock({ _environment.awaitsCloud }) else { throw VaultError.cloudNotReady }
            // Everything is looked at, and then removed only while it is still what was looked
            // at. When an index was stored again in between, by another handle or another device,
            // all that is left is looked at once more.
            var carried = Carried()
            for _ in 0..<3 {
                if try asWhole({ try erase(carrying: &carried) }) { return }
            }
            throw VaultError.changedElsewhere
        }
    }

    /// What a deletion that has to look again takes along from one pass to the next.
    private struct Carried {
        /// Blobs whose index is gone already and that are still there: storage would not let go
        /// of them, or an index that was still there listed them, or could not be read to tell.
        /// They go at the end, when no index is left. If they will not, the deletion is
        /// incomplete, and says so.
        var blobs: [(store: BlobStore, blobs: [String])] = []
        /// Set once part of the vault is gone: the copies that were still there at that point,
        /// by the name of their place, with the identities each answered to. From then on only
        /// those are deleted. Anything else found under the combination was made there since,
        /// and is another vault.
        var copies: [String: Set<String>]?
    }

    /// One pass of a deletion. Returns false when something that was looked at had changed by
    /// the time it was to go: what is left is still there, and whole.
    private func erase(carrying carried: inout Carried) throws -> Bool {
        // What other devices stored at the same time is folded in where that works, so
        // that what they added goes too.
        foldConflicts()
        // Versions that are still there go when their index does. They may have to be
        // downloaded, so they are read before the vault is held.
        let scanned = withLock { places() }
        var versions: [String: [Remnant]] = [:]
        for place in scanned {
            for version in place.store.conflicts(of: place.keys.locator) {
                guard let sealed = try? version.read() else { throw StoreError.downloadTimedOut }
                versions[Vault.name(of: place), default: []].append((try Vault.inspect(sealed, keys: place.keys), version.settle))
            }
        }
        // Deleted only if those are still the places the vault is in: what the
        // combination leads to can have changed while they were read, and the versions
        // next to the indexes it leads to now have not been looked at.
        // Nothing else in this process folds one of them into another meanwhile.
        return try withIndex {
            try Vault.inTurn { try eraseAll(with: versions, readFor: scanned.map(Vault.name(of:)), carrying: &carried) }
        }
    }

    /// Where an index of this vault can be: under its own keys or under what its combination
    /// opens with another installation secret, in a store within reach.
    private typealias Place = (secret: Data, keys: VaultKeys, store: BlobStore, location: StorageLocation)

    private static func name(of place: Place) -> String { place.location.rawValue + "/" + place.keys.locator }

    /// Every such place. Call with the lock held.
    private func places() -> [Place] {
        var seen = Set<String>()
        let all = ([(installSecret, keys)] + candidates.map { ($0.secret, $0.keys) }).filter { seen.insert($0.1.locator).inserted }
        let stores: [(BlobStore?, StorageLocation)] = [(_environment.local, .local), (_environment.cloud, .cloud)]
        return all.flatMap { secret, keys in
            stores.compactMap { store, location in store.map { (secret, keys, $0, location) } }
        }
    }

    /// A version of an index that is still next to it: what it holds (nil when it is damaged
    /// past reading), and how to tell storage that it is done with.
    private typealias Remnant = (index: VaultIndex?, settle: () -> Void)

    /// An index that goes with the vault, with everything that is stored of it.
    private struct Doomed {
        var place: Place
        /// Nil when it is damaged past reading.
        var index: VaultIndex?
        /// The hash of the stored bytes it was read from: it goes only while it is still those.
        var stamp: Data?
        var versions: [Remnant]

        var all: [VaultIndex] { [index].compactMap { $0 } + versions.compactMap(\.index) }
        /// Every blob that the index, or a version of it, lists, or notes as brought in.
        var blobs: [String] { all.flatMap { $0.entries.values.flatMap(\.blobIDs) + ($0.incoming ?? []).map(\.blob) } }
    }

    /// `versions` are the versions of each index that could not be folded into it, by the name
    /// of the place the index is in, read for the places in `scanned`. Returns false when those
    /// are not the places the vault is in any more, or an index was stored again after it was
    /// read here: nothing is deleted that such an index lists.
    ///
    /// Once part of the vault is gone, a pass deletes only what was there to be seen at that
    /// point (see `Carried`): the vault that the user chose to delete, and never one that has
    /// turned up under its combination since. It throws `changedElsewhere` for anything else.
    private func eraseAll(with versions: [String: [Remnant]], readFor scanned: [String], carrying carried: inout Carried) throws -> Bool {
        // What other devices added goes with it. What is stored has to be this vault, within reach
        // and readable: it is not deleted by an app too old to tell what it is. Only an index
        // that is damaged need not be read.
        var damaged = false
        do {
            try catchUp()
        } catch VaultError.corruptedIndex {
            damaged = true
        } catch is StoreError where _location == .local {
            // The device's own store cannot be looked into: what is in it is still there.
            throw VaultError.deletionFailed
        }
        guard places().map(Vault.name(of:)) == scanned else { return false }
        // Nothing is deleted that may be another vault's, or while part of this one is out of
        // sight.
        try requireEveryCandidate()
        try requireNoIndexOfAnotherVault()
        let store = try _environment.store(for: _location)
        let own: Place = (installSecret, keys, store, _location)
        // Every other index the combination opens would open again as this vault, and may hold
        // files of its own: a copy in the other store, left by a merge or a move that could not
        // remove it, or one made under another installation secret. They are only looked at here.
        // A store that cannot be looked into might hold one.
        var copies: [Doomed] = []
        for place in places() where !(place.store === store && place.keys.locator == keys.locator) {
            let locator = place.keys.locator
            guard !place.store.isAbsent(locator) else { continue }
            guard place.store.exists(locator) else { throw VaultError.deletionFailed }
            try place.store.ensureAvailable(locator, timeout: 5)
            let sealed = try place.store.read(locator)
            let listed = try Vault.inspect(sealed, keys: place.keys)
            if let chosen = carried.copies {
                // Not there when the vault's own index went, or not what was there then.
                guard let known = chosen[Vault.name(of: place)] else { throw VaultError.changedElsewhere }
                if let listed, known.isDisjoint(with: [listed.identity] + listed.formerIdentities) { throw VaultError.changedElsewhere }
            }
            copies.append(Doomed(place: place, index: listed, stamp: Vault.hash(sealed), versions: versions[Vault.name(of: place)] ?? []))
        }
        let remnants = Doomed(place: own, index: nil, stamp: nil, versions: versions[Vault.name(of: own)] ?? [])
        // Indexes left under another combination only repeat the one that notes them, so removing
        // them loses nothing. They go first, with the key blobs kept for them: if one stays,
        // nothing of the vault has changed.
        guard retireLeftovers() else { throw VaultError.deletionFailed }
        // The same goes for the key blob of a change of combination that completed while the
        // blob could not be destroyed: the mark on the index is the only record of it.
        if let mark = index.supersedes, Vault.settleLink(for: keys, mark: mark, in: _environment) == .held {
            throw VaultError.deletionFailed
        }
        // A copy has notes and a mark of its own, and so has a version of an index. Removed
        // without them, what they are about would stay behind, and go on opening.
        for other in [remnants] + copies {
            guard retire(Vault.unique(other.all.flatMap { $0.unretired ?? [] })).allGone else { throw VaultError.deletionFailed }
            for mark in other.all.compactMap(\.supersedes) where Vault.settleLink(for: other.place.keys, mark: mark, in: _environment) == .held {
                throw VaultError.deletionFailed
            }
        }
        // The index holds the names and every file's key, so once it is gone nothing of the
        // vault can be read. It is the first thing removed: if it cannot be, nothing has changed.
        // It goes while it is still the one that was read above. Stored again since, by another
        // device, it lists things that would stay behind: all of it is looked at once more.
        if _isPersisted {
            let known = damaged ? nil : lastStored
            let isGone = known.map { store.remove(keys.locator, expecting: $0) } ?? store.remove(keys.locator)
            if !isGone, !store.isAbsent(keys.locator) {
                if let known, (try? store.read(keys.locator)).map(Vault.hash) != known { return false }
                throw VaultError.deletionFailed
            }
        }
        remnants.versions.forEach { $0.settle() }
        // Blobs go last, once no index is left that lists them: also those of indexes that
        // went in an earlier pass.
        let held = index.entries.values.flatMap(\.blobIDs) + (index.incoming ?? []).map(\.blob)
        var doomed = carried.blobs + [(store: store, blobs: held + remnants.blobs)]
        for (number, copy) in copies.enumerated() {
            // A copy goes only while it is the index that was read above, like the vault's own.
            // One that something else took away meanwhile is gone all the same.
            var retirement = copy.stamp.map { Vault.retire(copy.place.keys, in: copy.place.store, ifStill: $0) }
            if retirement == .changed {
                let place = copy.place
                let sealed = try? place.store.read(place.keys.locator)
                let current = sealed.flatMap { try? Vault.decode($0, keys: place.keys) }
                if let current, current.isBlank, place.store.conflicts(of: place.keys.locator).isEmpty {
                    // Emptied by something else meanwhile: what is there stands for no vault.
                    retirement = .vanished
                } else {
                    // Stored again since: it lists things that have not been looked at, and that
                    // would stay behind. Of what the indexes that are gone by now listed, what an
                    // index that is still there lists stays, as it is at this moment, and
                    // everything in its store while one of those cannot be read. What stays, and
                    // what storage will not let go of, is taken along to the next pass.
                    carried.blobs = doomed.compactMap { (store, blobs) -> (store: BlobStore, blobs: [String])? in
                        var kept: Set<String>? = []
                        for other in copies[number...] where other.place.store === store {
                            let listed = Vault.blobsKept(under: other.place.keys, in: store)
                            kept = kept.flatMap { kept in listed.map { kept.union($0).union(other.blobs) } }
                        }
                        let left = blobs.filter { blob in
                            guard let kept, !kept.contains(blob) else { return true }
                            return !store.remove(blob)
                        }
                        return left.isEmpty ? nil : (store: store, blobs: left)
                    }
                    carried.copies = Dictionary(
                        copies[number...].map { other in
                            (Vault.name(of: other.place), Set(other.index.map { [$0.identity] + $0.formerIdentities } ?? []))
                        },
                        uniquingKeysWith: { first, _ in first }
                    )
                    // The deletion goes on with this copy only if it is that copy still, with
                    // something added. Another vault that was made in its place, or an index
                    // that only leads to another vault, is not what was to be deleted, and
                    // neither is whatever cannot be told from those.
                    var isThatCopy = false
                    if let current, let was = copy.index,
                       !Set([was.identity] + was.formerIdentities).isDisjoint(with: [current.identity] + current.formerIdentities) {
                        isThatCopy = current.supersedes == nil
                        if !isThatCopy {
                            do { isThatCopy = try Vault.unfinishedChange(behind: place.keys, in: _environment) == nil } catch {}
                        }
                    }
                    guard isThatCopy, let sealed, let current else {
                        // The vault's own index is gone. This handle is no vault any more, and
                        // does not become whatever the combination opens now.
                        index = VaultIndex(kind: .regular)
                        lastStored = nil
                        throw VaultError.changedElsewhere
                    }
                    index = current
                    keys = place.keys
                    installSecret = place.secret
                    _location = place.location
                    _isPersisted = true
                    lastStored = Vault.hash(sealed)
                    return false
                }
            }
            guard retirement != .stuck else {
                // That copy is still there and still opens, and those after it have not been
                // touched. What they list stays, so that they stay whole, and so does what the
                // versions next to them list, which are folded into them later; the rest goes.
                for (store, blobs) in doomed {
                    let kept = Set(copies[number...].filter { $0.place.store === store }.flatMap(\.blobs))
                    blobs.filter { !kept.contains($0) }.forEach { store.remove($0) }
                }
                // The vault goes on as what is left.
                if let survivor = copy.index {
                    index = survivor
                    keys = copy.place.keys
                    installSecret = copy.place.secret
                    _location = copy.place.location
                    _isPersisted = true
                    lastStored = nil
                } else {
                    index = VaultIndex(kind: .regular)
                    _isPersisted = false
                    lastStored = nil
                }
                throw VaultError.deletionFailed
            }
            // An index that could only be emptied still has its versions next to it.
            copy.versions.forEach { $0.settle() }
            doomed.append((copy.place.store, copy.blobs))
        }
        let left = doomed.flatMap { store, blobs in blobs.filter { !store.remove($0) } }
        index.entries.removeAll()
        index.kind = .regular
        index.name = nil
        index.pressureVaultConfigured = false
        index.unretired = nil
        index.supersedes = nil
        index.identity = BlobID.random()
        index.formerIdentities = []
        index.folded = nil
        index.removed = nil
        index.incoming = nil
        index.addedFromInbox = nil
        _isPersisted = false
        lastStored = nil
        if !left.isEmpty { throw VaultError.deletionIncomplete }
        return true
    }

    // MARK: Internals

    /// Writes the encrypted index. A regular vault with nothing in it is removed from disk instead.
    ///
    /// A vault that has nothing stored yet does not write its index over whatever is there: the
    /// index is made, in one step, only where there is none (see `Vault.create`). `creating`
    /// asks for the same where the vault is stored but not in this place, with `placeholder` as
    /// what may be written over there. A stored vault writes over the index it last saw there
    /// (see `lastStored`), and over no other: `changedElsewhere` when it has been stored since.
    private func persist(creating: Bool = false, over placeholder: Data? = nil) throws {
        let store = try _environment.store(for: _location)
        if index.isVacant {
            // Emptied, the vault is gone, even while its index stays to record cleanup. Whatever is
            // added under it next makes another vault, which must not answer to this one's names.
            index.identity = BlobID.random()
            index.formerIdentities = []
        }
        if index.isBlank {
            guard _isPersisted else { return }
            // Another device's version that is still to be folded in would go with it.
            let isAlone = _location == .local || store.conflicts(of: keys.locator).isEmpty
            // Removed only while it is what was last seen there, like any other write.
            if isAlone, lastStored.map({ store.remove(keys.locator, expecting: $0) }) ?? store.remove(keys.locator) {
                _isPersisted = false
                lastStored = nil
                return
            }
            // It could not be removed: at least it must not keep listing what was deleted. If it
            // was stored again since, the write below says so.
        }
        let sealed = try BlobCipher.encrypt(try index.encoded(), key: keys.indexKey)
        if creating {
            try Vault.create(sealed, under: keys.locator, in: store, over: placeholder)
        } else if !_isPersisted {
            try Vault.create(sealed, under: keys.locator, in: store, over: lastStored)
        } else if let known = lastStored {
            // Written over what was last seen there and nothing else: another handle of this
            // vault, or another device, may have stored it since. The caller looks again.
            guard try store.replace(sealed, id: keys.locator, expecting: known) else { throw VaultError.changedElsewhere }
        } else {
            try store.write(sealed, id: keys.locator)
        }
        lastStored = Vault.hash(sealed)
        _isPersisted = true
    }

    /// Brings the vault up to date with what is stored, where other devices write too (in iCloud)
    /// and so can another handle of the same vault in this process (in either store). A change
    /// is always made to that and never to an older list, which would drop what they added. What
    /// is in memory here is never ahead of what was stored, so nothing is lost by taking over
    /// what is there.
    ///
    /// A vault that has nothing stored yet has no index to call its own. Its combination is
    /// looked up the way an opening does, in both stores and under every installation secret,
    /// and the vault becomes what an opening would find now: a vault, several copies folded
    /// into one, or the vault that an index there only leads to. Something may have been stored
    /// since it was opened, and not only where its own index would go.
    ///
    /// Throws, and changes nothing, when what is there cannot be read or is not this vault any
    /// more. `rivals` are versions stored at the same time as what is there, about to be folded
    /// into it: with this vault's own index among them, another vault's index in its place is
    /// not the end of this one. Call with the lock held.
    private func catchUp(among rivals: [VaultIndex] = []) throws {
        guard _isPersisted else {
            if let found = try Vault.find(candidates, in: _environment) {
                adopt(found)
            } else {
                // A placeholder that could not be removed stands for no vault. Its index is
                // written over that, while it is still that.
                lastStored = (try? _environment.store(for: _location)).flatMap { Vault.placeholder(under: keys, in: $0) }
            }
            return
        }
        let store: BlobStore
        switch _location {
        case .cloud:
            guard let cloud = _environment.cloud else { return }
            store = cloud
        case .local:
            store = _environment.local
        }
        guard !store.isAbsent(keys.locator) else {
            throw _location == .cloud && BlobStore.isAbsent(store.root) ? StoreError.cloudUnavailable : VaultError.changedElsewhere
        }
        try store.ensureAvailable(keys.locator, timeout: 5)
        let sealed = try store.read(keys.locator)
        let stamp = Vault.hash(sealed)
        guard stamp != lastStored else { return }
        let stored: VaultIndex
        do {
            stored = try Vault.decode(sealed, keys: keys)
        } catch VaultError.corruptedIndex where _location == .local {
            // On the device only this app writes, so an index that no longer reads there is
            // damaged, not ahead. What is in memory is the best there is of it, and the change
            // at hand stores that over the damaged one.
            lastStored = stamp
            return
        }
        let own = [index.identity] + index.formerIdentities
        func isThisVault(_ other: VaultIndex) -> Bool { !Set([other.identity] + other.formerIdentities).isDisjoint(with: own) }
        guard isThisVault(stored) || rivals.contains(where: isThisVault) else { throw VaultError.changedElsewhere }
        index = stored
        lastStored = stamp
    }

    private func requireFolder(_ id: String?) throws {
        guard let id else { return }
        guard let entry = index.entries[id], entry.isFolder else { throw VaultError.invalidDestination }
    }

    /// Changes the index and writes it to storage. The change is made to what is stored now. If
    /// writing fails the change is taken back, so what is in memory never runs ahead of what is
    /// stored. Otherwise a later, unrelated save would record a change whose data had already
    /// been thrown away.
    ///
    /// Looking at what is stored, changing it and writing it back are one step as far as anyone
    /// else can tell. Handles of the same vault in this process take turns at it (see `withIndex`),
    /// and the index is written only over the one the change was made to, or made only where
    /// there was none (see `persist`). If it was stored in between all the same, by another
    /// device or from inside this very save, what is there is taken in and the change is made
    /// again, to that. `change` can therefore run more than once.
    private func save<T>(_ change: () throws -> T) throws -> T {
        try withIndex {
            var repeats = 0
            while true {
                try catchUp()
                let before = index
                let result: T
                do {
                    result = try change()
                } catch {
                    index = before
                    throw error
                }
                do {
                    try persist()
                } catch VaultError.changedElsewhere where repeats < 4 {
                    index = before
                    repeats += 1
                    continue
                } catch {
                    index = before
                    throw error
                }
                if index.unretired != nil { retireLeftovers() }
                if index.supersedes != nil { dropMark() }
                return result
            }
        }
    }

    /// A lock for each stored index, shared by every handle in this process, whichever store
    /// object it reaches the index through. Taken after a handle's own lock, never before it.
    private static func gate(for locator: String, in store: BlobStore) -> NSRecursiveLock {
        let name = store.root.standardizedFileURL.path + "/" + locator
        gatesLock.lock()
        defer { gatesLock.unlock() }
        if let gate = gates[name] { return gate }
        let gate = NSRecursiveLock()
        gates[name] = gate
        return gate
    }

    private static var gates: [String: NSRecursiveLock] = [:]
    private static let gatesLock = NSLock()

    /// Blobs are written before the lock is taken. If the vault has moved to another store since
    /// (iCloud arrived, or it was relocated), they follow it. Call with the lock held.
    private func settle(_ blobs: [String], writtenTo store: BlobStore) throws {
        let current = try _environment.store(for: _location)
        // A change that is made a second time finds them where the first try put them.
        for id in blobs where current === store || !store.isAbsent(id) || !current.exists(id) {
            try current.take(id, from: store)
        }
    }

    /// Removes blobs the index does not (or no longer) mention.
    private func discard(_ blobs: [String], writtenTo store: BlobStore) {
        let current = withLock { try? _environment.store(for: _location) }
        for id in blobs {
            store.remove(id)
            if let current, current !== store { current.remove(id) }
        }
    }

    private func uniqueName(_ name: String, in parentID: String?, excluding id: String?) -> String {
        Vault.uniqueName(name, in: parentID, excluding: id, among: index.entries)
    }

    private static func uniqueName(
        _ name: String, in parentID: String?, excluding id: String?, among entries: [String: VaultEntry]
    ) -> String {
        let taken = Set(entries.values.filter { $0.parentID == parentID && $0.id != id }.map { $0.name.lowercased() })
        guard taken.contains(name.lowercased()) else { return name }
        let ext = (name as NSString).pathExtension
        let stem = (name as NSString).deletingPathExtension
        var counter = 2
        while true {
            let candidate = ext.isEmpty ? "\(stem) \(counter)" : "\(stem) \(counter).\(ext)"
            if !taken.contains(candidate.lowercased()) { return candidate }
            counter += 1
        }
    }

    static func sanitized(_ name: String) throws -> String {
        let cleaned = name
            .replacingOccurrences(of: "/", with: "-")
            .replacingOccurrences(of: ":", with: "-")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty, cleaned != ".", cleaned != ".." else { throw VaultError.invalidName }
        return String(cleaned.prefix(200))
    }

    private static func verify(blobAt url: URL, key: SymmetricKey, expected: SHA256.Digest, size: Int64) throws {
        let reader = try BlobCipher.Reader(url: url, key: key)
        guard reader.plainSize == size else { throw VaultError.verificationFailed }
        var hash = SHA256()
        for index in 0..<reader.chunkCount {
            try autoreleasepool { hash.update(data: try reader.chunk(index)) }
        }
        guard hash.finalize() == expected else { throw VaultError.verificationFailed }
    }

    /// Runs an operation that must not overlap with another of its kind; see `operations`.
    private func exclusively<T>(_ body: () throws -> T) rethrows -> T {
        operations.lock()
        defer { operations.unlock() }
        return try body()
    }

    /// Runs what is done to the vault as a whole: a move, a change of combination, a deletion.
    /// One of them runs at a time for a vault, whichever handle asks. What the combination
    /// leads to is settled before it begins: a vault with nothing stored yet can turn out to
    /// be another vault altogether, kept in another place, and everything that follows has to
    /// be about that one.
    ///
    /// Settling that folds indexes together, and can carry files from the device into iCloud.
    /// Before any of it, the versions next to every index it could touch are read (see
    /// `requireReadableVersions`): an operation that is going to be refused for one of them is
    /// refused with everything where it was.
    private func asWhole<T>(_ body: () throws -> T) throws -> T {
        try exclusively {
            try requireReadableVersions()
            try withIndex { if !_isPersisted { try catchUp() } }
            let turn = withLock { (try? _environment.store(for: _location)).map { Vault.gate(for: "whole/" + keys.locator, in: $0) } }
            turn?.lock()
            defer { turn?.unlock() }
            return try body()
        }
    }

    private func withLock<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    /// As `withLock`, for what looks at the stored index and then writes or removes it: the
    /// gate of that index is held as well, so that no other handle of the vault stores it in
    /// between.
    private func withIndex<T>(_ body: () throws -> T) rethrows -> T {
        try withLock {
            let gate = (try? _environment.store(for: _location)).map { Vault.gate(for: keys.locator, in: $0) }
            gate?.lock()
            defer { gate?.unlock() }
            return try body()
        }
    }
}

extension SymmetricKey {
    var rawData: Data { withUnsafeBytes { Data($0) } }
}

// MARK: - Sorting and filtering

public extension Array where Element == VaultEntry {
    /// Sorts entries for display. Folders always come first.
    func sorted(by key: SortKey, ascending: Bool) -> [VaultEntry] {
        // The kind of a file is worked out from its name. That is done once per item here, not
        // twice for every comparison the sort makes.
        let kinds = key == .type ? map { $0.category.rawValue + "." + $0.fileExtension } : []
        return indices.sorted { i, j in
            let a = self[i], b = self[j]
            if a.isFolder != b.isFolder { return a.isFolder }
            let order: ComparisonResult
            switch key {
            case .name:
                order = a.name.localizedStandardCompare(b.name)
            case .date:
                order = a.createdAt == b.createdAt ? .orderedSame : (a.createdAt < b.createdAt ? .orderedAscending : .orderedDescending)
            case .size:
                order = a.size == b.size ? .orderedSame : (a.size < b.size ? .orderedAscending : .orderedDescending)
            case .type:
                order = kinds[i].compare(kinds[j])
            }
            if order == .orderedSame {
                return a.name.localizedStandardCompare(b.name) == .orderedAscending
            }
            return ascending ? order == .orderedAscending : order == .orderedDescending
        }
        .map { self[$0] }
    }
}

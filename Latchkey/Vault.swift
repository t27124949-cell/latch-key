import Foundation
import CryptoKit
import LocalAuthentication
import Security
import CommonCrypto
import AppKit
import Observation
import UniformTypeIdentifiers

// MARK: - Basic types

nonisolated struct VaultItem: Codable, Identifiable, Hashable {
    var id: UUID
    var path: String        // "photo.jpg" or "Taxes/2025/form.pdf"
    var size: Int64
    var added: Double       // timeIntervalSinceReferenceDate
}

nonisolated enum VaultError: Error, LocalizedError {
    case crypto
    case upgrade

    var errorDescription: String? {
        switch self {
        case .crypto:
            return "The vault data could not be read, or it has been changed."
        case .upgrade:
            return "The vault could not be upgraded to the new format. Your old files were left exactly as they were."
        }
    }
}

// MARK: - Touch ID / password check

nonisolated enum Auth {
    /// Touch ID, with the Mac password as the fallback.
    static func verify(reason: String) async -> Bool {
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else { return false }
        do {
            return try await ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        } catch {
            return false
        }
    }

    /// Same check, but hands back the approved context so the Keychain can reuse it
    /// (one Touch ID prompt instead of two).
    static func verifyContext(reason: String) async -> sending LAContext? {
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else { return nil }
        do {
            let ok = try await ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            return ok ? ctx : nil
        } catch {
            return nil
        }
    }
}

// MARK: - Vault key in the Keychain

nonisolated enum KeyProtection {
    case none       // no vault key stored yet
    case standard   // ordinary Keychain item
    case touchID    // reading it needs Touch ID or the Mac password
}

nonisolated enum KeyLookup {
    case found(SymmetricKey)
    case notFound
    case denied     // the Keychain refused: cancelled, failed, or no prompt allowed
}

/// The vault key lives in the "data protection" Keychain with an access control that
/// requires Touch ID or the Mac password to read it. That needs the app to be signed with the
/// Keychain Sharing capability. If it is not available, Latchkey falls back to a normal
/// Keychain item (exactly how it worked before) and Settings says which mode is active.
nonisolated enum KeyStore {
    static let service = "com.avwenagha.latchkey"
    static let account = "vault-key"

    // MARK: Queries

    /// The old kind of item: a normal Keychain entry with no Touch ID requirement.
    private static func legacyBase() -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecUseDataProtectionKeychain as String: false]
    }

    /// The new kind of item: data protection Keychain, gated by an access control.
    private static func protectedBase(name: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: name,
         kSecUseDataProtectionKeychain as String: true]
    }

    private static func makeAccess() -> SecAccessControl? {
        SecAccessControlCreateWithFlags(nil,
                                        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                        .userPresence,      // Touch ID, or the Mac password
                                        nil)
    }

    // MARK: Protected item

    private static func addProtected(_ data: Data) -> OSStatus {
        guard let access = makeAccess() else { return errSecParam }
        var q = protectedBase(name: account)
        q[kSecAttrAccessControl as String] = access
        q[kSecValueData as String] = data
        return SecItemAdd(q as CFDictionary, nil)
    }

    private static func readProtected(context: LAContext?) -> KeyLookup {
        var q = protectedBase(name: account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        if let context { q[kSecUseAuthenticationContext as String] = context }
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        switch status {
        case errSecSuccess:
            if let data = out as? Data, data.count == 32 { return .found(SymmetricKey(data: data)) }
            return .notFound
        case errSecUserCanceled, errSecAuthFailed, errSecInteractionNotAllowed:
            return .denied
        default:
            return .notFound    // not there, or protected storage is not available in this build
        }
    }

    /// Checks that the protected item exists without ever showing a prompt.
    private static func protectedExists() -> Bool {
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        var q = protectedBase(name: account)
        q[kSecReturnAttributes as String] = true
        q[kSecUseAuthenticationContext as String] = ctx
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    // MARK: Old item

    private static func readLegacy() -> Data? {
        var q = legacyBase()
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data, data.count == 32 else { return nil }
        return data
    }

    private static func legacyExists() -> Bool {
        var q = legacyBase()
        q[kSecReturnAttributes as String] = true
        var out: CFTypeRef?
        return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess
    }

    private static func storeLegacy(_ data: Data) -> Bool {
        SecItemDelete(legacyBase() as CFDictionary)
        var q = legacyBase()
        q[kSecValueData as String] = data
        return SecItemAdd(q as CFDictionary, nil) == errSecSuccess
    }

    /// Removes the old unprotected copy. If that ever took the new item with it, put it back.
    private static func removeLegacy(keeping data: Data) {
        SecItemDelete(legacyBase() as CFDictionary)
        if !protectedExists() { _ = addProtected(data) }
    }

    // MARK: Public

    /// Finds the key. An old unprotected key is moved into the protected item automatically,
    /// and the old copy is only removed after the new one has been read back successfully.
    static func load(context: LAContext?) -> KeyLookup {
        switch readProtected(context: context) {
        case .found(let key): return .found(key)
        case .denied: return .denied
        case .notFound: break
        }
        guard let data = readLegacy() else { return .notFound }
        migrateToProtected(data, context: context)
        return .found(SymmetricKey(data: data))
    }

    private static func migrateToProtected(_ data: Data, context: LAContext?) {
        guard addProtected(data) == errSecSuccess else { return }   // not available here: keep the old item
        if case .found(let check) = readProtected(context: context) {
            let readBack = check.withUnsafeBytes { Data($0) }
            if readBack == data {
                removeLegacy(keeping: data)
                return
            }
        }
        // Could not prove the new copy works: undo it and keep the old one.
        SecItemDelete(protectedBase(name: account) as CFDictionary)
    }

    static func create() -> SymmetricKey? {
        let key = SymmetricKey(size: .bits256)
        let data = key.withUnsafeBytes { Data($0) }
        return store(data) ? key : nil
    }

    static func store(_ data: Data) -> Bool {
        var status = addProtected(data)
        if status == errSecDuplicateItem {
            SecItemDelete(protectedBase(name: account) as CFDictionary)
            status = addProtected(data)
            if status != errSecSuccess { return false }
        }
        if status == errSecSuccess {
            removeLegacy(keeping: data)
            return true
        }
        return storeLegacy(data)    // protected storage is not available: behave as before
    }

    static func protection() -> KeyProtection {
        if protectedExists() { return .touchID }
        if legacyExists() { return .standard }
        return .none
    }

    /// Tries to save and delete a throwaway protected item, so Settings can show why
    /// Touch ID protection is unavailable (for example -34018 means Keychain Sharing is missing).
    static func probeProtectedSupport() -> OSStatus {
        guard let access = makeAccess() else { return errSecParam }
        let probe = protectedBase(name: "probe")
        SecItemDelete(probe as CFDictionary)
        var q = probe
        q[kSecAttrAccessControl as String] = access
        q[kSecValueData as String] = Data([0])
        let status = SecItemAdd(q as CFDictionary, nil)
        SecItemDelete(probe as CFDictionary)
        return status
    }
}

// MARK: - Wrapping the vault key with a passphrase

/// A small file kept inside the vault folder: the vault key, locked with a key made from a passphrase.
/// A copy of the vault folder plus the passphrase is enough to recover on any Mac, with no Keychain.
nonisolated enum KeyWrap {
    static let magic = Data("LKK1".utf8)
    static let rounds: UInt32 = 600_000         // PBKDF2-HMAC-SHA256

    static func derive(passphrase: String, salt: Data, rounds: UInt32) -> SymmetricKey? {
        let phrase = passphrase.precomposedStringWithCanonicalMapping
        let saltBytes = [UInt8](salt)
        var derived = [UInt8](repeating: 0, count: 32)
        let status = CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                                          phrase, phrase.utf8.count,
                                          saltBytes, saltBytes.count,
                                          CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                                          rounds,
                                          &derived, derived.count)
        guard status == Int32(kCCSuccess) else { return nil }
        return SymmetricKey(data: derived)
    }

    static func wrap(_ key: SymmetricKey, passphrase: String) throws -> Data {
        let salt = SymmetricKey(size: .bits128).withUnsafeBytes { Data($0) }
        guard let kek = derive(passphrase: passphrase, salt: salt, rounds: rounds) else { throw VaultError.crypto }
        var header = magic
        header.append(salt)
        var big = rounds.bigEndian
        header.append(Data(bytes: &big, count: 4))
        let raw = key.withUnsafeBytes { Data($0) }
        let box = try AES.GCM.seal(raw, using: kek, authenticating: header)
        guard let combined = box.combined else { throw VaultError.crypto }
        return header + combined
    }

    static func unwrap(_ file: Data, passphrase: String) throws -> SymmetricKey {
        let blob = Data(file)
        guard blob.count > 24, Data(blob.prefix(4)) == magic else { throw VaultError.crypto }
        let header = Data(blob.prefix(24))
        let salt = Data(header[4..<20])
        let count = header.suffix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard count >= 100_000, count <= 5_000_000 else { throw VaultError.crypto }
        guard let kek = derive(passphrase: passphrase, salt: salt, rounds: count) else { throw VaultError.crypto }
        let box = try AES.GCM.SealedBox(combined: Data(blob.dropFirst(24)))
        let raw = try AES.GCM.open(box, using: kek, authenticating: header)
        guard raw.count == 32 else { throw VaultError.crypto }
        return SymmetricKey(data: raw)
    }
}

// MARK: - File encryption (AES-256-GCM, 1 MB chunks)

nonisolated enum Crypto {
    static let chunk = 1_048_576
    static let magic = Data("LKV1".utf8)

    private static func counter(_ i: UInt64) -> Data {
        var v = i.bigEndian
        return Data(bytes: &v, count: 8)
    }

    static func encryptFile(from src: URL, to dst: URL, key: SymmetricKey) throws {
        FileManager.default.createFile(atPath: dst.path, contents: nil)
        let input = try FileHandle(forReadingFrom: src)
        let output = try FileHandle(forWritingTo: dst)
        defer { try? input.close(); try? output.close() }
        try output.write(contentsOf: magic)
        var index: UInt64 = 0
        while true {
            guard let data = try input.read(upToCount: chunk), !data.isEmpty else { break }
            let box = try AES.GCM.seal(data, using: key, authenticating: counter(index))
            guard let combined = box.combined else { throw VaultError.crypto }
            var len = UInt32(combined.count).bigEndian
            try output.write(contentsOf: Data(bytes: &len, count: 4))
            try output.write(contentsOf: combined)
            index += 1
        }
    }

    static func decryptFile(from src: URL, to dst: URL, key: SymmetricKey) throws {
        let input = try FileHandle(forReadingFrom: src)
        defer { try? input.close() }
        guard let head = try input.read(upToCount: 4), head == magic else { throw VaultError.crypto }
        FileManager.default.createFile(atPath: dst.path, contents: nil)
        let output = try FileHandle(forWritingTo: dst)
        defer { try? output.close() }
        var index: UInt64 = 0
        while true {
            guard let lenData = try input.read(upToCount: 4), lenData.count == 4 else { break }
            let len = lenData.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            guard len > 0, len <= UInt32(chunk + 64),
                  let combined = try input.read(upToCount: Int(len)),
                  combined.count == Int(len) else { throw VaultError.crypto }
            let box = try AES.GCM.SealedBox(combined: combined)
            let plain = try AES.GCM.open(box, using: key, authenticating: counter(index))
            try output.write(contentsOf: plain)
            index += 1
        }
    }

    /// Decrypts into memory only, so nothing readable is written to disk.
    static func decryptToData(from src: URL, key: SymmetricKey) throws -> Data {
        let input = try FileHandle(forReadingFrom: src)
        defer { try? input.close() }
        guard let head = try input.read(upToCount: 4), head == magic else { throw VaultError.crypto }
        var result = Data()
        var index: UInt64 = 0
        while true {
            guard let lenData = try input.read(upToCount: 4), lenData.count == 4 else { break }
            let len = lenData.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            guard len > 0, len <= UInt32(chunk + 64),
                  let combined = try input.read(upToCount: Int(len)),
                  combined.count == Int(len) else { throw VaultError.crypto }
            let box = try AES.GCM.SealedBox(combined: combined)
            result.append(try AES.GCM.open(box, using: key, authenticating: counter(index)))
            index += 1
        }
        return result
    }

    /// Streams the decrypted contents of an old-format vault file, piece by piece (used to upgrade the vault).
    static func forEachPlainChunk(from src: URL, key: SymmetricKey, _ body: (Data) throws -> Void) throws {
        let input = try FileHandle(forReadingFrom: src)
        defer { try? input.close() }
        guard let head = try input.read(upToCount: 4), head == magic else { throw VaultError.crypto }
        var index: UInt64 = 0
        while true {
            guard let lenData = try input.read(upToCount: 4), lenData.count == 4 else { break }
            let len = lenData.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            guard len > 0, len <= UInt32(chunk + 64),
                  let combined = try input.read(upToCount: Int(len)),
                  combined.count == Int(len) else { throw VaultError.crypto }
            let box = try AES.GCM.SealedBox(combined: combined)
            try body(try AES.GCM.open(box, using: key, authenticating: counter(index)))
            index += 1
        }
    }
}

// MARK: - In-app preview (never written to disk)

struct VaultPreview: Identifiable {
    enum Kind {
        case image(Data)
        case pdf(Data)
        case text(String)
    }
    let id = UUID()
    var name: String
    var kind: Kind
}

// MARK: - The vault

@MainActor @Observable
final class Vault {
    var isUnlocked = false
    var items: [VaultItem] = []
    var status = ""
    var busy = false
    var uiUnlocked = false      // the Latchkey window itself (vault, apps and settings)
    var preview: VaultPreview?      // a file being shown inside Latchkey, held in memory only
    var passphraseBackupExists = false
    var legacyCopies: [URL] = []        // old-format copies kept after the upgrade
    var keyProtection: KeyProtection = .none
    var protectionIssue = ""   // e.g. " (error -34018)" when Touch ID key protection is unavailable

    @ObservationIgnored private var key: SymmetricKey?
    @ObservationIgnored private var idleTimer: Timer?
    @ObservationIgnored private var lastActivity = Date.distantPast
    @ObservationIgnored private var tempDirs: [URL] = []
    @ObservationIgnored private var container: VaultContainer?
    @ObservationIgnored private var upgradeNote = ""

    init() {
        // A crash or force quit can leave decrypted copies behind: remove them now.
        Vault.removeLeftoverTempFiles()
        NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel, .mouseMoved]) { [weak self] event in
            MainActor.assumeIsolated { self?.noteActivity() }
            return event
        }
        NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.lockVault()
                Vault.removeLeftoverTempFiles()
            }
        }
    }

    private static var tempRoot: URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("Latchkey-Open", isDirectory: true)
    }

    /// Removes every temporary decrypted copy, including folders made by older versions.
    private static func removeLeftoverTempFiles() {
        let fm = FileManager.default
        try? fm.removeItem(at: tempRoot)
        let tmp = fm.temporaryDirectory
        if let names = try? fm.contentsOfDirectory(atPath: tmp.path) {
            for name in names where name.hasPrefix("Latchkey-") {
                try? fm.removeItem(at: tmp.appendingPathComponent(name))
            }
        }
    }

    static var root: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let url = base.appendingPathComponent("Latchkey/Vault", isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private var containerURL: URL { Self.root.appendingPathComponent("vault.lkc") }
    private var legacyIndexURL: URL { Self.root.appendingPathComponent("index.lk") }

    /// True if there is a vault on disk, in the new single-file format or the old folder format.
    private var hasVaultData: Bool {
        let fm = FileManager.default
        return fm.fileExists(atPath: containerURL.path) || fm.fileExists(atPath: legacyIndexURL.path)
    }

    // MARK: Lock / unlock

    /// Touch ID for the whole Latchkey window (vault, apps and settings).
    func unlockApp() async {
        guard let ctx = await Auth.verifyContext(reason: "Unlock Latchkey") else {
            status = "Not unlocked."
            return
        }
        uiUnlocked = true
        status = ""
        await unlock(skipAuth: true, context: ctx)
        resetIdle()
    }

    func unlock(skipAuth: Bool = false, context: LAContext? = nil) async {
        guard !isUnlocked else { return }
        var ctx = context
        if !skipAuth {
            guard let verified = await Auth.verifyContext(reason: "Unlock your Latchkey vault") else {
                status = "Not unlocked."
                return
            }
            ctx = verified
        }
        let vaultExists = hasVaultData
        switch KeyStore.load(context: ctx) {
        case .found(let existing):
            key = existing
        case .notFound:
            if !vaultExists, let fresh = KeyStore.create() {
                key = fresh
            } else {
                status = "The vault key is missing from the Keychain. In Settings, restore it with your recovery passphrase, or import your saved recovery key."
                return
            }
        case .denied:
            status = "Latchkey could not read the vault key. Unlock again and approve Touch ID or your Mac password."
            return
        }
        guard let unlockedKey = key else { return }
        do {
            try await openStorage(key: unlockedKey)
        } catch {
            key = nil
            if case VaultError.upgrade = error {
                status = error.localizedDescription
            } else {
                status = "Could not open the vault: \(error.localizedDescription) If this vault came from a backup, restore its key in Settings."
            }
            return
        }
        isUnlocked = true
        status = upgradeNote
        upgradeNote = ""
        refreshProtection()
        resetIdle()
    }

    /// Locks the vault only. The rest of the window stays open.
    func lockVault() {
        key = nil
        items = []
        isUnlocked = false
        preview = nil
        container?.close()
        container = nil
        for dir in tempDirs { try? FileManager.default.removeItem(at: dir) }
        tempDirs = []
        if !uiUnlocked {
            idleTimer?.invalidate()
            idleTimer = nil
        }
    }

    /// Locks everything: the vault and the whole Latchkey window.
    func lock() {
        uiUnlocked = false
        lockVault()
    }

    func resetIdle() {
        idleTimer?.invalidate()
        let defaults = UserDefaults.standard
        let minutes = defaults.object(forKey: "autoLockMinutes") == nil ? 5 : defaults.integer(forKey: "autoLockMinutes")
        guard minutes > 0, isUnlocked || uiUnlocked else { return }
        idleTimer = Timer.scheduledTimer(withTimeInterval: Double(minutes) * 60, repeats: false) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                if self.busy {
                    self.resetIdle()        // never lock in the middle of a long job
                } else {
                    self.lock()
                }
            }
        }
    }

    /// Typing, clicking or scrolling inside Latchkey counts as being here, so it does not lock on you.
    private func noteActivity() {
        guard isUnlocked || uiUnlocked else { return }
        let now = Date()
        guard now.timeIntervalSince(lastActivity) > 2 else { return }
        lastActivity = now
        resetIdle()
    }

    // MARK: Storage

    /// Opens the vault container, upgrading an old-format vault first if there is one.
    private func openStorage(key: SymmetricKey) async throws {
        let fm = FileManager.default
        let root = Self.root

        if !fm.fileExists(atPath: containerURL.path), fm.fileExists(atPath: legacyIndexURL.path) {
            busy = true
            status = "Upgrading your vault to a single encrypted container. Your old files are kept until you delete them."
            do {
                let count = try await Task.detached(priority: .userInitiated) { () throws -> Int in
                    try Vault.migrateLegacy(root: root, key: key)
                }.value
                upgradeNote = "Vault upgraded: \(count) file\(count == 1 ? "" : "s") moved into one encrypted container. The old copy is kept as a safety net. Check your files, then delete it in Settings."
            } catch {
                busy = false
                throw VaultError.upgrade
            }
            busy = false
        } else if fm.fileExists(atPath: containerURL.path), fm.fileExists(atPath: legacyIndexURL.path) {
            Vault.setAsideLegacyFiles(root: root)       // left over from an interrupted upgrade
        }

        if fm.fileExists(atPath: containerURL.path) {
            container = try VaultContainer.open(at: containerURL, key: key)
        } else {
            container = try VaultContainer.create(at: containerURL, key: key)
        }
        items = container?.items ?? []
    }

    /// Copies every file of an old-format vault into a new container, proves each copy matches
    /// byte for byte, and only then swaps it in and sets the old files aside. Nothing old is deleted.
    private nonisolated static func migrateLegacy(root: URL, key: SymmetricKey) throws -> Int {
        let fm = FileManager.default
        let blob = try Data(contentsOf: root.appendingPathComponent("index.lk"))
        let plain = try AES.GCM.open(try AES.GCM.SealedBox(combined: blob), using: key)
        let oldItems = try JSONDecoder().decode([VaultItem].self, from: plain)

        let temp = root.appendingPathComponent("vault.lkc.tmp")
        try? fm.removeItem(at: temp)
        let container = try VaultContainer.create(at: temp, key: key)
        do {
            for item in oldItems {
                let src = root.appendingPathComponent(item.id.uuidString + ".lk")
                _ = try container.stage(path: item.path, id: item.id, added: item.added) { emit in
                    try Crypto.forEachPlainChunk(from: src, key: key, emit)
                }
            }
            try container.commitStaged()

            guard container.items.count == oldItems.count else { throw VaultError.crypto }
            for item in oldItems {
                let src = root.appendingPathComponent(item.id.uuidString + ".lk")
                var hasher = SHA256()
                try Crypto.forEachPlainChunk(from: src, key: key) { hasher.update(data: $0) }
                guard try container.digest(of: item) == Data(hasher.finalize()) else { throw VaultError.crypto }
            }
        } catch {
            container.close()
            try? fm.removeItem(at: temp)
            throw error
        }
        container.close()

        try fm.moveItem(at: temp, to: root.appendingPathComponent("vault.lkc"))
        setAsideLegacyFiles(root: root)
        return oldItems.count
    }

    /// Moves the old per-file vault into a "Legacy-<date>" folder. Nothing is deleted.
    private nonisolated static func setAsideLegacyFiles(root: URL) {
        let fm = FileManager.default
        let names = ((try? fm.contentsOfDirectory(atPath: root.path)) ?? []).filter { $0.hasSuffix(".lk") }
        guard !names.isEmpty else { return }
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        let folder = root.appendingPathComponent("Legacy-" + formatter.string(from: Date()), isDirectory: true)
        try? fm.createDirectory(at: folder, withIntermediateDirectories: true)
        for name in names {
            try? fm.moveItem(at: root.appendingPathComponent(name), to: folder.appendingPathComponent(name))
        }
    }

    // MARK: Add

    func add(_ urls: [URL], trashOriginals: Bool) async {
        guard let container = self.container, !urls.isEmpty else { return }
        resetIdle()
        busy = true
        status = "Encrypting..."

        let result: ([VaultItem], [URL], [String], String?) = await Task.detached(priority: .userInitiated) { () -> ([VaultItem], [URL], [String], String?) in
            var newItems: [VaultItem] = []
            var finished: [URL] = []
            var failed: [String] = []
            let fm = FileManager.default

            for top in urls {
                var isDir: ObjCBool = false
                guard fm.fileExists(atPath: top.path, isDirectory: &isDir) else { continue }

                var files: [(URL, String)] = []
                if isDir.boolValue {
                    let name = top.lastPathComponent
                    if let en = fm.enumerator(at: top, includingPropertiesForKeys: [.isRegularFileKey]) {
                        while let next = en.nextObject() {
                            guard let f = next as? URL else { continue }
                            let v = try? f.resourceValues(forKeys: [.isRegularFileKey])
                            if v?.isRegularFile == true {
                                let rel = f.pathComponents.dropFirst(top.pathComponents.count).joined(separator: "/")
                                files.append((f, name + "/" + rel))
                            }
                        }
                    }
                } else {
                    files.append((top, top.lastPathComponent))
                }

                var allOK = true
                for (file, rel) in files {
                    do {
                        newItems.append(try container.stage(file: file, as: rel))
                    } catch {
                        allOK = false
                        failed.append(rel)
                    }
                }
                if allOK { finished.append(top) }
            }

            // Everything becomes part of the vault in one safe step.
            do {
                try container.commitStaged()
            } catch {
                container.discardStaged()
                return ([], [], failed, error.localizedDescription)
            }
            return (newItems, finished, failed, nil)
        }.value

        busy = false
        if let message = result.3 {
            status = "Could not save to the vault: \(message)"
            return
        }
        items = container.items

        // Only touch the originals after the encrypted copies and the index are safely saved.
        if trashOriginals {
            for url in result.1 { try? FileManager.default.trashItem(at: url, resultingItemURL: nil) }
        }

        var message = "Locked \(result.0.count) file\(result.0.count == 1 ? "" : "s") in the vault."
        if trashOriginals && !result.1.isEmpty { message += " Originals moved to the Trash: empty the Trash to finish." }
        if !result.2.isEmpty { message += " Could not encrypt: \(result.2.joined(separator: ", "))." }
        status = message
    }

    // MARK: Open

    private enum PreviewCategory { case image, pdf, text }
    private static let previewLimit: Int64 = 50 * 1_048_576
    private static let textLimit: Int64 = 2 * 1_048_576

    private static func category(for name: String) -> PreviewCategory? {
        let ext = (name as NSString).pathExtension.lowercased()
        guard !ext.isEmpty, let type = UTType(filenameExtension: ext) else { return nil }
        if type.conforms(to: .pdf) { return .pdf }
        if type.conforms(to: .image) { return .image }
        if type.conforms(to: .text) { return .text }
        return nil
    }

    /// Images, PDFs and text open in a preview inside Latchkey and never touch the disk.
    /// Anything else (or anything too large) opens as a temporary copy in its normal app.
    func open(_ item: VaultItem) async {
        guard let container = self.container else { return }
        resetIdle()
        guard let category = Self.category(for: item.path),
              item.size <= (category == .text ? Self.textLimit : Self.previewLimit) else {
            await openInApp(item)
            return
        }

        busy = true
        status = "Decrypting..."
        let data: Data
        do {
            data = try await Task.detached { () throws -> Data in try container.readAll(item) }.value
        } catch {
            busy = false
            status = "Could not open: \(error.localizedDescription)"
            return
        }
        busy = false
        guard isUnlocked else { return }        // the vault was locked while decrypting: drop it

        let name = (item.path as NSString).lastPathComponent
        switch category {
        case .image:
            if NSImage(data: data) != nil {
                preview = VaultPreview(name: name, kind: .image(data))
                status = ""
            } else {
                await openInApp(item)
            }
        case .pdf:
            preview = VaultPreview(name: name, kind: .pdf(data))
            status = ""
        case .text:
            if let text = String(data: data, encoding: .utf8) {
                preview = VaultPreview(name: name, kind: .text(text))
                status = ""
            } else {
                await openInApp(item)
            }
        }
    }

    /// Decrypts a temporary copy to disk and opens it in the file's normal app.
    func openInApp(_ item: VaultItem) async {
        guard let container = self.container else { return }
        resetIdle()
        let fm = FileManager.default
        let dir = Self.tempRoot.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let dest = dir.appendingPathComponent((item.path as NSString).lastPathComponent)
        do {
            try fm.createDirectory(at: Self.tempRoot, withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
            try fm.createDirectory(at: dir, withIntermediateDirectories: false,
                                   attributes: [.posixPermissions: 0o700])
            tempDirs.append(dir)
            try await Task.detached { () throws -> Void in try container.write(item, to: dest) }.value
            NSWorkspace.shared.open(dest)
            status = "Opened a temporary copy. It is deleted when the vault locks or Latchkey quits."
        } catch {
            try? fm.removeItem(at: dir)
            status = "Could not open: \(error.localizedDescription)"
        }
    }

    // MARK: Restore (take out of the vault)

    func restore(_ selected: [VaultItem], to folder: URL) async {
        guard let container = self.container else { return }
        resetIdle()
        busy = true
        status = "Restoring..."
        let fm = FileManager.default
        var restored = Set<UUID>()
        var failed = 0

        for item in selected {
            var dest = folder.appendingPathComponent(item.path)
            try? fm.createDirectory(at: dest.deletingLastPathComponent(), withIntermediateDirectories: true)
            if fm.fileExists(atPath: dest.path) {
                let ext = dest.pathExtension
                let base = dest.deletingPathExtension().lastPathComponent
                let dir = dest.deletingLastPathComponent()
                var n = 1
                repeat {
                    let name = ext.isEmpty ? "\(base) (restored \(n))" : "\(base) (restored \(n)).\(ext)"
                    dest = dir.appendingPathComponent(name)
                    n += 1
                } while fm.fileExists(atPath: dest.path)
            }
            let target = dest
            do {
                try await Task.detached { () throws -> Void in try container.write(item, to: target) }.value
                restored.insert(item.id)
            } catch {
                try? fm.removeItem(at: target)
                failed += 1
            }
        }

        // Take the restored files out of the vault.
        let done = restored
        if !done.isEmpty {
            do {
                try await Task.detached { () throws -> Void in try container.delete(done) }.value
            } catch {
                failed += 0         // the files were restored; they simply stay listed if removal failed
            }
        }
        items = container.items
        busy = false
        status = "Restored \(restored.count) file\(restored.count == 1 ? "" : "s") to \(folder.lastPathComponent)."
            + (failed > 0 ? " \(failed) failed." : "")
    }

    // MARK: Delete

    func delete(_ selected: [VaultItem]) async {
        guard let container = self.container else { return }
        resetIdle()
        busy = true
        status = "Deleting..."
        let ids = Set(selected.map { $0.id })
        do {
            try await Task.detached { () throws -> Void in try container.delete(ids) }.value
            status = "Deleted \(selected.count) file\(selected.count == 1 ? "" : "s") from the vault."
        } catch {
            status = "Could not delete: \(error.localizedDescription)"
        }
        items = container.items
        busy = false
    }

    // MARK: Recovery without the Keychain

    private var keyringURL: URL { Self.root.appendingPathComponent("keyring.lkr") }

    /// True if this key really opens the vault. Used before any key is stored.
    private func canOpenVault(with key: SymmetricKey) -> Bool {
        let fm = FileManager.default
        if fm.fileExists(atPath: containerURL.path) {
            return VaultContainer.canOpen(at: containerURL, key: key)
        }
        // An old-format vault that has not been upgraded yet.
        guard let blob = try? Data(contentsOf: legacyIndexURL),
              let box = try? AES.GCM.SealedBox(combined: blob),
              (try? AES.GCM.open(box, using: key)) != nil else { return false }
        return true
    }

    /// Saves a passphrase-protected copy of the vault key inside the vault folder.
    func setRecoveryPassphrase(_ passphrase: String) async -> String {
        guard let key = self.key else { return "Unlock the vault first." }
        guard passphrase.count >= 12 else { return "Use at least 12 characters." }
        resetIdle()
        let url = keyringURL
        do {
            try await Task.detached { () throws -> Void in
                let blob = try KeyWrap.wrap(key, passphrase: passphrase)
                try blob.write(to: url, options: .atomic)
            }.value
            passphraseBackupExists = true
            return "Passphrase backup saved inside the vault folder."
        } catch {
            return "Could not save the passphrase backup."
        }
    }

    // MARK: Recovery code

    /// A random code with 125 bits of strength, shown to the person once: XXXXX-XXXXX-XXXXX-XXXXX-XXXXX.
    /// Letters that look alike (I, O) and the digits 0 and 1 are left out so it is easy to copy by hand.
    nonisolated static func makeRecoveryCode() -> String {
        let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")       // 32 symbols, so every byte maps evenly
        let bytes = SymmetricKey(size: .bits256).withUnsafeBytes { Array($0) }
        let chars = bytes.prefix(25).map { alphabet[Int($0) % alphabet.count] }
        let groups = stride(from: 0, to: 25, by: 5).map { String(chars[$0..<($0 + 5)]) }
        return groups.joined(separator: "-")
    }

    /// Capital letters and digits only, so dashes, spaces and lower case do not matter when typing a code.
    nonisolated static func normalizeCode(_ text: String) -> String {
        String(text.uppercased().filter { $0.isLetter || $0.isNumber })
    }

    /// Locks the vault key with the code and saves it next to the vault. The code itself is never stored.
    func saveRecoveryCode(_ code: String) async -> Bool {
        guard let key = self.key else { return false }
        resetIdle()
        let normalized = Vault.normalizeCode(code)
        let url = keyringURL
        do {
            try await Task.detached { () throws -> Void in
                let blob = try KeyWrap.wrap(key, passphrase: normalized)
                try blob.write(to: url, options: .atomic)
            }.value
            passphraseBackupExists = true
            return true
        } catch {
            return false
        }
    }

    /// Tries what was typed as it is (an old passphrase) and then as a recovery code.
    private func unwrapKeyring(_ file: Data, typed: String) async -> SymmetricKey? {
        var tries = [typed]
        let cleaned = Vault.normalizeCode(typed)
        if !cleaned.isEmpty, cleaned != typed { tries.append(cleaned) }
        for attempt in tries {
            do {
                let found = try await Task.detached { () throws -> SymmetricKey in
                    try KeyWrap.unwrap(file, passphrase: attempt)
                }.value
                return found
            } catch {
                continue
            }
        }
        return nil
    }

    /// Tests a passphrase against the saved passphrase backup. Nothing is changed.
    func checkRecoveryPassphrase(_ passphrase: String) async -> String {
        guard let file = try? Data(contentsOf: keyringURL) else { return "There is no recovery code yet." }
        guard let candidate = await unwrapKeyring(file, typed: passphrase) else {
            return "That code is wrong, or the backup file is damaged."
        }
        let candidateBytes = candidate.withUnsafeBytes { Data($0) }
        if let current = self.key {
            let currentBytes = current.withUnsafeBytes { Data($0) }
            return currentBytes == candidateBytes
                ? "Correct. This code can restore your vault key."
                : "That code opens the backup, but the backup holds a different key from the one your vault uses now. Make a new recovery code."
        }
        return canOpenVault(with: candidate)
            ? "Correct. This code can restore your vault key."
            : "That code opens the backup, but its key does not open this vault."
    }

    /// Rebuilds the Keychain key from the passphrase backup. Nothing is changed unless the key opens the vault.
    func restoreKey(fromPassphrase passphrase: String) async -> String {
        guard let file = try? Data(contentsOf: keyringURL) else {
            return "No recovery code was found in this vault's folder."
        }
        guard let restored = await unwrapKeyring(file, typed: passphrase) else {
            return "That code is wrong, or the backup file is damaged."
        }
        if hasVaultData, !canOpenVault(with: restored) {
            return "That passphrase gives a key that does not open this vault. Nothing was changed."
        }
        guard KeyStore.store(restored.withUnsafeBytes { Data($0) }) else {
            return "Could not save the key to the Keychain."
        }
        lockVault()
        refreshProtection()
        return "Key restored. Unlock the vault to continue."
    }

    /// Copies the vault container (already encrypted) and the passphrase backup, if there is one.
    func backUp(to folder: URL) async -> String {
        resetIdle()
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HHmm"
        let dest = folder.appendingPathComponent("Latchkey Vault Backup " + formatter.string(from: Date()), isDirectory: true)
        let source = Self.root
        let hasKeyring = passphraseBackupExists
        let hasContainer = FileManager.default.fileExists(atPath: containerURL.path)
        busy = true
        let failure: String? = await Task.detached { () -> String? in
            let fm = FileManager.default
            do {
                try fm.createDirectory(at: dest, withIntermediateDirectories: true)
                let names: [String]
                if hasContainer {
                    names = ["vault.lkc", "keyring.lkr"]
                } else {
                    // Not upgraded yet: copy the old-format files.
                    names = try fm.contentsOfDirectory(atPath: source.path).filter { !$0.hasPrefix("Legacy-") }
                }
                for name in names {
                    let from = source.appendingPathComponent(name)
                    if fm.fileExists(atPath: from.path) {
                        try fm.copyItem(at: from, to: dest.appendingPathComponent(name))
                    }
                }
                return nil
            } catch {
                return error.localizedDescription
            }
        }.value
        busy = false
        if let failure { return "Backup failed: \(failure)" }
        var message = "Backed up to \(dest.lastPathComponent)."
        if !hasKeyring {
            message += " Set a recovery passphrase too, or this backup cannot be opened without your recovery key."
        }
        return message
    }

    /// Replaces an EMPTY vault with a backup. It never overwrites a vault that has files in it.
    func restoreBackup(from folder: URL) async -> String {
        guard isUnlocked, items.isEmpty else {
            return "Unlock the vault first. Restore only works into an empty vault, and this one has files."
        }
        let fm = FileManager.default
        let hasContainer = fm.fileExists(atPath: folder.appendingPathComponent("vault.lkc").path)
        let hasOldFormat = fm.fileExists(atPath: folder.appendingPathComponent("index.lk").path)
        guard hasContainer || hasOldFormat else {
            return "That folder does not look like a Latchkey vault backup."
        }

        lockVault()                         // closes the empty container
        let root = Self.root
        let failure: String? = await Task.detached { () -> String? in
            let fm = FileManager.default
            do {
                // The empty vault (and its passphrase file) is replaced by the backup's.
                try? fm.removeItem(at: root.appendingPathComponent("vault.lkc"))
                try? fm.removeItem(at: root.appendingPathComponent("keyring.lkr"))
                for name in try fm.contentsOfDirectory(atPath: folder.path) where !name.hasPrefix("Legacy-") {
                    let target = root.appendingPathComponent(name)
                    if !fm.fileExists(atPath: target.path) {
                        try fm.copyItem(at: folder.appendingPathComponent(name), to: target)
                    }
                }
                return nil
            } catch {
                return error.localizedDescription
            }
        }.value
        if let failure { return "Restore failed: \(failure)" }
        refreshProtection()
        return "Backup copied in. Unlock the vault. If it asks for the key, restore it with your recovery passphrase."
    }

    /// Deletes the old-format copy kept after the upgrade.
    func deleteLegacyCopies() async -> String {
        let urls = legacyCopies
        let allGone: Bool = await Task.detached { () -> Bool in
            var ok = true
            for url in urls {
                do { try FileManager.default.removeItem(at: url) } catch { ok = false }
            }
            return ok
        }.value
        refreshProtection()
        return allGone ? "Deleted the old copy." : "Could not delete all of the old copy."
    }

    // MARK: Key protection status

    func refreshProtection() {
        keyProtection = KeyStore.protection()
        passphraseBackupExists = FileManager.default.fileExists(atPath: keyringURL.path)
        legacyCopies = ((try? FileManager.default.contentsOfDirectory(at: Self.root, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.lastPathComponent.hasPrefix("Legacy-") }
        if keyProtection == .standard {
            let status = KeyStore.probeProtectedSupport()
            protectionIssue = status == errSecSuccess ? "" : " (error \(status))"
        } else {
            protectionIssue = ""
        }
    }

    // MARK: Recovery key

    func recoveryKey() async -> String? {
        guard let ctx = await Auth.verifyContext(reason: "Show your Latchkey recovery key") else { return nil }
        let k: SymmetricKey
        if let inMemory = key {
            k = inMemory
        } else if case .found(let loaded) = KeyStore.load(context: ctx) {
            k = loaded
        } else {
            return nil
        }
        return k.withUnsafeBytes { Data($0) }.base64EncodedString()
    }

    func importRecoveryKey(_ text: String) -> Bool {
        let cleaned = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = Data(base64Encoded: cleaned), data.count == 32 else { return false }
        // Never store a key that does not open the existing vault.
        if hasVaultData, !canOpenVault(with: SymmetricKey(data: data)) {
            return false
        }
        let ok = KeyStore.store(data)
        if ok { lockVault(); refreshProtection() }
        return ok
    }
}

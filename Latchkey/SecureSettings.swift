import Foundation
import CryptoKit
import Security
import Observation

// MARK: - What is stored

/// The settings that decide whether apps are protected. Anything that could switch protection
/// off lives here instead of in plain UserDefaults.
/// When an unlocked app asks for Touch ID again.
nonisolated enum RelockMode: String, Codable, CaseIterable, Sendable {
    case windowsClosed      // when its last window is closed or minimized, or the app is hidden
    case switchAway         // about a second after you switch to another app
    case afterMinutes       // after you have not used it for a set time
    case screenSleep        // only when the Mac sleeps, the screen locks, or the app quits
}

nonisolated struct CustomApp: Codable, Equatable, Hashable, Sendable {
    var id: String       // bundle identifier
    var name: String
    var path: String
}

nonisolated struct LatchkeySettings: Codable, Equatable {
    var counter: UInt64 = 0          // goes up on every save, so old copies can be spotted
    var lockedApps: [String] = []
    var pausedApps: [String] = []
    var appLockEnabled = true
    var seededRecommended = false
    var customApps: [CustomApp] = []    // apps added by hand with "Add app..."
    var relockMode: RelockMode = .windowsClosed
    var relockMinutes = 15
    var relockOnSpaceSwitch = false     // lock apps again when you swipe to another Space
    var guardEnabled = false            // background guard that restarts Latchkey if it is force-quit

    init() {}

    enum CodingKeys: String, CodingKey {
        case counter, lockedApps, pausedApps, appLockEnabled, seededRecommended, customApps
        case relockMode, relockMinutes, relockOnSpaceSwitch, guardEnabled
    }

    /// Files saved by older versions lack some fields, so anything missing gets its default.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        counter = try c.decodeIfPresent(UInt64.self, forKey: .counter) ?? 0
        lockedApps = try c.decodeIfPresent([String].self, forKey: .lockedApps) ?? []
        pausedApps = try c.decodeIfPresent([String].self, forKey: .pausedApps) ?? []
        appLockEnabled = try c.decodeIfPresent(Bool.self, forKey: .appLockEnabled) ?? true
        seededRecommended = try c.decodeIfPresent(Bool.self, forKey: .seededRecommended) ?? false
        customApps = try c.decodeIfPresent([CustomApp].self, forKey: .customApps) ?? []
        relockMode = try c.decodeIfPresent(RelockMode.self, forKey: .relockMode) ?? .windowsClosed
        relockMinutes = try c.decodeIfPresent(Int.self, forKey: .relockMinutes) ?? 15
        relockOnSpaceSwitch = try c.decodeIfPresent(Bool.self, forKey: .relockOnSpaceSwitch) ?? false
        guardEnabled = try c.decodeIfPresent(Bool.self, forKey: .guardEnabled) ?? false
    }
}

// MARK: - Keychain helper (no Touch ID needed: this must work at login)

nonisolated enum SettingsKeychain {
    static let service = "com.avwenagha.latchkey"

    enum Lookup {
        case found(Data)
        case notFound
        case failed
    }

    private static func query(_ account: String, dataProtection: Bool) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account,
         kSecUseDataProtectionKeychain as String: dataProtection]
    }

    static func read(_ account: String) -> Lookup {
        // Protected Keychain first (needs the Keychain Sharing capability), then the normal one.
        var q = query(account, dataProtection: true)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        if SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data { return .found(d) }

        q = query(account, dataProtection: false)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        out = nil
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecSuccess, let d = out as? Data { return .found(d) }
        return status == errSecItemNotFound ? .notFound : .failed
    }

    @discardableResult
    static func write(_ account: String, _ data: Data) -> Bool {
        var add = query(account, dataProtection: true)
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        var status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecDuplicateItem {
            status = SecItemUpdate(query(account, dataProtection: true) as CFDictionary,
                                   [kSecValueData as String: data] as CFDictionary)
        }
        if status == errSecSuccess {
            // Remove any older, less protected copy, but never end up with neither.
            SecItemDelete(query(account, dataProtection: false) as CFDictionary)
            if case .found = read(account) { return true }
            _ = SecItemAdd(add as CFDictionary, nil)
            return true
        }

        // Protected Keychain not available in this build: use the normal one.
        let q = query(account, dataProtection: false)
        if SecItemUpdate(q as CFDictionary, [kSecValueData as String: data] as CFDictionary) == errSecSuccess {
            return true
        }
        var legacy = q
        legacy[kSecValueData as String] = data
        return SecItemAdd(legacy as CFDictionary, nil) == errSecSuccess
    }
}

// MARK: - The store

/// Keeps the settings in a file that is signed (HMAC-SHA256) with a key held in the Keychain,
/// with a counter in the Keychain so an older copy cannot be put back.
/// If the file is changed, deleted or rolled back, Latchkey restores the last good copy
/// (or safe defaults) and says so in Settings.
@MainActor @Observable
final class SecureSettings {
    static let shared = SecureSettings()

    private(set) var values = LatchkeySettings()
    private(set) var tamperNotice = ""
    private(set) var isProtected = false

    @ObservationIgnored private var key: SymmetricKey?
    @ObservationIgnored private let mainURL: URL
    @ObservationIgnored private let backupURL: URL

    private static let plainKey = "latchkeySettingsPlain"
    private static let oldKeys = ["lockedApps", "pausedApps", "appLockEnabled", "seededRecommendedV1"]

    private init() {
        let fm = FileManager.default
        let dir = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Latchkey", isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        mainURL = dir.appendingPathComponent("settings.lk")
        backupURL = dir.appendingPathComponent("settings.lk.bak")
        loadKey()
        load()
        if !isProtected && tamperNotice.isEmpty {
            tamperNotice = "Latchkey could not use the Keychain, so its settings are not tamper-protected right now. If macOS asked for your password, choose Always Allow next time, then restart Latchkey."
        }
    }

    // MARK: Changing settings

    func update(_ change: (inout LatchkeySettings) -> Void) {
        var next = values
        change(&next)
        guard next != values else { return }
        next.counter = values.counter + 1
        values = next
        if key != nil { persist(backup: true) } else { savePlain() }
    }

    func clearNotice() { tamperNotice = "" }

    /// Called every few seconds: if the file on disk no longer matches what we know is right, put it back.
    func repairIfNeeded() {
        guard isProtected, key != nil else { return }
        if let onDisk = readFile(mainURL), onDisk == values { return }
        tamperNotice = "Latchkey's saved settings were changed outside the app. Latchkey put them back."
        persist(backup: false)
    }

    // MARK: Loading

    private func loadKey() {
        switch SettingsKeychain.read("settings-key") {
        case .found(let data) where data.count == 32:
            key = SymmetricKey(data: data)
        case .notFound:
            let fresh = SymmetricKey(size: .bits256)
            let data = fresh.withUnsafeBytes { Data($0) }
            key = SettingsKeychain.write("settings-key", data) ? fresh : nil
        default:
            key = nil       // Keychain not usable right now: run without protection this time
        }
    }

    private func load() {
        guard key != nil else { loadUnprotected(); return }

        var stored: UInt64?
        switch SettingsKeychain.read("settings-counter") {
        case .found(let d):
            if d.count == 8 { stored = d.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) } }
        case .notFound:
            stored = nil
        case .failed:
            key = nil
            loadUnprotected()
            return
        }

        isProtected = true
        guard let stored else { firstRun(); return }

        if let main = readFile(mainURL), main.counter >= stored {
            values = main
            return
        }
        if let backup = readFile(backupURL), backup.counter + 1 >= stored {
            values = backup
            values.counter = stored
            tamperNotice = "Latchkey's saved settings were changed outside the app. The last good copy was restored. Check the Apps tab."
        } else {
            values = safeDefaults()
            values.counter = stored
            tamperNotice = "Latchkey's saved settings were changed or lost, so they were reset to safe defaults. Check the Apps tab."
        }
        persist(backup: false)
    }

    /// First run with protection: bring over the old plain settings, then delete them.
    private func firstRun() {
        values = oldValues()
        values.counter = 0
        if persist(backup: false) { clearOldValues() }
    }

    private func loadUnprotected() {
        isProtected = false
        if let data = UserDefaults.standard.data(forKey: Self.plainKey),
           let saved = try? JSONDecoder().decode(LatchkeySettings.self, from: data) {
            values = saved
        } else {
            values = oldValues()
            savePlain()
        }
    }

    private func safeDefaults() -> LatchkeySettings {
        var s = LatchkeySettings()
        s.lockedApps = AppLocker.recommendedIDs.sorted()
        s.seededRecommended = true
        return s
    }

    // MARK: Old plain settings

    private func oldValues() -> LatchkeySettings {
        let d = UserDefaults.standard
        var s = LatchkeySettings()
        s.lockedApps = d.stringArray(forKey: "lockedApps") ?? []
        s.pausedApps = d.stringArray(forKey: "pausedApps") ?? []
        s.appLockEnabled = d.object(forKey: "appLockEnabled") == nil ? true : d.bool(forKey: "appLockEnabled")
        s.seededRecommended = d.bool(forKey: "seededRecommendedV1")
        return s
    }

    private func clearOldValues() {
        for k in Self.oldKeys { UserDefaults.standard.removeObject(forKey: k) }
    }

    // MARK: Saving

    private func savePlain() {
        if let data = try? JSONEncoder().encode(values) {
            UserDefaults.standard.set(data, forKey: Self.plainKey)
        }
    }

    @discardableResult
    private func persist(backup: Bool) -> Bool {
        guard let key, let json = try? JSONEncoder().encode(values) else { return false }
        let tag = Data(HMAC<SHA256>.authenticationCode(for: json, using: key))

        // Keep the previous good file as a backup, but never copy over a damaged one.
        let fm = FileManager.default
        if backup, fm.fileExists(atPath: mainURL.path), readFile(mainURL) != nil {
            try? fm.removeItem(at: backupURL)
            try? fm.copyItem(at: mainURL, to: backupURL)
        }

        do {
            try (tag + json).write(to: mainURL, options: .atomic)
        } catch {
            return false
        }
        var big = values.counter.bigEndian
        return SettingsKeychain.write("settings-counter", Data(bytes: &big, count: 8))
    }

    private func readFile(_ url: URL) -> LatchkeySettings? {
        guard let key, let blob = try? Data(contentsOf: url), blob.count > 32 else { return nil }
        let tag = Data(blob.prefix(32))
        let json = Data(blob.dropFirst(32))
        let expected = Data(HMAC<SHA256>.authenticationCode(for: json, using: key))
        guard expected.count == tag.count,
              zip(expected, tag).reduce(UInt8(0), { $0 | ($1.0 ^ $1.1) }) == 0 else { return nil }
        return try? JSONDecoder().decode(LatchkeySettings.self, from: json)
    }
}

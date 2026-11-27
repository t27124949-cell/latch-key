import Foundation
import AppKit
import CoreGraphics
import Observation
import Darwin

nonisolated struct InstalledApp: Identifiable, Hashable {
    var id: String      // bundle identifier
    var name: String
    var path: String
    var isBackground = false    // menu bar or background app: it has no windows to cover
    var isCustom = false        // added by hand with "Add app..."
}

nonisolated enum AppScanner {
    /// Looks in the usual places (up to three folders deep), then adds apps picked by hand.
    static func scan(extra: [CustomApp] = []) -> [InstalledApp] {
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser.path
        let roots = ["/Applications", "\(home)/Applications", "/System/Applications",
                     "/System/Library/CoreServices/Applications"]
        var seen = Set<String>()
        var found: [InstalledApp] = []

        func add(_ path: String, custom: Bool) {
            guard let bundle = Bundle(path: path),
                  let id = bundle.bundleIdentifier,
                  id != Bundle.main.bundleIdentifier,
                  !seen.contains(id) else { return }
            seen.insert(id)
            let name = ((path as NSString).lastPathComponent as NSString).deletingPathExtension
            found.append(InstalledApp(id: id, name: name, path: path,
                                      isBackground: isBackgroundApp(bundle), isCustom: custom))
        }

        for root in roots {
            guard let en = fm.enumerator(at: URL(fileURLWithPath: root),
                                         includingPropertiesForKeys: nil,
                                         options: [.skipsHiddenFiles, .skipsPackageDescendants]) else { continue }
            for case let url as URL in en {
                if url.pathExtension == "app" {
                    add(url.path, custom: false)
                    continue
                }
                if en.level >= 3 { en.skipDescendants() }
            }
        }
        for app in extra { add(app.path, custom: true) }

        return found.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// Menu bar and background apps have no windows, so there is nothing for the shield to cover.
    static func isBackgroundApp(_ bundle: Bundle) -> Bool {
        isTrue(bundle.object(forInfoDictionaryKey: "LSUIElement"))
            || isTrue(bundle.object(forInfoDictionaryKey: "LSBackgroundOnly"))
    }

    private static func isTrue(_ value: Any?) -> Bool {
        if let flag = value as? Bool { return flag }
        if let text = value as? String { return ["1", "true", "yes"].contains(text.lowercased()) }
        return false
    }
}

/// Asks for Touch ID when a protected app is opened.
/// This is a speed bump, not a vault door: macOS does not let ordinary apps truly block another app.
@MainActor @Observable
final class AppLocker {
    var lockedIDs: Set<String> {
        didSet { SecureSettings.shared.update { $0.lockedApps = lockedIDs.sorted() } }
    }
    var enabled: Bool {
        didSet {
            SecureSettings.shared.update { $0.appLockEnabled = enabled }
            if enabled { scanRunning() } else { resumeAll() }
        }
    }
    /// Locked apps that are also frozen completely while they are locked.
    var pauseIDs: Set<String> {
        didSet { SecureSettings.shared.update { $0.pausedApps = pauseIDs.sorted() } }
    }
    /// When an unlocked app asks for Touch ID again.
    var relockMode: RelockMode {
        didSet {
            SecureSettings.shared.update { $0.relockMode = relockMode }
            missCount.removeAll()
        }
    }
    var relockMinutes: Int {
        didSet { SecureSettings.shared.update { $0.relockMinutes = relockMinutes } }
    }
    /// Lock apps again when you swipe to a Space where none of their windows are showing.
    var relockOnSpaceSwitch: Bool {
        didSet { SecureSettings.shared.update { $0.relockOnSpaceSwitch = relockOnSpaceSwitch } }
    }
    /// A background guard (a launchd agent) restarts Latchkey if it is closed without a proper Quit.
    var guardEnabled: Bool {
        didSet { SecureSettings.shared.update { $0.guardEnabled = guardEnabled } }
    }
    var guardRunning = false

    @ObservationIgnored private var unlocked = Set<String>()
    @ObservationIgnored private var prompting = Set<String>()
    @ObservationIgnored private let shield = Shield()

    // Window watching (used to lock an app again after its windows are closed)
    @ObservationIgnored private var pollTimer: Timer?
    @ObservationIgnored private var sawWindow = Set<String>()
    @ObservationIgnored private var missCount = [String: Int]()
    @ObservationIgnored private var lastPrompt = [String: Date]()
    @ObservationIgnored private var unlockedAt = [String: Date]()
    @ObservationIgnored private var lastUsed = [String: Date]()

    // Early launch detection (catches an app as soon as its process exists)
    @ObservationIgnored private var runningObservation: NSKeyValueObservation?
    @ObservationIgnored private var knownPIDs = Set<pid_t>()
    @ObservationIgnored private var tick = 0

    // Paused (frozen) apps: bundle id -> every process we stopped for it
    @ObservationIgnored private var frozen = [String: [pid_t]]()
    @ObservationIgnored private var keepRunning = Set<String>()     // never freeze these right now
    /// Apps that can be used to quit Latchkey or change its settings.
    static let recommendedIDs: Set<String> = [
        "com.apple.Terminal", "com.apple.ActivityMonitor", "com.apple.systempreferences",
        "com.apple.ScriptEditor2", "com.apple.Automator",
        "com.googlecode.iterm2", "dev.warp.Warp-Stable", "com.mitchellh.ghostty",
        "net.kovidgoyal.kitty", "org.alacritty"
    ]
    private static let neverPause: Set<String> = [
        "com.apple.finder", "com.apple.dock", "com.apple.loginwindow", "com.apple.systemuiserver"
    ]

    init() {
        let saved = SecureSettings.shared.values
        lockedIDs = Set(saved.lockedApps)
        enabled = saved.appLockEnabled
        pauseIDs = Set(saved.pausedApps)
        relockMode = saved.relockMode
        relockMinutes = saved.relockMinutes
        relockOnSpaceSwitch = saved.relockOnSpaceSwitch
        guardEnabled = saved.guardEnabled
        resumeLeftovers()       // wake anything a previous run left frozen
        seedRecommendedIfNeeded()
        shield.prepare()
        startObserving()
        startWatchingLaunches()
        startPolling()
        scanRunning()
        checkGuard()
    }

    func setLocked(_ id: String, _ locked: Bool) {
        if locked {
            lockedIDs.insert(id)
            relock(id, "lock switched on")        // ask again the next time it is used
        } else {
            lockedIDs.remove(id)
            resume(id)
        }
    }

    private func relock(_ id: String, _ why: String = "") {
        DebugLog.add("relock \(id) \(why)")
        unlocked.remove(id)
        sawWindow.remove(id)
        missCount[id] = nil
        unlockedAt[id] = nil
        lastUsed[id] = nil
    }

    // MARK: Watching apps

    private func startObserving() {
        let nc = NSWorkspace.shared.notificationCenter

        nc.addObserver(forName: NSWorkspace.didLaunchApplicationNotification, object: nil, queue: .main) { [weak self] note in
            guard let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication else { return }
            MainActor.assumeIsolated { self?.check(app, justLaunched: true) }
        }
        nc.addObserver(forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main) { [weak self] note in
            guard let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication else { return }
            MainActor.assumeIsolated { self?.check(app, justLaunched: false) }
        }
        nc.addObserver(forName: NSWorkspace.didTerminateApplicationNotification, object: nil, queue: .main) { [weak self] note in
            guard let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                  let id = app.bundleIdentifier else { return }
            MainActor.assumeIsolated { self?.relock(id, "app quit"); self?.forget(id) }
        }
        // Lock everything again when the Mac sleeps or the screen turns off.
        let relockAll: (Notification) -> Void = { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                for id in self.unlocked { self.relock(id, "sleep or screen lock") }
            }
        }
        nc.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main, using: relockAll)
        nc.addObserver(forName: NSWorkspace.screensDidSleepNotification, object: nil, queue: .main, using: relockAll)
        // Also when the screen is locked on purpose (Control-Command-Q, or the lock screen).
        DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main, using: relockAll)
        nc.addObserver(forName: NSWorkspace.activeSpaceDidChangeNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.spaceChanged() }
        }

        // Never leave an app frozen behind: wake everything when Latchkey quits or the Mac shuts down.
        NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.resumeAll() }
        }
        nc.addObserver(forName: NSWorkspace.willPowerOffNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.resumeAll() }
        }
    }

    private func scanRunning() {
        guard enabled else { return }
        for app in NSWorkspace.shared.runningApplications where app.activationPolicy == .regular {
            check(app, justLaunched: false)
        }
    }

    // MARK: Catching launches early

    /// The running-apps list changes as soon as a process is registered, which is before
    /// the app has any window and before the usual "did launch" notification arrives.
    private func startWatchingLaunches() {
        knownPIDs = Set(NSWorkspace.shared.runningApplications.map(\.processIdentifier))
        runningObservation = NSWorkspace.shared.observe(\.runningApplications, options: [.new]) { [weak self] _, _ in
            Task { @MainActor in self?.runningListChanged() }
        }
    }

    private func runningListChanged() {
        let apps = NSWorkspace.shared.runningApplications
        let fresh = apps.filter { !knownPIDs.contains($0.processIdentifier) }
        knownPIDs = Set(apps.map(\.processIdentifier))
        guard enabled else { return }
        for app in fresh { check(app, justLaunched: true) }
    }

    // MARK: Watching windows

    private func startPolling() {
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.pollWindows() }
        }
    }

    /// Which apps have a normal window: `onScreen` = showing right now, `any` = open anywhere
    /// (other Spaces and minimized windows included). A closed window is in neither.
    private func windowPIDs() -> (onScreen: Set<pid_t>, any: Set<pid_t>) {
        let opts: CGWindowListOption = [.optionAll, .excludeDesktopElements]
        guard let list = CGWindowListCopyWindowInfo(opts, kCGNullWindowID) as? [[String: Any]] else { return ([], []) }
        var onScreen = Set<pid_t>()
        var any = Set<pid_t>()
        for w in list {
            guard let layer = w[kCGWindowLayer as String] as? Int, layer == 0,
                  let pid = w[kCGWindowOwnerPID as String] as? Int,
                  let b = w[kCGWindowBounds as String] as? [String: CGFloat],
                  (b["Width"] ?? 0) > 50, (b["Height"] ?? 0) > 50 else { continue }
            any.insert(pid_t(pid))
            if (w[kCGWindowIsOnscreen as String] as? Bool) == true { onScreen.insert(pid_t(pid)) }
        }
        return (onScreen, any)
    }

    /// After swiping to another Space (if that option is on), lock unlocked apps that
    /// have no window showing on the new Space.
    private func spaceChanged() {
        guard enabled, relockOnSpaceSwitch else { return }
        Task {
            try? await Task.sleep(for: .milliseconds(700))      // let the new Space settle
            let visible = windowPIDs().onScreen
            for app in NSWorkspace.shared.runningApplications where app.activationPolicy == .regular {
                guard let id = app.bundleIdentifier, lockedIDs.contains(id), unlocked.contains(id) else { continue }
                if !visible.contains(app.processIdentifier) { relock(id, "swiped to another Space") }
            }
        }
    }

    private func pollWindows() {
        // About every 4 seconds, make sure nobody has edited the saved settings.
        tick += 1
        if tick % 16 == 0 { SecureSettings.shared.repairIfNeeded() }
        if tick % 120 == 0 { checkGuard() }         // about every 30 seconds

        guard enabled, !lockedIDs.isEmpty else { return }
        let windows = windowPIDs()

        for app in NSWorkspace.shared.runningApplications where app.activationPolicy == .regular {
            guard let id = app.bundleIdentifier, lockedIDs.contains(id) else { continue }
            let hasWindow = windows.onScreen.contains(app.processIdentifier)
            let hasAnyWindow = windows.any.contains(app.processIdentifier)

            // Pause a locked app once it is out of sight and has finished starting up.
            if !unlocked.contains(id), pauseIDs.contains(id), !hasWindow,
               app.isFinishedLaunching, !keepRunning.contains(id) {
                freeze(app, id: id)
            }

            if unlocked.contains(id) {
                if hasWindow, !app.isHidden { sawWindow.insert(id) }       // really showing, not just existing
                applyRelockRule(app, id: id, hasAnyWindow: hasAnyWindow)
            } else if prompting.contains(id) {
                // The prompt is up. Keep the app out of sight, even if it finishes starting now.
                if hasWindow { app.hide() }
            } else if hasWindow {
                if app.isActive {
                    // Someone is looking at a locked app: ask now.
                    if let t = lastPrompt[id], Date().timeIntervalSince(t) < 2 { continue }
                    check(app, justLaunched: false)
                } else {
                    // It was locked again while sitting in the background: tuck it away quietly.
                    // It asks for Touch ID when someone brings it back.
                    app.hide()
                }
            }
        }
    }

    /// Decides, for an app that is currently unlocked, whether it is time to lock it again.
    private func applyRelockRule(_ app: NSRunningApplication, id: String, hasAnyWindow: Bool) {
        let now = Date()
        // A few seconds of grace after unlocking, while the app is still coming to the front.
        guard now.timeIntervalSince(unlockedAt[id] ?? .distantPast) > 3 else { return }
        switch relockMode {
        case .windowsClosed:
            // Windows on every Space count (minimized ones too), so swiping to another Space
            // never looks like closing. It locks when the last window is closed or the app is hidden.
            if sawWindow.contains(id), !hasAnyWindow || app.isHidden {
                let n = (missCount[id] ?? 0) + 1
                missCount[id] = n
                if n >= 2 { relock(id, hasAnyWindow ? "app hidden" : "windows closed") }
            } else {
                missCount[id] = 0
            }

        case .switchAway:
            if app.isActive {
                missCount[id] = 0
            } else {
                let n = (missCount[id] ?? 0) + 1
                missCount[id] = n
                if n >= 4 { relock(id, "switched away") }        // about a second away
            }

        case .afterMinutes:
            if app.isActive {
                lastUsed[id] = now
            } else if let last = lastUsed[id] {
                if now.timeIntervalSince(last) > Double(relockMinutes) * 60 { relock(id, "not used for a while") }
            } else {
                lastUsed[id] = now
            }

        case .screenSleep:
            break       // only sleep, screen lock or quitting lock it again
        }
    }

    // MARK: Guard (restarts Latchkey if it is force-quit)

    /// Turns the guard on or off. Returns a message if something went wrong.
    func setGuard(_ on: Bool) async -> String? {
        if on {
            let error = await Task.detached { GuardAgent.install() }.value
            guardEnabled = (error == nil)
            guardRunning = (error == nil)
            return error
        } else {
            await Task.detached { GuardAgent.uninstall() }.value
            guardEnabled = false
            guardRunning = false
            return nil
        }
    }

    /// If the guard is switched on, make sure it is really there and running, and repair it if not.
    private func checkGuard() {
        guard guardEnabled else {
            guardRunning = false
            return
        }
        Task {
            guardRunning = await Task.detached { GuardAgent.ensureInstalled() }.value
        }
    }

    // MARK: Recommended apps

    /// The first time Latchkey runs, lock the apps that could be used to switch it off.
    /// Only installed apps are locked, and only once, so turning one off later is respected.
    private func seedRecommendedIfNeeded() {
        guard !SecureSettings.shared.values.seededRecommended else { return }
        Task {
            let apps = await Task.detached { AppScanner.scan() }.value
            lockRecommended(from: apps)
            SecureSettings.shared.update { $0.seededRecommended = true }
        }
    }

    func lockRecommended(from apps: [InstalledApp]) {
        for app in apps where Self.recommendedIDs.contains(app.id) && !lockedIDs.contains(app.id) {
            setLocked(app.id, true)
        }
    }

    // MARK: Apps added by hand

    /// Adds an app that was not found automatically and locks it. Returns a message if it cannot be added.
    @discardableResult
    func addCustomApp(at url: URL) -> String? {
        guard url.pathExtension == "app",
              let bundle = Bundle(url: url),
              let id = bundle.bundleIdentifier else {
            return "That does not look like an app."
        }
        if id == Bundle.main.bundleIdentifier { return "Latchkey cannot lock itself." }
        if AppScanner.isBackgroundApp(bundle) {
            return "That is a menu bar app. Latchkey can only lock apps that have windows."
        }
        let name = url.deletingPathExtension().lastPathComponent
        SecureSettings.shared.update { settings in
            settings.customApps.removeAll { $0.id == id }
            settings.customApps.append(CustomApp(id: id, name: name, path: url.path))
        }
        setLocked(id, true)
        return nil
    }

    func removeCustomApp(_ id: String) {
        setLocked(id, false)
        SecureSettings.shared.update { $0.customApps.removeAll { $0.id == id } }
    }

    // MARK: Pausing locked apps

    func setPaused(_ id: String, _ paused: Bool) {
        if paused {
            pauseIDs.insert(id)
        } else {
            pauseIDs.remove(id)
            resume(id)
        }
    }

    /// Stops the app and its helper processes (SIGSTOP) so nothing runs while it is locked.
    private func freeze(_ app: NSRunningApplication, id: String) {
        guard frozen[id] == nil, !Self.neverPause.contains(id) else { return }
        let pids = ProcessTree.pids(for: app)
        guard !pids.isEmpty else { return }
        frozen[id] = pids
        persistFrozen()
        for pid in pids { kill(pid, SIGSTOP) }
    }

    /// Lets the app run again (SIGCONT). Harmless if it is not frozen.
    private func resume(_ id: String) {
        guard let pids = frozen.removeValue(forKey: id) else { return }
        for pid in pids { kill(pid, SIGCONT) }
        persistFrozen()
    }

    private func resumeAll() {
        for id in Array(frozen.keys) { resume(id) }
    }

    /// The app is gone, so there is nothing to wake.
    private func forget(_ id: String) {
        guard frozen.removeValue(forKey: id) != nil else { return }
        persistFrozen()
    }

    /// Remembered on disk so a crash of Latchkey cannot leave apps frozen for good.
    private func persistFrozen() {
        let all = frozen.values.flatMap { $0 }.map { Int($0) }
        if all.isEmpty {
            UserDefaults.standard.removeObject(forKey: "frozenPIDs")
        } else {
            UserDefaults.standard.set(all, forKey: "frozenPIDs")
        }
    }

    private func resumeLeftovers() {
        let pids = UserDefaults.standard.array(forKey: "frozenPIDs") as? [Int] ?? []
        for pid in pids { kill(pid_t(pid), SIGCONT) }
        UserDefaults.standard.removeObject(forKey: "frozenPIDs")
    }

    // MARK: Bringing an app back

    /// Un-hides the app and brings its windows to the front.
    /// A plain activate() is often ignored when Latchkey is not the frontmost app,
    /// so we ask Launch Services to open it, which also restores closed or minimized windows.
    private func reveal(_ app: NSRunningApplication) {
        app.unhide()
        if let url = app.bundleURL {
            let config = NSWorkspace.OpenConfiguration()
            config.activates = true
            NSWorkspace.shared.openApplication(at: url, configuration: config, completionHandler: nil)
        } else {
            app.activate()
        }
    }

    // MARK: The gate

    private func check(_ app: NSRunningApplication, justLaunched: Bool) {
        guard enabled,
              let id = app.bundleIdentifier,
              id != Bundle.main.bundleIdentifier,
              lockedIDs.contains(id),
              !unlocked.contains(id) else { return }

        // A prompt is already showing. If the app came back anyway
        // (Dock click, Cmd-Tab), push it away again.
        if prompting.contains(id) {
            app.hide()
            return
        }

        prompting.insert(id)
        let name = app.localizedName ?? id
        DebugLog.add("prompt \(id) justLaunched=\(justLaunched) active=\(app.isActive)")
        shield.show(for: name)
        app.hide()

        Task {
            let ok = await Auth.verify(reason: "Unlock \(name)")
            DebugLog.add("prompt result \(id) ok=\(ok)")
            prompting.remove(id)
            lastPrompt[id] = Date()
            if ok {
                unlocked.insert(id)
                sawWindow.remove(id)
                missCount[id] = 0
                unlockedAt[id] = Date()
                lastUsed[id] = Date()
                resume(id)      // wake it up before bringing it back
                reveal(app)
                // Let the app finish appearing under the shield before fading it away.
                try? await Task.sleep(for: .milliseconds(250))
            } else if justLaunched {
                // Politely ask it to quit. We never force-quit, so no one loses unsaved work.
                // An app that is still starting up can ignore the first request, so ask a few times.
                keepRunning.insert(id)
                resume(id)      // a frozen app cannot answer a quit request
                for _ in 0..<4 {
                    if app.isTerminated { break }
                    app.terminate()
                    try? await Task.sleep(for: .milliseconds(700))
                }
                keepRunning.remove(id)
            }
            // An app that was already running just stays hidden and asks again when it is next used.
            shield.hide()
        }
    }
}

// MARK: - Finding an app's helper processes

nonisolated enum ProcessTree {
    /// The app's own process plus its helpers: child processes, and anything running from inside its bundle.
    static func pids(for app: NSRunningApplication) -> [pid_t] {
        let main = app.processIdentifier
        guard main > 0 else { return [] }

        var found = Set<pid_t>([main])
        var queue = [main]
        while let next = queue.popLast() {
            for child in children(of: next) where !found.contains(child) {
                found.insert(child)
                queue.append(child)
            }
        }

        if let bundlePath = app.bundleURL?.path {
            let prefix = bundlePath + "/"
            for pid in allPIDs() where !found.contains(pid) {
                if let path = executablePath(of: pid), path.hasPrefix(prefix) { found.insert(pid) }
            }
        }

        found.remove(getpid())      // never stop ourselves
        return Array(found)
    }

    private static func children(of pid: pid_t) -> [pid_t] {
        var buffer = [pid_t](repeating: 0, count: 1024)
        let n = proc_listchildpids(pid, &buffer, Int32(buffer.count * MemoryLayout<pid_t>.size))
        guard n > 0 else { return [] }
        return buffer.prefix(min(Int(n), buffer.count)).filter { $0 > 0 }
    }

    private static func allPIDs() -> [pid_t] {
        var buffer = [pid_t](repeating: 0, count: 8192)
        let n = proc_listallpids(&buffer, Int32(buffer.count * MemoryLayout<pid_t>.size))
        guard n > 0 else { return [] }
        return buffer.prefix(min(Int(n), buffer.count)).filter { $0 > 0 }
    }

    private static func executablePath(of pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: 4096)
        let n = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard n > 0 else { return nil }
        return buffer.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
    }
}

// MARK: - Troubleshooting log (off unless switched on in Settings)

nonisolated enum DebugLog {
    static var url: URL { GuardAgent.supportDir.appendingPathComponent("debug.log") }

    static func add(_ text: String) {
        guard UserDefaults.standard.bool(forKey: "debugLog") else { return }
        let fm = FileManager.default
        try? fm.createDirectory(at: GuardAgent.supportDir, withIntermediateDirectories: true)
        if let size = (try? fm.attributesOfItem(atPath: url.path))?[.size] as? Int, size > 200_000 {
            try? fm.removeItem(at: url)         // keep it small
        }
        let line = "\(ISO8601DateFormatter().string(from: Date())) pid \(getpid()) \(text)\n"
        guard let data = line.data(using: .utf8) else { return }
        if let handle = try? FileHandle(forWritingTo: url) {
            defer { try? handle.close() }
            _ = try? handle.seekToEnd()
            try? handle.write(contentsOf: data)
        } else {
            try? data.write(to: url)
        }
    }
}

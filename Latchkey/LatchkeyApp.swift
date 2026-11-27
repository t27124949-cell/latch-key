import SwiftUI
import AppKit
import LocalAuthentication

@main
struct LatchkeyApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    // Runs first, before the vault and the app lock exist: only one Latchkey may be running.
    private let onlyOneCopy: Void = SingleInstance.enforce()
    @State private var vault = Vault()
    @State private var locker = AppLocker()

    var body: some Scene {
        Window("Latchkey", id: "main") {
            ContentView()
                .environment(vault)
                .environment(locker)
                .frame(minWidth: 560, minHeight: 480)
        }

        MenuBarExtra("Latchkey", systemImage: "lock.shield.fill") {
            MenuContent()
                .environment(vault)
        }
    }
}

struct MenuContent: View {
    @Environment(Vault.self) private var vault
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("Open Latchkey") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        Button("Lock Latchkey Now") { vault.lock() }
            .disabled(!vault.isUnlocked && !vault.uiUnlocked)
        Divider()
        Button("Quit Latchkey") { NSApp.terminate(nil) }
            .keyboardShortcut("q")
    }
}

// MARK: - Quitting needs Touch ID while apps are protected

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private var powerOffRequested = false
    private var asking = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        GuardAgent.clearQuitMark()      // we are running again, so any old "quit properly" marker is stale

        // When the guard restarts Latchkey it asks for a quiet start: no window in your face.
        if CommandLine.arguments.contains("--background") {
            Task { @MainActor in
                try? await Task.sleep(for: .milliseconds(400))
                for window in NSApp.windows where window.title == "Latchkey" { window.close() }
            }
        }

        // Never get in the way of a shutdown, restart or logout.
        NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willPowerOffNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.powerOffRequested = true
                // If the user cancels the shutdown, go back to asking.
                Task { @MainActor in
                    try? await Task.sleep(for: .seconds(30))
                    self.powerOffRequested = false
                }
            }
        }
    }

    /// A proper quit (it got past the Touch ID check above): tell the guard not to bring Latchkey back.
    /// A Force Quit or a crash never gets here, which is how the guard knows to restart it.
    func applicationWillTerminate(_ notification: Notification) {
        GuardAgent.markQuit()
    }

    /// Only ask when quitting would actually switch off protection for some app.
    private var protectionActive: Bool {
        let saved = SecureSettings.shared.values
        return saved.appLockEnabled && !saved.lockedApps.isEmpty
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard protectionActive, !powerOffRequested else { return .terminateNow }
        // If this Mac cannot ask for Touch ID or a password, do not trap the user.
        guard LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else { return .terminateNow }
        if asking { return .terminateCancel }

        asking = true
        Task { @MainActor in
            let ok = await Auth.verify(reason: "Quit Latchkey")
            asking = false
            sender.reply(toApplicationShouldTerminate: ok)
        }
        return .terminateLater
    }
}

// MARK: - Only one copy at a time

/// Two copies of Latchkey would both ask for Touch ID for the same app, and each would keep hiding
/// the app the other one had just unlocked. The newest copy stays and older ones are stopped.
nonisolated enum SingleInstance {
    static func enforce() {
        guard let bundleID = Bundle.main.bundleIdentifier else { return }
        let me = NSRunningApplication.current
        let myStart = me.launchDate ?? Date()
        let others = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
            .filter { $0.processIdentifier != me.processIdentifier }
        guard !others.isEmpty else { return }

        DebugLog.add("single instance: found \(others.count) other copy(ies)")
        if others.contains(where: { ($0.launchDate ?? .distantPast) > myStart }) {
            DebugLog.add("single instance: a newer copy is running, stepping aside")
            exit(0)
        }
        for other in others {
            DebugLog.add("single instance: stopping older copy pid \(other.processIdentifier)")
            other.forceTerminate()
        }
    }
}

import Foundation

/// A small background helper (a launchd agent running a short script) that starts Latchkey again
/// if it is closed in any way other than a proper Quit: Force Quit, Activity Monitor, `kill`, a crash.
///
/// Latchkey writes a "quit-ok" marker file when it quits properly, so a normal Quit (which needs
/// Touch ID) is respected. The script also starts Latchkey at login.
nonisolated enum GuardAgent {
    static let label = "com.avwenagha.latchkey.guard"

    private static var domain: String { "gui/\(getuid())" }

    static var supportDir: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Latchkey", isDirectory: true)
    }
    static var scriptURL: URL { supportDir.appendingPathComponent("guard.sh") }
    static var quitMarkerURL: URL { supportDir.appendingPathComponent("quit-ok") }
    static var plistURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents/\(label).plist")
    }

    // MARK: Quit marker

    /// Called when Latchkey quits properly, so the guard does not bring it back.
    static func markQuit() {
        try? FileManager.default.createDirectory(at: supportDir, withIntermediateDirectories: true)
        try? Data().write(to: quitMarkerURL)
    }

    static func clearQuitMark() {
        try? FileManager.default.removeItem(at: quitMarkerURL)
    }

    // MARK: Install and remove

    /// Writes the script and the launchd agent, then (re)loads it. Returns a message if it fails.
    static func install() -> String? {
        let fm = FileManager.default
        do {
            try fm.createDirectory(at: supportDir, withIntermediateDirectories: true)
            try fm.createDirectory(at: plistURL.deletingLastPathComponent(), withIntermediateDirectories: true)

            try script(appPath: Bundle.main.bundleURL.path).write(to: scriptURL, atomically: true, encoding: .utf8)
            try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: scriptURL.path)

            let plist: [String: Any] = [
                "Label": label,
                "ProgramArguments": ["/bin/bash", scriptURL.path],
                "RunAtLoad": true,
                "KeepAlive": true,          // if the guard itself is killed, launchd starts it again
                "ThrottleInterval": 2,
                "ProcessType": "Background"
            ]
            let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            try data.write(to: plistURL, options: .atomic)
        } catch {
            return "Could not write the guard files: \(error.localizedDescription)"
        }

        launchctl(["bootout", "\(domain)/\(label)"])        // reload cleanly if it was already loaded
        let status = launchctl(["bootstrap", domain, plistURL.path])
        return status == 0 ? nil : "macOS could not start the guard (code \(status))."
    }

    static func uninstall() {
        launchctl(["bootout", "\(domain)/\(label)"])
        try? FileManager.default.removeItem(at: plistURL)
        try? FileManager.default.removeItem(at: scriptURL)
    }

    static func isLoaded() -> Bool {
        launchctl(["print", "\(domain)/\(label)"]) == 0
    }

    /// Repairs the guard if it was stopped, deleted or edited. Returns whether it is running afterwards.
    static func ensureInstalled() -> Bool {
        let expected = script(appPath: Bundle.main.bundleURL.path)
        let current = try? String(contentsOf: scriptURL, encoding: .utf8)
        if current != expected || !FileManager.default.fileExists(atPath: plistURL.path) || !isLoaded() {
            _ = install()
        }
        return isLoaded()
    }

    // MARK: Helpers

    @discardableResult
    private static func launchctl(_ arguments: [String]) -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { return -1 }
        process.waitUntilExit()
        return process.terminationStatus
    }

    private static func script(appPath: String) -> String {
        let quoted = appPath.replacingOccurrences(of: "'", with: "'\\''")
        return """
        #!/bin/bash
        # Latchkey guard. Starts Latchkey again if it is closed in any way other than quitting it properly.
        APP='\(quoted)'
        OK="$HOME/Library/Application Support/Latchkey/quit-ok"
        seen=0
        fails=0
        started=0

        launch() {
          /usr/bin/open -g -a "$APP" --args --background
          started=$(date +%s)
        }

        # At login: start Latchkey if nothing else has.
        sleep 5
        if ! /usr/bin/pgrep -qx Latchkey; then
          rm -f "$OK"
          launch
        fi

        while true; do
          if /usr/bin/pgrep -qx Latchkey; then
            seen=1
          elif [ "$seen" = 1 ]; then
            seen=0
            if [ -f "$OK" ]; then
              rm -f "$OK"
            else
              now=$(date +%s)
              if [ $((now - started)) -lt 15 ]; then fails=$((fails + 1)); else fails=0; fi
              if [ "$fails" -ge 5 ]; then sleep 120; fails=0; fi
              launch
            fi
          fi
          sleep 1
        done

        """
    }
}

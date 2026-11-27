import SwiftUI
import AppKit
import ServiceManagement
import PDFKit
import UniformTypeIdentifiers
import CoreImage.CIFilterBuiltins

struct ContentView: View {
    @Environment(Vault.self) private var vault
    @State private var tab = 0

    var body: some View {
        Group {
            if vault.uiUnlocked {
                TabView(selection: $tab) {
                    VaultView()
                        .tabItem { Label("Vault", systemImage: "lock.doc.fill") }
                        .tag(0)
                    AppsView()
                        .tabItem { Label("Apps", systemImage: "app.badge.checkmark") }
                        .tag(1)
                    SettingsView()
                        .tabItem { Label("Settings", systemImage: "gearshape") }
                        .tag(2)
                }
                .padding(8)
                .onChange(of: tab) { _, _ in vault.resetIdle() }
            } else {
                LockScreen()
            }
        }
        // Closing the Latchkey window locks everything again.
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.willCloseNotification)) { note in
            if (note.object as? NSWindow)?.title == "Latchkey" { vault.lock() }
        }
    }
}

// MARK: - Lock screen (shown before anything else)

struct LockScreen: View {
    @Environment(Vault.self) private var vault

    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: "lock.fill")
                .font(.system(size: 54))
                .foregroundStyle(.tint)
            Text("Latchkey is locked")
                .font(.title2.bold())
            Text("Use Touch ID or your Mac password to see your vault, protected apps and settings.")
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button {
                Task { await vault.unlockApp() }
            } label: {
                Label("Unlock with Touch ID", systemImage: "touchid")
                    .padding(.horizontal, 10)
            }
            .controlSize(.large)
            .buttonStyle(.borderedProminent)
            if !vault.status.isEmpty {
                Text(vault.status)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

// MARK: - Vault tab

struct VaultView: View {
    @Environment(Vault.self) private var vault
    @AppStorage("trashOriginals") private var trashOriginals = true
    @State private var selection = Set<UUID>()
    @State private var confirmDelete = false

    private var selectedItems: [VaultItem] {
        vault.items.filter { selection.contains($0.id) }
    }

    var body: some View {
        VStack(spacing: 12) {
            if vault.isUnlocked {
                unlockedView
            } else {
                lockedView
            }
            if !vault.status.isEmpty {
                Text(vault.status)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var lockedView: some View {
        VStack(spacing: 14) {
            Spacer()
            Image(systemName: "lock.fill")
                .font(.system(size: 54))
                .foregroundStyle(.tint)
            Text("Your vault is locked")
                .font(.title2.bold())
            Text("Files inside are encrypted. Their names are hidden until you unlock.")
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button {
                Task { await vault.unlock() }
            } label: {
                Label("Unlock with Touch ID", systemImage: "touchid")
                    .padding(.horizontal, 10)
            }
            .controlSize(.large)
            .buttonStyle(.borderedProminent)
            Spacer()
        }
    }

    private var unlockedView: some View {
        VStack(spacing: 10) {
            HStack {
                Menu {
                    Button("Add Files or Folders...") { pickAndAdd() }
                } label: {
                    Label("Add", systemImage: "plus")
                }
                .menuStyle(.borderlessButton)
                .fixedSize()

                Button("Open") {
                    if let item = selectedItems.first { Task { await vault.open(item) } }
                }
                .disabled(selectedItems.count != 1)

                Button("Open in App") {
                    if let item = selectedItems.first { Task { await vault.openInApp(item) } }
                }
                .disabled(selectedItems.count != 1)
                .help("Decrypts a temporary copy to disk and opens it in its normal app.")

                Button("Restore") { pickRestoreFolder() }
                    .disabled(selection.isEmpty)

                Button("Delete", role: .destructive) { confirmDelete = true }
                    .disabled(selection.isEmpty)

                Spacer()

                Button {
                    vault.lockVault()
                    selection = []
                } label: {
                    Label("Lock", systemImage: "lock.fill")
                }
            }

            if vault.items.isEmpty {
                ContentUnavailableView("Nothing in the vault yet",
                                       systemImage: "tray",
                                       description: Text("Drag files or folders here, or press Add."))
                    .frame(maxHeight: .infinity)
            } else {
                List(vault.items, selection: $selection) { item in
                    HStack {
                        Image(systemName: "doc.fill").foregroundStyle(.secondary)
                        Text(item.path).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Text(ByteCountFormatter.string(fromByteCount: item.size, countStyle: .file))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .contextMenu {
                        Button("Open") { Task { await vault.open(item) } }
                        Button("Open in App") { Task { await vault.openInApp(item) } }
                    }
                }
            }

            if vault.busy { ProgressView().controlSize(.small) }

            Toggle("Move originals to the Trash after locking them in", isOn: $trashOriginals)
                .font(.caption)
        }
        .dropDestination(for: URL.self) { urls, _ in
            Task { await vault.add(urls, trashOriginals: trashOriginals) }
            return true
        }
        .sheet(item: Binding(get: { vault.preview }, set: { vault.preview = $0 })) { item in
            PreviewSheet(preview: item)
        }
        .confirmationDialog("Delete \(selection.count) file\(selection.count == 1 ? "" : "s") from the vault forever?",
                            isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("Delete Forever", role: .destructive) {
                let doomed = selectedItems
                Task { await vault.delete(doomed) }
                selection = []
            }
        } message: {
            Text("This cannot be undone.")
        }
    }

    private func pickAndAdd() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        panel.prompt = "Lock in Vault"
        if panel.runModal() == .OK {
            let urls = panel.urls
            Task { await vault.add(urls, trashOriginals: trashOriginals) }
        }
    }

    private func pickRestoreFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Restore Here"
        if panel.runModal() == .OK, let folder = panel.url {
            let chosen = selectedItems
            Task {
                await vault.restore(chosen, to: folder)
                selection = []
            }
        }
    }
}

// MARK: - Apps tab

struct AppsView: View {
    @Environment(Vault.self) private var vault
    @Environment(AppLocker.self) private var locker
    @State private var apps: [InstalledApp] = []
    @State private var search = ""
    @State private var addError = ""
    @AppStorage("showMenuBarApps") private var showMenuBarApps = false

    private var filtered: [InstalledApp] {
        // Menu bar apps cannot be locked, so they are hidden unless asked for (or already locked).
        let visible = apps.filter { showMenuBarApps || !$0.isBackground || locker.lockedIDs.contains($0.id) }
        return search.isEmpty ? visible : visible.filter { $0.name.localizedCaseInsensitiveContains(search) }
    }

    private func pickApp() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.application]
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.prompt = "Lock This App"
        if panel.runModal() == .OK, let url = panel.url {
            addError = locker.addCustomApp(at: url) ?? ""
            vault.resetIdle()
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Apps that need Touch ID")
                .font(.title3.bold())
            Text("Switch on any app below. When someone opens it, Latchkey hides it and asks for Touch ID or your Mac password first. Latchkey must be running (turn on Open at Login in Settings). Pause also freezes a locked app completely until you unlock it.")
                .font(.caption)
                .foregroundStyle(.secondary)
            HStack {
                TextField("Search apps", text: $search)
                    .textFieldStyle(.roundedBorder)
                Button("Add app...") { pickApp() }
                    .help("Lock an app that is not in the list, for example one stored in another folder or on an external drive.")
            }
            if !addError.isEmpty {
                Text(addError)
                    .font(.caption)
                    .foregroundStyle(.red)
            }
            List(filtered) { app in
                HStack(spacing: 10) {
                    Image(nsImage: NSWorkspace.shared.icon(forFile: app.path))
                        .resizable()
                        .frame(width: 28, height: 28)
                    Text(app.name)
                    if app.isBackground {
                        Text("Menu bar app")
                            .font(.caption2)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(.quaternary, in: Capsule())
                            .help("This app has no windows to cover, so Latchkey cannot lock it.")
                    }
                    Spacer()
                    if locker.lockedIDs.contains(app.id) {
                        Toggle("Pause", isOn: Binding(
                            get: { locker.pauseIDs.contains(app.id) },
                            set: { locker.setPaused(app.id, $0); vault.resetIdle() }
                        ))
                        .toggleStyle(.button)
                        .controlSize(.small)
                        .help("Freeze this app completely while it is locked: no sound, downloads or background work.")
                    }
                    Toggle("", isOn: Binding(
                        get: { locker.lockedIDs.contains(app.id) },
                        set: { locker.setLocked(app.id, $0); vault.resetIdle() }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .disabled(app.isBackground && !locker.lockedIDs.contains(app.id))
                }
                .contextMenu {
                    if app.isCustom {
                        Button("Remove from list") {
                            locker.removeCustomApp(app.id)
                            vault.resetIdle()
                        }
                    }
                }
            }
            if showMenuBarApps {
                Text("Menu bar apps have no windows to cover, so Latchkey cannot lock them. They are shown for reference only.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            HStack {
                Text("\(locker.lockedIDs.count) app\(locker.lockedIDs.count == 1 ? "" : "s") protected")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Toggle("Show menu bar apps", isOn: $showMenuBarApps)
                    .toggleStyle(.checkbox)
                    .controlSize(.small)
                Spacer()
                Button("Lock recommended apps") {
                    locker.lockRecommended(from: apps)
                    vault.resetIdle()
                }
                .controlSize(.small)
                .help("Terminal, Activity Monitor, System Settings, Script Editor, Automator and common terminal apps: the ones that can switch Latchkey off.")
            }
        }
        .padding()
        .task(id: SecureSettings.shared.values.customApps) {
            let extra = SecureSettings.shared.values.customApps
            apps = await Task.detached { AppScanner.scan(extra: extra) }.value
        }
    }
}

// MARK: - Settings tab

struct SettingsView: View {
    @Environment(Vault.self) private var vault
    @Environment(AppLocker.self) private var locker
    @AppStorage("autoLockMinutes") private var autoLockMinutes = 5
    @State private var launchAtLogin = (SMAppService.mainApp.status == .enabled)
    @State private var loginError = ""
    @State private var importText = ""
    @State private var showImportConfirm = false
    @State private var keyMessage = ""
    @State private var restorePassphrase = ""
    @State private var recoveryMessage = ""
    @State private var restoreKeyMessage = ""
    @State private var newRecoveryCode: String?
    @State private var recoveryCodeMessage = ""
    @State private var guardMessage = ""
    @State private var showDeleteLegacy = false
    @AppStorage("debugLog") private var debugLog = false

    private func pickBackupFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Back Up Here"
        guard panel.runModal() == .OK, let folder = panel.url else { return }
        Task { recoveryMessage = await vault.backUp(to: folder) }
    }

    private func pickBackupToRestore() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.prompt = "Restore From This Folder"
        guard panel.runModal() == .OK, let folder = panel.url else { return }
        Task { recoveryMessage = await vault.restoreBackup(from: folder) }
    }

    var body: some View {
        Form {
            Section("General") {
                Toggle("Open Latchkey at login", isOn: $launchAtLogin)
                    .onChange(of: launchAtLogin) { _, on in
                        if on == (SMAppService.mainApp.status == .enabled) { return }
                        do {
                            if on { try SMAppService.mainApp.register() }
                            else { try SMAppService.mainApp.unregister() }
                            loginError = ""
                        } catch {
                            loginError = error.localizedDescription
                            launchAtLogin = (SMAppService.mainApp.status == .enabled)
                        }
                    }
                if !loginError.isEmpty {
                    Text(loginError).font(.caption).foregroundStyle(.red)
                }
                Toggle("Protect apps with Touch ID", isOn: Binding(
                    get: { locker.enabled },
                    set: { locker.enabled = $0 }
                ))
                Stepper(value: $autoLockMinutes, in: 0...120) {
                    Text(autoLockMinutes == 0
                         ? "Auto-lock vault: never (except sleep)"
                         : "Auto-lock vault after \(autoLockMinutes) min")
                }
            }

            Section("Troubleshooting") {
                Toggle("Write a troubleshooting log", isOn: $debugLog)
                Text("Records when Latchkey asks for Touch ID and when it locks an app again, with the reason. No file contents or passwords are written. Switch it on, reproduce the problem, then send the log.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Button("Show log in Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting([DebugLog.url])
                }
                .disabled(!FileManager.default.fileExists(atPath: DebugLog.url.path))
            }

            Section("Keep Latchkey running") {
                Toggle("Restart Latchkey if it is force-quit", isOn: Binding(
                    get: { locker.guardEnabled },
                    set: { on in
                        Task {
                            if on {
                                guardMessage = await locker.setGuard(true) ?? ""
                            } else if await Auth.verify(reason: "Turn off the Latchkey guard") {
                                _ = await locker.setGuard(false)
                                guardMessage = ""
                            }
                        }
                    }
                ))
                if locker.guardEnabled {
                    Label(locker.guardRunning ? "The guard is running." : "The guard is not running. Latchkey will try to repair it.",
                          systemImage: locker.guardRunning ? "checkmark.shield.fill" : "exclamationmark.triangle")
                        .font(.caption)
                }
                if !guardMessage.isEmpty {
                    Text(guardMessage).font(.caption).foregroundStyle(.red)
                }
                Text("A small background helper starts Latchkey again within a couple of seconds if it is closed any way other than Quit: Force Quit, Activity Monitor or a crash. Apps you had unlocked lock again when it restarts, and it also starts Latchkey when you log in. Turn it off while you build in Xcode, because the Stop button counts as a force-quit. It does not stop someone who can run commands in Terminal, which Latchkey locks by default.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Section("When apps lock again") {
                Picker("Lock an app again", selection: Binding(
                    get: { locker.relockMode },
                    set: { locker.relockMode = $0 }
                )) {
                    Text("When I close its window").tag(RelockMode.windowsClosed)
                    Text("When I switch to another app").tag(RelockMode.switchAway)
                    Text("After I stop using it for a while").tag(RelockMode.afterMinutes)
                    Text("Only when the Mac sleeps or locks").tag(RelockMode.screenSleep)
                }
                if locker.relockMode == .afterMinutes {
                    Stepper(value: Binding(
                        get: { locker.relockMinutes },
                        set: { locker.relockMinutes = $0 }
                    ), in: 1...240) {
                        Text("Lock after \(locker.relockMinutes) min of not using it")
                    }
                }
                Group {
                    switch locker.relockMode {
                    case .windowsClosed:
                        Text("Locks again when you close its last window or hide the app. Minimizing it or moving to another Space does not count.")
                    case .switchAway:
                        Text("Locks again about a second after you switch to another app. The strictest choice.")
                    case .afterMinutes:
                        Text("Stays unlocked while you use it, and locks again once you have been away from it for the chosen time.")
                    case .screenSleep:
                        Text("Stays unlocked, even if you close its windows, until the Mac sleeps or locks.")
                    }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                Toggle("Lock apps again when I swipe to another Space", isOn: Binding(
                    get: { locker.relockOnSpaceSwitch },
                    set: { locker.relockOnSpaceSwitch = $0 }
                ))
                Text("Off by default. When on, an unlocked app asks again after you swipe to a Space where none of its windows are showing.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text("Quitting an app, sleep and locking the screen always lock apps again.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if !vault.legacyCopies.isEmpty {
                Section("Old vault copy") {
                    Text("Your vault was upgraded into one encrypted container. The old files are kept in a folder named Legacy-... inside the vault folder as a safety net. Check that your files open, then delete the old copy: it still shows how many files you have and how big they are.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Button("Delete old copy...", role: .destructive) { showDeleteLegacy = true }
                }
            }

            Section("Recovery") {
                Text("If you ever lose your vault key or move to a new Mac, your recovery code gets your vault back. You see it once, so save it somewhere safe.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Label(vault.passphraseBackupExists ? "Recovery code created." : "No recovery code yet.",
                      systemImage: vault.passphraseBackupExists ? "checkmark.shield.fill" : "exclamationmark.triangle")
                    .font(.caption)
                Button(vault.passphraseBackupExists ? "Make a new recovery code" : "Create recovery code") {
                    recoveryCodeMessage = ""
                    newRecoveryCode = Vault.makeRecoveryCode()
                }
                .disabled(!vault.isUnlocked)
                if !vault.isUnlocked {
                    Text("Unlock the vault first (Vault tab).")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
                if !recoveryCodeMessage.isEmpty {
                    Text(recoveryCodeMessage).font(.caption).foregroundStyle(.secondary)
                }

                DisclosureGroup("I need to use my recovery code") {
                    SecureField("Recovery code", text: $restorePassphrase)
                    HStack {
                        Button("Restore key") {
                            let phrase = restorePassphrase
                            Task {
                                restoreKeyMessage = await vault.restoreKey(fromPassphrase: phrase)
                                restorePassphrase = ""
                            }
                        }
                        Button("Check it") {
                            let phrase = restorePassphrase
                            Task {
                                restoreKeyMessage = await vault.checkRecoveryPassphrase(phrase)
                                restorePassphrase = ""
                            }
                        }
                    }
                    .disabled(restorePassphrase.isEmpty)
                    if !restoreKeyMessage.isEmpty {
                        Text(restoreKeyMessage).font(.caption).foregroundStyle(.secondary)
                    }
                }

                DisclosureGroup("Advanced: raw recovery key") {
                    Text("The same vault key as a long text string. Copy it and keep it somewhere safe, such as a password manager.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Button("Copy recovery key") {
                        Task {
                            if let key = await vault.recoveryKey() {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(key, forType: .string)
                                keyMessage = "Copied. Paste it somewhere safe, then clear your clipboard."
                            } else {
                                keyMessage = "Could not get the key."
                            }
                        }
                    }
                    SecureField("Paste a recovery key to import", text: $importText)
                    Button("Import key...") { showImportConfirm = true }
                        .disabled(importText.isEmpty)
                    if !keyMessage.isEmpty {
                        Text(keyMessage).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }

            Section("Back up and move to a new Mac") {
                HStack {
                    Button("Back up vault...") { pickBackupFolder() }
                    Button("Restore backup...") { pickBackupToRestore() }
                }
                if vault.busy { ProgressView().controlSize(.small) }
                DisclosureGroup("Moving to a new Mac? Steps") {
                    Text("1. On this Mac, create a recovery code above, press Back up vault..., and copy the backup folder to the new Mac.\n2. On the new Mac, install Latchkey, open it and unlock it once. That creates an empty vault.\n3. Press Restore backup... and choose the backup folder.\n4. Go to the Vault tab and unlock. It will say the key is missing.\n5. Come back here, open \"I need to use my recovery code\", type your code and press Restore key.\n6. Unlock again and your files are back.\n\nYour list of locked apps is not part of the backup, so set up your locked apps again on the new Mac.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if !recoveryMessage.isEmpty {
                    Text(recoveryMessage).font(.caption).foregroundStyle(.secondary)
                }
            }

            Section("Vault key protection") {
                switch vault.keyProtection {
                case .touchID:
                    Label("Protected: reading the vault key needs Touch ID or your Mac password.",
                          systemImage: "checkmark.shield.fill")
                        .font(.caption)
                case .standard:
                    Text("Not protected by Touch ID yet\(vault.protectionIssue). The key sits in your normal Keychain. To switch it on: in Xcode open Signing & Capabilities, add Keychain Sharing, run again, then unlock once. Latchkey moves the key by itself.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                case .none:
                    Text("No vault key yet. It is created the first time you unlock the vault.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Section("Saved settings") {
                if SecureSettings.shared.isProtected {
                    Label("Protected: your locked-app list is signed, so changes made outside Latchkey are detected and undone.",
                          systemImage: "checkmark.shield.fill")
                        .font(.caption)
                } else {
                    Text("Not protected right now: the Keychain was not available, so settings are stored the ordinary way. Quit and reopen Latchkey to try again.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if !SecureSettings.shared.tamperNotice.isEmpty {
                    Text(SecureSettings.shared.tamperNotice)
                        .font(.caption)
                        .foregroundStyle(.red)
                    Button("Dismiss") { SecureSettings.shared.clearNotice() }
                        .controlSize(.small)
                }
            }

            Section("Honest limits") {
                Text("The vault uses real encryption (AES-256), and everything sits in one container file, so only its total size is visible. The app lock is a speed bump: it stops casual use, but a determined person with admin access to this Mac could get around it. Images, PDFs and text files open in a preview inside Latchkey and never touch the disk. Other files open as a temporary readable copy, which is deleted when the vault locks or Latchkey quits.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .onChange(of: autoLockMinutes) { _, _ in vault.resetIdle() }
        .task { vault.refreshProtection() }
        .sheet(isPresented: Binding(
            get: { newRecoveryCode != nil },
            set: { if !$0 { newRecoveryCode = nil } }
        )) {
            RecoveryCodeSheet(code: newRecoveryCode ?? "") { save in
                let code = newRecoveryCode ?? ""
                newRecoveryCode = nil
                guard save else { return }
                Task {
                    let ok = await vault.saveRecoveryCode(code)
                    recoveryCodeMessage = ok ? "Recovery code saved. Keep your copy safe." : "Could not save the recovery code."
                }
            }
        }
        .confirmationDialog("Delete the old vault copy?", isPresented: $showDeleteLegacy, titleVisibility: .visible) {
            Button("Delete Old Copy", role: .destructive) {
                Task { recoveryMessage = await vault.deleteLegacyCopies() }
            }
        } message: {
            Text("Only do this after you have checked that your files open from the new vault. This cannot be undone.")
        }
        .confirmationDialog("Replace the vault key?", isPresented: $showImportConfirm, titleVisibility: .visible) {
            Button("Replace Key", role: .destructive) {
                keyMessage = vault.importRecoveryKey(importText)
                    ? "Key imported. Unlock the vault to continue."
                    : "That key is not valid, or it does not open this vault. Nothing was changed."
                importText = ""
            }
        } message: {
            Text("Only do this to recover a vault. A wrong key makes existing files unreadable.")
        }
    }
}

// MARK: - Preview (held in memory, never written to disk)

struct PreviewSheet: View {
    let preview: VaultPreview
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text(preview.name)
                    .font(.headline)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding()
            Divider()
            content
        }
        .frame(minWidth: 520, minHeight: 420)
    }

    @ViewBuilder private var content: some View {
        switch preview.kind {
        case .image(let data):
            if let image = NSImage(data: data) {
                Image(nsImage: image)
                    .resizable()
                    .scaledToFit()
                    .padding()
            } else {
                Text("This image could not be shown.")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        case .pdf(let data):
            PDFPreview(data: data)
        case .text(let text):
            ScrollView {
                Text(text)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
            }
        }
    }
}

struct PDFPreview: NSViewRepresentable {
    let data: Data

    func makeNSView(context: Context) -> PDFView {
        let view = PDFView()
        view.document = PDFDocument(data: data)
        view.autoScales = true
        return view
    }

    func updateNSView(_ nsView: PDFView, context: Context) {}
}

// MARK: - Recovery code sheet

/// Shows the code once, with a QR code for a phone camera. Nothing is saved until "Done".
struct RecoveryCodeSheet: View {
    let code: String
    let onFinish: (Bool) -> Void
    @State private var saved = false

    var body: some View {
        VStack(spacing: 14) {
            Text("Your recovery code")
                .font(.title3.bold())
            Text("Save it somewhere safe, away from this Mac: a password manager, or a printout. It will not be shown again, and Latchkey keeps no copy.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)

            Text(code)
                .font(.system(.title2, design: .monospaced).bold())
                .textSelection(.enabled)
                .padding(12)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))

            if let image = Self.qrImage(for: code) {
                Image(nsImage: image)
                    .interpolation(.none)
                    .resizable()
                    .frame(width: 140, height: 140)
                    .padding(8)
                    .background(Color.white)
                Text("Scan with your phone's camera to copy the code into a notes or password app.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }

            HStack {
                Button("Copy") { copy() }
                Button("Save as file...") { saveFile() }
            }

            Toggle("I have saved this code somewhere safe", isOn: $saved)

            HStack {
                Button("Cancel") { onFinish(false) }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Done") { onFinish(true) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!saved)
            }
        }
        .padding(20)
        .frame(width: 440)
        .interactiveDismissDisabled(true)
    }

    /// Copies the code, and clears the clipboard a minute later if nothing else was copied meanwhile.
    private func copy() {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(code, forType: .string)
        let marker = pasteboard.changeCount
        DispatchQueue.main.asyncAfter(deadline: .now() + 60) {
            if NSPasteboard.general.changeCount == marker { NSPasteboard.general.clearContents() }
        }
    }

    private func saveFile() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Latchkey recovery code.txt"
        panel.allowedContentTypes = [.plainText]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let text = """
        Latchkey recovery code

        \(code)

        Keep this away from your Mac and from your vault backup.
        Anyone who has this code and a copy of your vault backup can open your vault.
        Created: \(Date().formatted(date: .long, time: .shortened))

        """
        try? text.write(to: url, atomically: true, encoding: .utf8)
    }

    private static func qrImage(for text: String) -> NSImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        guard let cgImage = CIContext().createCGImage(scaled, from: scaled.extent) else { return nil }
        return NSImage(cgImage: cgImage, size: NSSize(width: scaled.extent.width, height: scaled.extent.height))
    }
}

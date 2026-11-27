import AppKit
import SwiftUI
import Observation

@MainActor @Observable
final class ShieldModel {
    var name = ""
}

/// Covers every screen while a locked app is waiting for Touch ID.
/// The windows are built once and reused, and they fade in and out.
@MainActor
final class Shield {
    private let model = ShieldModel()
    private var windows: [NSWindow] = []
    private var layout: [CGRect] = []
    private var count = 0
    private var generation = 0
    private var failsafe: Task<Void, Never>?

    init() {
        NotificationCenter.default.addObserver(
            forName: NSApplication.didChangeScreenParametersNotification, object: nil, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.screensChanged() }
        }
    }

    /// Builds the windows ahead of time so showing the shield later is instant.
    func prepare() {
        buildWindowsIfNeeded()
    }

    private func screensChanged() {
        let wasShowing = count > 0
        buildWindowsIfNeeded()
        if wasShowing { cover() }
    }

    /// Appears at full strength straight away, so the app behind it is never seen.
    private func cover() {
        for w in windows {
            NSAnimationContext.runAnimationGroup { ctx in
                ctx.duration = 0
                w.animator().alphaValue = 1
            }
            w.orderFrontRegardless()
        }
    }

    func show(for name: String) {
        count += 1
        model.name = name
        generation += 1                 // cancels any fade-out that is still finishing
        buildWindowsIfNeeded()
        cover()

        // Safety net: never leave the screen covered if something goes wrong.
        failsafe?.cancel()
        failsafe = Task { [weak self] in
            try? await Task.sleep(for: .seconds(60))
            if !Task.isCancelled { self?.forceHide() }
        }
    }

    func hide() {
        count = max(0, count - 1)
        guard count == 0 else { return }
        failsafe?.cancel()
        failsafe = nil
        generation += 1
        let gen = generation

        for w in windows {
            NSAnimationContext.runAnimationGroup { ctx in
                ctx.duration = 0.25
                w.animator().alphaValue = 0
            }
        }
        Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(280))
            guard let self, self.generation == gen else { return }
            self.windows.forEach { $0.orderOut(nil) }
        }
    }

    private func forceHide() {
        failsafe?.cancel()
        failsafe = nil
        count = 0
        generation += 1
        windows.forEach { $0.orderOut(nil) }
    }

    private func buildWindowsIfNeeded() {
        let frames = NSScreen.screens.map(\.frame)
        guard frames != layout || windows.isEmpty else { return }
        windows.forEach { $0.orderOut(nil) }
        windows = frames.map { makeWindow(frame: $0) }
        layout = frames
    }

    private func makeWindow(frame: CGRect) -> NSWindow {
        let w = NSWindow(contentRect: frame,
                         styleMask: .borderless,
                         backing: .buffered,
                         defer: false)
        w.setFrame(frame, display: false)
        w.level = .floating             // raise to .statusBar if apps still show through
        w.isOpaque = true
        w.backgroundColor = .black
        w.hasShadow = false
        w.isReleasedWhenClosed = false
        w.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
        w.contentView = NSHostingView(rootView: ShieldView(model: model))
        return w
    }
}

private struct ShieldView: View {
    let model: ShieldModel
    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: "lock.fill")
                .font(.system(size: 54))
            Text("\(model.name) is locked")
                .font(.title2.bold())
            Text("Use Touch ID or your Mac password to continue.")
                .foregroundStyle(.secondary)
        }
        .foregroundStyle(.white)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

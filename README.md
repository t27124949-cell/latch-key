# Latchkey

A small Mac app that asks for Touch ID (or your Mac password) before certain apps open, and keeps files in an encrypted vault.

> **Be realistic about what this is.** macOS does not let an ordinary app truly block another app. Latchkey's app lock is a speed bump that stops casual use. It is not a security product, it has not been audited, and someone with administrator access to your Mac can get around it. The vault encryption is the strong part.

## What it does

- **App lock.** Pick apps (Terminal, System Settings, a banking app...). When one opens, Latchkey hides it behind a black screen and asks for Touch ID or your password.
- **Vault.** Files you add are encrypted with AES-256-GCM into **one** container file, so the number and size of your files are not visible. Images, PDFs and text open in a preview inside Latchkey without writing a readable copy to disk.
- **Recovery.** A one-time recovery code (with a QR code for your phone) can rebuild your vault key if the Keychain is lost or you move to a new Mac. Backups copy the encrypted container plus a small locked key file.
- **Relock rules.** Choose when an unlocked app asks again: when its window closes, when you switch away, after some idle minutes, or only when the Mac sleeps or locks.
- **Pause.** Optionally freeze a locked app completely so it cannot play sound or run in the background.
- **Guard (optional).** A small background helper restarts Latchkey if it is force-quit. Normal Quit still asks for Touch ID.
- **Tamper detection.** The list of locked apps is stored in a signed file, so editing it by hand is detected and undone.

## Requirements

- A Mac running **macOS 14 (Sonoma) or later**, Apple Silicon or Intel. Touch ID is used when the Mac has it; otherwise Latchkey asks for your Mac password.
- Only tested on macOS 27 on an Apple Silicon Mac so far. Reports from other versions and Intel Macs are welcome in Issues.

## Install

1. Download the latest `.dmg` from the **Releases** page.
2. Open it and drag **Latchkey** into **Applications**.
3. The first time, macOS will say it cannot check the app for malware, because it is not notarized by Apple (that needs a paid developer account). To open it anyway:
   - Try to open Latchkey once, then close the warning.
   - Go to **System Settings > Privacy & Security**, scroll down, and click **Open Anyway** next to Latchkey.
4. Open Latchkey and unlock it with Touch ID.

**Do this straight away:** in Settings, create a **recovery code** and keep it somewhere safe (a password manager is best). If you lose both your Mac's Keychain and your recovery code, your vault cannot be opened. That is by design.

## Known limits

- Force Quit and `kill` stop Latchkey. The optional guard restarts it within a couple of seconds, but someone who can run commands in Terminal can remove the guard.
- Menu bar apps cannot be locked because they have no windows to cover.
- The downloadable build uses the normal Keychain. The stronger Touch ID-gated key storage needs a build signed with your own Apple ID and the **Keychain Sharing** capability (see below). Settings shows which mode you are in.
- Deleting files from the vault overwrites their blocks, but on an SSD only FileVault really protects deleted data. Turn FileVault on.
- **Updating:** the downloadable build is signed ad hoc, so macOS sees every new version as a different app. After you update, macOS may ask for your Mac password to let Latchkey use its Keychain items. Choose **Always Allow**. If you choose Deny, the vault says its key is missing and Settings says its protection is off until you restart Latchkey and allow it. Create your recovery code before you ever update.
- The guard's "quit properly" marker is an ordinary file in your own account, so anything running as you can create it and then stop Latchkey without the guard bringing it back. That is the same limit as the Terminal one above.
- Older macOS versions and Intel Macs are supported by the build settings but have not been tested yet.

## Build it yourself

You need a Mac with Xcode.

```bash
git clone https://github.com/t27124949-cell/latch-key.git
cd latch-key
./make-release.sh 1.0.0      # makes dist/Latchkey-1.0.0.dmg and .zip
```

Or open `Latchkey.xcodeproj` in Xcode and press Run. To enable the Touch ID-gated key storage in your own build: select the target, open **Signing & Capabilities**, choose your Team, and add the **Keychain Sharing** capability.

Before building, change the bundle identifier to your own so it does not clash with other copies.

## Releases

Pushing a tag such as `v1.0.0` runs the GitHub Action in `.github/workflows/release.yml`, which builds on a Mac and attaches the `.dmg`, `.zip` and checksums to a release.

```bash
git tag v1.0.0
git push origin v1.0.0
```

## License

MIT. See [LICENSE](LICENSE).

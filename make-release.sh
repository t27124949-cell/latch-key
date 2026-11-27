#!/bin/bash
# Builds Latchkey in Release mode, signs it ad hoc (no Apple account needed),
# and makes a .zip and a .dmg in ./dist
#
# Usage:  ./make-release.sh 1.0.0
#
# The result is NOT notarized by Apple, so people who download it have to allow it once
# in System Settings > Privacy & Security > "Open Anyway". See the README.

set -euo pipefail

VERSION="${1:-dev}"
VERSION="${VERSION#v}"

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

PROJECT="Latchkey.xcodeproj"
SCHEME="Latchkey"
BUILD="${TMPDIR:-/tmp}"
BUILD="${BUILD%/}/latchkey-build"
DIST="$ROOT/dist"
APP="$BUILD/Build/Products/Release/Latchkey.app"

rm -rf "$BUILD" "$DIST"
mkdir -p "$DIST"

echo "==> Building Latchkey $VERSION"
# No signing and no entitlements file here: the Keychain Sharing capability needs a provisioning
# profile tied to one developer, so it cannot go into a build that other people will run.
# Latchkey falls back to the normal Keychain automatically and says so in Settings.
xcodebuild \
  -project "$PROJECT" \
  -scheme "$SCHEME" \
  -configuration Release \
  -destination 'generic/platform=macOS' \
  -derivedDataPath "$BUILD" \
  ARCHS="arm64 x86_64" \
  ONLY_ACTIVE_ARCH=NO \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGN_IDENTITY="" \
  CODE_SIGN_ENTITLEMENTS="" \
  build

if [ ! -d "$APP" ]; then
  echo "Build finished but $APP was not found." >&2
  exit 1
fi

echo "Chips in this build: $(lipo -archs "$APP/Contents/MacOS/Latchkey")"

echo "==> Signing (ad hoc)"
xattr -cr "$APP"
codesign --force --deep --sign - --options runtime "$APP"
codesign --verify --deep --strict "$APP"
echo "Entitlements in this build:"
codesign -d --entitlements - "$APP" 2>&1 | sed 's/^/    /' || true

echo "==> Making the .zip"
ZIP="$DIST/Latchkey-$VERSION.zip"
ditto -c -k --sequesterRsrc --keepParent "$APP" "$ZIP"

echo "==> Making the .dmg"
STAGE="$(mktemp -d)"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
DMG="$DIST/Latchkey-$VERSION.dmg"
hdiutil create -volname "Latchkey" -srcfolder "$STAGE" -ov -format UDZO "$DMG"
rm -rf "$STAGE"

echo "==> Checksums"
( cd "$DIST" && shasum -a 256 "Latchkey-$VERSION.zip" "Latchkey-$VERSION.dmg" | tee SHA256SUMS.txt )

echo
echo "Done. Files are in: $DIST"
ls -lh "$DIST"

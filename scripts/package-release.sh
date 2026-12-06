#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAG="${1:-v0.1.0}"
APP_BUNDLE="${2:-$REPO_ROOT/dist/MacSweep.app}"
DIST_DIR="$REPO_ROOT/dist"

if [[ ! -d "$APP_BUNDLE" ]]; then
    echo "error: expected app bundle directory at $APP_BUNDLE" >&2
    exit 1
fi

plutil -lint "$APP_BUNDLE/Contents/Info.plist"
codesign --verify --deep --strict "$APP_BUNDLE"

DMG_STAGE=""
# Removes the temporary DMG staging directory on script exit.
cleanup() {
    if [[ -n "$DMG_STAGE" && -d "$DMG_STAGE" ]]; then
        rm -rf "$DMG_STAGE"
    fi
}
trap cleanup EXIT INT TERM

mkdir -p "$DIST_DIR"

ZIP_NAME="MacSweep-${TAG}-arm64.zip"
DMG_NAME="MacSweep-${TAG}-arm64.dmg"

echo "==> Creating ZIP archive $DIST_DIR/$ZIP_NAME..."
rm -f "$DIST_DIR/$ZIP_NAME"
ditto -c -k --keepParent "$APP_BUNDLE" "$DIST_DIR/$ZIP_NAME"

echo "==> Creating DMG installer $DIST_DIR/$DMG_NAME..."
DMG_STAGE="$(mktemp -d)"
cp -R "$APP_BUNDLE" "$DMG_STAGE/MacSweep.app"
ln -s /Applications "$DMG_STAGE/Applications"

rm -f "$DIST_DIR/$DMG_NAME"
hdiutil create \
    -volname "MacSweep ${TAG}" \
    -srcfolder "$DMG_STAGE" \
    -ov \
    -format UDZO \
    "$DIST_DIR/$DMG_NAME"

echo "==> Generating SHA256SUMS.txt..."
(
    cd "$DIST_DIR"
    shasum -a 256 "$DMG_NAME" "$ZIP_NAME" > SHA256SUMS.txt
)

echo "==> Packaged:"
ls -lh "$DIST_DIR/$DMG_NAME" "$DIST_DIR/$ZIP_NAME" "$DIST_DIR/SHA256SUMS.txt"

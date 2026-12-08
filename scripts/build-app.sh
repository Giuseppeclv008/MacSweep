#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_PKG="$REPO_ROOT/app"
CORE_MANIFEST="$REPO_ROOT/core/Cargo.toml"
DIST_DIR="$REPO_ROOT/dist"
APP_BUNDLE="$DIST_DIR/MacSweep.app"
MACOS_DIR="$APP_BUNDLE/Contents/MacOS"
RESOURCES_DIR="$APP_BUNDLE/Contents/Resources"
IOC_HASHES_SRC="$REPO_ROOT/resources/ioc-hashes.json"
APP_ICON_SRC="$REPO_ROOT/resources/AppIcon.icns"
APP_VERSION="${MACSWEEP_VERSION:-0.1.0}"
APP_BUILD_NUMBER="${MACSWEEP_BUILD_NUMBER:-1}"

TMP_SWIFTPM_LIBS=""
# Removes the temporary SwiftPM compatibility libs directory on script exit.
cleanup() {
    if [[ -n "$TMP_SWIFTPM_LIBS" && -d "$TMP_SWIFTPM_LIBS" ]]; then
        rm -rf "$TMP_SWIFTPM_LIBS"
    fi
}
trap cleanup EXIT INT TERM

# Workaround for macOS CommandLineTools containing orphaned 2024 *.private.swiftinterface
# files alongside Swift 6.4.2 modules, which break bare `swift build`.
if [[ -z "${SWIFTPM_CUSTOM_LIBS_DIR:-}" ]]; then
    CLT_PM_DIR="/Library/Developer/CommandLineTools/usr/lib/swift/pm"
    ACTIVE_DEV_DIR="$(xcode-select -p 2>/dev/null || true)"
    if [[ "$ACTIVE_DEV_DIR" == "/Library/Developer/CommandLineTools" ]] \
        && [[ -d "$CLT_PM_DIR/ManifestAPI" && -d "$CLT_PM_DIR/PluginAPI" ]] \
        && [[ -n "$(find "$CLT_PM_DIR/ManifestAPI" "$CLT_PM_DIR/PluginAPI" -name '*.private.swiftinterface' -print -quit 2>/dev/null)" ]]; then
        TMP_SWIFTPM_LIBS="$(mktemp -d)"
        cp -R "$CLT_PM_DIR/ManifestAPI" "$TMP_SWIFTPM_LIBS/ManifestAPI"
        cp -R "$CLT_PM_DIR/PluginAPI" "$TMP_SWIFTPM_LIBS/PluginAPI"
        find "$TMP_SWIFTPM_LIBS" -name '*.private.swiftinterface' -delete
        export SWIFTPM_CUSTOM_LIBS_DIR="$TMP_SWIFTPM_LIBS"
    fi
fi

echo "==> Building Rust FFI static library (release)..."
cargo build --locked --release -p macsweep-ffi --manifest-path "$CORE_MANIFEST"

echo "==> Building Swift MacSweepApp executable (release)..."
SWIFT_BUILD_ARGS=(-c release --package-path "$APP_PKG" --disable-automatic-resolution)
if [[ -n "${MACSWEEP_SWIFT_DISABLE_SANDBOX:-}" ]]; then
    SWIFT_BUILD_ARGS+=(--disable-sandbox)
fi
swift build "${SWIFT_BUILD_ARGS[@]}"

BIN_DIR="$(swift build "${SWIFT_BUILD_ARGS[@]}" --show-bin-path)"
BIN_PATH="$BIN_DIR/MacSweepApp"
if [[ ! -x "$BIN_PATH" ]]; then
    echo "error: expected release binary not found at $BIN_PATH" >&2
    exit 1
fi

if [[ ! -f "$IOC_HASHES_SRC" ]]; then
    echo "error: expected resource not found at $IOC_HASHES_SRC" >&2
    exit 1
fi

if [[ ! -f "$APP_ICON_SRC" ]]; then
    echo "error: expected app icon not found at $APP_ICON_SRC" >&2
    exit 1
fi

echo "==> Assembling $APP_BUNDLE..."
rm -rf "$APP_BUNDLE"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

cp "$BIN_PATH" "$MACOS_DIR/MacSweep"
chmod 755 "$MACOS_DIR/MacSweep"
cp "$IOC_HASHES_SRC" "$RESOURCES_DIR/ioc-hashes.json"
cp "$APP_ICON_SRC" "$RESOURCES_DIR/AppIcon.icns"

# UI string tables (SwiftPM resource bundle) read by L10n at runtime.
L10N_BUNDLE="$BIN_DIR/MacSweep_MacSweepKit.bundle"
if [[ ! -d "$L10N_BUNDLE" ]]; then
    echo "error: expected localization bundle not found at $L10N_BUNDLE" >&2
    exit 1
fi
cp -R "$L10N_BUNDLE" "$RESOURCES_DIR/"

# macOS permission prompts follow the system language.
mkdir -p "$RESOURCES_DIR/it.lproj" "$RESOURCES_DIR/en.lproj"
cat > "$RESOURCES_DIR/it.lproj/InfoPlist.strings" <<'EOF'
"NSLocationWhenInUseUsageDescription" = "MacSweep usa la posizione solo se scegli di mostrare il nome della rete Wi-Fi (SSID) nell'overlay.";
"NSLocationUsageDescription" = "MacSweep usa la posizione solo se scegli di mostrare il nome della rete Wi-Fi (SSID) nell'overlay.";
"NSBluetoothAlwaysUsageDescription" = "MacSweep usa il Bluetooth solo per mostrare i dispositivi collegati e il loro livello batteria nell'overlay della barra dei menu.";
EOF
cat > "$RESOURCES_DIR/en.lproj/InfoPlist.strings" <<'EOF'
"NSLocationWhenInUseUsageDescription" = "MacSweep uses your location only if you choose to show the Wi-Fi network name (SSID) in the overlay.";
"NSLocationUsageDescription" = "MacSweep uses your location only if you choose to show the Wi-Fi network name (SSID) in the overlay.";
"NSBluetoothAlwaysUsageDescription" = "MacSweep uses Bluetooth only to show connected devices and their battery level in the menu bar overlay.";
EOF

cat > "$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>MacSweep</string>
    <key>CFBundleLocalizations</key>
    <array>
        <string>it</string>
        <string>en</string>
    </array>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>local.macsweep.app</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>MacSweep</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${APP_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${APP_BUILD_NUMBER}</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSLocationWhenInUseUsageDescription</key>
    <string>MacSweep usa la posizione solo se scegli di mostrare il nome della rete Wi-Fi (SSID) nell'overlay.</string>
    <key>NSLocationUsageDescription</key>
    <string>MacSweep usa la posizione solo se scegli di mostrare il nome della rete Wi-Fi (SSID) nell'overlay.</string>
    <key>NSBluetoothAlwaysUsageDescription</key>
    <string>MacSweep usa il Bluetooth solo per mostrare i dispositivi collegati e il loro livello batteria nell'overlay della barra dei menu.</string>
</dict>
</plist>
EOF

plutil -lint "$APP_BUNDLE/Contents/Info.plist"

echo "==> Code signing $APP_BUNDLE (ad-hoc)..."
codesign --force --deep --sign - "$APP_BUNDLE"

echo "==> Built $APP_BUNDLE"

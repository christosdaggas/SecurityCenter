#!/bin/bash
# AppImage Package Build Script for Security Center
# Builds an AppImage with the Tauri bundler.
# Output: dist/appimage/

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
ARCH="$(uname -m)"

cd "$PROJECT_DIR/tauri"

echo "==> Building AppImage for ${ARCH} with the Tauri bundler..."
npm run tauri build -- --bundles appimage

BUNDLE_DIR="$PROJECT_DIR/target/release/bundle/appimage"
mkdir -p "$PROJECT_DIR/dist/appimage"
APPIMAGE_FILE=$(ls -t "$BUNDLE_DIR"/*.AppImage 2>/dev/null | head -1)
if [ -n "$APPIMAGE_FILE" ]; then
    DEST="$PROJECT_DIR/dist/appimage/$(basename "$APPIMAGE_FILE" | tr ' ' '_')"
    cp "$APPIMAGE_FILE" "$DEST"
    chmod +x "$DEST"
    echo "[INFO] AppImage created: dist/appimage/$(basename "$DEST")"
    ls -lh "$DEST"
else
    echo "[ERROR] Failed to create AppImage"
    exit 1
fi

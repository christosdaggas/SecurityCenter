#!/bin/bash
# DEB Package Build Script for Security Center
# Builds a .deb with the Tauri bundler.
# Output: dist/deb/

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_DIR/tauri"

echo "==> Building DEB package with the Tauri bundler..."
npm run tauri build -- --bundles deb

BUNDLE_DIR="$PROJECT_DIR/target/release/bundle/deb"
mkdir -p "$PROJECT_DIR/dist/deb"
DEB_FILE=$(ls -t "$BUNDLE_DIR"/*.deb 2>/dev/null | head -1)
if [ -n "$DEB_FILE" ]; then
    DEST="$PROJECT_DIR/dist/deb/$(basename "$DEB_FILE" | tr ' ' '_')"
    cp "$DEB_FILE" "$DEST"
    echo "[INFO] DEB package created: dist/deb/$(basename "$DEST")"
    dpkg-deb --info "$DEST" 2>/dev/null || true
else
    echo "[ERROR] Failed to create DEB package"
    exit 1
fi

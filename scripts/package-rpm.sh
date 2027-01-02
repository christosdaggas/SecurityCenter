#!/bin/bash
# RPM Package Build Script for Security Center
# Builds an .rpm with the Tauri bundler.
# Output: dist/Rpm/

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_DIR/tauri"

if ! pkg-config --exists ayatana-appindicator3-0.1 && ! pkg-config --exists appindicator3-0.1; then
    echo "Missing AppIndicator development files. On Fedora install libappindicator-gtk3-devel and libdbusmenu-devel." >&2
    exit 1
fi

echo "==> Building RPM package with the Tauri bundler..."
npm run tauri build -- --bundles rpm

BUNDLE_DIR="$PROJECT_DIR/target/release/bundle/rpm"
mkdir -p "$PROJECT_DIR/dist/Rpm"
read -r version release < <(node -p 'const c=require("./src-tauri/tauri.conf.json"); `${c.version} ${c.bundle.linux.rpm.release}`')
RPM_FILE="$BUNDLE_DIR/Security Center-$version-$release.$(uname -m).rpm"
"$PROJECT_DIR/scripts/check-desktop-rpm.sh" "$RPM_FILE"
DEST="$PROJECT_DIR/dist/Rpm/$(basename "$RPM_FILE" | tr ' ' '_')"
install -m644 "$RPM_FILE" "$DEST"
echo "Built $DEST"

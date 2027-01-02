#!/bin/bash
# Doctor Script for Security Center
# Checks dependencies and system readiness for building the Tauri app and packages.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

ok() { echo -e "  ${GREEN}✓${NC} $1"; }
fail() { echo -e "  ${RED}✗${NC} $1"; ERRORS=$((ERRORS+1)); }
warn() { echo -e "  ${YELLOW}!${NC} $1"; }

ERRORS=0

echo "=== Security Center Build Environment Check ==="
echo ""

# Rust toolchain
echo "Rust Toolchain:"
if command -v rustc &> /dev/null; then
    ok "rustc $(rustc --version | cut -d' ' -f2)"
else
    fail "rustc not found"
fi

if command -v cargo &> /dev/null; then
    ok "cargo $(cargo --version | cut -d' ' -f2)"
else
    fail "cargo not found"
fi

# Node.js toolchain (front end + Tauri CLI)
echo ""
echo "Node.js Toolchain:"
if command -v node &> /dev/null; then
    NODE_MAJOR=$(node --version | sed 's/^v\([0-9]*\).*/\1/')
    if [ "$NODE_MAJOR" -ge 20 ]; then
        ok "node $(node --version)"
    else
        fail "node $(node --version) is too old (need 20+)"
    fi
else
    fail "node not found (install Node.js 20+)"
fi

if command -v npm &> /dev/null; then
    ok "npm $(npm --version)"
else
    fail "npm not found"
fi

if [ -d "$PROJECT_DIR/tauri/node_modules/@tauri-apps/cli" ]; then
    ok "@tauri-apps/cli installed in tauri/node_modules"
else
    warn "@tauri-apps/cli not installed (run: cd tauri && npm install)"
fi

# Tauri Linux runtime/build libraries
echo ""
echo "Tauri Linux Libraries:"
for pc in webkit2gtk-4.1 javascriptcoregtk-4.1 gtk+-3.0 libsoup-3.0; do
    if pkg-config --exists "$pc" 2>/dev/null; then
        ok "$pc $(pkg-config --modversion "$pc")"
    else
        fail "$pc not found (install the Tauri Linux prerequisites)"
    fi
done

if pkg-config --exists librsvg-2.0 2>/dev/null; then
    ok "librsvg-2.0 $(pkg-config --modversion librsvg-2.0)"
else
    warn "librsvg-2.0 not found (needed by some package formats)"
fi

# Packaging tools
echo ""
echo "Packaging Tools:"
if command -v dpkg-deb &> /dev/null; then
    ok "dpkg-deb (DEB packages)"
else
    warn "dpkg-deb not found (DEB output unavailable)"
fi

if command -v rpm &> /dev/null; then
    ok "rpm (RPM packages)"
else
    warn "rpm not found (RPM output unavailable)"
fi

if command -v appimagetool &> /dev/null; then
    ok "appimagetool (system-wide)"
else
    warn "appimagetool not on PATH (the Tauri bundler downloads it on demand)"
fi

if command -v jq &> /dev/null; then
    ok "jq (release manifest generation)"
else
    warn "jq not found (release-build.sh writes an empty artifact list)"
fi

# Summary
echo ""
echo "=== Summary ==="
if [ $ERRORS -eq 0 ]; then
    echo -e "${GREEN}All required dependencies are installed!${NC}"
    exit 0
else
    echo -e "${RED}$ERRORS required dependencies are missing.${NC}"
    exit 1
fi

#!/bin/bash
# Clean Script for Security Center
# Safely removes build outputs.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_DIR"

echo "==> Cleaning build artifacts..."

# Cargo workspace target (includes Tauri release bundles)
rm -rf "$PROJECT_DIR/target"

# Front-end build output and generated Tauri artifacts
rm -rf "$PROJECT_DIR/tauri/dist"
rm -rf "$PROJECT_DIR/tauri/src-tauri/gen"

# Distribution output
rm -rf "$PROJECT_DIR/dist"

# Crate-local build output
rm -rf "$PROJECT_DIR/tauri/src-tauri/target"

# Old packaging scratch directories
rm -rf "$PROJECT_DIR/target/appimage" "$PROJECT_DIR/target/debian" \
       "$PROJECT_DIR/target/generate-rpm" "$PROJECT_DIR/target/rpmbuild"
rm -rf "$PROJECT_DIR/debian"

echo "[INFO] Clean complete"

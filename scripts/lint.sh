#!/bin/bash
# Lint Script for Security Center
# Runs formatting and clippy checks for the whole workspace.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

cd "$PROJECT_DIR"

ERRORS=0

echo "==> Running cargo fmt check..."
if cargo fmt --all -- --check 2>&1; then
    echo "[OK] Code formatting is correct"
else
    echo "[WARN] Code formatting issues found. Run 'cargo fmt --all' to fix."
    ERRORS=$((ERRORS+1))
fi

echo ""
# tauri-build needs the compiled front end to exist before clippy runs.
if [ ! -d "$PROJECT_DIR/tauri/dist" ]; then
    if [ -d "$PROJECT_DIR/tauri/node_modules" ]; then
        echo "==> Building front end assets (missing tauri/dist)..."
        (cd "$PROJECT_DIR/tauri" && npm run build)
        echo ""
    else
        echo "[WARN] tauri/dist is missing and node_modules is not installed."
        echo "       Run 'cd tauri && npm install && npm run build' first."
    fi
fi

echo "==> Running cargo clippy..."
if cargo clippy --workspace --all-targets -- -D warnings 2>&1; then
    echo "[OK] No clippy warnings"
else
    echo "[WARN] Clippy warnings found"
    ERRORS=$((ERRORS+1))
fi

echo ""
if [ $ERRORS -eq 0 ]; then
    echo "=== All lint checks passed! ==="
    exit 0
else
    echo "=== $ERRORS lint check(s) had issues ==="
    exit 1
fi

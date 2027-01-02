#!/usr/bin/env bash
# Download the free IP2Location LITE DB1 country database for offline GeoIP lookups.
#
# IP2Location LITE is licensed CC BY-SA 4.0 (attribution required).
# The archive is refreshed monthly.
#
# Usage: sudo scripts/fetch-geoip.sh [target-dir]
#   target-dir defaults to /usr/share/GeoIP
set -euo pipefail

TARGET_DIR="${1:-/usr/share/GeoIP}"
URL="https://download.ip2location.com/lite/IP2LOCATION-LITE-DB1.MMDB.ZIP"
DEST="${TARGET_DIR}/ip2location-lite-db1.mmdb"

for tool in curl unzip; do
    command -v "$tool" >/dev/null 2>&1 || { echo "error: '$tool' is required" >&2; exit 1; }
done

echo "Downloading IP2Location LITE DB1 ..."
mkdir -p "$TARGET_DIR"
tmp="$(mktemp)"
trap 'rm -f "$tmp" "$tmp.zip"' EXIT

if ! curl -fSL "$URL" -o "$tmp.zip"; then
    echo "error: download failed. Check https://lite.ip2location.com" >&2
    exit 1
fi

if ! unzip -p "$tmp.zip" '*.MMDB' > "$tmp"; then
    echo "error: archive did not contain an MMDB database" >&2
    exit 1
fi
install -m 0644 "$tmp" "$DEST"

echo "Installed: $DEST"
echo "Security Center will show country flags on the next Network Exposure scan."
echo "Data © IP2Location (https://lite.ip2location.com), licensed CC BY-SA 4.0."

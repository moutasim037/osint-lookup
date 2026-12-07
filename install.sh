#!/usr/bin/env bash
# Ubuntu installer: venv + hash-pinned Python packages + checksum-verified PhoneInfoga binary.
# No sudo needed except for apt packages (python3 python3-venv curl gnupg).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
python3 -m venv .venv
.venv/bin/pip install --require-hashes --no-deps -r requirements.txt

VER="v2.11.0"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)  A=x86_64; PIN=6173dfc4ec009a6fe688068bac5a250646f5a8f56409098f5edcc7e404b12a52;;
  aarch64) A=arm64;  PIN=bc8ed51e3e20fe4b82999aac16a7925f783562346563ba4b26e33c90434cd58b;;
  *) echo "Unsupported arch $ARCH" >&2; exit 1;;
esac
BASE="https://github.com/sundowndev/phoneinfoga/releases/download/$VER"
FILE="phoneinfoga_Linux_$A.tar.gz"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
curl -fsSL -o "$TMP/$FILE" "$BASE/$FILE"
curl -fsSL -o "$TMP/checksums.txt" "$BASE/phoneinfoga_checksums.txt"
# 1) the checksum published with the release, 2) the value pinned in this script. Both must match.
( cd "$TMP" && grep " $FILE\$" checksums.txt | sha256sum -c - )
echo "$PIN  $TMP/$FILE" | sha256sum -c -
mkdir -p bin
tar xzf "$TMP/$FILE" -C bin phoneinfoga
bin/phoneinfoga version
echo "Installed. Try: ./lookup.sh <username|email|phone>"

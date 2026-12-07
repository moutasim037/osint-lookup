#!/usr/bin/env bash
# Ubuntu installer: venv + Python packages + PhoneInfoga binary. No sudo needed except for apt packages.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
mkdir -p bin
ARCH="$(uname -m)"; case "$ARCH" in x86_64) A=x86_64;; aarch64) A=arm64;; *) echo "Unsupported arch $ARCH"; exit 1;; esac
VER="v2.11.0"
curl -fsSL "https://github.com/sundowndev/phoneinfoga/releases/download/$VER/phoneinfoga_Linux_$A.tar.gz" | tar xz -C bin phoneinfoga
bin/phoneinfoga version
echo "Installed. Try: ./lookup.sh <username|email|phone>"

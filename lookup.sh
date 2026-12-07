#!/usr/bin/env bash
# One command: ./lookup.sh <username | email | phone>   (see README.md)
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ ! -x "$DIR/.venv/bin/python" ]; then
  echo "Virtual env not found. Run ./install.sh first (it installs pinned, hash-checked dependencies)." >&2
  exit 1
fi
exec "$DIR/.venv/bin/python" "$DIR/src/lookup.py" "$@"

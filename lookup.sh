#!/usr/bin/env bash
# One command: ./lookup.sh <username | email | phone>   (see README.md)
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ ! -x "$DIR/.venv/bin/python" ]; then
  echo "Virtual env not found. Run: python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt" >&2
  exit 1
fi
exec "$DIR/.venv/bin/python" "$DIR/src/lookup.py" "$@"

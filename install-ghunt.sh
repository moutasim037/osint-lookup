#!/usr/bin/env bash
# Optional: installs GHunt (Google account step, --ghunt) in its OWN virtual environment .venv-ghunt.
# Hash-pinned like the main install. Needs Python 3.12 (python3 --version).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
python3 - <<'PY'
import sys
if sys.version_info < (3, 11):
    sys.exit("GHunt's pinned packages need Python 3.11 or newer (3.12 recommended). Found %d.%d." % sys.version_info[:2])
PY
python3 -m venv .venv-ghunt
.venv-ghunt/bin/pip install --require-hashes --no-deps -r requirements-ghunt.txt
.venv-ghunt/bin/python -c "import ghunt, imagehash, PIL; print('GHunt', ghunt.__name__, 'imports fine; Pillow', PIL.__version__)"
echo "Installed. Next: create your session file (README, 'Google account step', steps 1-4), then:"
echo "  ./lookup.sh you@gmail.com --ghunt --ghunt-creds ~/.config/osint-lookup/ghunt-creds.m"

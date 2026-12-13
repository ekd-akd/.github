#!/usr/bin/env bash
# Startet veroeffentlichen.py mit den gesperrten Abhaengigkeiten aus uv.lock. Alles, was uv anlegt, liegt unter
# RUNNER_TEMP: der Runner-Container laeuft als root, und ~/.cache oder .venv im Action-Ordner sollen unberuehrt
# bleiben. --frozen prueft die Hashes aus uv.lock und aendert sie nie; Optionen statt UV_*-Variablen, damit ein
# zu altes uv laut scheitert statt sie still zu ignorieren.
set -euo pipefail
aktion="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="${RUNNER_TEMP:?RUNNER_TEMP fehlt}/stand-publish"
mkdir -p "$tmp"
export UV_CACHE_DIR="${UV_CACHE_DIR:-$tmp/uv-cache}" UV_PROJECT_ENVIRONMENT="$tmp/venv"
exec uv --no-config --no-python-downloads --project "$aktion" run --frozen --no-dev \
  python "$aktion/veroeffentlichen.py" "$@"

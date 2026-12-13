#!/usr/bin/env bash
# Startet veroeffentlichen.py mit den gesperrten Abhaengigkeiten aus uv.lock. Alles, was uv anlegt, liegt unter
# RUNNER_TEMP: der Runner-Container laeuft als root, und ~/.cache oder .venv im Action-Ordner sollen unberuehrt
# bleiben. UV_FROZEN prueft die Hashes aus uv.lock, UV_PYTHON_DOWNLOADS=never nimmt nur das System-Python.
set -euo pipefail
aktion="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="${RUNNER_TEMP:?RUNNER_TEMP fehlt}/stand-publish"
mkdir -p "$tmp"
export UV_CACHE_DIR="${UV_CACHE_DIR:-$tmp/uv-cache}" UV_PROJECT_ENVIRONMENT="$tmp/venv" UV_PROJECT="$aktion"
export UV_PYTHON_DOWNLOADS=never UV_FROZEN=1 UV_NO_DEV=1 UV_NO_CONFIG=1
exec uv run python "$aktion/veroeffentlichen.py" "$@"

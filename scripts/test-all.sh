#!/usr/bin/env bash
# Run the backend and frontend test suites. Browser E2E: see README (needs running servers).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="$ROOT/backend/.venv/bin/python"; [ -x "$PY" ] || PY="$ROOT/backend/.venv/Scripts/python.exe"; [ -x "$PY" ] || PY=python

echo "== backend (pytest)"
(cd "$ROOT/backend" && "$PY" -m pytest -q)
echo "== frontend (typecheck + vitest)"
(cd "$ROOT/frontend" && npm run typecheck && npm test)

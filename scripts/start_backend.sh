#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

source "$PROJECT_ROOT/backend/.venv/bin/activate"
cd "$PROJECT_ROOT/backend"
echo "[SOVREN] Starting Sovren API (:8000) + Target Web App (:9000)..."
exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

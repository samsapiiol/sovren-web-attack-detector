#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

echo "[SOVREN] Setting up Python venv in $PROJECT_ROOT/backend/.venv..."
export PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1
python3 -m venv "$PROJECT_ROOT/backend/.venv"
source "$PROJECT_ROOT/backend/.venv/bin/activate"
pip install --upgrade pip
pip install -r "$PROJECT_ROOT/backend/requirements.txt"

echo "[SOVREN] Training Attack ML Classifier..."
cd "$PROJECT_ROOT/backend"
python3 -c "from app.ml.classifier import classifier; print(classifier.train())"
echo "[SOVREN] Setup complete!"

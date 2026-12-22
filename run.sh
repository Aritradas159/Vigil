#!/usr/bin/env bash
set -euo pipefail

echo "=== Vigil One-Command Setup & Launch ==="

if [ ! -f ".env" ] && [ -f ".env.example" ]; then
  cp .env.example .env
  echo "[INFO] Created .env from .env.example (edit GROQ_API_KEY to enable Live GroqCloud mode)."
fi

python3 -m pip install -q -r requirements.txt
python3 -m unittest discover -s tests -v

echo "[INFO] Starting Vigil SRE Mission Control at http://127.0.0.1:8000"
exec python3 -m uvicorn vigil.api:app --host 127.0.0.1 --port 8000

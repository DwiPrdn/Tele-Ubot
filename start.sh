#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY_BIN="${PY_BIN:-$( ([ -x "$ROOT_DIR/.venv/bin/python" ] && echo "$ROOT_DIR/.venv/bin/python") || ([ -x "$ROOT_DIR/venv/bin/python" ] && echo "$ROOT_DIR/venv/bin/python") || command -v radp-worker 2>/dev/null || command -v python3 2>/dev/null || true)}"
if [[ -z "$PY_BIN" || ! -x "$PY_BIN" ]]; then
  echo "❌ Python 3 tidak ditemukan! Install python3 atau set PY_BIN."
  exit 1
fi
cd "$ROOT_DIR"

if [[ ! -f "$ROOT_DIR/vault/session.enc" ]]; then
  echo "⚠️  Vault session belum ada ($ROOT_DIR/vault/session.enc)."
  echo "👉 Login dulu dengan: cd $ROOT_DIR && ./login.sh"
  exit 1
fi

exec "$PY_BIN" "$ROOT_DIR/run.py"

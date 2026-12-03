#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Tele-Ubot — Universal Installer, Cython Builder & Installation Validator
# Installs Python build tools, dependencies, compiles vault.so + ubot_core.so,
# and validates runtime readiness without overwriting existing sessions.
# ==============================================================================

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ASSUME_YES=0
NO_SYSTEM=0
NO_VENV=0
SKIP_BUILD=0
CHECK_ONLY=0
CHECK_FAILS=0

usage() {
  cat <<EOF
Usage: ./install.sh [OPTIONS]

Installer & validator for Tele-Ubot (Hardened Cython Telegram Userbot).

Options:
  -y, --yes        Unattended mode
  --no-system      Skip apt/dnf/pacman build dependencies
  --no-venv        Use system Python / radp-worker instead of ./.venv
  --skip-build     Skip compiling Cython .so modules
  --check          Read-only validation check (exit 0 only if installation is healthy)
  -h, --help       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -y|--yes) ASSUME_YES=1; shift ;;
    --no-system) NO_SYSTEM=1; shift ;;
    --no-venv) NO_VENV=1; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "❌ Unknown option: $1"; usage; exit 1 ;;
  esac
done

info() { echo "ℹ️  $*"; }
ok()   { echo "✅ $*"; }
warn() { echo "⚠️  $*"; }
fail() { echo "❌ $*"; CHECK_FAILS=$((CHECK_FAILS + 1)); }

run_priv() {
  if [[ "$EUID" -eq 0 ]]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    fail "Akses root/sudo dibutuhkan untuk: $*"
    return 1
  fi
}

find_python() {
  if [[ -x "$ROOT_DIR/.venv/bin/python" ]]; then
    echo "$ROOT_DIR/.venv/bin/python"
  elif [[ -x "$ROOT_DIR/venv/bin/python" ]]; then
    echo "$ROOT_DIR/venv/bin/python"
  elif command -v radp-worker >/dev/null 2>&1; then
    command -v radp-worker
  elif command -v python3 >/dev/null 2>&1; then
    command -v python3
  else
    echo ""
  fi
}

install_system_deps() {
  [[ "$NO_SYSTEM" -eq 1 ]] && { warn "Skipping system package install (--no-system)."; return 0; }
  local missing=()
  command -v python3 >/dev/null 2>&1 || missing+=(python3)
  command -v gcc >/dev/null 2>&1 || missing+=(build-essential)
  command -v strip >/dev/null 2>&1 || missing+=(binutils)

  if command -v apt-get >/dev/null 2>&1; then
    local py_inc
    py_inc="$(python3 -c 'import sysconfig; print(sysconfig.get_path("include"))' 2>/dev/null || true)"
    [[ -n "$py_inc" && -f "$py_inc/Python.h" ]] || missing+=(python3-dev)
    python3 -m venv --help >/dev/null 2>&1 || missing+=(python3-venv)
    if [[ ${#missing[@]} -gt 0 ]]; then
      info "Installing OS build tools: ${missing[*]}"
      run_priv apt-get update -qq
      run_priv env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing[@]}"
    fi
  elif [[ ${#missing[@]} -gt 0 ]]; then
    if command -v dnf >/dev/null 2>&1; then
      run_priv dnf install -y gcc python3-devel binutils
    elif command -v pacman >/dev/null 2>&1; then
      run_priv pacman -Sy --noconfirm base-devel python
    else
      warn "Package manager tidak dikenali; pastikan gcc, python3-dev, binutils terinstall."
    fi
  fi
}

validate_installation() {
  echo "=== Validasi Instalasi Tele-Ubot ($ROOT_DIR) ==="
  local pybin
  pybin="$(find_python)"
  if [[ -n "$pybin" && -x "$pybin" ]]; then
    ok "Python runtime: $("$pybin" --version 2>&1) ($pybin)"
  else
    fail "Python 3 tidak ditemukan."
  fi

  local have_vault_so=0 have_core_so=0
  ls "$ROOT_DIR"/vault*.so >/dev/null 2>&1 && have_vault_so=1
  ls "$ROOT_DIR"/ubot_core*.so >/dev/null 2>&1 && have_core_so=1

  if [[ "$have_vault_so" -eq 1 && "$have_core_so" -eq 1 ]]; then
    ok "Native Cython binaries (vault*.so & ubot_core*.so) terpasang"
  elif [[ -f "$ROOT_DIR/src/build_cython.py" ]]; then
    info "Binary .so belum dikompilasi (src/build_cython.py siap dijalankan saat setup)"
  else
    fail "Baik binary .so maupun src/build_cython.py tidak ditemukan."
  fi

  if [[ "$have_vault_so" -eq 0 && -f "$ROOT_DIR/src/build_cython.py" ]]; then
    for tool in gcc strip; do
      if command -v "$tool" >/dev/null 2>&1; then
        ok "Build tool '$tool' tersedia"
      else
        fail "Build tool '$tool' belum terinstall (dibutuhkan untuk compile Cython)."
      fi
    done
  fi

  if [[ -n "$pybin" && -x "$pybin" ]]; then
    if "$pybin" -c 'import aiohttp, cryptography, PIL, psutil, dotenv, speedtest, telethon' 2>/dev/null; then
      ok "Seluruh modul runtime Python (Telethon, cryptography, aiohttp, dll) valid"
    else
      fail "Ada modul runtime Python yang belum terinstall (cek requirements.txt)"
    fi

    if "$pybin" -m py_compile "$ROOT_DIR/run.py" 2>/dev/null; then
      ok "Syntax check run.py bersih"
    else
      fail "Syntax error di run.py"
    fi

    if [[ "$have_vault_so" -eq 1 && "$have_core_so" -eq 1 ]]; then
      if (cd "$ROOT_DIR" && "$pybin" -c 'import vault, ubot_core' 2>/dev/null); then
        ok "Import native modules (vault.so & ubot_core.so) berhasil"
      else
        fail "Gagal load vault.so / ubot_core.so (cek kecocokan versi Python)"
      fi
    fi
  fi

  if [[ -f "$ROOT_DIR/.env" ]]; then
    ok "File .env ditemukan"
  else
    warn "File .env belum ada (salin dari .env.example lalu isi TG_API_ID & TG_API_HASH)"
  fi

  if [[ -f "$ROOT_DIR/vault/session.enc" ]]; then
    ok "Encrypted vault/session.enc sudah ada (siap start)"
  else
    info "vault/session.enc belum ada — login dulu dengan: ./login.sh"
  fi

  if [[ "$CHECK_FAILS" -gt 0 ]]; then
    echo "❌ Validasi Tele-Ubot gagal ($CHECK_FAILS error)."
    return 1
  fi
  echo "🎉 Validasi Tele-Ubot LULUS!"
  return 0
}

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  validate_installation
  exit $?
fi

cd "$ROOT_DIR"
install_system_deps

if [[ "$NO_VENV" -eq 0 ]]; then
  PY_SYS="$(command -v radp-worker 2>/dev/null || command -v python3)"
  if [[ ! -x "$ROOT_DIR/.venv/bin/python" ]]; then
    if command -v radp-worker >/dev/null 2>&1 && radp-worker -c 'import aiohttp, cryptography, Cython, PIL, psutil, dotenv, setuptools, speedtest, telethon' 2>/dev/null; then
      ok "Shared Python (radp-worker) sudah lengkap dengan seluruh dependency."
    else
      info "Membuat Python virtualenv di .venv..."
      "$PY_SYS" -m venv "$ROOT_DIR/.venv"
      "$ROOT_DIR/.venv/bin/pip" install --upgrade pip
      "$ROOT_DIR/.venv/bin/pip" install -r "$ROOT_DIR/requirements.txt"
    fi
  else
    info "Memperbarui dependencies di .venv..."
    "$ROOT_DIR/.venv/bin/pip" install -r "$ROOT_DIR/requirements.txt"
  fi
fi

PYBIN="$(find_python)"
[[ -n "$PYBIN" && -x "$PYBIN" ]] || { echo "❌ Python runtime tidak tersedia."; exit 1; }

if [[ ! -f "$ROOT_DIR/.env" && -f "$ROOT_DIR/.env.example" ]]; then
  cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
  chmod 600 "$ROOT_DIR/.env"
  ok "Membuat .env baru dari .env.example (mode 0600)"
fi

if [[ "$SKIP_BUILD" -eq 0 && -f "$ROOT_DIR/src/build_cython.py" ]]; then
  if ! ls "$ROOT_DIR"/vault*.so >/dev/null 2>&1 || ! ls "$ROOT_DIR"/ubot_core*.so >/dev/null 2>&1; then
    info "Mengompilasi Cython native modules (vault.so & ubot_core.so)..."
    "$PYBIN" "$ROOT_DIR/src/build_cython.py"
  else
    ok "Native modules (.so) sudah tersedia, lewati rebuild."
  fi
fi

mkdir -p -m 700 "$ROOT_DIR/vault" "$ROOT_DIR/data" "$ROOT_DIR/logs"
chmod +x "$ROOT_DIR/start.sh" "$ROOT_DIR/login.sh" "$ROOT_DIR/setup-service.sh" "$ROOT_DIR/install.sh" 2>/dev/null || true

validate_installation
echo ""
echo "Langkah berikutnya:"
echo "  1. Isi .env (TG_API_ID, TG_API_HASH, GEMINI_KEYS, GROQ_KEY)"
echo "  2. Login Telegram + buat Owner PIN: ./login.sh"
echo "  3. Pasang service: ./setup-service.sh"

#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Tele-Ubot — Multi-Instance Safe Systemd Service Installer
# Detects existing systemd service name collisions so multiple users/instances
# can safely coexist on the same VPS without overwriting each other.
# ==============================================================================

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
RUN_USER="$(id -un)"
RUN_GROUP="$(id -gn)"
BASE_NAME="tele-ubot"
DESCRIPTION="Hardened Telegram Userbot (Cython Native + AES-256-GCM Path/Inode Vault)"

CUSTOM_NAME=""
ASSUME_YES=0
USER_MODE=0
FORCE=0
DRY_RUN=0
NO_START=0

usage() {
  cat <<EOF
Usage: ./setup-service.sh [OPTIONS]

Multi-instance safe systemd installer for Tele-Ubot.
Automatically detects existing systemd service name collisions on the same VPS.

Options:
  --name <service>   Explicit systemd service name (without .service suffix)
  --user             Install as user-level systemd service (~/.config/systemd/user/, no sudo needed)
  -y, --yes          Non-interactive mode (auto-accept detected unique service name)
  --no-start         Install and enable service file without starting immediately
  --dry-run          Preview detected name and generated unit file without writing
  --force            Allow overwriting an existing unit owned by a different directory
  -h, --help         Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --name)
      CUSTOM_NAME="${2:-}"
      shift 2
      ;;
    --name=*)
      CUSTOM_NAME="${1#*=}"
      shift
      ;;
    --user)
      USER_MODE=1
      shift
      ;;
    -y|--yes)
      ASSUME_YES=1
      shift
      ;;
    --no-start)
      NO_START=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "❌ Unknown option: $1"
      usage
      exit 1
      ;;
  esac
done

sanitize_slug() {
  echo "$1" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9_-]+/-/g; s/^-+//; s/-+$//'
}

validate_service_name() {
  local n="$1"
  [[ -n "$n" && "$n" =~ ^[a-zA-Z0-9._-]+$ ]]
}

if [[ "$USER_MODE" -eq 1 ]]; then
  UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  USE_SUDO=0
else
  UNIT_DIR="/etc/systemd/system"
  if [[ "$EUID" -eq 0 ]]; then
    USE_SUDO=0
  elif command -v sudo >/dev/null 2>&1; then
    USE_SUDO=1
  else
    echo "⚠️  'sudo' not found and not running as root. Switching to --user systemd mode."
    USER_MODE=1
    UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
    USE_SUDO=0
  fi
fi

run_priv() {
  if [[ "$USE_SUDO" -eq 1 ]]; then
    sudo "$@"
  else
    "$@"
  fi
}

unit_workdir() {
  local f="$1"
  [[ -f "$f" ]] || return 1
  local wd
  wd="$(grep -E '^WorkingDirectory=' "$f" 2>/dev/null | head -n 1 | cut -d= -f2- | tr -d '[:space:]')"
  if [[ -n "$wd" && -d "$wd" ]]; then
    (cd "$wd" 2>/dev/null && pwd -P) || echo "$wd"
  else
    echo "$wd"
  fi
}

unit_is_same_instance() {
  local f="$1"
  [[ -f "$f" ]] || return 1
  local existing_wd
  existing_wd="$(unit_workdir "$f" || true)"
  [[ -n "$existing_wd" && "$existing_wd" == "$ROOT_DIR" ]]
}

unit_exists_other() {
  local name="$1"
  local f="$UNIT_DIR/${name}.service"
  [[ -f "$f" ]] && ! unit_is_same_instance "$f"
}

detect_default_service_name() {
  local user_slug dir_slug cand n
  user_slug="$(sanitize_slug "$RUN_USER")"
  dir_slug="$(sanitize_slug "$(basename "$ROOT_DIR")")"

  if ! unit_exists_other "$BASE_NAME"; then
    echo "$BASE_NAME"
    return
  fi

  for cand in "${BASE_NAME}-${user_slug}" "${BASE_NAME}-${dir_slug}"; do
    if [[ -n "$cand" && "$cand" != "${BASE_NAME}-" ]] && ! unit_exists_other "$cand"; then
      echo "$cand"
      return
    fi
  done

  n=2
  while true; do
    cand="${BASE_NAME}-${user_slug}-${n}"
    if ! unit_exists_other "$cand"; then
      echo "$cand"
      return
    fi
    n=$((n + 1))
  done
}

# --- 1. Resolve Service Name (with Collision Detection) ---
DEFAULT_NAME="$(detect_default_service_name)"
SERVICE_NAME=""

if [[ -n "$CUSTOM_NAME" ]]; then
  SERVICE_NAME="${CUSTOM_NAME%.service}"
else
  if unit_exists_other "$BASE_NAME"; then
    echo "⚠️  Conflict detected: '${BASE_NAME}.service' already exists for another instance on this VPS!"
    echo "💡 Auto-suggested unique service name: '${DEFAULT_NAME}'"
  elif unit_is_same_instance "$UNIT_DIR/${BASE_NAME}.service"; then
    echo "ℹ️  Existing '${BASE_NAME}.service' already points to this directory ($ROOT_DIR)."
  fi

  if [[ "$ASSUME_YES" -eq 1 || ! -t 0 ]]; then
    SERVICE_NAME="$DEFAULT_NAME"
  else
    read -r -p "Systemd service name [${DEFAULT_NAME}]: " INPUT_NAME
    SERVICE_NAME="${INPUT_NAME:-$DEFAULT_NAME}"
    SERVICE_NAME="${SERVICE_NAME%.service}"
  fi
fi

if ! validate_service_name "$SERVICE_NAME"; then
  echo "❌ Invalid service name '$SERVICE_NAME'. Allowed characters: letters, digits, '.', '_', '-'."
  exit 1
fi

SERVICE_FILE="$UNIT_DIR/${SERVICE_NAME}.service"

if unit_exists_other "$SERVICE_NAME" && [[ "$FORCE" -ne 1 ]]; then
  echo "🚫 Refusing to overwrite '${SERVICE_NAME}.service' because it belongs to a different installation!"
  echo "   Use another name with: ./setup-service.sh --name ${DEFAULT_NAME}"
  echo "   (Or pass --force if you intentionally want to replace it.)"
  exit 1
fi

# --- 2. Generate Systemd Unit ---
if [[ "$USER_MODE" -eq 1 ]]; then
  UNIT_CONTENT="[Unit]
Description=${DESCRIPTION} (${SERVICE_NAME})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${ROOT_DIR}
Environment=\"PATH=/usr/local/bin:/usr/bin:/bin\"
ExecStart=${ROOT_DIR}/start.sh
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=default.target"
else
  UNIT_CONTENT="[Unit]
Description=${DESCRIPTION} (${SERVICE_NAME})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_GROUP}
WorkingDirectory=${ROOT_DIR}
Environment=\"PATH=/usr/local/bin:/usr/bin:/bin\"
ExecStart=${ROOT_DIR}/start.sh
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target"
fi

echo ""
echo "📋 Target service : ${SERVICE_NAME}.service"
echo "📁 WorkingDir     : ${ROOT_DIR}"
echo "👤 Run user       : ${RUN_USER}"
echo "📄 Unit file      : ${SERVICE_FILE}"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo ""
  echo "----- [DRY-RUN] Generated Unit -----"
  echo "$UNIT_CONTENT"
  echo "------------------------------------"
  exit 0
fi

chmod +x "$ROOT_DIR/start.sh"

if [[ "$USER_MODE" -eq 1 ]]; then
  mkdir -p "$UNIT_DIR"
  printf '%s\n' "$UNIT_CONTENT" > "$SERVICE_FILE"
  systemctl --user daemon-reload
  if [[ "$NO_START" -eq 1 ]]; then
    systemctl --user enable "${SERVICE_NAME}.service"
    echo "✅ Installed & enabled user service '${SERVICE_NAME}.service'."
  else
    systemctl --user enable --now "${SERVICE_NAME}.service"
    echo "✅ Installed & started user service '${SERVICE_NAME}.service'!"
  fi
  echo ""
  echo "Manage commands:"
  echo "  systemctl --user status ${SERVICE_NAME}.service"
  echo "  journalctl --user -u ${SERVICE_NAME}.service -f"
  echo "  systemctl --user restart ${SERVICE_NAME}.service"
  echo "  Tip (keep running after logout): sudo loginctl enable-linger ${RUN_USER}"
else
  printf '%s\n' "$UNIT_CONTENT" | run_priv tee "$SERVICE_FILE" >/dev/null
  run_priv systemctl daemon-reload
  if [[ "$NO_START" -eq 1 ]]; then
    run_priv systemctl enable "${SERVICE_NAME}.service"
    echo "✅ Installed & enabled '${SERVICE_NAME}.service'."
  else
    run_priv systemctl enable --now "${SERVICE_NAME}.service"
    echo "✅ Installed & started '${SERVICE_NAME}.service'!"
  fi
  echo ""
  echo "Manage commands:"
  echo "  sudo systemctl status ${SERVICE_NAME}.service"
  echo "  sudo journalctl -u ${SERVICE_NAME}.service -f"
  echo "  sudo systemctl restart ${SERVICE_NAME}.service"
fi

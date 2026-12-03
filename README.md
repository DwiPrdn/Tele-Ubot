# Tele-Ubot — Hardened Telegram Userbot (Cython Native + AES-256-GCM Vault)

[![Python](https://img.shields.io/badge/Python-3.12%2B-blue?logo=python&logoColor=white)](https://www.python.org/)
[![Cython](https://img.shields.io/badge/Compiled-Cython%20ELF%20.so-orange)](https://cython.org/)
[![Telethon](https://img.shields.io/badge/Telegram-Telethon%20MTProto-blueviolet?logo=telegram&logoColor=white)](https://github.com/LonamiWebs/Telethon)
[![Encryption](https://img.shields.io/badge/Vault-AES--256--GCM%20%2B%20Scrypt-red?logo=letsencrypt&logoColor=white)](#security-architecture)

A security-hardened personal Telegram Userbot compiled into stripped native **Cython ELF shared libraries (`.so`)** with a zero-plaintext encrypted session vault bound to the host machine and filesystem inode.

---

## Security Architecture

- **Native Compiled Core (`vault.so` & `ubot_core.so`)**: `src/build_cython.py` compiles the vault and userbot logic into stripped native `.so` binaries with a fresh 32-byte random `BUILD_SECRET` embedded at compile time, backs up the source encrypted in `vault/core_src.enc`, and wipes plaintext `src/`.
- **Zero Plaintext `.session` on Disk**: 100% in-memory Telethon `StringSession`, persisted strictly encrypted in `vault/session.enc` using **AES-256-GCM + Scrypt (`n=32768`)** bound to:
  - Canonical installation path (`realpath`)
  - Filesystem device & inode (`st_dev:st_ino`) — blocks `cp` / `mv` cloning
  - Host `/etc/machine-id` & Linux `UID`
  - Compile-time random `BUILD_SECRET` inside `vault.so`
- **Fail-Closed Owner PIN Guard**: `./login.sh` requires an Owner PIN (Scrypt-hashed in `vault/.pin_lock`) before overwriting an active session.
- **Zero-Relogin Upgrades**: Rebuild `ubot_core.so` directly from encrypted `vault/core_src.enc` without ever triggering Telegram OTP login again.

---

## Command Reference

- **System & Diagnostics**: `.info` (Live System Stats PNG Dashboard), `.ping`, `.speedtest`, `.secstatus`, `.id`
- **AFK & PM Guard**: `.afk [reason]`, `.pmguard on|off`, `.approve`, `.disapprove`, `.list`
- **AI & Utilities**: `.aigm <prompt>` (Google Gemini), `.aigr <prompt>` (Groq), `.setstyle <style|reset>`, `.save` (saves protected/self-destruct media to Saved Messages), `.tr [lang] [text]`, `.calc <expr>`, `.del`, `.purge`
- **Group Moderation**: `.tagall`, `.ban`, `.kick`, `.mute`, `.pin`, `.unpin`, `.promote [title]`, `.demote`, `.add`

---

## Build & Install

### 1. Automated Setup & Validation (Recommended)
```bash
git clone https://github.com/DwiPrdn/Tele-Ubot.git ~/tele-ubot
cd ~/tele-ubot
chmod +x install.sh
./install.sh          # installs python3-dev/gcc, pip deps (venv), .env, and compiles vault.so + ubot_core.so
# Read-only health check / installation validator:
./install.sh --check
```

Manual steps (if preferred):
```bash
cp .env.example .env && chmod 600 .env
# Fill in TG_API_ID, TG_API_HASH, GEMINI_KEYS, and GROQ_KEY in .env
python3 -m venv .venv && ./.venv/bin/pip install -r requirements.txt
./.venv/bin/python src/build_cython.py   # compiles .so binaries, seals vault/core_src.enc, wipes plaintext src/
```

### 2. Configure `.env` & Login Telegram
Fill in `TG_API_ID` & `TG_API_HASH` (plus `GEMINI_KEYS` / `GROQ_KEY`) in `.env`, then link your Telegram account:
```bash
./login.sh                    # interactive Telegram login + Owner PIN setup
```

### 3. Run 24/7 with `systemd`
Install and enable background execution with the multi-instance safe systemd installer (automatically detects existing `tele-ubot.service` collisions on shared VPS hosts and suggests a unique name such as `tele-ubot-<user>`):
```bash
./setup-service.sh                      # interactive; auto-detects service name conflicts
# Optional flags:
# ./setup-service.sh --name tele-ubot-alice   # explicit custom service name
# ./setup-service.sh --user                   # non-sudo user systemd (~/.config/systemd/user/)
# ./setup-service.sh --dry-run                # preview detected name & unit file without writing
```

Or install manually by editing `YOUR_USER` and `/path/to/tele-ubot` in `tele-ubot.service` (use a unique `.service` filename if another instance is already running on the same VPS).

Validate anytime:
```bash
./install.sh --check
sudo journalctl -u tele-ubot.service -f
```

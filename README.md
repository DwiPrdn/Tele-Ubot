# Hardened Telegram Userbot (Cython Native + AES-256-GCM Path/Inode Vault)

Telegram Userbot pribadi yang dikompilasi ke binary native Cython (`.so`) dengan:
- **Zero Plaintext `.session` di Disk:** 100% `StringSession` di RAM, disimpan terenkripsi **AES-256-GCM + Scrypt (`n=32768`)** di `vault/session.enc` dengan binding **Canonical Path + Inode (`st_dev:st_ino`) + `/etc/machine-id` + UID + secret acak di dalam binary `.so`**.
- **Owner PIN Guard** pada `./login.sh` (fail-closed anti-overwrite).
- **Encrypted Source Backup (`vault/core_src.enc`)** untuk upgrade fitur tanpa login OTP ulang.
- **Fitur:** `.info` (Raffzz Userbot Dashboard), `.ping`, `.speedtest`, `.secstatus`, `.afk`, `.pmguard`, `.approve`/`.disapprove`, `.aigm`, `.aigr`, `.setstyle`, `.save`, `.tr`, `.calc`, `.id`, `.del`, `.purge`, `.tagall`, `.ban`, `.kick`, `.mute`, `.pin`, `.promote`, `.demote`, `.add`.

## Build & Install di Server Baru
```bash
cp .env.example .env && chmod 600 .env
# Isi TG_API_ID, TG_API_HASH, GEMINI_KEYS, GROQ_KEY di .env
python3 src/build_cython.py   # otomatis compile .so, enkripsi core_src.enc, & hapus src/
./login.sh
sudo cp tele-ubot.service /etc/systemd/system/ && sudo systemctl daemon-reload
sudo systemctl enable --now tele-ubot.service
```

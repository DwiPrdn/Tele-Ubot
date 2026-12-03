# cython: language_level=3, boundscheck=False, embedsignature=False
"""
Hardened AES-256-GCM + Scrypt Session & Encrypted Source Vault
with Canonical Path, Inode, UID & Machine-ID Binding.
Compiled into a stripped native Cython shared object (.so).
"""
import os
import sys
import stat
import json
import time
import zlib
import shutil
import sqlite3
import hashlib
import secrets
import tempfile
import sysconfig
import ipaddress
import subprocess

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from telethon.sessions import StringSession

include "build_secret.pxi"

MAGIC = b"UBV2"
MAGIC_SRC = b"UBS2"
LOCKED_BASE_DIR = os.path.realpath(BUILD_LOCKED_DIR)
LOCKED_VAULT_DIR = os.path.join(LOCKED_BASE_DIR, "vault")
LOCKED_VAULT_FILE = os.path.join(LOCKED_VAULT_DIR, "session.enc")
LOCKED_SRC_FILE = os.path.join(LOCKED_VAULT_DIR, "core_src.enc")


class VaultTamperError(RuntimeError):
    """Raised when the vault binary, session, or source archive was moved, copied, or tampered with."""


def _enforce_binary_location():
    cur_file = os.path.realpath(__file__)
    if not (cur_file == LOCKED_BASE_DIR or cur_file.startswith(LOCKED_BASE_DIR + os.sep)):
        raise VaultTamperError(
            "SECURITY LOCK: Binary userbot dipindahkan/dicopy keluar dari direktori resmi!"
        )


def _get_machine_id() -> bytes:
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(p, "rb") as f:
                val = f.read().strip()
                if val:
                    return val
        except OSError:
            pass
    return hashlib.sha256(os.uname().nodename.encode("utf-8")).hexdigest().encode("ascii")


def _build_binding_context(magic: bytes, target_path: str, st_dev: int, st_ino: int) -> bytes:
    mid = _get_machine_id()
    uid = str(os.getuid()).encode("ascii")
    canonical = os.path.realpath(target_path).encode("utf-8")
    inode_tag = f"{st_dev}:{st_ino}".encode("ascii")
    return b"|".join((magic, mid, uid, canonical, inode_tag))


def _derive_key(salt: bytes, binding_ctx: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
    return kdf.derive(BUILD_SECRET + b"||" + binding_ctx)


def _compute_aad(binding_ctx: bytes) -> bytes:
    return hashlib.sha256(b"AAD:" + BUILD_SECRET + b":" + binding_ctx).digest()


def _harden_permissions():
    for d in (LOCKED_BASE_DIR, LOCKED_VAULT_DIR, os.path.join(LOCKED_BASE_DIR, "data")):
        if os.path.isdir(d):
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass
    env_p = os.path.join(LOCKED_BASE_DIR, ".env")
    if os.path.isfile(env_p):
        try:
            os.chmod(env_p, 0o600)
        except OSError:
            pass


def _write_bound_blob(locked_path: str, magic: bytes, plaintext: bytes) -> str:
    _enforce_binary_location()
    os.makedirs(LOCKED_VAULT_DIR, mode=0o700, exist_ok=True)
    _harden_permissions()
    if os.path.islink(locked_path):
        raise VaultTamperError("SECURITY LOCK: File vault tidak boleh berupa symlink!")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(locked_path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        st = os.fstat(fd)
        real_path = os.path.realpath(locked_path)
        if real_path != locked_path:
            raise VaultTamperError("SECURITY LOCK: Path vault tidak cocok dengan lokasi resmi!")
        binding_ctx = _build_binding_context(magic, real_path, st.st_dev, st.st_ino)
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        key = _derive_key(salt, binding_ctx)
        aad = _compute_aad(binding_ctx)
        ct = AESGCM(key).encrypt(nonce, plaintext, aad)
        os.write(fd, magic + salt + nonce + ct)
        os.fsync(fd)
    finally:
        os.close(fd)
    return locked_path


def _read_bound_blob(target_path: str, expected_locked_path: str, magic: bytes) -> bytes:
    _enforce_binary_location()
    if not os.path.exists(target_path):
        raise FileNotFoundError(f"Vault file belum ada: {target_path}")
    if os.path.islink(target_path):
        raise VaultTamperError("SECURITY LOCK: Symlink vault ditolak!")
    real_target = os.path.realpath(target_path)
    if real_target != expected_locked_path:
        raise VaultTamperError(
            f"SECURITY LOCK: File vault dipindahkan/dicopy ke lokasi lain ({real_target})! Akses ditolak."
        )
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(real_target, flags)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.getuid():
            raise VaultTamperError("SECURITY LOCK: Pemilik file vault tidak cocok dengan UID aktif!")
        chunks = []
        while True:
            c = os.read(fd, 65536)
            if not c:
                break
            chunks.append(c)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if len(raw) < 4 + 16 + 12 + 16 or raw[:4] != magic:
        raise VaultTamperError("SECURITY LOCK: Format vault rusak atau dimodifikasi!")
    salt = raw[4:20]
    nonce = raw[20:32]
    ct = raw[32:]
    binding_ctx = _build_binding_context(magic, real_target, st.st_dev, st.st_ino)
    key = _derive_key(salt, binding_ctx)
    aad = _compute_aad(binding_ctx)
    try:
        return AESGCM(key).decrypt(nonce, ct, aad)
    except Exception:
        raise VaultTamperError(
            "SECURITY LOCK: Gagal dekripsi vault! File terdeteksi di-copy (inode berubah), dipindahkan, atau dimodifikasi."
        )


def session_exists() -> bool:
    _enforce_binary_location()
    return os.path.isfile(LOCKED_VAULT_FILE) and not os.path.islink(LOCKED_VAULT_FILE)


def save_session(session_string: str, meta: dict = None) -> str:
    if not session_string or not isinstance(session_string, str):
        raise ValueError("Session string kosong.")
    payload = {"v": 2, "s": session_string, "created": int(time.time()), "locked_dir": LOCKED_BASE_DIR, "meta": meta or {}}
    return _write_bound_blob(LOCKED_VAULT_FILE, MAGIC, json.dumps(payload, separators=(",", ":")).encode("utf-8"))


def load_session(vault_path: str = None) -> str:
    pt = _read_bound_blob(vault_path or LOCKED_VAULT_FILE, LOCKED_VAULT_FILE, MAGIC)
    data = json.loads(pt.decode("utf-8"))
    if data.get("locked_dir") != LOCKED_BASE_DIR:
        raise VaultTamperError("SECURITY LOCK: Direktori terikat tidak cocok!")
    sess_str = data.get("s") or ""
    if not sess_str:
        raise VaultTamperError("SECURITY LOCK: Isi session kosong.")
    _harden_permissions()
    return sess_str


def save_encrypted_source(src_text: str) -> str:
    if not src_text or not isinstance(src_text, str):
        raise ValueError("Source code kosong.")
    return _write_bound_blob(LOCKED_SRC_FILE, MAGIC_SRC, zlib.compress(src_text.encode("utf-8"), level=9))


def load_encrypted_source(src_path: str = None) -> str:
    comp = _read_bound_blob(src_path or LOCKED_SRC_FILE, LOCKED_SRC_FILE, MAGIC_SRC)
    return zlib.decompress(comp).decode("utf-8")


def rebuild_core_from_source(src_text: str) -> str:
    _enforce_binary_location()
    save_encrypted_source(src_text)
    tmp_dir = tempfile.mkdtemp(prefix=".ubot_build_", dir=LOCKED_BASE_DIR)
    os.chmod(tmp_dir, 0o700)
    try:
        pyx_p = os.path.join(tmp_dir, "ubot_core.pyx")
        setup_p = os.path.join(tmp_dir, "setup_core.py")
        with open(pyx_p, "w", encoding="utf-8") as f:
            f.write(src_text)
        with open(setup_p, "w", encoding="utf-8") as f:
            f.write(
                "import os, sys\n"
                "from setuptools import Extension, setup\n"
                "from Cython.Build import cythonize\n"
                f"ext = Extension('ubot_core', [{pyx_p!r}], extra_compile_args=['-O2', '-fvisibility=hidden'])\n"
                "setup(name='ubot_core_only', ext_modules=cythonize([ext], compiler_directives={'language_level':'3','boundscheck':False,'embedsignature':False,'emit_code_comments':False}), script_args=['build_ext', '--inplace'])\n"
            )
        r = subprocess.run([sys.executable, setup_p], cwd=tmp_dir, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"Cython compile failed:\n{r.stderr[-800:]}")
        ext_suffix = sysconfig.get_config_var("EXT_SUFFIX") or ".so"
        built_so = os.path.join(tmp_dir, f"ubot_core{ext_suffix}")
        dest_so = os.path.join(LOCKED_BASE_DIR, f"ubot_core{ext_suffix}")
        subprocess.run(["strip", "--strip-unneeded", built_so], check=False)
        os.chmod(built_so, 0o700)
        os.replace(built_so, dest_so)
        return dest_so
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def sqlite_to_string_session(sqlite_path: str) -> str:
    _enforce_binary_location()
    if not os.path.isfile(sqlite_path):
        raise FileNotFoundError(f"File session SQLite tidak ditemukan: {sqlite_path}")
    conn = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
    try:
        row = conn.cursor().execute("SELECT dc_id, server_address, port, auth_key FROM sessions LIMIT 1").fetchone()
    finally:
        conn.close()
    if not row or not row[3]:
        raise ValueError("File SQLite session tidak memiliki auth_key yang valid.")
    dc_id, server_address, port, auth_key = row
    ipaddress.ip_address(server_address)
    ss = StringSession()
    from telethon.crypto import AuthKey
    ss.set_dc(int(dc_id), str(server_address), int(port))
    ss.auth_key = AuthKey(bytes(auth_key))
    return ss.save()


def get_vault_status() -> dict:
    _enforce_binary_location()
    exists = session_exists()
    src_exists = os.path.isfile(LOCKED_SRC_FILE) and not os.path.islink(LOCKED_SRC_FILE)
    st_info = {}
    if exists:
        st = os.lstat(LOCKED_VAULT_FILE)
        st_info = {"mode": oct(stat.S_IMODE(st.st_mode)), "inode": st.st_ino, "size": st.st_size}
    dir_mode = oct(stat.S_IMODE(os.lstat(LOCKED_BASE_DIR).st_mode))
    return {
        "locked_dir": LOCKED_BASE_DIR,
        "dir_mode": dir_mode,
        "vault_exists": exists,
        "src_backup_exists": src_exists,
        "vault": st_info,
        "cipher": "AES-256-GCM + Scrypt (n=32768)",
        "bindings": "CanonicalPath + Inode(dev:ino) + MachineID + UID + CompiledSecret",
        "binary_compiled": __file__.endswith(".so"),
    }

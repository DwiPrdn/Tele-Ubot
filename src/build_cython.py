#!/usr/bin/env python3
"""Compile vault.so + ubot_core.so with a fresh machine/path-bound secret, seal core_src.enc, and wipe plaintext src/."""
import os
import sys
import secrets
import shutil
import subprocess
import sysconfig
from Cython.Build import cythonize
from setuptools import Extension, setup

ROOT = os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, "src")

sec_bytes = secrets.token_bytes(32)
with open(os.path.join(SRC, "build_secret.pxi"), "w") as f:
    f.write(f"cdef bytes BUILD_SECRET = {sec_bytes!r}\n")
    f.write(f"BUILD_LOCKED_DIR = {ROOT!r}\n")

exts = [Extension("vault", [os.path.join(SRC, "vault.pyx")], extra_compile_args=["-O2", "-fvisibility=hidden"])]
os.chdir(ROOT)
setup(
    name="tele_ubot_vault_native",
    ext_modules=cythonize(
        exts,
        compiler_directives={"language_level": "3", "boundscheck": False, "embedsignature": False, "emit_code_comments": False},
        include_path=[SRC],
    ),
    script_args=["build_ext", "--inplace"],
)

ext_suffix = sysconfig.get_config_var("EXT_SUFFIX") or ".so"
vault_so = os.path.join(ROOT, f"vault{ext_suffix}")
subprocess.run(["strip", "--strip-unneeded", vault_so], check=False)
os.chmod(vault_so, 0o700)

sys.path.insert(0, ROOT)
import vault
with open(os.path.join(SRC, "ubot_core.pyx"), "r", encoding="utf-8") as f:
    vault.rebuild_core_from_source(f.read())

shutil.rmtree(os.path.join(ROOT, "build"), ignore_errors=True)
shutil.rmtree(SRC, ignore_errors=True)
print("✅ Built & stripped vault.so + ubot_core.so, sealed vault/core_src.enc, and removed plaintext src/!")

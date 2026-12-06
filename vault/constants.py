# -*- coding: utf-8 -*-
"""Constants and environment definitions for Secure Password Vault."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional

VERSION = "3.8.0"
CREATOR_NAME = "Shashank"

DEFAULT_CLIPBOARD_TIMEOUT = 15
DEFAULT_SHOW_SECONDS = 10
DEFAULT_AUTO_LOCK_SECONDS = 300

MAX_LOGIN_ATTEMPTS = 3
EXPIRY_WARN_DAYS = 30
ROTATE_AFTER_DAYS = 180
TRASH_DAYS = 30
BACKUP_STALE_DAYS = 30
FUZZY_CUTOFF = 0.55
MAX_ENTRY_HISTORY = 10
DEFAULT_BACKUP_RETENTION = 10

# Cryptographic parameters
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536  # 64 MB
ARGON2_PARALLELISM = 4

SCRYPT_N_LOG2 = 17
SCRYPT_R = 8
SCRYPT_P = 1
LEGACY_PBKDF2_ITERATIONS = 480_000

# Container Magic headers
VAULT_MAGIC_V3 = b"PVLT3"  # Argon2id + AES-256-GCM AEAD
VAULT_MAGIC_V2 = b"PVLT2"  # Scrypt + Fernet
VAULT_MAGIC = VAULT_MAGIC_V3
OLD_BACKUP_MAGIC = b"PVBK1"
TRASH_MAGIC = b"PVTR1"
TRASH_MAGIC_V3 = b"PVTR3"
EXPORT_MAGIC = b"PVEX1"
EXPORT_MAGIC_V3 = b"PVEX3"
EXPORT_MAGIC_GZ = b"PVGZ3"  # Compressed Argon2id + AES-256-GCM
RECOVERY_MAGIC = b"PVRC3"  # Master Password Recovery Key envelope

VAULT_SCHEMA_VERSION = 2

# Paths
USER_HOME = Path.home()
_DEFAULT_APP_DIR = USER_HOME / ".local_password_vault"
APP_DIR = _DEFAULT_APP_DIR
APP_DIR.mkdir(parents=True, exist_ok=True)
if os.name != "nt":
    try:
        APP_DIR.chmod(0o700)
    except OSError:
        pass

VAULT_FILE = APP_DIR / "vault.enc"
SALT_FILE = APP_DIR / "salt.key"
CONFIG_FILE = APP_DIR / "config.json"
ATTEMPTS_FILE = APP_DIR / "attempts.json"
TRASH_FILE = APP_DIR / "trash.enc"
NAMES_FILE = APP_DIR / "names.txt"
SNAPSHOTS_DIR = APP_DIR / "snapshots"
QUICK_UNLOCK_FILE = APP_DIR / "quick_unlock.dat"
RECOVERY_FILE = APP_DIR / "recovery.enc"

_DEFAULT_PATHS = {
    "APP_DIR": _DEFAULT_APP_DIR,
    "VAULT_FILE": _DEFAULT_APP_DIR / "vault.enc",
    "SALT_FILE": _DEFAULT_APP_DIR / "salt.key",
    "CONFIG_FILE": _DEFAULT_APP_DIR / "config.json",
    "ATTEMPTS_FILE": _DEFAULT_APP_DIR / "attempts.json",
    "TRASH_FILE": _DEFAULT_APP_DIR / "trash.enc",
    "NAMES_FILE": _DEFAULT_APP_DIR / "names.txt",
    "SNAPSHOTS_DIR": _DEFAULT_APP_DIR / "snapshots",
    "QUICK_UNLOCK_FILE": _DEFAULT_APP_DIR / "quick_unlock.dat",
    "RECOVERY_FILE": _DEFAULT_APP_DIR / "recovery.enc",
}


def resolve_vault_path(attr_name: str, filename: Optional[str] = None) -> Path:
    """Resolve a vault data path honoring monkeypatches, PASSWORDVAULT_DIR, and defaults."""
    import sys

    default_path = _DEFAULT_PATHS[attr_name]
    for mod_name in ("vault", "vault.cli", "vault.crypto", "vault.storage", "vault.features.emergency", "vault.constants"):
        mod = sys.modules.get(mod_name)
        if mod is not None:
            val = getattr(mod, attr_name, None)
            if isinstance(val, Path) and val != default_path:
                return val

    env_dir = os.environ.get("PASSWORDVAULT_DIR", "").strip()
    if env_dir:
        base = Path(env_dir)
        base.mkdir(parents=True, exist_ok=True)
        return base if filename is None else base / filename

    return default_path


ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


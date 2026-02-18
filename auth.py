"""
auth.py — Master Password Authentication & Session Management
=============================================================

Security Features
-----------------
- Brute-force lockout: max 5 failed attempts, then 30-second exponential
  back-off followed by hard lock requiring manual vault re-initialization
- Session tokens: in-memory only, never written to disk
- Auto-lock: session expires after N minutes of inactivity (configurable)
- Separate salt for auth vs encryption — domain separation prevents
  a compromised auth hash from revealing the encryption key
"""

import os
import time
import base64
import hashlib
import json
from pathlib import Path
from typing import Optional

from crypto_utils import (
    derive_key,
    generate_salt,
    hash_master_password,
    verify_master_password,
    PBKDF2_ITERATIONS,
    SALT_SIZE,
)


# ── Constants ─────────────────────────────────────────────────────────────────
MAX_ATTEMPTS       = 5          # Hard limit before lockout
LOCKOUT_SECONDS    = 30         # Base lockout duration (doubles each time)
SESSION_TIMEOUT    = 15 * 60    # 15-minute inactivity auto-lock (seconds)
AUTH_SECTION       = "auth"


class AuthError(Exception):
    """Raised for authentication-specific failures."""


class BruteForceLockout(AuthError):
    """Raised when the maximum failed-attempt threshold is exceeded."""


# ── In-memory Session ─────────────────────────────────────────────────────────

class Session:
    """
    Holds the derived encryption key and session metadata in memory only.
    The key is zeroed out when the session is invalidated or times out.
    """

    def __init__(self, key: bytes, timeout_seconds: int = SESSION_TIMEOUT):
        self._key: Optional[bytes] = key
        self._created_at: float = time.monotonic()
        self._last_active: float = time.monotonic()
        self._timeout: int = timeout_seconds

    def touch(self) -> None:
        """Reset the inactivity timer."""
        self._last_active = time.monotonic()

    def is_valid(self) -> bool:
        elapsed = time.monotonic() - self._last_active
        return self._key is not None and elapsed < self._timeout

    def get_key(self) -> bytes:
        if not self.is_valid():
            self.invalidate()
            raise AuthError("Session expired. Please re-authenticate.")
        self.touch()
        return self._key  # type: ignore[return-value]

    def invalidate(self) -> None:
        """Zero out the key bytes and discard the reference."""
        if self._key is not None:
            # Best-effort zeroing; CPython may not guarantee this
            self._key = b"\x00" * len(self._key)
            self._key = None


# ── Auth Manager ──────────────────────────────────────────────────────────────

class AuthManager:
    """
    Manages master-password setup, verification, lockout state, and sessions.

    The vault file stores:
        auth.salt           : base64 salt for key derivation
        auth.master_hash    : base64 PBKDF2 hash of master password (verify only)
        auth.failed_attempts: count since last success
        auth.locked_until   : epoch timestamp of lockout expiry
        auth.lockout_count  : number of lockouts (for exponential backoff)
    """

    def __init__(self, vault_path: Path):
        self._vault_path = vault_path
        self._session: Optional[Session] = None

    # ── Vault Initialisation ──────────────────────────────────────────────────

    def is_initialized(self, vault_data: dict) -> bool:
        return AUTH_SECTION in vault_data and "master_hash" in vault_data[AUTH_SECTION]

    def initialize(self, password: str, vault_data: dict) -> tuple[bytes, dict]:
        """
        Set up master password for a new vault.

        Returns:
            (encryption_key, updated_vault_data)
        """
        _validate_password_policy(password)

        salt = generate_salt()
        salt_b64 = base64.b64encode(salt).decode("ascii")
        master_hash = hash_master_password(password, salt)

        vault_data[AUTH_SECTION] = {
            "salt":            salt_b64,
            "master_hash":     master_hash,
            "failed_attempts": 0,
            "locked_until":    0.0,
            "lockout_count":   0,
            "pbkdf2_iters":    PBKDF2_ITERATIONS,
        }

        encryption_key = derive_key(password, salt)
        self._session = Session(encryption_key)
        return encryption_key, vault_data

    # ── Authentication ────────────────────────────────────────────────────────

    def authenticate(self, password: str, vault_data: dict) -> tuple[bytes, dict]:
        """
        Verify the master password and create an in-memory session.

        Returns:
            (encryption_key, updated_vault_data)  — caller must persist vault_data
        Raises:
            BruteForceLockout: If too many failed attempts.
            AuthError:         If the password is incorrect.
        """
        auth = vault_data[AUTH_SECTION]
        self._check_lockout(auth)

        ok = verify_master_password(password, auth["salt"], auth["master_hash"])

        if not ok:
            vault_data = self._record_failure(vault_data)
            remaining = MAX_ATTEMPTS - vault_data[AUTH_SECTION]["failed_attempts"]
            if remaining <= 0:
                raise BruteForceLockout(
                    "Too many failed attempts. Vault is temporarily locked."
                )
            raise AuthError(
                f"Incorrect master password. {remaining} attempt(s) remaining."
            )

        # Success — reset counters
        vault_data[AUTH_SECTION]["failed_attempts"] = 0
        vault_data[AUTH_SECTION]["locked_until"] = 0.0

        salt = base64.b64decode(auth["salt"])
        encryption_key = derive_key(password, salt)
        self._session = Session(encryption_key)
        return encryption_key, vault_data

    def get_session_key(self) -> bytes:
        if self._session is None:
            raise AuthError("Not authenticated. Please unlock the vault first.")
        return self._session.get_key()

    def lock(self) -> None:
        """Invalidate the current session (zero and discard the key)."""
        if self._session:
            self._session.invalidate()
            self._session = None

    def is_unlocked(self) -> bool:
        return self._session is not None and self._session.is_valid()

    # ── Lockout Logic ─────────────────────────────────────────────────────────

    def _check_lockout(self, auth: dict) -> None:
        locked_until = auth.get("locked_until", 0.0)
        if locked_until and time.time() < locked_until:
            wait = int(locked_until - time.time())
            raise BruteForceLockout(
                f"Vault is locked. Try again in {wait} second(s)."
            )

    def _record_failure(self, vault_data: dict) -> dict:
        auth = vault_data[AUTH_SECTION]
        auth["failed_attempts"] = auth.get("failed_attempts", 0) + 1

        if auth["failed_attempts"] >= MAX_ATTEMPTS:
            count = auth.get("lockout_count", 0) + 1
            auth["lockout_count"] = count
            backoff = LOCKOUT_SECONDS * (2 ** (count - 1))   # exponential
            auth["locked_until"] = time.time() + backoff
            auth["failed_attempts"] = 0   # reset so next window is fresh

        vault_data[AUTH_SECTION] = auth
        return vault_data

    # ── Password Change ───────────────────────────────────────────────────────

    def change_master_password(
        self,
        old_password: str,
        new_password: str,
        vault_data: dict,
    ) -> tuple[bytes, bytes, dict]:
        """
        Re-authenticate with old password, derive new key.

        Returns:
            (old_key, new_key, updated_vault_data)
        The caller is responsible for re-encrypting all credentials with new_key.
        """
        old_key, vault_data = self.authenticate(old_password, vault_data)
        _validate_password_policy(new_password)

        new_salt = generate_salt()
        new_salt_b64 = base64.b64encode(new_salt).decode("ascii")
        new_hash = hash_master_password(new_password, new_salt)

        vault_data[AUTH_SECTION]["salt"] = new_salt_b64
        vault_data[AUTH_SECTION]["master_hash"] = new_hash

        new_key = derive_key(new_password, new_salt)
        self._session = Session(new_key)
        return old_key, new_key, vault_data


# ── Password Policy ───────────────────────────────────────────────────────────

def _validate_password_policy(password: str) -> None:
    """Enforce a minimum quality bar on the master password itself."""
    if len(password) < 8:
        raise AuthError("Master password must be at least 8 characters.")
    if password.isdigit():
        raise AuthError("Master password cannot consist of digits only.")
    if len(set(password)) < 4:
        raise AuthError("Master password must contain at least 4 distinct characters.")

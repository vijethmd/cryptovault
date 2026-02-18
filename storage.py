"""
storage.py — Encrypted Vault Persistence
=========================================

Storage Format
--------------
The vault is a JSON file with this top-level structure:

    {
        "version": 2,
        "auth": { ... },          ← master-password hash + salt (see auth.py)
        "credentials": {
            "<service>": {
                "username": "<encrypted>",
                "password": "<encrypted>",
                "notes":    "<encrypted>",   ← optional
                "created":  "ISO-8601",
                "modified": "ISO-8601"
            },
            ...
        }
    }

Usernames, passwords, and notes are individually AES-256-GCM encrypted
(base64-encoded blobs). Service names (keys) are stored as plaintext so
`list` does not require decryption.

File Security
-------------
- Permissions set to 0o600 (owner read/write only) on POSIX systems.
- The file is written atomically: data is written to a `.tmp` file first,
  then renamed over the real file, preventing partial-write corruption.
- A `.bak` backup is created before every write.
"""

import json
import os
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from crypto_utils import encrypt, decrypt

VAULT_VERSION = 2
DEFAULT_VAULT_PATH = Path.home() / ".pm_vault.json"


class StorageError(Exception):
    """Raised for vault I/O or format errors."""


# ── Low-level I/O ─────────────────────────────────────────────────────────────

def load_vault(path: Path) -> dict:
    """
    Load and parse the vault JSON file.
    Returns an empty scaffold if the file does not exist.
    """
    if not path.exists():
        return {"version": VAULT_VERSION, "credentials": {}}

    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (json.JSONDecodeError, OSError) as exc:
        raise StorageError(f"Cannot read vault file: {exc}") from exc

    if data.get("version", 1) < VAULT_VERSION:
        raise StorageError(
            f"Vault version {data.get('version')} is outdated. "
            "Run `manager.py migrate` to upgrade."
        )
    return data


def save_vault(path: Path, data: dict) -> None:
    """
    Atomically write vault data and enforce restrictive file permissions.

    Steps:
        1. Serialise to JSON.
        2. Write to <path>.tmp.
        3. Back up existing vault to <path>.bak.
        4. Atomic rename .tmp → path.
        5. Set permissions to 0o600.
    """
    tmp_path = path.with_suffix(".tmp")
    bak_path = path.with_suffix(".bak")

    serialised = json.dumps(data, indent=2, ensure_ascii=False)

    try:
        # Write to temp file first
        tmp_path.write_text(serialised, encoding="utf-8")
        _restrict_permissions(tmp_path)

        # Back up existing file before overwriting
        if path.exists():
            shutil.copy2(path, bak_path)
            _restrict_permissions(bak_path)

        # Atomic rename (POSIX guarantee; best-effort on Windows)
        tmp_path.replace(path)
        _restrict_permissions(path)

    except OSError as exc:
        # Attempt cleanup of partial temp file
        tmp_path.unlink(missing_ok=True)
        raise StorageError(f"Cannot write vault: {exc}") from exc


def _restrict_permissions(path: Path) -> None:
    """Set file permissions to 0o600 (owner r/w only) on POSIX."""
    if os.name == "posix":
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


# ── Credential CRUD ───────────────────────────────────────────────────────────

class CredentialStore:
    """
    High-level interface for managing encrypted credentials.
    All string fields are encrypted/decrypted transparently.
    """

    def __init__(self, vault_path: Path = DEFAULT_VAULT_PATH):
        self._path = vault_path
        self._data: dict = {}

    def load(self) -> dict:
        self._data = load_vault(self._path)
        return self._data

    def save(self) -> None:
        save_vault(self._path, self._data)

    def update_data(self, data: dict) -> None:
        """Replace in-memory vault data (used after auth operations)."""
        self._data = data

    @property
    def raw_data(self) -> dict:
        return self._data

    # ── CRUD ──────────────────────────────────────────────────────────────────

    def add_credential(
        self,
        key: bytes,
        service: str,
        username: str,
        password: str,
        notes: str = "",
        overwrite: bool = False,
    ) -> None:
        """
        Encrypt and store credentials for a service.

        Args:
            key:       AES-256 encryption key (from session).
            service:   Plaintext service identifier (e.g. "github.com").
            username:  Plaintext username.
            password:  Plaintext password.
            notes:     Optional plaintext notes.
            overwrite: Replace existing entry if True, else raise.
        """
        service = _normalise_service(service)
        creds = self._data.setdefault("credentials", {})

        if service in creds and not overwrite:
            raise StorageError(
                f"Service '{service}' already exists. Use --overwrite to replace."
            )

        now = _utcnow()
        created = creds.get(service, {}).get("created", now) if service in creds else now

        creds[service] = {
            "username": encrypt(username, key),
            "password": encrypt(password, key),
            "notes":    encrypt(notes, key),
            "created":  created,
            "modified": now,
        }

    def get_credential(self, key: bytes, service: str) -> dict:
        """
        Retrieve and decrypt credentials for a service.

        Returns:
            dict with plaintext username, password, notes, created, modified.
        Raises:
            StorageError if the service is not found.
        """
        service = _normalise_service(service)
        creds = self._data.get("credentials", {})

        if service not in creds:
            raise StorageError(f"No credentials found for '{service}'.")

        entry = creds[service]
        try:
            return {
                "service":  service,
                "username": decrypt(entry["username"], key),
                "password": decrypt(entry["password"], key),
                "notes":    decrypt(entry["notes"], key) if entry.get("notes") else "",
                "created":  entry.get("created", ""),
                "modified": entry.get("modified", ""),
            }
        except Exception as exc:
            raise StorageError(
                f"Decryption failed for '{service}'. "
                "Wrong master password or corrupted data."
            ) from exc

    def delete_credential(self, service: str) -> None:
        """Remove a service entry from the vault."""
        service = _normalise_service(service)
        creds = self._data.get("credentials", {})

        if service not in creds:
            raise StorageError(f"No credentials found for '{service}'.")

        del creds[service]

    def list_services(self) -> list[str]:
        """Return sorted list of stored service names (plaintext keys only)."""
        return sorted(self._data.get("credentials", {}).keys())

    def service_exists(self, service: str) -> bool:
        service = _normalise_service(service)
        return service in self._data.get("credentials", {})

    def credential_count(self) -> int:
        return len(self._data.get("credentials", {}))

    # ── Export ────────────────────────────────────────────────────────────────

    def export_encrypted(self, dest_path: Path) -> None:
        """
        Copy the current vault file to dest_path as an encrypted backup.
        The export is identical to the live vault — all data remains encrypted.
        """
        if not self._path.exists():
            raise StorageError("Vault file does not exist; nothing to export.")
        shutil.copy2(self._path, dest_path)
        _restrict_permissions(dest_path)

    def re_encrypt_all(self, old_key: bytes, new_key: bytes) -> None:
        """
        Re-encrypt every credential field after a master-password change.
        Operates in memory; caller must call save() afterwards.
        """
        for service, entry in self._data.get("credentials", {}).items():
            for field in ("username", "password", "notes"):
                if entry.get(field):
                    plaintext = decrypt(entry[field], old_key)
                    entry[field] = encrypt(plaintext, new_key)
            entry["modified"] = _utcnow()


# ── Helpers ───────────────────────────────────────────────────────────────────

def _normalise_service(service: str) -> str:
    """Strip whitespace and lowercase-normalise service names."""
    s = service.strip().lower()
    if not s:
        raise StorageError("Service name cannot be empty.")
    if len(s) > 255:
        raise StorageError("Service name exceeds 255 characters.")
    return s


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

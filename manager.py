#!/usr/bin/env python3
"""
manager.py — CLI Password Manager
====================================

Usage
-----
    python manager.py init                        Set up vault with a new master password
    python manager.py add                         Add / update credentials interactively
    python manager.py get   <service>             Retrieve credentials (copies password)
    python manager.py delete <service>            Delete a service entry
    python manager.py list                        List all saved services
    python manager.py generate [--length N]       Generate a strong random password
    python manager.py check                       Check strength of an existing password
    python manager.py export [--out PATH]         Export encrypted vault backup
    python manager.py passwd                      Change master password
    python manager.py info                        Show vault statistics

Run `python manager.py <command> --help` for per-command options.
"""

import argparse
import getpass
import signal
import sys
import time
from pathlib import Path
from typing import Optional

# ── Optional clipboard support ────────────────────────────────────────────────
try:
    import pyperclip
    _CLIPBOARD_AVAILABLE = True
except ImportError:
    _CLIPBOARD_AVAILABLE = False

from auth import AuthManager, AuthError, BruteForceLockout
from storage import CredentialStore, StorageError, DEFAULT_VAULT_PATH
from crypto_utils import generate_password, check_password_strength


# ── ANSI Colours (gracefully disabled on Windows without colorama) ─────────────
class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    RED    = "\033[31m"
    GREEN  = "\033[32m"
    YELLOW = "\033[33m"
    CYAN   = "\033[36m"
    DIM    = "\033[2m"

    @staticmethod
    def disable() -> None:
        for attr in ("RESET", "BOLD", "RED", "GREEN", "YELLOW", "CYAN", "DIM"):
            setattr(C, attr, "")


if sys.platform == "win32":
    try:
        import colorama
        colorama.init(autoreset=True)
    except ImportError:
        C.disable()


# ── Helpers ────────────────────────────────────────────────────────────────────

def _print_ok(msg: str) -> None:
    print(f"{C.GREEN}✔{C.RESET}  {msg}")

def _print_err(msg: str) -> None:
    print(f"{C.RED}✖{C.RESET}  {msg}", file=sys.stderr)

def _print_warn(msg: str) -> None:
    print(f"{C.YELLOW}⚠{C.RESET}  {msg}")

def _print_info(msg: str) -> None:
    print(f"{C.CYAN}ℹ{C.RESET}  {msg}")

def _print_section(title: str) -> None:
    bar = "─" * (len(title) + 4)
    print(f"\n{C.BOLD}{bar}{C.RESET}")
    print(f"{C.BOLD}  {title}  {C.RESET}")
    print(f"{C.BOLD}{bar}{C.RESET}")

def _strength_colour(label: str) -> str:
    colours = {
        "Weak": C.RED, "Fair": C.YELLOW, "Good": C.CYAN,
        "Strong": C.GREEN, "Very Strong": C.GREEN + C.BOLD,
    }
    return colours.get(label, "")

def _copy_to_clipboard(text: str) -> bool:
    if not _CLIPBOARD_AVAILABLE:
        return False
    try:
        pyperclip.copy(text)
        return True
    except Exception:
        return False

def _clear_clipboard_after(seconds: int = 30) -> None:
    """Fork a background process to clear clipboard after N seconds."""
    if not _CLIPBOARD_AVAILABLE:
        return
    import subprocess
    code = (
        f"import time, pyperclip; "
        f"time.sleep({seconds}); "
        f"pyperclip.copy('')"
    )
    try:
        subprocess.Popen(
            [sys.executable, "-c", code],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except Exception:
        pass


# ── Vault Bootstrap ────────────────────────────────────────────────────────────

def _get_store_and_auth(vault_path: Path) -> tuple[CredentialStore, AuthManager]:
    store = CredentialStore(vault_path)
    auth  = AuthManager(vault_path)
    return store, auth


def _require_unlock(store: CredentialStore, auth: AuthManager) -> bytes:
    """Prompt for master password, authenticate, and return encryption key."""
    vault_data = store.load()

    if not auth.is_initialized(vault_data):
        _print_err("Vault has not been initialised. Run: python manager.py init")
        sys.exit(1)

    try:
        password = getpass.getpass(f"{C.CYAN}🔒 Master password:{C.RESET} ")
    except (EOFError, KeyboardInterrupt):
        print()
        sys.exit(0)

    try:
        key, vault_data = auth.authenticate(password, vault_data)
        store.update_data(vault_data)
        store.save()
        return key
    except BruteForceLockout as exc:
        _print_err(str(exc))
        sys.exit(1)
    except AuthError as exc:
        _print_err(str(exc))
        sys.exit(1)


# ── Command Handlers ───────────────────────────────────────────────────────────

def cmd_init(args: argparse.Namespace, store: CredentialStore, auth: AuthManager) -> None:
    _print_section("Initialise Vault")

    vault_data = store.load()
    if auth.is_initialized(vault_data):
        confirm = input(
            f"{C.YELLOW}⚠  Vault already exists. Re-initialise? "
            f"This will ERASE all data. [y/N]:{C.RESET} "
        ).strip().lower()
        if confirm != "y":
            _print_info("Aborted.")
            return

    print(
        f"\n{C.DIM}Choose a strong master password. It protects all your credentials.\n"
        f"Minimum 8 characters; mix of upper, lower, digits, symbols recommended.{C.RESET}\n"
    )

    while True:
        try:
            pw1 = getpass.getpass(f"{C.CYAN}New master password:    {C.RESET}")
            pw2 = getpass.getpass(f"{C.CYAN}Confirm master password:{C.RESET} ")
        except (EOFError, KeyboardInterrupt):
            print()
            sys.exit(0)

        if pw1 != pw2:
            _print_err("Passwords do not match. Try again.")
            continue

        strength = check_password_strength(pw1)
        colour = _strength_colour(strength["label"])
        print(
            f"\n  Strength: {colour}{strength['label']}{C.RESET} "
            f"({strength['score']}/100)"
        )
        for tip in strength["feedback"]:
            if tip != "Excellent password!":
                _print_warn(tip)

        if strength["score"] < 35:
            _print_warn("Master password is too weak. Please choose a stronger one.")
            continue

        try:
            _, vault_data = auth.initialize(pw1, vault_data)
        except AuthError as exc:
            _print_err(str(exc))
            continue

        store.update_data(vault_data)
        store.save()
        _print_ok("Vault initialised successfully.")
        _print_info(f"Vault path: {store._path}")
        break


def cmd_add(args: argparse.Namespace, store: CredentialStore, auth: AuthManager) -> None:
    _print_section("Add Credentials")
    key = _require_unlock(store, auth)

    service = (args.service or input(f"{C.CYAN}Service (e.g. github.com):{C.RESET} ")).strip()
    if not service:
        _print_err("Service name is required.")
        sys.exit(1)

    username = (args.username or input(f"{C.CYAN}Username / email:         {C.RESET}")).strip()

    # Password input
    if args.generate:
        password = generate_password(
            length=args.length or 20,
            use_upper=True, use_digits=True, use_symbols=True,
        )
        print(f"  Generated password: {C.GREEN}{password}{C.RESET}")
    else:
        try:
            password = getpass.getpass(f"{C.CYAN}Password:                 {C.RESET}")
            if not password:
                _print_err("Password cannot be empty.")
                sys.exit(1)
            confirm = getpass.getpass(f"{C.CYAN}Confirm password:         {C.RESET}")
            if password != confirm:
                _print_err("Passwords do not match.")
                sys.exit(1)
        except (EOFError, KeyboardInterrupt):
            print(); sys.exit(0)

    # Strength check
    strength = check_password_strength(password)
    colour = _strength_colour(strength["label"])
    print(f"  Strength: {colour}{strength['label']}{C.RESET} ({strength['score']}/100)")
    if strength["score"] < 35:
        _print_warn("This password is weak. Consider generating a stronger one.")

    notes = input(f"{C.CYAN}Notes (optional):         {C.RESET}").strip()

    overwrite = False
    vault_data = store.load()
    if store.service_exists(service):
        confirm = input(
            f"{C.YELLOW}⚠  '{service}' already exists. Overwrite? [y/N]:{C.RESET} "
        ).strip().lower()
        if confirm != "y":
            _print_info("Aborted.")
            return
        overwrite = True

    try:
        store.add_credential(key, service, username, password, notes, overwrite=overwrite)
        store.save()
        _print_ok(f"Credentials saved for '{service}'.")
    except StorageError as exc:
        _print_err(str(exc))
        sys.exit(1)


def cmd_get(args: argparse.Namespace, store: CredentialStore, auth: AuthManager) -> None:
    _print_section("Retrieve Credentials")
    key = _require_unlock(store, auth)

    service = (args.service or input(f"{C.CYAN}Service:{C.RESET} ")).strip()

    try:
        cred = store.get_credential(key, service)
    except StorageError as exc:
        _print_err(str(exc))
        sys.exit(1)

    # Display
    print(f"\n  {C.BOLD}Service:{C.RESET}   {cred['service']}")
    print(f"  {C.BOLD}Username:{C.RESET}  {cred['username']}")

    if args.show:
        print(f"  {C.BOLD}Password:{C.RESET}  {C.GREEN}{cred['password']}{C.RESET}")
    else:
        print(f"  {C.BOLD}Password:{C.RESET}  {'*' * min(len(cred['password']), 16)}  {C.DIM}(use --show to reveal){C.RESET}")

    if cred["notes"]:
        print(f"  {C.BOLD}Notes:{C.RESET}     {cred['notes']}")
    print(f"  {C.DIM}Modified: {cred['modified']}{C.RESET}")

    # Clipboard
    if not args.no_copy:
        copied = _copy_to_clipboard(cred["password"])
        if copied:
            _print_ok("Password copied to clipboard (auto-clears in 30 s).")
            _clear_clipboard_after(30)
        elif _CLIPBOARD_AVAILABLE:
            _print_warn("Clipboard copy failed.")
        else:
            _print_info("Install pyperclip for auto-copy: pip install pyperclip")


def cmd_delete(args: argparse.Namespace, store: CredentialStore, auth: AuthManager) -> None:
    _print_section("Delete Credentials")
    key = _require_unlock(store, auth)   # key unused but ensures authenticated

    service = (args.service or input(f"{C.CYAN}Service:{C.RESET} ")).strip()

    if not store.service_exists(service):
        _print_err(f"No entry found for '{service}'.")
        sys.exit(1)

    if not args.yes:
        confirm = input(
            f"{C.YELLOW}⚠  Delete credentials for '{service}'? [y/N]:{C.RESET} "
        ).strip().lower()
        if confirm != "y":
            _print_info("Aborted.")
            return

    try:
        store.delete_credential(service)
        store.save()
        _print_ok(f"Credentials for '{service}' deleted.")
    except StorageError as exc:
        _print_err(str(exc))
        sys.exit(1)


def cmd_list(args: argparse.Namespace, store: CredentialStore, auth: AuthManager) -> None:
    _print_section("Saved Services")
    # list does NOT require decryption — service names are plaintext
    store.load()
    services = store.list_services()

    if not services:
        _print_info("No credentials stored yet.")
        return

    count = len(services)
    print(f"  {C.DIM}{count} service(s) stored:{C.RESET}\n")
    for i, svc in enumerate(services, 1):
        print(f"  {C.DIM}{i:3}.{C.RESET} {svc}")


def cmd_generate(args: argparse.Namespace, store: CredentialStore, auth: AuthManager) -> None:
    _print_section("Generate Password")

    length      = args.length or 20
    use_symbols = not args.no_symbols
    use_digits  = not args.no_digits
    use_upper   = not args.no_upper
    count       = args.count or 1

    passwords = [
        generate_password(length, use_upper, use_digits, use_symbols)
        for _ in range(count)
    ]

    for i, pw in enumerate(passwords, 1):
        strength = check_password_strength(pw)
        colour   = _strength_colour(strength["label"])
        label    = f" ({strength['label']})" if count > 1 else ""
        print(f"  {C.GREEN}{pw}{C.RESET}{C.DIM}{label}{C.RESET}")

    best = passwords[0]
    if not args.no_copy:
        copied = _copy_to_clipboard(best)
        if copied:
            _print_ok("First password copied to clipboard (auto-clears in 30 s).")
            _clear_clipboard_after(30)

    strength = check_password_strength(best)
    colour   = _strength_colour(strength["label"])
    print(f"\n  Strength: {colour}{strength['label']}{C.RESET} ({strength['score']}/100)")


def cmd_check(args: argparse.Namespace, store: CredentialStore, auth: AuthManager) -> None:
    _print_section("Password Strength Check")
    try:
        password = getpass.getpass(f"{C.CYAN}Enter password to check:{C.RESET} ")
    except (EOFError, KeyboardInterrupt):
        print(); sys.exit(0)

    result = check_password_strength(password)
    colour  = _strength_colour(result["label"])

    # Visual bar
    bar_full  = int(result["score"] / 5)
    bar_empty = 20 - bar_full
    bar = f"{C.GREEN}{'█' * bar_full}{C.DIM}{'░' * bar_empty}{C.RESET}"

    print(f"\n  Strength: {colour}{C.BOLD}{result['label']}{C.RESET}  {bar}  {result['score']}/100\n")
    for tip in result["feedback"]:
        if tip == "Excellent password!":
            _print_ok(tip)
        else:
            _print_warn(tip)


def cmd_export(args: argparse.Namespace, store: CredentialStore, auth: AuthManager) -> None:
    _print_section("Export Vault (Encrypted)")
    _require_unlock(store, auth)   # require auth before exporting

    dest = Path(args.out) if args.out else Path.cwd() / "vault_backup.json"
    try:
        store.export_encrypted(dest)
        _print_ok(f"Encrypted vault exported to: {dest}")
        _print_info("This export is fully encrypted. Keep it secure.")
    except StorageError as exc:
        _print_err(str(exc))
        sys.exit(1)


def cmd_passwd(args: argparse.Namespace, store: CredentialStore, auth: AuthManager) -> None:
    _print_section("Change Master Password")

    vault_data = store.load()
    if not auth.is_initialized(vault_data):
        _print_err("Vault not initialised.")
        sys.exit(1)

    try:
        old_pw  = getpass.getpass(f"{C.CYAN}Current master password:{C.RESET} ")
        new_pw  = getpass.getpass(f"{C.CYAN}New master password:    {C.RESET}")
        confirm = getpass.getpass(f"{C.CYAN}Confirm new password:   {C.RESET}")
    except (EOFError, KeyboardInterrupt):
        print(); sys.exit(0)

    if new_pw != confirm:
        _print_err("New passwords do not match.")
        sys.exit(1)

    strength = check_password_strength(new_pw)
    colour   = _strength_colour(strength["label"])
    print(f"  New strength: {colour}{strength['label']}{C.RESET} ({strength['score']}/100)")
    if strength["score"] < 35:
        _print_err("New master password is too weak. Aborting.")
        sys.exit(1)

    try:
        old_key, new_key, vault_data = auth.change_master_password(old_pw, new_pw, vault_data)
        store.update_data(vault_data)
        store.re_encrypt_all(old_key, new_key)
        store.save()
        _print_ok("Master password changed. All credentials re-encrypted.")
    except (AuthError, StorageError) as exc:
        _print_err(str(exc))
        sys.exit(1)


def cmd_info(args: argparse.Namespace, store: CredentialStore, auth: AuthManager) -> None:
    _print_section("Vault Info")
    store.load()

    path    = store._path
    count   = store.credential_count()
    exists  = path.exists()
    size    = path.stat().st_size if exists else 0

    print(f"  {C.BOLD}Vault path:{C.RESET}   {path}")
    print(f"  {C.BOLD}File size:{C.RESET}    {size:,} bytes")
    print(f"  {C.BOLD}Credentials:{C.RESET}  {count}")
    print(f"  {C.BOLD}Encryption:{C.RESET}   AES-256-GCM")
    print(f"  {C.BOLD}KDF:{C.RESET}          PBKDF2-HMAC-SHA256 (600,000 iterations)")
    print(f"  {C.BOLD}Clipboard:{C.RESET}    {'Available' if _CLIPBOARD_AVAILABLE else 'Not available (pip install pyperclip)'}")


# ── Argument Parser ────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="manager.py",
        description=f"{C.BOLD}🔐 SecureVault — CLI Password Manager{C.RESET}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python manager.py init\n"
            "  python manager.py add --service github.com --generate\n"
            "  python manager.py get github.com --show\n"
            "  python manager.py generate --length 24 --count 3\n"
            "  python manager.py list\n"
        ),
    )
    parser.add_argument(
        "--vault", default=str(DEFAULT_VAULT_PATH),
        help=f"Path to vault file (default: {DEFAULT_VAULT_PATH})"
    )

    subs = parser.add_subparsers(dest="command", metavar="<command>")
    subs.required = True

    # init
    subs.add_parser("init", help="Initialise a new vault")

    # add
    p_add = subs.add_parser("add", help="Add or update credentials")
    p_add.add_argument("service",  nargs="?", help="Service name / URL")
    p_add.add_argument("--username", "-u", help="Username or email")
    p_add.add_argument("--generate", "-g", action="store_true",
                       help="Auto-generate a strong password")
    p_add.add_argument("--length", "-l", type=int, default=20,
                       help="Generated password length (default: 20)")

    # get
    p_get = subs.add_parser("get", help="Retrieve credentials for a service")
    p_get.add_argument("service", nargs="?", help="Service name")
    p_get.add_argument("--show", "-s", action="store_true",
                       help="Show password in terminal")
    p_get.add_argument("--no-copy", action="store_true",
                       help="Do not copy password to clipboard")

    # delete
    p_del = subs.add_parser("delete", help="Delete credentials")
    p_del.add_argument("service", nargs="?", help="Service name")
    p_del.add_argument("--yes", "-y", action="store_true",
                       help="Skip confirmation prompt")

    # list
    subs.add_parser("list", help="List all saved services")

    # generate
    p_gen = subs.add_parser("generate", help="Generate a random password")
    p_gen.add_argument("--length", "-l", type=int, default=20,
                       help="Password length (default: 20)")
    p_gen.add_argument("--count", "-n", type=int, default=1,
                       help="Number of passwords to generate")
    p_gen.add_argument("--no-symbols", action="store_true")
    p_gen.add_argument("--no-digits",  action="store_true")
    p_gen.add_argument("--no-upper",   action="store_true")
    p_gen.add_argument("--no-copy",    action="store_true",
                       help="Do not copy to clipboard")

    # check
    subs.add_parser("check", help="Check the strength of a password")

    # export
    p_exp = subs.add_parser("export", help="Export encrypted vault backup")
    p_exp.add_argument("--out", "-o", help="Output file path")

    # passwd
    subs.add_parser("passwd", help="Change master password")

    # info
    subs.add_parser("info", help="Show vault statistics and configuration")

    return parser


# ── Entry Point ────────────────────────────────────────────────────────────────

COMMAND_MAP = {
    "init":     cmd_init,
    "add":      cmd_add,
    "get":      cmd_get,
    "delete":   cmd_delete,
    "list":     cmd_list,
    "generate": cmd_generate,
    "check":    cmd_check,
    "export":   cmd_export,
    "passwd":   cmd_passwd,
    "info":     cmd_info,
}


def main() -> None:
    # Handle Ctrl-C gracefully without a traceback
    signal.signal(signal.SIGINT, lambda *_: (print("\n  Interrupted."), sys.exit(0)))

    parser = build_parser()
    args   = parser.parse_args()

    vault_path = Path(args.vault)
    store, auth = _get_store_and_auth(vault_path)

    handler = COMMAND_MAP.get(args.command)
    if handler is None:
        parser.print_help()
        sys.exit(1)

    try:
        handler(args, store, auth)
    except KeyboardInterrupt:
        print("\n  Interrupted.")
        sys.exit(0)
    except Exception as exc:
        _print_err(f"Unexpected error: {exc}")
        if "--debug" in sys.argv:
            raise
        sys.exit(1)

    print()   # trailing newline for cleaner terminal output


if __name__ == "__main__":
    main()

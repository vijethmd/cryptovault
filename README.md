# 🔐 SecureVault — CLI Password Manager

A production-ready, AES-256-GCM encrypted password manager for the terminal.
Built with security-first principles: every design decision is motivated by
real threat models, not convenience.

---

## Table of Contents

1. [Quick Start](#quick-start)
2. [Architecture](#architecture)
3. [Cryptography Deep-Dive](#cryptography-deep-dive)
4. [Security Decisions](#security-decisions)
5. [Command Reference](#command-reference)
6. [Advanced Features](#advanced-features)
7. [Threat Model](#threat-model)

---

## Quick Start

### Prerequisites

- Python 3.11+
- pip

### Installation

```bash
# Clone or download the project
cd password_manager

# Create a virtual environment (recommended)
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Initialise your vault
python manager.py init

# Add your first credential
python manager.py add --service github.com --generate

# Retrieve it
python manager.py get github.com
```

---

## Architecture

```
password_manager/
├── manager.py       ← CLI entry point (argparse, command dispatch, UX)
├── auth.py          ← Master-password auth, session management, lockout
├── crypto_utils.py  ← AES-256-GCM, PBKDF2-SHA256, password generation
├── storage.py       ← Vault file I/O, atomic writes, credential CRUD
├── requirements.txt
└── README.md
```

### Separation of Concerns

| Module | Responsibility |
|---|---|
| `crypto_utils.py` | Raw cryptographic primitives only. No I/O, no state. |
| `auth.py` | Master-password verification, session lifetime, brute-force protection. |
| `storage.py` | Vault JSON schema, atomic file writes, CRUD with transparent encrypt/decrypt. |
| `manager.py` | Argument parsing, human-readable output, clipboard, UX. |

This means you could swap the storage backend (e.g. SQLite) without touching the
cryptographic layer, or replace the CLI with a TUI by keeping the other three
modules intact.

---

## Cryptography Deep-Dive

### AES-256-GCM — Why This Cipher Mode?

AES-256 in **Galois/Counter Mode** provides **Authenticated Encryption with
Associated Data (AEAD)**. Concretely:

- **Confidentiality** — the ciphertext reveals nothing about the plaintext.
- **Integrity & Authenticity** — GCM appends a 128-bit authentication tag
  computed over the ciphertext. Any bit flip—deliberate tampering or accidental
  corruption—causes decryption to raise `InvalidTag` instead of returning
  garbage plaintext. This defeats padding-oracle attacks (which affect CBC) and
  bit-flipping attacks.
- **No padding** — GCM is a stream mode; no PKCS#7 padding means no
  padding-oracle vulnerability.
- **NIST-approved** — SP 800-38D; used in TLS 1.3, SSH, and Signal Protocol.
- **Performance** — AES-NI hardware acceleration is available on virtually all
  modern CPUs.

**Why not AES-CBC?** CBC requires a separate MAC (encrypt-then-MAC), and if
implemented incorrectly leads to the BEAST or Lucky13 attacks. GCM is safer
by default.

**Why not ChaCha20-Poly1305?** Also excellent and required where AES-NI is
unavailable (e.g. IoT). AES-GCM was chosen here because it is the FIPS 140-2
compliant option and `cryptography` exposes it through a simple, hard-to-misuse
API. Switching is a one-line change.

### Nonce / IV Management

Each call to `encrypt()` generates a fresh **12-byte (96-bit) cryptographically
random nonce** via `os.urandom()`. This is the NIST-recommended nonce length for
AES-GCM (provides the maximum security margin for random nonces).

The nonce is prepended to the ciphertext blob and stored with it. This is
standard practice; the nonce does **not** need to be secret.

> **Nonce reuse catastrophe**: If the same (key, nonce) pair is ever used twice,
> GCM's security completely collapses — an attacker can recover the plaintext XOR
> and forge authentication tags. Using a fresh `os.urandom(12)` per encryption
> makes reuse astronomically unlikely (~2⁻⁶⁴ probability after 2³² messages).

### PBKDF2-HMAC-SHA256 — Key Derivation

Master passwords cannot be used directly as AES keys:
1. They have far less than 256 bits of entropy.
2. They are susceptible to dictionary and brute-force attacks.

**PBKDF2** (Password-Based Key Derivation Function 2, RFC 8018) solves both:

- **Salt (32 bytes / 256 bits)**: A random salt stored alongside the vault
  makes precomputed rainbow tables useless and ensures two users with identical
  passwords produce different keys.
- **600,000 iterations**: Each password guess requires 600,000 HMAC-SHA256
  operations. At ~1 million guesses/second on modern hardware, exhausting a
  10-character mixed-case+digit+symbol space takes centuries.
  600,000 iterations follows NIST SP 800-132 (2023 update) recommendations.
- **Derived key length: 32 bytes (256 bits)**: Exactly the AES-256 key size.

**Domain separation**: A separate key is derived for *authentication* (verifying
the master password) and *encryption* (actually protecting credentials). This
ensures a compromised authentication hash cannot directly reveal the encryption
key.

```
Master Password + Auth Salt  ──PBKDF2──▶  Verification Hash (stored)
Master Password + Auth Salt  ──PBKDF2──▶  Encryption Key   (in-memory only)
```

**Why not Argon2?** Argon2id is technically superior—it is memory-hard, resisting
GPU and ASIC attacks. PBKDF2 with 600K iterations remains NIST-approved and
sufficient for a local vault (attacker must physically obtain the vault file
first). Argon2 can be substituted by replacing `derive_key()` with
`argon2-cffi`—no other module changes required.

### Password Generation

`generate_password()` uses **rejection sampling** over `os.urandom()` to
produce characters without modulo bias. It:
1. Builds a character pool from the enabled categories.
2. Guarantees at least one character from each required category.
3. Shuffles the result with a **Fisher-Yates shuffle** seeded by `os.urandom`.

This avoids the subtle modulo bias present in `random.choice(pool)` when
`len(pool)` does not evenly divide 256.

### Constant-Time Comparison

Master-password hashes are compared with `hmac.compare_digest()`, which runs
in constant time regardless of where the strings first differ. This prevents
**timing side-channel attacks** where an attacker could infer partial hash
matches by measuring response latency.

---

## Security Decisions

| Decision | Rationale |
|---|---|
| AES-256-GCM | AEAD: confidentiality + integrity in one pass; NIST SP 800-38D |
| PBKDF2-HMAC-SHA256, 600K iters | NIST SP 800-132 (2023); ~600K× more expensive per guess |
| 32-byte random salt per vault | Prevents rainbow tables; ensures uniqueness |
| 12-byte random nonce per encryption | Optimal for AES-GCM; prevents nonce reuse |
| Separate auth vs encryption derivation | Domain separation; compromise of one doesn't yield the other |
| Service names stored in plaintext | Required for `list` command without decryption; not secret |
| Usernames/passwords/notes encrypted | All sensitive fields individually encrypted |
| Atomic file write (tmp → rename) | Prevents partial-write corruption on crash |
| 0o600 file permissions | Owner-only read/write; prevents other OS users reading the vault |
| In-memory session key | Key never written to disk; cleared on session expiry |
| Brute-force lockout + exponential backoff | Makes online attacks infeasible |
| `hmac.compare_digest` | Constant-time comparison; prevents timing attacks |
| pyperclip auto-clear after 30 s | Prevents clipboard snooping after password retrieval |

---

## Command Reference

```
python manager.py <command> [options]

Commands:
  init                  Set up a new vault with a master password
  add    [service]      Add or update credentials
    --username/-u       Username / email
    --generate/-g       Auto-generate a strong password
    --length/-l N       Generated password length (default: 20)

  get    [service]      Retrieve credentials
    --show/-s           Print password in terminal (default: hidden)
    --no-copy           Do not copy to clipboard

  delete [service]      Delete credentials for a service
    --yes/-y            Skip confirmation prompt

  list                  List all saved service names (no decryption needed)

  generate              Generate a random strong password
    --length/-l N       Length (default: 20)
    --count/-n N        Number of passwords to generate
    --no-symbols        Exclude symbols
    --no-digits         Exclude digits
    --no-upper          Exclude uppercase
    --no-copy           Do not copy to clipboard

  check                 Interactively check password strength

  export                Export encrypted vault backup
    --out/-o PATH       Output path (default: ./vault_backup.json)

  passwd                Change master password (re-encrypts all credentials)

  info                  Show vault statistics and crypto configuration

  --vault PATH          Use alternate vault file path
```

---

## Advanced Features

### Clipboard Auto-Clear

When a password is copied, a background process is spawned that clears the
clipboard after 30 seconds. Requires `pyperclip`.

### Auto-Lock (Session Expiry)

Each `Session` object tracks the last-activity timestamp. If more than
15 minutes pass between operations (configurable in `auth.py` via
`SESSION_TIMEOUT`), the session key is zeroed and the user must
re-authenticate. For a persistent daemon, call `session.touch()` on activity.

### Brute-Force Protection

- Max 5 consecutive failed attempts before lockout.
- Lockout duration doubles on each consecutive lockout (30s → 60s → 120s…).
- Attempt counter is persisted in the vault and survives process restarts.

### Password Strength Checker

`check_password_strength()` scores passwords 0–100 across:
- Length (up to 40 pts)
- Character variety — lower, upper, digits, symbols (up to 40 pts)
- Shannon entropy estimate (up to 20 pts)
- Penalties for repeated chars and common patterns

### Encrypted Export

`export` copies the live vault file (which is already fully encrypted) to a
new location. The export requires authentication first to prevent unauthenticated
access to the vault data.

### Master Password Change

`passwd` authenticates with the old password, derives a new key, and
re-encrypts every credential field in memory before atomically writing the
updated vault. The old key is discarded immediately after re-encryption.

---

## Threat Model

| Threat | Mitigation |
|---|---|
| Attacker steals vault file | AES-256-GCM + PBKDF2 makes offline brute-force infeasible |
| Attacker guesses master password online | 5-attempt lockout + exponential back-off |
| Vault file corrupted on disk | Atomic writes; `.bak` backup before each save |
| Clipboard snooping after `get` | Auto-clear after 30 seconds |
| Timing attack on password check | `hmac.compare_digest` constant-time comparison |
| Key leaks via swap / hibernation | Session key is in-memory Python bytes; OS-level mitigation (e.g. mlock) out of scope |
| Tampered ciphertext | GCM authentication tag detects any modification |
| Process memory dump | Beyond scope of a pure-Python tool; use OS-level protections |
| Other OS users reading vault | File permissions 0o600 |

---

## License

MIT License. Built as a learning project demonstrating production-grade
cryptographic engineering in Python.

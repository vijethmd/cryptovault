"""
crypto_utils.py — Cryptographic primitives for the Password Manager
=====================================================================

Design Decisions & Security Rationale
--------------------------------------

AES-256-GCM (Authenticated Encryption)
    AES-256 in Galois/Counter Mode provides both confidentiality AND
    integrity/authenticity in a single pass. Unlike AES-CBC, GCM produces
    an authentication tag that detects any tampering with the ciphertext,
    preventing padding-oracle and bit-flipping attacks. GCM is the NIST-
    recommended authenticated encryption mode and is used in TLS 1.3.

PBKDF2-HMAC-SHA256 (Key Derivation)
    Raw master passwords cannot be used directly as AES keys—they lack
    sufficient entropy and are susceptible to brute-force. PBKDF2 stretches
    the password through 600,000 HMAC-SHA256 iterations (NIST SP 800-132
    recommendation for 2023+), making each guess ~600k× more expensive.
    A random 32-byte (256-bit) salt prevents rainbow-table attacks and
    ensures two users with the same password produce different keys.

    Why not Argon2? Argon2 is technically superior (memory-hard), but
    PBKDF2 with this iteration count is still NIST-approved, available
    in Python's standard library, and sufficient for a local password
    manager where the attacker must first steal the encrypted vault.

IV/Nonce Management
    Each encryption uses a fresh 12-byte cryptographically random nonce
    (recommended for AES-GCM). The nonce is prepended to the ciphertext
    and stored alongside it—this is standard practice and the nonce does
    NOT need to be secret.

Constant-Time Comparison
    hmac.compare_digest() prevents timing attacks when validating the
    master password hash.
"""

import os
import hmac
import hashlib
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ── Constants ────────────────────────────────────────────────────────────────
PBKDF2_ITERATIONS = 600_000   # NIST SP 800-132 (2023) recommendation
SALT_SIZE         = 32         # 256-bit salt
NONCE_SIZE        = 12         # 96-bit nonce — optimal for AES-GCM
KEY_SIZE          = 32         # 256-bit AES key
TAG_SIZE          = 16         # 128-bit GCM authentication tag (default)
PBKDF2_HASH       = "sha256"


# ── Key Derivation ────────────────────────────────────────────────────────────

def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a 256-bit AES key from a master password using PBKDF2-HMAC-SHA256.

    Args:
        password: UTF-8 master password string.
        salt:     Random 32-byte salt (stored alongside the derived data).

    Returns:
        32-byte derived key suitable for AES-256.
    """
    return hashlib.pbkdf2_hmac(
        PBKDF2_HASH,
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=KEY_SIZE,
    )


def generate_salt() -> bytes:
    """Generate a cryptographically secure random salt."""
    return os.urandom(SALT_SIZE)


# ── Master Password Hashing ───────────────────────────────────────────────────

def hash_master_password(password: str, salt: bytes) -> str:
    """
    Hash the master password for storage/verification (NOT for encryption).

    We derive a *separate* key for authentication so the encryption key
    and the verification hash are cryptographically independent.

    Returns base64-encoded hash string.
    """
    # Extra domain separation: append a literal tag before hashing
    verification_input = password.encode("utf-8") + b":verify"
    digest = hashlib.pbkdf2_hmac(
        PBKDF2_HASH,
        verification_input,
        salt,
        PBKDF2_ITERATIONS,
        dklen=KEY_SIZE,
    )
    return base64.b64encode(digest).decode("ascii")


def verify_master_password(password: str, salt_b64: str, stored_hash: str) -> bool:
    """
    Constant-time comparison of computed vs stored master-password hash.

    Args:
        password:    Candidate password string.
        salt_b64:    Base64-encoded salt from storage.
        stored_hash: Base64-encoded hash from storage.

    Returns:
        True if the password matches, False otherwise.
    """
    salt = base64.b64decode(salt_b64)
    computed = hash_master_password(password, salt)
    # hmac.compare_digest is constant-time — prevents timing side-channels
    return hmac.compare_digest(computed, stored_hash)


# ── Symmetric Encryption / Decryption ────────────────────────────────────────

def encrypt(plaintext: str, key: bytes) -> str:
    """
    Encrypt a UTF-8 string with AES-256-GCM.

    Storage format (base64):  [12-byte nonce] || [ciphertext + 16-byte tag]

    The AESGCM class from the `cryptography` library handles nonce
    prepending, tag generation, and appending automatically.

    Args:
        plaintext: Secret string to encrypt.
        key:       32-byte AES key (from derive_key()).

    Returns:
        Base64-encoded string: nonce || ciphertext+tag
    """
    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(key)
    ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    # Concatenate nonce + ciphertext+tag, then base64-encode for safe JSON storage
    blob = nonce + ciphertext_with_tag
    return base64.b64encode(blob).decode("ascii")


def decrypt(blob_b64: str, key: bytes) -> str:
    """
    Decrypt an AES-256-GCM blob produced by encrypt().

    Raises cryptography.exceptions.InvalidTag if the key is wrong or
    the ciphertext has been tampered with — never returns corrupt plaintext.

    Args:
        blob_b64: Base64-encoded nonce || ciphertext+tag.
        key:      32-byte AES key.

    Returns:
        Decrypted UTF-8 plaintext string.
    """
    blob = base64.b64decode(blob_b64)
    nonce = blob[:NONCE_SIZE]
    ciphertext_with_tag = blob[NONCE_SIZE:]
    aesgcm = AESGCM(key)
    plaintext_bytes = aesgcm.decrypt(nonce, ciphertext_with_tag, None)
    return plaintext_bytes.decode("utf-8")


# ── Password Generation ───────────────────────────────────────────────────────

def generate_password(
    length: int = 20,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    """
    Generate a cryptographically secure random password using os.urandom()
    as entropy source (secrets module under the hood via random.SystemRandom
    equivalent — we use os.urandom directly for explicit security guarantee).

    Character pool is customisable. At least one character from each enabled
    category is guaranteed via rejection sampling on the final string.

    Args:
        length:      Total password length (minimum 8, recommended ≥ 16).
        use_upper:   Include uppercase letters.
        use_digits:  Include digits.
        use_symbols: Include symbols.

    Returns:
        Random password string.
    """
    import string

    if length < 8:
        raise ValueError("Password length must be at least 8 characters.")

    lower   = string.ascii_lowercase
    upper   = string.ascii_uppercase if use_upper else ""
    digits  = string.digits if use_digits else ""
    symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?" if use_symbols else ""

    pool = lower + upper + digits + symbols
    if not pool:
        raise ValueError("At least one character category must be enabled.")

    # Guarantee at least one character from each required category
    required: list[str] = []
    if use_upper:    required.append(_secure_choice(upper))
    if use_digits:   required.append(_secure_choice(digits))
    if use_symbols:  required.append(_secure_choice(symbols))
    required.append(_secure_choice(lower))  # always include a lowercase

    remaining_len = length - len(required)
    rest = [_secure_choice(pool) for _ in range(remaining_len)]

    # Shuffle using Fisher-Yates with os.urandom-based indices
    combined = required + rest
    _secure_shuffle(combined)
    return "".join(combined)


def _secure_choice(chars: str) -> str:
    """Pick one character from chars using os.urandom for index selection."""
    # Rejection sampling to avoid modulo bias
    n = len(chars)
    limit = (256 // n) * n
    while True:
        idx = ord(os.urandom(1))
        if idx < limit:
            return chars[idx % n]


def _secure_shuffle(lst: list) -> None:
    """Fisher-Yates shuffle using os.urandom as randomness source."""
    for i in range(len(lst) - 1, 0, -1):
        # generate unbiased random index j in [0, i]
        limit = ((i + 1) * (256 // (i + 1)))
        while True:
            j = ord(os.urandom(1))
            if j < limit or i >= 255:
                j = j % (i + 1)
                break
        lst[i], lst[j] = lst[j], lst[i]


# ── Password Strength Checker ─────────────────────────────────────────────────

def check_password_strength(password: str) -> dict:
    """
    Evaluate password strength across multiple dimensions.

    Returns a dict with:
        score    : 0–100 integer
        label    : 'Weak' | 'Fair' | 'Good' | 'Strong' | 'Very Strong'
        feedback : list of improvement suggestions
    """
    import re

    score = 0
    feedback = []

    # Length scoring (up to 40 pts)
    n = len(password)
    if n >= 20:   score += 40
    elif n >= 16: score += 32
    elif n >= 12: score += 24
    elif n >= 8:  score += 12
    else:
        feedback.append("Use at least 12 characters (16+ recommended).")

    # Character variety (up to 40 pts)
    has_lower  = bool(re.search(r"[a-z]", password))
    has_upper  = bool(re.search(r"[A-Z]", password))
    has_digit  = bool(re.search(r"\d",   password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    variety = sum([has_lower, has_upper, has_digit, has_symbol])
    score += variety * 10

    if not has_upper:  feedback.append("Add uppercase letters.")
    if not has_digit:  feedback.append("Add numbers.")
    if not has_symbol: feedback.append("Add symbols (!@#$%...).")

    # Entropy estimation (up to 20 pts)
    pool = 0
    if has_lower:  pool += 26
    if has_upper:  pool += 26
    if has_digit:  pool += 10
    if has_symbol: pool += 32
    if pool:
        import math
        bits = n * math.log2(pool)
        if bits >= 80: score += 20
        elif bits >= 60: score += 12
        elif bits >= 40: score += 6

    # Common pattern penalties
    if re.search(r"(.)\1{2,}", password):
        score -= 10
        feedback.append("Avoid repeated characters (e.g., 'aaa').")
    if re.search(r"(012|123|234|345|456|567|678|789|890|abc|bcd|cde|qwerty|password)", password.lower()):
        score -= 15
        feedback.append("Avoid sequential or common patterns.")

    score = max(0, min(100, score))

    if score >= 80:   label = "Very Strong"
    elif score >= 65: label = "Strong"
    elif score >= 50: label = "Good"
    elif score >= 35: label = "Fair"
    else:             label = "Weak"

    if not feedback:
        feedback.append("Excellent password!")

    return {"score": score, "label": label, "feedback": feedback}

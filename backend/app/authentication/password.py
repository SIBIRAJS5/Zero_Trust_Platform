"""Argon2id password hashing and constant-time verification helpers."""

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Pre-computed dummy hash used during login when username does not exist to
# mitigate timing-based account enumeration.
_DUMMY_HASH = _PASSWORD_HASHER.hash("timing-mitigation-placeholder-not-a-user-secret")


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id with a random library-managed salt."""
    if not plain_password:
        raise ValueError("Password must not be empty.")
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash without raising."""
    if not plain_password or not password_hash:
        return False
    try:
        return _PASSWORD_HASHER.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def verify_dummy_password(plain_password: str) -> None:
    """Execute an Argon2id check when no user record exists to equalize timing."""
    verify_password(plain_password or "fallback", _DUMMY_HASH)


def needs_password_rehash(password_hash: str) -> bool:
    """Return True if an existing Argon2id hash should be upgraded on login."""
    try:
        return _PASSWORD_HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        return False


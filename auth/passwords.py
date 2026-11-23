"""Argon2id password hashing.

Parameters follow the OWASP minimum baseline: 19 MiB memory, 2 iterations,
parallelism 1. The PHC string stores its own parameters, so verification
continues to work if the policy is tuned later.
"""
from __future__ import annotations

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256

_HASHER = PasswordHasher(
    time_cost=2,
    memory_cost=19_456,
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# A real hash used to keep missing-account login timing closer to a real check.
DUMMY_HASH = _HASHER.hash("proteus-dummy-password-not-used")


class PasswordPolicyError(ValueError):
    pass


def validate_password(password: str, *, minimum: int = MIN_PASSWORD_LENGTH) -> None:
    if not isinstance(password, str):
        raise PasswordPolicyError("Password is required")
    if len(password) < minimum:
        raise PasswordPolicyError(f"Password must be at least {minimum} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError("Password is too long")
    if "\x00" in password:
        raise PasswordPolicyError("Password contains an invalid character")


def hash_password(password: str, *, minimum: int = MIN_PASSWORD_LENGTH) -> str:
    validate_password(password, minimum=minimum)
    return _HASHER.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    if not password or len(password) > MAX_PASSWORD_LENGTH:
        return False
    try:
        return _HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def verify_dummy_password(password: str) -> None:
    try:
        _HASHER.verify(DUMMY_HASH, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        pass


def needs_rehash(password_hash: str) -> bool:
    try:
        return _HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True

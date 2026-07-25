"""Thin, explicit wrapper around bcrypt.

Keeping this in one small module means the rest of the codebase never
touches encoding, salting or cost-factor details directly - there's a
single place to review for the hashing logic.
"""
from __future__ import annotations

import bcrypt

DEFAULT_ROUNDS = 12


def hash_password(password: str, rounds: int = DEFAULT_ROUNDS) -> str:
    if not (4 <= rounds <= 31):
        raise ValueError("bcrypt rounds must be between 4 and 31")
    salt = bcrypt.gensalt(rounds=rounds)
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        # Malformed hash (bad prefix/length) -> treat as "no match", don't crash.
        return False

""". Password strength analysis: a handful of simple, explainable heuristics.

Deliberately not entropy-only or ML-based - every point deducted maps to
one plain-English reason a user (or a code reviewer) can act on.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# A small, illustrative sample of breach-list passwords. Not exhaustive -
# real strength checking should pull from a proper corpus (e.g. HIBP's
# Pwned Passwords list), but that's a deliberate v2 improvement, not v1 scope.
_COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345678", "12345", "qwerty",
    "abc123", "111111", "123123", "letmein", "welcome", "admin",
    "iloveyou", "monkey", "dragon", "password1", "1234567", "sunshine",
    "master", "football",
}

_SEQUENTIAL_RUNS = [
    "abcdefghijklmnopqrstuvwxyz",
    "01234567890123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
]


@dataclass
class StrengthResult:
    score: int
    max_score: int
    verdict: str  # "weak" | "medium" | "strong"
    reasons: list[str] = field(default_factory=list)

    def __str__(self) -> str:
        lines = [f"Verdict: {self.verdict}  ({self.score}/{self.max_score})"]
        for reason in self.reasons:
            lines.append(f"  - {reason}")
        return "\n".join(lines)


def _has_sequential_run(password: str, run_length: int = 4) -> bool:
    lowered = password.lower()
    for run in _SEQUENTIAL_RUNS:
        for i in range(len(run) - run_length + 1):
            if run[i : i + run_length] in lowered:
                return True
    return False


def _has_repeated_run(password: str, run_length: int = 4) -> bool:
    pattern = r"(.)\1{" + str(run_length - 1) + ",}"
    return bool(re.search(pattern, password))


def check_strength(password: str) -> StrengthResult:
    """Score a password against six independent checks (one point each)."""
    reasons: list[str] = []
    score = 0
    max_score = 6

    if password.lower() in _COMMON_PASSWORDS:
        reasons.append("This is one of the most common passwords in breach lists.")
    else:
        score += 1

    if len(password) >= 12:
        score += 1
    else:
        reasons.append("Use at least 12 characters.")

    if re.search(r"[a-z]", password) and re.search(r"[A-Z]", password):
        score += 1
    else:
        reasons.append("Mix uppercase and lowercase letters.")

    if re.search(r"\d", password):
        score += 1
    else:
        reasons.append("Include at least one digit.")

    if re.search(r"[^a-zA-Z0-9]", password):
        score += 1
    else:
        reasons.append("Include at least one symbol.")

    if not _has_sequential_run(password) and not _has_repeated_run(password):
        score += 1
    else:
        reasons.append("Avoid sequential (abcd, 1234) or repeated (aaaa) runs.")

    if score >= 5:
        verdict = "strong"
    elif score >= 3:
        verdict = "medium"
    else:
        verdict = "weak"

    return StrengthResult(score=score, max_score=max_score, verdict=verdict, reasons=reasons)

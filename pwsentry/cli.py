"""Command line entry point for pwsentry.

Design choice: passwords are never read from bare argv strings by default,
since those leak into shell history and process listings (`ps aux`).
--password exists only for scripted/CI use, where that trade-off is
already accepted.
"""
from __future__ import annotations

import argparse
import getpass
import sys
from typing import Optional

from . import __version__
from .hasher import DEFAULT_ROUNDS, hash_password, verify_password
from .strength import check_strength


def _read_password(explicit: Optional[str], prompt: str = "Password: ") -> str:
    if explicit is not None:
        return explicit
    return getpass.getpass(prompt)


def _cmd_check(args: argparse.Namespace) -> int:
    password = _read_password(args.password)
    result = check_strength(password)
    print(result)
    return 0 if result.verdict != "weak" else 1


def _cmd_hash(args: argparse.Namespace) -> int:
    password = _read_password(args.password)
    print(hash_password(password, rounds=args.rounds))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    password = _read_password(args.password)
    ok = verify_password(password, args.hash)
    print("match" if ok else "no match")
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pwsentry",
        description="Check password strength, and hash/verify passwords with bcrypt.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Score a password's strength")
    p_check.add_argument(
        "--password", help="Read password from argv instead of a prompt (scripting only)"
    )
    p_check.set_defaults(func=_cmd_check)

    p_hash = sub.add_parser("hash", help="Hash a password with bcrypt")
    p_hash.add_argument(
        "--password", help="Read password from argv instead of a prompt (scripting only)"
    )
    p_hash.add_argument(
        "--rounds", type=int, default=DEFAULT_ROUNDS,
        help=f"bcrypt cost factor (default {DEFAULT_ROUNDS})",
    )
    p_hash.set_defaults(func=_cmd_hash)

    p_verify = sub.add_parser("verify", help="Verify a password against a bcrypt hash")
    p_verify.add_argument("hash", help="The bcrypt hash to check against")
    p_verify.add_argument(
        "--password", help="Read password from argv instead of a prompt (scripting only)"
    )
    p_verify.set_defaults(func=_cmd_verify)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

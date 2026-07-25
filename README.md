# pwsentry

A small command-line tool for checking password strength and for
hashing/verifying passwords with bcrypt.

Built as a from-scratch rebuild of an earlier university cybersecurity
project (Ubuntu VM + Python + bcrypt), extended with proper tests, a
real CLI, and packaging groundwork for distribution as a Snap.

## Why this exists

Most "password strength" demos are either a regex that only checks
length, or an opaque ML score nobody can explain. `pwsentry` scores a
password against six independent, plain-English checks - common
password lists, length, character variety, and sequential/repeated
patterns - so every point lost maps to a reason a user can act on.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Usage

```bash
# Check strength (prompts for the password, doesn't echo it)
pwsentry check

# Check strength without an interactive prompt (scripting/CI only -
# note this puts the password in shell history and `ps`, so avoid
# it for anything real)
pwsentry check --password "hunter2"

# Hash a password with bcrypt (default cost factor 12)
pwsentry hash

# Hash with a custom cost factor
pwsentry hash --rounds 14

# Verify a password against a stored hash
pwsentry verify '$2b$12$abcdefghijklmnopqrstuv...' 
```

By default, `check`, `hash`, and `verify` all prompt for the password
interactively via `getpass` rather than reading it from argv, so it
never lands in your shell history or is visible via `ps aux` on a
shared machine. `--password` is provided only as an explicit opt-in
for scripts and CI.

## Design notes

- **Six independent checks, not one score.** Common-password
  membership, length, case mixing, digits, symbols, and
  sequential/repeated-run detection are each scored separately so the
  tool can explain *why* a password is weak, not just assign a number.
- **bcrypt only, no custom crypto.** Hashing and verification are a
  thin wrapper around the `bcrypt` library - this project doesn't
  attempt to implement any cryptographic primitives itself.
- **Configurable cost factor.** `--rounds` (4-31) is exposed on
  `hash` so the work factor can be tuned to the hardware it runs on.

## Testing

```bash
pip install -e ".[dev]"  # or: pip install pytest
pytest -v
```

11 tests currently cover strength scoring edge cases (common
passwords, short passwords, missing character classes, sequential and
repeated runs) and the hash/verify round trip (matching, mismatching,
salt uniqueness, invalid cost factors, malformed hash input).

## Roadmap

- [ ] Package as a Snap (`snapcraft.yaml`, strict confinement)
- [ ] Package as a `.deb` for comparison with the Snap model
- [ ] GitHub Actions workflow: run tests on push, build/release the
      snap on tagged releases
- [ ] Swap the small built-in common-password list for a real corpus
      (e.g. an offline Pwned Passwords k-anonymity check)

## License

MIT - see [LICENSE](LICENSE).

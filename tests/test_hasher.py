import pytest

from pwsentry.hasher import hash_password, verify_password


def test_hash_then_verify_matches():
    hashed = hash_password("correct horse battery staple", rounds=4)
    assert verify_password("correct horse battery staple", hashed)


def test_wrong_password_does_not_match():
    hashed = hash_password("correct horse battery staple", rounds=4)
    assert not verify_password("wrong password", hashed)


def test_two_hashes_of_same_password_differ():
    # bcrypt salts randomly, so identical inputs shouldn't produce identical hashes.
    h1 = hash_password("same-password", rounds=4)
    h2 = hash_password("same-password", rounds=4)
    assert h1 != h2


def test_invalid_rounds_rejected():
    with pytest.raises(ValueError):
        hash_password("x", rounds=2)


def test_malformed_hash_returns_false_not_crash():
    assert verify_password("anything", "not-a-real-hash") is False

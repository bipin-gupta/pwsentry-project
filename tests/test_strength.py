from pwsentry.strength import check_strength


def test_common_password_is_weak():
    result = check_strength("password")
    assert result.verdict == "weak"


def test_strong_password_scores_well():
    result = check_strength("Tr0ub4dor&3xyzHorse!")
    assert result.verdict in {"medium", "strong"}


def test_sequential_run_flagged():
    result = check_strength("abcd1234EFGH!!")
    assert any("sequential" in r.lower() for r in result.reasons)


def test_repeated_run_flagged():
    result = check_strength("Aaaaaaaa1!")
    assert any("repeated" in r.lower() or "sequential" in r.lower() for r in result.reasons)


def test_short_password_flagged():
    result = check_strength("Ab1!")
    assert any("12 characters" in r for r in result.reasons)


def test_missing_symbol_flagged():
    result = check_strength("LongEnoughPassword123")
    assert any("symbol" in r.lower() for r in result.reasons)

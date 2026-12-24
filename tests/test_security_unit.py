from llm_gateway.security import redact, luhn


def test_luhn():
    assert luhn("4111111111111111") and not luhn("4111111111111112")


def test_redact_counts():
    out, n = redact("a@b.co and c@d.io")
    assert n == {"EMAIL": 2} and "@" not in out


def test_phone_formats():
    for s in ("call 415-555-0134", "call (415) 555-0134", "call +1 415 555 0134"):
        assert "[PHONE]" in redact(s)[0], s

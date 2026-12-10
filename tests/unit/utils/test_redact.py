from driftfinder.utils.redact import REDACTED, redact, redact_text, scrub_account_ids


def test_sensitive_keys_are_redacted():
    data = {"MasterUserPassword": "hunter2", "secret_key": "abc", "name": "db1", "flag": True}
    out = redact(data)
    assert out["MasterUserPassword"] == REDACTED
    assert out["secret_key"] == REDACTED
    assert out["name"] == "db1"
    assert out["flag"] is True


def test_secret_values_in_text_are_redacted():
    text = "key AKIAABCDEFGHIJKLMNOP and password=hunter2 and sk-abcdefghijklmnopqrstu"
    out = redact_text(text)
    assert "AKIAABCDEFGHIJKLMNOP" not in out
    assert "hunter2" not in out
    assert "sk-abcdefghijklmnopqrstu" not in out
    assert out.count(REDACTED) == 3


def test_nested_values_are_redacted():
    out = redact({"rules": [{"token": "t0k3n"}], "note": ("password: p",)})
    assert out["rules"][0]["token"] == REDACTED
    assert "p" not in out["note"][0].split(":")[1].replace(REDACTED, "")


def test_account_ids_are_scrubbed():
    arn = "arn:aws:iam::123456789012:policy/p"
    assert scrub_account_ids({"a": [arn]}) == {"a": ["arn:aws:iam::[account-id]:policy/p"]}
    assert scrub_account_ids("1234567890123") == "1234567890123"

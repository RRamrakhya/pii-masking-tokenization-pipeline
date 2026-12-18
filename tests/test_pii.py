import datetime as dt
import os

import pandas as pd
import pytest

from pii import (Policy, Tokenizer, Vault, apply_policy, find_residual_pii, generalize_age, generalize_dob, generalize_zip,
                 mask_card, mask_email, mask_phone, redact_text, scan_text)
from pii.generate import luhn_number, make_customers, make_orders, make_tickets
from pii.scan import luhn_ok
from pii.tokenize import ENV_VAR

TOK = Tokenizer.demo()


def test_token_properties():
    assert TOK.token("email", "Ana@X.com ") == TOK.token("email", "ana@x.com")
    assert TOK.token("email", "a@b.co") != TOK.token("login", "a@b.co")
    assert TOK.token("email", "a@b.co") != Tokenizer(b"another key, 16+ bytes").token("email", "a@b.co")
    t = TOK.token("email", "a@b.co")
    assert t.startswith("tok_") and len(t) == 36 and "a@b.co" not in t
    assert TOK.token("email", None) is None and TOK.token("email", "  ") is None and TOK.token("email", float("nan")) is None


def test_key_handling(monkeypatch):
    with pytest.raises(ValueError):
        Tokenizer(b"short")
    monkeypatch.delenv(ENV_VAR, raising=False)
    with pytest.raises(RuntimeError, match="refusing"):
        Tokenizer.from_env()
    monkeypatch.setenv(ENV_VAR, "a-real-secret-from-the-secret-manager")
    assert Tokenizer.from_env().token("email", "x@y.z").startswith("tok_")


def test_masking_functions():
    assert mask_email("Ana.Lopez@Example.com") == "A***@example.com" and mask_email("nope") is None and mask_email(None) is None
    assert mask_phone("+1 (415) 555-0132") == "***-***-0132" and mask_phone("12") is None
    assert mask_card("4111 1111 1111 1111") == "****-****-****-1111"
    assert generalize_dob("1987-03-14") == "1987" and generalize_dob("garbage") is None
    assert generalize_zip("94107") == "941XX" and generalize_zip("9") is None
    t = dt.date(2026, 6, 1)
    assert generalize_age("1990-06-02", t) == "30-39" and generalize_age("1990-06-01", t) == "30-39"
    assert generalize_age("1996-06-02", t) == "20-29" and generalize_age("1930-01-01", t) == "90+" and generalize_age("2030-01-01", t) is None


def test_luhn_and_card_precision():
    import numpy as np
    rng = np.random.default_rng(0)
    assert all(luhn_ok(luhn_number(rng)) for _ in range(200))
    assert luhn_ok("4111 1111 1111 1111") and not luhn_ok("4111 1111 1111 1112")
    assert scan_text("order 1234567812345678 shipped") == []                      # 16 digits but fails Luhn
    assert scan_text("id 9999999999999995 ok") == []  # Luhn-valid but no card network issues 9...
    assert scan_text("token tok_1234567890123456a") == []                         # digits glued to letters are not a card


def test_scanner_detects_each_kind_and_ignores_lookalikes():
    text = "mail a.b@c.io call (415) 555-0132 ssn 123-45-6789 card 4111 1111 1111 1111 ip 10.0.0.255 version 2026.04.1234.5"
    assert [f.kind for f in scan_text(text)] == ["email", "phone", "ssn", "credit_card", "ip_address"]
    assert scan_text("ssn 000-12-3456 or 666-12-3456 or 912-12-3456 or 123-00-4567 or 123-45-0000") == []
    assert scan_text("256.1.1.1 and 1.2.3") == []


def test_redaction_and_no_overlap():
    out = redact_text("write to a@b.co or call 415-555-0132 now")
    assert out == "write to [EMAIL] or call [PHONE] now"
    fs = scan_text("a@b.co 415-555-0132 123-45-6789")
    assert all(a.end <= b.start for a, b in zip(fs, fs[1:]))


def test_policy_validation():
    df = pd.DataFrame({"a": ["x"], "b": ["y"]})
    with pytest.raises(KeyError):
        apply_policy(df, Policy(tokenize=["zzz"]), TOK)
    with pytest.raises(ValueError, match="twice"):
        apply_policy(df, Policy(tokenize=["a"], drop=["a"]), TOK)


def test_tokenized_join_equals_raw_join():
    c = make_customers(400)
    o = make_orders(c, 1500)
    safe_c = apply_policy(c, Policy(tokenize=["email"]), TOK)
    safe_o = apply_policy(o, Policy(tokenize=["email"]), TOK)
    raw = o.merge(c[["email", "plan"]], on="email").sort_values("order_id")
    safe = safe_o.merge(safe_c[["email", "plan"]], on="email").sort_values("order_id")
    assert raw.plan.tolist() == safe.plan.tolist() and len(raw) == len(safe) == len(o)
    assert safe_o.email.nunique() == o.email.nunique()


def test_policy_does_not_mutate_input_and_gate_catches_leaks():
    c = make_customers(200)
    before = c.copy()
    leaky = apply_policy(c, Policy(tokenize=["email"]), TOK)
    assert c.equals(before)
    leaks = find_residual_pii(leaky)
    assert {"phone", "card_number", "full_name"} >= set(leaks) and "phone" in leaks and "card_number" in leaks
    safe = apply_policy(c, Policy(tokenize=["email"], drop=["full_name"], mask={"phone": mask_phone, "card_number": mask_card}), TOK)
    assert find_residual_pii(safe) == {}


def test_scanner_recall_and_precision_on_planted_pii():
    c = make_customers(300)
    t, truth = make_tickets(c, 400)
    tp = fp = fn = 0
    for body, planted in zip(t.body, truth):
        got = {(f.kind, f.text) for f in scan_text(body)}
        want = set(planted)
        tp, fp, fn = tp + len(got & want), fp + len(got - want), fn + len(want - got)
    assert tp > 100 and fn == 0 and tp / (tp + fp) > 0.97


def test_vault_roundtrip_and_erasure():
    v = Vault()
    t = v.tokenize("email", "Ann@x.com")
    assert t == v.tokenize("email", " ann@x.com") and v.detokenize(t) == "Ann@x.com" and len(v) == 1
    assert v.tokenize("email", "") is None
    assert v.forget("email", "ann@x.com") == 1 and v.detokenize(t) is None and v.forget("email", "ann@x.com") == 0
    assert v.tokenize("email", "ann@x.com") != t

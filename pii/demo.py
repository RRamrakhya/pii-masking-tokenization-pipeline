"""Run: python -m pii.demo      (uses the public DEMO key; see pii/tokenize.py)"""
from __future__ import annotations

import datetime as dt
import hashlib

import pandas as pd

from .generate import make_customers, make_orders, make_tickets
from .mask import generalize_age, generalize_zip, mask_card, mask_email, mask_phone
from .pipeline import Policy, apply_policy, find_residual_pii
from .scan import redact_text, scan_text
from .tokenize import Tokenizer
from .vault import Vault

TODAY = dt.date(2026, 6, 1)


def main() -> None:
    tok = Tokenizer.demo()
    customers = make_customers()
    orders = make_orders(customers)
    tickets, truth = make_tickets(customers)
    print(f"Synthetic data: {len(customers):,} customers, {len(orders):,} orders, {len(tickets):,} support tickets (all fake people)\n")

    print("== 1. Column policy: tokenize / mask / generalize / drop")
    pol_c = Policy(tokenize=["email"], drop=["full_name"],
                   mask={"phone": mask_phone, "card_number": mask_card, "zip_code": generalize_zip,
                         "date_of_birth": lambda v: generalize_age(v, TODAY)},
                   rename={"date_of_birth": "age_band", "zip_code": "zip3"})
    safe_c = apply_policy(customers, pol_c, tok)
    show = pd.concat([customers.head(3)[["full_name", "email", "phone", "date_of_birth", "zip_code", "card_number"]].reset_index(drop=True)], axis=1)
    print("  BEFORE (customers.head(3)):")
    print("  " + show.to_string(index=False).replace("\n", "\n  "))
    print("  AFTER:")
    print("  " + safe_c.head(3)[["email", "phone", "age_band", "zip3", "card_number"]].to_string(index=False).replace("\n", "\n  "))
    print(f"  columns removed: {sorted(set(customers.columns) - set(safe_c.columns) - set(pol_c.rename))}")
    print(f"  email masking alternative (when a human must read it): {mask_email(customers.email[0])}")

    print("\n== 2. Tokens still join: orders x customers on tokenized email")
    safe_o = apply_policy(orders, Policy(tokenize=["email"], drop=["order_ref"]), tok)
    raw_join = orders.merge(customers[["email", "plan"]], on="email")
    safe_join = safe_o.merge(safe_c[["email", "plan"]], on="email")
    same = raw_join.sort_values("order_id").plan.tolist() == safe_join.sort_values("order_id").plan.tolist()
    print(f"  raw join rows={len(raw_join):,}   tokenized join rows={len(safe_join):,}   identical plan per order: {same}")
    print(f"  distinct customers by token: {safe_o.email.nunique():,} == by raw email: {orders.email.nunique():,}")
    print(f"  normalisation: 'ANA@X.COM ' and 'ana@x.com' share a token: {tok.token('email', 'ANA@X.COM ') == tok.token('email', 'ana@x.com')}")
    print(f"  missing values stay missing: {tok.token('email', None)}")
    print(f"  field scoping: same value in field 'email' vs 'login' -> different tokens: {tok.token('email', 'a@b.co') != tok.token('login', 'a@b.co')}")

    print("\n== 3. Why keyed HMAC and not a plain hash (dictionary attack on 5,000 known emails)")
    target_plain = {hashlib.sha256(e.encode()).hexdigest(): e for e in customers.email}
    guesses = list(customers.email)                          # attacker's candidate list
    plain_hashes = [hashlib.sha256(e.encode()).hexdigest() for e in customers.email]      # a 'hashed' column someone published
    cracked = sum(1 for h in plain_hashes if h in {hashlib.sha256(g.encode()).hexdigest() for g in guesses})
    attacker = Tokenizer(b"attacker-has-no-access-to-the-real-key")
    cracked_hmac = sum(1 for t, g in zip(safe_c.email, guesses) if attacker.token("email", g) == t)
    print(f"  SHA-256 column re-identified by guessing: {cracked:,}/{len(customers):,}")
    print(f"  HMAC tokens re-identified without the key: {cracked_hmac:,}/{len(customers):,}")

    print("\n== 4. Free-text scanner on support tickets (planted PII known exactly)")
    tp = fp = fn = 0
    by_kind: dict[str, list[int]] = {}
    for body, planted in zip(tickets.body, truth):
        found = [(f.kind, f.text) for f in scan_text(body)]
        want = set(planted)
        got = set(found)
        for k in {k for k, _ in want | got}:
            w = {t for kk, t in want if kk == k}
            g = {t for kk, t in got if kk == k}
            c = by_kind.setdefault(k, [0, 0, 0])
            c[0] += len(w & g); c[1] += len(g - w); c[2] += len(w - g)
        tp += len(want & got); fp += len(got - want); fn += len(want - got)
    print(f"  {'kind':<12}{'found':>7}{'false+':>8}{'missed':>8}")
    for k, (a, b, c) in sorted(by_kind.items()):
        print(f"  {k:<12}{a:>7}{b:>8}{c:>8}")
    print(f"  overall precision={tp / (tp + fp):.3f} recall={tp / (tp + fn):.3f}  "
          f"({(tickets.body.str.contains('Order ')).sum()} tickets carry a random 16-digit order number and a version string as bait; "
          "a few order numbers still look like valid cards, which is why this is a baseline and not a guarantee)")
    ex = tickets.body[tickets.body.str.contains("Card on file")].iloc[0]
    print(f"  example ticket : {ex}")
    print(f"  after redaction: {redact_text(ex)}")

    print("\n== 5. Release gate: scan the 'safe' outputs for anything still sensitive")
    safe_t = apply_policy(tickets, Policy(redact_text=["body"]), tok)
    print(f"  raw tickets residual PII per column : {find_residual_pii(tickets)}")
    print(f"  redacted tickets residual PII       : {find_residual_pii(safe_t) or 'none'}")
    print(f"  raw customers residual PII          : {find_residual_pii(customers)}")
    print(f"  protected customers residual PII    : {find_residual_pii(safe_c) or 'none'}")
    # a deliberately leaky policy is caught:
    leaky = apply_policy(customers, Policy(tokenize=["email"]), tok)
    print(f"  forgot to handle phone/card -> gate reports: {find_residual_pii(leaky)}")

    print("\n== 6. Right to erasure with a vault (random tokens, original kept in a separate store)")
    v = Vault()
    emails = customers.email.head(1000)
    vt = [v.tokenize("email", e) for e in emails]
    dim = pd.DataFrame({"email_token": vt, "plan": customers.plan.head(1000)})
    in_vault = set(emails)
    fact = pd.DataFrame({"email_token": [v.tokenize("email", e) for e in orders.email if e in in_vault]})
    target = orders.email[orders.email.isin(in_vault)].value_counts().index[0]
    t = v.tokenize("email", target)
    print(f"  vault holds {len(v):,} subjects; {target} -> {t}; rows in fact table for this subject: {(fact.email_token == t).sum()}")
    print(f"  authorised lookup before erasure: {v.detokenize(t)}")
    print(f"  forget() removed {v.forget('email', target)} vault row; lookup now: {v.detokenize(t)}; "
          f"downstream rows untouched ({(fact.email_token == t).sum()}) but permanently unlinkable to a person")
    print(f"  the same email tokenized again gets a NEW token (no resurrection): {v.tokenize('email', target) != t}")


if __name__ == "__main__":
    main()

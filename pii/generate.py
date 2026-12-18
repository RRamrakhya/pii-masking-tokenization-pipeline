"""Synthetic customers, orders and support tickets (with PII planted in the ticket text at known positions)."""
from __future__ import annotations

import datetime as dt

import numpy as np
import pandas as pd

FIRST = ["Ana", "Ben", "Chloe", "Dev", "Elena", "Farid", "Grace", "Hiro", "Isla", "Jamal", "Kavya", "Leo", "Maya", "Nikolai", "Olu"]
LAST = ["Lopez", "Smith", "Kim", "Patel", "Novak", "Haddad", "Okafor", "Tanaka", "Silva", "Meyer", "Rossi", "Chen"]


def luhn_number(rng, prefix="4", length=16) -> str:
    body = [int(c) for c in prefix] + [int(x) for x in rng.integers(0, 10, length - len(prefix) - 1)]
    total = 0
    for i, d in enumerate(reversed(body)):
        if i % 2 == 0:
            d *= 2
            d -= 9 if d > 9 else 0
        total += d
    return "".join(map(str, body)) + str((10 - total % 10) % 10)


def make_customers(n: int = 5_000, seed: int = 21) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    first, last = rng.choice(FIRST, n), rng.choice(LAST, n)
    return pd.DataFrame({
        "customer_id": np.arange(1, n + 1),
        "full_name": [f"{f} {l}" for f, l in zip(first, last)],
        "email": [f"{f.lower()}.{l.lower()}{i}@example.com" for i, (f, l) in enumerate(zip(first, last))],
        "phone": [f"+1 ({rng.integers(200, 999)}) {rng.integers(200, 999)}-{rng.integers(1000, 9999)}" for _ in range(n)],
        "date_of_birth": [(dt.date(1935, 1, 1) + dt.timedelta(days=int(d))).isoformat() for d in rng.integers(0, 365 * 70, n)],
        "zip_code": [f"{rng.integers(10000, 99999)}" for _ in range(n)],
        "card_number": [luhn_number(rng) for _ in range(n)],
        "country": rng.choice(["US", "GB", "DE", "IN"], n, p=[.6, .15, .1, .15]),
        "plan": rng.choice(["free", "pro", "team"], n, p=[.6, .3, .1]),
    })


def make_orders(customers: pd.DataFrame, n: int = 20_000, seed: int = 22) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    cust = customers.sample(n, replace=True, random_state=seed).reset_index(drop=True)
    return pd.DataFrame({"order_id": np.arange(1, n + 1), "email": cust.email.values,   # same column name: used to join
                         "amount": np.round(rng.gamma(2, 30, n), 2), "order_ref": [f"{rng.integers(10**15, 10**16 - 1)}" for _ in range(n)]})


def make_tickets(customers: pd.DataFrame, n: int = 2_000, seed: int = 23):
    """Returns (tickets, truth) where truth[i] is the list of (kind, text) PII items planted in ticket i."""
    rng = np.random.default_rng(seed)
    rows, truth = [], []
    for i in range(n):
        c = customers.iloc[int(rng.integers(0, len(customers)))]
        planted: list[tuple[str, str]] = []
        parts = [rng.choice(["Hi, my invoice looks wrong.", "I cannot log in since Monday.", "Please cancel my subscription.",
                             "The app crashes when I upload a file."])]
        if rng.random() < 0.5:
            parts.append(f"You can reach me at {c.email}."); planted.append(("email", c.email))
        if rng.random() < 0.3:
            parts.append(f"My number is {c.phone}."); planted.append(("phone", c.phone))
        if rng.random() < 0.1:
            parts.append(f"Card on file {c.card_number[:4]} {c.card_number[4:8]} {c.card_number[8:12]} {c.card_number[12:]}."); planted.append(("credit_card", f"{c.card_number[:4]} {c.card_number[4:8]} {c.card_number[8:12]} {c.card_number[12:]}"))
        if rng.random() < 0.05:
            ssn = f"{rng.integers(100, 665)}-{rng.integers(10, 99)}-{rng.integers(1000, 9999)}"
            parts.append(f"SSN {ssn} if you need it."); planted.append(("ssn", ssn))
        if rng.random() < 0.08:
            ip = f"{rng.integers(1, 223)}.{rng.integers(0, 255)}.{rng.integers(0, 255)}.{rng.integers(1, 254)}"
            parts.append(f"Seen from {ip}."); planted.append(("ip_address", ip))
        if rng.random() < 0.3:                                   # look-alikes that are NOT PII (the false-positive traps)
            parts.append(f"Order {rng.integers(10**15, 10**16 - 1)} and build 2026.04.1234.5 are affected.")
        rows.append({"ticket_id": i + 1, "customer_id": int(c.customer_id), "body": " ".join(parts)})
        truth.append(planted)
    return pd.DataFrame(rows), truth

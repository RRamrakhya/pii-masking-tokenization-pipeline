"""Apply a per-column privacy policy to a DataFrame, and verify afterwards that nothing sensitive is left."""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Callable

import pandas as pd

from . import mask
from .scan import redact_text, scan_text
from .tokenize import Tokenizer


@dataclass
class Policy:
    tokenize: list[str] = field(default_factory=list)          # keep joinability, hide the value
    drop: list[str] = field(default_factory=list)              # not needed downstream: remove entirely
    mask: dict[str, Callable] = field(default_factory=dict)    # column -> masking function (value -> value)
    redact_text: list[str] = field(default_factory=list)       # free-text columns scanned and redacted
    rename: dict[str, str] = field(default_factory=dict)       # e.g. date_of_birth -> birth_year after generalization

    def validate(self, df: pd.DataFrame) -> None:
        cols = set(self.tokenize) | set(self.drop) | set(self.mask) | set(self.redact_text)
        missing = cols - set(df.columns)
        if missing:
            raise KeyError(f"policy refers to columns that do not exist: {sorted(missing)}")
        clash = [c for c in cols if sum(c in s for s in (self.tokenize, self.drop, self.mask, self.redact_text)) > 1]
        if clash:
            raise ValueError(f"columns configured twice: {sorted(set(clash))}")


def apply_policy(df: pd.DataFrame, policy: Policy, tok: Tokenizer, table: str = "") -> pd.DataFrame:
    """Return a protected copy. Tokens are scoped by field name, so `customers.email` and `tickets.email` differ only if the
    column names differ: use the same column name on purpose where you want a join to work."""
    policy.validate(df)
    out = df.copy()
    for col in policy.tokenize:
        out[col] = [tok.token(col, v) for v in out[col]]
    for col, fn in policy.mask.items():
        out[col] = [fn(v) for v in out[col]]
    for col in policy.redact_text:
        out[col] = [redact_text(v) if isinstance(v, str) else v for v in out[col]]
    out = out.drop(columns=policy.drop).rename(columns=policy.rename)
    return out


def find_residual_pii(df: pd.DataFrame, sample: int | None = None) -> dict[str, int]:
    """Scan every text column and return {column: findings}. A release gate: fail the pipeline if this is not empty."""
    counts: dict[str, int] = {}
    for col in df.select_dtypes(include=["object", "string"]).columns:
        series = df[col].dropna().astype(str)
        if sample:
            series = series.head(sample)
        n = sum(len(scan_text(v)) for v in series)
        if n:
            counts[col] = n
    return counts

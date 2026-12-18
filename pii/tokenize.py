"""Deterministic, keyed tokenization.

token = "tok_" + first 32 hex chars of HMAC-SHA256(key, "<field>|<normalised value>")

* Deterministic  -> the same email always maps to the same token, so joins, group-bys and distinct counts still work.
* Keyed (HMAC)   -> unlike a plain SHA-256, an attacker who guesses candidate values cannot confirm them without the key.
* Field-scoped   -> the same value in two different fields gets two different tokens, so datasets cannot be linked by token.
* One-way        -> there is no way back from a token. Use pii.vault.Vault when re-identification is a business requirement.

KEY MANAGEMENT. The key is the secret: whoever holds it can confirm guesses. In production load it from a secret manager
into the PII_TOKEN_KEY environment variable and never commit it. ``DEMO_KEY`` below exists only so the demos and tests run
offline; it is public, so anything tokenized with it is NOT protected.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import unicodedata

DEMO_KEY = b"DEMO ONLY - public key used by the demo and tests, never use for real data"
ENV_VAR = "PII_TOKEN_KEY"


def normalise(value: str) -> str:
    """NFKC + trim + lower-case so 'Ana@X.com ' and 'ana@x.com' are the same person."""
    return unicodedata.normalize("NFKC", str(value)).strip().lower()


class Tokenizer:
    def __init__(self, key: bytes):
        if not key or len(key) < 16:
            raise ValueError("tokenization key must be at least 16 bytes")
        self._key = key

    @classmethod
    def from_env(cls) -> "Tokenizer":
        key = os.environ.get(ENV_VAR)
        if not key:
            raise RuntimeError(f"{ENV_VAR} is not set. Load the tokenization key from your secret manager; "
                               "refusing to fall back to a default key.")
        return cls(key.encode())

    @classmethod
    def demo(cls) -> "Tokenizer":
        return cls(DEMO_KEY)

    def token(self, field: str, value) -> str | None:
        if value is None or (isinstance(value, float) and value != value) or str(value).strip() == "":
            return None                                        # missing stays missing: never tokenize "None"
        msg = f"{field}|{normalise(value)}".encode()
        return "tok_" + hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:32]

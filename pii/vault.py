"""A token vault: reversible pseudonymisation with a built-in right-to-erasure.

Unlike the HMAC tokenizer, tokens here are RANDOM (no key can regenerate them) and the original lives only in the vault
table. That gives two properties the HMAC approach cannot:
  * authorised re-identification (``detokenize``), e.g. support needs to contact the customer;
  * erasure: ``forget`` deletes the vault row, after which every copy of the token in every downstream table is permanently
    unlinkable to a person ("crypto-shredding" without having to rewrite the downstream tables).
In production the vault is a separate, tightly access-controlled datastore, not a table next to the analytics data.
"""
from __future__ import annotations

import secrets
import sqlite3
from typing import Optional

from .tokenize import normalise


class Vault:
    def __init__(self, path: str = ":memory:"):
        self.con = sqlite3.connect(path)
        self.con.execute("""CREATE TABLE IF NOT EXISTS vault (
            field TEXT NOT NULL, norm_value TEXT NOT NULL, token TEXT NOT NULL UNIQUE, original TEXT NOT NULL,
            PRIMARY KEY (field, norm_value))""")

    def tokenize(self, field: str, value) -> Optional[str]:
        if value is None or str(value).strip() == "":
            return None
        norm = normalise(value)
        row = self.con.execute("SELECT token FROM vault WHERE field=? AND norm_value=?", (field, norm)).fetchone()
        if row:
            return row[0]
        token = "vt_" + secrets.token_hex(16)
        self.con.execute("INSERT INTO vault VALUES (?,?,?,?)", (field, norm, token, str(value)))
        self.con.commit()
        return token

    def detokenize(self, token: str) -> Optional[str]:
        row = self.con.execute("SELECT original FROM vault WHERE token=?", (token,)).fetchone()
        return row[0] if row else None

    def forget(self, field: str, value) -> int:
        """Erase one data subject's value. Returns the number of vault rows removed (0 or 1)."""
        cur = self.con.execute("DELETE FROM vault WHERE field=? AND norm_value=?", (field, normalise(value)))
        self.con.commit()
        return cur.rowcount

    def __len__(self) -> int:
        return self.con.execute("SELECT COUNT(*) FROM vault").fetchall()[0][0]

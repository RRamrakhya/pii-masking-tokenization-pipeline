"""Find personal data inside free text (support tickets, chat logs, notes), where no column tells you what is in it.

Detectors are regular expressions plus validation, because regex alone floods you with false positives:
* credit cards are only reported if they pass the Luhn checksum AND start with a real card-network prefix;
* US SSNs exclude the impossible area codes 000, 666 and 9xx and group/serial 00 / 0000.
This is a baseline scanner. It will miss names and addresses (that needs NER) and exotic formats: see README limitations.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int
    text: str


EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN = re.compile(r"(?<![\w-])(?!000|666|9\d\d)\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}(?![\w-])")
CARD = re.compile(r"(?<![\w-])(?:\d[ -]?){12,18}\d(?![\w-])")
PHONE = re.compile(r"(?<![\w-])(?:\+?\d{1,2}[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}(?![\w-])")
IPV4 = re.compile(r"(?<![\w-])(?<!\d\.)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w-])(?!\.\d)")


# Issuer ranges (major card networks). Luhn alone passes ~1 in 10 random digit strings; requiring a real issuer prefix
# removes most of those false positives (order numbers, tracking ids).
_ISSUER = re.compile(r"^(4|5[1-5]|2(2[2-9]|[3-6]\d|7[01]|720)|3[47]|6011|65|64[4-9])")


def luhn_ok(number: str) -> bool:
    digits = [int(c) for c in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19 or not _ISSUER.match("".join(map(str, digits))):
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            d -= 9 if d > 9 else 0
        total += d
    return total % 10 == 0


def scan_text(text: str) -> list[Finding]:
    """Return non-overlapping findings sorted by position. Earlier detectors win on overlap (email > ssn > card > phone > ip)."""
    found: list[Finding] = []
    taken: list[tuple[int, int]] = []

    def add(kind: str, m: re.Match) -> None:
        if any(m.start() < e and s < m.end() for s, e in taken):
            return
        taken.append((m.start(), m.end()))
        found.append(Finding(kind, m.start(), m.end(), m.group()))

    for m in EMAIL.finditer(text):
        add("email", m)
    for m in SSN.finditer(text):
        add("ssn", m)
    for m in CARD.finditer(text):
        if luhn_ok(m.group()):
            add("credit_card", m)
    for m in PHONE.finditer(text):
        add("phone", m)
    for m in IPV4.finditer(text):
        add("ip_address", m)
    return sorted(found, key=lambda f: f.start)


def redact_text(text: str) -> str:
    """Replace every finding with [KIND]. Works right-to-left so offsets stay valid."""
    out = text
    for f in sorted(scan_text(text), key=lambda f: f.start, reverse=True):
        out = out[:f.start] + f"[{f.kind.upper()}]" + out[f.end:]
    return out

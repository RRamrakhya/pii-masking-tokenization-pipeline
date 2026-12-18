"""Masking and generalization: reduce how identifying a value is while keeping it useful."""
from __future__ import annotations

import datetime as dt
import re
from typing import Optional


def mask_email(email: Optional[str]) -> Optional[str]:
    """ana.lopez@example.com -> a***@example.com  (domain kept for analytics, local part hidden)."""
    if not email or "@" not in email:
        return None
    local, domain = email.strip().rsplit("@", 1)
    return f"{local[:1]}***@{domain.lower()}"


def mask_phone(phone: Optional[str]) -> Optional[str]:
    """Keep only the last 4 digits: '+1 (415) 555-0132' -> '***-***-0132'."""
    digits = re.sub(r"\D", "", phone or "")
    return f"***-***-{digits[-4:]}" if len(digits) >= 7 else None


def mask_card(pan: Optional[str]) -> Optional[str]:
    """Keep the last 4 digits only (PCI DSS allows at most first 6 + last 4 to be displayed; we keep less)."""
    digits = re.sub(r"\D", "", pan or "")
    return f"****-****-****-{digits[-4:]}" if len(digits) >= 12 else None


def generalize_dob(dob: Optional[str]) -> Optional[str]:
    """Full birth date -> birth year only ('1987-03-14' -> '1987')."""
    return str(dob)[:4] if dob and re.match(r"^\d{4}-\d{2}-\d{2}", str(dob)) else None


def generalize_age(dob: Optional[str], today: dt.date) -> Optional[str]:
    """Birth date -> 10-year age band ('30-39'); ages 90+ are merged into '90+' so very old people stay anonymous."""
    if not dob:
        return None
    b = dt.date.fromisoformat(str(dob)[:10])
    age = today.year - b.year - ((today.month, today.day) < (b.month, b.day))
    if age < 0:
        return None
    if age >= 90:
        return "90+"
    return f"{age // 10 * 10}-{age // 10 * 10 + 9}"


def generalize_zip(zip_code: Optional[str]) -> Optional[str]:
    """US ZIP -> first 3 digits plus 'XX' ('94107' -> '941XX'): HIPAA Safe Harbor-style coarsening."""
    z = re.sub(r"\D", "", zip_code or "")
    return f"{z[:3]}XX" if len(z) >= 3 else None

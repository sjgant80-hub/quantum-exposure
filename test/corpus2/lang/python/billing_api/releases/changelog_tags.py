"""Group release-note lines for the public changelog page.

Product writes release notes as free text. This module sorts each line into a
section (Security, Payments, API, Fixes) by keyword so the page can render
headed lists. It only reads text: nothing here hashes, signs or encrypts.

Keyword lists are lower-case and matched on word boundaries; extend them when
the writers start using a new term (the 1.38 notes said "Ed25519" and landed
under Fixes until someone added it).
"""
from __future__ import annotations

import re
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Iterable

SECTION_KEYWORDS: "OrderedDict[str, tuple[str, ...]]" = OrderedDict(
    security=(
        "cve", "vulnerability", "tls", "certificate", "rsa", "ecdsa", "ed25519",
        "sha1", "sha-1", "sha256", "md5", "aes", "aes-256-gcm", "bcrypt", "argon2",
        "hmac", "jwt", "rs256", "2fa", "csrf",
    ),
    payments=("stripe", "paystack", "refund", "payout", "card", "3ds", "invoice"),
    api=("endpoint", "webhook", "rate limit", "pagination", "sdk", "deprecat"),
)
DEFAULT_SECTION = "fixes"
SECTION_TITLES = {
    "security": "Security",
    "payments": "Payments",
    "api": "API",
    "fixes": "Fixes and polish",
}

_PATTERNS = {
    section: re.compile(
        r"\b(?:" + "|".join(re.escape(word) for word in words) + r")",
        re.IGNORECASE,
    )
    for section, words in SECTION_KEYWORDS.items()
}


@dataclass
class ReleaseNotes:
    version: str
    sections: dict[str, list[str]] = field(default_factory=dict)

    def add(self, section: str, line: str) -> None:
        self.sections.setdefault(section, []).append(line)

    def digest(self, per_section: int = 2) -> str:
        """Short summary for the weekly product digest email."""
        parts = [f"Release {self.version}:"]
        for key, title in SECTION_TITLES.items():
            lines = self.sections.get(key, [])
            if not lines:
                continue
            shown = "; ".join(lines[:per_section])
            more = f" (+{len(lines) - per_section} more)" if len(lines) > per_section else ""
            parts.append(f"{title}: {shown}{more}.")
        return " ".join(parts)


def classify_line(line: str) -> str:
    for section, pattern in _PATTERNS.items():
        if pattern.search(line):
            return section
    return DEFAULT_SECTION


def group(version: str, lines: Iterable[str]) -> ReleaseNotes:
    notes = ReleaseNotes(version=version)
    for raw in lines:
        line = raw.strip(" -*\t")
        if line:
            notes.add(classify_line(line), line)
    return notes


if __name__ == "__main__":
    sample = [
        "- Rotated the webhook signing secret; HMAC-SHA256 signatures are unchanged.",
        "- Dropped SHA-1 certificate support on the partner gateway.",
        "- Refunds now show the original card brand.",
        "- Fixed pagination on /v1/invoices when filtering by status.",
    ]
    print(group("1.42.0", sample).digest())

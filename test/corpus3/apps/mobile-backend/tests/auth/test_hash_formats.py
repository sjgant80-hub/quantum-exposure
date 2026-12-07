"""Tests for app.auth.formats.detect_scheme.

detect_scheme only reads the prefix and shape of a stored hash string; it never hashes
anything. The admin "account health" page uses it to count how many users are still
on a legacy scheme.
"""
import pytest

from app.auth.formats import LEGACY_SCHEMES, detect_scheme

# Shapes only. None of these came from a real password.
ARGON2_SAMPLE = "$argon2id$v=19$m=65536,t=3,p=2$RkFLRVNBTFRGQUtF$RkFLRUhBU0hGQUtFSEFTSEZBS0VIQVNIRkFLRQ"
BCRYPT_SAMPLE = "$2b$12$" + "FAKEFAKEFAKEFAKEFAKEFAKEnotarealhashnotarealhashnotar"
LEGACY_SHA1_SAMPLE = "sha1$c2FsdA$" + "f" * 40
MD5_HEX_SAMPLE = "0" * 32


@pytest.mark.parametrize(
    ("stored", "expected"),
    [
        (ARGON2_SAMPLE, "argon2id"),
        (BCRYPT_SAMPLE, "bcrypt"),
        (LEGACY_SHA1_SAMPLE, "sha1-legacy"),
        (MD5_HEX_SAMPLE, "unsalted-md5"),
    ],
)
def test_detect_scheme_recognises_known_prefixes(stored, expected):
    assert detect_scheme(stored) == expected


def test_sha1_and_md5_are_reported_as_legacy():
    assert {"sha1-legacy", "unsalted-md5"} <= LEGACY_SCHEMES
    assert "argon2id" not in LEGACY_SCHEMES
    assert "bcrypt" not in LEGACY_SCHEMES


def test_unknown_prefix_is_not_guessed():
    assert detect_scheme("pbkdf2_sha256$600000$abc$def") == "unknown"
    assert detect_scheme("") == "unknown"


def test_leading_whitespace_does_not_match_bcrypt():
    assert detect_scheme(" $2b$12$" + "x" * 53) == "unknown"


def test_md5_shape_needs_exactly_32_hex_chars():
    assert detect_scheme("0" * 31) == "unknown"
    assert detect_scheme("g" * 32) == "unknown"

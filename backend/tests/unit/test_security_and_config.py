"""Tests security helpers and settings validation.

Covered:
  - Passwords: hash and verify work, and passwords longer than 72 bytes are not silently
    truncated (two long passwords that differ only at the end do not match each other).
  - JWT sessions: a token round-trips; an expired, tampered, wrongly signed or "none"
    algorithm token is rejected.
  - Settings: a placeholder or too-short AUTH secret key and invalid storage or dynamic values
    are rejected at startup.
  - Filenames: untrusted upload names are cleaned (path parts and null bytes removed, length
    capped, a default used when empty).
  - Hashing: MD5, SHA-1 and SHA-256 are checked against known vectors for "abc".
Pure unit tests: no database, network or external tools.
"""

import time

import jwt
import pytest
from pydantic import ValidationError

from app.core.config import AuthSettings, DynamicSettings, StorageSettings
from app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.utils.filenames import safe_display_name
from app.utils.hashing import MultiHasher

AUTH = AuthSettings(secret_key="x" * 40)


def test_password_roundtrip_and_long_passwords_not_truncated():
    long_a = "a" * 100 + "X"
    long_b = "a" * 100 + "Y"  # identical for the first 72 bytes
    h = hash_password(long_a)
    assert verify_password(long_a, h)
    assert not verify_password(long_b, h)
    assert not verify_password("wrong", h)


def test_token_roundtrip_expiry_and_tamper():
    token = create_access_token("u1", AUTH)
    assert decode_access_token(token, AUTH) == "u1"
    assert decode_access_token(token + "x", AUTH) is None
    expired = jwt.encode({"sub": "u1", "exp": int(time.time()) - 5}, AUTH.secret_key, algorithm="HS256")
    assert decode_access_token(expired, AUTH) is None
    other = AuthSettings(secret_key="y" * 40)
    assert decode_access_token(token, other) is None


def test_none_alg_token_rejected():
    forged = jwt.encode({"sub": "u1", "exp": int(time.time()) + 60}, key="", algorithm="none")
    assert decode_access_token(forged, AUTH) is None


def test_placeholder_and_short_secrets_rejected():
    with pytest.raises(ValidationError):
        AuthSettings(secret_key="CHANGE_ME_generate_a_long_random_secret")
    with pytest.raises(ValidationError):
        AuthSettings(secret_key="short")


def test_config_validation():
    with pytest.raises(ValidationError):
        StorageSettings(allowed_file_types="pe,exe")
    with pytest.raises(ValidationError):
        DynamicSettings(observation_seconds_default=10)


def test_filename_sanitizing():
    assert safe_display_name("..\\..\\evil\x00.exe") == "evil.exe"
    assert safe_display_name("/etc/passwd") == "passwd"
    assert safe_display_name(None) == "sample.bin"
    assert len(safe_display_name("a" * 999)) == 255


def test_multihasher_known_vector():
    h = MultiHasher()
    h.update(b"abc")
    d = h.hexdigests()
    assert d["md5"] == "900150983cd24fb0d6963f7d28e17f72"
    assert d["sha1"] == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert d["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

"""Public smoke tests for Subresource Integrity verification."""

from __future__ import annotations

import base64
import hashlib

from sri import batch_verify, choose_strongest, parse_integrity, verify


def _digest(data: bytes, algorithm: str = "sha256", pad: bool = True) -> str:
    raw = base64.b64encode(hashlib.new(algorithm, data).digest()).decode("ascii")
    return raw if pad else raw.rstrip("=")


def test_integrity_tokens_are_normalised() -> None:
    assert parse_integrity("SHA384-AbC123==") == [("sha384", "AbC123")]
    assert parse_integrity("sha256-AbC123") == [("sha256", "AbC123")]


def test_unpadded_digest_still_matches() -> None:
    stored = _digest(b"hello world")
    assert stored.rstrip("=") != stored
    assert verify("hello world", "sha256-" + stored.rstrip("="), {}) is True


def test_empty_body_is_never_accepted() -> None:
    assert verify("", "sha256-" + _digest(b""), {}) is False
    assert verify("abc", "sha256-" + _digest(b"other"), {}) is False


def test_strongest_algorithm_is_selected() -> None:
    assert choose_strongest(["sha256", "sha512", "md5"]) == "sha512"
    assert choose_strongest(["sha1", "sha256"]) == "sha256"
    assert choose_strongest([]) is None
    assert choose_strongest(["unknown"]) is None


def test_batch_verification_does_not_reuse_conclusions() -> None:
    integrity = "sha256-" + _digest(b"alpha")
    items = [
        ("alpha", integrity, {}),
        ("beta", integrity, {}),
    ]
    assert batch_verify(items) == {0: True, 1: False}
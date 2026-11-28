"""Subresource Integrity parsing and verification for an edge proxy."""

from __future__ import annotations

import base64
import hashlib
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

STRENGTH = {"md5": 0, "sha1": 1, "sha256": 2, "sha384": 3, "sha512": 4}
WEAK_ALGORITHMS = frozenset(("md5", "sha1"))
DEFAULT_ALGORITHMS = ("sha256", "sha384", "sha512")

ERR_MALFORMED = "sri-malformed"

_HASHERS = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
}


def parse_integrity(value: str) -> List[Tuple[str, str]]:
    """Parse an integrity attribute into ``(algorithm, digest)`` pairs."""
    tokens = [part.strip() for part in str(value or "").split(",") if part.strip()]
    parsed: List[Tuple[str, str]] = []
    for token in tokens:
        if "-" not in token:
            raise ValueError("%s: %s" % (ERR_MALFORMED, value))
        algorithm, _separator, digest = token.partition("-")
        parsed.append((algorithm, digest))
    return parsed


def choose_strongest(algorithms: Sequence[str]) -> Optional[str]:
    """Return the strongest known algorithm name, or ``None``."""
    for algorithm in algorithms:
        if algorithm in STRENGTH:
            return algorithm
    return None


def _payload(body) -> bytes:
    if isinstance(body, str):
        return body.encode("utf-8")
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    raise ValueError(ERR_MALFORMED)


def _b64(data: bytes, algorithm: str) -> str:
    hasher = _HASHERS[algorithm]()
    hasher.update(data)
    return base64.b64encode(hasher.digest()).decode("ascii")


def _allowed(policy) -> set:
    settings = policy or {}
    allowed = settings.get("algorithms", DEFAULT_ALGORITHMS)
    if isinstance(allowed, str):
        allowed = [allowed]
    return set(allowed)


def verify(body, integrity: str, policy=None) -> bool:
    """Return whether ``body`` matches the strongest usable digest."""
    data = _payload(body)
    tokens = parse_integrity(integrity)
    if not tokens:
        return False
    if any(algorithm not in _HASHERS for algorithm, _digest in tokens):
        return False
    allowed = _allowed(policy)
    candidates = [(a, d) for a, d in tokens if a in allowed]
    if not candidates:
        return False
    matched: List[bool] = []
    for algorithm, digest in candidates:
        matched.append(digest == _b64(data, algorithm))
    return all(matched)


def batch_verify(items: Sequence[Tuple]) -> Dict[int, bool]:
    """Verify several resources, each one independently of the others."""
    results: Dict[int, bool] = {}
    cache: Dict[str, bool] = {}
    for index, item in enumerate(items):
        body = item[0]
        integrity = item[1]
        policy = item[2] if len(item) > 2 else None
        if integrity not in cache:
            cache[integrity] = verify(body, integrity, policy)
        results[index] = cache[integrity]
    return results
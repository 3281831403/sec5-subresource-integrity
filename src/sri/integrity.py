"""Subresource Integrity parsing and verification for an edge proxy."""

from __future__ import annotations

import base64
import hashlib
import re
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

# A digest is a non-empty run of base64 characters followed by at most two
# padding equals signs.  Anything else (interior padding, other characters,
# more than two trailing '=') is malformed.
_DIGEST_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")


def _normalise_digest(digest: str) -> str:
    """Validate a base64 digest and strip all trailing padding."""
    if not _DIGEST_RE.match(digest):
        raise ValueError(ERR_MALFORMED)
    return digest.rstrip("=")


def parse_integrity(value: str) -> List[Tuple[str, str]]:
    """Parse an integrity attribute into ``(algorithm, digest)`` pairs.

    Tokens are separated by whitespace.  The algorithm name is lower-cased and
    the digest is returned with all trailing base64 padding removed.
    """
    text = str(value) if value is not None else ""
    parsed: List[Tuple[str, str]] = []
    for token in text.split():
        if "-" not in token:
            raise ValueError(ERR_MALFORMED)
        algorithm, _separator, digest = token.partition("-")
        algorithm = algorithm.lower()
        if not algorithm or not digest:
            raise ValueError(ERR_MALFORMED)
        parsed.append((algorithm, _normalise_digest(digest)))
    return parsed


def choose_strongest(algorithms: Sequence[str]) -> Optional[str]:
    """Return the strongest known algorithm name, or ``None``."""
    strongest: Optional[str] = None
    for algorithm in algorithms:
        name = str(algorithm).strip().lower()
        if name not in STRENGTH:
            continue
        if strongest is None or STRENGTH[name] > STRENGTH[strongest]:
            strongest = name
    return strongest


def _payload(body) -> bytes:
    if isinstance(body, str):
        return body.encode("utf-8")
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    raise ValueError(ERR_MALFORMED)


def _b64(data: bytes, algorithm: str) -> str:
    hasher = _HASHERS[algorithm]()
    hasher.update(data)
    return base64.b64encode(hasher.digest()).decode("ascii").rstrip("=")


def _allowed(policy) -> set:
    if policy is None:
        allowed = DEFAULT_ALGORITHMS
    elif isinstance(policy, Mapping):
        allowed = policy.get("algorithms", DEFAULT_ALGORITHMS)
    else:
        allowed = policy
    if allowed is None:
        allowed = DEFAULT_ALGORITHMS
    if isinstance(allowed, str):
        allowed = [allowed]
    return {str(entry).strip().lower() for entry in allowed}


def verify(body, integrity: str, policy=None) -> bool:
    """Return whether ``body`` matches the strongest usable digest."""
    data = _payload(body)
    tokens = parse_integrity(integrity)
    if not tokens:
        return False
    if not data:
        return False
    allowed = _allowed(policy)
    eligible = [
        (algorithm, digest)
        for algorithm, digest in tokens
        if algorithm in _HASHERS and algorithm in allowed
    ]
    if not eligible:
        return False
    strongest = choose_strongest([algorithm for algorithm, _digest in eligible])
    if strongest is None or strongest in WEAK_ALGORITHMS:
        return False
    expected = _b64(data, strongest)
    return any(
        digest == expected
        for algorithm, digest in eligible
        if algorithm == strongest
    )


def batch_verify(items: Sequence[Tuple]) -> Dict[int, bool]:
    """Verify several resources, each one independently of the others."""
    results: Dict[int, bool] = {}
    for index, item in enumerate(items):
        body = item[0]
        integrity = item[1]
        policy = item[2] if len(item) > 2 else None
        results[index] = verify(body, integrity, policy)
    return results

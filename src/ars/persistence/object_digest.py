"""Small SHA-256 primitives for content-addressed persistence tests."""

import hashlib
import hmac


class ObjectDigestMismatch(ValueError):
    """Raised when object bytes do not match their expected SHA-256 digest."""

    def __init__(self, expected: str, actual: str) -> None:
        self.expected = expected
        self.actual = actual
        super().__init__(f"object SHA-256 mismatch: expected={expected}, actual={actual}")


def sha256_hex(content: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of content."""
    return hashlib.sha256(content).hexdigest()


def content_key(digest: str) -> str:
    """Return the F04 test-baseline key for a content digest."""
    return f"f04/sha256/{digest}"


def verify_sha256(content: bytes, *, expected: str) -> None:
    """Verify content against an expected hexadecimal SHA-256 digest."""
    actual = sha256_hex(content)
    if not hmac.compare_digest(expected, actual):
        raise ObjectDigestMismatch(expected, actual)

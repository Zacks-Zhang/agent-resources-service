"""Real S3 digest behavior and unit coverage for the SHA-256 primitives."""

from http import HTTPStatus
from xml.etree import ElementTree

import httpx
import pytest
from s3 import S3Client

from ars.persistence import ObjectDigestMismatch, content_key, sha256_hex, verify_sha256

_ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_digest_primitives_use_sha256_and_content_addressing() -> None:
    assert sha256_hex(b"abc") == _ABC_SHA256
    assert content_key(_ABC_SHA256) == f"f04/sha256/{_ABC_SHA256}"


def test_verify_sha256_accepts_matching_content() -> None:
    assert verify_sha256(b"abc", expected=_ABC_SHA256) is None


def test_verify_sha256_reports_expected_and_actual_on_mismatch() -> None:
    expected = "0" * 64

    with pytest.raises(ObjectDigestMismatch) as caught:
        verify_sha256(b"abc", expected=expected)

    assert caught.value.expected == expected
    assert caught.value.actual == _ABC_SHA256
    assert str(caught.value) == (
        f"object SHA-256 mismatch: expected={expected}, actual={_ABC_SHA256}"
    )


def test_object_digest_round_trip(
    s3_endpoint: str, s3_access_key: str, s3_secret_key: str, s3_bucket: str
) -> None:
    client = S3Client(s3_endpoint, s3_bucket, s3_access_key, s3_secret_key)
    _ensure_bucket(client)

    body = b"F04 object bytes\x00\xff"
    digest = sha256_hex(body)
    key = content_key(digest)
    uploaded = client.put_object(key, body)
    assert uploaded.status_code == HTTPStatus.OK, uploaded.text

    downloaded = client.get_object(key)
    assert downloaded.status_code == HTTPStatus.OK, downloaded.text
    assert downloaded.content == body
    assert sha256_hex(downloaded.content) == digest
    verify_sha256(downloaded.content, expected=digest)


def test_s3_rejects_mismatched_payload_digest(
    s3_endpoint: str, s3_access_key: str, s3_secret_key: str, s3_bucket: str
) -> None:
    client = S3Client(s3_endpoint, s3_bucket, s3_access_key, s3_secret_key)
    _ensure_bucket(client)
    body = b"F04 bytes that must not be stored under a false digest"
    bad_digest = sha256_hex(b"different bytes")
    key = content_key(sha256_hex(body))

    rejected = client.put_object(key, body, payload_sha256=bad_digest)

    assert rejected.status_code == HTTPStatus.BAD_REQUEST, rejected.text
    assert _error_code(rejected) == "XAmzContentSHA256Mismatch"
    missing = client.get_object(key)
    assert missing.status_code == HTTPStatus.NOT_FOUND, missing.text
    assert _error_code(missing) == "NoSuchKey"


def test_s3_client_ignores_local_proxy_environment(
    s3_endpoint: str,
    s3_access_key: str,
    s3_secret_key: str,
    s3_bucket: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = S3Client(s3_endpoint, s3_bucket, s3_access_key, s3_secret_key)
    _ensure_bucket(client)
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)
    body = b"F04 object bytes must bypass the ambient proxy"
    key = content_key(sha256_hex(body))

    try:
        uploaded = client.put_object(key, body)
        put_error = None
    except httpx.HTTPError as exc:
        uploaded = None
        put_error = exc
    try:
        downloaded = client.get_object(key)
        get_error = None
    except httpx.HTTPError as exc:
        downloaded = None
        get_error = exc

    assert put_error is None, f"PUT proxy failure: {put_error}; GET proxy failure: {get_error}"
    assert get_error is None, f"PUT response: {uploaded}; GET proxy failure: {get_error}"
    assert uploaded is not None and uploaded.status_code == HTTPStatus.OK, uploaded
    assert downloaded is not None and downloaded.status_code == HTTPStatus.OK, downloaded
    assert downloaded.content == body


def _error_code(response: httpx.Response) -> str | None:
    return ElementTree.fromstring(response.content).findtext("Code")


def _ensure_bucket(client: S3Client) -> None:
    created = client.create_bucket()
    if created.status_code == HTTPStatus.CONFLICT:
        assert _error_code(created) == "BucketAlreadyOwnedByYou", created.text
        return
    assert created.status_code == HTTPStatus.OK, created.text

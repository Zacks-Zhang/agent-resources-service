"""Minimal SigV4 client for the real MinIO integration tests, not a runtime SDK."""

import hashlib
import hmac
from datetime import UTC, datetime
from urllib.parse import quote

import httpx

_ALGORITHM = "AWS4-HMAC-SHA256"
_REGION = "us-east-1"
_SERVICE = "s3"
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def _hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def _signing_key(secret_key: str, date: str) -> bytes:
    date_key = _hmac_sha256(f"AWS4{secret_key}".encode(), date)
    region_key = _hmac_sha256(date_key, _REGION)
    service_key = _hmac_sha256(region_key, _SERVICE)
    return _hmac_sha256(service_key, "aws4_request")


class S3Client:
    """Sign fixed-shape, path-style requests for one bucket and simple object keys."""

    def __init__(self, endpoint: str, bucket: str, access_key: str, secret_key: str) -> None:
        self._endpoint = endpoint.rstrip("/")
        self._bucket = bucket
        self._access_key = access_key
        self._secret_key = secret_key

    def create_bucket(self) -> httpx.Response:
        """Create the configured bucket."""
        return self._request("PUT", f"/{self._bucket}", b"", _EMPTY_SHA256)

    def put_object(
        self, key: str, body: bytes, *, payload_sha256: str | None = None
    ) -> httpx.Response:
        """Put bytes, optionally declaring a different payload digest for negative tests."""
        if payload_sha256 is None:
            payload_sha256 = hashlib.sha256(body).hexdigest()
        return self._request("PUT", self._object_path(key), body, payload_sha256)

    def get_object(self, key: str) -> httpx.Response:
        """Get an object without treating its ETag as a content SHA-256."""
        return self._request("GET", self._object_path(key), b"", _EMPTY_SHA256)

    def _object_path(self, key: str) -> str:
        return f"/{self._bucket}/{key}"

    def _request(self, method: str, path: str, body: bytes, payload_sha256: str) -> httpx.Response:
        canonical_uri = quote(path, safe="/-_.~")
        url = httpx.URL(f"{self._endpoint}{canonical_uri}")
        now = datetime.now(UTC)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date = now.strftime("%Y%m%d")
        headers = {
            "host": url.netloc.decode("ascii"),
            "x-amz-content-sha256": payload_sha256,
            "x-amz-date": amz_date,
        }
        signed_headers = ";".join(sorted(headers))
        canonical_headers = "".join(f"{name}:{headers[name].strip()}\n" for name in sorted(headers))
        canonical_request = "\n".join(
            (method, canonical_uri, "", canonical_headers, signed_headers, payload_sha256)
        )
        credential_scope = f"{date}/{_REGION}/{_SERVICE}/aws4_request"
        string_to_sign = "\n".join(
            (
                _ALGORITHM,
                amz_date,
                credential_scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            )
        )
        signature = hmac.new(
            _signing_key(self._secret_key, date),
            string_to_sign.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        headers["Authorization"] = (
            f"{_ALGORITHM} Credential={self._access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        with httpx.Client(trust_env=False) as client:
            return client.request(method, url, content=body, headers=headers, timeout=10.0)

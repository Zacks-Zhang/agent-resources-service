"""SigV4 path-style S3 对象存储：预签名 PUT 与有界的 put/get/delete。

预签名 URL 只绑定 host、单一 object key、PUT 方法与有效期；运行时请求用 httpx
签名发送。任何网络错误或非 2xx 都映射为 ObjectUnavailable，消息只含状态码或异常
类型名，不含上游地址与响应正文。
"""

from __future__ import annotations

import hashlib
import hmac
import re
from datetime import UTC, datetime
from http import HTTPStatus
from urllib.parse import quote

import httpx

from ars.domains.knowledge.domain.errors import ObjectTooLarge, ObjectUnavailable
from ars.domains.knowledge.domain.ports import StoredObject

_ALGORITHM = "AWS4-HMAC-SHA256"
_SERVICE = "s3"
_TERMINATION = "aws4_request"
_UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"
_MAX_PRESIGN_SECONDS = 7 * 24 * 60 * 60
_TIMEOUT = httpx.Timeout(10.0)
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]*")
_UNRESERVED = "-_.~"


class S3ObjectStore:
    def __init__(
        self,
        endpoint: str,
        bucket: str,
        access_key: str,
        secret_key: str,
        region: str = "us-east-1",
    ) -> None:
        self._endpoint = endpoint.rstrip("/")
        self._bucket = bucket
        self._access_key = access_key
        self._secret_key = secret_key
        self._region = region
        self._host = httpx.URL(self._endpoint).netloc.decode("ascii")
        if not self._endpoint.startswith(("http://", "https://")) or not self._host:
            raise ValueError("endpoint must be an absolute http(s) URL with a host")
        if not bucket or not access_key or not secret_key or not region:
            raise ValueError("bucket, access_key, secret_key and region must be non-empty")

    def presign_put(self, *, key: str, content_type: str, expires_in: int) -> str:
        """生成 SigV4 预签名 PUT（SignedHeaders=host）；mime 在完成上传时由服务端校验。"""

        if not content_type:
            raise ValueError("content_type must be a non-empty media type")
        if isinstance(expires_in, bool) or not 1 <= expires_in <= _MAX_PRESIGN_SECONDS:
            raise ValueError("expires_in must be between 1 and 604800 seconds")
        path = self._path(key)
        now = datetime.now(UTC)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date = now.strftime("%Y%m%d")
        scope = f"{date}/{self._region}/{_SERVICE}/{_TERMINATION}"
        query = {
            "X-Amz-Algorithm": _ALGORITHM,
            "X-Amz-Credential": f"{self._access_key}/{scope}",
            "X-Amz-Date": amz_date,
            "X-Amz-Expires": str(expires_in),
            "X-Amz-SignedHeaders": "host",
        }
        canonical_query = _canonical_query(query)
        canonical_request = "\n".join(
            ("PUT", path, canonical_query, f"host:{self._host}\n", "host", _UNSIGNED_PAYLOAD)
        )
        signature = self._signature(canonical_request, amz_date=amz_date, date=date, scope=scope)
        return f"{self._endpoint}{path}?{canonical_query}&X-Amz-Signature={signature}"

    async def put(self, *, key: str, content: bytes, content_type: str) -> None:
        if not content_type:
            raise ValueError("content_type must be a non-empty media type")
        url, headers = self._authorize("PUT", key, content, content_type)
        _ensure_success(await self._send("PUT", url, headers, content))

    async def get(self, *, key: str, max_bytes: int) -> StoredObject:
        """流式读取并强制 max_bytes 上限；超限抛 ObjectTooLarge，存储错误抛 ObjectUnavailable。"""

        if isinstance(max_bytes, bool) or max_bytes < 1:
            raise ValueError("max_bytes must be a positive integer")
        url, headers = self._authorize("GET", key, b"", None)
        try:
            async with (
                httpx.AsyncClient(trust_env=False, timeout=_TIMEOUT) as client,
                client.stream("GET", url, headers=headers) as response,
            ):
                _ensure_success(response)
                data = bytearray()
                async for chunk in response.aiter_bytes():
                    data.extend(chunk)
                    if len(data) > max_bytes:
                        raise ObjectTooLarge("object exceeds the bounded read")
                return StoredObject(
                    data=bytes(data), content_type=response.headers.get("content-type", "")
                )
        except httpx.HTTPError as error:
            raise ObjectUnavailable(_failure(error)) from None

    async def delete(self, *, key: str) -> str:
        url, headers = self._authorize("DELETE", key, b"", None)
        response = await self._send("DELETE", url, headers, b"")
        if response.status_code == HTTPStatus.NOT_FOUND:
            return "not_found"
        _ensure_success(response)
        return "deleted"

    async def _send(
        self, method: str, url: httpx.URL, headers: dict[str, str], content: bytes
    ) -> httpx.Response:
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=_TIMEOUT) as client:
                return await client.request(method, url, headers=headers, content=content)
        except httpx.HTTPError as error:
            raise ObjectUnavailable(_failure(error)) from None

    def _authorize(
        self, method: str, key: str, body: bytes, content_type: str | None
    ) -> tuple[httpx.URL, dict[str, str]]:
        """返回签名后的 URL 与请求头（含 Authorization）。"""

        path = self._path(key)
        now = datetime.now(UTC)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date = now.strftime("%Y%m%d")
        scope = f"{date}/{self._region}/{_SERVICE}/{_TERMINATION}"
        payload_hash = hashlib.sha256(body).hexdigest()
        headers: dict[str, str] = {"x-amz-content-sha256": payload_hash, "x-amz-date": amz_date}
        if content_type is not None:
            headers["content-type"] = content_type
        signed = dict(headers) | {"host": self._host}
        signed_headers = ";".join(sorted(signed))
        canonical_headers = "".join(f"{name}:{signed[name]}\n" for name in sorted(signed))
        canonical_request = "\n".join(
            (method, path, "", canonical_headers, signed_headers, payload_hash)
        )
        signature = self._signature(canonical_request, amz_date=amz_date, date=date, scope=scope)
        headers["Authorization"] = (
            f"{_ALGORITHM} Credential={self._access_key}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        return httpx.URL(f"{self._endpoint}{path}"), headers

    def _path(self, key: str) -> str:
        segments = key.split("/")
        if _KEY.fullmatch(key) is None or any(segment in ("", ".", "..") for segment in segments):
            raise ValueError("object key must consist of safe non-empty path segments")
        return f"/{quote(self._bucket, safe='-.')}/{quote(key, safe='/' + _UNRESERVED)}"

    def _signature(self, canonical_request: str, *, amz_date: str, date: str, scope: str) -> str:
        string_to_sign = "\n".join(
            (
                _ALGORITHM,
                amz_date,
                scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            )
        )
        key = _hmac_sha256(f"AWS4{self._secret_key}".encode(), date)
        key = _hmac_sha256(key, self._region)
        key = _hmac_sha256(key, _SERVICE)
        key = _hmac_sha256(key, _TERMINATION)
        return hmac.new(key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()


def _hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def _canonical_query(params: dict[str, str]) -> str:
    return "&".join(
        f"{quote(name, safe=_UNRESERVED)}={quote(value, safe=_UNRESERVED)}"
        for name, value in sorted(params.items())
    )


def _ensure_success(response: httpx.Response) -> None:
    if not HTTPStatus.OK <= response.status_code < HTTPStatus.MULTIPLE_CHOICES:
        raise ObjectUnavailable(f"object storage returned HTTP {response.status_code}")


def _failure(error: httpx.HTTPError) -> str:
    return f"object storage request failed ({type(error).__name__})"

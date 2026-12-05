"""真实本地 HTTP 假上游：stdlib ThreadingHTTPServer 绑定 127.0.0.1:0，供 direct-model 契约测试使用。

egress 策略层仍按公网地址校验（Resolver 返回 8.8.8.8；203.0.113.10 在 Python 3.12 被判为非公网，
会被 POLICY_DENIED），LoopbackTransport 只在传输层把连接改写到本地端口并保留 Host 头与 SNI 扩展，
因此 provider 走的是 https://upstream.example.test/v1/* 的完整策略、连接池与 send_once 路径。
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import NamedTuple, cast

import httpx

from ars.plugin_runtime.egress_policy import (
    EgressLimits,
    IsolatedHttpPool,
    PoolKey,
    PoolLimits,
    Resolver,
)

__all__ = [
    "CHAT_PATH",
    "EMBEDDINGS_PATH",
    "EgressBundle",
    "FakeUpstream",
    "LoopbackResolver",
    "LoopbackTransport",
    "RERANK_PATH",
    "RecordedRequest",
    "ScriptedResponse",
    "make_egress",
]

CHAT_PATH = "/v1/chat/completions"
EMBEDDINGS_PATH = "/v1/embeddings"
RERANK_PATH = "/v1/rerank"
UPSTREAM_HOST = "upstream.example.test"
PUBLIC_ADDRESS = "8.8.8.8"
_LOOPBACK_HOST = "127.0.0.1"
_NOT_SCRIPTED_STATUS = 404
_SHUTDOWN_POLL_SECONDS = 0.05


@dataclass(frozen=True, slots=True)
class RecordedRequest:
    method: str
    path: str
    headers: dict[str, str]
    body: bytes

    @property
    def json(self) -> dict[str, object]:
        return cast(dict[str, object], json.loads(self.body))


@dataclass(frozen=True, slots=True)
class ScriptedResponse:
    status: int = 200
    json_body: object = None
    body: bytes | None = None
    headers: tuple[tuple[str, str], ...] = ()
    delay_seconds: float = 0.0

    def payload(self) -> bytes:
        if self.body is not None:
            return self.body
        return json.dumps(self.json_body).encode("utf-8")


class _Server(ThreadingHTTPServer):
    owner: FakeUpstream

    def handle_error(self, request: object, client_address: object) -> None:
        del request, client_address


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:
        owner = cast(_Server, self.server).owner
        length = int(self.headers.get("content-length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        record = RecordedRequest(
            "POST", self.path, {key.lower(): value for key, value in self.headers.items()}, body
        )
        with owner._lock:
            owner.requests.append(record)
            script = owner.scripts.get(
                self.path,
                ScriptedResponse(status=_NOT_SCRIPTED_STATUS, json_body={"error": "not scripted"}),
            )
        if script.delay_seconds > 0:
            time.sleep(script.delay_seconds)
        payload = script.payload()
        try:
            self.send_response(script.status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            for name, value in script.headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(payload)
        except OSError:
            return

    def log_message(self, format: str, *args: object) -> None:
        del format, args


class FakeUpstream:
    """按路径脚本化响应的真实 HTTP 服务器；记录每个请求的 method/path/headers/body。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests: list[RecordedRequest] = []
        self.scripts: dict[str, ScriptedResponse] = {}
        self._server = _Server((_LOOPBACK_HOST, 0), _Handler)
        self._server.owner = self
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": _SHUTDOWN_POLL_SECONDS},
            name="fake-model-upstream",
            daemon=True,
        )

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{_LOOPBACK_HOST}:{self.port}"

    def start(self) -> FakeUpstream:
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._thread.is_alive():
            self._server.shutdown()
            self._thread.join(timeout=5)
        self._server.server_close()

    def __enter__(self) -> FakeUpstream:
        return self.start()

    def __exit__(self, *exc_info: object) -> None:
        del exc_info
        self.stop()

    def respond(
        self,
        path: str,
        *,
        status: int = 200,
        json_body: object = None,
        body: bytes | None = None,
        delay_seconds: float = 0.0,
    ) -> None:
        response = ScriptedResponse(
            status=status,
            json_body=json_body,
            body=body,
            delay_seconds=delay_seconds,
        )
        with self._lock:
            self.scripts[path] = response

    def respond_with(self, path: str, response: ScriptedResponse) -> None:
        """直接脚本化完整响应（含自定义响应头）。"""

        with self._lock:
            self.scripts[path] = response

    def count(self, path: str | None = None) -> int:
        with self._lock:
            return sum(1 for item in self.requests if path is None or item.path == path)

    def last(self, path: str) -> RecordedRequest:
        with self._lock:
            matching = [item for item in self.requests if item.path == path]
        return matching[-1]


class LoopbackTransport(httpx.AsyncBaseTransport):
    """把 egress 选定的公网 IP 连接改写到本地假上游；Host 头与 sni_hostname 扩展保持不变。"""

    def __init__(self, port: int) -> None:
        self._port = port
        self._inner = httpx.AsyncHTTPTransport(retries=0)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        request.url = request.url.copy_with(scheme="http", host=_LOOPBACK_HOST, port=self._port)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


class LoopbackResolver:
    """egress 解析器：默认返回公网地址 8.8.8.8；可按 host 覆盖以模拟被拒绝的目标。"""

    def __init__(self, addresses: Mapping[str, tuple[str, ...]] | None = None) -> None:
        self._addresses = dict(addresses or {})

    async def resolve(self, host: str, port: int) -> Sequence[str]:
        del port
        return self._addresses.get(host, (PUBLIC_ADDRESS,))


class EgressBundle(NamedTuple):
    resolver: Resolver
    pool: IsolatedHttpPool
    limits: EgressLimits


def make_egress(
    server: FakeUpstream,
    *,
    limits: EgressLimits | None = None,
    resolver: Resolver | None = None,
    pool_limits: PoolLimits | None = None,
) -> EgressBundle:
    """组装 DirectModelProvider 所需的 resolver/pool/limits。

    调用方负责 ``await bundle.pool.close()``。
    """

    def client_factory(key: PoolKey, client_limits: PoolLimits) -> httpx.AsyncClient:
        del key, client_limits
        return httpx.AsyncClient(
            transport=LoopbackTransport(server.port),
            trust_env=False,
            follow_redirects=False,
        )

    pool = IsolatedHttpPool(pool_limits, client_factory=client_factory)
    return EgressBundle(
        resolver=resolver or LoopbackResolver(),
        pool=pool,
        limits=limits or EgressLimits(total_timeout_seconds=5),
    )

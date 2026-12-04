from __future__ import annotations

import asyncio
import base64
import json
from dataclasses import dataclass
from urllib.parse import quote, quote_plus, urljoin

from ars.plugin_runtime.egress_policy import (
    EgressError,
    EgressErrorCode,
    EgressPolicy,
    Header,
    HttpMethod,
    PinnedTarget,
    PoolLease,
    RawHttpResponse,
    SecretMaterial,
)
from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError
from ars.plugin_runtime.l1.revisions import TrustGateway, utc_now

from .models import (
    ExecutorError,
    ExecutorErrorCode,
    JsonScalar,
    JsonValue,
    L1Operation,
    McpTextContent,
    McpToolResult,
    SecretLocation,
    ToolInvocationContext,
)
from .ports import SecretProvider

_SEE_OTHER = 303
_POOL_FAULT_CODES = frozenset({EgressErrorCode.TIMEOUT, EgressErrorCode.TRANSPORT_FAILURE})


@dataclass(frozen=True, slots=True)
class RenderedRequest:
    method: HttpMethod
    url: str
    headers: tuple[Header, ...]
    body: bytes | None


@dataclass(frozen=True, slots=True)
class HopState:
    request: RenderedRequest
    target: PinnedTarget
    eligible: bool
    redirects: int


@dataclass(frozen=True, slots=True)
class AuditDetails:
    plugin_id: str
    operation_id: str
    outcome: str
    redirects: int
    response_status: int | None
    error_code: ExecutorErrorCode | None


def cancellation_audit_details(
    *,
    plugin_id: str,
    operation_id: str,
    progress: ExecutionProgress,
) -> AuditDetails:
    return AuditDetails(
        plugin_id=plugin_id,
        operation_id=operation_id,
        outcome=(
            "outcome_unknown" if progress.may_have_sent and progress.side_effect else "failed"
        ),
        redirects=progress.redirects,
        response_status=progress.response_status,
        error_code=None,
    )


@dataclass(slots=True)
class ExecutionProgress:
    redirects: int = 0
    response_status: int | None = None
    may_have_sent: bool = False
    side_effect: bool = False
    deadline: float = 0.0
    hop_send_attempted: bool = False

    def mark_send_attempted(self) -> None:
        self.may_have_sent = True
        self.hop_send_attempted = True

    def begin_hop(self) -> None:
        self.hop_send_attempted = False


@dataclass(frozen=True, slots=True)
class PreflightRuntime:
    renderer: L1Renderer
    policy: EgressPolicy
    secret_provider: SecretProvider


def invocation_deadline(context: ToolInvocationContext, maximum: float) -> float:
    now = asyncio.get_running_loop().time()
    return now + maximum if context.deadline is None else min(now + maximum, context.deadline)


def error_from_egress(error: EgressError) -> ExecutorError:
    return ExecutorError(
        ExecutorErrorCode(error.code.value),
        outcome_unknown=error.outcome_unknown,
    )


async def verify_trust(
    *,
    trust_gateway: TrustGateway,
    plugin_id: str,
    artifact_digest: str,
    context: ToolInvocationContext,
) -> None:
    try:
        trust = await trust_gateway.check(
            plugin_id=plugin_id,
            artifact_digest=artifact_digest,
            tenant_id=context.tenant_id,
            caller_id=context.caller_id,
        )
    except Exception:
        raise ExecutorError(ExecutorErrorCode.TRUST_DENIED) from None
    if not trust.current(utc_now()):
        raise ExecutorError(ExecutorErrorCode.TRUST_DENIED)


def redirect_url(base_url: str, location: str) -> str:
    try:
        return urljoin(base_url, location)
    except ValueError:
        raise ExecutorError(ExecutorErrorCode.INVALID_RESPONSE) from None


async def report_transport_failure(
    *,
    pool_lease: PoolLease,
    error: EgressError,
    progress: ExecutionProgress,
) -> None:
    if progress.hop_send_attempted and error.code in _POOL_FAULT_CODES:
        await pool_lease.report_failure()


async def resolve_secret_materials(
    *,
    operation: L1Operation,
    context: ToolInvocationContext,
    provider: SecretProvider,
) -> dict[str, SecretMaterial]:
    resolved: dict[str, SecretMaterial] = {}
    for reference in dict.fromkeys(binding.reference for binding in operation.secrets):
        try:
            resolved[reference] = await provider.resolve(reference=reference, context=context)
        except Exception:
            raise ExecutorError(ExecutorErrorCode.UNAVAILABLE) from None
    return resolved


async def render_request(
    *,
    renderer: L1Renderer,
    policy: EgressPolicy,
    operation: L1Operation,
    input_value: dict[str, JsonScalar],
) -> RenderedRequest:
    try:
        path = await renderer.render(operation.path_template, input_value)
        query = tuple(
            [
                (name, await renderer.render(template, input_value))
                for name, template in operation.query_templates
            ]
        )
        headers = tuple(
            [
                (name, await renderer.render(template, input_value))
                for name, template in operation.header_templates
            ]
        )
        body = (
            None
            if operation.body_template is None
            else (await renderer.render(operation.body_template, input_value)).encode()
        )
        url = policy.build_url(operation.endpoint, path, query)
        return RenderedRequest(
            operation.method,
            url,
            tuple(Header(name, value) for name, value in headers),
            body,
        )
    except EgressError as error:
        raise error_from_egress(error) from None
    except RendererError as error:
        code = (
            ExecutorErrorCode.UNAVAILABLE
            if error.code in {ErrorCode.TIMEOUT, ErrorCode.UNAVAILABLE, ErrorCode.WORKER_CRASHED}
            else ExecutorErrorCode.INVALID_CONFIG
        )
        raise ExecutorError(code) from None


async def prepare_request(
    *,
    runtime: PreflightRuntime,
    operation: L1Operation,
    input_value: dict[str, JsonScalar],
    context: ToolInvocationContext,
    deadline: float,
) -> tuple[RenderedRequest, PinnedTarget, dict[str, SecretMaterial]]:
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        raise ExecutorError(ExecutorErrorCode.TIMEOUT)
    try:
        async with asyncio.timeout(remaining):
            rendered = await render_request(
                renderer=runtime.renderer,
                policy=runtime.policy,
                operation=operation,
                input_value=input_value,
            )
            if (
                operation.secrets
                and runtime.policy.endpoint_origin(operation.endpoint).startswith("http://")
                and not runtime.policy.allows_plaintext_secrets(operation.endpoint)
            ):
                raise ExecutorError(ExecutorErrorCode.INVALID_CONFIG)
            target = await runtime.policy.validate(operation.method, rendered.url)
            secret_map = await resolve_secret_materials(
                operation=operation,
                context=context,
                provider=runtime.secret_provider,
            )
    except TimeoutError:
        raise ExecutorError(ExecutorErrorCode.TIMEOUT) from None
    except EgressError as error:
        raise error_from_egress(error) from None
    return rendered, target, secret_map


def parse_json(text: str) -> JsonValue:
    try:
        return json.loads(
            text,
            parse_constant=lambda item: (_ for _ in ()).throw(ValueError(item)),
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as error:
        raise ExecutorError(ExecutorErrorCode.INVALID_RESPONSE) from error


def inject_body_secret(body: bytes, path: tuple[str, ...], value: str) -> bytes:
    try:
        root = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        raise ExecutorError(ExecutorErrorCode.INVALID_CONFIG) from error
    if not isinstance(root, dict) or not path:
        raise ExecutorError(ExecutorErrorCode.INVALID_CONFIG)
    node = root
    for segment in path[:-1]:
        child = node.get(segment)
        if not isinstance(child, dict):
            raise ExecutorError(ExecutorErrorCode.INVALID_CONFIG)
        node = child
    node[path[-1]] = value
    try:
        return json.dumps(root, allow_nan=False, separators=(",", ":")).encode()
    except (TypeError, ValueError):
        raise ExecutorError(ExecutorErrorCode.INVALID_CONFIG) from None


def secret_variants(secret: SecretMaterial) -> tuple[bytes, ...]:
    text = secret.revealed
    raw = text.encode()
    return tuple(
        dict.fromkeys(
            (
                raw,
                quote(text, safe="").encode(),
                quote_plus(text, safe="").encode(),
                base64.b64encode(raw),
                base64.urlsafe_b64encode(raw),
                json.dumps(text)[1:-1].encode(),
            )
        )
    )


def assert_no_reflection(response: RawHttpResponse, secrets: tuple[SecretMaterial, ...]) -> None:
    if not secrets:
        return
    header_bytes = b"\n".join(
        header.name.encode("latin-1") + b":" + header.value.encode("latin-1")
        for header in response.headers
    )
    for secret in secrets:
        variants = secret_variants(secret)
        if any(item in header_bytes for item in variants) or any(
            item in response.body for item in variants
        ):
            raise ExecutorError(ExecutorErrorCode.SECRET_REFLECTION)


def pointer(value: JsonValue, tokens: tuple[str, ...]) -> JsonValue:
    node = value
    for token in tokens:
        if isinstance(node, dict) and token in node:
            node = node[token]
        elif isinstance(node, list) and token.isdecimal() and int(token) < len(node):
            node = node[int(token)]
        else:
            raise ExecutorError(ExecutorErrorCode.INVALID_RESPONSE)
    return node


def apply_secrets(
    request: RenderedRequest,
    operation: L1Operation,
    origin: str,
    resolved: dict[str, SecretMaterial],
    *,
    eligible: bool,
) -> tuple[tuple[Header, ...], bytes | None]:
    if not eligible:
        return request.headers, request.body
    headers = list(request.headers)
    body = request.body
    for binding in operation.secrets:
        if binding.allowed_origin != origin:
            continue
        material = resolved[binding.reference]
        value = binding.prefix + material.revealed
        if binding.location is SecretLocation.HEADER:
            headers = [header for header in headers if header.name.lower() != binding.name]
            headers.append(Header(binding.name, value))
        elif body is not None:
            body = inject_body_secret(body, binding.body_path, value)
    return tuple(headers), body


def result_from_http(operation: L1Operation, response: RawHttpResponse) -> McpToolResult:
    if not response.body:
        bodyless = operation.method is HttpMethod.HEAD or response.status_code in {204, 304}
        if not bodyless:
            raise ExecutorError(ExecutorErrorCode.INVALID_RESPONSE)
        return McpToolResult(
            content=(McpTextContent(type="text", text="{}"),),
            structured_content={},
        )
    try:
        document = parse_json(response.body.decode("utf-8"))
    except UnicodeDecodeError as error:
        raise ExecutorError(ExecutorErrorCode.INVALID_RESPONSE) from error
    structured = {field.name: pointer(document, field.pointer) for field in operation.output}
    try:
        text = json.dumps(structured, allow_nan=False, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        raise ExecutorError(ExecutorErrorCode.INVALID_RESPONSE) from None
    return McpToolResult(
        content=(McpTextContent(type="text", text=text),),
        structured_content=structured,
    )


def redirect_method(
    method: HttpMethod,
    body: bytes | None,
    status: int,
) -> tuple[HttpMethod, bytes | None]:
    if (status == _SEE_OTHER and method is not HttpMethod.HEAD) or (
        status in {301, 302} and method is HttpMethod.POST
    ):
        return HttpMethod.GET, None
    return method, body

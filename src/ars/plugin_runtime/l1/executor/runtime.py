from __future__ import annotations

import asyncio
from urllib.parse import urljoin

from ars.plugin_runtime.egress_policy import (
    REDIRECT_STATUSES,
    EgressError,
    Header,
    PoolKey,
    RawHttpResponse,
    SecretMaterial,
    TransportRequest,
    send_once,
)
from ars.plugin_runtime.l1.renderer import ErrorCode, L1Renderer, RendererError
from ars.plugin_runtime.l1.revisions import (
    RevisionLease,
    RevisionRouter,
    utc_now,
)

from . import support
from .bindings import EgressRuntime, ExecutorServices
from .models import (
    ExecutorAuditEvent,
    ExecutorError,
    ExecutorErrorCode,
    JsonScalar,
    L1Operation,
    L1RevisionPayload,
    McpToolResult,
    ToolInvocationContext,
)

_SEE_OTHER = 303


class L1Executor:
    def __init__(
        self,
        *,
        renderer: L1Renderer,
        router: RevisionRouter[L1RevisionPayload],
        services: ExecutorServices,
        egress: EgressRuntime,
    ) -> None:
        self.renderer = renderer
        self.router = router
        self.services = services
        self.egress = egress

    async def _render(
        self,
        operation: L1Operation,
        input_value: dict[str, JsonScalar],
    ) -> support.RenderedRequest:
        try:
            path = await self.renderer.render(operation.path_template, input_value)
            query = tuple(
                [
                    (name, await self.renderer.render(template, input_value))
                    for name, template in operation.query_templates
                ]
            )
            headers = tuple(
                [
                    Header(name, await self.renderer.render(template, input_value))
                    for name, template in operation.header_templates
                ]
            )
            body = (
                None
                if operation.body_template is None
                else (await self.renderer.render(operation.body_template, input_value)).encode()
            )
            url = self.egress.policy.build_url(operation.endpoint, path, query)
            return support.RenderedRequest(operation.method, url, headers, body)
        except EgressError as error:
            raise support.error_from_egress(error) from None
        except RendererError as error:
            code = (
                ExecutorErrorCode.UNAVAILABLE
                if error.code
                in {ErrorCode.TIMEOUT, ErrorCode.UNAVAILABLE, ErrorCode.WORKER_CRASHED}
                else ExecutorErrorCode.INVALID_CONFIG
            )
            raise ExecutorError(code) from None

    async def _resolve_secrets(
        self,
        operation: L1Operation,
        context: ToolInvocationContext,
    ) -> dict[str, SecretMaterial]:
        resolved: dict[str, SecretMaterial] = {}
        for reference in dict.fromkeys(binding.reference for binding in operation.secrets):
            try:
                resolved[reference] = await self.services.secret_provider.resolve(
                    reference=reference,
                    context=context,
                )
            except Exception:
                raise ExecutorError(ExecutorErrorCode.UNAVAILABLE) from None
        return resolved

    async def invoke(
        self,
        *,
        plugin_id: str,
        operation_id: str,
        input_value: object,
        context: ToolInvocationContext,
    ) -> McpToolResult:
        try:
            lease = await self.router.acquire(plugin_id)
        except Exception:
            raise ExecutorError(ExecutorErrorCode.UNAVAILABLE) from None
        progress = support.ExecutionProgress()
        try:
            payload = lease.payload
            if payload.plugin_id != plugin_id:
                raise ExecutorError(ExecutorErrorCode.INVALID_CONFIG)
            operation = payload.operation(operation_id)
            checked_input = payload.input_schema.validate(input_value)
            result = await self._run(
                lease=lease,
                operation=operation,
                input_value=checked_input,
                context=context,
                progress=progress,
            )
        except ExecutorError as error:
            await self._audit(
                context=context,
                lease=lease,
                details=support.AuditDetails(
                    plugin_id=plugin_id,
                    operation_id=operation_id,
                    outcome=(
                        "outcome_unknown"
                        if error.outcome_unknown or progress.may_have_sent and progress.side_effect
                        else "failed"
                    ),
                    redirects=progress.redirects,
                    response_status=progress.response_status,
                    error_code=error.code,
                ),
            )
            raise
        except Exception:
            await self._audit(
                context=context,
                lease=lease,
                details=support.AuditDetails(
                    plugin_id=plugin_id,
                    operation_id=operation_id,
                    outcome=(
                        "outcome_unknown"
                        if progress.may_have_sent and progress.side_effect
                        else "failed"
                    ),
                    redirects=progress.redirects,
                    response_status=progress.response_status,
                    error_code=ExecutorErrorCode.UNAVAILABLE,
                ),
            )
            raise ExecutorError(ExecutorErrorCode.UNAVAILABLE) from None
        else:
            await self._audit(
                context=context,
                lease=lease,
                details=support.AuditDetails(
                    plugin_id=plugin_id,
                    operation_id=operation_id,
                    outcome="success",
                    redirects=progress.redirects,
                    response_status=progress.response_status,
                    error_code=None,
                ),
            )
            return result
        finally:
            await lease.release()

    async def _audit(
        self,
        *,
        context: ToolInvocationContext,
        lease,
        details: support.AuditDetails,
    ) -> None:
        event = ExecutorAuditEvent(
            request_id=context.request_id,
            plugin_id=details.plugin_id,
            operation_id=details.operation_id,
            revision_id=lease.revision_id,
            trust_view_revision=lease.trust.trust_view_revision,
            outcome=details.outcome,
            redirects=details.redirects,
            response_status=details.response_status,
            error_code=details.error_code,
        )
        try:
            await self.services.audit.emit(event)
        except Exception:
            return

    async def _verify_trust(
        self,
        *,
        plugin_id: str,
        artifact_digest: str,
        context: ToolInvocationContext,
    ) -> None:
        try:
            trust = await self.services.trust_gateway.check(
                plugin_id=plugin_id,
                artifact_digest=artifact_digest,
                tenant_id=context.tenant_id,
                caller_id=context.caller_id,
            )
        except Exception:
            raise ExecutorError(ExecutorErrorCode.TRUST_DENIED) from None
        if not trust.current(utc_now()):
            raise ExecutorError(ExecutorErrorCode.TRUST_DENIED)

    @staticmethod
    def _deadline(context: ToolInvocationContext, maximum: float) -> float:
        now = asyncio.get_running_loop().time()
        configured = now + maximum
        return configured if context.deadline is None else min(configured, context.deadline)

    async def _send(
        self,
        *,
        request: TransportRequest,
        lease: RevisionLease[L1RevisionPayload],
        deadline: float,
        progress: support.ExecutionProgress,
    ) -> RawHttpResponse:
        send_task = asyncio.create_task(
            send_once(
                request,
                limits=self.egress.limits,
                deadline=deadline,
                on_send=progress.mark_send_attempted,
            )
        )
        revocation_task = asyncio.create_task(lease.revocation_wait())
        try:
            done, _ = await asyncio.wait(
                {send_task, revocation_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if revocation_task in done:
                send_task.cancel()
                await asyncio.gather(send_task, return_exceptions=True)
                raise ExecutorError(
                    ExecutorErrorCode.REVOKED,
                    outcome_unknown=progress.side_effect and progress.may_have_sent,
                )
            revocation_task.cancel()
            await asyncio.gather(revocation_task, return_exceptions=True)
            return await send_task
        finally:
            revocation_task.cancel()
            if not send_task.done():
                send_task.cancel()
            await asyncio.gather(revocation_task, send_task, return_exceptions=True)

    async def _admit_hop(
        self,
        lease: RevisionLease[L1RevisionPayload],
        context: ToolInvocationContext,
    ) -> None:
        await self._verify_trust(
            plugin_id=lease.payload.plugin_id,
            artifact_digest=lease.artifact_digest,
            context=context,
        )
        try:
            await lease.ensure_current()
        except Exception:
            raise ExecutorError(ExecutorErrorCode.REVOKED) from None

    async def _run(
        self,
        *,
        lease: RevisionLease[L1RevisionPayload],
        operation: L1Operation,
        input_value: dict[str, JsonScalar],
        context: ToolInvocationContext,
        progress: support.ExecutionProgress,
    ) -> McpToolResult:
        progress.side_effect = operation.method.has_side_effect
        deadline = self._deadline(context, self.egress.limits.total_timeout_seconds)
        rendered = await self._render(operation, input_value)
        try:
            target = await self.egress.policy.validate(operation.method, rendered.url)
        except EgressError as error:
            raise support.error_from_egress(error) from None
        initial_origin = target.origin
        secret_map = await self._resolve_secrets(operation, context)
        secrets = tuple(secret_map.values())
        pool_key = PoolKey(self.egress.pool_domain, lease.payload.plugin_id, context.caller_id)
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            raise ExecutorError(ExecutorErrorCode.TIMEOUT)
        try:
            async with asyncio.timeout(remaining):
                pool_lease = await self.egress.pool.acquire(pool_key)
        except EgressError as error:
            raise support.error_from_egress(error) from None
        except TimeoutError:
            raise ExecutorError(ExecutorErrorCode.UNAVAILABLE) from None
        initial = support.HopState(rendered, target, True, 0)
        try:
            while True:
                hop = initial
                await self._admit_hop(lease, context)
                headers, body = support.apply_secrets(
                    hop.request,
                    operation,
                    hop.target.origin,
                    secret_map,
                    eligible=hop.eligible,
                )
                try:
                    response = await self._send(
                        request=TransportRequest(
                            pool_lease.client,
                            hop.target,
                            headers,
                            body,
                        ),
                        lease=lease,
                        deadline=deadline,
                        progress=progress,
                    )
                except EgressError as error:
                    await support.report_transport_failure(
                        pool_lease=pool_lease,
                        error=error,
                        progress=progress,
                    )
                    raise support.error_from_egress(error) from None
                progress.response_status = response.status_code
                support.assert_no_reflection(response, secrets)
                await self._admit_hop(lease, context)
                if response.status_code in operation.allowed_statuses:
                    await pool_lease.report_success()
                    progress.redirects = hop.redirects
                    return support.result_from_http(operation, response)
                initial = await self._next_hop(
                    response,
                    hop,
                    initial_origin,
                )
                progress.redirects = initial.redirects
        except ExecutorError as error:
            if progress.side_effect and progress.may_have_sent and not error.outcome_unknown:
                raise ExecutorError(error.code, outcome_unknown=True) from None
            raise
        finally:
            await pool_lease.release()

    async def _next_hop(
        self,
        response: RawHttpResponse,
        hop: support.HopState,
        initial_origin: str,
    ) -> support.HopState:
        if response.status_code not in REDIRECT_STATUSES:
            raise ExecutorError(ExecutorErrorCode.UPSTREAM_STATUS)
        if hop.redirects >= self.egress.limits.max_redirects:
            raise ExecutorError(ExecutorErrorCode.TOO_MANY_REDIRECTS)
        locations = [
            header.value for header in response.headers if header.name.lower() == "location"
        ]
        if len(locations) != 1:
            raise ExecutorError(ExecutorErrorCode.INVALID_RESPONSE)
        next_method, next_body = support.redirect_method(
            hop.request.method,
            hop.request.body,
            response.status_code,
        )
        next_url = urljoin(hop.request.url, locations[0])
        try:
            target = await self.egress.policy.validate(next_method, next_url)
        except EgressError as error:
            raise support.error_from_egress(error) from None
        request = support.RenderedRequest(next_method, next_url, hop.request.headers, next_body)
        return support.HopState(
            request,
            target,
            hop.eligible and target.origin == initial_origin,
            hop.redirects + 1,
        )

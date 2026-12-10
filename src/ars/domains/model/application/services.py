"""ModelServices 组合根：注册表与同步调用共用同一工作单元、时钟、admission 与熔断。"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from typing import Protocol, runtime_checkable

from ars.domains.model.ports import AdmissionPort, CircuitPort, Clock, UnitOfWork
from ars.domains.model.providers.spi import ModelProviderSPI

from .registry import RegistryService
from .sync import InvocationService
from .unit_of_work import InvocationResult, RegistryResult

__all__ = [
    "ApplicationModelServices",
    "InvocationResult",
    "ModelServices",
    "RegistryResult",
    "ServiceOptions",
]


@dataclass(frozen=True, slots=True, kw_only=True)
class ServiceOptions:
    """进程级运行选项：幂等记录保留期与首次执行的租约。"""

    idempotency_retention: timedelta = timedelta(hours=24)
    in_progress_lease: timedelta = timedelta(seconds=60)

    def __post_init__(self) -> None:
        if self.idempotency_retention <= timedelta(0) or self.in_progress_lease <= timedelta(0):
            raise ValueError("idempotency durations must be positive")


@runtime_checkable
class ModelServices(Protocol):
    """路由与协议适配器只依赖该协议；方法与各用例服务同名同参（principal 为首参）。"""

    @property
    def registry(self) -> RegistryService: ...

    @property
    def invocations(self) -> InvocationService: ...


@dataclass(slots=True, kw_only=True)
class ApplicationModelServices:
    """ModelServices 的应用层实现；依赖按名注入，不含基础设施装配。"""

    uow: UnitOfWork
    clock: Clock
    provider: ModelProviderSPI
    admission: AdmissionPort
    circuit: CircuitPort
    options: ServiceOptions = ServiceOptions()
    registry: RegistryService = field(init=False, repr=False)
    invocations: InvocationService = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.registry = RegistryService(
            uow=self.uow,
            clock=self.clock,
            idempotency_retention=self.options.idempotency_retention,
        )
        self.invocations = InvocationService(
            uow=self.uow,
            clock=self.clock,
            provider=self.provider,
            admission=self.admission,
            circuit=self.circuit,
            options=self.options,
        )

"""组合根：用基础设施与 provider 装配 ModelServices（router 只依赖返回的协议）。"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ars.domains.model.application.services import (
    ApplicationModelServices,
    ModelServices,
    ServiceOptions,
)
from ars.domains.model.infrastructure import PostgresModelUnitOfWork
from ars.domains.model.ports import AdmissionPort, CircuitPort, Clock
from ars.domains.model.providers import ModelProviderSPI

__all__ = ["ModelServiceDependencies", "build_services"]


@dataclass(frozen=True, slots=True, kw_only=True)
class ModelServiceDependencies:
    """组装模型服务所需的全部端口；options 缺省时采用应用的 24h 幂等保留等默认策略。"""

    factory: async_sessionmaker[AsyncSession]
    clock: Clock
    provider: ModelProviderSPI
    admission: AdmissionPort
    circuit: CircuitPort
    options: ServiceOptions | None = None


def build_services(deps: ModelServiceDependencies) -> ModelServices:
    return ApplicationModelServices(
        uow=PostgresModelUnitOfWork(deps.factory),
        clock=deps.clock,
        provider=deps.provider,
        admission=deps.admission,
        circuit=deps.circuit,
        options=deps.options if deps.options is not None else ServiceOptions(),
    )

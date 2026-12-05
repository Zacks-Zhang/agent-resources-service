"""模型域北向 API v1：原生路由（含 OpenAI-compatible profile v1 路由）与 build_services。

router 在首次访问时组装：原生 router 与 OpenAI router 互相引用对方的子模块（认证、依赖、
错误映射），只有两个模块都加载完成后再组合，才能保证任意导入顺序都不出现循环导入。
"""

from importlib import import_module
from typing import Any

from fastapi import APIRouter

from ars.domains.model.api.auth import ModelPrincipal
from ars.domains.model.api.services import ModelServiceDependencies, build_services
from ars.domains.model.application.services import ModelServices

__all__ = [
    "ModelPrincipal",
    "ModelServiceDependencies",
    "ModelServices",
    "build_services",
    "router",
]


def __getattr__(name: str) -> Any:
    if name != "router":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    composed = APIRouter()
    composed.include_router(import_module("ars.domains.model.api.routes").router)
    composed.include_router(import_module("ars.domains.model.openai.router").router)
    globals()["router"] = composed
    return composed

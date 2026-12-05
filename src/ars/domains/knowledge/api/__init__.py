"""知识库北向 API v1：路由、容器依赖与 build_services。"""

from ars.domains.knowledge.api.router import router
from ars.domains.knowledge.api.services import KnowledgeServiceDependencies, build_services
from ars.domains.knowledge.application.services import KnowledgeServices

__all__ = [
    "KnowledgeServiceDependencies",
    "KnowledgeServices",
    "build_services",
    "router",
]

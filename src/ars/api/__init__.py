from fastapi import APIRouter

from ars.api.health import router as health_router
from ars.domains.knowledge.api import router as knowledge_router
from ars.domains.mcp.api import router as mcp_router
from ars.domains.memory.api import router as memory_router

router = APIRouter()
router.include_router(health_router)
router.include_router(mcp_router)
router.include_router(memory_router)
router.include_router(knowledge_router)

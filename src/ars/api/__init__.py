from fastapi import APIRouter

from ars.api.health import router as health_router

router = APIRouter()
router.include_router(health_router)

from http import HTTPStatus

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ars.composition.readiness import ReadinessChecker, ReadinessReport

router = APIRouter()

_UNINITIALIZED_REPORT: ReadinessReport = {
    "status": "not_ready",
    "checks": {},
    "errors": [{"code": "runtime_not_initialized"}],
}


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready")
async def ready(request: Request) -> JSONResponse:
    checker = getattr(request.app.state, "readiness_checker", None)
    if not isinstance(checker, ReadinessChecker):
        return JSONResponse(
            status_code=HTTPStatus.SERVICE_UNAVAILABLE,
            content=_UNINITIALIZED_REPORT,
        )
    report = await checker.check()
    status_code = HTTPStatus.OK if report["status"] == "ready" else HTTPStatus.SERVICE_UNAVAILABLE
    return JSONResponse(status_code=status_code, content=report)

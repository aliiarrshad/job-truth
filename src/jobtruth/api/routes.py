"""FastAPI REST API endpoints for JobTruth."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from jobtruth import __version__
from jobtruth.core.service import InvestigationService
from jobtruth.schemas import (
    HealthResponse,
    InvestigationRequest,
    InvestigationResponse,
    InvestigationSummary,
)
from jobtruth.storage.repo import InvestigationRepository

router = APIRouter()


def get_repo(request: Request) -> InvestigationRepository:
    """Dependency providing the configured InvestigationRepository."""
    return request.app.state.repo


def get_service(request: Request) -> InvestigationService:
    """Dependency providing the configured InvestigationService."""
    return request.app.state.service


@router.get("/health", response_model=HealthResponse, tags=["System"])
def health_check(repo: InvestigationRepository = Depends(get_repo)) -> HealthResponse:  # noqa: B008
    """Return service and database connectivity status."""
    db_ok = repo.check_health()
    return HealthResponse(
        status="ok" if db_ok else "degraded",
        database="connected" if db_ok else "unavailable",
        version=__version__,
    )


@router.post("/api/v1/investigate", response_model=InvestigationResponse, tags=["Investigations"])
async def create_investigation(
    payload: InvestigationRequest,
    service: InvestigationService = Depends(get_service),  # noqa: B008
) -> InvestigationResponse:
    """Analyze a job posting URL and/or description and return an explainable report."""
    return await service.investigate(payload)


@router.get(
    "/api/v1/investigations/{investigation_id}",
    response_model=InvestigationResponse,
    tags=["Investigations"],
)
def get_investigation(
    investigation_id: str,
    repo: InvestigationRepository = Depends(get_repo),  # noqa: B008
) -> InvestigationResponse:
    """Retrieve a saved investigation report by ID."""
    report = repo.get_investigation(investigation_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return report


@router.get(
    "/api/v1/investigations",
    response_model=list[InvestigationSummary],
    tags=["Investigations"],
)
def list_investigations(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    repo: InvestigationRepository = Depends(get_repo),  # noqa: B008
) -> list[InvestigationSummary]:
    """List recent saved investigation summaries."""
    return repo.list_investigations(limit=limit, offset=offset)

"""Versioned /api/v1 router registry (P1-04)."""

from fastapi import APIRouter

from backend.api.routes.assessments import router as assessments_router
from backend.api.routes.auth import router as auth_router
from backend.api.routes.events import router as events_router
from backend.api.routes.evidence import router as evidence_router
from backend.api.routes.health import router as health_router
from backend.api.routes.lab_and_research import router as lab_and_research_router
from backend.api.routes.metrics import router as metrics_router

api_v1_router = APIRouter()
api_v1_router.include_router(health_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(assessments_router)
api_v1_router.include_router(events_router)
api_v1_router.include_router(evidence_router)
api_v1_router.include_router(lab_and_research_router)
api_v1_router.include_router(metrics_router)

__all__ = ["api_v1_router"]

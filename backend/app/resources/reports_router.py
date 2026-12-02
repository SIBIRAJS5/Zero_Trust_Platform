"""FastAPI routes for the PEP-protected Administrative Reports API."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.resources.reports_service import (
    create_admin_report,
    get_admin_report,
    list_admin_reports,
)
from app.schemas.resources import AdminReportCreate, AdminReportRead
from app.zero_trust.pep import PepEnforcementGrant, enforce_zero_trust

router = APIRouter(prefix="/admin-reports", tags=["admin-reports"])

DbSession = Annotated[Session, Depends(get_db)]


def _to_report_read(report, grant: PepEnforcementGrant) -> AdminReportRead:
    model = AdminReportRead.model_validate(report)
    model.decision_id = grant.decision.decision_id
    model.policy_id = grant.decision.policy_id
    return model


@router.get(
    "",
    response_model=list[AdminReportRead],
    summary="Read restricted administrative reports (PEP enforced)",
)
def read_admin_reports(
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("admin-reports", "read")),
    ],
    db: DbSession,
) -> list[AdminReportRead]:
    """List restricted administrative reports only for authorized administrative users."""
    reports = list_admin_reports(
        db,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    return [_to_report_read(report, grant) for report in reports]


@router.get(
    "/{report_id}",
    response_model=AdminReportRead,
    summary="Read a specific restricted administrative report (PEP enforced)",
)
def read_admin_report_detail(
    report_id: UUID,
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("admin-reports", "read")),
    ],
    db: DbSession,
) -> AdminReportRead:
    """Return a single restricted administrative report after PEP PERMIT."""
    report = get_admin_report(
        db,
        report_id=report_id,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    return _to_report_read(report, grant)


@router.post(
    "",
    response_model=AdminReportRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a restricted administrative report (PEP enforced)",
)
def publish_admin_report(
    payload: AdminReportCreate,
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("admin-reports", "create")),
    ],
    db: DbSession,
) -> AdminReportRead:
    """Publish a restricted administrative report after PEP PERMIT."""
    report = create_admin_report(
        db,
        payload=payload,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    return _to_report_read(report, grant)


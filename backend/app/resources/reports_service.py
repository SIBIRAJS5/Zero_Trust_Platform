"""Service layer for PEP-protected restricted administrative reports."""

from datetime import UTC, datetime
from uuid import UUID

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import AppException
from app.audit.service import record_audit_event
from app.policies.mfa_policy import ResourceSensitivity
from app.resources.models import AdministrativeReport
from app.schemas.resources import AdminReportCreate
from app.zero_trust.pep import verify_pep_assertion

_RESOURCE_ID = "admin-reports"


def list_admin_reports(
    db: Session,
    *,
    actor_user_id: UUID,
    pep_assertion: str | None,
) -> list[AdministrativeReport]:
    """List restricted administrative reports ONLY after verifying a PEP read assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=_RESOURCE_ID,
        expected_action="read",
    )
    reports = list(
        db.scalars(select(AdministrativeReport).order_by(AdministrativeReport.created_at.desc()))
    )
    record_audit_event(
        db,
        event_type="ADMIN_REPORTS_LIST_READ",
        actor_user_id=actor_user_id,
        resource_type=_RESOURCE_ID,
        resource_id=_RESOURCE_ID,
        action="read",
        decision="PERMIT",
        reason_code="ADMIN_REPORTS_VIEWED",
        details={"count": len(reports)},
    )
    db.commit()
    return reports


def get_admin_report(
    db: Session,
    *,
    report_id: UUID,
    actor_user_id: UUID,
    pep_assertion: str | None,
) -> AdministrativeReport:
    """Retrieve a restricted administrative report ONLY after verifying PEP read assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=_RESOURCE_ID,
        expected_action="read",
    )
    report = db.scalar(select(AdministrativeReport).where(AdministrativeReport.id == report_id))
    if report is None:
        raise AppException(
            "Administrative report not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="RESOURCE_NOT_FOUND",
        )
    report.last_accessed_at = datetime.now(UTC)
    record_audit_event(
        db,
        event_type="ADMIN_REPORT_READ",
        actor_user_id=actor_user_id,
        resource_type=_RESOURCE_ID,
        resource_id=str(report.id),
        action="read",
        decision="PERMIT",
        reason_code="ADMIN_REPORT_VIEWED",
        details={"report_code": report.report_code, "sensitivity": report.sensitivity},
    )
    db.commit()
    db.refresh(report)
    return report


def create_admin_report(
    db: Session,
    *,
    payload: AdminReportCreate,
    actor_user_id: UUID,
    pep_assertion: str | None,
) -> AdministrativeReport:
    """Create a restricted administrative report ONLY after verifying PEP create assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=_RESOURCE_ID,
        expected_action="create",
    )
    existing = db.scalar(
        select(AdministrativeReport).where(
            AdministrativeReport.report_code == payload.report_code.upper()
        )
    )
    if existing is not None:
        raise AppException(
            "An administrative report with this report_code already exists.",
            status_code=status.HTTP_409_CONFLICT,
            error_code="REPORT_ALREADY_EXISTS",
        )

    report = AdministrativeReport(
        report_code=payload.report_code.upper(),
        title=payload.title,
        report_type=payload.report_type.upper(),
        sensitivity=ResourceSensitivity.RESTRICTED.value,
        summary=payload.summary,
        report_payload=dict(payload.report_payload),
        generated_by_id=actor_user_id,
    )
    db.add(report)
    db.flush()
    record_audit_event(
        db,
        event_type="ADMIN_REPORT_CREATED",
        actor_user_id=actor_user_id,
        resource_type=_RESOURCE_ID,
        resource_id=str(report.id),
        action="create",
        decision="PERMIT",
        reason_code="ADMIN_REPORT_CREATED",
        details={"report_code": report.report_code, "sensitivity": report.sensitivity},
    )
    db.commit()
    db.refresh(report)
    return report


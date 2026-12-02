"""Protected resource service enforcing cryptographic PEP assertion verification."""

from datetime import UTC, datetime
from uuid import UUID

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import AppException
from app.policies.mfa_policy import ResourceSensitivity
from app.resources.models import ProtectedResourceItem
from app.schemas.resources import ResourceItemCreate
from app.zero_trust.pep import verify_pep_assertion


def list_protected_items(
    db: Session,
    *,
    resource_category: str,
    pep_assertion: str | None,
) -> list[ProtectedResourceItem]:
    """List protected resources ONLY after verifying a valid PEP read assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=resource_category,
        expected_action="read",
    )
    return list(
        db.scalars(
            select(ProtectedResourceItem)
            .where(ProtectedResourceItem.resource_category == resource_category)
            .order_by(ProtectedResourceItem.created_at.desc())
        )
    )


def get_protected_item_for_download(
    db: Session,
    *,
    item_id: UUID,
    resource_category: str,
    pep_assertion: str | None,
) -> ProtectedResourceItem:
    """Retrieve a protected dataset/file ONLY after verifying a valid PEP read assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=resource_category,
        expected_action="read",
    )
    item = db.scalar(
        select(ProtectedResourceItem).where(
            ProtectedResourceItem.id == item_id,
            ProtectedResourceItem.resource_category == resource_category,
        )
    )
    if item is None:
        raise AppException(
            "Protected resource not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="RESOURCE_NOT_FOUND",
        )
    item.last_accessed_at = datetime.now(UTC)
    db.commit()
    db.refresh(item)
    return item


def create_protected_item(
    db: Session,
    *,
    resource_category: str,
    action: str,
    sensitivity: ResourceSensitivity,
    payload: ResourceItemCreate,
    actor_user_id: UUID,
    pep_assertion: str | None,
) -> ProtectedResourceItem:
    """Create a protected lab note or upload dataset ONLY with valid PEP assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=resource_category,
        expected_action=action,
    )
    item = ProtectedResourceItem(
        resource_category=resource_category,
        title=payload.title,
        sensitivity=sensitivity.value,
        content_body=payload.content_body,
        file_name=payload.file_name,
        created_by_id=actor_user_id,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return item


def delete_protected_item(
    db: Session,
    *,
    item_id: UUID,
    resource_category: str,
    pep_assertion: str | None,
) -> None:
    """Delete a protected resource ONLY after verifying a valid PEP delete assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=resource_category,
        expected_action="delete",
    )
    item = db.scalar(
        select(ProtectedResourceItem).where(
            ProtectedResourceItem.id == item_id,
            ProtectedResourceItem.resource_category == resource_category,
        )
    )
    if item is None:
        raise AppException(
            "Protected resource not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="RESOURCE_NOT_FOUND",
        )
    db.delete(item)
    db.commit()


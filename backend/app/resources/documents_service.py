"""Service layer for PEP-protected confidential research documents."""

from datetime import UTC, datetime
from uuid import UUID

from fastapi import status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.errors import AppException
from app.audit.service import record_audit_event
from app.policies.mfa_policy import ResourceSensitivity
from app.resources.models import ResearchDocument
from app.resources.storage import (
    delete_private_document_bytes,
    read_private_document_bytes,
    sanitize_uploaded_filename,
    write_private_document_bytes,
)
from app.zero_trust.pep import verify_pep_assertion

_RESOURCE_ID = "research-documents"


def _get_document_or_404(db: Session, document_id: UUID) -> ResearchDocument:
    doc = db.scalar(select(ResearchDocument).where(ResearchDocument.id == document_id))
    if doc is None:
        raise AppException(
            "Research document not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error_code="RESOURCE_NOT_FOUND",
        )
    return doc


def list_research_documents(
    db: Session,
    *,
    pep_assertion: str | None,
) -> list[ResearchDocument]:
    """List research document metadata ONLY after verifying a valid PEP read assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=_RESOURCE_ID,
        expected_action="read",
    )
    return list(
        db.scalars(select(ResearchDocument).order_by(ResearchDocument.created_at.desc()))
    )


def get_research_document(
    db: Session,
    *,
    document_id: UUID,
    actor_user_id: UUID,
    pep_assertion: str | None,
) -> ResearchDocument:
    """Return research document metadata ONLY after verifying a valid PEP read assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=_RESOURCE_ID,
        expected_action="read",
    )
    doc = _get_document_or_404(db, document_id)
    doc.last_accessed_at = datetime.now(UTC)
    record_audit_event(
        db,
        event_type="RESEARCH_DOCUMENT_READ",
        actor_user_id=actor_user_id,
        resource_type=_RESOURCE_ID,
        resource_id=str(doc.id),
        action="read",
        decision="PERMIT",
        reason_code="DOCUMENT_METADATA_READ",
        details={"title": doc.title, "sensitivity": doc.sensitivity},
    )
    db.commit()
    db.refresh(doc)
    return doc


def download_research_document(
    db: Session,
    *,
    document_id: UUID,
    actor_user_id: UUID,
    pep_assertion: str | None,
) -> tuple[ResearchDocument, bytes]:
    """Read document bytes from private storage ONLY after verifying a PEP read assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=_RESOURCE_ID,
        expected_action="read",
    )
    doc = _get_document_or_404(db, document_id)
    content = read_private_document_bytes(doc.storage_object_key)
    doc.last_accessed_at = datetime.now(UTC)
    record_audit_event(
        db,
        event_type="RESEARCH_DOCUMENT_DOWNLOADED",
        actor_user_id=actor_user_id,
        resource_type=_RESOURCE_ID,
        resource_id=str(doc.id),
        action="read",
        decision="PERMIT",
        reason_code="DOCUMENT_DOWNLOADED",
        details={
            "title": doc.title,
            "original_filename": doc.original_filename,
            "sensitivity": doc.sensitivity,
        },
    )
    db.commit()
    db.refresh(doc)
    return doc, content


def upload_research_document(
    db: Session,
    *,
    title: str,
    description: str | None,
    raw_filename: str | None,
    content_type: str | None,
    file_bytes: bytes,
    actor_user_id: UUID,
    pep_assertion: str | None,
) -> ResearchDocument:
    """Persist an uploaded document into private storage ONLY with valid PEP upload grant."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=_RESOURCE_ID,
        expected_action="upload",
    )
    clean_title = title.strip()
    if len(clean_title) < 2 or len(clean_title) > 150:
        raise AppException(
            "Document title must be between 2 and 150 characters.",
            status_code=status.HTTP_400_BAD_REQUEST,
            error_code="INVALID_DOCUMENT_TITLE",
        )
    safe_filename = sanitize_uploaded_filename(raw_filename)
    safe_content_type = (content_type or "application/octet-stream").strip()[:100]
    storage_object_key, sha256_digest = write_private_document_bytes(file_bytes)

    doc = ResearchDocument(
        title=clean_title,
        description=description.strip() if description and description.strip() else None,
        original_filename=safe_filename,
        content_type=safe_content_type,
        size_bytes=len(file_bytes),
        sha256_digest=sha256_digest,
        sensitivity=ResourceSensitivity.CONFIDENTIAL.value,
        storage_object_key=storage_object_key,
        uploaded_by_id=actor_user_id,
    )
    db.add(doc)
    db.flush()
    record_audit_event(
        db,
        event_type="RESEARCH_DOCUMENT_UPLOADED",
        actor_user_id=actor_user_id,
        resource_type=_RESOURCE_ID,
        resource_id=str(doc.id),
        action="upload",
        decision="PERMIT",
        reason_code="DOCUMENT_UPLOADED",
        details={
            "title": doc.title,
            "original_filename": doc.original_filename,
            "size_bytes": doc.size_bytes,
            "sensitivity": doc.sensitivity,
        },
    )
    db.commit()
    db.refresh(doc)
    return doc


def delete_research_document(
    db: Session,
    *,
    document_id: UUID,
    actor_user_id: UUID,
    pep_assertion: str | None,
) -> None:
    """Delete a research document ONLY after verifying a valid PEP delete assertion."""
    verify_pep_assertion(
        pep_assertion,
        expected_resource_id=_RESOURCE_ID,
        expected_action="delete",
    )
    doc = _get_document_or_404(db, document_id)
    storage_object_key = doc.storage_object_key
    doc_title = doc.title
    db.delete(doc)
    record_audit_event(
        db,
        event_type="RESEARCH_DOCUMENT_DELETED",
        actor_user_id=actor_user_id,
        resource_type=_RESOURCE_ID,
        resource_id=str(document_id),
        action="delete",
        decision="PERMIT",
        reason_code="DOCUMENT_DELETED",
        details={"title": doc_title},
    )
    db.commit()
    delete_private_document_bytes(storage_object_key)


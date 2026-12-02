"""FastAPI routes for the PEP-protected Research Documents API."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, Response, UploadFile, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.resources.documents_service import (
    delete_research_document,
    download_research_document,
    get_research_document,
    list_research_documents,
    upload_research_document,
)
from app.schemas.resources import ResearchDocumentRead
from app.zero_trust.pep import PepEnforcementGrant, enforce_zero_trust

router = APIRouter(prefix="/research-documents", tags=["research-documents"])

DbSession = Annotated[Session, Depends(get_db)]


def _to_doc_read(doc, grant: PepEnforcementGrant) -> ResearchDocumentRead:
    model = ResearchDocumentRead.model_validate(doc)
    model.decision_id = grant.decision.decision_id
    model.policy_id = grant.decision.policy_id
    return model


@router.get(
    "",
    response_model=list[ResearchDocumentRead],
    summary="List confidential research documents (PEP enforced)",
)
def read_research_documents(
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("research-documents", "read")),
    ],
    db: DbSession,
) -> list[ResearchDocumentRead]:
    """Return research document metadata without exposing private storage paths."""
    docs = list_research_documents(db, pep_assertion=grant.pep_assertion)
    return [_to_doc_read(doc, grant) for doc in docs]


@router.get(
    "/{document_id}",
    response_model=ResearchDocumentRead,
    summary="Inspect a single confidential research document (PEP enforced)",
)
def read_research_document_detail(
    document_id: UUID,
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("research-documents", "read")),
    ],
    db: DbSession,
) -> ResearchDocumentRead:
    """Return metadata for a specific confidential research document."""
    doc = get_research_document(
        db,
        document_id=document_id,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    return _to_doc_read(doc, grant)


@router.get(
    "/{document_id}/download",
    summary="Download a confidential research document through the PEP (never direct file access)",
)
def download_document(
    document_id: UUID,
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("research-documents", "read")),
    ],
    db: DbSession,
) -> Response:
    """Stream document bytes from private server-side storage after PEP PERMIT."""
    doc, content = download_research_document(
        db,
        document_id=document_id,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    safe_filename = doc.original_filename.replace('"', "")
    return Response(
        content=content,
        media_type=doc.content_type or "application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            "X-Decision-ID": str(grant.decision.decision_id),
            "X-Resource-Sensitivity": doc.sensitivity,
        },
    )


@router.post(
    "",
    response_model=ResearchDocumentRead,
    status_code=status.HTTP_201_CREATED,
    summary="Upload a confidential research document into private storage (PEP enforced)",
)
async def create_research_document(
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("research-documents", "upload")),
    ],
    db: DbSession,
    title: Annotated[str, Form(min_length=2, max_length=150)],
    file: Annotated[UploadFile, File()],
    description: Annotated[str | None, Form(max_length=500)] = None,
) -> ResearchDocumentRead:
    """Upload a research document when explicitly permitted by PEP -> PDP."""
    file_bytes = await file.read()
    doc = upload_research_document(
        db,
        title=title,
        description=description,
        raw_filename=file.filename,
        content_type=file.content_type,
        file_bytes=file_bytes,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    return _to_doc_read(doc, grant)


@router.delete(
    "/{document_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a confidential research document (PEP enforced)",
)
def remove_research_document(
    document_id: UUID,
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("research-documents", "delete")),
    ],
    db: DbSession,
) -> None:
    """Delete a research document only when explicitly permitted."""
    delete_research_document(
        db,
        document_id=document_id,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )

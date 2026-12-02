"""Protected resource API routes uniformly gated by the Policy Enforcement Point."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.policies.mfa_policy import ResourceSensitivity
from app.resources.service import (
    create_protected_item,
    delete_protected_item,
    get_protected_item_for_download,
    list_protected_items,
)
from app.schemas.resources import ResourceItemCreate, ResourceItemRead
from app.zero_trust.pep import PepEnforcementGrant, enforce_zero_trust

router = APIRouter(prefix="/resources", tags=["protected-resources"])

DbSession = Annotated[Session, Depends(get_db)]


def _to_read_model(item, grant: PepEnforcementGrant) -> ResourceItemRead:
    model = ResourceItemRead.model_validate(item)
    model.decision_id = grant.decision.decision_id
    model.policy_id = grant.decision.policy_id
    return model


@router.get(
    "/lab-notes",
    response_model=list[ResourceItemRead],
    summary="Read internal laboratory notes (PEP enforced)",
)
def read_lab_notes(
    grant: Annotated[PepEnforcementGrant, Depends(enforce_zero_trust("lab-notes", "read"))],
    db: DbSession,
) -> list[ResourceItemRead]:
    """Return internal lab notes after PEP -> PDP PERMIT."""
    items = list_protected_items(
        db,
        resource_category="lab-notes",
        pep_assertion=grant.pep_assertion,
    )
    return [_to_read_model(item, grant) for item in items]


@router.post(
    "/lab-notes",
    response_model=ResourceItemRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create an internal laboratory note (PEP enforced)",
)
def write_lab_note(
    payload: ResourceItemCreate,
    grant: Annotated[PepEnforcementGrant, Depends(enforce_zero_trust("lab-notes", "write"))],
    db: DbSession,
) -> ResourceItemRead:
    """Create a lab note after PEP -> PDP PERMIT."""
    item = create_protected_item(
        db,
        resource_category="lab-notes",
        action="write",
        sensitivity=ResourceSensitivity.INTERNAL,
        payload=payload,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    return _to_read_model(item, grant)


@router.get(
    "/datasets",
    response_model=list[ResourceItemRead],
    summary="Read confidential research datasets (PEP enforced)",
)
def read_datasets(
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("research-datasets", "read")),
    ],
    db: DbSession,
) -> list[ResourceItemRead]:
    """Return confidential datasets after PEP -> PDP PERMIT."""
    items = list_protected_items(
        db,
        resource_category="research-datasets",
        pep_assertion=grant.pep_assertion,
    )
    return [_to_read_model(item, grant) for item in items]


@router.get(
    "/datasets/{item_id}/download",
    summary="Download a protected dataset file (PEP enforced)",
)
def download_dataset_file(
    item_id: UUID,
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("research-datasets", "read")),
    ],
    db: DbSession,
) -> Response:
    """Download a protected dataset payload after PEP -> PDP PERMIT."""
    item = get_protected_item_for_download(
        db,
        item_id=item_id,
        resource_category="research-datasets",
        pep_assertion=grant.pep_assertion,
    )
    safe_filename = (item.file_name or f"{item.id}.txt").replace('"', "")
    return Response(
        content=item.content_body,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_filename}"',
            "X-Decision-ID": str(grant.decision.decision_id),
        },
    )


@router.post(
    "/datasets",
    response_model=ResourceItemRead,
    status_code=status.HTTP_201_CREATED,
    summary="Upload a confidential research dataset (PEP enforced)",
)
def upload_dataset(
    payload: ResourceItemCreate,
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("research-datasets", "upload")),
    ],
    db: DbSession,
) -> ResourceItemRead:
    """Upload a confidential dataset after PEP -> PDP PERMIT."""
    item = create_protected_item(
        db,
        resource_category="research-datasets",
        action="upload",
        sensitivity=ResourceSensitivity.CONFIDENTIAL,
        payload=payload,
        actor_user_id=grant.principal.user.id,
        pep_assertion=grant.pep_assertion,
    )
    return _to_read_model(item, grant)


@router.delete(
    "/datasets/{item_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a confidential research dataset (PEP enforced)",
)
def delete_dataset(
    item_id: UUID,
    grant: Annotated[
        PepEnforcementGrant,
        Depends(enforce_zero_trust("research-datasets", "delete")),
    ],
    db: DbSession,
) -> None:
    """Delete a confidential dataset after PEP -> PDP PERMIT."""
    delete_protected_item(
        db,
        item_id=item_id,
        resource_category="research-datasets",
        pep_assertion=grant.pep_assertion,
    )


"""add_revoked_device_registration_status

Revision ID: ce6eac8e104f
Revises: 5aef5b16ccb6
Create Date: 2026-11-30 19:09:32.915702

"""
from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'ce6eac8e104f'
down_revision: str | Sequence[str] | None = '5aef5b16ccb6'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Apply migration upgrade."""
    op.drop_constraint(op.f("ck_devices_valid_registration_status"), "devices", type_="check")
    op.create_check_constraint(
        op.f("ck_devices_valid_registration_status"),
        "devices",
        "registration_status IN ('REGISTERED', 'UNREGISTERED', 'REVOKED')",
    )


def downgrade() -> None:
    """Revert migration downgrade."""
    op.drop_constraint(op.f("ck_devices_valid_registration_status"), "devices", type_="check")
    op.create_check_constraint(
        op.f("ck_devices_valid_registration_status"),
        "devices",
        "registration_status IN ('REGISTERED', 'UNREGISTERED')",
    )


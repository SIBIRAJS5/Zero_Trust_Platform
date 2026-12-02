"""harden schema constraints indexes and timestamps

Revision ID: bf2cd447c73b
Revises: a1514ccfa6ff
Create Date: 2026-11-30 23:00:58.562816

"""
from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'bf2cd447c73b'
down_revision: str | Sequence[str] | None = 'a1514ccfa6ff'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Apply migration upgrade."""
    op.create_index(
        'ix_audit_events_actor_user_id_occurred_at',
        'audit_events',
        ['actor_user_id', 'occurred_at'],
        unique=False,
    )
    op.create_index(
        'ix_decision_logs_session_id_evaluated_at',
        'decision_logs',
        ['session_id', 'evaluated_at'],
        unique=False,
    )
    op.create_index(
        'ix_decision_logs_user_id_evaluated_at',
        'decision_logs',
        ['user_id', 'evaluated_at'],
        unique=False,
    )
    op.create_index(
        'ix_devices_owner_id_registration_status',
        'devices',
        ['owner_id', 'registration_status'],
        unique=False,
    )
    op.create_index(
        'ix_user_sessions_user_id_is_revoked',
        'user_sessions',
        ['user_id', 'is_revoked'],
        unique=False,
    )

    # Server-side UTC timestamp defaults for security audit and session logs
    for table_name, col_name in (
        ('user_sessions', 'issued_at'),
        ('device_posture_history', 'assessed_at'),
        ('policy_audit_logs', 'changed_at'),
        ('audit_events', 'occurred_at'),
        ('decision_logs', 'evaluated_at'),
    ):
        op.alter_column(
            table_name,
            col_name,
            existing_type=sa.DateTime(timezone=True),
            server_default=sa.text('now()'),
            existing_nullable=False,
        )

    # Data-integrity CheckConstraints across decision and protected resource tables
    op.create_check_constraint(
        op.f('ck_decision_logs_decision_risk_score_range'),
        'decision_logs',
        'risk_score >= 0 AND risk_score <= 100',
    )
    op.create_check_constraint(
        op.f('ck_decision_logs_valid_decision_outcome'),
        'decision_logs',
        "outcome IN ('PERMIT', 'DENY', 'STEP_UP')",
    )
    op.create_check_constraint(
        op.f('ck_protected_resources_protected_resource_sensitivity_valid'),
        'protected_resources',
        "sensitivity IN ('public', 'internal', 'confidential', 'restricted')",
    )
    op.create_check_constraint(
        op.f('ck_research_documents_research_doc_title_min_length'),
        'research_documents',
        'length(trim(title)) >= 2',
    )
    op.create_check_constraint(
        op.f('ck_research_documents_research_doc_sensitivity_valid'),
        'research_documents',
        "sensitivity IN ('public', 'internal', 'confidential', 'restricted')",
    )
    op.create_check_constraint(
        op.f('ck_administrative_reports_admin_report_code_min_length'),
        'administrative_reports',
        'length(trim(report_code)) >= 3',
    )
    op.create_check_constraint(
        op.f('ck_administrative_reports_admin_report_sensitivity_valid'),
        'administrative_reports',
        "sensitivity IN ('public', 'internal', 'confidential', 'restricted')",
    )


def downgrade() -> None:
    """Revert migration downgrade."""
    op.drop_constraint(
        op.f('ck_administrative_reports_admin_report_sensitivity_valid'),
        'administrative_reports',
        type_='check',
    )
    op.drop_constraint(
        op.f('ck_administrative_reports_admin_report_code_min_length'),
        'administrative_reports',
        type_='check',
    )
    op.drop_constraint(
        op.f('ck_research_documents_research_doc_sensitivity_valid'),
        'research_documents',
        type_='check',
    )
    op.drop_constraint(
        op.f('ck_research_documents_research_doc_title_min_length'),
        'research_documents',
        type_='check',
    )
    op.drop_constraint(
        op.f('ck_protected_resources_protected_resource_sensitivity_valid'),
        'protected_resources',
        type_='check',
    )
    op.drop_constraint(
        op.f('ck_decision_logs_valid_decision_outcome'),
        'decision_logs',
        type_='check',
    )
    op.drop_constraint(
        op.f('ck_decision_logs_decision_risk_score_range'),
        'decision_logs',
        type_='check',
    )

    for table_name, col_name in (
        ('decision_logs', 'evaluated_at'),
        ('audit_events', 'occurred_at'),
        ('policy_audit_logs', 'changed_at'),
        ('device_posture_history', 'assessed_at'),
        ('user_sessions', 'issued_at'),
    ):
        op.alter_column(
            table_name,
            col_name,
            existing_type=sa.DateTime(timezone=True),
            server_default=None,
            existing_nullable=False,
        )

    op.drop_index('ix_user_sessions_user_id_is_revoked', table_name='user_sessions')
    op.drop_index('ix_devices_owner_id_registration_status', table_name='devices')
    op.drop_index('ix_decision_logs_user_id_evaluated_at', table_name='decision_logs')
    op.drop_index('ix_decision_logs_session_id_evaluated_at', table_name='decision_logs')
    op.drop_index('ix_audit_events_actor_user_id_occurred_at', table_name='audit_events')

"""Initial policy catalogue seeding ADMIN, RESEARCHER, and STUDENT policies."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.policies.models import AccessPolicy, PolicyAuditLog
from app.schemas.identity import RoleName
from app.schemas.zero_trust import DecisionOutcome, NetworkZone

INITIAL_POLICY_CATALOGUE: list[dict] = [
    {
        "policy_id": "POL-LAB-NOTES-READ",
        "policy_name": "Lab Notes Read Access",
        "description": "Allow authenticated users on compliant devices to read internal lab notes.",
        "subject_conditions": {
            "roles": [RoleName.STUDENT.value, RoleName.RESEARCHER.value, RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "lab-notes",
        "allowed_actions": ["read"],
        "context_conditions": {
            "allowed_network_zones": [
                NetworkZone.CAMPUS_LAN.value,
                NetworkZone.APPROVED_VPN.value,
            ],
            "step_up_network_zones": [NetworkZone.EXTERNAL_UNTRUSTED.value],
            "allowed_utc_hours": [0, 24],
        },
        "risk_threshold": 40,
        "deny_risk_threshold": 70,
        "require_mfa": False,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 10,
        "is_enabled": True,
    },
    {
        "policy_id": "POL-LAB-NOTES-WRITE",
        "policy_name": "Lab Notes Write Access",
        "description": "Allow researchers and admins on trusted networks to write lab notes.",
        "subject_conditions": {
            "roles": [RoleName.RESEARCHER.value, RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "lab-notes",
        "allowed_actions": ["write"],
        "context_conditions": {
            "allowed_network_zones": [
                NetworkZone.CAMPUS_LAN.value,
                NetworkZone.APPROVED_VPN.value,
            ],
            "step_up_network_zones": [],
            "allowed_utc_hours": [6, 22],
        },
        "risk_threshold": 40,
        "deny_risk_threshold": 70,
        "require_mfa": False,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 20,
        "is_enabled": True,
    },
    {
        "policy_id": "POL-DATASETS-READ",
        "policy_name": "Confidential Datasets Read Access",
        "description": "Allow MFA-verified researchers and admins to read confidential datasets.",
        "subject_conditions": {
            "roles": [RoleName.RESEARCHER.value, RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "research-datasets",
        "allowed_actions": ["read"],
        "context_conditions": {
            "allowed_network_zones": [
                NetworkZone.CAMPUS_LAN.value,
                NetworkZone.APPROVED_VPN.value,
            ],
            "step_up_network_zones": [],
            "allowed_utc_hours": [6, 22],
        },
        "risk_threshold": 40,
        "deny_risk_threshold": 70,
        "require_mfa": True,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 30,
        "is_enabled": True,
    },
    {
        "policy_id": "POL-DATASETS-UPLOAD",
        "policy_name": "Confidential Datasets Upload Access",
        "description": "Allow MFA-verified researchers and admins to upload confidential datasets.",
        "subject_conditions": {
            "roles": [RoleName.RESEARCHER.value, RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "research-datasets",
        "allowed_actions": ["upload"],
        "context_conditions": {
            "allowed_network_zones": [
                NetworkZone.CAMPUS_LAN.value,
                NetworkZone.APPROVED_VPN.value,
            ],
            "step_up_network_zones": [],
            "allowed_utc_hours": [6, 22],
        },
        "risk_threshold": 40,
        "deny_risk_threshold": 70,
        "require_mfa": True,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 40,
        "is_enabled": True,
    },
    {
        "policy_id": "POL-DATASETS-DELETE",
        "policy_name": "Confidential Datasets Delete Access",
        "description": "Allow MFA-verified admins on campus LAN to delete datasets.",
        "subject_conditions": {
            "roles": [RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "research-datasets",
        "allowed_actions": ["delete"],
        "context_conditions": {
            "allowed_network_zones": [NetworkZone.CAMPUS_LAN.value],
            "step_up_network_zones": [],
            "allowed_utc_hours": [8, 20],
        },
        "risk_threshold": 30,
        "deny_risk_threshold": 60,
        "require_mfa": True,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 50,
        "is_enabled": True,
    },
    {
        "policy_id": "POL-POLICY-ADMIN-READ",
        "policy_name": "Policy Administration Read Access",
        "description": "Allow MFA-verified admins to review policy catalogue and audit records.",
        "subject_conditions": {
            "roles": [RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "policy-admin",
        "allowed_actions": ["read"],
        "context_conditions": {
            "allowed_network_zones": [
                NetworkZone.CAMPUS_LAN.value,
                NetworkZone.APPROVED_VPN.value,
            ],
            "step_up_network_zones": [],
            "allowed_utc_hours": [6, 22],
        },
        "risk_threshold": 30,
        "deny_risk_threshold": 60,
        "require_mfa": True,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 60,
        "is_enabled": True,
    },
    {
        "policy_id": "POL-POLICY-ADMIN-WRITE",
        "policy_name": "Policy Administration Mutate Access",
        "description": "Allow MFA-verified admins on campus LAN to administer Zero Trust policies.",
        "subject_conditions": {
            "roles": [RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "policy-admin",
        "allowed_actions": ["administer"],
        "context_conditions": {
            "allowed_network_zones": [NetworkZone.CAMPUS_LAN.value],
            "step_up_network_zones": [],
            "allowed_utc_hours": [8, 20],
        },
        "risk_threshold": 30,
        "deny_risk_threshold": 60,
        "require_mfa": True,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 70,
        "is_enabled": True,
    },
    {
        "policy_id": "POL-DOCS-READ",
        "policy_name": "Research Documents Read Access",
        "description": (
            "Allow MFA-verified researchers and admins with compliant devices "
            "to read confidential research documents."
        ),
        "subject_conditions": {
            "roles": [RoleName.RESEARCHER.value, RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "research-documents",
        "allowed_actions": ["read"],
        "context_conditions": {
            "allowed_network_zones": [
                NetworkZone.CAMPUS_LAN.value,
                NetworkZone.APPROVED_VPN.value,
            ],
            "step_up_network_zones": [],
            "allowed_utc_hours": [6, 22],
        },
        "risk_threshold": 40,
        "deny_risk_threshold": 70,
        "require_mfa": True,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 80,
        "is_enabled": True,
    },
    {
        "policy_id": "POL-DOCS-UPLOAD",
        "policy_name": "Research Documents Upload Access",
        "description": (
            "Allow MFA-verified researchers and admins on trusted networks "
            "to upload confidential research documents."
        ),
        "subject_conditions": {
            "roles": [RoleName.RESEARCHER.value, RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "research-documents",
        "allowed_actions": ["upload"],
        "context_conditions": {
            "allowed_network_zones": [
                NetworkZone.CAMPUS_LAN.value,
                NetworkZone.APPROVED_VPN.value,
            ],
            "step_up_network_zones": [],
            "allowed_utc_hours": [6, 22],
        },
        "risk_threshold": 40,
        "deny_risk_threshold": 70,
        "require_mfa": True,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 90,
        "is_enabled": True,
    },
    {
        "policy_id": "POL-DOCS-DELETE",
        "policy_name": "Research Documents Delete Access",
        "description": "Allow MFA-verified admins on campus LAN to delete research documents.",
        "subject_conditions": {
            "roles": [RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "research-documents",
        "allowed_actions": ["delete"],
        "context_conditions": {
            "allowed_network_zones": [NetworkZone.CAMPUS_LAN.value],
            "step_up_network_zones": [],
            "allowed_utc_hours": [8, 20],
        },
        "risk_threshold": 30,
        "deny_risk_threshold": 60,
        "require_mfa": True,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 100,
        "is_enabled": True,
    },
    {
        "policy_id": "POL-ADMIN-REPORTS-READ",
        "policy_name": "Administrative Reports Read Access",
        "description": (
            "Restrict reading administrative reports to MFA-verified admins on campus LAN."
        ),
        "subject_conditions": {
            "roles": [RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "admin-reports",
        "allowed_actions": ["read"],
        "context_conditions": {
            "allowed_network_zones": [NetworkZone.CAMPUS_LAN.value],
            "step_up_network_zones": [],
            "allowed_utc_hours": [8, 20],
        },
        "risk_threshold": 30,
        "deny_risk_threshold": 60,
        "require_mfa": True,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 110,
        "is_enabled": True,
    },
    {
        "policy_id": "POL-ADMIN-REPORTS-CREATE",
        "policy_name": "Administrative Reports Create Access",
        "description": (
            "Restrict creating administrative reports to MFA-verified admins on campus LAN."
        ),
        "subject_conditions": {
            "roles": [RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "admin-reports",
        "allowed_actions": ["create"],
        "context_conditions": {
            "allowed_network_zones": [NetworkZone.CAMPUS_LAN.value],
            "step_up_network_zones": [],
            "allowed_utc_hours": [8, 20],
        },
        "risk_threshold": 30,
        "deny_risk_threshold": 60,
        "require_mfa": True,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 120,
        "is_enabled": True,
    },
    {
        "policy_id": "POL-USER-MGMT-READ",
        "policy_name": "User Management View Records Access",
        "description": (
            "Allow MFA-verified admins on campus LAN to view sanitized user records."
        ),
        "subject_conditions": {
            "roles": [RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "user-management",
        "allowed_actions": ["read"],
        "context_conditions": {
            "allowed_network_zones": [NetworkZone.CAMPUS_LAN.value],
            "step_up_network_zones": [],
            "allowed_utc_hours": [8, 20],
        },
        "risk_threshold": 30,
        "deny_risk_threshold": 60,
        "require_mfa": True,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 130,
        "is_enabled": True,
    },
    {
        "policy_id": "POL-USER-MGMT-MANAGE",
        "policy_name": "User Management Administrative Operations Access",
        "description": (
            "Restrict user account management operations to MFA-verified admins on campus LAN."
        ),
        "subject_conditions": {
            "roles": [RoleName.ADMIN.value],
            "attributes": {},
        },
        "device_conditions": {"require_registered": True, "require_compliant": True},
        "resource": "user-management",
        "allowed_actions": ["manage"],
        "context_conditions": {
            "allowed_network_zones": [NetworkZone.CAMPUS_LAN.value],
            "step_up_network_zones": [],
            "allowed_utc_hours": [8, 20],
        },
        "risk_threshold": 25,
        "deny_risk_threshold": 55,
        "require_mfa": True,
        "decision": DecisionOutcome.PERMIT.value,
        "priority": 140,
        "is_enabled": True,
    },
]


def seed_default_policies(db: Session) -> list[AccessPolicy]:
    """Ensure the baseline ADMIN, RESEARCHER, and STUDENT policies exist in PostgreSQL."""
    seeded: list[AccessPolicy] = []
    for entry in INITIAL_POLICY_CATALOGUE:
        existing = db.scalar(
            select(AccessPolicy).where(AccessPolicy.policy_id == entry["policy_id"])
        )
        if existing is None:
            policy = AccessPolicy(**entry)
            db.add(policy)
            db.flush()
            db.add(
                PolicyAuditLog(
                    policy_db_id=policy.id,
                    policy_id=policy.policy_id,
                    actor_user_id=None,
                    change_type="SEED",
                    outcome="PERMIT",
                    reason_code="INITIAL_CATALOGUE_SEEDED",
                    before_state=None,
                    after_state=entry,
                )
            )
            seeded.append(policy)
        else:
            seeded.append(existing)
    db.flush()
    return seeded


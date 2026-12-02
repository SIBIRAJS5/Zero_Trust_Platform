"""Idempotent baseline seed helper for built-in roles and resource-action permissions."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.identity.models import Permission, Role, RoleName, RolePermission

DEFAULT_ROLES: dict[RoleName, str] = {
    RoleName.ADMIN: "Platform administrator responsible for policy governance and audit review.",
    RoleName.RESEARCHER: (
        "University researcher authorized for approved dataset and lab operations."
    ),
    RoleName.STUDENT: "Student researcher with least-privilege access to internal lab resources.",
}

DEFAULT_PERMISSIONS: list[tuple[str, str, str]] = [
    ("research-datasets", "read", "Read confidential research datasets"),
    ("research-datasets", "upload", "Upload new research datasets"),
    ("research-datasets", "delete", "Delete research datasets"),
    ("lab-notes", "read", "Read internal laboratory notes"),
    ("lab-notes", "write", "Create or update internal laboratory notes"),
    ("policy-admin", "read", "Read Zero Trust policies and explainable decision logs"),
    ("policy-admin", "administer", "Create, update, or disable Zero Trust access policies"),
    ("research-documents", "read", "Read and download confidential research documents"),
    ("research-documents", "upload", "Upload confidential research documents"),
    ("research-documents", "delete", "Delete confidential research documents"),
    ("admin-reports", "read", "Read restricted administrative security and compliance reports"),
    ("admin-reports", "create", "Generate new restricted administrative reports"),
    ("user-management", "read", "View user records in the User Management API"),
    ("user-management", "manage", "Perform administrative user-management operations"),
]

DEFAULT_ROLE_PERMISSION_MAP: dict[RoleName, set[tuple[str, str]]] = {
    RoleName.ADMIN: {
        ("research-datasets", "read"),
        ("research-datasets", "upload"),
        ("research-datasets", "delete"),
        ("lab-notes", "read"),
        ("lab-notes", "write"),
        ("policy-admin", "read"),
        ("policy-admin", "administer"),
        ("research-documents", "read"),
        ("research-documents", "upload"),
        ("research-documents", "delete"),
        ("admin-reports", "read"),
        ("admin-reports", "create"),
        ("user-management", "read"),
        ("user-management", "manage"),
    },
    RoleName.RESEARCHER: {
        ("research-datasets", "read"),
        ("research-datasets", "upload"),
        ("lab-notes", "read"),
        ("lab-notes", "write"),
        ("research-documents", "read"),
        ("research-documents", "upload"),
    },
    RoleName.STUDENT: {
        ("lab-notes", "read"),
    },
}


def seed_default_roles_and_permissions(db: Session) -> dict[RoleName, Role]:
    """Ensure ADMIN, RESEARCHER, STUDENT roles and baseline permissions exist."""
    roles_by_name: dict[RoleName, Role] = {}
    for role_name, description in DEFAULT_ROLES.items():
        role = db.scalar(select(Role).where(Role.name == role_name.value))
        if role is None:
            role = Role(name=role_name.value, description=description, is_system=True)
            db.add(role)
            db.flush()
        roles_by_name[role_name] = role

    perms_by_key: dict[tuple[str, str], Permission] = {}
    for resource, action, description in DEFAULT_PERMISSIONS:
        perm = db.scalar(
            select(Permission).where(
                Permission.resource == resource,
                Permission.action == action,
            )
        )
        if perm is None:
            perm = Permission(resource=resource, action=action, description=description)
            db.add(perm)
            db.flush()
        perms_by_key[(resource, action)] = perm

    for role_name, allowed_keys in DEFAULT_ROLE_PERMISSION_MAP.items():
        role = roles_by_name[role_name]
        for key in allowed_keys:
            perm = perms_by_key[key]
            existing = db.scalar(
                select(RolePermission).where(
                    RolePermission.role_id == role.id,
                    RolePermission.permission_id == perm.id,
                )
            )
            if existing is None:
                db.add(RolePermission(role_id=role.id, permission_id=perm.id))

    db.flush()
    return roles_by_name

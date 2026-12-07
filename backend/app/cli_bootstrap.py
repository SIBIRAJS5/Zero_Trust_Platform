"""Idempotent startup seeding helper for roles, permissions, and default Zero Trust policies."""

from __future__ import annotations

import os

from sqlalchemy import select

from app.authentication.password import hash_password
from app.database.session import get_session_factory
from app.identity.models import RoleName, User
from app.identity.seed import seed_default_roles_and_permissions
from app.policies.seed import seed_default_policies


def seed_baseline() -> None:
    """Seed baseline RBAC roles, permissions, and 14 default Zero Trust policies."""
    db = get_session_factory()()
    try:
        roles = seed_default_roles_and_permissions(db)
        seed_default_policies(db)

        admin_username = os.getenv("BOOTSTRAP_ADMIN_USERNAME", "").strip()
        admin_email = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "").strip()
        admin_password = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "")
        if admin_username and admin_email and len(admin_password) >= 12:
            existing = db.scalar(select(User).where(User.username == admin_username))
            if existing is None:
                db.add(
                    User(
                        username=admin_username,
                        email=admin_email,
                        password_hash=hash_password(admin_password),
                        role_id=roles[RoleName.ADMIN].id,
                        is_active=True,
                    )
                )
        db.commit()
    finally:
        db.close()


if __name__ == "__main__":
    seed_baseline()

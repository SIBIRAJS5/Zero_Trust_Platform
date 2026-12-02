"""Unit and PostgreSQL integration tests for identity models and schemas."""

import uuid
from collections.abc import Generator
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database.connection import get_engine
from app.identity.models import Permission, Role, RoleName, RolePermission, User
from app.identity.seed import seed_default_roles_and_permissions
from app.schemas.identity import (
    AccountStatus,
    PermissionCreate,
    RoleCreate,
    RoleRead,
    UserCreate,
    UserRead,
)

SAMPLE_ARGON2_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHR2YWx1ZQ$hashvalueplaceholder1234567890"
)


@pytest.fixture()
def pg_session() -> Generator[Session, None, None]:
    """Provide an isolated PostgreSQL session rolled back after each test."""
    engine = get_engine()
    connection = engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


# ---------------------------------------------------------------------------
# Pure unit tests: Pydantic schema validation & ORM guardrails
# ---------------------------------------------------------------------------


def test_user_create_schema_validates_and_normalizes_inputs() -> None:
    """Verify UserCreate enforces password strength, lowercases email, and defaults role."""
    payload = UserCreate(
        username="researcher_01",
        email="Researcher.One@University.EDU",
        password="Valid-Lab-Password-2026!",
    )

    assert payload.username == "researcher_01"
    assert payload.email == "researcher.one@university.edu"
    assert payload.role_name == RoleName.STUDENT
    assert payload.password.get_secret_value() == "Valid-Lab-Password-2026!"
    assert "Valid-Lab-Password-2026!" not in repr(payload)


@pytest.mark.parametrize(
    ("kwargs", "field"),
    [
        (
            {
                "username": "ab",
                "email": "user@uni.edu",
                "password": "Valid-Lab-Password-2026!",
            },
            "username",
        ),
        (
            {
                "username": "valid_user",
                "email": "not-an-email",
                "password": "Valid-Lab-Password-2026!",
            },
            "email",
        ),
        (
            {
                "username": "valid_user",
                "email": "user@uni.edu",
                "password": "short",
            },
            "password",
        ),
    ],
)
def test_user_create_schema_rejects_invalid_fields(kwargs: dict, field: str) -> None:
    """Verify invalid username, email, or weak password fails Pydantic validation."""
    with pytest.raises(ValidationError) as exc_info:
        UserCreate(**kwargs)
    assert any(field in err["loc"] for err in exc_info.value.errors())


def test_user_read_schema_never_exposes_sensitive_fields() -> None:
    """Verify UserRead omits password_hash and totp_secret_encrypted."""
    now = datetime.now(UTC)
    role = Role(
        id=uuid.uuid4(),
        name=RoleName.RESEARCHER.value,
        description="Researcher role",
        is_system=True,
        created_at=now,
        updated_at=now,
    )
    user = User(
        id=uuid.uuid4(),
        username="alice_researcher",
        email="alice@university.edu",
        password_hash=SAMPLE_ARGON2_HASH,
        role_id=role.id,
        role=role,
        is_active=True,
        mfa_enabled=True,
        attributes={"department": "cybersecurity"},
        created_at=now,
        updated_at=now,
    )

    serialized = UserRead.model_validate(user).model_dump()

    assert serialized["username"] == "alice_researcher"
    assert serialized["account_status"] == AccountStatus.ACTIVE
    assert "password" not in serialized
    assert "password_hash" not in serialized
    assert "totp_secret_encrypted" not in serialized
    assert SAMPLE_ARGON2_HASH not in repr(user)


def test_role_and_permission_schemas_normalize_and_validate() -> None:
    """Verify RoleCreate uppercases names and PermissionCreate lowercases resource/action."""
    role = RoleCreate(name="researcher", description="Lab researcher")
    perm = PermissionCreate(resource="Research-Datasets", action="READ", description="Read data")

    assert role.name == "RESEARCHER"
    assert perm.resource == "research-datasets"
    assert perm.action == "read"

    with pytest.raises(ValidationError):
        PermissionCreate(resource="x", action="read")


def test_user_model_rejects_short_password_hash_and_tracks_disable_state() -> None:
    """Verify ORM validator blocks plaintext-like short hashes and toggles active state."""
    role_id = uuid.uuid4()
    with pytest.raises(ValueError, match="password_hash"):
        User(
            username="student_01",
            email="student@uni.edu",
            password_hash="plaintext",
            role_id=role_id,
        )

    user = User(
        username="student_01",
        email="student@uni.edu",
        password_hash=SAMPLE_ARGON2_HASH,
        role_id=role_id,
        is_active=True,
    )
    assert user.is_active is True
    assert user.disabled_at is None

    user.disable()
    assert user.is_active is False
    assert user.disabled_at is not None

    user.activate()
    assert user.is_active is True
    assert user.disabled_at is None


# ---------------------------------------------------------------------------
# PostgreSQL 15 persistence, constraint, and relationship tests
# ---------------------------------------------------------------------------


def test_seed_roles_and_least_privilege_permissions(pg_session: Session) -> None:
    """Verify ADMIN, RESEARCHER, and STUDENT roles and permissions seed idempotently."""
    roles_first = seed_default_roles_and_permissions(pg_session)
    roles_second = seed_default_roles_and_permissions(pg_session)

    assert set(roles_first.keys()) == {RoleName.ADMIN, RoleName.RESEARCHER, RoleName.STUDENT}
    assert roles_first[RoleName.ADMIN].id == roles_second[RoleName.ADMIN].id

    pg_session.expire_all()
    admin = pg_session.scalar(select(Role).where(Role.name == RoleName.ADMIN.value))
    researcher = pg_session.scalar(select(Role).where(Role.name == RoleName.RESEARCHER.value))
    student = pg_session.scalar(select(Role).where(Role.name == RoleName.STUDENT.value))

    assert admin is not None and researcher is not None and student is not None

    admin_perms = {(p.resource, p.action) for p in admin.permissions}
    researcher_perms = {(p.resource, p.action) for p in researcher.permissions}
    student_perms = {(p.resource, p.action) for p in student.permissions}

    assert ("policy-admin", "administer") in admin_perms
    assert ("policy-admin", "administer") not in researcher_perms
    assert ("research-datasets", "read") in researcher_perms
    assert ("research-datasets", "read") not in student_perms
    assert student_perms == {("lab-notes", "read")}

    role_read = RoleRead.model_validate(admin)
    assert len(role_read.permissions) == len(admin_perms)


def test_user_persistence_timestamps_and_disabled_account(pg_session: Session) -> None:
    """Verify User creation populates UUID, timestamps, and active/disabled state."""
    roles = seed_default_roles_and_permissions(pg_session)
    user = User(
        username="bob_student",
        email="Bob.Student@University.edu",
        password_hash=SAMPLE_ARGON2_HASH,
        role_id=roles[RoleName.STUDENT].id,
        attributes={"cohort": "2026"},
    )
    pg_session.add(user)
    pg_session.flush()

    assert isinstance(user.id, uuid.UUID)
    assert user.email == "bob.student@university.edu"
    assert user.created_at is not None
    assert user.updated_at is not None
    assert user.is_active is True

    user.disable()
    pg_session.flush()
    user_read = UserRead.model_validate(user)
    assert user_read.is_active is False
    assert user_read.account_status == AccountStatus.DISABLED
    assert user_read.disabled_at is not None


def test_user_uniqueness_constraints_case_insensitive(pg_session: Session) -> None:
    """Verify PostgreSQL rejects duplicate usernames or emails regardless of case."""
    roles = seed_default_roles_and_permissions(pg_session)
    student_role_id = roles[RoleName.STUDENT].id

    user1 = User(
        username="AliceUser",
        email="alice@university.edu",
        password_hash=SAMPLE_ARGON2_HASH,
        role_id=student_role_id,
    )
    pg_session.add(user1)
    pg_session.flush()

    with pg_session.begin_nested():
        dup_username = User(
            username="aliceuser",
            email="different@university.edu",
            password_hash=SAMPLE_ARGON2_HASH,
            role_id=student_role_id,
        )
        pg_session.add(dup_username)
        with pytest.raises(IntegrityError):
            pg_session.flush()

    with pg_session.begin_nested():
        dup_email = User(
            username="another_user",
            email="ALICE@UNIVERSITY.EDU",
            password_hash=SAMPLE_ARGON2_HASH,
            role_id=student_role_id,
        )
        pg_session.add(dup_email)
        with pytest.raises(IntegrityError):
            pg_session.flush()


def test_permission_and_role_permission_constraints_and_cascades(pg_session: Session) -> None:
    """Verify unique resource/action, FK restrict on users, and cascade on RolePermission."""
    roles = seed_default_roles_and_permissions(pg_session)
    researcher_role = roles[RoleName.RESEARCHER]

    # Duplicate (resource, action) rejected
    with pg_session.begin_nested():
        pg_session.add(Permission(resource="lab-notes", action="read"))
        with pytest.raises(IntegrityError):
            pg_session.flush()

    # Duplicate RolePermission link rejected
    existing_link = pg_session.scalar(
        select(RolePermission).where(RolePermission.role_id == researcher_role.id)
    )
    assert existing_link is not None
    with pg_session.begin_nested():
        pg_session.add(
            RolePermission(
                role_id=existing_link.role_id,
                permission_id=existing_link.permission_id,
            )
        )
        with pytest.raises(IntegrityError):
            pg_session.flush()

    # Non-existent role_id FK rejected
    with pg_session.begin_nested():
        pg_session.add(
            User(
                username="orphan_user",
                email="orphan@university.edu",
                password_hash=SAMPLE_ARGON2_HASH,
                role_id=uuid.uuid4(),
            )
        )
        with pytest.raises(IntegrityError):
            pg_session.flush()

    # Deleting a role with an assigned user is restricted
    assigned_user = User(
        username="assigned_researcher",
        email="assigned@university.edu",
        password_hash=SAMPLE_ARGON2_HASH,
        role_id=researcher_role.id,
    )
    pg_session.add(assigned_user)
    pg_session.flush()

    with pg_session.begin_nested():
        pg_session.delete(researcher_role)
        with pytest.raises(IntegrityError):
            pg_session.flush()

    # Deleting an unused role cascades to RolePermission without deleting Permission
    temp_role = Role(name="TEMP_AUDITOR", description="Temporary role", is_system=False)
    perm = pg_session.scalar(
        select(Permission).where(
            Permission.resource == "lab-notes",
            Permission.action == "read",
        )
    )
    assert perm is not None
    pg_session.add(temp_role)
    pg_session.flush()
    link = RolePermission(role_id=temp_role.id, permission_id=perm.id)
    pg_session.add(link)
    pg_session.flush()
    link_id = link.id
    perm_id = perm.id

    pg_session.delete(temp_role)
    pg_session.flush()
    pg_session.expunge_all()

    assert pg_session.get(RolePermission, link_id) is None
    assert pg_session.get(Permission, perm_id) is not None

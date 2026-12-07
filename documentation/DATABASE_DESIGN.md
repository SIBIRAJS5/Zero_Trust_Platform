# Database Design — Zero Trust Network Access Platform

**DBMS:** PostgreSQL 15 (`psycopg==3.3.9`, `SQLAlchemy==2.1.9`, `alembic==1.20.1`)  
**Current Schema Revision:** `0df23ca74649 (head)`  
**Verified Tables:** 15 application tables + `alembic_version`

---

## 1. Entity-Relationship Diagram

```mermaid
erDiagram
    roles ||--o{ users : "assigns role (RESTRICT)"
    roles ||--o{ role_permissions : "has"
    permissions ||--o{ role_permissions : "granted via"

    users ||--o{ user_sessions : "owns (CASCADE)"
    users ||--o| user_mfa_credentials : "enrolls (CASCADE)"
    users ||--o{ devices : "owns (CASCADE)"
    users ||--o{ access_policies : "created_by (SET NULL)"
    users ||--o{ protected_resources : "created_by (SET NULL)"
    users ||--o{ research_documents : "uploaded_by (SET NULL)"
    users ||--o{ administrative_reports : "generated_by (SET NULL)"

    devices ||--o{ device_posture_history : "tracks (CASCADE)"
    access_policies ||--o{ policy_audit_logs : "audits (SET NULL)"

    users ||--o{ audit_events : "actor_user_id (SET NULL)"
    users ||--o{ decision_logs : "user_id (SET NULL)"
    user_sessions ||--o{ decision_logs : "session_id (SET NULL)"
    devices ||--o{ decision_logs : "device_id (SET NULL)"
```

---

## 2. Complete Table Inventory & Security Constraints

### 2.1 Identity & RBAC Domain (`app/identity/models.py`)

| Table | Purpose | Primary Key | Key Columns, Constraints & Indexes |
|---|---|---|---|
| `roles` | Built-in least-privilege roles (`ADMIN`, `RESEARCHER`, `STUDENT`) | `id` (UUID) | `name` (String(50), unique, indexed), `description`, `is_system` (bool). Checks: `name_non_empty`. Unique functional index: `uq_roles_name_upper` (`upper(name)`). |
| `permissions` | Resource-action pairs | `id` (UUID) | `resource` (String(100)), `action` (String(50)), `description`. Unique `(resource, action)` (`uq_permissions_resource_action`), composite index `ix_permissions_resource_action`. |
| `role_permissions` | Role-to-permission join table | `id` (UUID) | `role_id` (FK -> `roles.id` ON DELETE CASCADE), `permission_id` (FK -> `permissions.id` ON DELETE CASCADE). Unique `(role_id, permission_id)`. |
| `users` | User identity & lock state | `id` (UUID) | `username`, `email`, `password_hash` (Argon2id), `role_id` (FK -> `roles.id` ON DELETE RESTRICT), `is_active`, `disabled_at`, `attributes` (JSONB), `mfa_enabled`, `failed_login_attempts`, `locked_until`, `last_login_at`. Case-insensitive unique indexes `uq_users_username_lower`, `uq_users_email_lower`. |

### 2.2 Authentication & MFA Domain (`app/authentication/models.py`)

| Table | Purpose | Primary Key | Key Columns, Constraints & Indexes |
|---|---|---|---|
| `user_sessions` | Revocable server sessions bound to JWT `jti` | `id` (UUID) | `user_id` (FK -> `users.id` ON DELETE CASCADE), `token_jti` (String(64), unique), `issued_at`, `expires_at` (indexed), `is_revoked`, `revoked_at`, `revoked_reason`, `client_ip`, `user_agent`, `last_seen_at`, `mfa_verified_at`, `risk_adjustment` (`0..100` check), `risk_adjustment_reason`. |
| `user_mfa_credentials` | Encrypted TOTP secrets isolated from `users` | `id` (UUID) | `user_id` (FK -> `users.id` ON DELETE CASCADE, unique), `pending_secret_encrypted` (Fernet), `secret_encrypted` (Fernet), `is_enabled`, `enrolled_at`, `last_used_time_step` (BigInteger, anti-replay), `last_verified_at`, `failed_attempts` (`>= 0` check), `locked_until`. |

### 2.3 Device Registry & Posture Domain (`app/devices/models.py`)

| Table | Purpose | Primary Key | Key Columns, Constraints & Indexes |
|---|---|---|---|
| `devices` | Registered endpoints & current posture | `id` (UUID) | `owner_id` (FK -> `users.id` ON DELETE CASCADE), `device_name`, `operating_system`, `registration_status` (`REGISTERED`/`UNREGISTERED`/`REVOKED`), `compliance_status` (`COMPLIANT`/`NON_COMPLIANT`/`UNKNOWN`), `is_simulated` (`true`), `last_assessed_at`. Index: `(owner_id, registration_status)`. |
| `device_posture_history` | Historical transitions of device posture | `id` (UUID) | `device_id` (FK -> `devices.id` ON DELETE CASCADE), `actor_user_id` (FK -> `users.id` ON DELETE SET NULL), `previous_registration_status`, `new_registration_status`, `previous_compliance_status`, `new_compliance_status`, `is_simulated`, `reason`, `assessed_at`. |

### 2.4 Policy Engine & Governance Domain (`app/policies/models.py`)

| Table | Purpose | Primary Key | Key Columns, Constraints & Indexes |
|---|---|---|---|
| `access_policies` | Database-backed Zero Trust policy rules | `id` (UUID) | `policy_id` (unique), `policy_name`, `description`, `subject_conditions` (JSONB), `device_conditions` (JSONB), `resource`, `allowed_actions` (JSONB), `context_conditions` (JSONB), `risk_threshold` (`0..100`), `deny_risk_threshold` (`>= risk_threshold`), `require_mfa`, `decision` (`PERMIT`/`DENY`/`STEP_UP`), `priority` (`>= 1`), `is_enabled`, `version`, `created_by` (FK -> `users.id` SET NULL). |
| `policy_audit_logs` | Before/after snapshots & denied policy changes | `id` (UUID) | `changed_at`, `policy_db_id` (FK -> `access_policies.id` SET NULL), `policy_id`, `actor_user_id` (FK -> `users.id` SET NULL), `change_type`, `outcome`, `reason_code`, `before_state` (JSONB), `after_state` (JSONB). |

### 2.5 Security Audit & Decision Logging Domain (`app/audit/models.py`)

| Table | Purpose | Primary Key | Key Columns, Constraints & Indexes |
|---|---|---|---|
| `audit_events` | Structured telemetry for auth, device, PEP, policy | `id` (UUID) | `occurred_at`, `request_id`, `event_type`, `actor_user_id` (FK SET NULL), `resource_type`, `resource_id`, `action`, `decision`, `reason_code`, `details` (JSONB redacted). ORM listeners forbid UPDATE & DELETE (`AuditImmutabilityError`). |
| `decision_logs` | Explainable per-request PEP/PDP decisions | `id` (UUID) | `evaluated_at`, `request_id`, `user_id` (FK SET NULL), `session_id` (FK SET NULL), `device_id` (FK SET NULL; stored `NULL` when nonexistent device UUID supplied), `resource_id`, `action`, `outcome` (`PERMIT`/`DENY`/`STEP_UP`), `policy_id`, `reason_code`, `risk_score` (`0..100`), `context_summary` (JSONB), `evaluated_inputs` (JSONB). ORM listeners forbid UPDATE & DELETE. |

### 2.6 Protected Resources Domain (`app/resources/models.py`)

| Table | Purpose | Primary Key | Key Columns, Constraints & Indexes |
|---|---|---|---|
| `protected_resources` | Internal lab notes & research dataset entries | `id` (UUID) | `resource_category` (`lab-notes` / `research-datasets`), `title`, `sensitivity` (`public`/`internal`/`confidential`/`restricted`), `content_body`, `file_name`, `created_by_id` (FK SET NULL), `last_accessed_at`. |
| `research_documents` | Metadata for private-vault uploaded documents | `id` (UUID) | `title`, `description`, `original_filename`, `content_type`, `size_bytes` (`>= 0`), `sha256_digest` (64 hex), `sensitivity`, `storage_object_key` (unique opaque `<uuid>.bin` — **never exposed in API schemas**), `uploaded_by_id` (FK SET NULL), `last_accessed_at`. |
| `administrative_reports` | Restricted security & compliance reports | `id` (UUID) | `report_code` (unique), `title`, `report_type`, `sensitivity`, `summary`, `report_payload` (JSONB), `generated_by_id` (FK SET NULL), `last_accessed_at`. |

---

## 3. Data Integrity & Privacy Minimization Design
1. **No Raw Secrets in DB:** Passwords are Argon2id-hashed (`users.password_hash`), TOTP secrets are Fernet-encrypted (`user_mfa_credentials`), and `UserSession` stores an opaque random `token_jti` rather than raw JWT strings.
2. **Audit Integrity & Redaction:** `audit_events` and `decision_logs` register SQLAlchemy `before_update` and `before_delete` hooks raising `AuditImmutabilityError`. Payloads pass through `sanitize_audit_payload()` stripping PII (`email`, `phone`, `ssn`, `gps`, `client_ip`, `user_agent`) and redacting tokens/secrets.
3. **Unknown Device UUID Foreign-Key Safety:** When `X-Device-ID` contains a syntactically valid UUID not present in `devices`, `pipeline.py` sets `DecisionLog.device_id = None` (preventing PostgreSQL FK `IntegrityError`) while recording the attempted `device_id` inside `evaluated_inputs`.

---

## 4. Alembic Migration Lineage

Applied cleanly across 12 migrations (`alembic upgrade head` -> `0df23ca74649 (head)`):
1. `c5b83865ad61` — Create `roles`, `permissions`, `role_permissions`, `users`
2. `7ddd764d0b2e` — Create `user_sessions`
3. `6b5d09abc608` — Create `user_mfa_credentials` and session MFA timestamp
4. `5aef5b16ccb6` — Create `devices` and `audit_events`
5. `ce6eac8e104f` — Add `REVOKED` device registration check constraint
6. `1333cbedbf6a` — Create `protected_resources`
7. `8c541a0e8c95` — Create `decision_logs`
8. `198b54b75ff2` — Create `access_policies` and `policy_audit_logs`
9. `2d8bc9c064c3` — Add session `risk_adjustment` & `risk_adjustment_reason`
10. `25ecb9c4486e` — Add `research_documents` and `administrative_reports`
11. `a1514ccfa6ff` — Add `audit_events.request_id` & `decision_logs` columns
12. `bf2cd447c73b` — Harden schema constraints, indexes, and timestamps
13. `0df23ca74649` — Initial baseline head verification revision


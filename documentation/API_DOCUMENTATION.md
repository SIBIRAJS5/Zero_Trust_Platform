# API Documentation — Zero Trust Network Access Platform

**Base Prefix:** `/api/v1` (configured via `API_V1_PREFIX`)  
**Interactive Docs (non-production):** `/docs` (Swagger UI), `/redoc`

---

## 1. Authentication Transports & Headers

1. **Bearer JWT Mode:** Send `Authorization: Bearer <access_token>`.
2. **Cookie + CSRF Mode (SPA Default):**
   - `POST /api/v1/auth/login` sets cookies when header `X-Auth-Transport: cookie` or an `Origin` header is present:
     - `ztna_access_token` (`HttpOnly`, `SameSite=Lax`, `Secure=true` in production)
     - `ztna_csrf_token` (readable by JS Axios client)
   - Unsafe HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) using cookie authentication **must** include matching `X-CSRF-Token: <ztna_csrf_token>` or receive `403 CSRF_VALIDATION_FAILED`.
3. **Device Binding Header:** Protected resource requests pass `X-Device-ID: <device_uuid>`.
4. **Lab Network Zone Simulation Header:** Non-production environments (`allow_simulated_network_header=True`) accept `X-Lab-Network-Zone` (`campus_lan` | `approved_vpn` | `external_untrusted` | `unknown`).
5. **Untrusted Headers Ignored:** `X-User-Role`, `X-Authorized`, `X-Risk-Score`, `X-Device-Compliance`, and geolocation headers are ignored.

### Standardized Error Schema (`ErrorResponse`)
```json
{
  "error_code": "ACCESS_DENIED | STEP_UP_REQUIRED | AUTHENTICATION_FAILED | ...",
  "message": "Sanitized human-readable message",
  "request_id": "uuid-or-correlation-id",
  "timestamp": "2026-12-01T00:00:00Z",
  "details": {}
}
```

---

## 2. Health & Readiness Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | Public | Liveness status + PostgreSQL check (`ok` / `degraded`) |
| `GET` | `/health/db` | Public | Strict DB check (`200` or `503 SERVICE_UNAVAILABLE`) |
| `GET` | `/api/v1/status` | Public | API v1 metadata |

---

## 3. Authentication, MFA & Session Endpoints (`/api/v1/auth`)

| Method | Path | Auth / Guard | Description & Key Status Codes |
|---|---|---|---|
| `POST` | `/auth/register` | Public + rate limit (`register`) | Creates user with server-enforced `STUDENT` role (`201`, `409`) |
| `POST` | `/auth/login` | Public + rate limit (`login`) | Verifies Argon2id password, creates `UserSession`, issues JWT/cookies (`200`, `401`, `429`) |
| `POST` | `/auth/logout` | Authenticated (`CurrentPrincipal`) | Revokes active session immediately & clears cookies (`200`, `401`) |
| `GET` | `/auth/me` | Authenticated | Returns server-loaded `user`, `session_id`, `role`, `permissions`, `mfa_verified` |
| `GET` | `/auth/mfa/status` | Authenticated | Non-secret MFA enrollment & session verification status |
| `POST` | `/auth/mfa/enroll` | Authenticated | Generates Base32 secret (encrypted pending), provisioning URI, QR PNG base64 |
| `POST` | `/auth/mfa/enable` | Authenticated + rate limit | Verifies first TOTP OTP, activates MFA, marks session verified (`200`, `400`, `401`) |
| `POST` | `/auth/mfa/verify` | Authenticated + rate limit | Verifies TOTP with replay prevention (`last_used_time_step`), elevates session (`200`, `401`) |
| `GET` | `/auth/sessions` | Authenticated | Lists caller's server-side sessions (omits `token_jti`) |
| `POST` | `/auth/sessions/{session_id}/revoke` | Authenticated (owner or `ADMIN`) | Revokes target session immediately |
| `GET` | `/auth/decisions` | Authenticated | Lists `DecisionLog` entries scoped strictly to caller (`user_id == principal.user.id`) |
| `POST` | `/auth/sessions/{session_id}/risk` | `ADMIN` (`require_admin`) | Sets simulated session `risk_adjustment` (`0..100`) & optionally invalidates MFA |
| `POST` | `/auth/users/{user_id}/disable` | `ADMIN` (`require_admin`) | Disables user account and revokes all active sessions |
| `POST` | `/auth/users/{user_id}/enable` | `ADMIN` (`require_admin`) | Re-enables user account |

---

## 4. Device Registration & Simulated Posture (`/api/v1/devices`)

| Method | Path | Auth / Guard | Description |
|---|---|---|---|
| `POST` | `/devices/register` | Authenticated | Registers device bound to caller (`registration_status=REGISTERED`, `compliance_status=UNKNOWN`) (`201`) |
| `GET` | `/devices` | Authenticated | Lists devices owned by caller |
| `GET` | `/devices/all` | `ADMIN` (`require_admin`) | Lists all devices |
| `GET` | `/devices/{device_id}` | Owner or `ADMIN` | Inspects device record (`403` for other users, `404`) |
| `GET` | `/devices/{device_id}/history` | Owner or `ADMIN` | Lists `DevicePostureHistory` state transitions |
| `PATCH` | `/devices/{device_id}/posture` | `ADMIN` enforced in service | Updates simulated compliance/registration state + audit (`403` for non-admins) |
| `POST` | `/devices/{device_id}/unregister` | Owner or `ADMIN` | Sets `UNREGISTERED` + resets compliance to `UNKNOWN` |

---

## 5. Protected Resources (All 20 Routes Enforced by `enforce_zero_trust` PEP)

Every endpoint below executes the 9-step authorization pipeline and requires internal signed `pep_grant` assertions before service execution (`200`/`201`/`204` on `PERMIT`; `401` on invalid auth; `403 STEP_UP_REQUIRED` or `403 ACCESS_DENIED` on `STEP_UP`/`DENY`).

### 5.1 Lab Notes & Datasets (`/api/v1/resources`)
- `GET /resources/lab-notes` -> PEP `("lab-notes", "read")`
- `POST /resources/lab-notes` -> PEP `("lab-notes", "write")`
- `GET /resources/datasets` -> PEP `("research-datasets", "read")`
- `GET /resources/datasets/{item_id}/download` -> PEP `("research-datasets", "read")`
- `POST /resources/datasets` -> PEP `("research-datasets", "upload")`
- `DELETE /resources/datasets/{item_id}` -> PEP `("research-datasets", "delete")`

### 5.2 Research Documents (`/api/v1/research-documents`)
- `GET /research-documents` -> PEP `("research-documents", "read")` (omits `storage_object_key`)
- `GET /research-documents/{document_id}` -> PEP `("research-documents", "read")`
- `GET /research-documents/{document_id}/download` -> PEP `("research-documents", "read")` (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`)
- `POST /research-documents` -> PEP `("research-documents", "upload")` (multipart upload with strict filename sanitization -> `400 INVALID_UPLOAD_FILENAME` on traversal)
- `DELETE /research-documents/{document_id}` -> PEP `("research-documents", "delete")`

### 5.3 Administrative Reports (`/api/v1/admin-reports`)
- `GET /admin-reports` -> PEP `("admin-reports", "read")`
- `GET /admin-reports/{report_id}` -> PEP `("admin-reports", "read")`
- `POST /admin-reports` -> PEP `("admin-reports", "create")`

### 5.4 Protected User Management (`/api/v1/users`)
- `GET /users` -> PEP `("user-management", "read")`
- `GET /users/{user_id}` -> PEP `("user-management", "read")`
- `PATCH /users/{user_id}/role` -> PEP `("user-management", "manage")` (revokes target sessions)
- `POST /users/{user_id}/disable` -> PEP `("user-management", "manage")`
- `POST /users/{user_id}/enable` -> PEP `("user-management", "manage")`
- `PATCH /users/{user_id}/attributes` -> PEP `("user-management", "manage")`

---

## 6. Administrator Governance, Policies & Audit (`/api/v1/admin`, `/policies`, `/audit`)

| Method | Path | Guard | Description |
|---|---|---|---|
| `POST` | `/admin/reauthenticate` | `ADMIN` (`require_verified_admin`) | Verifies password (+ TOTP if MFA enabled) to unlock 300s sensitive-action window |
| `GET` | `/admin/users`, `/admin/users/{id}` | `ADMIN` | List/inspect sanitized user records |
| `PATCH` | `/admin/users/{id}/role` | `ADMIN` + Reauth (`AdminSensitivePrincipal`) | Updates role & revokes active target sessions (`403 REAUTHENTICATION_REQUIRED` if stale) |
| `POST` | `/admin/users/{id}/disable`, `/enable` | `ADMIN` + Reauth | Disables/enables user account |
| `GET` | `/admin/devices` | `ADMIN` | Lists all registered devices |
| `PATCH` | `/admin/devices/{id}/posture` | `ADMIN` + Reauth | Updates simulated compliance/registration status |
| `GET` | `/admin/policies`, `/admin/policies/{id}`, `/admin/policies/audit-logs` | `ADMIN` | Inspects database policies and policy change logs |
| `POST` | `/admin/policies`, `PATCH /admin/policies/{id}`, `POST .../activate`, `.../deactivate` | `ADMIN` + Reauth | Creates, updates, enables, disables policies with before/after audit snapshots |
| `GET` | `/admin/decisions`, `/admin/decisions/{id}` | `ADMIN` | Query filterable `DecisionLog` records |
| `GET` | `/admin/audit-events`, `/admin/audit-events/{id}` | `ADMIN` | Query filterable `AuditEvent` records |
| `GET` | `/admin/sessions`, `POST /admin/sessions/{id}/revoke`, `/users/{id}/revoke-sessions` | `ADMIN` (+ Reauth for revocations) | Inspect & revoke sessions |
| `GET/POST/PATCH` | `/policies*` *(legacy router)* | `Authenticated` -> `assert_policy_admin` | Same policy service, **without `require_admin_sensitive`** step-up reauth check *(noted in `SECURITY_LIMITATIONS.md`)* |
| `GET` | `/audit/decisions*`, `/audit/events*` | `_require_audit_admin` | Standalone admin audit inspection endpoints |


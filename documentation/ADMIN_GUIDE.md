# Administrator Guide — Zero Trust Network Access Platform

**Target Audience:** Users holding the server-side `ADMIN` role managing identities, simulated device posture, policies, risk telemetry, and security audits.

---

## 1. Security Model & Step-Up Reauthentication

- Every `/api/v1/admin/*` route verifies your database-backed `ADMIN` role on the server via `require_verified_admin`.
- High-risk mutations (role updates, account disablement/re-enablement, session revocation, simulated device compliance updates, and policy creation/modification/activation) require **fresh administrator step-up reauthentication** (`require_admin_sensitive`, valid for `300 seconds`).
- When a sensitive action receives `403 REAUTHENTICATION_REQUIRED`, the React console opens the **Admin Reauthentication Modal** prompting for your current password (and current 6-digit TOTP code if MFA is enabled on your admin account) via `POST /api/v1/admin/reauthenticate`.

---

## 2. Admin Console Pages (`/admin/*`)

### 2.1 Admin Overview (`/admin/overview`)
- Aggregates live counts from backend endpoints: registered users, registered devices, active policies, recent decisions (`PERMIT`/`STEP_UP`/`DENY` split), and recent audit events.

### 2.2 User Management (`/admin/users`)
- View all registered users (`GET /api/v1/admin/users`) and inspect/manage sessions (`GET /api/v1/admin/sessions`).
- **Promote / Change Roles (`PATCH /admin/users/{id}/role`):** Assign `STUDENT`, `RESEARCHER`, or `ADMIN` with a mandatory reason. Automatically **revokes all existing active sessions** for that user so new permissions require fresh authentication.
- **Contain Compromised Accounts (`POST /admin/users/{id}/disable` & `/enable`):** Disabling an account immediately terminates all active sessions and blocks future logins (`401`).
- **Revoke Sessions (`POST /admin/users/{id}/revoke-sessions` or `/admin/sessions/{id}/revoke`):** Terminates active sessions immediately.

### 2.3 Device Management (`/admin/devices`)
- View all registered devices across users (`GET /api/v1/admin/devices`).
- **Simulate Posture Changes (`PATCH /admin/devices/{id}/posture`):** Set `COMPLIANT`, `NON_COMPLIANT`, or `UNKNOWN` (and optionally `UNREGISTERED`/`REVOKED`) with an audit reason.
- **Continuous Authorization Demo Tip:** While a user is actively logged in (`T1` allowed), switch their active device to **`NON_COMPLIANT`** (`T2`); their next protected resource request (`T3`) will immediately be denied (`DEVICE_NON_COMPLIANT`) without needing to revoke or recreate their account.

### 2.4 Policy Management (`/admin/policies`)
- View all enabled and disabled policies (`GET /api/v1/admin/policies`) plus before/after change history (`GET /api/v1/admin/policies/audit-logs`).
- **Create Policies (`POST /api/v1/admin/policies`):** Configure `policy_id`, resource, actions, allowed roles, ABAC attributes, device conditions, network zones, UTC hours, MFA requirement, and risk thresholds (`step_up` / `deny`).
- **Update & Toggle Policies (`PATCH /admin/policies/{id}`, `POST .../activate`, `.../deactivate`):** Increments `version` and records `before_state` / `after_state` JSON snapshots in `policy_audit_logs`.
- Note: Deactivating the matching policy for a resource triggers fail-closed `NO_MATCHING_POLICY_DEFAULT_DENY`.

### 2.5 Risk Monitoring (`/admin/risk`)
- Visualizes real `DecisionLog` risk distributions (`LOW 0–30`, `MEDIUM 31–60`, `HIGH 61–100`) and policy outcomes using Recharts.
- Allows testing dynamic session risk escalation (`POST /api/v1/auth/sessions/{id}/risk`) to observe `STEP_UP` and `DENY` transitions on active sessions.

### 2.6 Access Decision Logs (`/admin/decisions`)
- Searchable, filterable view (`outcome`, `resource_id`, `limit`) over `decision_logs`.
- Inspect full explainability metadata (`evaluated_inputs`, `context_summary`, `policy_id`, `reason_code`, `risk_score`, `request_id`).

### 2.7 Security Audit Logs (`/admin/audit-logs`)
- Filterable inspection (`event_type`, `decision`) over `audit_events` recording logins, failed logins, lockouts, MFA events, CSRF rejections, privilege escalation attempts, device posture updates, PEP outcomes, and policy modifications.
- All records are automatically sanitized (no plaintext passwords, complete JWTs, TOTP secrets, or unnecessary PII).


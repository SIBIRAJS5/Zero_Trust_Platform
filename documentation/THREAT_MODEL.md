# Threat Model — Zero Trust Network Access Platform

**Methodology:** STRIDE Threat Modeling (§2.5, §3.6, §4.5 of Faculty Requirements)  
**Scope:** Local laboratory ZTNA prototype (`backend/` FastAPI API + PostgreSQL 15 + `.private_storage/` + `frontend/` React SPA)  
**Mandatory Scenarios Covered (§3.6):** Token theft, session replay, compromised device, policy tampering, privilege escalation, logging failure.

---

## 1. Protected Assets Inventory

| Asset ID | Asset | Security Objective | Storage / Location |
|---|---|---|---|
| **A-01** | Protected Research Documents & Datasets | Confidentiality, Integrity, Controlled Availability | `.private_storage/*.bin`, `protected_resources`, `research_documents` |
| **A-02** | Restricted Administrative Reports & User Directory | Confidentiality, Integrity | `administrative_reports`, `users` |
| **A-03** | Zero Trust Policies & RBAC Role Bindings | Integrity, Availability | `access_policies`, `roles`, `permissions`, `role_permissions` |
| **A-04** | User Credentials & TOTP Secrets | Confidentiality (at rest & in logs) | `users.password_hash` (Argon2id), `user_mfa_credentials.secret_encrypted` (Fernet) |
| **A-05** | Active Sessions, JWTs & Internal PEP Grants | Confidentiality, Integrity, Anti-Replay | `user_sessions`, `HttpOnly` cookie / Bearer header, HS256 `JWT_SECRET_KEY`, `PEP_INTERNAL_SECRET` |
| **A-06** | Security Audit & Access Decision Logs | Integrity, Non-Repudiation, Privacy Minimization | `audit_events`, `decision_logs`, `policy_audit_logs`, `device_posture_history` |

---

## 2. Threat Actors & Entry Points

| Actor | Assumed Capability | Trust Boundary Crossed |
|---|---|---|
| **T-Actor 1: Unauthenticated Network Attacker** | Can send arbitrary HTTP requests, tamper headers/URLs, attempt credential stuffing or direct path traversal. | Client -> Public API Edge |
| **T-Actor 2: Authenticated Ordinary User (`STUDENT` / `RESEARCHER`)** | Holds valid credentials/JWT; may attempt horizontal/vertical privilege escalation, device spoofing, or direct file download bypass. | Client -> Auth/PEP Boundary |
| **T-Actor 3: Possessor of Stolen Token or Compromised Device** | Exfiltrated an unexpired JWT/cookie from a victim endpoint, or endpoint compliance degraded mid-session. | Client -> PEP / Device Posture Boundary |
| **T-Actor 4: Compromised Admin Session / Rogue Insider** | Holds unexpired Admin JWT (possibly without reauthentication) or tries deleting audit records/policies. | Admin Boundary -> Policy/Audit Store |

---

## 3. STRIDE Threat Register (§4.5 Required Structure)

### THREAT-01: Token Theft & XSS Exfiltration (Spoofing / Information Disclosure)
- **Threat Statement:** An attacker steals a victim's JWT via XSS (`localStorage` inspection) or replays a stolen cookie across sessions.
- **Entry Points:** Client browser storage, CSRF cross-origin form POST, stolen Bearer token reuse.
- **Trust Boundary:** Browser / Client <-> FastAPI Auth Edge.
- **Existing Controls:**
  - Frontend stores **zero tokens** in `localStorage` or `sessionStorage` (`frontend/src/api/client.ts`); SPA uses `HttpOnly`, `SameSite=Lax` cookie (`ztna_access_token`) + CSRF double-submit token (`ztna_csrf_token` validated via `hmac.compare_digest` in `authentication/dependencies.py`).
  - Access JWT TTL capped at `10 minutes` (`config.py`) and bound to server-side `UserSession.token_jti`.
  - Session revocation (`/auth/logout`, `/admin/sessions/{id}/revoke`) immediately invalidates stolen tokens.
  - Sensitive resources require device ownership check (`X-Device-ID`) + fresh TOTP MFA + trusted network zone.
- **Risk Rating:** Likelihood: Medium | Impact: High -> **High**
- **Treatment:** Mitigate.
- **Verification:** `test_httponly_cookie_login_csrf_protection_decisions_and_logout`, `ZT-AUTH-004`, `ZT-AUTH-005`, `ZT-DEV-018`.
- **Residual Risk:** If an attacker steals BOTH the `HttpOnly` cookie (within its 10m TTL), CSRF token, AND executes from the victim's own compliant device, access persists until session revocation, expiration, or MFA challenge timeout. In dev HTTP (`127.0.0.1`), `Secure` cookie flag defaults to `False` (`is_cookie_secure()` enables `Secure` only in `production`).

### THREAT-02: Session & OTP Replay Attacks (Spoofing / Elevation of Privilege)
- **Threat Statement:** An attacker replays an intercepted 6-digit TOTP code or reuses a JWT after logout/revocation/expiry.
- **Entry Points:** `POST /api/v1/auth/mfa/verify`, `POST /api/v1/auth/mfa/enable`, protected API headers.
- **Trust Boundary:** External Request -> Session/MFA Validator.
- **Existing Controls:**
  - `verify_totp_with_replay_protection()` (`app/authentication/mfa.py`) tracks `UserMfaCredential.last_used_time_step` and rejects any `candidate_step <= last_used_time_step`, preventing replay within the same 30-second interval or earlier steps.
  - MFA brute force triggers lockout (`mfa_lockout_threshold=5` for `10m`) plus rate limiting.
  - Every JWT checks `jti`, `sid`, `sub`, `is_revoked`, and `expires_at` in PostgreSQL on every request.
- **Risk Rating:** Likelihood: Medium | Impact: High -> **High**
- **Treatment:** Mitigate.
- **Verification:** `ZT-AUTH-005`, `ZT-AUTH-006`, `test_verify_totp_valid_invalid_expired_and_replay_prevention`.
- **Residual Risk:** Repeated concurrent verification requests hitting PostgreSQL without row locking could race unless serialized; `mfa.py` uses `.with_for_update()` (`L180`, `L235`, `L334`) to prevent TOTP step races on PostgreSQL.

### THREAT-03: Compromised or Non-Compliant Endpoint Device (Spoofing / Tampering)
- **Threat Statement:** A user with a stolen or degraded endpoint (malware, disabled disk encryption, stale check, or another user's UUID) attempts to access confidential datasets.
- **Entry Points:** `X-Device-ID` header on protected requests.
- **Trust Boundary:** Client Device -> PEP / `evaluate_device_posture`.
- **Existing Controls:**
  - Every protected request calls `evaluate_device_posture` verifying: (1) valid UUID, (2) device exists, (3) `device.owner_id == user_id`, (4) `registration_status == REGISTERED`, (5) `compliance_status == COMPLIANT`, (6) freshness (`<= 15m` standard, `<= 10m` restricted).
  - Flipping a device to `NON_COMPLIANT` or `UNREGISTERED` mid-session causes immediate `DENY` on the very next request (`T1 -> T2 -> T3`).
  - Client headers like `X-Device-Compliance` are ignored (`context.py`).
- **Risk Rating:** Likelihood: High | Impact: High -> **High**
- **Treatment:** Mitigate (with laboratory simulation disclaimer).
- **Verification:** `ZT-DEV-015`..`ZT-DEV-018`, `ZT-CONT-019`..`ZT-CONT-022`, `test_t1_t2_t3_device_posture_transition_denies_subsequent_resource_request`.
- **Residual Risk:** Device compliance posture is **simulated in PostgreSQL (`is_simulated=True`)** and toggled via admin APIs rather than cryptographically attested via TPM/mTLS/EDR agents.

### THREAT-04: Policy Tampering & Unauthorized Governance Changes (Tampering / Elevation of Privilege)
- **Threat Statement:** An ordinary user (`STUDENT`/`RESEARCHER`) or an un-reauthenticated hijacked admin session attempts to weaken/disable `access_policies` to gain unrestricted access.
- **Entry Points:** `/api/v1/admin/policies*`, `/api/v1/policies*`.
- **Trust Boundary:** User Session -> Administrative Policy Store.
- **Existing Controls:**
  - Non-admins are rejected (`403`) on both `/api/v1/admin/policies*` and `/api/v1/policies*`, logging `UNAUTHORIZED_*` (`PolicyAuditLog`) and `POLICY_MANAGEMENT_DENIED`/`ADMIN_PRIVILEGE_ESCALATION_ATTEMPT` (`AuditEvent`).
  - Mutating routes under `/api/v1/admin/policies*` additionally require fresh step-up reauthentication (`require_admin_sensitive`, `403 REAUTHENTICATION_REQUIRED`).
  - Updates record immutable `before_state` and `after_state` JSON snapshots and increment `version`.
- **Risk Rating:** Likelihood: Medium | Impact: Critical -> **High**
- **Treatment:** Mitigate (Partial on legacy router).
- **Verification:** `ZT-POL-027`..`ZT-POL-030`, `test_admin_endpoints.py`, `test_policies.py`.
- **Residual Risk:** **Confirmed gap:** legacy router `/api/v1/policies*` (`policies/router.py`) checks DB `ADMIN` role via `assert_policy_admin` but does **not** enforce `require_admin_sensitive`. In addition, `PolicyAuditLog` lacks SQLAlchemy ORM immutability listeners (`before_update`/`before_delete`).

### THREAT-05: Privilege Escalation & Direct Resource Access Bypass (Elevation of Privilege / Information Disclosure)
- **Threat Statement:** A user spoofs `X-User-Role: ADMIN`, supplies `X-Authorized: true`, attempts `DELETE` as a Researcher, or tries direct file/path-traversal access to bypass PEP.
- **Entry Points:** HTTP headers, `/api/v1/research-documents`, internal Python service functions, upload filenames (`../../etc/passwd`).
- **Trust Boundary:** External Input / PEP <-> Protected Resource Services & `.private_storage/`.
- **Existing Controls:**
  - Server loads role & permissions exclusively from PostgreSQL; header spoofing triggers `client_role_spoof_attempt` anomaly (`+15` risk) and `ADMIN_PRIVILEGE_ESCALATION_ATTEMPT`.
  - All 20 protected-resource routes enforce `_pep_dependency`.
  - Protected services enforce `verify_pep_assertion()` checking internal HS256 `pep_grant` bound to exact `res` and `act`.
  - Uploaded filenames sanitized via strict regex whitelist (`sanitize_uploaded_filename`); `storage_object_key` omitted from API payloads; no static file mount exists.
- **Risk Rating:** Likelihood: High | Impact: High -> **High**
- **Treatment:** Mitigate.
- **Verification:** `ZT-AUTHZ-008`, `ZT-AUTHZ-009`, `ZT-ENF-031`, `ZT-ENF-033`, `test_protected_resources_suite.py`.
- **Residual Risk:** Collection endpoints (`GET /research-documents`, `GET /resources/datasets`) grant access at role/permission granularity rather than per-document owner ACLs unless constrained by ABAC attributes.

### THREAT-06: Logging Failure, Audit Tampering & Secret/PII Leakage (Repudiation / Information Disclosure)
- **Threat Statement:** Authorization failures go unlogged, attackers alter audit logs to hide tracks, or logs leak plaintext passwords, complete JWTs, Fernet keys, TOTP secrets, or GPS PII.
- **Entry Points:** PEP/Auth exception paths, ORM updates/deletes, error responses, audit APIs.
- **Trust Boundary:** Application Core <-> Audit Store & Admin Viewers.
- **Existing Controls:**
  - `sanitize_audit_payload` (`audit/service.py`) and `_sanitize_value` (`pdp.py`) recursively redact sensitive keys, regex-scrub `eyJ...` JWTs, `Bearer` strings, and `otpauth://` URIs, and drop unnecessary PII (`email`, `phone`, `ssn`, `gps`, `client_ip`, `user_agent`).
  - `AuditEvent` and `DecisionLog` block ORM updates/deletes via `AuditImmutabilityError` (`audit/models.py:L152-154`).
  - Audit endpoints are Admin-only; non-admin calls return `403` and emit `AUDIT_ACCESS_DENIED`.
  - PDP outage inside `pipeline.py` fails closed into `POL-PEP-FAIL-CLOSED` (`risk_score=100`, `DENY`) while still persisting `DecisionLog` and `AuditEvent`.
- **Risk Rating:** Likelihood: Medium | Impact: High -> **Medium**
- **Treatment:** Mitigate.
- **Verification:** `ZT-ENF-032`, `ZT-POL-030`, `test_security_audit_logging.py`.
- **Residual Risk:** If PostgreSQL itself becomes completely unreachable, PEP dependency/health endpoints fail closed (`503`), and DB-backed audit persistence cannot succeed (structured JSON stdout logging still runs when FastAPI error handler logs). PostgreSQL DB-level triggers/role restrictions (`REVOKE UPDATE, DELETE`) are not configured beyond SQLAlchemy ORM listeners.


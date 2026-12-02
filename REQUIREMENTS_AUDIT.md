# Zero Trust Network Access Platform — Independent Security & Requirements Audit

**Audit Date:** 2026-12-01  
**Auditor Role:** Senior Cybersecurity Project Auditor  
**Baseline Requirements Document:** `documentation/requirements/Mindenious_Graduate_Cybersecurity_Major_Project_Requirements.docx` (Version 1.0 — Project B: Zero Trust Network Access and Continuous Authorization)  
**Target Codebase:** `/Users/sibiraj/Projects/zero-trust-platform` (`backend/` FastAPI + PostgreSQL 15; `frontend/` React + TypeScript + Vite)

---

## 1. Executive Audit Verdict

| Audit Dimension | Status | Audit Assessment |
|---|---|---|
| **Core Security Architecture & Controls (`Z-FR-01` – `Z-FR-10`)** | **Implemented & Test-Verified (with Residual Risks)** | All 10 functional/security runtime controls exist in modular Python packages and pass **189/189** automated `pytest` tests and `ruff check` (`All checks passed!`). |
| **Mandatory Zero Trust Principles & Policy Inputs (§3.4, §3.5)** | **Satisfied in Code & Tests** | Explicit PEP/PDP separation, default deny, least privilege, 4 contextual signals, deterministic weighted risk scoring, mid-session posture revocation, and explainable secret-redacted decision logs are operational. |
| **Frontend Integration (`frontend/`)** | **Partially Verified** | TypeScript build (`tsc -b && vite build`) and `oxlint` (0 errors, 1 warning) succeed, and Vite proxy HTTP API flows were tested earlier; **interactive Chrome DOM walkthrough did not run** (`DevToolsActivePort` not enabled) and no frontend unit/E2E test suite exists. |
| **Academic Baseline & Design Artefacts (§1.3, §3.6, §5.2)** | **Incomplete (Documentation & SCM Gaps)** | `README.md` is empty (`0 bytes`), `git` has **0 commits** on `main` (no tagged release), and standalone design documents/diagrams required by §3.6 & §5.2 are missing from `documentation/`. |
| **Production Readiness Claim (§4.11)** | **NOT Production-Ready** | Prototype uses simulated device posture (`is_simulated=True`), optional lab network-zone simulation headers, an in-memory per-process rate limiter, and an un-hardened legacy policy route (`/api/v1/policies`). |

### Observed Verification Commands (Session Evidence)
- **Python runtime:** `Python 3.12.16`
- **Alembic schema head:** `0df23ca74649 (head)` across 15 application tables in PostgreSQL (`zero_trust_db`)
- **Backend lint & tests:** `ruff check app tests` -> `All checks passed!`; `pytest -v --tb=short` -> `189 passed, 1 warning in 26.65s` (0 failed, 0 skipped) across 21 test modules
- **Frontend lint & build:** `npm run lint` (`oxlint`) -> `Found 1 warning and 0 errors`; `npm run build` (`tsc -b && vite build`) -> `built in 304ms`
- **Repository state:** `git log -n 10 --oneline` -> `fatal: your current branch 'main' does not have any commits yet`; `wc -c README.md` -> `0`

---

## 2. Detailed Audit Against Mandatory Requirements (`Z-FR-01` – `Z-FR-10`)

> **Auditor Note on Traceability Tags:** In `backend/tests/test_security_functional_review.py`, some test docstrings used functional-area labels (`Z-FR-01..10`) mapped across authentication/device/resource sub-areas rather than strictly matching the numbered table in §3.3 of the faculty `.docx`. The audit below maps **every requirement strictly to its verbatim §3.3 wording** and cites all supporting test cases accurately.

---

### Requirement `Z-FR-01`
1. **Requirement ID:** `Z-FR-01`
2. **Original Requirement:** *"The system shall provide an identity service or authentication component and at least two protected resources or APIs."* (Acceptance evidence: *Authenticated and unauthenticated flows demonstrated.*)
3. **Implementation Module and File:**
   - Identity & RBAC models/seeding: `backend/app/identity/models.py`, `backend/app/identity/seed.py`
   - Authentication, Argon2id hashing, JWT, sessions, MFA, dependencies: `backend/app/authentication/service.py`, `backend/app/authentication/password.py`, `backend/app/authentication/jwt.py`, `backend/app/authentication/mfa.py`, `backend/app/authentication/dependencies.py`, `backend/app/authentication/router.py`
   - Four PEP-protected resource APIs (> minimum two): `backend/app/resources/router.py` (`lab-notes`, `research-datasets`), `backend/app/resources/documents_router.py` (`research-documents`), `backend/app/resources/reports_router.py` (`admin-reports`), `backend/app/resources/users_router.py` (`user-management`)
   - Frontend Auth UI: `frontend/src/pages/public/LoginPage.tsx`, `RegisterPage.tsx`, `MfaVerificationPage.tsx`
4. **Related API Endpoints:**
   - `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`
   - `GET /api/v1/auth/mfa/status`, `POST /api/v1/auth/mfa/enroll`, `POST /api/v1/auth/mfa/enable`, `POST /api/v1/auth/mfa/verify`
   - `GET/POST /api/v1/resources/lab-notes`, `GET/POST/DELETE /api/v1/resources/datasets*`, `GET/POST/DELETE /api/v1/research-documents*`, `GET/POST /api/v1/admin-reports*`, `GET/PATCH/POST /api/v1/users*`
5. **Associated Database Tables:**
   - `users`, `roles`, `permissions`, `role_permissions`, `user_sessions`, `user_mfa_credentials`, `protected_resources`, `research_documents`, `administrative_reports`
6. **Test Case IDs:**
   - `tests/test_authentication.py`: `test_argon2id_hashing_and_verification`, `test_jwt_generation_and_negative_validation`, `test_register_ignores_client_role_and_hashes_password`, `test_login_session_creation_and_server_side_permission_loading`, `test_generic_login_failure_and_lockout`, `test_account_disablement_revokes_sessions_and_blocks_login`, `test_login_rate_limiting_returns_429`
   - `tests/test_mfa.py`: all 6 tests (`test_totp_secret_provisioning_uri_and_qr_code` .. `test_new_session_requires_mfa_stepup_and_expires_after_ttl`)
   - `tests/test_cookie_csrf_auth.py`: `test_httponly_cookie_login_csrf_protection_decisions_and_logout`
   - `tests/test_protected_resources_suite.py`: all 7 tests
   - `tests/test_security_functional_review.py`: `test_zt_auth_001_valid_login`, `test_zt_auth_002_invalid_password`, `test_zt_auth_003_disabled_account`, `test_zt_auth_007_authentication_rate_limiting`, `test_zt_authz_014_unauthenticated_protected_api_request`
7. **Test Results:** **PASS** (all cited tests pass in full `189 passed` run).
8. **Evidence Available:**
   - Argon2id password hashing + dummy timing verification (`authentication/service.py`); JWT claims (`iss`, `aud`, `sub`, `sid`, `jti`, `typ`, `exp`, `iat`); HttpOnly `SameSite=Lax` cookie + double-submit `X-CSRF-Token` support (`authentication/dependencies.py`, `router.py`); server-enforced default `STUDENT` role on registration; TOTP secrets encrypted with Fernet at rest (`UserMfaCredential`) and replay-protected (`last_used_time_step`).
   - Four distinct resource APIs with real PostgreSQL persistence and private non-web storage (`storage.py`, `.private_storage/`).
9. **Missing Implementation:**
   - **Frontend route/auth UI verification gap:** React pages exist and build (`tsc -b && vite build`), but end-to-end automated Chrome browser execution was not completed (`DevToolsActivePort` unavailable).
10. **Remaining Security Risks:**
    - **In-memory rate limiter:** `AuthRateLimiter` (`authentication/rate_limiter.py`) uses process-local memory keyed only by `request.client.host`; resets on restart, fails to coordinate across multi-worker deployments, and does not rate-limit `POST /api/v1/admin/reauthenticate`.
    - **Login accepts username only (`User.username`):** Consistent UI behavior, but brute-force account lockout relies on correct client IP (`X-Forwarded-For` behind reverse proxies would collapse to proxy IP unless trusted-proxy middleware is configured).

---

### Requirement `Z-FR-02`
1. **Requirement ID:** `Z-FR-02`
2. **Original Requirement:** *"The system shall maintain a policy set based on subject, device, resource, action and context."* (Acceptance evidence: *Machine-readable policy and policy decision records.*)
3. **Implementation Module and File:**
   - Database policy model & validation schemas: `backend/app/policies/models.py`, `backend/app/schemas/policies.py`
   - Seeded catalogue & DB loader: `backend/app/policies/seed.py`, `backend/app/policies/service.py`
   - PDP rule structures & evaluation: `backend/app/schemas/zero_trust.py`, `backend/app/zero_trust/pdp.py`
4. **Related API Endpoints:**
   - `GET/POST/PATCH /api/v1/admin/policies*`, `GET/POST/PATCH /api/v1/policies*`
5. **Associated Database Tables:**
   - `access_policies`, `policy_audit_logs`, `decision_logs`
6. **Test Case IDs:**
   - `tests/test_policies.py`: `test_initial_policy_catalogue_covers_all_roles_and_resources`, `test_malformed_policies_are_rejected`, `test_policy_activation_deactivation_default_deny_and_audit_trail`, `test_role_attribute_conditions_and_deterministic_conflict_resolution`
   - `tests/test_pdp.py`: `test_pdp_permits_compliant_researcher_with_mfa_and_low_risk`, `test_pdp_permits_student_reading_lab_notes_and_admin_policy_write`, `test_pdp_explicit_deny_rule_overrides_allow_and_redacts_secrets`
   - `tests/test_schema_integrity.py`: `test_complete_schema_tables_pks_fks_uniques_indexes_and_checks`, `test_orm_bidirectional_relationships_and_check_constraints`
7. **Test Results:** **PASS**
8. **Evidence Available:**
   - `AccessPolicy` stores JSONB rules (`subject_conditions`, `device_conditions`, `resource`, `allowed_actions`, `context_conditions`, `risk_threshold`, `deny_risk_threshold`, `require_mfa`, `decision`, `priority`, `version`) backed by PostgreSQL `CheckConstraint`s.
   - `seed_default_policies` populates policies covering `lab-notes`, `research-datasets`, `research-documents`, `admin-reports`, `user-management`, and `policy-admin` (note: `DEFAULT_POLICY_CATALOGUE` in `pdp.py` has 15 rules covering read/write/upload/delete/create/manage/administer; `seed.py` seeds all default DB policies).
9. **Missing Implementation:**
   - **Standalone Policy Catalogue & Matrix Design Docs:** Rules exist in Python/JSONB in `policies/seed.py` and `pdp.py`, not as an exported standalone policy-catalogue specification file under `documentation/`.
10. **Remaining Security Risks:**
    - `AccessPolicy` stores `context_conditions`, `subject_conditions`, `device_conditions` as unstructured JSONB columns; runtime schema validation is enforced in Pydantic (`PolicyCreate`/`PolicyUpdate`), not via DB JSON Schema constraints, so manual out-of-band DB edits could inject malformed JSON unless validated on load (`_to_policy_rule` converts and fails closed to PDP error if corrupted).

---

### Requirement `Z-FR-03`
1. **Requirement ID:** `Z-FR-03`
2. **Original Requirement:** *"The system shall implement a Policy Enforcement Point and a Policy Decision Point, whether separate services or clearly separated modules."* (Acceptance evidence: *Architecture and source-code separation demonstrated.*)
3. **Implementation Module and File:**
   - PEP: `backend/app/zero_trust/pep.py` (`enforce_zero_trust`, `PepEnforcementGrant`, `mint_pep_assertion`, `verify_pep_assertion`)
   - Orchestration pipeline (PIP / context / risk / PDP / logging bridge): `backend/app/zero_trust/pipeline.py`
   - PDP (strictly decoupled decision engine; zero FastAPI HTTP interception): `backend/app/zero_trust/pdp.py` (`PolicyDecisionPoint.evaluate`, `evaluate_policy`)
   - Service-layer internal PEP capability verification: `backend/app/resources/service.py`, `documents_service.py`, `reports_service.py`, `users_service.py`
4. **Related API Endpoints:**
   - All 20 protected endpoints under `/api/v1/resources/*`, `/api/v1/research-documents*`, `/api/v1/admin-reports*`, `/api/v1/users*` wire `Depends(enforce_zero_trust(...))`.
5. **Associated Database Tables:**
   - `decision_logs`, `audit_events` (persisted by pipeline/PEP before handler access)
6. **Test Case IDs:**
   - `tests/test_pdp.py`: all 20 unit/policy decision tests (testing `evaluate_policy` completely independent of FastAPI routes)
   - `tests/test_pep_and_resources.py`: `test_every_protected_resource_route_attaches_pep_dependency`, `test_pep_permit_flow_dataset_upload_read_download_and_audit`, `test_pep_fails_closed_on_pdp_exception`, `test_protected_resources_and_files_cannot_bypass_pep`
   - `tests/test_protected_resources_suite.py`: `test_all_three_protected_resource_apis_require_pep_dependency`, `test_private_storage_direct_access_blocked_and_paths_not_exposed`
   - `tests/test_security_functional_review.py`: `test_zt_enf_031_direct_protected_resource_bypass_attempt`, `test_zt_enf_032_pdp_unavailable_fail_closed`, `test_zt_enf_033_pep_enforcement_verification`
7. **Test Results:** **PASS**
8. **Evidence Available:**
   - `pdp.py` has zero FastAPI/Starlette/Request imports; accepts only strongly typed `PdpEvaluationRequest` (`SubjectContext`, `DeviceContext`, `ResourceContext`, `SessionContext`, `EnvironmentContext`) and returns `PdpDecision`.
   - `pep.py` intercepts HTTP requests via FastAPI dependency injection, delegates 9-step evaluation to `pipeline.py`, only mints short-lived HS256 `pep_grant` assertions (`ttl=30s`, bound to `sub`, `sid`, `did`, `res`, `act`, `jti`) on `PERMIT`, and raises HTTP `403` on `STEP_UP` or `DENY`.
   - Resource service functions enforce `verify_pep_assertion(...)` internally, preventing direct Python-call or static-file bypasses (`PEP_BYPASS_REJECTED`).
9. **Missing Implementation:**
   - **Standalone Architecture & Trust-Boundary Diagrams (§3.6):** Code separation is verified, but visual architecture and trust-boundary diagrams are not yet committed in `documentation/`.
10. **Remaining Security Risks:**
    - PEP and PDP run inside the same Python OS process (module separation rather than separate network microservices), meaning process-level compromise affects both. However, §3.3 explicitly permits *"whether separate services or clearly separated modules"*.
    - `_pep_dependency` accepts `evaluate_policy` monkeypatching for outage simulation tests (`pep.py:L170-185`); runtime `pep_internal_secret` must stay strictly distinct from `jwt_secret_key` via deployment configuration (`config.py`).

---

### Requirement `Z-FR-04`
1. **Requirement ID:** `Z-FR-04`
2. **Original Requirement:** *"The system shall evaluate every protected request rather than relying only on initial login."* (Acceptance evidence: *Request-level decision logs.*)
3. **Implementation Module and File:**
   - `backend/app/zero_trust/pep.py` (`enforce_zero_trust`)
   - `backend/app/zero_trust/pipeline.py` (`run_authorization_evaluation_flow` — executes `db.expire_all()`, Steps 1–9 per request, and writes `DecisionLog` + `AuditEvent` per invocation)
4. **Related API Endpoints:**
   - Every protected resource route (`GET/POST/DELETE` across all 20 routes under `/api/v1/resources/*`, `/api/v1/research-documents*`, `/api/v1/admin-reports*`, `/api/v1/users*`)
   - Decision inspection: `GET /api/v1/auth/decisions`, `GET /api/v1/admin/decisions`, `GET /api/v1/audit/decisions`
5. **Associated Database Tables:**
   - `decision_logs`, `audit_events`, `user_sessions`, `devices`, `users`, `access_policies`
6. **Test Case IDs:**
   - `tests/test_authorization_flow.py`: `test_unified_9_step_pipeline_produces_explainable_record`, `test_resource_handler_never_runs_before_authorization_completes`, `test_continuous_end_to_end_transitions_and_admin_audit_api`
   - `tests/test_continuous_authorization.py`: `test_every_protected_request_produces_fresh_decision_record`
   - `tests/test_security_functional_review.py`: `test_zt_cont_019_initially_permitted_request`, `test_zt_cont_021_same_user_requests_another_resource_after_posture_change`, `test_zt_enf_033_pep_enforcement_verification`
7. **Test Results:** **PASS**
8. **Evidence Available:**
   - No login-time capability caching or "allow cookie": `enforce_zero_trust` runs on every HTTP request; `pipeline.py` calls `db.expire_all()` to avoid stale SQLAlchemy session cache; sequential requests within the same authenticated session generate distinct `DecisionLog.id` and `DecisionLog.request_id` rows; `test_resource_handler_never_runs_before_authorization_completes` proves handler code never executes on `DENY`/`STEP_UP`.
9. **Missing Implementation:**
   - Notice administrative `/api/v1/admin/*` management routes (e.g., `/admin/users`, `/admin/devices`, `/admin/audit-events`) use `require_verified_admin` / `require_admin_sensitive` (`admin/dependencies.py`) rather than the 9-step `enforce_zero_trust` PEP+PDP pipeline; protected *resource* APIs (`/users`, `/admin-reports`, `/research-documents`, `/resources/*`) all pass through `enforce_zero_trust`.
10. **Remaining Security Risks:**
    - Re-evaluating 9 steps + PostgreSQL audit commits on every request adds DB write overhead per read (`ACCESS_REQUEST_RECEIVED`, `ZERO_TRUST_ACCESS_DECISION`, `PEP_ENFORCEMENT_OUTCOME`, resource-read audit event), creating potential latency/storage growth under heavy load unless log retention/archival and benchmarks (§4.9) are added.

---

### Requirement `Z-FR-05`
1. **Requirement ID:** `Z-FR-05`
2. **Original Requirement:** *"The system shall apply least-privilege roles or attributes and default deny."* (Acceptance evidence: *Unknown action/resource and insufficient privilege tests fail.*)
3. **Implementation Module and File:**
   - RBAC role-permission matrix: `backend/app/identity/seed.py` (`DEFAULT_ROLE_PERMISSION_MAP`: `STUDENT` -> `lab-notes:read` only; `RESEARCHER` -> read/write/upload without delete or admin permissions; `ADMIN` -> full 14 permissions)
   - PDP default-deny & ABAC evaluation: `backend/app/zero_trust/pdp.py` (`DEFAULT_RESOURCE_CATALOGUE`, `PolicyDecisionPoint.evaluate`, `_subject_matches_attributes`)
   - Policy service ABAC/RBAC matching: `backend/app/policies/service.py`
4. **Related API Endpoints:**
   - All protected endpoints (`/api/v1/resources/*`, `/api/v1/research-documents*`, `/api/v1/admin-reports*`, `/api/v1/users*`) and `/api/v1/admin/*`, `/api/v1/policies*`
5. **Associated Database Tables:**
   - `roles`, `permissions`, `role_permissions`, `users` (`attributes` JSONB), `access_policies`, `decision_logs`
6. **Test Case IDs:**
   - `tests/test_identity_models.py`: `test_seed_roles_and_least_privilege_permissions`
   - `tests/test_pdp.py`: `test_pdp_ignores_client_claimed_role_and_blocks_low_risk_override`, `test_pdp_denies_unknown_resources_and_unknown_actions`, `test_pdp_denies_missing_or_invalid_mandatory_inputs`
   - `tests/test_protected_resources_suite.py`: `test_research_documents_read_upload_and_delete_action_authorization`, `test_admin_reports_restricted_to_authorized_admins`, `test_user_management_action_level_permissions_and_sanitization`, `test_resource_sensitive_decisions_for_same_user`
   - `tests/test_security_functional_review.py`: `test_zt_authz_008_student_accessing_admin_resources`, `test_zt_authz_009_researcher_unauthorized_deletion`, `test_zt_authz_010_unknown_resource`, `test_zt_authz_011_unknown_action`, `test_zt_authz_012_missing_policy`, `test_zt_authz_013_missing_context`
7. **Test Results:** **PASS**
8. **Evidence Available:**
   - Any missing/inactive subject, missing role, invalid session, missing timestamp, out-of-range risk, unknown `resource_id` (`UNKNOWN_OR_MISSING_RESOURCE`), unknown `action` (`UNKNOWN_OR_MISSING_ACTION`), missing/disabled policy (`NO_MATCHING_POLICY_DEFAULT_DENY`), missing device inputs, or missing permission (`INSUFFICIENT_PERMISSION`) deterministically returns `DENY`.
   - `STUDENT` is denied `research-documents` and `admin-reports`; `RESEARCHER` is permitted `research-documents` upload/read but denied `DELETE /research-documents/{id}` and `DELETE /resources/datasets/{id}`; `X-User-Role` client spoofing is ignored and logged.
9. **Missing Implementation:**
   - None at the PDP/PEP enforcement layer.
10. **Remaining Security Risks:**
    - `GET /api/v1/research-documents` and `GET /api/v1/resources/datasets` enforce role/action/posture permissions globally per collection rather than per-owner document ACLs (any `RESEARCHER` with compliant device & MFA can read all uploaded confidential research documents). Multi-tenancy or per-project compartment ABAC attributes must be configured explicitly via policies if stricter isolation is required.

---

### Requirement `Z-FR-06`
1. **Requirement ID:** `Z-FR-06`
2. **Original Requirement:** *"The system shall evaluate at least three context signals, including device compliance, session risk or time/location/network condition."* (Acceptance evidence: *Policy tests that vary each signal.*)
3. **Implementation Module and File:**
   - Context Evaluator (4 distinct context signals): `backend/app/zero_trust/context.py` (`evaluate_context`, `resolve_network_zone`, `get_resource_context_requirements`)
   - Device Posture Evaluator (registration, compliance, ownership, staleness): `backend/app/devices/posture_evaluator.py`
   - Pipeline integration: `backend/app/zero_trust/pipeline.py`
4. **Related API Endpoints:**
   - Evaluated via `enforce_zero_trust` on all 20 protected resource routes; network zone testable via `X-Lab-Network-Zone` (non-production); posture via `/api/v1/devices/*` and `/api/v1/admin/devices/{id}/posture`
5. **Associated Database Tables:**
   - `devices`, `device_posture_history`, `user_sessions`, `access_policies`, `decision_logs`
6. **Test Case IDs:**
   - `tests/test_context_evaluation.py`: all 6 tests (`test_normal_context_evaluation_returns_normal_with_timestamps`, `test_suspicious_context_signals_flagged_accurately`, `test_missing_context_represented_as_unknown_not_safe`, `test_stale_device_posture_and_expired_or_aged_session`, `test_different_resources_enforce_distinct_configurable_context_requirements`, `test_untrusted_frontend_headers_ignored_and_no_personal_geolocation_stored`)
   - `tests/test_device_posture_evaluator.py`: all 13 tests
   - `tests/test_pdp.py`: `test_pdp_denies_untrusted_device_posture_states`, `test_pdp_denies_outside_access_window_bad_network_and_high_risk`
   - `tests/test_security_functional_review.py`: `test_zt_authz_013_missing_context`, `test_zt_dev_015_unregistered_device`, `test_zt_dev_016_non_compliant_device`, `test_zt_dev_017_stale_device_assessment`, `test_zt_dev_018_device_ownership_mismatch`
7. **Test Results:** **PASS** (note: two prior defects in `pipeline.py` found during review — restricted-resource 10-minute staleness mismatch and unknown device UUID FK `IntegrityError` — were fixed and verified passing).
8. **Evidence Available:**
   - Evaluates **4 contextual signals**: (1) Device compliance/registration/ownership/staleness (`evaluate_device_posture`), (2) Session age/status & revocation/expiry (`UserSession`), (3) UTC access window (`_is_within_utc_window` per sensitivity tier), and (4) Controlled source network category (`campus_lan`, `approved_vpn`, `external_untrusted`, `unknown` via IP subnet check without personal GPS/city collection).
   - Missing signals map to `ContextSignalStatus.UNKNOWN` (never `NORMAL`); untrusted client headers (`X-User-Role`, `X-Device-Compliance`, `X-Risk-Score`, `X-Authorized`, geolocation headers) are stripped/ignored.
9. **Missing Implementation:**
   - **Standalone Device Posture Model & Privacy Analysis Documents (§3.6):** Behavior is implemented in Python, not yet documented separately in `documentation/`.
10. **Remaining Security Risks:**
    - `allow_simulated_network_header` defaults to `True` in `config.py:L92`, allowing `X-Lab-Network-Zone` header spoofing in `development`/`test` environments (disabled only when `ENVIRONMENT=production`).
    - Device compliance is purely simulated (`is_simulated=True`) rather than hardware/EDR-attested; an insider with admin access or stolen admin credentials can mark any device compliant.

---

### Requirement `Z-FR-07`
1. **Requirement ID:** `Z-FR-07`
2. **Original Requirement:** *"The system shall perform step-up authentication or deny access when risk exceeds the approved threshold."* (Acceptance evidence: *Risk transition scenario and evidence.*)
3. **Implementation Module and File:**
   - Risk Scoring Engine: `backend/app/zero_trust/risk_engine.py` (`RiskScoringConfig`, `assess_risk`, `classify_risk_score`, `_MODEL_ASSUMPTION_NOTE`)
   - Policy & PDP thresholds + PEP enforcement: `backend/app/zero_trust/pdp.py`, `backend/app/zero_trust/pep.py` (`STEP_UP_REQUIRED` / `ACCESS_DENIED`)
   - Session MFA elevation endpoint: `backend/app/authentication/router.py` (`POST /api/v1/auth/mfa/verify`)
   - Risk monitoring UI: `frontend/src/pages/admin/RiskMonitoringPage.tsx`
4. **Related API Endpoints:**
   - `POST /api/v1/auth/sessions/{session_id}/risk` (Admin risk injection for controlled evaluation), `POST /api/v1/auth/mfa/verify` (step-up TOTP completion), protected routes under `enforce_zero_trust`
5. **Associated Database Tables:**
   - `user_sessions` (`risk_adjustment`, `risk_adjustment_reason`, `mfa_verified_at`), `user_mfa_credentials`, `access_policies` (`risk_threshold`, `deny_risk_threshold`), `decision_logs`, `audit_events` (`RISK_SCORE_CHANGED`)
6. **Test Case IDs:**
   - `tests/test_risk_engine.py`: all 12 tests (`test_clean_baseline_yields_zero_low_risk_and_assumption_note`, `test_individual_risk_factors_explained_accurately`, `test_anti_double_counting_for_related_device_session_and_anomaly_signals`, `test_risk_threshold_boundary_values`, `test_combined_scenarios_normalization_and_reproducibility`, `test_risk_weights_and_thresholds_configurable_via_env`, `test_low_risk_never_overrides_missing_permissions_or_noncompliant_device`)
   - `tests/test_continuous_authorization.py`: `test_increased_session_risk_reevaluated_to_step_up_and_deny`
   - `tests/test_pep_and_resources.py`: `test_pep_step_up_blocks_content_and_reevaluates_after_mfa_verification`
   - `tests/test_security_functional_review.py`: `test_zt_risk_023_low_risk`, `test_zt_risk_024_medium_risk`, `test_zt_risk_025_high_risk`, `test_zt_risk_026_risk_threshold_boundary_conditions`
7. **Test Results:** **PASS**
8. **Evidence Available:**
   - Weighted additive 0–100 score with anti-double-counting buckets (device, session, temporal, network, resource sensitivity, contextual anomalies, dynamic session adjustment).
   - Risk bands (`0–30 LOW/PERMIT`, `31–60 MEDIUM/STEP_UP`, `61–100 HIGH/DENY`) and policy-specific thresholds (`step_up_risk_threshold`, `deny_risk_threshold`) verified across boundary values (`30/31`, `39/40`, `60/61`, `69/70`). When `STEP_UP` is triggered without MFA verified, PEP returns `403 STEP_UP_REQUIRED`; completing `/api/v1/auth/mfa/verify` permits medium-risk access while high risk (`>= deny_risk_threshold`) denies even with MFA.
   - Explicitly states in `risk_engine.py` (`_MODEL_ASSUMPTION_NOTE`) that weights/thresholds are laboratory assumptions, not universal standards (§3.5).
9. **Missing Implementation:**
   - **Standalone Risk Scoring & Sensitivity Analysis Document (§3.6, §3.8):** Automated tests validate deterministic risk behavior, but no quantitative sensitivity-analysis report/script (§4.9) comparing weight variations has been generated yet.
10. **Remaining Security Risks:**
    - `POST /api/v1/auth/sessions/{session_id}/risk` uses `require_admin` (`AdminPrincipal`) rather than `require_admin_sensitive` (reauthentication), and dynamic risk signals beyond failed logins, session age/adjustment, posture, network, and `X-User-Role` spoofing (e.g., anomaly velocity, impossible travel) are out of scope in the prototype.

---

### Requirement `Z-FR-08`
1. **Requirement ID:** `Z-FR-08`
2. **Original Requirement:** *"The system shall revoke or reduce access when device or session posture changes."* (Acceptance evidence: *Previously allowed request becomes denied without creating a new account.*)
3. **Implementation Module and File:**
   - Session validation & revocation: `backend/app/authentication/models.py` (`UserSession.revoke`, `is_active_at`), `backend/app/authentication/service.py` (`validate_active_session_and_load_principal`, `revoke_session`, `set_account_active_status`)
   - Simulated device posture mutation & history: `backend/app/devices/service.py` (`update_device_posture`, `unregister_device`)
   - Admin user/session/device revocation & risk elevation: `backend/app/admin/service.py`, `backend/app/admin/router.py`
   - Continuous pipeline re-read (`db.expire_all()`): `backend/app/zero_trust/pipeline.py`
4. **Related API Endpoints:**
   - `PATCH /api/v1/admin/devices/{device_id}/posture`, `PATCH /api/v1/devices/{device_id}/posture`, `POST /api/v1/devices/{device_id}/unregister`
   - `POST /api/v1/auth/logout`, `POST /api/v1/auth/sessions/{id}/revoke`, `POST /api/v1/admin/sessions/{id}/revoke`, `POST /api/v1/admin/users/{id}/revoke-sessions`, `POST /api/v1/admin/users/{id}/disable`, `POST /api/v1/auth/sessions/{id}/risk`
5. **Associated Database Tables:**
   - `devices`, `device_posture_history`, `user_sessions`, `users`, `decision_logs`, `audit_events`
6. **Test Case IDs:**
   - `tests/test_continuous_authorization.py`: `test_t1_t2_t3_device_posture_transition_denies_subsequent_resource_request`, `test_increased_session_risk_reevaluated_to_step_up_and_deny`, `test_session_revocation_expiry_and_stale_posture_revoke_access`
   - `tests/test_pep_and_resources.py`: `test_pep_deny_least_privilege_spoofed_headers_and_mid_session_posture_drop`
   - `tests/test_admin_endpoints.py`: `test_admin_positive_lifecycle_all_ten_features`
   - `tests/test_security_functional_review.py`: `test_zt_auth_004_expired_token`, `test_zt_auth_005_revoked_session`, `test_zt_cont_019_initially_permitted_request`, `test_zt_cont_020_device_changes_to_non_compliant`, `test_zt_cont_021_same_user_requests_another_resource_after_posture_change`, `test_zt_cont_022_continuous_denial_and_explanatory_decision_record`
7. **Test Results:** **PASS**
8. **Evidence Available:**
   - Same user, same session, same JWT transitions from `200 PERMIT` (T1) -> Admin changes device to `NON_COMPLIANT` (T2) -> subsequent protected request returns `403 ACCESS_DENIED` (`DEVICE_NON_COMPLIANT`) with a fresh explanatory `DecisionLog` (T3).
   - Session revocation (`/auth/logout`, `/admin/sessions/{id}/revoke`, role updates, or user disablement) invalidates server-side `UserSession`, causing immediate `401` rejection on reuse of an unexpired JWT.
9. **Missing Implementation:**
   - Active client UI polling / WebSocket push notification to auto-log out an idle browser tab before the user clicks a resource or triggers an API request (`AuthContext.tsx` handles `401` reactively upon the next API response).
10. **Remaining Security Risks:**
    - Access revocation happens **on the next API request** (request-level continuous authorization), not instantaneously mid-stream during a long file download after PEP authorization succeeds.

---

### Requirement `Z-FR-09`
1. **Requirement ID:** `Z-FR-09`
2. **Original Requirement:** *"The system shall provide an explainable decision record without exposing secrets."* (Acceptance evidence: *Log shows policy, inputs, outcome and reason code.*)
3. **Implementation Module and File:**
   - Audit & Decision models + immutability hooks: `backend/app/audit/models.py` (`AuditEvent`, `DecisionLog`, `_block_audit_mutation`)
   - Sanitization & logging helpers: `backend/app/audit/service.py` (`sanitize_audit_payload`, `build_decision_context_summary`, `record_decision_log`, `record_audit_event`)
   - PDP input sanitization & redaction: `backend/app/zero_trust/pdp.py` (`_sanitize_value`, `_build_evaluated_inputs`)
   - Admin & user viewing endpoints: `backend/app/audit/router.py`, `backend/app/admin/router.py`, `backend/app/authentication/router.py` (`GET /auth/decisions`)
4. **Related API Endpoints:**
   - `GET /api/v1/admin/decisions`, `GET /api/v1/admin/decisions/{decision_id}`, `GET /api/v1/audit/decisions*`
   - `GET /api/v1/admin/audit-events`, `GET /api/v1/admin/audit-events/{event_id}`, `GET /api/v1/audit/events*`
   - `GET /api/v1/auth/decisions` (caller-scoped explainable decisions)
5. **Associated Database Tables:**
   - `decision_logs`, `audit_events`
6. **Test Case IDs:**
   - `tests/test_security_audit_logging.py`: `test_sanitize_audit_payload_redacts_secrets_jwts_mfa_and_pii`, `test_end_to_end_security_events_and_no_secret_leakage`, `test_audit_immutability_and_admin_only_viewing_endpoints`
   - `tests/test_pdp.py`: `test_pdp_explicit_deny_rule_overrides_allow_and_redacts_secrets`
   - `tests/test_authorization_flow.py`: `test_unified_9_step_pipeline_produces_explainable_record`
   - `tests/test_cookie_csrf_auth.py`: `test_httponly_cookie_login_csrf_protection_decisions_and_logout`
   - `tests/test_security_functional_review.py`: `test_zt_pol_030_policy_modification_audit_event`, `test_zt_enf_033_pep_enforcement_verification`
7. **Test Results:** **PASS**
8. **Evidence Available:**
   - `DecisionLog` persists `id`, `evaluated_at`, `request_id`, `user_id`, `session_id`, `device_id`, `resource_id`, `action`, `outcome` (`PERMIT`/`DENY`/`STEP_UP`), `policy_id`, `reason_code`, `risk_score`, `context_summary`, and `evaluated_inputs`.
   - `sanitize_audit_payload` redacts sensitive keys (`password`, `secret`, `token`, `jwt`, `otp`, `totp`, `cookie`, `provisioning_uri`, `qr_code`), strips unnecessary PII keys (`email`, `phone`, `ssn`, `gps`, `latitude`, `longitude`, `client_ip`, `user_agent`), and scrubs regex-matched JWTs (`eyJ...`), `Bearer ...`, and `otpauth://` URIs.
   - SQLAlchemy ORM `before_update`/`before_delete` listeners raise `AuditImmutabilityError` on modification attempts; non-admin access to `/admin/audit-events` or `/audit/*` is blocked with `403` and logged (`AUDIT_ACCESS_DENIED`).
9. **Missing Implementation:**
   - Database-level PostgreSQL append-only triggers / separate DB role privileges preventing direct SQL `UPDATE`/`DELETE` outside SQLAlchemy ORM listeners.
   - Standalone Privacy Analysis & Decision-Log Schema Document (§3.6).
10. **Remaining Security Risks:**
    - `UserSession` table (`user_sessions`) stores `client_ip` and `user_agent` for operational session context (`authentication/service.py:L212-213`), while `AuditEvent`/`DecisionLog` omit those PII keys. This separation works well, though session table retention/cleanup for expired sessions is not automated (no scheduled cleanup job).

---

### Requirement `Z-FR-10`
1. **Requirement ID:** `Z-FR-10`
2. **Original Requirement:** *"Administrative policy changes shall be authenticated and auditable."* (Acceptance evidence: *Unauthorized policy change rejected; approved change logged.*)
3. **Implementation Module and File:**
   - Admin step-up & RBAC dependencies: `backend/app/admin/dependencies.py` (`require_verified_admin`, `require_admin_sensitive`), `backend/app/admin/service.py` (`reauthenticate_admin_session`), `backend/app/admin/router.py` (`/admin/policies*`)
   - Policy governance & audit logging: `backend/app/policies/service.py` (`assert_policy_admin`, `create_policy`, `update_policy`, `set_policy_enabled`, `list_policy_audit_logs`), `backend/app/policies/router.py`, `backend/app/policies/models.py` (`PolicyAuditLog`)
4. **Related API Endpoints:**
   - Reauth: `POST /api/v1/admin/reauthenticate`
   - Sensitive policy admin endpoints: `GET/POST /api/v1/admin/policies`, `PATCH /api/v1/admin/policies/{policy_id}`, `POST /api/v1/admin/policies/{policy_id}/activate`, `/deactivate`, `GET /api/v1/admin/policies/audit-logs`
   - Legacy policy endpoints: `GET/POST/PATCH /api/v1/policies*`
5. **Associated Database Tables:**
   - `access_policies`, `policy_audit_logs`, `audit_events`, `users`, `user_sessions`
6. **Test Case IDs:**
   - `tests/test_admin_endpoints.py`: `test_every_admin_route_enforces_admin_and_sensitive_reauth_guards`, `test_admin_positive_lifecycle_all_ten_features`, `test_admin_negative_unauth_non_admin_spoofed_role_and_reauth_required`
   - `tests/test_policies.py`: `test_ordinary_users_cannot_manage_policies_and_attempts_are_audited`, `test_policy_activation_deactivation_default_deny_and_audit_trail`
   - `tests/test_security_functional_review.py`: `test_zt_pol_027_unauthorized_policy_creation`, `test_zt_pol_028_unauthorized_policy_modification`, `test_zt_pol_029_valid_administrator_policy_update`, `test_zt_pol_030_policy_modification_audit_event`
7. **Test Results:** **PASS**
8. **Evidence Available:**
   - Unauthenticated callers receive `401`; non-admin callers (`STUDENT`, `RESEARCHER`) receive `403` even with `X-User-Role: ADMIN` header and emit `UNAUTHORIZED_*` (`PolicyAuditLog`) + `ADMIN_PRIVILEGE_ESCALATION_ATTEMPT` / `POLICY_MANAGEMENT_DENIED` (`AuditEvent`).
   - Approved `/admin/policies*` changes require recent step-up reauthentication (`403 REAUTHENTICATION_REQUIRED` otherwise), increment `AccessPolicy.version`, and record immutable `before_state` + `after_state` JSON snapshots in `PolicyAuditLog` plus `POLICY_CREATED`/`POLICY_UPDATED`/`POLICY_ACTIVATED`/`POLICY_DEACTIVATED` in `AuditEvent`.
9. **Missing Implementation:**
   - Legacy router `/api/v1/policies*` (`policies/router.py`) is still mounted in `app/api/v1/router.py` alongside `/api/v1/admin/policies*`.
10. **Remaining Security Risks (CONFIRMED SECURITY WEAKNESS):**
    - **Step-up bypass via `/api/v1/policies`:** While `/api/v1/policies` enforces DB `ADMIN` role (`assert_policy_admin`), it uses `CurrentPrincipal` rather than `require_admin_sensitive`. An attacker holding a hijacked active admin token (without completing `/api/v1/admin/reauthenticate`) cannot mutate policies via `/api/v1/admin/policies*`, **but CAN mutate policies via `/api/v1/policies*`**. Recommendation: attach `require_admin_sensitive` to mutating `/api/v1/policies` routes or deprecate/remove them in favor of `/api/v1/admin/policies*` (kept intact during earlier test audit only for compatibility with `tests/test_policies.py`).
    - **`PolicyAuditLog` lacks SQLAlchemy ORM immutability listeners** (unlike `AuditEvent` and `DecisionLog`).

---

## 3. Required Zero Trust Principles Verification (§3.4)

| Principle | Expected Evidence | Verified Implementation & Test Proof | Audit Status |
|---|---|---|---|
| **Verify explicitly** | Identity & context checked on every protected request | `enforce_zero_trust` runs JWT/session + DB role + posture + context + risk + PDP per request (`pipeline.py`, `test_authorization_flow.py`) | **Verified** |
| **Least privilege** | Limited by resource and action, not broad user type | Granular `(resource, action)` DB permissions (`identity/seed.py`), action-level PEP routes, Researcher blocked from `delete` (`test_zt_authz_009`, `test_protected_resources_suite.py`) | **Verified** |
| **Assume breach** | Short-lived/re-evaluated sessions; risk triggers deny/step-up | 10-min JWT TTL (`config.py`), `db.expire_all()`, mid-session revocation & risk adjustment (`test_continuous_authorization.py`) | **Verified** |
| **Default deny** | Missing, unknown, or stale inputs never grant access | Explicit fail-closed branches (`pdp.py:L524-563`), `POL-DEFAULT-DENY`, `POL-PEP-FAIL-CLOSED` (`test_zt_authz_010`..`013`, `test_zt_enf_032`) | **Verified** |
| **Continuous evaluation** | Context change alters access during active session | T1 PERMIT -> T2 `NON_COMPLIANT` -> T3 DENY (`test_t1_t2_t3_device_posture_transition_denies_subsequent_resource_request`, `test_zt_cont_019`..`022`) | **Verified** |
| **Visibility** | Decisions logged with reason codes suitable for review | `DecisionLog` + `AuditEvent` with reason codes & sanitized context; Admin & User decision dashboards + APIs (`test_security_audit_logging.py`) | **Verified** |
| **Segmentation** | Protected resources separately addressed with per-resource policies | Distinct routers, storage isolation (`.private_storage/`), sensitivity tiers (`internal`, `confidential`, `restricted`), and per-resource UTC/posture/MFA rules (`test_resource_sensitive_decisions_for_same_user`) | **Verified** |

---

## 4. Required Policy Model Inputs Verification (§3.5)

| Model Input | Required Fields (§3.5) | Verified Code Fields (`schemas/zero_trust.py`, `pdp.py`, `pipeline.py`) | Status |
|---|---|---|---|
| **Subject** | User ID, role and/or attributes | `SubjectContext`: `user_id`, `username`, `is_active`, `trusted_role`, `permissions`, `attributes`, `client_claimed_role` (ignored/flagged) | **Verified** |
| **Device** | Device ID, registration status, compliance state, last assessment time | `DeviceContext`: `device_id`, `registration_status`, `compliance_status`, `last_assessment`, `is_stale`, `posture_result` | **Verified** |
| **Resource** | Resource ID and sensitivity classification | `ResourceContext`: `resource_id`, `sensitivity` (`ResourceSensitivity` verified against `DEFAULT_RESOURCE_CATALOGUE`) | **Verified** |
| **Action** | `read`, `write`, `upload`, `delete`, `administer`, etc. | Validated against resource action allowlist in `DEFAULT_RESOURCE_CATALOGUE` (`read`, `write`, `upload`, `delete`, `create`, `manage`, `administer`) | **Verified** |
| **Context** | Timestamp, source network/location category, session age, risk score | `EnvironmentContext` (`request_timestamp`, `network_zone`) + `SessionContext` (`session_id`, `is_active`, `mfa_enabled`, `mfa_verified`, `risk_score`) + `ContextEvaluationResult` (`session_age_seconds`, `permitted_window_utc`) | **Verified** |
| **Outcome** | `permit`, `deny`, or `step-up`, with reason code | `PdpDecision`: `decision_id`, `outcome` (`PERMIT`/`DENY`/`STEP_UP`), `reason_code`, `policy_id`, `evaluated_inputs`, `risk_score`, `timestamp` | **Verified** |

---

## 5. Minimum Demonstration Scenarios Verification (§3.7)

| §3.7 Scenario | Expected Outcome | Automated Test Proof | Status |
|---|---|---|---|
| 1. Known user, compliant device, permitted action | Permit with policy and reason recorded | `test_zt_auth_001_valid_login`, `test_zt_cont_019_initially_permitted_request`, `test_unified_9_step_pipeline_produces_explainable_record` | **PASS** |
| 2. Known user, unmanaged/non-compliant device | Deny or step-up according to policy | `test_zt_dev_015_unregistered_device`, `test_zt_dev_016_non_compliant_device`, `test_zt_dev_017_stale_device_assessment` | **PASS** |
| 3. User attempts privileged administrative action | Deny unless explicit admin attributes & conditions satisfied | `test_zt_authz_008_student_accessing_admin_resources`, `test_zt_authz_009_researcher_unauthorized_deletion`, `test_admin_negative_unauth_non_admin_spoofed_role_and_reauth_required` | **PASS** |
| 4. Device becomes non-compliant during session | Next protected request is denied or restricted | `test_t1_t2_t3_device_posture_transition_denies_subsequent_resource_request`, `test_zt_cont_019`..`022` | **PASS** |
| 5. Risk score increases above threshold | Access changes to step-up or deny | `test_increased_session_risk_reevaluated_to_step_up_and_deny`, `test_zt_risk_023`..`026` | **PASS** |
| 6. Missing context input | Default deny; fail-closed behavior recorded | `test_zt_authz_013_missing_context`, `test_pdp_denies_missing_or_invalid_mandatory_inputs`, `test_missing_context_represented_as_unknown_not_safe` | **PASS** |
| 7. Expired or revoked token | Protected resource rejects request | `test_zt_auth_004_expired_token`, `test_zt_auth_005_revoked_session`, `test_session_revocation_expiry_and_stale_posture_revoke_access` | **PASS** |
| 8. Policy is modified without authorization | Change rejected and event logged | `test_zt_pol_027_unauthorized_policy_creation`, `test_zt_pol_028_unauthorized_policy_modification`, `test_ordinary_users_cannot_manage_policies_and_attempts_are_audited` | **PASS** |
| 9. Different resources requested by same user | Different decisions prove resource-sensitive policy | `test_resource_sensitive_decisions_for_same_user` | **PASS** |
| 10. Attempted direct access bypassing enforcement point | Resource rejects or cannot service the request | `test_zt_enf_031_direct_protected_resource_bypass_attempt`, `test_protected_resources_and_files_cannot_bypass_pep`, `test_private_storage_direct_access_blocked_and_paths_not_exposed` | **PASS** |

---

## 6. Design Artefacts & Baseline Deliverables Gap Audit (§1.3, §3.6, §5.2)

| Required Artefact | Faculty Ref | Repository State | Audit Verdict |
|---|---|---|---|
| **README.md with install/config/run steps** | §1.3, §5.2 | `/Users/sibiraj/Projects/zero-trust-platform/README.md` exists (`0 bytes`) | **Missing** |
| **Git commits & tagged final release** | §1.3, §5.2 | `main` branch has `0 commits` | **Missing** |
| **Zero Trust logical architecture diagram** | §3.6, §5.2 | Not present in `documentation/` | **Missing** |
| **Trust-boundary & request-flow diagram** | §3.6, §5.2 | Flow documented in `pipeline.py` docstrings; no diagram file | **Missing** |
| **Policy catalogue (ID, purpose, inputs, decision, reason)** | §3.6 | Implemented in code (`policies/seed.py`, `pdp.py`); no standalone doc | **Partial (Code Only)** |
| **Identity-role-attribute & resource classification matrix** | §3.6 | Implemented in code (`identity/seed.py`, `DEFAULT_RESOURCE_CATALOGUE`); no standalone doc | **Partial (Code Only)** |
| **Device posture model & simulation method** | §3.6 | Implemented in `devices/models.py`, `posture_evaluator.py`, UI; no standalone doc | **Partial (Code Only)** |
| **Risk scoring method, weights, thresholds, limitations** | §3.6 | Implemented in `risk_engine.py`, `config.py`; no standalone doc | **Partial (Code Only)** |
| **Threat model (STRIDE, token theft, replay, tampering, escalation, logging)** | §3.6, §4.5, §5.2 | Mitigations tested in code; no threat-model document | **Missing** |
| **Decision-log schema & privacy analysis** | §3.6 | Schema in `audit/models.py`, sanitization in `audit/service.py`, privacy flag in `context.py`; no standalone doc | **Partial (Code Only)** |
| **Sanitized env template & dependency specs** | §1.3, §5.2 | `backend/.env.example`, `backend/requirements.txt`, `frontend/.env.example`, `frontend/package.json` exist | **Verified** |
| **Database migrations & reproducible schema** | §1.3 | 12 Alembic revisions applied (`0df23ca74649 (head)`) + `test_schema_integrity.py` | **Verified** |

---

## 7. Specific Security Control Checklist (Requested Verification Items)

1. **PDP and PEP separation:** **Verified** (`pdp.py` isolated pure decision logic; `pep.py` HTTP dependency + short-lived signed internal HS256 capability grants).
2. **Every protected request passes through enforcement:** **Verified** (all 20 protected-resource routes across 4 resource routers wire `_pep_dependency`; verified programmatically in `ZT-ENF-033` and `test_pep_and_resources.py`).
3. **Default-deny behavior:** **Verified** (fail-closed checks for subject, session, timestamp, risk, resource, action, device, policy lookup, and PDP outage `POL-PEP-FAIL-CLOSED`).
4. **Least privilege:** **Verified** (3-tier RBAC + granular `(resource, action)` permissions + ABAC attributes; Researcher denied delete; Student denied confidential/restricted APIs).
5. **Three or more contextual signals:** **Verified** (4 signals: device posture/staleness, session age/status, UTC access window, network zone category).
6. **Risk-based step-up or denial:** **Verified** (`0–30 LOW`, `31–60 MEDIUM/STEP_UP`, `61–100 HIGH/DENY`, plus policy thresholds; verified at boundaries `30/31`, `39/40`, `60/61`, `69/70`).
7. **Device posture change during an active session:** **Verified** (T1 `PERMIT` -> Admin sets `NON_COMPLIANT` -> T3 `DENY DEVICE_NON_COMPLIANT` on same session/token).
8. **Session and token revocation:** **Verified** (`UserSession.is_revoked`, DB TTL expiry, JWT signature/claim/expiry checks, role-change & account-disable bulk revocation).
9. **Explainable access decisions:** **Verified** (`DecisionLog` records `policy_id`, `outcome`, `reason_code`, `risk_score`, `context_summary`, sanitized `evaluated_inputs`; secrets and PII redacted).
10. **Authenticated and audited policy modifications:** **Verified on `/api/v1/admin/policies*`** (Admin + step-up reauth + `PolicyAuditLog` snapshots); **Partial risk on legacy `/api/v1/policies*`** (enforces DB Admin role + audits, but omits `require_admin_sensitive` step-up reauthentication).
11. **No direct resource access bypass:** **Verified** (`.private_storage/` has no static file mount; `storage_object_key` omitted from responses; path traversal blocked; service functions fail closed with `PEP_BYPASS_REJECTED` unless valid signed PEP assertion is provided).

---

## 8. Prioritized Remediation Recommendations Before Submission

1. **Harden or retire legacy `/api/v1/policies*` mutating endpoints:** Require `AdminSensitivePrincipal` (`require_admin_sensitive`) on `POST`, `PATCH`, `activate`, and `deactivate` in `backend/app/policies/router.py` (updating `tests/test_policies.py` to reauthenticate), or restrict `policies/router.py` cleanly so no un-reauthenticated admin token can modify policies.
2. **Add immutability listeners to `PolicyAuditLog` and `DevicePostureHistory`:** Apply the same SQLAlchemy `before_update`/`before_delete` protection pattern used in `audit/models.py`, and decouple admin password reauthentication timestamp from `UserSession.mfa_verified_at`.
3. **Complete required academic & documentation artefacts (§1.3, §3.6, §5.2):**
   - Populate root `README.md` with exact Python `3.12.16` / PostgreSQL / Node setup, `.env` instructions, Alembic migration steps, and `pytest`/`vite` run commands.
   - Author the 8 required §3.6 design & threat-model artefacts under `documentation/`.
   - Capture live frontend UI screenshots / Chrome walkthrough evidence (`chrome://inspect/#remote-debugging`) and run performance/sensitivity measurements (§4.9).
   - Commit clean, milestone-organized Git history and tag the final release (ensuring `.env`, `.coverage`, `.private_storage/`, and any local credentials remain excluded by `.gitignore`).


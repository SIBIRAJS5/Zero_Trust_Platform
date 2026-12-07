# Test Results & Verification Evidence

**Recorded Environment:** macOS, `Python 3.12.16`, PostgreSQL 15 (`zero_trust_db`), `pytest 9.2.0`, `ruff 0.17.6`, Vite `8.4.0` (`oxlint`, `tsc -b`)  
**Audit Commitment:** Only directly observed test executions, coverage metrics, and lint/build outputs are reported below. Unverified browser automation and unimplemented benchmarks are explicitly disclosed.

---

## 1. Executed Test & Verification Runs

### 1.1 Backend Static Linter (`ruff`)
Command: `cd backend && ../.venv/bin/ruff check app tests`  
Result: **`All checks passed!`** (exit code `0`)

### 1.2 Backend Pytest Full Suite
Command: `cd backend && ../.venv/bin/pytest --cov=app --cov-report=term-missing -q`  
Result (2026-12-07): **`191 passed, 1 warning`** (exit code `0`, `0` failed, `0` skipped) across 21 test modules, covering all `189` original checks plus single-origin SPA isolation and cloud `DATABASE_URL` normalization tests (`test_health.py`), legacy policy step-up assertions (`test_policies.py`, `ZT-POL-027`), and `PolicyAuditLog`/`DevicePostureHistory` ORM immutability (`test_security_audit_logging.py`).  
*(Only warning: `StarletteDeprecationWarning` regarding `httpx`/`httpx2` dependency in Starlette TestClient.)*

### 1.3 Backend Code Coverage (`pytest-cov`)
Result (2026-12-07): **`191 passed` — `3913` statements, `264` missed, `93%` total coverage**

Selected Security Module Coverage (Directly Observed):
- `app/zero_trust/pep.py`: **100%** (74/74)
- `app/zero_trust/risk_engine.py`: **100%** (82/82)
- `app/zero_trust/pipeline.py`: **99%** (69/70)
- `app/zero_trust/pdp.py`: **92%** (138/150)
- `app/zero_trust/context.py`: **87%** (137/158)
- `app/devices/posture_evaluator.py`: **100%** (75/75)
- `app/authentication/dependencies.py`: **100%** (38/38)
- `app/authentication/service.py`: **93%** (175/188)
- `app/authentication/mfa.py`: **91%** (148/163)
- `app/admin/dependencies.py`: **100%** (38/38)
- `app/admin/router.py`: **95%** (106/111)
- `app/audit/models.py`: **100%** (48/48)
- `app/audit/service.py`: **100%** (70/70)
- `app/policies/models.py`: **100%** (46/46)
- `app/main.py`: **99%** (66/67)
- `app/resources/documents_router.py`, `reports_router.py`: **100%**

### 1.4 Frontend Linter & Production Build
Command: `npm --prefix frontend run lint && npm --prefix frontend run build`
- `oxlint`: **`Found 1 warning and 0 errors`** (`Finished in 52ms on 34 files with 116 rules using 8 threads`; non-blocking `react(only-export-components)` warning on `useAuth` at `src/context/AuthContext.tsx:161`).
- `tsc -b && vite build`: **`2876 modules transformed`, built in `291ms`** (`dist/index.html` `0.55 kB`, CSS `38.68 kB`, JS `848.76 kB`).

### 1.5 Live Vite Dev Proxy API Integration Check (Earlier Session)
An interactive Python `httpx` client verified the full running Vite proxy (`http://127.0.0.1:5173/api/v1` -> `http://127.0.0.1:8000` -> local PostgreSQL 15):
- `POST /auth/register`, cookie login setting `HttpOnly; SameSite=Lax` `ztna_access_token` + `ztna_csrf_token`, CSRF `403` enforcement, device `UNKNOWN` -> `403 DEVICE_COMPLIANCE_UNKNOWN`, admin `COMPLIANT` -> `200`, role promotion revoking old session (`401`), MFA QR enrollment + TOTP enablement -> `200`, new session without MFA -> `403 STEP_UP`, posture flip `NON_COMPLIANT` -> `403 DEVICE_NON_COMPLIANT`, `/auth/logout` -> post-logout `401`, admin reauthentication (`403 REAUTHENTICATION_REQUIRED` -> `/admin/reauthenticate`), and policy create/update/deactivate/activate (`POL-LIVE-065715`).

---

## 2. Detailed Results for All 33 Security Review Scenarios (`tests/test_security_functional_review.py`)

| Test ID | Observed Result & Key Assertions Verified |
|---|---|
| `ZT-AUTH-001` | **PASS** — `200` login, bearer token returned, `/auth/me` returned `STUDENT`, `AUTH_LOGIN_SUCCEEDED` persisted. |
| `ZT-AUTH-002` | **PASS** — `401 AUTHENTICATION_FAILED`, `failed_login_attempts=1`, `INVALID_CREDENTIALS` audit logged. |
| `ZT-AUTH-003` | **PASS** — Disabled user rejected `401` at login; pre-issued token rejected `401` with `SESSION_ACCOUNT_DISABLED_REJECTED` audit. |
| `ZT-AUTH-004` | **PASS** — Expired JWT `exp` claim returned `401`; expired DB session TTL returned `401` + `SESSION_TTL_EXPIRED`. |
| `ZT-AUTH-005` | **PASS** — `/auth/logout` set `is_revoked=True`; subsequent reuse returned `401` + `SESSION_REVOKED_REJECTED`. |
| `ZT-AUTH-006` | **PASS** — Invalid `"000000"` OTP and same-step OTP replay both rejected `401 MFA_VERIFICATION_FAILED`. |
| `ZT-AUTH-007` | **PASS** — Statuses `[401, 401, 401, 429]`, error `RATE_LIMIT_EXCEEDED`, `Retry-After >= 1`. |
| `ZT-AUTHZ-008` | **PASS** — Spoofed `X-User-Role: ADMIN` student rejected `403` on `/admin-reports`, `/users`, `/admin/users`; escalation audit saved. |
| `ZT-AUTHZ-009` | **PASS** — MFA + compliant Researcher denied `403 INSUFFICIENT_PERMISSION` deleting documents and datasets. |
| `ZT-AUTHZ-010` | **PASS** — `/resources/unknown-vault` returned HTTP `404`; pipeline returned `DENY UNKNOWN_OR_MISSING_RESOURCE` (`POL-DEFAULT-DENY`). |
| `ZT-AUTHZ-011` | **PASS** — `DELETE /resources/lab-notes` returned HTTP `405`; pipeline returned `DENY UNKNOWN_OR_MISSING_ACTION`. |
| `ZT-AUTHZ-012` | **PASS** — After deactivating `POL-LAB-NOTES-READ`, `/resources/lab-notes` switched from `200` to `403 NO_MATCHING_POLICY_DEFAULT_DENY`. |
| `ZT-AUTHZ-013` | **PASS** — Missing `X-Device-ID` -> `403 MISSING_MANDATORY_DEVICE_INPUTS`; `unknown` network zone -> `403 NETWORK_ZONE_DENIED`. |
| `ZT-AUTHZ-014` | **PASS** — Unauthenticated calls across 5 protected routes returned `401` with `PROTECTED_RESOURCE_AUTH_REJECTED` events. |
| `ZT-DEV-015` | **PASS** — Nonexistent UUID returned `403 DENY` *(after fixing FK `503` defect)*; unregistered device returned `403 DEVICE_NOT_REGISTERED`. |
| `ZT-DEV-016` | **PASS** — `NON_COMPLIANT` device returned `403 DEVICE_NON_COMPLIANT`. |
| `ZT-DEV-017` | **PASS** — `12m`-old assessment denied on `/admin-reports` (`10m` max); `20m`-old denied on `/lab-notes` (`15m` max). |
| `ZT-DEV-018` | **PASS** — Cross-user `device_id` rejected `403 DENY`. |
| `ZT-CONT-019` | **PASS** — T1 compliant + MFA researcher granted `200` on `/resources/lab-notes` with `DecisionLog(PERMIT)`. |
| `ZT-CONT-020` | **PASS** — T2 Admin update transitioned device to `NON_COMPLIANT`. |
| `ZT-CONT-021` | **PASS** — T3 same-session `/research-documents` returned `403` with 2 distinct sequential `DecisionLog` records. |
| `ZT-CONT-022` | **PASS** — T3 denied with `403 ACCESS_DENIED` (`DEVICE_NON_COMPLIANT`) and explanatory `DecisionLog`. |
| `ZT-RISK-023` | **PASS** — Clean baseline scored `0` (`LOW`, `PERMIT`). |
| `ZT-RISK-024` | **PASS** — `NON_COMPLIANT` (+30) + `CONFIDENTIAL` (+10) scored `40` (`MEDIUM`, `STEP_UP`). |
| `ZT-RISK-025` | **PASS** — Combined severe risk scored `80` (`HIGH`, `DENY`). |
| `ZT-RISK-026` | **PASS** — Engine boundaries `0/30->LOW`, `31/60->MEDIUM`, `61/100->HIGH`; PEP boundaries `39->200`, `40(no MFA)->403 STEP_UP`, `69(MFA)->200`, `70(MFA)->403 DENY`. |
| `ZT-POL-027` | **PASS** — Researcher rejected `403` on `/admin/policies` & `/policies`; un-reauth Admin rejected `403 REAUTHENTICATION_REQUIRED` on `/admin/policies`. |
| `ZT-POL-028` | **PASS** — Student rejected `403` on `PATCH`/`deactivate` + `PolicyAuditLog(UNAUTHORIZED_DEACTIVATE, DENY)`. |
| `ZT-POL-029` | **PASS** — Reauth Admin updated `require_mfa=True`, version incremented, Student subsequently received `403 MFA_ENROLLMENT_REQUIRED`. |
| `ZT-POL-030` | **PASS** — `PolicyAuditLog` saved differing `before_state`/`after_state` + `AuditEvent(POLICY_UPDATED)`. |
| `ZT-ENF-031` | **PASS** — Direct service calls without `pep_grant` and wrong-scope grants raised `403 PEP_BYPASS_REJECTED`; path traversal `400`; `storage_object_key` hidden. |
| `ZT-ENF-032` | **PASS** — Simulated PDP outage produced `403 ACCESS_DENIED` (`POL-PEP-FAIL-CLOSED`, `PEP_PDP_EVALUATION_ERROR`, `risk_score=100`). |
| `ZT-ENF-033` | **PASS** — Verified all 20 protected routes wire `_pep_dependency`, `PEP_ENFORCEMENT_OUTCOME` logged, and `X-Authorized`/`X-Risk-Score` spoofed headers ignored. |

---

## 3. Defects Found & Fixed During Testing

1. **Nonexistent `X-Device-ID` PostgreSQL FK Crash (`pipeline.py`):** Previously caused HTTP `503 IntegrityError` when persisting `DecisionLog.device_id` for `DEVICE_UNKNOWN_NOT_FOUND`; fixed so `device_id=None` is persisted on the FK while the attempted UUID remains in `evaluated_inputs`.
2. **Restricted-Resource Stale Window Bypass (`pipeline.py`):** Previously `evaluate_device_posture` always used global `15m` ceiling rather than `10m` for restricted resources; fixed by passing `resource_requirements.max_posture_age_minutes`.
3. **Missing Audit Event on Disabled-Account Session Reuse (`authentication/service.py`):** Added `SESSION_ACCOUNT_DISABLED_REJECTED` audit event.
4. **QR Code PNG Save `format="PNG"` Keyword Error (`authentication/mfa.py`):** Fixed `PyPNGImage.save(buffer)` incompatibility (removed unsupported `format` argument).

---

## 4. Quantitative Benchmarks & Verified Visual Evidence (§4.9, §5.2)
- **Quantitative Latency & Sensitivity Experiments:** Executed via [`backend/scripts/run_evaluation_benchmarks.py`](../backend/scripts/run_evaluation_benchmarks.py) (`n=30` timed repetitions + `5` warmup runs). Continuous ZTNA `PERMIT` (`14.096 ms` mean) adds `+8.771 ms` (`2.65x`) over login-only `/auth/me` (`5.325 ms`). Full raw CSV/JSON telemetry is stored under [`documentation/evaluation_data/`](evaluation_data/) and analyzed in [`FINAL_PROJECT_REPORT.md`](FINAL_PROJECT_REPORT.md) §6.
- **Single-Origin Browser Rendering Check:** Chrome headless against running `SERVE_FRONTEND_DIST=true` Uvicorn (`127.0.0.1:8011`) + PostgreSQL 15 captured [`01_login_page.png`](evaluation_data/screenshots/01_login_page.png), verifying UI mount and fail-closed `401` session banner.
- **Remaining Unexecuted Browser Coverage:** Automated Playwright/Selenium interactive click-through of all 15 authenticated User/Admin dashboard routes has not been added (API flows verified via Vite proxy + Pytest HTTPX).


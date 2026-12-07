# Test Plan — Zero Trust Network Access Platform

**Framework:** `pytest==9.2.0`, `httpx==0.29.0` (`TestClient` / ASGI), `pytest-cov==7.1.0`, `ruff==0.17.6`, `oxlint`, Vite TypeScript build  
**Test Safety Rule (§1.2):** All automated tests run strictly in an isolated local environment (`ENVIRONMENT=test`, `testserver` ASGI, PostgreSQL savepoints rolled back per test, temporary vault directories via `tmp_path`). Zero tests touch external or production targets.

---

## 1. Test Environment & Isolation Strategy

1. **Runtime Cache Reset (`tests/conftest.py`):** An autouse fixture clears `auth_rate_limiter`, SQLAlchemy connection state, and cached `Settings` before and after every test.
2. **Ephemeral Secrets:** Every test suite injects fresh ephemeral values for `JWT_SECRET_KEY`, Fernet `MFA_ENCRYPTION_KEY`, `PEP_INTERNAL_SECRET`, and temporary `PRIVATE_STORAGE_DIR`.
3. **Database Transaction Savepoints:** Integration tests connect to local PostgreSQL (`zero_trust_db`), begin a transaction + SQLAlchemy `create_savepoint` session, override FastAPI `get_db`, execute real SQL/FK/check-constraint logic, and execute `transaction.rollback()` in `finally` teardown.
4. **Campus LAN Simulation:** `TestClient(app, client=("127.0.0.1", 50000))` ensures request IP classifies deterministically as `campus_lan` unless a negative test overrides `X-Lab-Network-Zone`.

---

## 2. Backend Test Suite Inventory (21 Modules, 189 Total Tests)

| Module | Cases | Scope Verified |
|---|---:|---|
| `tests/test_foundation.py` | 25 | Settings validation, fail-closed secrets, CORS, error sanitization |
| `tests/test_health.py` | 8 | `/health`, `/health/db`, `/api/v1/status`, 404 structure |
| `tests/test_database.py` | 3 | URL builder, password masking, connection errors |
| `tests/test_identity_models.py` | 11 | Schema validation, Argon2id hash length check, RBAC seed, case-insensitive uniqueness |
| `tests/test_schema_integrity.py` | 2 | All 15 tables, PKs, FKs, uniques, indexes, CheckConstraints, relationships |
| `tests/test_authentication.py` | 8 | Argon2id, JWT tampering/expiry, registration role stripping, login, lockout, revocation, disablement, 429 rate limit |
| `tests/test_mfa.py` | 6 | Secret Fernet encryption, provisioning URI, PNG QR code, replay prevention, step-up TTL |
| `tests/test_cookie_csrf_auth.py` | 1 | `HttpOnly`/`SameSite=Lax` cookie login, missing/bad `X-CSRF-Token` `403`, `/auth/decisions`, logout |
| `tests/test_devices.py` | 5 | Device registration, ownership isolation, admin posture updates, unregistration |
| `tests/test_device_posture_evaluator.py` | 13 | Missing/malformed UUID, unknown UUID, ownership mismatch, revoked, unregistered, non-compliant, stale |
| `tests/test_context_evaluation.py` | 6 | Normal/suspicious/unknown signals, stale posture, per-resource rules, spoofed header rejection |
| `tests/test_risk_engine.py` | 12 | Baseline zero score, factor explanations, anti-double-counting, boundaries, low-risk never overrides deny |
| `tests/test_pdp.py` | 20 | `PERMIT`/`STEP_UP`/`DENY`, conflict precedence (`DENY > STEP_UP > PERMIT`), fail-closed inputs, secret redaction |
| `tests/test_policies.py` | 10 | Policy seed coverage, non-admin `403` + audit, malformed `422`, enable/disable, ABAC attributes |
| `tests/test_pep_and_resources.py` | 6 | Route PEP dependency check, dataset permit/deny, step-up MFA elevation, PDP exception fail-closed, direct service bypass blocked |
| `tests/test_authorization_flow.py` | 3 | End-to-end 9-step pipeline, pre-handler gating invariant, continuous transitions |
| `tests/test_continuous_authorization.py` | 4 | T1->T2->T3 posture transition, fresh decision log per request, session risk elevation, revocation/staleness |
| `tests/test_protected_resources_suite.py` | 7 | All 3 resource APIs (`research-documents`, `admin-reports`, `users`), no leaked paths, unauth `401`, privilege escalation |
| `tests/test_security_audit_logging.py` | 3 | Recursive redaction, E2E event emission without secrets, `AuditImmutabilityError` + admin-only access |
| `tests/test_admin_endpoints.py` | 3 | All 10 admin features positive lifecycle + unauth/non-admin/reauth guards |
| `tests/test_security_functional_review.py` | 33 | Mapped 33-scenario security/functional review suite (`ZT-AUTH-001` – `ZT-ENF-033`) |

---

## 3. Mapped 33-Scenario Security Review Matrix

| Test ID | Scenario | Area | Positive/Negative | Faculty Req (`Z-FR`) |
|---|---|---|---|---|
| `ZT-AUTH-001` | Valid login | Authentication | Positive | `Z-FR-01` |
| `ZT-AUTH-002` | Invalid password | Authentication | Negative | `Z-FR-01` |
| `ZT-AUTH-003` | Disabled account (login + active token) | Authentication | Negative | `Z-FR-01`, `Z-FR-08` |
| `ZT-AUTH-004` | Expired token (JWT `exp` + DB TTL) | Authentication | Negative | `Z-FR-02`, `Z-FR-08` |
| `ZT-AUTH-005` | Revoked session (logout & reuse) | Authentication | Negative | `Z-FR-08` |
| `ZT-AUTH-006` | Invalid MFA & OTP replay | Authentication | Negative | `Z-FR-01`, `Z-FR-07` |
| `ZT-AUTH-007` | Authentication rate limiting (`429`) | Authentication | Negative | `Z-FR-01` |
| `ZT-AUTHZ-008` | Student accessing admin resources + spoofed header | Authorization | Negative | `Z-FR-05` |
| `ZT-AUTHZ-009` | Researcher performing unauthorized deletion | Authorization | Negative | `Z-FR-05` |
| `ZT-AUTHZ-010` | Unknown resource | Authorization | Negative | `Z-FR-05` |
| `ZT-AUTHZ-011` | Unknown action | Authorization | Negative | `Z-FR-05` |
| `ZT-AUTHZ-012` | Missing / disabled matching policy | Authorization | Negative | `Z-FR-02`, `Z-FR-05` |
| `ZT-AUTHZ-013` | Missing device / network context | Authorization | Negative | `Z-FR-05`, `Z-FR-06` |
| `ZT-AUTHZ-014` | Unauthenticated protected API request | Authorization | Negative | `Z-FR-01`, `Z-FR-04` |
| `ZT-DEV-015` | Unregistered / unknown device UUID | Device Security | Negative | `Z-FR-06` |
| `ZT-DEV-016` | Non-compliant device | Device Security | Negative | `Z-FR-06`, `Z-FR-08` |
| `ZT-DEV-017` | Stale device assessment (`12m` restricted, `20m` global) | Device Security | Negative | `Z-FR-06` |
| `ZT-DEV-018` | Device ownership mismatch | Device Security | Negative | `Z-FR-06` |
| `ZT-CONT-019` | T1: Initially permitted request | Continuous Auth | Positive | `Z-FR-04`, `Z-FR-08` |
| `ZT-CONT-020` | T2: Device posture flips to `NON_COMPLIANT` | Continuous Auth | Positive | `Z-FR-08` |
| `ZT-CONT-021` | T3: Same user requests another resource | Continuous Auth | Negative | `Z-FR-04`, `Z-FR-08` |
| `ZT-CONT-022` | T3: Access denied + new explanatory `DecisionLog` | Continuous Auth | Negative | `Z-FR-08`, `Z-FR-09` |
| `ZT-RISK-023` | Low risk (`score=0`, `LOW`, `PERMIT`) | Risk Engine | Positive | `Z-FR-07` |
| `ZT-RISK-024` | Medium risk (`score=40`, `MEDIUM`, `STEP_UP`) | Risk Engine | Positive/Step-Up | `Z-FR-07` |
| `ZT-RISK-025` | High risk (`score=80`, `HIGH`, `DENY`) | Risk Engine | Negative | `Z-FR-07` |
| `ZT-RISK-026` | Risk threshold boundaries (`30/31`, `39/40`, `60/61`, `69/70`) | Risk Engine | Pos & Neg | `Z-FR-07` |
| `ZT-POL-027` | Unauthorized policy creation (non-admin & no reauth) | Policy Security | Negative | `Z-FR-10` |
| `ZT-POL-028` | Unauthorized policy modification | Policy Security | Negative | `Z-FR-10` |
| `ZT-POL-029` | Valid administrator policy update | Policy Security | Positive | `Z-FR-10` |
| `ZT-POL-030` | Policy modification audit event (`before`/`after` state) | Policy Security | Positive | `Z-FR-09`, `Z-FR-10` |
| `ZT-ENF-031` | Direct protected-resource bypass / scope mismatch / traversal | Enforcement | Negative | `Z-FR-03`, `Z-FR-05` |
| `ZT-ENF-032` | PDP unavailable fail-closed (`POL-PEP-FAIL-CLOSED`) | Enforcement | Negative | `Z-FR-03`, `Z-FR-05` |
| `ZT-ENF-033` | PEP verification across all 20 routes + dropped spoof headers | Enforcement | Pos & Neg | `Z-FR-03`, `Z-FR-04` |

---

## 4. Known Test Plan Exclusions / Unautomated Scope
- **Frontend UI Unit / Playwright Tests:** Not implemented (`frontend/package.json` contains lint and Vite build scripts only).
- **Quantitative Performance & Latency Benchmarking (§4.9):** Not implemented.


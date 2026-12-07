# Viva Presentation Outline & Controlled Demonstration Script (§4.11)

**Target Timing:** 10–15 minute presentation + 10–15 minute live/recorded demonstration + examiner Q&A.

---

## 1. Presentation Slide Plan (12 Slides, ~12 Minutes)

1. **Title & Academic Scope:** *Zero Trust Network Access and Continuous Authorization Platform* — Individual Laboratory Prototype (`Z-FR-01` – `Z-FR-10`), non-production disclaimer.
2. **Problem Statement (§3.2):** Implicit trust pitfalls of login-once perimeter VPN/token models in a multi-role university lab.
3. **Zero Trust Design Principles (§3.4):** Explicit verification, least privilege, assume breach, default deny, continuous evaluation, visibility, segmentation.
4. **Logical Architecture & Trust Boundaries:** PEP (`enforce_zero_trust()`), 9-step Pipeline (`db.expire_all()`), Pure PDP (`PolicyDecisionPoint`), `30s` `pep_grant`, Private Vault (`.private_storage/`).
5. **Identity, MFA & Revocable Sessions (`Z-FR-01`):** Argon2id hashing, `UserSession` `jti` binding, HttpOnly `SameSite=Lax` + CSRF, Fernet TOTP with replay prevention.
6. **Context Signals, Simulated Device Posture & Risk Engine (`Z-FR-06`–`Z-FR-08`):** 4 context signals, `15m`/`10m` posture freshness, mutually exclusive risk buckets (`0–100`), `STEP_UP`/`DENY` boundaries.
7. **Policy Engine & Least Privilege (`Z-FR-02`, `Z-FR-05`, `Z-FR-10`):** RBAC (`STUDENT`/`RESEARCHER`/`ADMIN`), 14 seeded DB policies, `DENY > STEP_UP > PERMIT`, step-up admin reauth, immutable ORM audits.
8. **Testing & Security Audit Results:** `ruff` + `vite build` + full `pytest` suite (`ZT-AUTH-001` – `ZT-ENF-033`, `0` skipped, defects discovered and fixed).
9. **Quantitative Performance Evaluation (§4.9):** Observed `n = 30` comparison (`GET /health` `1.599 ms`, login-only `/auth/me` `5.325 ms`, continuous `PERMIT` `14.096 ms` -> `+8.771 ms` / `2.65x`).
10. **Risk-Weight & Threshold Sensitivity (§4.9):** Strict (`20/50`) vs Baseline (`30/60`) vs Permissive (`45/75`) decision shifts across `S1`–`S9`.
11. **Prototype Limitations & Threats to Validity:** Simulated posture (`is_simulated=True`), single-process PEP/PDP, in-memory rate limiter, per-HTTP enforcement.
12. **Conclusion & Future Work:** Research questions answered + roadmap (hardware TPM/mTLS, distributed rate limiter, microservice PDP split).

---

## 2. Controlled Live Demonstration Script (§3.7 & §4.11)

Covers **at least 1 permitted path, 2 distinct denial paths, and 1 mid-session posture-change / tampering path** on single-origin `http://127.0.0.1:8000` (or deployed HTTPS URL):

### Pre-Demo Setup (`30 seconds` before examiner arrives)
```bash
cd /Users/sibiraj/Projects/zero-trust-platform/backend
../.venv/bin/alembic upgrade head
../.venv/bin/python -m app.cli_bootstrap
SERVE_FRONTEND_DIST=true ../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Prepare 2 browser sessions (or Incognito for Admin + normal window for Researcher/Student).

### Path 1 — Permitted Path (`Z-FR-01`, `Z-FR-03`, `Z-FR-04`)
1. Open `/register`, create a student account (observe Role is server-forced to `STUDENT` even though UI never chooses roles), sign in at `/login`.
2. Visit **Device Registration**, register a workstation (starts as `REGISTERED + UNKNOWN`, simulated banner clearly displayed).
3. As Admin (after reauthenticating via **Admin Reauthentication**), mark the device `COMPLIANT` under **Device Management**.
4. User accesses `lab-notes` via **Protected Resource Access** -> returns **`200 PERMIT`** (`POL-LAB-NOTES-READ`), decision badge green, `DecisionLog` entry recorded under **Access Decision History**.

### Path 2 — Denial Path #1: Least Privilege & Role Spoofing (`Z-FR-05`, `ZT-AUTHZ-008`)
1. With the Student session active, request `research-datasets` (`confidential`) or attempt `DELETE /api/v1/research-documents/...` (or tamper `X-User-Role: ADMIN` via DevTools / `curl`).
2. Observe **`403 DENY`** (`INSUFFICIENT_PERMISSION`), explainable denial panel, and `DecisionLog` / `AuditEvent` anomaly capture.

### Path 3 — Denial Path #2: Untrusted Network / Direct Bypass / Missing Context (`Z-FR-03`, `Z-FR-06`)
1. Select `external_untrusted` network zone or omit `X-Device-ID` -> observe immediate **`403 STEP_UP_REQUIRED` / `MISSING_MANDATORY_DEVICE_INPUTS`**.
2. Demonstrate that direct file path requests (`/.private_storage/...`) or calling resource service functions without a `30s` `pep_grant` fail closed (`403 PEP_BYPASS_REJECTED` / `404`).

### Path 4 — Continuous Authorization & Mid-Session Posture Change (`Z-FR-08`, `ZT-CONT-019..022`)
1. Keep the user's session active (no logout, same token/cookie).
2. In the Admin console, flip that user's registered device from `COMPLIANT` -> `NON_COMPLIANT`.
3. Immediately click **Request Resource** again in the User console -> **next request immediately fails with `403 ACCESS_DENIED` (`DEVICE_NON_COMPLIANT`)**, proving real-time mid-session revocation without waiting for token expiration.
4. Show the sequential `PERMIT` -> `DENY` rows side by side in **Admin -> Access Decision Logs** and **Security Audit Logs**.

---

## 3. Examiner Q&A Readiness (§4.11)

- **Why is JWT TTL only 10 minutes AND still backed by PostgreSQL `user_sessions`?**  
  Stateless JWTs alone cannot be revoked immediately upon logout, role change, account disablement, or compromise. Binding `jti` to `user_sessions` enables instant server-side revocation (`401 SESSION_REVOKED_REJECTED`) while keeping signing validation fast.
- **How do you prove PDP is truly separated from HTTP enforcement?**  
  `backend/app/zero_trust/pdp.py` imports zero FastAPI/Starlette HTTP primitives and executes pure policy decisions against typed context models (`test_pdp.py`), while `pep.py` mediates HTTP transport, invokes `pipeline.py`, and mints `30s` capability tokens (`pep_grant`) checked by resource services.
- **Why can't attackers tamper with risk weights, geolocation, or roles?**  
  Client headers like `X-User-Role`, `X-Authorized`, `X-Risk-Score`, and `X-Geo-Location` are ignored by `context.py`, spoofed roles add a `+15` anomaly penalty, and `X-Lab-Network-Zone` overrides can be disabled via `ALLOW_SIMULATED_NETWORK_HEADER=false`.
- **What are the biggest gaps preventing production deployment?**  
  Simulated device posture (`is_simulated=True`), shared ASGI process for PEP/PDP, in-memory login rate limiting, and per-HTTP-request (not streaming-socket) enforcement.

---

## 4. Contingency Backup Evidence (§4.11)
If live environment connectivity fails during viva evaluation, present directly from the repository:
- Automated Pytest verification report & scenarios: [`TEST_RESULTS.md`](TEST_RESULTS.md)
- Reproducible quantitative raw telemetry & sensitivity CSV/JSON: [`documentation/evaluation_data/benchmark_results.json`](evaluation_data/benchmark_results.json)
- Single-origin React UI rendering screenshot: [`01_login_page.png`](evaluation_data/screenshots/01_login_page.png)
- Consolidated 15-document volume: [`Zero_Trust_Platform_Technical_Documentation.pdf`](Zero_Trust_Platform_Technical_Documentation.pdf)

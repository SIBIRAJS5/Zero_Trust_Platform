# Security Limitations, Third-Party Dependencies & Academic Declaration

**Mandatory Notices (§1.2, §3.5, §4.11, Appendix B):**
1. **Not Production-Ready:** This software is a local laboratory-scale academic prototype and **must NOT be deployed as a production Zero Trust gateway** without hardening the items below.
2. **All findings below reflect directly inspected implementation facts and test outcomes.**

---

## 1. Security Hardening Status & Remaining Residual Risks

1. **Legacy Policy Router Step-Up Reauthentication (`/api/v1/policies*`) — [FIXED / MITIGATED]:**
   - `backend/app/policies/service.py` (`assert_policy_admin`) now invokes `enforce_admin_reauthentication()` from `app/admin/dependencies.py` on all policy mutations (`CREATE`, `UPDATE`, `ACTIVATE`, `DEACTIVATE`), rejecting un-reauthenticated admins with `403 REAUTHENTICATION_REQUIRED` (`ZT-POL-027` & `test_policies.py`) while preserving unauthorized-attempt `PolicyAuditLog` trails.
2. **Audit Log & Posture History Immutability — [ORM MITIGATED / DB ROLE PENDING]:**
   - `AuditEvent`, `DecisionLog` (`app/audit/models.py`), `PolicyAuditLog` (`app/policies/models.py`), and `DevicePostureHistory` (`app/devices/models.py`) all enforce SQLAlchemy `before_update`/`before_delete` hooks (`AuditImmutabilityError`, verified in `test_security_audit_logging.py`). PostgreSQL-level `REVOKE UPDATE, DELETE` DB roles or triggers remain out of scope for the local single-user dev setup.
3. **Admin Password Reauthentication Shares `UserSession.mfa_verified_at` [Low–Medium Severity]:**
   - In `app/admin/service.py:L93-95`, when an admin has `mfa_enabled=False`, password reauthentication calls `session.mark_mfa_verified(now)`. Although `validate_active_session_and_load_principal` checks `user.mfa_enabled and session.has_fresh_mfa(...)`, separating `admin_reauthenticated_at` into its own column would eliminate coupling between password reauth and MFA state.
4. **In-Memory Single-Process Rate Limiter [Medium Severity]:**
   - `AuthRateLimiter` (`app/authentication/rate_limiter.py`) stores sliding-window timestamps in an in-memory Python dictionary keyed only by `request.client.host`. It resets on restart, does not share state across multiple workers/replicas, does not cover `/admin/reauthenticate`, and trusts direct TCP peer IP without proxy header verification.
5. **Global Collection Read Access Within Role Tier [Low–Medium Severity]:**
   - `GET /api/v1/research-documents` and `GET /api/v1/resources/datasets` enforce role/action/device/MFA permissions at the API level rather than per-uploader ownership ACLs unless compartmentalized via ABAC policy attributes.
6. **Admin Risk Endpoint Guard (`POST /auth/sessions/{id}/risk`) [Low Severity]:**
   - Protected by `require_admin` (`ADMIN` role) rather than `require_admin_sensitive` (reauthentication).

---

## 2. Laboratory Prototype & Simulation Limitations

1. **Simulated Device Posture (`is_simulated=True`):** Compliance is stored in PostgreSQL and updated by administrators rather than verified via hardware TPM attestation, mTLS client certificates, or real EDR/MDM agents. `X-Device-ID` is a bearer UUID header rather than proof-of-possession hardware identity.
2. **Simulated Network Zone Header in Non-Production:** `allow_simulated_network_header=True` permits `X-Lab-Network-Zone` overrides when `ENVIRONMENT != "production"`.
3. **Static Laboratory Risk Weights:** Risk weights (`+30`, `+20`, `+15`, `+10`, `+5`) and band thresholds (`30`, `60`) are laboratory assumptions, not empirically calibrated enterprise benchmarks.
4. **Request-Level (Not Streaming/Continuous Connection) Revocation:** Revocation or non-compliance denies the next HTTP request, rather than tearing down an in-flight download stream mid-transfer.
5. **Single-Process PEP/PDP:** Modules are cleanly separated in Python packages and gated by signed capability JWTs, but share one OS process/memory space rather than separate network hosts.
6. **Transport & Cookie Assumptions in Dev:** Local dev runs over HTTP (`127.0.0.1:8000` / `5173`), where `Secure` cookie attribute defaults to `False` (`is_cookie_secure()` enables `Secure=True` only when `ENVIRONMENT=production`).
7. **Deployment & Browser Automation Scope:** Single-origin Docker (`Dockerfile`), `docker-compose.yml`, and `render.yaml` Blueprint files are packaged, and Chrome headless verified login SPA rendering (`01_login_page.png`), but pushing to a remote Git host/cloud URL requires user account credentials and Playwright multi-route click-through tests are not present.

---

## 3. Third-Party Dependencies Inventory (§1.2, Appendix B)

### Backend Python Dependencies (`backend/requirements.txt`)
Runtime & cryptographic libraries:
- **Web/ASGI:** `fastapi==0.165.0`, `starlette==1.10.0`, `uvicorn==0.55.0`, `uvloop==0.23.0`, `watchfiles==1.3.0`, `websockets==17.4`, `python-multipart==0.0.34`, `httptools==0.9.0`, `h11==0.16.0`
- **Database & Migrations:** `SQLAlchemy==2.1.9`, `alembic==1.20.1`, `psycopg==3.3.9`, `psycopg-binary==3.3.9`, `Mako==1.4.3`, `MarkupSafe==3.0.4`
- **Validation & Settings:** `pydantic==2.14.4`, `pydantic_core==2.50.5`, `pydantic-settings==2.16.3`, `python-dotenv==1.2.4`, `annotated-types==0.8.0`, `annotated-doc==0.0.7`, `typing_extensions==4.16.0`, `typing-inspection==0.4.5`
- **Cryptography & MFA:** `argon2-cffi==25.1.0`, `argon2-cffi-bindings==26.2.0`, `cffi==2.1.1`, `pycparser==3.12`, `cryptography==50.0.2`, `PyJWT==2.15.1`, `PyOTP==2.12.2`, `qrcode==8.2`, `pillow==13.0.0`
- **Testing, Linting & Support:** `pytest==9.2.0`, `pytest-cov==7.1.0`, `coverage==7.18.0`, `httpx==0.29.0`, `httpcore==1.0.9`, `anyio==4.16.0`, `certifi==2026.11.20`, `idna==3.20`, `iniconfig==2.3.1`, `pluggy==1.7.0`, `packaging==26.4`, `ruff==0.17.6`, `click==8.5.1`, `slowapi==0.1.10`, `limits==5.8.0`, `Deprecated==3.0.1`, `wrapt==2.5.2`, `opentelemetry-api==1.45.2`, `PyYAML==6.0.4`

### Frontend Dependencies (`frontend/package.json`)
- **Runtime:** `react@^19.3.1`, `react-dom@^19.3.1`, `react-router-dom@^7.18.7`, `axios@^1.21.1`, `recharts@^3.11.3`, `lucide-react@^1.84.0`
- **Build & Tooling:** `vite@^8.4.0`, `@vitejs/plugin-react@^6.0.1`, `typescript@~7.0.2`, `tailwindcss@^4.3.5`, `@tailwindcss/vite@^4.3.5`, `@types/react`, `@types/react-dom`, `@types/node`, `oxlint@^1.60.0`

---

## 4. Academic Declaration of Originality & AI Assistance (§1.2 & Appendix B)

> **Declaration:**  
> I submit this Zero Trust Network Access and Continuous Authorization prototype for individual graduate academic evaluation under the project requirements baseline (`Version 1.0`). All cryptographic primitives rely exclusively on maintained third-party Python libraries (`argon2-cffi`, `cryptography`, `PyJWT`, `PyOTP`); no custom cryptographic algorithms were written. All testing was conducted strictly against isolated local environments (`127.0.0.1` / PostgreSQL test savepoints) with sanitized synthetic laboratory data and zero production credentials or external targets.  
>  
> **AI Assistance Disclosure:** AI coding and auditing assistants were used during development for architectural structuring, FastAPI/React boilerplate generation, security test review authoring, requirements auditing, and technical documentation drafting. All code, configurations, security claims, and test executions were reviewed and verified against actual repository files and observed `pytest`/`ruff`/`vite` outputs.


# Zero Trust Network Access and Continuous Authorization Platform

**Academic Context:** Graduate Cybersecurity Major Project (Project B — Zero Trust Network Access and Continuous Authorization)  
**Author Declaration:** Individual academic prototype built on Python 3.12.16, FastAPI, PostgreSQL 15, and React + TypeScript. **This is a laboratory-scale research prototype and is NOT claimed to be production-ready.**

---

## 1. Project Overview

Traditional perimeter-based access models issue an authentication token at login and grant broad implicit trust until session expiry. This project implements a request-level **Zero Trust Network Access (ZTNA) and Continuous Authorization Platform** in which no user, device, or session is trusted solely by network location or login-time state.

Every protected resource request passes through a decoupled **Policy Enforcement Point (PEP)** ([`backend/app/zero_trust/pep.py`](backend/app/zero_trust/pep.py)), runs a single documented **9-step authorization pipeline** ([`backend/app/zero_trust/pipeline.py`](backend/app/zero_trust/pipeline.py)), consults a pure **Policy Decision Point (PDP)** ([`backend/app/zero_trust/pdp.py`](backend/app/zero_trust/pdp.py)), and persists an explainable, secret-redacted decision record (`DecisionLog`) before any protected data is accessed or returned.

### Key Architectural Highlights
- **Identity & Authentication:** Argon2id password hashing (`argon2-cffi`), short-lived HS256 JWTs bound to revocable server-side `UserSession` records, `HttpOnly` + `SameSite=Lax` cookie mode with `X-CSRF-Token` validation, TOTP MFA (`PyOTP`) with Fernet-encrypted secrets at rest and OTP replay protection, plus sliding-window authentication rate limiting and temporary account lockout.
- **Role & Attribute Least Privilege:** Server-enforced RBAC roles (`STUDENT`, `RESEARCHER`, `ADMIN`) with granular `(resource, action)` bindings and ABAC attribute matching. Client-supplied headers (`X-User-Role`, `X-Authorized`, `X-Risk-Score`) are ignored and logged as spoofing attempts.
- **Simulated Device Posture & Freshness:** Registered devices track `REGISTERED`/`UNREGISTERED`/`REVOKED` and simulated `COMPLIANT`/`NON_COMPLIANT`/`UNKNOWN` states with global (`15m`) and restricted-resource (`10m`) assessment freshness checks.
- **Context & Deterministic Weighted Risk Engine:** Evaluates device state, session age/status/failed-login anomalies, UTC access windows, and controlled source network zones (`campus_lan`, `approved_vpn`, `external_untrusted`, `unknown`) into a normalized `0–100` risk score mapped to `PERMIT` (`LOW`), `STEP_UP` (`MEDIUM`), or `DENY` (`HIGH`).
- **Four Protected Resource Domains:** Lab Notes (`lab-notes`), Confidential Research Datasets (`research-datasets`), Private-Vault Research Documents (`research-documents`), Restricted Administrative Reports (`admin-reports`), and User Management (`user-management`), all gated internally by short-lived signed `pep_grant` capability assertions (`30s` TTL).
- **Tamper-Evident Audit Logging & Governance:** PostgreSQL-backed `audit_events`, `decision_logs`, and `policy_audit_logs` with recursive secret/PII redaction and SQLAlchemy immutability listeners (`before_update`/`before_delete` blocked on `AuditEvent` and `DecisionLog`).

---

## 2. Technology Stack & Observed Versions

| Layer | Technology | Observed Version / Details |
|---|---|---|
| Backend Runtime | Python | `3.12.16` |
| Web Framework | FastAPI / Starlette / Uvicorn | `fastapi==0.165.0`, `starlette==1.10.0`, `uvicorn==0.55.0` |
| ORM & Migrations | SQLAlchemy / Alembic / Psycopg | `SQLAlchemy==2.1.9`, `alembic==1.20.1`, `psycopg==3.3.9` (PostgreSQL 15) |
| Validation | Pydantic / pydantic-settings | `pydantic==2.14.4`, `pydantic-settings==2.16.3` |
| Cryptography & MFA | argon2-cffi, PyJWT, cryptography, PyOTP, qrcode | `argon2-cffi==25.1.0`, `PyJWT==2.15.1`, `cryptography==50.0.2`, `PyOTP==2.12.2`, `qrcode==8.2` |
| Frontend SPA | React / TypeScript / Vite / Tailwind CSS | `react@^19.3.1`, `vite@^8.4.0`, `axios@^1.21.1`, `recharts@^3.11.3`, `lucide-react@^1.84.0` |
| Testing & Linting | Pytest, HTTPX, pytest-cov, Ruff, oxlint | `pytest==9.2.0`, `httpx==0.29.0`, `pytest-cov==7.1.0`, `ruff==0.17.6` |

---

## 3. Repository Structure

```text
zero-trust-platform/
├── README.md                              # Project entry point and index
├── REQUIREMENTS_AUDIT.md                  # Independent cybersecurity audit vs Z-FR-01..Z-FR-10
├── documentation/
│   ├── requirements/                      # Official faculty requirements DOCX
│   ├── PROJECT_ARCHITECTURE.md            # Logical architecture, PEP/PDP, trust boundaries, 9-step flow
│   ├── REQUIREMENTS_TRACEABILITY.md       # Complete Z-FR-01..Z-FR-10, §3.4–§3.7 traceability matrix
│   ├── THREAT_MODEL.md                    # STRIDE & Zero Trust threat model (§3.6, §4.5)
│   ├── POLICY_CATALOGUE.md                # Access policies, role-permission & resource matrices
│   ├── DATABASE_DESIGN.md                 # ER diagram, 15 tables, constraints, Alembic migrations
│   ├── API_DOCUMENTATION.md               # Endpoints, cookies/CSRF, error schema
│   ├── DEVICE_POSTURE_MODEL.md            # Simulated device posture & staleness rules
│   ├── RISK_SCORING_METHODOLOGY.md        # Risk buckets, weights, thresholds, assumptions
│   ├── TEST_PLAN.md                       # Test strategy, isolated DB harness, ZT-AUTH..ZT-ENF matrix
│   ├── TEST_RESULTS.md                    # Actual pytest/coverage/lint/build evidence & gaps
│   ├── INSTALLATION_GUIDE.md              # Prerequisites, DB migration, env setup, execution
│   ├── USER_GUIDE.md                      # Public & 5 User Dashboard workflows
│   ├── ADMIN_GUIDE.md                     # 7 Admin Dashboard pages, step-up reauth & governance
│   └── SECURITY_LIMITATIONS.md            # Known gaps, prototype limits, dependencies, AI declaration
├── backend/
│   ├── alembic/                           # 12 schema migration revisions (head: 0df23ca74649)
│   ├── app/                               # FastAPI modular packages
│   ├── tests/                             # 21 pytest modules (189 tests)
│   ├── .env.example                       # Sanitized backend configuration template
│   └── requirements.txt
└── frontend/
    ├── src/                               # 15 React pages (3 public, 5 user, 7 admin), Axios client
    ├── .env.example                       # Sanitized Vite configuration template
    └── package.json
```

---

## 4. Quick Start Summary

Detailed step-by-step commands live in [`documentation/INSTALLATION_GUIDE.md`](documentation/INSTALLATION_GUIDE.md).

1. **Configure PostgreSQL 15 database** (`zero_trust_db`) and copy `backend/.env.example` to `backend/.env` with generated random secrets (`JWT_SECRET_KEY`, `PEP_INTERNAL_SECRET`, Fernet `MFA_ENCRYPTION_KEY`).
2. **Apply database migrations** from `backend/`:
   ```bash
   ../.venv/bin/alembic upgrade head
   ```
3. **Run backend tests and lint checks**:
   ```bash
   cd backend
   ../.venv/bin/ruff check app tests
   ../.venv/bin/pytest -v
   ```
4. **Start FastAPI backend & React Vite frontend** (local development):
   ```bash
   # Terminal 1 (backend)
   cd backend && ../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
   # Terminal 2 (frontend)
   cd frontend && npm run dev -- --host 127.0.0.1 --port 5173
   ```

5. **Single-Origin Docker / Cloud Deployment (`Dockerfile`, `docker-compose.yml`, `render.yaml`):**
   ```bash
   # Containerized PostgreSQL 15 + single-origin FastAPI/React (set secrets in .env first)
   docker compose up --build
   ```
   Or deploy to Render via [`render.yaml`](render.yaml) (connect GitHub repository and provide `MFA_ENCRYPTION_KEY`).

---

## 5. Complete Documentation Index

| # | Document | Summary |
|---:|---|---|
| 1 | [`README.md`](README.md) | Overview, tech stack, repository layout, quick start, doc map |
| 2 | [`PROJECT_ARCHITECTURE.md`](documentation/PROJECT_ARCHITECTURE.md) | Logical architecture, PEP vs PDP separation, trust boundaries, 9-step sequence diagram |
| 3 | [`REQUIREMENTS_TRACEABILITY.md`](documentation/REQUIREMENTS_TRACEABILITY.md) | Verbatim mapping of `Z-FR-01`–`Z-FR-10`, §3.4 principles, §3.5 inputs, §3.6/§3.7 artefacts, incomplete gaps |
| 4 | [`THREAT_MODEL.md`](documentation/THREAT_MODEL.md) | Assets, actors, trust boundaries, STRIDE threat register, residual risks |
| 5 | [`POLICY_CATALOGUE.md`](documentation/POLICY_CATALOGUE.md) | RBAC/ABAC matrices, 14 seeded DB policies, PDP default rules, fail-closed codes |
| 6 | [`DATABASE_DESIGN.md`](documentation/DATABASE_DESIGN.md) | ER diagram, all 15 application tables, PKs/FKs/checks, immutability hooks, migrations |
| 7 | [`API_DOCUMENTATION.md`](documentation/API_DOCUMENTATION.md) | Full REST API specification, Cookie+CSRF vs Bearer auth, error format |
| 8 | [`DEVICE_POSTURE_MODEL.md`](documentation/DEVICE_POSTURE_MODEL.md) | Device lifecycle, simulation controls, staleness ceilings (`15m` / `10m`) |
| 9 | [`RISK_SCORING_METHODOLOGY.md`](documentation/RISK_SCORING_METHODOLOGY.md) | Risk weights, anti-double-counting buckets, boundary behavior, project assumptions |
| 10 | [`TEST_PLAN.md`](documentation/TEST_PLAN.md) | Pytest + HTTPX methodology, savepoint isolation, 33 mapped scenarios |
| 11 | [`TEST_RESULTS.md`](documentation/TEST_RESULTS.md) | Actual `189 passed` pytest run, coverage metrics, lint/build outputs, unexecuted checks |
| 12 | [`INSTALLATION_GUIDE.md`](documentation/INSTALLATION_GUIDE.md) | Environment setup, secret generation, database migration, seeding, local execution |
| 13 | [`USER_GUIDE.md`](documentation/USER_GUIDE.md) | Student/Researcher workflows across public and user dashboard views |
| 14 | [`ADMIN_GUIDE.md`](documentation/ADMIN_GUIDE.md) | Administrator console operations, step-up reauthentication, posture & policy management |
| 15 | [`SECURITY_LIMITATIONS.md`](documentation/SECURITY_LIMITATIONS.md) | Prototype assumptions, hardening status, residual weaknesses, dependency inventory, AI declaration |
| 16 | [`FINAL_PROJECT_REPORT.md`](documentation/FINAL_PROJECT_REPORT.md) | Academic project report (Abstract, Ch. 1–8, Literature Review, Quantitative Evaluation) |
| 17 | [`LIFECYCLE_AND_PROPOSAL_RECORDS.md`](documentation/LIFECYCLE_AND_PROPOSAL_RECORDS.md) | Appendix A, Concept Note, Proposal, SRS Sign-Off, Progress Log & Appendix B Checklist |
| 18 | [`VIVA_PRESENTATION_AND_DEMO_SCRIPT.md`](documentation/VIVA_PRESENTATION_AND_DEMO_SCRIPT.md) | 12-slide presentation plan, 4-path live demo script, examiner Q&A & contingency backup |
| Audit | [`REQUIREMENTS_AUDIT.md`](REQUIREMENTS_AUDIT.md) | Initial independent cybersecurity audit baseline (2026-12-01) |


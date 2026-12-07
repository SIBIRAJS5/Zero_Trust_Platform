# Project Lifecycle, Proposal & Submission Checklist Records

**Reference Baseline:** [`Mindenious_Graduate_Cybersecurity_Major_Project_Requirements.docx`](requirements/Mindenious_Graduate_Cybersecurity_Major_Project_Requirements.docx) (§4.1–§4.3, §4.7, §8, Appendix A, Appendix B)

> **Administrative Placeholder Notice:** Institutional fields requiring supervisor signature, enrollment year, or university registration number are left cleanly marked (`[Fill Before Institutional Upload]`) so no academic administrative metadata is fabricated.

---

## Appendix A — Student Project Choice Form

| Field | Entry |
|---|---|
| **Programme** | Graduate Cybersecurity Programme *(M.Sc. / M.Tech. / MCA — select as enrolled)* |
| **Selected Project** | **[X] Project B — Zero Trust Network Access and Continuous Authorization** |
| **Project Title** | Zero Trust Network Access and Continuous Authorization Platform |
| **Research Question (Core)** | To what extent does per-request PEP/PDP Zero Trust evaluation with simulated device posture and deterministic risk scoring reduce implicit trust compared with a login-once model, and at what measurable latency cost? |
| **Deployment Environment** | Local macOS laboratory (`Python 3.12.16`, `FastAPI`, `PostgreSQL 15`, `React 19`) with containerized single-origin Docker/Render packaging |
| **Planned Optional Features** | Encrypted research-document vault (`.private_storage/`), interactive React 15-page telemetry UI, deterministic quantitative latency/sensitivity benchmark suite |
| **Main Project Risk** | Simulated device posture and lab network headers do not replace hardware attestation or production network isolation |
| **Supervisor Approval** | `[Pending Institutional Sign-off]` |

---

## Stage 1 — Concept Note (§4.1)

- **Provisional Project Title:** Zero Trust Network Access and Continuous Authorization Platform
- **Problem Statement:** Traditional university authentication grants implicit session-long trust at login without re-evaluating device compliance, network condition changes, or escalating session risk across requests.
- **Intended Users / Stakeholders:** Students (restricted `lab-notes` reads), Researchers (confidential dataset/document operations without destructive admin privileges), and Security Administrators (governance, simulated posture management, policy authoring, incident containment, audit inspection).
- **Proposed Cybersecurity Contribution:** Strict decoupling of Policy Enforcement Point (`enforce_zero_trust()` + `30s` `pep_grant` assertions) from pure Policy Decision Point evaluation (`PolicyDecisionPoint`), mandatory per-request PostgreSQL-refreshed context evaluation (`db.expire_all()`), tamper-evident `AuditEvent`/`DecisionLog`/`PolicyAuditLog` models, and quantitative overhead/sensitivity evaluation.
- **Planned Prototype:** FastAPI + PostgreSQL 15 backend (`15` tables, `12` Alembic migrations) paired with a React + TypeScript presentation frontend communicating via HttpOnly `SameSite=Lax` cookies + `X-CSRF-Token`.
- **In Scope:** Identity/Argon2id auth, TOTP MFA, revocable server sessions, simulated device compliance & staleness (`15m`/`10m`), 4 context signals, deterministic weighted risk engine, 4 protected resource APIs, admin governance, unit/security/benchmark tests.
- **Out of Scope:** Hardware TPM attestation, real EDR/MDM integration, enterprise KMS/HSM, Redis multi-node state, mid-stream HTTP socket termination, production TLS termination.
- **Main Ethical / Safety Constraints:** Zero live external targets, zero real personal data/production keys in repo, synthetic laboratory test records only, explicit prototype non-production disclaimer.

---

## Stage 2 — Formal Proposal Summary (§4.2)

- **Aim:** To implement and evaluate a Python-based Zero Trust access prototype verifying identity, simulated device compliance, resource sensitivity, and contextual risk on every protected resource request.
- **Objectives:** Implement secure Argon2id + TOTP + session revocation (`Z-FR-01`); decouple PEP and PDP (`Z-FR-03`); enforce least-privilege RBAC/ABAC and fail-closed default deny (`Z-FR-02`, `Z-FR-05`); evaluate 4 context signals + weighted risk scoring per request (`Z-FR-04`, `Z-FR-06`, `Z-FR-07`); support continuous mid-session revocation (`Z-FR-08`); produce explainable redacted audits (`Z-FR-09`, `Z-FR-10`); benchmark latency and risk threshold sensitivity (`§4.9`).
- **Research Questions (RQ1–RQ4):** See [`FINAL_PROJECT_REPORT.md`](FINAL_PROJECT_REPORT.md) §1.4.
- **Method & Ethics:** Iterative modular engineering backed by PostgreSQL savepoint-isolated Pytest + HTTPX tests (`127.0.0.1`), Ruff linting, TypeScript strict builds, and repeatable latency/sensitivity measurement scripts (`n = 30`).

---

## Stage 3 — Baseline SRS Summary (§4.3)

| ID | Category | Priority | Traceability Status | Verification Target |
|---|---|---|---|---|
| `Z-FR-01`..`Z-FR-10` | Functional & Security | Must | Mapped 1:1 to code, DB tables & tests in [`REQUIREMENTS_TRACEABILITY.md`](REQUIREMENTS_TRACEABILITY.md) | `tests/test_security_functional_review.py` + module suites |
| `ZT-NFR-01` | Performance Evaluation | Should | Quantitative latency (`n=30`) & sensitivity (`S1..S9`) measured via `backend/scripts/run_evaluation_benchmarks.py` | [`documentation/evaluation_data/benchmark_results.json`](evaluation_data/benchmark_results.json) |
| `ZT-NFR-02` | Maintainability & Reproducibility | Must | `requirements.txt`, Alembic `head`, `.env.example`, `INSTALLATION_GUIDE.md`, `Dockerfile` | Clean `alembic upgrade head`, `pytest`, `vite build` |

---

## Stage 7 — Milestone & Evidence Progress Record (§4.7)

| Milestone | Work Completed | Linked Evidence / Commit | Key Technical Decisions & Resolved Defects |
|---|---|---|---|
| **M1 — Core Platform & Backend Security** | Identity, Argon2id, MFA (`PyOTP`/Fernet), revocable sessions, PEP/PDP, risk engine, 4 protected resources, audit logging, admin endpoints, Alembic 12 revisions, React 15-page UI, 189 Pytest suite | Commit `04dafba` (`Initial Zero Trust platform implementation`) | Decoupled pure `pdp.py` from HTTP; isolated `.private_storage/` via signed `pep_grant`; fixed FK `503` on unknown device UUID, `10m` restricted staleness pass-through, `DISABLED` audit log, `qrcode` `format` bug |
| **M2 — Complete Documentation Suite** | Authored Docs 01–15 (`README.md` + 14 docs in `documentation/`) + combined 51-page PDF with SVG architecture/ER/state diagrams | Files in `documentation/` + [`REQUIREMENTS_AUDIT.md`](../REQUIREMENTS_AUDIT.md) | Documented every assumption, schema constraint, STRIDE threat, and honest code gaps |
| **M3 — Audit Remediations, Evaluation & Packaging** | Hardened legacy `/api/v1/policies*` with step-up reauth; added ORM immutability hooks to `PolicyAuditLog` & `DevicePostureHistory`; ran `n=30` latency & sensitivity benchmarks; captured live login UI screenshot; added `Dockerfile`, `docker-compose.yml`, `render.yaml`, SPA fallback; wrote academic report, lifecycle & viva pack | Final submission commit & Git release tag *(see `git log` / `git tag`)* | Closed step-up bypass cleanly while preserving `PolicyAuditLog` unauthorized attempt logging; normalized `postgres://` URLs for cloud PostgreSQL |

---

## Appendix B — Final Submission Checklist Verification

- [x] **Requirements baseline & traceability matrix:** [`REQUIREMENTS_TRACEABILITY.md`](REQUIREMENTS_TRACEABILITY.md) & [`REQUIREMENTS_AUDIT.md`](../REQUIREMENTS_AUDIT.md)
- [x] **Final academic report (Abstract + Ch. 1–8 + References + Appendices):** [`FINAL_PROJECT_REPORT.md`](FINAL_PROJECT_REPORT.md)
- [x] **Source code, dependency specs & sanitized configuration:** `backend/requirements.txt`, `frontend/package.json`, `.env.example` templates, `.gitignore` verified
- [x] **Container & cloud deployment packaging:** [`Dockerfile`](../Dockerfile), [`docker-compose.yml`](../docker-compose.yml), [`render.yaml`](../render.yaml)
- [x] **Automated tests & quantitative raw evaluation data:** `backend/tests/` (`pytest`), `backend/scripts/run_evaluation_benchmarks.py`, [`documentation/evaluation_data/`](evaluation_data/)
- [x] **Threat model, architecture & request-flow diagrams:** [`THREAT_MODEL.md`](THREAT_MODEL.md), [`PROJECT_ARCHITECTURE.md`](PROJECT_ARCHITECTURE.md)
- [x] **User, administrator & installation guides:** [`USER_GUIDE.md`](USER_GUIDE.md), [`ADMIN_GUIDE.md`](ADMIN_GUIDE.md), [`INSTALLATION_GUIDE.md`](INSTALLATION_GUIDE.md)
- [x] **Viva presentation & demonstration contingency script + visual evidence:** [`VIVA_PRESENTATION_AND_DEMO_SCRIPT.md`](VIVA_PRESENTATION_AND_DEMO_SCRIPT.md), [`01_login_page.png`](evaluation_data/screenshots/01_login_page.png)
- [x] **AI & third-party declaration + zero secrets committed:** [`SECURITY_LIMITATIONS.md`](SECURITY_LIMITATIONS.md)
- [ ] **Remote GitHub repository push & live cloud deploy URL:** *Requires user GitHub/Render account authentication (`git remote add origin` + push).*

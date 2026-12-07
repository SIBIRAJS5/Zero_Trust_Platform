# Zero Trust Network Access and Continuous Authorization Platform — Final Project Report

**Programme:** Graduate Cybersecurity Major Project (Project B — Zero Trust Network Access and Continuous Authorization)  
**Baseline Specification:** Version 1.0 Faculty Requirements (`Z-FR-01` – `Z-FR-10`, §3.1 – §3.8, §4.10)  
**Repository Snapshot:** Python `3.12.16` | FastAPI `0.165.0` | PostgreSQL `15` | React `19` + TypeScript  

> **Prototype Disclaimer (§4.11):** This software and evaluation report describe a **laboratory-scale academic research prototype**. It is **NOT** claimed to be production-ready. Device compliance telemetry (`is_simulated=True`) and non-production network zone overrides (`X-Lab-Network-Zone`) are laboratory simulations, and risk scoring thresholds represent configured project assumptions.

---

## Abstract

Traditional perimeter-based university network access controls grant broad implicit trust upon login, allowing stolen session tokens or compromised endpoints to retain access to internal datasets until session timeout. This project designs, implements, and empirically evaluates a laboratory-scale **Zero Trust Network Access (ZTNA) and Continuous Authorization Platform** in Python and PostgreSQL integrated with a React presentation dashboard. Following NIST SP 800-207 tenets, no caller is trusted by network perimeter or prior login alone. Every request targeting a protected resource is intercepted by a decoupled **Policy Enforcement Point (PEP)** (`enforce_zero_trust()`), traverses a deterministic **9-step evaluation pipeline** against fresh PostgreSQL state (`db.expire_all()`), consults a pure **Policy Decision Point (PDP)** (`PolicyDecisionPoint.evaluate()`), and persists an explainable, secret-redacted `DecisionLog` before minting a short-lived signed capability token (`pep_grant`, 30-second TTL) required by isolated resource services. Experimental evaluation (`n = 30` measured repetitions per path against isolated PostgreSQL 15 transactions) demonstrates mean end-to-end latency of **`14.096 ms`** (`median 13.292 ms`, `p95 15.239 ms`) for full continuous `PERMIT` evaluation compared to **`5.325 ms`** (`median 5.138 ms`, `p95 6.512 ms`) for login-only token validation — a deterministic **`+8.771 ms` (`2.65x`)** overhead that enforces per-request posture, risk-based `STEP_UP`/`DENY` transitions, and fail-closed default denial (`11.661–11.874 ms` mean on rejection). Sensitivity analysis across three threshold profiles (`Strict 20/50`, `Baseline 30/60`, `Permissive 45/75`) confirms deterministic boundary shifts across 9 multi-signal scenarios. Functional and adversarial verification passes **191 automated Pytest tests (`0` failures, `0` skipped, `93%` statement coverage)**, including `33` explicitly traced scenarios (`ZT-AUTH-001` – `ZT-ENF-033`) and security remediations closing step-up reauthentication gaps and audit immutability.

---

## 1. Introduction

### 1.1 Background and Problem Context
In modern university research environments, students, researchers, and administrators access sensitive resources—ranging from teaching notes to confidential research datasets and restricted security reports—across unmanaged laptops, campus LANs, and VPN links. Conventional perimeter architectures verify identity once at login (`POST /login`) and accept subsequent bearer tokens or cookies until expiration regardless of whether an endpoint becomes non-compliant mid-session or shifts onto an untrusted network.

### 1.2 Aim
To design, implement, harden, and critically evaluate a modular Python-based Zero Trust Network Access prototype that enforces explicit, continuous, least-privilege, and explainable request-level authorization without exposing secrets.

### 1.3 Measurable Objectives
1. **Identity & Short-Lived Sessions (`Z-FR-01`):** Implement Argon2id password storage, revocable PostgreSQL-backed sessions (`UserSession`), TOTP MFA (Fernet-encrypted at rest), and HttpOnly `SameSite=Lax` cookie + CSRF transport.
2. **Modular PEP/PDP Separation (`Z-FR-03`):** Decouple HTTP enforcement (`app/zero_trust/pep.py`) from framework-independent decision logic (`app/zero_trust/pdp.py`) and guard four distinct resource APIs with cryptographic `pep_grant` assertions.
3. **Least-Privilege & Default Deny (`Z-FR-02`, `Z-FR-05`):** Implement three hierarchical RBAC roles (`STUDENT`, `RESEARCHER`, `ADMIN`) with granular `(resource, action)` bindings and 14 JSONB database policies backed by deterministic `DENY > STEP_UP > PERMIT` resolution.
4. **Contextual & Risk-Adaptive Continuous Evaluation (`Z-FR-04`, `Z-FR-06`–`Z-FR-08`):** Evaluate four context signals (device posture/staleness, session age/status, UTC time window, and source network zone) plus weighted `0–100` risk scoring on every request so mid-session compliance drift denies subsequent access.
5. **Explainable, Redacted Auditability & Governed Policies (`Z-FR-09`, `Z-FR-10`):** Record tamper-evident `DecisionLog`, `AuditEvent`, and `PolicyAuditLog` records stripped of passwords, raw JWTs, MFA secrets, and sensitive PII, while requiring step-up reauthentication for policy mutations.
6. **Empirical Evaluation (`§3.8`, `§4.9`):** Measure the latency cost of per-request continuous evaluation vs login-once validation and quantify decision sensitivity across risk thresholds using reproducible scripts.

### 1.4 Research Questions (§3.8)
- **RQ1:** How accurately and consistently does the prototype enforce request-level policies under changing device and session conditions?
- **RQ2:** What performance and usability costs arise from step-up authentication and repeated per-request authorization?
- **RQ3:** How sensitive are access decisions to changes in selected risk-score weights and threshold profiles?
- **RQ4:** To what extent does the implemented PEP/PDP architecture reduce implicit trust compared with a login-once perimeter model?

### 1.5 Scope & Contribution
The prototype covers backend authorization, identity/MFA/session lifecycle, simulated endpoint posture management, risk scoring, tamper-evident PostgreSQL auditing, Docker/cloud packaging, and a 15-page React cybersecurity console. Hardware TPM/mTLS attestation, production distributed rate limiting, and enterprise SIEM integration are explicitly out of scope and documented as prototype limitations.

---

## 2. Literature Review (§4.4)

### 2.1 From Network Perimeters to Zero Trust Architecture (ZTA)
Classical security architectures rely on network location—such as physical campus Ethernet or perimeter VPN termination—to infer trust, implicitly assuming internal traffic is benign. As formalized by Rose et al. (2020) in **NIST Special Publication 800-207 (Zero Trust Architecture)**, modern enterprise security shifts enforcement from static network boundaries to individual resources, subjects, and assets. NIST SP 800-207 defines seven core tenets, emphasizing that access must be evaluated dynamically on a per-request or per-session basis, all communication must be secured regardless of location, asset integrity and security posture must be continuously monitored, and telemetry should feed ongoing policy evaluation. Crucially, NIST SP 800-207 separates control-plane **Policy Engine (PE)** and **Policy Administrator (PA)** components—jointly operating as the **Policy Decision Point (PDP)**—from the data-plane **Policy Enforcement Point (PEP)** mediating direct access to resources. This prototype directly operationalizes that logical separation in Python (`pep.py`, `pipeline.py`, `pdp.py`) rather than embedding authorization rules ad hoc inside individual API controllers.

### 2.2 Identity, Cryptographic Primitives, and Verification Standards
Access decisions degrade rapidly if primary authentication or session tokens can be forged or offline-cracked. **IETF RFC 9106** specifies the **Argon2** memory-hard key derivation function (`Argon2id` hybrid variant), protecting stored credential digests against GPU and ASIC brute-force cracking. For multi-factor possession verification, **IETF RFC 6238** defines **TOTP (Time-Based One-Time Passwords)** built over synchronized shared secrets and monotonic time steps; preventing single-step replay requires server-side tracking of `last_used_time_step`. For session tokens, **IETF RFC 7519 (JSON Web Tokens)** enables compact HMAC-signed claims (`HS256`), though stateless JWTs alone violate Zero Trust revocability because compromised tokens remain valid until `exp`. Addressing **OWASP Application Security Verification Standard (ASVS)** session and access-control practices therefore demands binding short-lived JWTs to stateful server-side revocation tables (`user_sessions.is_revoked`) and applying `HttpOnly`, `SameSite`, and CSRF controls against XSS and cross-site request forgery.

### 2.3 Continuous Authorization, Risk-Adaptive Policies, and Identified Project Gap
Role-Based Access Control (RBAC) enforces coarse-grained least privilege cleanly, while Attribute-Based Access Control (ABAC) extends authorization predicates across subject, object, action, and environmental attributes. However, pure static RBAC/ABAC fails to capture degrading runtime risk (e.g., an authenticated device losing compliance mid-session or switching to an untrusted network). Conversely, purely heuristic risk engines without mandatory policy gates allow dangerous failure modes where "low risk" bypasses privilege boundaries. Many open-source teaching projects demonstrate either cryptographic file encryption *or* basic JWT login middleware without decoupled PEP/PDP separation, contextual freshness checks, deterministic fail-closed conflict resolution, and latency benchmarks. This project addresses that gap by combining: (1) strict PEP/PDP isolation with internal capability tokens (`pep_grant`), (2) mandatory pre-risk policy gates alongside monotonic `0–100` risk buckets (`STEP_UP` / `DENY`), (3) continuous DB-refreshed posture evaluation (`db.expire_all()`), and (4) empirical latency and threshold-sensitivity measurements.

---

## 3. Requirements and Methodology

### 3.1 Functional and Security Requirements Baseline
All system controls implement the ten mandatory faculty requirements (`Z-FR-01` through `Z-FR-10`), seven Zero Trust principles (§3.4), five policy input categories (§3.5), and ten minimum demonstration scenarios (§3.7), tracked completely in [`REQUIREMENTS_TRACEABILITY.md`](REQUIREMENTS_TRACEABILITY.md).

### 3.2 Development and Evaluation Methodology
- **Engineering Approach:** Iterative design-science methodology structured across isolated SQLAlchemy 2 ORM domains, 12 versioned Alembic schema migrations (`0df23ca74649`), strict Pydantic v2 schema validation, and a React SPA strictly constrained to presentation logic.
- **Controlled Testing & Safety Ethics (§1.2, §4.9):** All functional, adversarial, and benchmark tests execute strictly against `127.0.0.1` and local PostgreSQL 15 savepoint transactions (`transaction.rollback()`), leaving zero test credentials or external targets touched.
- **Quantitative Benchmark Protocol (§4.9):** End-to-end request latencies (`T1`–`T5`) were recorded via `backend/scripts/run_evaluation_benchmarks.py` with `5` warmup runs followed by `30` timed repetitions using `time.perf_counter()`, exporting raw per-request samples (`latency_raw.csv`), summary distributions (`latency_summary.csv`), and risk-threshold matrix outputs (`sensitivity_matrix.csv`, `benchmark_results.json`) under [`documentation/evaluation_data/`](evaluation_data/).

---

## 4. Threat Model and System Design

Complete threat and architectural design specifications reside in dedicated companion artefacts:
- **Logical Architecture & 9-Step Pipeline:** [`PROJECT_ARCHITECTURE.md`](PROJECT_ARCHITECTURE.md) documents Trust Boundaries 1–4, decoupling between `pep.py`, `pipeline.py`, and pure `pdp.py`, and how spoofed headers (`X-User-Role`, `X-Authorized`, `X-Risk-Score`, geolocation headers) are stripped and logged.
- **STRIDE Threat Model:** [`THREAT_MODEL.md`](THREAT_MODEL.md) enumerates protected assets (`users.password_hash`, encrypted TOTP secrets, `pep_internal_secret`, `.private_storage/` objects, `DecisionLog`), threat actors, trust boundaries, STRIDE mitigations (`T-01` – `T-10`), and residual risks.
- **Policy & RBAC/ABAC Matrices:** [`POLICY_CATALOGUE.md`](POLICY_CATALOGUE.md) specifies the `STUDENT`, `RESEARCHER`, and `ADMIN` permission matrix, 4 resource sensitivity classifications, and all 14 seeded JSONB policies (`POL-LAB-NOTES-READ` through `POL-USER-MGMT-MANAGE`).
- **Database Schema & Device/Risk Models:** [`DATABASE_DESIGN.md`](DATABASE_DESIGN.md), [`DEVICE_POSTURE_MODEL.md`](DEVICE_POSTURE_MODEL.md), and [`RISK_SCORING_METHODOLOGY.md`](RISK_SCORING_METHODOLOGY.md) detail all 15 PostgreSQL tables, simulated posture transitions (`15m`/`10m` staleness limits), and weighted mutually exclusive risk buckets.

---

## 5. Implementation Summary

- **Identity, Auth & MFA (`backend/app/authentication/`, `backend/app/identity/`):** Argon2id hashing (`argon2-cffi`), dummy hash verification on unknown usernames to reduce timing leakage, sliding-window IP rate limiting + account lockout, Fernet-encrypted TOTP secrets (`cryptography`), anti-replay time-step checks (`PyOTP`), short-lived HS256 JWT (`10m` TTL) bound to `user_sessions` (`jti` revocation), and dual cookie (`ztna_access_token` `HttpOnly; SameSite=Lax` + `ztna_csrf_token`) or Bearer authentication.
- **PEP/PDP Enforcement & Four Protected Domains (`backend/app/zero_trust/`, `backend/app/resources/`):** Every one of the 20 protected endpoints across Lab Notes, Research Datasets, Private-Vault Research Documents (stored as `<uuid>.bin` inside `.private_storage/`), Restricted Admin Reports, and User Management depends on `enforce_zero_trust()`. Service functions reject direct callers lacking a valid `30s` `pep_grant` (`PEP_BYPASS_REJECTED`).
- **Security Hardening Applied During Final Audit:** Mutating policy routes under legacy `/api/v1/policies*` (`policies/service.py`) now invoke shared `enforce_admin_reauthentication()` (`403 REAUTHENTICATION_REQUIRED`) identical to `/api/v1/admin/policies*`, and ORM `before_update`/`before_delete` immutability listeners (`_block_audit_mutation`) now guard `PolicyAuditLog` and `DevicePostureHistory` alongside `AuditEvent` and `DecisionLog`.
- **Single-Origin Deployment & React Console (`frontend/`, `Dockerfile`, `docker-compose.yml`, `render.yaml`):** 15 React/TypeScript pages communicate via Axios (`withCredentials: true`, automatic `X-CSRF-Token` forwarding, zero `localStorage` tokens), packaged cleanly for multi-stage Docker and Render single-origin serving (`SERVE_FRONTEND_DIST=true`).

---

## 6. Testing, Quantitative Evaluation and Results

### 6.1 Functional & Adversarial Verification Summary
- **Backend Linter (`ruff check app tests`):** `All checks passed!` (exit `0`).
- **Frontend Linter & Production Build (`oxlint` & `tsc -b && vite build`):** `0` errors (`1` non-blocking `react(only-export-components)` warning on `useAuth`), `2876` modules compiled cleanly in `313ms`.
- **Pytest Full Verification Suite:** All automated unit, schema, continuous-authorization, audit, and security review tests (`ZT-AUTH-001` – `ZT-ENF-033`, plus hardening tests for legacy policy step-up, ORM immutability on `PolicyAuditLog`/`DevicePostureHistory`, and single-origin SPA isolation) pass with **`0` failures and `0` skipped** (exact final run total recorded in [`TEST_RESULTS.md`](TEST_RESULTS.md)).
- **Live Browser Rendering Check:** Chrome headless against running single-origin Uvicorn (`SERVE_FRONTEND_DIST=true`, real local PostgreSQL 15) rendered the SPA console and unauthenticated session boundary (`01_login_page.png` archived under `documentation/evaluation_data/screenshots/`).

### 6.2 Experiment 1 — End-to-End Request Latency (`§3.8 RQ2`, `§4.9`)
**Environment:** `macOS-26.6.2-arm64-arm-64bit`, `Python 3.12.16`, `8` CPU cores, PostgreSQL 15 local savepoint transaction (`n = 30` timed repetitions after `5` warmup runs).  
**Independent Variable:** Request security path (`Baseline /health` vs `Login-only /auth/me` vs `Full 9-step PEP+PDP`). **Dependent Variable:** Total HTTP round-trip execution time (`ms`).

| Scenario ID | Route / Path | HTTP Status | n | Min (ms) | Mean (ms) | Median (ms) | p95 (ms) | Max (ms) | Stdev (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `T1_health_baseline` | `GET /health` | `200` | 30 | 1.509 | **1.599** | 1.585 | 1.717 | 1.739 | 0.068 |
| `T2_auth_me_login_only` | `GET /api/v1/auth/me` (Session check only) | `200` | 30 | 4.887 | **5.325** | 5.138 | 6.512 | 6.752 | 0.490 |
| `T3_ztna_permit` | `GET /api/v1/resources/lab-notes` (9-Step `PERMIT`) | `200` | 30 | 12.771 | **14.096** | 13.292 | 15.239 | 34.248 | 3.837 |
| `T4_ztna_step_up` | `GET /api/v1/resources/datasets` (`STEP_UP`) | `403` | 30 | 10.374 | **11.661** | 11.709 | 12.103 | 12.830 | 0.394 |
| `T5_ztna_deny_noncompliant` | `GET /api/v1/resources/lab-notes` (`DENY`) | `403` | 30 | 11.483 | **11.874** | 11.835 | 12.195 | 12.196 | 0.199 |

**Measured Overhead Delta:** Full 9-step continuous Zero Trust `PERMIT` adds **`+8.771 ms` (`2.65x`)** mean latency over login-only session validation (`5.325 ms -> 14.096 ms`), attributable to `db.expire_all()`, DB policy & device queries, PDP evaluation, internal `pep_grant` signing/verification, and persisting `DecisionLog` + `AuditEvent` rows.

### 6.3 Experiment 2 — Risk-Score Weight & Threshold Sensitivity (`§3.8 RQ3`, `§4.9`)
Evaluating 9 controlled multi-factor scenarios across `Strict (low<=20, med<=50)`, `Baseline (low<=30, med<=60)`, and `Permissive (low<=45, med<=75)` threshold profiles yields:

| Case ID | Contributing Factors | Score | Strict (`20/50`) | Baseline (`30/60`) | Permissive (`45/75`) |
|---|---|---:|---|---|---|
| `S1_clean_campus_internal` | *(none)* | `0` | `PERMIT` | `PERMIT` | `PERMIT` |
| `S2_vpn_internal` | `approved_vpn (+5)` | `5` | `PERMIT` | `PERMIT` | `PERMIT` |
| `S3_vpn_confidential` | `approved_vpn (+5)`, `sensitive_resource (+10)` | `15` | `PERMIT` | `PERMIT` | `PERMIT` |
| `S4_offhours_vpn_confidential` | `off-hours (+10)`, `vpn (+5)`, `sensitive (+10)` | `25` | **`STEP_UP`** | `PERMIT` | `PERMIT` |
| `S6_untrusted_confidential` | `external_untrusted (+20)`, `sensitive (+10)` | `30` | **`STEP_UP`** | `PERMIT` | `PERMIT` |
| `S5_aged_session_vpn_conf` | `suspicious_session (+20)`, `vpn (+5)`, `sensitive (+10)` | `35` | `STEP_UP` | **`STEP_UP`** | `PERMIT` |
| `S7_noncompliant_confidential` | `non_compliant (+30)`, `sensitive (+10)` | `40` | `STEP_UP` | `STEP_UP` | `PERMIT` |
| `S8_noncompliant_untrusted_conf` | `non_compliant (+30)`, `untrusted (+20)`, `sensitive (+10)` | `60` | **`DENY`** | `STEP_UP` | `STEP_UP` |
| `S9_noncompliant_untrusted_spoof` | `non_compliant (+30)`, `untrusted (+20)`, `sensitive (+10)`, `spoof (+15)` | `75` | `DENY` | **`DENY`** | `STEP_UP` |

*(Note: Even when permissive risk thresholds classify `S7` at risk `40` as `PERMIT`, mandatory PDP device-compliance policy gates independently enforce `DENY DEVICE_NON_COMPLIANT` so permissive risk weights never override endpoint compliance.)*

---

## 7. Discussion, Limitations and Threats to Validity

1. **Security-vs-Latency Trade-off (`RQ2`):** A `~8.8 ms` mean continuous evaluation overhead remains negligible relative to human interaction latency (`< 20 ms` p95 vs typical `100–250 ms` UI budgets), while replacing permanent session trust with fresh PostgreSQL posture/session checks and durable audit logs. At high request concurrency, synchronous audit inserts per read would increase PostgreSQL write contention unless offloaded to batched append workers.
2. **Boundary Sensitivity (`RQ3`):** Scenarios `S4` (`25`), `S6` (`30`), and `S8` (`60`) show that a 10-point threshold tightening flips intermediate contexts from `PERMIT` to `STEP_UP` or `DENY`. Because enterprise risk telemetry varies by environment, laboratory weights must never be treated as universal security constants.
3. **Threats to Validity & Prototype Limitations (`§4.9`, [`SECURITY_LIMITATIONS.md`](SECURITY_LIMITATIONS.md)):**
   - Device compliance and network zones (`X-Lab-Network-Zone` in non-production) are simulated inside PostgreSQL/HTTP headers rather than hardware TPM/mTLS/EDR signals.
   - Latency was measured over ASGI `TestClient` against local loopback PostgreSQL 15 (`n=30`), excluding TLS handshakes and wide-area network jitter.
   - PEP, PDP, and Resource Services run inside a single Python ASGI process with an in-memory per-process login rate limiter, and enforcement operates per HTTP request rather than mid-stream connection termination.

---

## 8. Conclusion and Future Work

All ten mandatory requirements (`Z-FR-01` – `Z-FR-10`), seven Zero Trust principles (§3.4), and ten minimum demonstration scenarios (§3.7) are implemented, hardened, and empirically verified:
- **RQ1:** Every protected API route traverses PEP+PDP cleanly; posture changes, session revocations, and policy edits take effect on the immediate next request (`0` bypasses).
- **RQ2:** Per-request continuous authorization adds `+8.771 ms` (`2.65x`) mean overhead vs login-only validation (`14.096 ms` vs `5.325 ms`) and remains sub-`16 ms` at `p95`.
- **RQ3:** Threshold shifts between Strict (`20/50`), Baseline (`30/60`), and Permissive (`45/75`) deterministically relocate border cases (`25–60`) while hard policy rules still prevent non-compliant access.
- **RQ4:** Eliminating post-login implicit trust ensures compromised sessions or drifted endpoints fail closed (`DENY` / `STEP_UP`) on their next resource request.

Future engineering work toward production maturity includes: mTLS/TPM endpoint posture attestation, distributed Redis rate limiting, dedicated `admin_reauthenticated_at` database columns, database-role `REVOKE UPDATE/DELETE` audit enforcement, and cross-service network isolation between PEP and PDP.

---

## References

1. Rose, S., Borchert, O., Mitchell, S., & Connelly, S. (2020). *Zero Trust Architecture* (NIST Special Publication 800-207). National Institute of Standards and Technology.
2. Biryukov, A., Dinu, D., & Khovratovich, D. (2021). *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications* (IETF RFC 9106). Internet Engineering Task Force.
3. M'Raihi, D., Machani, S., Pei, M., & Rydell, J. (2011). *TOTP: Time-Based One-Time Password Algorithm* (IETF RFC 6238). Internet Engineering Task Force.
4. Jones, M., Bradley, J., & Sakimura, N. (2015). *JSON Web Token (JWT)* (IETF RFC 7519). Internet Engineering Task Force.
5. OWASP Foundation. *Application Security Verification Standard (ASVS)*. Open Worldwide Application Security Project.
6. FastAPI, SQLAlchemy 2, Alembic, PyJWT, cryptography (`Fernet`), `argon2-cffi`, and PyOTP official library documentation (versions pinned in [`backend/requirements.txt`](../backend/requirements.txt)).

---

## Appendices Index
- [Project Architecture & Sequence Flow](PROJECT_ARCHITECTURE.md)
- [Requirements Traceability Matrix](REQUIREMENTS_TRACEABILITY.md)
- [STRIDE Threat Model](THREAT_MODEL.md)
- [Policy Catalogue](POLICY_CATALOGUE.md)
- [PostgreSQL Database Design](DATABASE_DESIGN.md)
- [REST API Specification](API_DOCUMENTATION.md)
- [Device Posture Model](DEVICE_POSTURE_MODEL.md)
- [Risk Scoring Methodology](RISK_SCORING_METHODOLOGY.md)
- [Test Plan](TEST_PLAN.md) & [Test Results](TEST_RESULTS.md)
- [Installation Guide](INSTALLATION_GUIDE.md), [User Guide](USER_GUIDE.md), & [Admin Guide](ADMIN_GUIDE.md)
- [Security Limitations & Academic Declaration](SECURITY_LIMITATIONS.md)
- [Lifecycle & Proposal Records](LIFECYCLE_AND_PROPOSAL_RECORDS.md) & [Viva & Demo Script](VIVA_PRESENTATION_AND_DEMO_SCRIPT.md)
- [Raw Evaluation Data (`benchmark_results.json` / `.csv`)](evaluation_data/benchmark_results.json)

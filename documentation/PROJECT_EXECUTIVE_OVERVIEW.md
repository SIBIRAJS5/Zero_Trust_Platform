# Zero Trust Network Access & Continuous Authorization Platform — Executive Overview

**Submitted By:** SIBIRAJ S  
**Project Track:** Graduate Cybersecurity Major Project (Project B)  
**Technology Stack:** Python `3.12.16` | FastAPI `0.165.0` | PostgreSQL `15` | React `19` + TypeScript | Docker / Render  
**Verification Baseline:** `191 / 191` Pytest Tests Passed (`93%` coverage) | `33 / 33` Security Scenarios Verified | Mean Continuous Auth Overhead: `+8.771 ms` (`n = 30`)  
**Prototype Notice:** Laboratory-scale academic research prototype (`is_simulated=True` device posture); not claimed production-ready.

---

## 1. Executive Summary & Problem Statement
- **Problem:** Traditional campus login systems verify credentials once at login and grant implicit trust until session expiry. If a laptop becomes compromised or moves to an untrusted network mid-session, old perimeter tokens still grant access.
- **Solution:** A request-level **Zero Trust Network Access (ZTNA)** platform implementing **NIST SP 800-207** tenets. Every HTTP request to a protected resource is intercepted by a **Policy Enforcement Point (PEP)**, evaluated fresh across identity, session, device compliance, network zone, UTC window, and risk score by a decoupled **Policy Decision Point (PDP)**, logged without secrets, and permitted only with a 30-second signed capability token (`pep_grant`).

## 2. Core Architecture & 9-Step Request Flow
1. **Untrusted Edge (React SPA):** 15 presentation-only pages (`HttpOnly; SameSite=Lax` cookies + `X-CSRF-Token`, zero `localStorage` tokens, zero RBAC logic in React).
2. **PEP Gate (`enforce_zero_trust`):** Authenticates JWT + PostgreSQL `UserSession` (`db.expire_all()`), rejects spoofed client headers (`X-User-Role`, `X-Authorized`, `X-Risk-Score`), and blocks direct resource bypasses.
3. **PDP Engine (`PolicyDecisionPoint`):** Pure Python evaluation logic with zero HTTP framework imports; enforces least privilege and fail-closed `DENY > STEP_UP > PERMIT` resolution (`POL-PEP-FAIL-CLOSED` on outage).
4. **Protected Resource Services & Private Vault:** Four segmented APIs (`lab-notes`, `research-datasets`, `research-documents`, `admin-reports`, `user-management`) plus non-web `.private_storage/<uuid>.bin` file storage gated by `30s` signed `pep_grant` assertions.

## 3. Identity, Least Privilege, Posture & Risk Scoring
- **Identity & MFA:** `Argon2id` password hashing (`argon2-cffi`), IP sliding-window rate limiting + account lockout, Fernet-encrypted `TOTP` MFA with anti-replay time-step checks (`PyOTP`), and revocable PostgreSQL sessions (`jti`).
- **RBAC Least Privilege:** `STUDENT` (`lab-notes:read` only), `RESEARCHER` (read/write/upload datasets & notes without delete/admin), `ADMIN` (full 14 permissions + step-up reauthenticated management).
- **Simulated Device Posture (`is_simulated=True`):** Devices start `REGISTERED + UNKNOWN`, must be verified `COMPLIANT`, and enforce `15m` (standard) / `10m` (restricted) freshness ceilings.
- **Weighted Risk Engine (`0–100`):** Non-overlapping buckets (`+30` device, `+20` session/anomalies, `+10` temporal, `+20/+15/+5` network zone, `+10` sensitive target, `+15` spoof anomaly) mapped to `LOW (0–30 PERMIT)`, `MEDIUM (31–60 STEP_UP)`, and `HIGH (61–100 DENY)`. Low risk never overrides missing permissions or non-compliant devices.

## 4. Continuous Authorization Proof (`T1 → T2 → T3`)
- **T1:** Verified Researcher accesses `/api/v1/resources/lab-notes` (`COMPLIANT`, MFA verified, `campus_lan`) → **`200 PERMIT`**.
- **T2:** Administrator changes that same device to `NON_COMPLIANT` (session stays logged in, same JWT/cookie).
- **T3:** Researcher immediately requests `/api/v1/research-documents` → **`403 ACCESS_DENIED` (`DEVICE_NON_COMPLIANT`)** with a fresh `DecisionLog` row recorded before any resource handler runs.

## 5. Observed Evaluation & Verification Highlights
- **Latency Overhead (`n = 30`, PostgreSQL 15):** `/health` `1.599 ms`, login-only `/auth/me` `5.325 ms`, full 9-step `PERMIT` `14.096 ms` (`+8.771 ms` / `2.65x`), `STEP_UP` `11.661 ms`, `DENY` `11.874 ms`.
- **Risk Sensitivity:** Strict (`20/50`) escalates boundary cases (`25–30`) to `STEP_UP` and `60` to `DENY`; Baseline (`30/60`) escalates `35–60` and denies `>=75`; Permissive (`45/75`) shifts `STEP_UP` to `60–75` while mandatory compliance gates still block non-compliant endpoints.
- **Automated Verification:** `191 / 191` Pytest tests passing (`93%` statement coverage), `ruff check` (`0` errors), `oxlint` (`0` errors, `1` warning), `tsc -b && vite build` (`2876` modules in `291ms`), all `Z-FR-01`–`Z-FR-10` satisfied.

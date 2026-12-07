# Risk Scoring Methodology — Zero Trust Network Access Platform

**Related Requirements:** `Z-FR-06`, `Z-FR-07`, §3.5 Policy Model, §3.6 Design Artefacts  
**Source Modules:** [`backend/app/zero_trust/risk_engine.py`](../backend/app/zero_trust/risk_engine.py), [`backend/app/zero_trust/context.py`](../backend/app/zero_trust/context.py), [`backend/app/config.py`](../backend/app/config.py)

---

## 1. Design Philosophy & Academic Assumption Notice

Every request receives a deterministic weighted risk score from `0` to `100` computed cleanly from server-side signals in `assess_risk()` (`app/zero_trust/risk_engine.py`).

As documented explicitly in `risk_engine.py` (`_MODEL_ASSUMPTION_NOTE`) and required by §3.5 of the faculty requirements:
> *"Configured risk weights and thresholds are laboratory project assumptions, not universal security standards. Low risk never overrides mandatory permissions or mandatory device compliance policies."*

---

## 2. Configured Risk Factor Weights (`app/config.py`)

To prevent inflation where closely correlated issues (e.g., an unregistered device that also has `UNKNOWN` compliance) would double-count, `risk_engine.py` organizes signals into **mutually exclusive buckets**:

| Bucket | Condition | Default Weight | Env Config Key | Reason Code |
|---|---|---:|---|---|
| **Device** *(exclusive)* | Missing `device_id`, not `REGISTERED`, `UNKNOWN` compliance, or `UNKNOWN` device signal | `+30` | `RISK_WEIGHT_UNKNOWN_DEVICE` | `RISK_UNKNOWN_OR_UNREGISTERED_DEVICE` |
| **Device** *(exclusive fallback)* | `NON_COMPLIANT`, `is_stale`, `posture_result=DENY`, or `SUSPICIOUS`/`STALE` signal | `+30` | `RISK_WEIGHT_NON_COMPLIANT_DEVICE` | `RISK_NON_COMPLIANT_OR_STALE_DEVICE` |
| **Session** *(deduplicated once)* | Non-`ACTIVE` status, `SUSPICIOUS`/`STALE`/`UNKNOWN` session signal (e.g., age > 50% TTL), OR `failed_login_attempts >= 3` | `+20` | `RISK_WEIGHT_SUSPICIOUS_SESSION` | `RISK_SUSPICIOUS_OR_AGED_SESSION` |
| **Session Adjustment** | Admin-configured dynamic elevation (`risk_adjustment > 0` on `UserSession`) | `+N` (`0..100`) | *(DB `user_sessions.risk_adjustment`)* | `RISK_DYNAMIC_SESSION_ADJUSTMENT` |
| **Temporal** *(once)* | Timestamp outside policy/resource UTC window or `SUSPICIOUS`/`UNKNOWN` | `+10` | `RISK_WEIGHT_UNUSUAL_ACCESS_TIME` | `RISK_UNUSUAL_ACCESS_TIME` |
| **Network** *(exclusive)* | `external_untrusted` zone | `+20` | `RISK_WEIGHT_UNTRUSTED_NETWORK` | `RISK_EXTERNAL_UNTRUSTED_NETWORK` |
| **Network** *(exclusive)* | `unknown` network zone | `+15` | `RISK_WEIGHT_UNKNOWN_NETWORK` | `RISK_UNKNOWN_NETWORK_CATEGORY` |
| **Network** *(exclusive)* | `approved_vpn` remote zone | `+5` | `RISK_WEIGHT_VPN_NETWORK` | `RISK_REMOTE_APPROVED_VPN` |
| **Resource** | Target sensitivity is `confidential` or `restricted` | `+10` | `RISK_WEIGHT_SENSITIVE_RESOURCE` | `RISK_SENSITIVE_RESOURCE_TARGET` |
| **Anomalies** | Each unique anomaly key (e.g., `client_role_spoof_attempt`) | `+15` each | `RISK_WEIGHT_CONTEXTUAL_ANOMALY` | `RISK_ANOMALY_<KEY>` |

**Normalization:**
$$\text{risk\_score} = \max\bigl(0,\ \min(\text{raw\_score},\ 100)\bigr)$$
where `raw_score` is preserved in `RiskAssessment` alongside per-factor `contributions` for full audit explainability.

---

## 3. Risk Bands & Policy Threshold Decision Interaction

### 3.1 Global Risk Engine Bands (`classify_risk_score`)
Configured via `RISK_THRESHOLD_LOW_MAX = 30` and `RISK_THRESHOLD_MEDIUM_MAX = 60`:

| Normalized Score | Risk Level | Recommended Outcome | Interpretation |
|---:|---|---|---|
| `0 – 30` (`<= low_max`) | `LOW` | `PERMIT` | Normal laboratory baseline (`0` on compliant campus LAN internal access) |
| `31 – 60` (`<= medium_max`) | `MEDIUM` | `STEP_UP` | Elevated posture/network/session signals requiring fresh MFA verification |
| `61 – 100` (`> medium_max`) | `HIGH` | `DENY` | Combined severe risk signals; access denied regardless of MFA |

### 3.2 Per-Policy Runtime Enforcement (`PolicyDecisionPoint.evaluate`)
Individual `AccessPolicy` rows configure resource-specific ceilings checked in `pdp.py:L711-729`:
1. If `risk_score >= rule.deny_risk_threshold` -> **`DENY`** (`RISK_SCORE_EXCEEDS_DENY_THRESHOLD`). Default `deny_risk_threshold` is `70` for standard/confidential resources, `60` for admin delete/reports/read, and `55` for `user-management:manage`.
2. Else if `risk_score >= rule.step_up_risk_threshold` AND `not session.mfa_verified` -> **`STEP_UP`** (`RISK_THRESHOLD_STEP_UP_REQUIRED`). Default `step_up_risk_threshold` is `40` (general), `30` (admin/delete), or `25` (`user-management:manage`).
3. If `risk_score` changes across requests in the same `UserSession`, `pipeline.py:L253-277` emits a `RISK_SCORE_CHANGED` (`RISK_SCORE_DELTA`) audit event.

### 3.3 Exact Boundary Conditions (Verified in `ZT-RISK-026`)
- `classify_risk_score`: `30 -> LOW/PERMIT`, `31 -> MEDIUM/STEP_UP`, `60 -> MEDIUM/STEP_UP`, `61 -> HIGH/DENY`.
- PDP against `POL-LAB-NOTES-READ` (`step_up=40`, `deny=70`):
  - Risk `39` (without MFA) -> `200 PERMIT`
  - Risk `40` (without MFA) -> `403 STEP_UP_REQUIRED` (`RISK_THRESHOLD_STEP_UP_REQUIRED`)
  - Risk `69` (with MFA verified) -> `200 PERMIT`
  - Risk `70` (with MFA verified) -> `403 ACCESS_DENIED` (`RISK_SCORE_EXCEEDS_DENY_THRESHOLD`)

---

## 4. Limitations & Unexecuted Quantitative Work
1. **No Empirical Sensitivity Benchmark Performed:** Weights are justified structurally (e.g., `NON_COMPLIANT` `+30` + `CONFIDENTIAL` `+10` = `40` hits `STEP_UP` threshold; adding `EXTERNAL_UNTRUSTED` `+20` pushes to `60`/`DENY`), but the repository does **not** yet contain a repeatable weight-sensitivity or latency experiment script per §3.8 / §4.9.
2. **Static Weights:** Weights do not adapt via statistical/ML anomaly baselines across historical logins; risk tuning is configuration-driven.


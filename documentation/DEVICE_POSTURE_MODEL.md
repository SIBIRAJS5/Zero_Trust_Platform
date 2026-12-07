# Device Posture Model and Simulation Method

**Related Requirements:** `Z-FR-06`, `Z-FR-08`, §3.5 Policy Inputs, §3.6 Design Artefacts  
**Source Modules:** [`backend/app/devices/models.py`](../backend/app/devices/models.py), [`backend/app/devices/service.py`](../backend/app/devices/service.py), [`backend/app/devices/posture_evaluator.py`](../backend/app/devices/posture_evaluator.py), [`backend/app/devices/router.py`](../backend/app/devices/router.py)

---

## 1. Purpose & Simulation Transparency Disclaimer

Real-world enterprise ZTNA deployments ingest cryptographically signed endpoint posture telemetry from MDM/EDR agents (e.g., disk encryption state, OS patch level, TPM device certificates). Because this prototype runs in an academic laboratory environment without external MDM/EDR hardware infrastructure:
- Every `Device` and `DevicePostureHistory` row explicitly sets `is_simulated = True` (`devices/models.py:L72-77`).
- Both User and Admin React dashboards clearly label device posture as **Simulated Device Posture**.
- Compliance states are managed server-side in PostgreSQL (`devices` table) by authorized administrators (`ADMIN`) and can never be modified by ordinary users or self-asserted via HTTP headers (`X-Device-Compliance` is ignored).

---

## 2. Device State Machine

```mermaid
stateDiagram-v2
    [*] --> REGISTERED_UNKNOWN : POST /devices/register\n(last_assessed_at = None)
    REGISTERED_UNKNOWN --> REGISTERED_COMPLIANT : Admin updates -> COMPLIANT\n(last_assessed_at = now)
    REGISTERED_UNKNOWN --> REGISTERED_NON_COMPLIANT : Admin updates -> NON_COMPLIANT\n(last_assessed_at = now)
    REGISTERED_COMPLIANT --> REGISTERED_NON_COMPLIANT : Admin simulates drift -> NON_COMPLIANT
    REGISTERED_NON_COMPLIANT --> REGISTERED_COMPLIANT : Admin remediates -> COMPLIANT
    REGISTERED_COMPLIANT --> UNREGISTERED_UNKNOWN : Owner or Admin calls /unregister
    REGISTERED_NON_COMPLIANT --> UNREGISTERED_UNKNOWN : Owner or Admin calls /unregister
    REGISTERED_COMPLIANT --> REVOKED_UNKNOWN : Admin sets registration_status = REVOKED
```

### Registration States (`RegistrationStatus`)
- `REGISTERED`: Active registered device bound to `owner_id`. Default upon `/api/v1/devices/register`.
- `UNREGISTERED`: De-registered via `/api/v1/devices/{device_id}/unregister` or Admin update. Resets `compliance_status` to `UNKNOWN`.
- `REVOKED`: Administratively revoked endpoint (`devices/service.py:L163-167`); forces `compliance_status = UNKNOWN`.

### Compliance States (`ComplianceStatus`)
- `UNKNOWN`: Default on initial registration (`last_assessed_at = None`) and whenever `UNREGISTERED`/`REVOKED`. Fails closed (`DEVICE_COMPLIANCE_UNKNOWN`).
- `COMPLIANT`: Endpoint passes simulated security baseline (within assessment age threshold).
- `NON_COMPLIANT`: Simulated endpoint failure (e.g., disabled firewall, malware alert, out-of-date OS). Immediately triggers `DENY` (`DEVICE_NON_COMPLIANT`).

---

## 3. Deterministic 8-Step Posture Evaluation Order

Every protected resource request sends `X-Device-ID` and executes `evaluate_device_posture()` (`backend/app/devices/posture_evaluator.py:L83-286`) in strict fail-closed order:

| Step | Condition Checked | PostureResult | Reason Code | Notes |
|---|---|---|---|---|
| 1 | `device_id` missing or invalid UUID format | `DENY` (or `STEP_UP_REQUIRED` if enabled) | `DEVICE_ID_MISSING_OR_INVALID` | `is_stale=True`, `device_id=None` |
| 2 | `Device` row not found in PostgreSQL | `DENY` | `DEVICE_UNKNOWN_NOT_FOUND` | `pipeline.py` stores `DecisionLog.device_id=None` to prevent FK crash |
| 3 | `device.owner_id != user_id` | `DENY` | `DEVICE_OWNERSHIP_MISMATCH` | Blocks horizontal use of another user's compliant device |
| 4 | `registration_status == REVOKED` | `DENY` | `DEVICE_REVOKED` | — |
| 5 | `registration_status != REGISTERED` | `DENY` | `DEVICE_UNREGISTERED` | Treated as `DEVICE_NOT_REGISTERED` by PDP |
| 6 | `compliance_status == NON_COMPLIANT` | `DENY` | `DEVICE_NON_COMPLIANT` | Risk adds `+30` (`non_compliant_device_weight`) |
| 7 | `compliance_status != COMPLIANT` | `DENY` | `DEVICE_COMPLIANCE_UNKNOWN` | Covers newly registered `UNKNOWN` devices |
| 8 | `last_assessment is None` or `age < 0` or `age > max_age_minutes` | `DENY` | `DEVICE_ASSESSMENT_MISSING` / `DEVICE_POSTURE_STALE` | `is_stale=True` triggers `DEVICE_POSTURE_UNSAFE_OR_STALE` in PDP |
| 9 | All checks pass | `PASS` | `DEVICE_POSTURE_COMPLIANT` | `is_stale=False` |

### Freshness / Staleness Thresholds
- **Standard Resources (`lab-notes`, `research-datasets`, `research-documents`):** `DEVICE_POSTURE_MAX_AGE_MINUTES = 15` (`app/config.py:L87`).
- **Restricted Resources (`policy-admin`, `admin-reports`, `user-management`):** Tightened to `min(DEVICE_POSTURE_MAX_AGE_MINUTES, 10) = 10 minutes` (`context.py:L130`), passed directly from `pipeline.py:L148-159` into `evaluate_device_posture(max_age_minutes=...)`.

---

## 4. Posture Auditability & History

- Every registration, unregistration, approved simulated posture change, and unauthorized posture modification attempt emits structured records:
  - `device_posture_history`: Tracks `previous_registration_status`, `new_registration_status`, `previous_compliance_status`, `new_compliance_status`, `actor_user_id`, `reason`, and `assessed_at`.
  - `audit_events`: Emits `DEVICE_REGISTERED`, `DEVICE_POSTURE_UPDATED`, `DEVICE_UNREGISTERED`, and `DEVICE_POSTURE_UPDATE_DENIED` (when a non-admin attempts `PATCH /devices/{id}/posture`).

---

## 5. Known Simulation Limitations

1. **No Cryptographic Hardware Binding:** `X-Device-ID` is a bearer UUID header rather than a client mTLS certificate or hardware TPM Proof-of-Possession signature. If an attacker compromises User A's credentials/session AND knows User A's `device_id`, `device.owner_id == user_id` passes.
2. **Manual Administrative Trigger:** Staleness naturally expires by clock (`10m`/`15m`), but compliance transitions (`COMPLIANT` <-> `NON_COMPLIANT`) require explicit administrator action in the console or test harness.


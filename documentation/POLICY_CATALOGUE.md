# Policy Catalogue, RBAC & Resource Matrices

**Related Requirements:** `Z-FR-02`, `Z-FR-05`, `Z-FR-10`, §3.5 Policy Model, §3.6 Design Artefacts  
**Source Modules:** [`backend/app/policies/seed.py`](../backend/app/policies/seed.py), [`backend/app/identity/seed.py`](../backend/app/identity/seed.py), [`backend/app/zero_trust/pdp.py`](../backend/app/zero_trust/pdp.py), [`backend/app/schemas/policies.py`](../backend/app/schemas/policies.py)

---

## 1. Resource Sensitivity Classification Matrix (§3.6)

Every protected resource identifier belongs to `DEFAULT_RESOURCE_CATALOGUE` (`app/zero_trust/pdp.py`) and enforces an explicit action allowlist and sensitivity tier (`ResourceSensitivity` in `app/policies/mfa_policy.py`):

| Resource ID | Sensitivity Tier | Allowed Actions | Max Posture Age | Default Session Max Age | MFA Required by Tier |
|---|---|---|---|---|---|
| `lab-notes` | `internal` | `read`, `write` | `15 min` | `600s` (10m) | Policy-driven (`false` default) |
| `research-datasets` | `confidential` | `read`, `upload`, `delete` | `15 min` | `600s` (10m) | Yes (`true`) |
| `research-documents` | `confidential` | `read`, `upload`, `delete` | `15 min` | `600s` (10m) | Yes (`true`) |
| `policy-admin` | `restricted` | `read`, `administer` | `10 min` | `300s` (5m) | Yes (`true`) |
| `admin-reports` | `restricted` | `read`, `create` | `10 min` | `300s` (5m) | Yes (`true`) |
| `user-management` | `restricted` | `read`, `manage` | `10 min` | `300s` (5m) | Yes (`true`) |

Unknown resource IDs or actions outside a resource's allowlist are rejected fail-closed (`UNKNOWN_OR_MISSING_RESOURCE` / `UNKNOWN_OR_MISSING_ACTION`, `POL-DEFAULT-DENY`).

---

## 2. Identity Role-Permission Matrix (§3.6)

Seeded by `seed_default_roles_and_permissions` (`app/identity/seed.py`). Roles cannot be self-assigned during registration (`POST /api/v1/auth/register` always assigns `STUDENT`). Total built-in permissions: **14** (`ADMIN` = 14, `RESEARCHER` = 6, `STUDENT` = 1).

| Resource | Action | `STUDENT` | `RESEARCHER` | `ADMIN` |
|---|---|---|---|---|
| `lab-notes` | `read` | Allow (subject to policy) | Allow (subject to policy) | Allow (subject to policy) |
| `lab-notes` | `write` | Deny | Allow | Allow |
| `research-datasets` | `read` | Deny | Allow | Allow |
| `research-datasets` | `upload` | Deny | Allow | Allow |
| `research-datasets` | `delete` | Deny | Deny | Allow |
| `research-documents` | `read` | Deny | Allow | Allow |
| `research-documents` | `upload` | Deny | Allow | Allow |
| `research-documents` | `delete` | Deny | Deny | Allow |
| `policy-admin` | `read` | Deny | Deny | Allow |
| `policy-admin` | `administer` | Deny | Deny | Allow |
| `admin-reports` | `read` | Deny | Deny | Allow |
| `admin-reports` | `create` | Deny | Deny | Allow |
| `user-management` | `read` | Deny | Deny | Allow |
| `user-management` | `manage` | Deny | Deny | Allow |

**ABAC Attributes:** Users carry a server-stored `attributes` JSONB dictionary (e.g., `{"department": "cybersecurity"}`). Policies may constrain `subject_conditions.attributes` with scalar equality or list membership checks; only administrators with explicit `user-management:manage` authorization may update `user.attributes`.

---

## 3. Initial Policy Catalogue (14 Database Policies)

All 14 baseline policies require registered & compliant devices (`require_registered=True`, `require_compliant=True`) and have `decision=PERMIT` at rule match unless context, risk, MFA, or device checks fail. Conflict resolution across matching active rules is deterministic: **`DENY` effect > `STEP_UP` effect > `PERMIT` effect**, ordered next by ascending `priority` integer and `policy_id`.

| Policy ID | Pri | Resource | Action | Roles | MFA Req | Allowed Networks | Step-Up Net | UTC Window | Risk Step-Up / Deny |
|---|---:|---|---|---|---|---|---|---|---|
| `POL-LAB-NOTES-READ` | 10 | `lab-notes` | `read` | `STUDENT`, `RESEARCHER`, `ADMIN` | `false` | `campus_lan`, `approved_vpn` | `external_untrusted` | `[0, 24)` | `40` / `70` |
| `POL-LAB-NOTES-WRITE` | 20 | `lab-notes` | `write` | `RESEARCHER`, `ADMIN` | `false` | `campus_lan`, `approved_vpn` | — | `[6, 22)` | `40` / `70` |
| `POL-DATASETS-READ` | 30 | `research-datasets` | `read` | `RESEARCHER`, `ADMIN` | `true` | `campus_lan`, `approved_vpn` | — | `[6, 22)` | `40` / `70` |
| `POL-DATASETS-UPLOAD` | 40 | `research-datasets` | `upload` | `RESEARCHER`, `ADMIN` | `true` | `campus_lan`, `approved_vpn` | — | `[6, 22)` | `40` / `70` |
| `POL-DATASETS-DELETE` | 50 | `research-datasets` | `delete` | `ADMIN` | `true` | `campus_lan` | — | `[8, 20)` | `30` / `60` |
| `POL-POLICY-ADMIN-READ` | 60 | `policy-admin` | `read` | `ADMIN` | `true` | `campus_lan`, `approved_vpn` | — | `[6, 22)` | `30` / `60` |
| `POL-POLICY-ADMIN-WRITE` | 70 | `policy-admin` | `administer` | `ADMIN` | `true` | `campus_lan` | — | `[8, 20)` | `30` / `60` |
| `POL-DOCS-READ` | 80 | `research-documents` | `read` | `RESEARCHER`, `ADMIN` | `true` | `campus_lan`, `approved_vpn` | — | `[6, 22)` | `40` / `70` |
| `POL-DOCS-UPLOAD` | 90 | `research-documents` | `upload` | `RESEARCHER`, `ADMIN` | `true` | `campus_lan`, `approved_vpn` | — | `[6, 22)` | `40` / `70` |
| `POL-DOCS-DELETE` | 100 | `research-documents` | `delete` | `ADMIN` | `true` | `campus_lan` | — | `[8, 20)` | `30` / `60` |
| `POL-ADMIN-REPORTS-READ` | 110 | `admin-reports` | `read` | `ADMIN` | `true` | `campus_lan` | — | `[8, 20)` | `30` / `60` |
| `POL-ADMIN-REPORTS-CREATE` | 120 | `admin-reports` | `create` | `ADMIN` | `true` | `campus_lan` | — | `[8, 20)` | `30` / `60` |
| `POL-USER-MGMT-READ` | 130 | `user-management` | `read` | `ADMIN` | `true` | `campus_lan` | — | `[8, 20)` | `30` / `60` |
| `POL-USER-MGMT-MANAGE` | 140 | `user-management` | `manage` | `ADMIN` | `true` | `campus_lan` | — | `[8, 20)` | `25` / `55` |

---

## 4. Synthetic Fail-Closed & Decision Reason Codes

When pre-checks or default-deny safeguards trigger before or without a permitting policy match, the PDP/PEP emits explicit audit reason codes:

| Policy ID | Trigger Condition | Outcome | Reason Code(s) |
|---|---|---|---|
| `POL-FAIL-CLOSED-SUBJECT` | Missing/inactive user or missing role | `DENY` | `SUBJECT_MISSING_OR_INACTIVE`, `SUBJECT_ROLE_MISSING` |
| `POL-FAIL-CLOSED-SESSION` | Missing or inactive/revoked/expired session | `DENY` | `SESSION_MISSING_OR_INACTIVE` |
| `POL-FAIL-CLOSED-CONTEXT` | Missing request timestamp | `DENY` | `TIMESTAMP_MISSING` |
| `POL-FAIL-CLOSED-RISK` | Risk score missing or outside `0..100` | `DENY` | `RISK_SCORE_MISSING_OR_INVALID` |
| `POL-FAIL-CLOSED-RESOURCE` | Resource sensitivity missing or mismatched | `DENY` | `RESOURCE_SENSITIVITY_MISSING`, `RESOURCE_SENSITIVITY_MISMATCH` |
| `POL-FAIL-CLOSED-DEVICE` | Missing `device_id`, registration, or compliance | `DENY` | `MISSING_MANDATORY_DEVICE_INPUTS` |
| `POL-LEAST-PRIVILEGE-DENY` | Subject lacks `(resource, action)` DB permission | `DENY` | `INSUFFICIENT_PERMISSION` |
| `POL-DEFAULT-DENY` | Unknown resource/action or zero enabled matching policies | `DENY` | `UNKNOWN_OR_MISSING_RESOURCE`, `UNKNOWN_OR_MISSING_ACTION`, `NO_MATCHING_POLICY_DEFAULT_DENY` |
| `POL-PEP-FAIL-CLOSED` | Unhandled PDP/pipeline exception (`risk_score=100`) | `DENY` | `PEP_PDP_EVALUATION_ERROR` |
| *(Matched Policy ID)* | Policy condition checks fail | `DENY` / `STEP_UP` | `DEVICE_REVOKED`, `DEVICE_NOT_REGISTERED`, `DEVICE_NON_COMPLIANT`, `DEVICE_COMPLIANCE_UNKNOWN`, `DEVICE_POSTURE_UNSAFE_OR_STALE`, `OUTSIDE_PERMITTED_ACCESS_WINDOW`, `NETWORK_ZONE_DENIED`, `UNTRUSTED_NETWORK_STEP_UP_REQUIRED`, `RISK_SCORE_EXCEEDS_DENY_THRESHOLD`, `RISK_THRESHOLD_STEP_UP_REQUIRED`, `MFA_ENROLLMENT_REQUIRED`, `MFA_STEP_UP_REQUIRED` |

---

## 5. Policy Governance Validation Rules (`schemas/policies.py`)
- `policy_id` must match `^[A-Z][A-Z0-9_-]{2,79}$`.
- `resource` and `allowed_actions` are strictly validated against `_RESOURCE_ACTIONS`.
- `subject_conditions.roles` only allows `ADMIN`, `RESEARCHER`, `STUDENT`.
- `allowed_utc_hours` validates `0 <= start <= 23`, `1 <= end <= 24`, `start != end` (supports overnight wrap-around such as `[22, 6)` in `_is_within_utc_window`).
- `risk_threshold <= deny_risk_threshold` (`0..100`) is enforced at both Pydantic validation and PostgreSQL `CheckConstraint` (`risk_threshold_order`).


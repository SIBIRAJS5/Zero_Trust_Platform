# User Guide — Zero Trust Network Access Platform

**Target Audience:** `STUDENT` and `RESEARCHER` laboratory users accessing protected resources through the React web console (`http://127.0.0.1:5173`).

---

## 1. Public Authentication Pages

### 1.1 Registration (`/register`)
- Enter a unique **username** (`3–64` characters), **email**, and **password** (minimum `12` characters).
- All self-registered accounts are automatically assigned the least-privilege **`STUDENT`** role on the server (role promotion to `RESEARCHER` or `ADMIN` must be performed by an administrator).

### 1.2 Sign In (`/login`)
- Authenticate with your **username** and **password**.
- On success, the backend sets an `HttpOnly`, `SameSite=Lax` cookie (`ztna_access_token`) plus a matching CSRF cookie (`ztna_csrf_token`) — no JWTs are stored in browser `localStorage`.

### 1.3 Multi-Factor Authentication Enrollment & Step-Up (`/mfa-verify`)
- Confidential (`research-datasets`, `research-documents`) and restricted resources require **TOTP MFA**.
- **First-Time Enrollment:**
  1. Click **Start MFA Enrollment** to generate a QR code PNG and Base32 setup key (`POST /api/v1/auth/mfa/enroll`).
  2. Scan the QR code in any TOTP authenticator app (e.g., Google Authenticator, Authy, 1Password).
  3. Enter the current 6-digit code and submit **Confirm & Enable MFA** (`POST /api/v1/auth/mfa/enable`).
- **New Session Verification (`STEP_UP`):**
  - If you sign in cleanly on a new session with MFA already enabled, accessing confidential resources triggers **`403 STEP_UP_REQUIRED`**. Visit `/mfa-verify` and verify a fresh 6-digit TOTP code (`POST /api/v1/auth/mfa/verify`). Each OTP code can only be used once per 30-second window (replay protected).

---

## 2. User Dashboard Pages (`/user/*`)

### 2.1 User Overview (`/user/overview`)
- Displays your server-loaded username, role, active `session_id`, MFA status (`mfa_verified`), granted `(resource, action)` permissions, and active devices.
- Includes a **Logout** action in the top navigation bar (`POST /api/v1/auth/logout`), which immediately revokes the server-side session.

### 2.2 Device Registration (`/user/devices/register`)
- Register an endpoint by providing a **Device Name** and **Operating System** (`POST /api/v1/devices/register`).
- Registered devices start in **`REGISTERED`** state with **Simulated Compliance = `UNKNOWN`**.
- **Important:** Access to any protected resource remains **denied** (`DEVICE_COMPLIANCE_UNKNOWN`) until an administrator marks the device **`COMPLIANT`**.
- Select your active device in the top navigation bar (`X-Device-ID`) before requesting protected resources.

### 2.3 Device Posture Status (`/user/devices/posture`)
- Clearly labeled as **Simulated Device Posture** (laboratory model).
- Shows each owned device's registration status, compliance status, `last_assessed_at` timestamp, and historical transition log (`GET /api/v1/devices/{id}/history`).
- Allows you to **Unregister** a device you no longer trust (`POST /api/v1/devices/{id}/unregister`), resetting compliance to `UNKNOWN`.

### 2.4 Protected Resource Access (`/user/resources`)
Allows testing live PEP/PDP decisions across all protected APIs with your currently selected `X-Device-ID`:
- **Internal Lab Notes (`lab-notes`):** Students can read (`GET`) when their device is compliant; Researchers can read and write (`POST`).
- **Confidential Research Datasets (`research-datasets`) & Research Documents (`research-documents`):** Available to MFA-verified `RESEARCHER` and `ADMIN` accounts on compliant devices during `[6, 22)` UTC. Researchers can upload/read/download documents, while unauthorized `DELETE` attempts return `403 INSUFFICIENT_PERMISSION`.
- **Restricted Admin Reports (`admin-reports`) & User Management (`user-management`):** Non-admin access attempts are denied (`403 ACCESS_DENIED`) and audited.
- Every denial displays the server-returned **`decision_id`**, **`policy_id`**, **`outcome`** (`DENY` / `STEP_UP`), and **`reason_code`**.

### 2.5 Access Decision History (`/user/decisions`)
- Queries `GET /api/v1/auth/decisions` (strictly scoped to your user account) to display your explainable `PERMIT`, `STEP_UP`, and `DENY` records, risk scores, and reason codes.

---

## 3. Handling Expired or Revoked Sessions
- Sessions expire automatically after **10 minutes** (`ACCESS_TOKEN_EXPIRE_MINUTES=10`) or immediately if revoked by you or an administrator.
- Any API call against a revoked/expired session returns HTTP `401`, causing the frontend Axios interceptor to clear in-memory auth state and display a session-invalidated banner directing you back to `/login`.


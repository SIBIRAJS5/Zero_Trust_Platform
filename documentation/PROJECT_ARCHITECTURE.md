# Project Architecture — Zero Trust Network Access Platform

**Related Requirements:** `Z-FR-01`, `Z-FR-03`, `Z-FR-04`, `Z-FR-05`, `Z-FR-06`, §3.6 Design Artefacts

---

## 1. Architectural Philosophy

The platform is built around two core architectural guarantees mandated by the faculty requirements:
1. **Strict Separation of Enforcement (PEP) and Decision Logic (PDP):** HTTP request parsing, authentication dependency resolution, audit triggering, and capability assertion minting live in `app/zero_trust/pep.py`. Pure authorization decision logic lives in `app/zero_trust/pdp.py`, which has zero web/HTTP dependencies and evaluates only structured trusted context objects (`PdpEvaluationRequest`).
2. **Continuous Per-Request Authorization:** Authentication at `/api/v1/auth/login` never confers persistent access to protected resources. Every HTTP request targeting a protected resource executes the full **9-step evaluation pipeline** (`app/zero_trust/pipeline.py`) against fresh database state (`db.expire_all()`) before any resource handler runs.

---

## 2. Logical Architecture Diagram

```mermaid
flowchart LR
    Client["Untrusted Client\nReact SPA (Vite / Browser)\nor HTTPX Test Client"]

    subgraph UntrustedBoundary["Trust Boundary 1: Public / Transport Edge"]
        SPA["Frontend Presentation Layer\n(15 React Pages, No Auth Decisions)"]
        ViteProxy["Vite Dev Proxy / CORS\nSameSite=Lax + X-CSRF-Token"]
    end

    subgraph FastAPIGateway["Trust Boundary 2: PEP & Identity Edge (FastAPI)"]
        AuthDep["Identity & Session Validator\nJWT + UserSession + CSRF Check"]
        PEP["Policy Enforcement Point (PEP)\nenforce_zero_trust() + 30s pep_grant"]
        AdminGuard["Admin Step-Up Guard\nrequire_admin_sensitive()"]
    end

    subgraph TrustedCore["Trust Boundary 3: Decision & Telemetry Core (PIP / PDP)"]
        Pipeline["9-Step Evaluation Pipeline\npipeline.run_authorization_evaluation_flow()"]
        PIPIdentity["Identity & RBAC Loader\nroles, permissions, users"]
        PIPDevice["Device Posture Evaluator\nevaluate_device_posture()"]
        ContextEval["Context Evaluator\ndevice, session, UTC window, network"]
        RiskEng["Deterministic Risk Engine\nassess_risk() -> 0..100"]
        PolicyLoader["Policy Store Loader\nretrieve_matching_policies()"]
        PDP["Policy Decision Point (PDP)\nPolicyDecisionPoint.evaluate()"]
    end

    subgraph ProtectedBackends["Trust Boundary 4: Resource Services & Storage"]
        ResourcesSvc["Protected Resource Services\nLabNotes, Datasets, Docs, Reports, Users\nverify_pep_assertion()"]
        Vault[("Private Non-Web Vault\n.private_storage/*.bin")]
        PG[("PostgreSQL 15\n15 Application Tables")]
    end

    Client --> SPA --> ViteProxy --> AuthDep
    Client --> AuthDep
    AuthDep --> PEP
    AuthDep --> AdminGuard

    PEP --> Pipeline
    Pipeline --> PIPIdentity
    Pipeline --> PIPDevice
    Pipeline --> ContextEval
    ContextEval --> RiskEng
    Pipeline --> PolicyLoader
    Pipeline --> PDP

    PEP -- "PERMIT + signed pep_grant (30s HS256)" --> ResourcesSvc
    PEP -- "DENY / STEP_UP -> HTTP 403" --> Client
    ResourcesSvc --> Vault
    Pipeline --> PG
    ResourcesSvc --> PG
    AdminGuard --> PG
```

---

## 3. Component Separation: PEP vs. PDP vs. Protected Resources

| Component | Module Path | Responsibility | Explicit Non-Responsibilities |
|---|---|---|---|
| **PEP (Enforcement)** | [`backend/app/zero_trust/pep.py`](../backend/app/zero_trust/pep.py) | FastAPI route dependency (`enforce_zero_trust`); authenticates caller, invokes pipeline, logs `PEP_ENFORCEMENT_OUTCOME`, mints `pep_grant` JWT on `PERMIT`, rejects `STEP_UP`/`DENY` with HTTP `403`. | Does NOT evaluate policy rules, inspect weights, or touch resource payloads. |
| **Pipeline (PIP Bridge)** | [`backend/app/zero_trust/pipeline.py`](../backend/app/zero_trust/pipeline.py) | Coordinates the 9-step evaluation sequence; refreshes SQLAlchemy session (`db.expire_all()`), gathers posture/context/risk/policies, catches PDP exceptions into `POL-PEP-FAIL-CLOSED`, persists `DecisionLog`. | Never returns resource content or decides HTTP status codes. |
| **PDP (Decision)** | [`backend/app/zero_trust/pdp.py`](../backend/app/zero_trust/pdp.py) | Pure Python class `PolicyDecisionPoint`; validates mandatory inputs, verifies least-privilege permission, resolves conflicts (`DENY > STEP_UP > PERMIT`), checks device/window/network/risk/MFA, returns `PdpDecision`. | Zero FastAPI, Starlette, or HTTP header parsing logic; zero database mutations. |
| **Context Evaluator** | [`backend/app/zero_trust/context.py`](../backend/app/zero_trust/context.py) | Evaluates 4 signals (device posture, session age/status, UTC window, source network category); ignores spoofed headers (`X-User-Role`, `X-Authorized`, geolocation headers). | Does not compute final allow/deny outcomes. |
| **Risk Scoring Engine** | [`backend/app/zero_trust/risk_engine.py`](../backend/app/zero_trust/risk_engine.py) | Calculates deterministic weighted risk score (`0–100`) with mutually exclusive factor buckets to avoid double-counting. | Low risk NEVER overrides missing permissions or non-compliant devices. |
| **Protected Resources** | [`backend/app/resources/`](../backend/app/resources/) | Implements 4 resource APIs (`resources`, `research-documents`, `admin-reports`, `users`). Every service function calls `verify_pep_assertion()` before reading DB rows or `.private_storage/` bytes. | Never accepts frontend role headers or direct file paths; never handles auth tokens directly. |
| **Frontend SPA** | [`frontend/src/`](../frontend/src/) | Presentation layer across 15 routes (`LoginPage`, `UserDashboard`, `AdminDashboard`); displays server decisions (`PERMIT`/`STEP_UP`/`DENY`), reauth modal, and telemetry charts. | Never stores JWTs in `localStorage`; never makes security or RBAC enforcement decisions. |

---

## 4. Trust Boundaries & Untrusted Signal Handling

1. **Boundary A — Browser/Client <-> FastAPI Edge:**
   - All client inputs, cookies, headers, and query parameters are treated as untrusted.
   - Untrusted headers (`X-User-Role`, `X-Device-Compliance`, `X-Risk-Score`, `X-Authorized`, `X-Session-Age`, `X-Geo-Location`, `X-GPS-Coords`, `X-Client-City`, `X-Client-Country`) are explicitly logged in `untrusted_client_signals_ignored` (`context.py`) and never used for authorization decisions.
   - Spoofing `X-User-Role` contrary to DB role adds a `client_role_spoof_attempt` contextual anomaly (`+15` risk).
2. **Boundary B — Authenticated Session <-> Protected Resources:**
   - Possession of a valid JWT only proves identity and session membership at `get_current_principal`.
   - Service functions (`list_protected_items`, `download_research_document`, `list_admin_reports`, `list_managed_users`, etc.) validate a second internal HS256 capability token (`pep_grant`, signed with `PEP_INTERNAL_SECRET`, `iss="ztna-pep"`, `aud="ztna-resource-service"`, `ttl=30s`, scoped to exact `res` and `act`). Direct service invocation without a valid `pep_grant` fails closed with HTTP `403 PEP_BYPASS_REJECTED`.
3. **Boundary C — Private File Storage:**
   - Uploaded confidential research documents are stored as `<uuid4>.bin` inside `PRIVATE_STORAGE_DIR` (`.private_storage/`), outside any web/static mount. `ResearchDocumentRead` schemas omit `storage_object_key`.

---

## 5. End-to-End 9-Step Request Flow Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    participant Client as Client / React SPA
    participant PEP as PEP Dependency (pep.py)
    participant Auth as Auth & Session (service.py)
    participant Device as Device Posture (posture_evaluator.py)
    participant Ctx as Context & Risk (context.py / risk_engine.py)
    participant DB as PostgreSQL 15
    participant PDP as PDP Engine (pdp.py)
    participant Res as Resource Handler & Service

    Client->>PEP: Protected HTTP Request + Bearer or Cookie + X-Device-ID
    PEP->>Auth: 1-3. Verify JWT, active UserSession, User status, DB Role & Permissions
    alt Auth / Session / CSRF Invalid
        Auth-->>PEP: AppException (401 or 403 CSRF)
        PEP->>DB: Record PROTECTED_RESOURCE_AUTH_REJECTED + commit
        PEP-->>Client: HTTP 401 / 403 (Handler never runs)
    end
    PEP->>DB: db.expire_all() + Record ACCESS_REQUEST_RECEIVED
    PEP->>Device: 4. Evaluate device existence, owner, status, compliance & staleness (15m / 10m)
    PEP->>Ctx: 5-6. Evaluate 4 context signals + weighted risk score (0-100)
    PEP->>DB: 7. Load matching enabled AccessPolicies (resource, action, role, attributes)
    PEP->>PDP: 8. evaluate_policy(PdpEvaluationRequest, policies)
    alt PDP Raises Exception
        PDP--xPEP: Exception caught -> POL-PEP-FAIL-CLOSED (DENY, risk=100)
    end
    PDP-->>PEP: PdpDecision (PERMIT | STEP_UP | DENY, policy_id, reason_code)
    PEP->>DB: 9. Persist DecisionLog + ZERO_TRUST_ACCESS_DECISION + PEP_ENFORCEMENT_OUTCOME
    alt Outcome != PERMIT
        PEP-->>Client: HTTP 403 STEP_UP_REQUIRED or ACCESS_DENIED (decision_id, reason_code)
    else Outcome == PERMIT
        PEP->>Res: Mint 30s signed pep_grant -> Invoke route handler
        Res->>Res: verify_pep_assertion(res, act) -> Read DB / Private Vault
        Res-->>Client: HTTP 200 / 201 Protected Response + X-Decision-ID
    end
```

---

## 6. Deployment Topology (Local Laboratory Prototype)

- **Backend ASGI Server:** `uvicorn app.main:app` bound to `127.0.0.1:8000` (local development/test only; no TLS termination built into Uvicorn).
- **Database:** Local PostgreSQL 15 instance (`127.0.0.1:5432`, database `zero_trust_db`).
- **Frontend Server:** Vite dev server bound to `127.0.0.1:5173`, proxying `/api/*` directly to `http://127.0.0.1:8000` (`frontend/vite.config.ts`) so `HttpOnly` + `SameSite=Lax` cookies operate cleanly on a single origin in development.
- **Note on Separation:** In this academic prototype, PostgreSQL is an independent OS process, whereas FastAPI routers, PEP, PDP, and Resource Services run within the same Python ASGI process using strict module and internal-capability boundaries.


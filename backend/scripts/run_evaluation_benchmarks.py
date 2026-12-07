#!/usr/bin/env python3
"""Repeatable quantitative performance and risk-sensitivity benchmark script (Section 4.9).

Runs controlled experiments against the FastAPI ASGI app + isolated PostgreSQL
savepoint transaction (rolled back cleanly after measurement) and exports raw JSON/CSV
telemetry under ``documentation/evaluation_data/``.
"""

from __future__ import annotations

import csv
import json
import os
import platform
import secrets
import statistics
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
OUT_DIR = REPO_ROOT / "documentation" / "evaluation_data"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def _quantile_p95(values: list[float]) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(0.95 * (len(ordered) - 1) + 0.999999)))
    return ordered[idx]


def _summarize(values: list[float]) -> dict[str, float]:
    return {
        "n": len(values),
        "min_ms": round(min(values), 3),
        "mean_ms": round(statistics.mean(values), 3),
        "median_ms": round(statistics.median(values), 3),
        "p95_ms": round(_quantile_p95(values), 3),
        "max_ms": round(max(values), 3),
        "stdev_ms": round(statistics.stdev(values), 3) if len(values) > 1 else 0.0,
    }


def _configure_test_env() -> None:
    os.environ["ENVIRONMENT"] = "test"
    os.environ["JWT_SECRET_KEY"] = secrets.token_urlsafe(48)
    os.environ["MFA_ENCRYPTION_KEY"] = Fernet.generate_key().decode()
    os.environ["PEP_INTERNAL_SECRET"] = secrets.token_urlsafe(48)
    os.environ["AUTH_RATE_LIMIT_MAX_ATTEMPTS"] = "100"
    os.environ["LOG_LEVEL"] = "CRITICAL"


def run_latency_experiment(n_reps: int = 30, n_warmup: int = 5) -> dict:
    """Measure end-to-end request latency across baseline vs full 9-step PEP+PDP paths."""
    _configure_test_env()

    from app.authentication.password import hash_password
    from app.config import get_settings
    from app.database.connection import get_engine
    from app.database.session import get_db
    from app.devices.models import Device
    from app.identity.models import RoleName, User
    from app.identity.seed import seed_default_roles_and_permissions
    from app.main import create_app
    from app.policies.seed import seed_default_policies
    from app.zero_trust import pdp as pdp_mod

    get_settings.cache_clear()
    orig_utc_fn = pdp_mod._is_within_utc_window
    pdp_mod._is_within_utc_window = lambda _ts, _w: True

    engine = get_engine()
    connection = engine.connect()
    transaction = connection.begin()
    db_session = Session(bind=connection, join_transaction_mode="create_savepoint")
    raw_samples: list[dict[str, object]] = []

    try:
        roles = seed_default_roles_and_permissions(db_session)
        seed_default_policies(db_session)

        pw = "Bench-Pass-2026!"
        researcher = User(
            username="bench_researcher",
            email="bench.researcher@university.edu",
            password_hash=hash_password(pw),
            role_id=roles[RoleName.RESEARCHER].id,
            is_active=True,
            mfa_enabled=False,
        )
        db_session.add(researcher)
        db_session.commit()
        db_session.refresh(researcher)

        compliant_dev = Device(
            owner_id=researcher.id,
            device_name="bench-compliant-laptop",
            operating_system="macOS 15",
            registration_status="REGISTERED",
            compliance_status="COMPLIANT",
            is_simulated=True,
            last_assessed_at=datetime.now(UTC),
        )
        non_compliant_dev = Device(
            owner_id=researcher.id,
            device_name="bench-noncompliant-laptop",
            operating_system="macOS 15",
            registration_status="REGISTERED",
            compliance_status="NON_COMPLIANT",
            is_simulated=True,
            last_assessed_at=datetime.now(UTC),
        )
        db_session.add_all([compliant_dev, non_compliant_dev])
        db_session.commit()
        db_session.refresh(compliant_dev)
        db_session.refresh(non_compliant_dev)

        app = create_app()
        app.dependency_overrides[get_db] = lambda: db_session

        with TestClient(app, raise_server_exceptions=False) as client:
            login_resp = client.post(
                "/api/v1/auth/login",
                json={"username": "bench_researcher", "password": pw},
            )
            assert login_resp.status_code == 200
            token = login_resp.json()["access_token"]
            auth_h = {"Authorization": f"Bearer {token}"}

            scenarios = [
                ("T1_health_baseline", "/health", {}, 200),
                ("T2_auth_me_login_only", "/api/v1/auth/me", auth_h, 200),
                (
                    "T3_ztna_permit",
                    "/api/v1/resources/lab-notes",
                    {
                        **auth_h,
                        "X-Device-ID": str(compliant_dev.id),
                        "X-Lab-Network-Zone": "campus_lan",
                    },
                    200,
                ),
                (
                    "T4_ztna_step_up",
                    "/api/v1/resources/datasets",
                    {
                        **auth_h,
                        "X-Device-ID": str(compliant_dev.id),
                        "X-Lab-Network-Zone": "external_untrusted",
                    },
                    403,
                ),
                (
                    "T5_ztna_deny_noncompliant",
                    "/api/v1/resources/lab-notes",
                    {
                        **auth_h,
                        "X-Device-ID": str(non_compliant_dev.id),
                        "X-Lab-Network-Zone": "campus_lan",
                    },
                    403,
                ),
            ]

            summary_rows: list[dict[str, object]] = []
            for scenario_id, url, hdrs, expected_status in scenarios:
                for _ in range(n_warmup):
                    r = client.get(url, headers=hdrs)
                    assert r.status_code == expected_status

                latencies: list[float] = []
                for rep in range(1, n_reps + 1):
                    t0 = time.perf_counter()
                    r = client.get(url, headers=hdrs)
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    assert r.status_code == expected_status, (
                        f"{scenario_id} returned {r.status_code}: {r.text}"
                    )
                    latencies.append(elapsed_ms)
                    raw_samples.append(
                        {
                            "scenario_id": scenario_id,
                            "iteration": rep,
                            "http_status": r.status_code,
                            "latency_ms": round(elapsed_ms, 4),
                        }
                    )

                stats = _summarize(latencies)
                summary_rows.append(
                    {
                        "scenario_id": scenario_id,
                        "endpoint": url,
                        "expected_status": expected_status,
                        **stats,
                    }
                )

        app.dependency_overrides.clear()
        return {"raw_samples": raw_samples, "summary": summary_rows}
    finally:
        pdp_mod._is_within_utc_window = orig_utc_fn
        db_session.close()
        transaction.rollback()
        connection.close()


def run_sensitivity_experiment() -> list[dict[str, object]]:
    """Measure risk-score classification across threshold profiles & factor shifts."""
    from app.policies.mfa_policy import ResourceSensitivity
    from app.schemas.devices import (
        DevicePostureEvaluation,
        PostureResult,
        RegistrationStatus,
    )
    from app.schemas.zero_trust import (
        ContextEvaluationResult,
        ContextSignalStatus,
        NetworkZone,
        SessionStatusCategory,
    )
    from app.zero_trust.risk_engine import (
        RiskScoringConfig,
        assess_risk,
        classify_risk_score,
    )

    base_cfg = RiskScoringConfig.from_settings()
    profiles = [
        ("Strict (low<=20, med<=50)", 20, 50),
        ("Baseline (low<=30, med<=60)", base_cfg.low_max, base_cfg.medium_max),
        ("Permissive (low<=45, med<=75)", 45, 75),
    ]

    cases = [
        (
            "S1_clean_campus_internal",
            "COMPLIANT",
            NetworkZone.CAMPUS_LAN,
            ContextSignalStatus.NORMAL,
            ResourceSensitivity.INTERNAL,
            (),
        ),
        (
            "S2_vpn_internal",
            "COMPLIANT",
            NetworkZone.APPROVED_VPN,
            ContextSignalStatus.NORMAL,
            ResourceSensitivity.INTERNAL,
            (),
        ),
        (
            "S3_vpn_confidential",
            "COMPLIANT",
            NetworkZone.APPROVED_VPN,
            ContextSignalStatus.NORMAL,
            ResourceSensitivity.CONFIDENTIAL,
            (),
        ),
        (
            "S4_offhours_vpn_confidential",
            "COMPLIANT",
            NetworkZone.APPROVED_VPN,
            ContextSignalStatus.SUSPICIOUS,
            ResourceSensitivity.CONFIDENTIAL,
            (),
        ),
        (
            "S5_aged_session_vpn_conf",
            "COMPLIANT",
            NetworkZone.APPROVED_VPN,
            ContextSignalStatus.NORMAL,
            ResourceSensitivity.CONFIDENTIAL,
            ("session_aged",),
        ),
        (
            "S6_untrusted_confidential",
            "COMPLIANT",
            NetworkZone.EXTERNAL_UNTRUSTED,
            ContextSignalStatus.NORMAL,
            ResourceSensitivity.CONFIDENTIAL,
            (),
        ),
        (
            "S7_noncompliant_confidential",
            "NON_COMPLIANT",
            NetworkZone.CAMPUS_LAN,
            ContextSignalStatus.NORMAL,
            ResourceSensitivity.CONFIDENTIAL,
            (),
        ),
        (
            "S8_noncompliant_untrusted_conf",
            "NON_COMPLIANT",
            NetworkZone.EXTERNAL_UNTRUSTED,
            ContextSignalStatus.NORMAL,
            ResourceSensitivity.CONFIDENTIAL,
            (),
        ),
        (
            "S9_noncompliant_untrusted_spoof",
            "NON_COMPLIANT",
            NetworkZone.EXTERNAL_UNTRUSTED,
            ContextSignalStatus.NORMAL,
            ResourceSensitivity.RESTRICTED,
            ("client_role_spoof_attempt",),
        ),
    ]

    now = datetime.now(UTC)
    results: list[dict[str, object]] = []
    for case_id, compliance, zone, time_status, sensitivity, anomalies in cases:
        is_ok = compliance == "COMPLIANT"
        posture = DevicePostureEvaluation(
            device_id=uuid.uuid4(),
            registration_status=RegistrationStatus.REGISTERED.value,
            compliance_status=compliance,
            is_simulated=True,
            last_assessment=now,
            is_stale=False,
            max_age_minutes=15,
            posture_result=PostureResult.PASS if is_ok else PostureResult.DENY,
            reason_code="DEVICE_POSTURE_COMPLIANT" if is_ok else "DEVICE_NON_COMPLIANT",
        )
        sess_aged = "session_aged" in anomalies
        filtered_anomalies = tuple(a for a in anomalies if a != "session_aged")
        safe_zone = zone in {NetworkZone.CAMPUS_LAN, NetworkZone.APPROVED_VPN}
        is_overall_ok = (
            is_ok and time_status == ContextSignalStatus.NORMAL and not sess_aged and safe_zone
        )
        dev_sig = ContextSignalStatus.NORMAL if is_ok else ContextSignalStatus.SUSPICIOUS
        sess_sig = ContextSignalStatus.STALE if sess_aged else ContextSignalStatus.NORMAL
        ctx = ContextEvaluationResult(
            evaluated_at=now,
            resource_id=(
                "research-datasets"
                if sensitivity in {ResourceSensitivity.CONFIDENTIAL, ResourceSensitivity.RESTRICTED}
                else "lab-notes"
            ),
            overall_status=(
                ContextSignalStatus.NORMAL if is_overall_ok else ContextSignalStatus.SUSPICIOUS
            ),
            device_compliance_status=compliance,
            device_signal_status=dev_sig,
            device_observed_at=now,
            session_status=SessionStatusCategory.ACTIVE,
            session_age_seconds=500 if sess_aged else 30,
            session_signal_status=sess_sig,
            session_observed_at=now,
            current_timestamp=now,
            permitted_window_utc=(6, 22),
            within_access_window=(time_status == ContextSignalStatus.NORMAL),
            window_signal_status=time_status,
            network_category=zone,
            network_signal_status=(
                ContextSignalStatus.NORMAL if safe_zone else ContextSignalStatus.SUSPICIOUS
            ),
            network_observed_at=now,
            untrusted_client_signals_ignored=[],
            risk_indicators=list(filtered_anomalies),
        )
        assessment = assess_risk(
            context_eval=ctx,
            posture=posture,
            resource_sensitivity=sensitivity,
            failed_login_attempts=0,
            contextual_anomalies=filtered_anomalies,
            config=base_cfg,
        )
        row: dict[str, object] = {
            "case_id": case_id,
            "raw_score": assessment.raw_score,
            "normalized_score": assessment.risk_score,
            "factors": "; ".join(f"{c.factor_key}(+{c.weight})" for c in assessment.contributions),
        }
        for pname, low_m, med_m in profiles:
            lvl, outc = classify_risk_score(assessment.risk_score, low_max=low_m, medium_max=med_m)
            key_prefix = pname.split(" ", 1)[0].lower()
            row[f"{key_prefix}_level"] = lvl.value
            row[f"{key_prefix}_outcome"] = outc.value
        results.append(row)
    return results


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    latency_res = run_latency_experiment(n_reps=30, n_warmup=5)
    sensitivity_res = run_sensitivity_experiment()

    auth_mean = next(
        r["mean_ms"]
        for r in latency_res["summary"]
        if r["scenario_id"] == "T2_auth_me_login_only"
    )
    permit_mean = next(
        r["mean_ms"] for r in latency_res["summary"] if r["scenario_id"] == "T3_ztna_permit"
    )
    overhead_ms = round(float(permit_mean) - float(auth_mean), 3)

    payload = {
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "environment": {
            "os": platform.platform(),
            "python_version": platform.python_version(),
            "cpu_count": os.cpu_count(),
            "n_repetitions": 30,
            "n_warmup": 5,
            "database_mode": "PostgreSQL 15 local savepoint-isolated transaction",
        },
        "latency_comparison": {
            "summary": latency_res["summary"],
            "ztna_permit_overhead_vs_login_only_ms": overhead_ms,
            "ztna_permit_ratio_vs_login_only": round(float(permit_mean) / float(auth_mean), 2),
        },
        "risk_sensitivity_matrix": sensitivity_res,
        "raw_latency_samples": latency_res["raw_samples"],
    }

    (OUT_DIR / "benchmark_results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")

    with (OUT_DIR / "latency_summary.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(latency_res["summary"][0].keys()))
        writer.writeheader()
        writer.writerows(latency_res["summary"])

    with (OUT_DIR / "latency_raw.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(latency_res["raw_samples"][0].keys()))
        writer.writeheader()
        writer.writerows(latency_res["raw_samples"])

    with (OUT_DIR / "sensitivity_matrix.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(sensitivity_res[0].keys()))
        writer.writeheader()
        writer.writerows(sensitivity_res)

    print("Environment:", json.dumps(payload["environment"]))
    print("\nLatency Summary (n=30, ms):")
    for row in latency_res["summary"]:
        print(" ", row)
    print(
        f"\nContinuous ZTNA PERMIT overhead vs login-only /auth/me: "
        f"+{payload['latency_comparison']['ztna_permit_overhead_vs_login_only_ms']} ms "
        f"({payload['latency_comparison']['ztna_permit_ratio_vs_login_only']}x)"
    )
    print("\nSensitivity Matrix:")
    for row in sensitivity_res:
        print(" ", row["case_id"], "score=", row["normalized_score"],
              "| strict=", row["strict_outcome"],
              "| base=", row["baseline_outcome"],
              "| perm=", row["permissive_outcome"])


if __name__ == "__main__":
    main()

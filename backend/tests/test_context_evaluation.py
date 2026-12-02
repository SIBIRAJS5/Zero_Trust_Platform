"""Unit tests for Zero Trust context evaluation across normal, suspicious, missing, stale."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from starlette.requests import Request

from app.authentication.models import UserSession
from app.config import get_settings
from app.schemas.devices import ComplianceStatus, DevicePostureEvaluation, PostureResult
from app.schemas.zero_trust import (
    ContextSignalStatus,
    NetworkZone,
    SessionStatusCategory,
)
from app.zero_trust.context import evaluate_context, get_resource_context_requirements

DAYTIME_UTC = datetime(2026, 11, 30, 14, 0, 0, tzinfo=UTC)
AFTER_HOURS_UTC = datetime(2026, 11, 30, 3, 0, 0, tzinfo=UTC)


def _make_request(
    *,
    client_ip: str | None = "127.0.0.1",
    headers: dict[str, str] | None = None,
) -> Request:
    raw_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/resources/datasets",
        "headers": raw_headers,
        "client": (client_ip, 50000) if client_ip is not None else None,
    }
    return Request(scope)


def _make_posture(
    *,
    compliance_status: ComplianceStatus = ComplianceStatus.COMPLIANT,
    posture_result: PostureResult = PostureResult.PASS,
    is_stale: bool = False,
    last_assessment: datetime | None = DAYTIME_UTC - timedelta(minutes=2),
) -> DevicePostureEvaluation:
    return DevicePostureEvaluation(
        device_id=uuid.uuid4(),
        registration_status="REGISTERED",
        compliance_status=compliance_status.value,
        last_assessment=last_assessment,
        posture_result=posture_result,
        reason_code="TEST_POSTURE",
        is_stale=is_stale,
        max_age_minutes=15,
        is_simulated=True,
    )


def _make_session(
    *,
    issued_at: datetime = DAYTIME_UTC - timedelta(minutes=1),
    expires_at: datetime = DAYTIME_UTC + timedelta(minutes=9),
    is_revoked: bool = False,
    revoked_at: datetime | None = None,
) -> UserSession:
    return UserSession(
        id=uuid.uuid4(),
        user_id=uuid.uuid4(),
        token_jti="jti-context-test",
        issued_at=issued_at,
        expires_at=expires_at,
        is_revoked=is_revoked,
        revoked_at=revoked_at,
        last_seen_at=issued_at,
    )


def test_normal_context_evaluation_returns_normal_with_timestamps() -> None:
    """Verify compliant device, fresh session, campus IP, and valid window return NORMAL."""
    req = _make_request(client_ip="10.20.1.15")
    posture = _make_posture()
    session = _make_session()

    result = evaluate_context(
        resource_id="research-datasets",
        request=req,
        posture=posture,
        session=session,
        now=DAYTIME_UTC,
    )

    assert result.overall_status == ContextSignalStatus.NORMAL
    assert result.device_signal_status == ContextSignalStatus.NORMAL
    assert result.session_status == SessionStatusCategory.ACTIVE
    assert result.session_signal_status == ContextSignalStatus.NORMAL
    assert result.session_age_seconds == 60
    assert result.within_access_window is True
    assert result.window_signal_status == ContextSignalStatus.NORMAL
    assert result.network_category == NetworkZone.CAMPUS_LAN
    assert result.network_signal_status == ContextSignalStatus.NORMAL
    assert result.evaluated_at == DAYTIME_UTC
    assert result.device_observed_at == posture.last_assessment
    assert result.session_observed_at == session.issued_at
    assert result.network_observed_at == DAYTIME_UTC
    assert result.risk_indicators == []
    assert result.privacy_minimized is True


def test_suspicious_context_signals_flagged_accurately() -> None:
    """Verify non-compliant device, revoked session, off-hours, and external IP are SUSPICIOUS."""
    # Non-compliant device
    res_non_compliant = evaluate_context(
        resource_id="research-datasets",
        request=_make_request(client_ip="127.0.0.1"),
        posture=_make_posture(
            compliance_status=ComplianceStatus.NON_COMPLIANT,
            posture_result=PostureResult.DENY,
        ),
        session=_make_session(),
        now=DAYTIME_UTC,
    )
    assert res_non_compliant.overall_status == ContextSignalStatus.SUSPICIOUS
    assert res_non_compliant.device_signal_status == ContextSignalStatus.SUSPICIOUS
    assert "DEVICE_NON_COMPLIANT_OR_UNTRUSTED" in res_non_compliant.risk_indicators

    # Revoked session
    res_revoked = evaluate_context(
        resource_id="research-datasets",
        request=_make_request(client_ip="127.0.0.1"),
        posture=_make_posture(),
        session=_make_session(is_revoked=True, revoked_at=DAYTIME_UTC - timedelta(seconds=10)),
        now=DAYTIME_UTC,
    )
    assert res_revoked.overall_status == ContextSignalStatus.SUSPICIOUS
    assert res_revoked.session_status == SessionStatusCategory.REVOKED
    assert "SESSION_REVOKED" in res_revoked.risk_indicators

    # Outside permitted UTC access window (03:00 UTC vs [6, 22))
    res_window = evaluate_context(
        resource_id="research-datasets",
        request=_make_request(client_ip="127.0.0.1"),
        posture=_make_posture(last_assessment=AFTER_HOURS_UTC - timedelta(minutes=2)),
        session=_make_session(
            issued_at=AFTER_HOURS_UTC - timedelta(minutes=1),
            expires_at=AFTER_HOURS_UTC + timedelta(minutes=9),
        ),
        now=AFTER_HOURS_UTC,
    )
    assert res_window.overall_status == ContextSignalStatus.SUSPICIOUS
    assert res_window.within_access_window is False
    assert res_window.window_signal_status == ContextSignalStatus.SUSPICIOUS
    assert "OUTSIDE_PERMITTED_ACCESS_WINDOW" in res_window.risk_indicators

    # Public external IP classified as EXTERNAL_UNTRUSTED without geolocation
    res_external = evaluate_context(
        resource_id="research-datasets",
        request=_make_request(client_ip="203.0.113.42"),
        posture=_make_posture(),
        session=_make_session(),
        now=DAYTIME_UTC,
    )
    assert res_external.network_category == NetworkZone.EXTERNAL_UNTRUSTED
    assert res_external.network_signal_status == ContextSignalStatus.SUSPICIOUS
    assert "UNTRUSTED_OR_RESTRICTED_NETWORK" in res_external.risk_indicators


def test_missing_context_represented_as_unknown_not_safe() -> None:
    """Verify missing posture, session, request/network, or unknown resource map to UNKNOWN."""
    result = evaluate_context(
        resource_id="unknown-resource",
        request=_make_request(client_ip=None),
        posture=None,
        session=None,
        now=DAYTIME_UTC,
    )

    assert result.overall_status == ContextSignalStatus.UNKNOWN
    assert result.device_compliance_status == ComplianceStatus.UNKNOWN.value
    assert result.device_signal_status == ContextSignalStatus.UNKNOWN
    assert result.session_status == SessionStatusCategory.UNKNOWN
    assert result.session_signal_status == ContextSignalStatus.UNKNOWN
    assert result.session_age_seconds is None
    assert result.within_access_window is False
    assert result.window_signal_status == ContextSignalStatus.UNKNOWN
    assert result.network_category == NetworkZone.UNKNOWN
    assert result.network_signal_status == ContextSignalStatus.UNKNOWN
    assert "DEVICE_CONTEXT_MISSING" in result.risk_indicators
    assert "SESSION_CONTEXT_MISSING" in result.risk_indicators
    assert "NETWORK_CATEGORY_UNKNOWN" in result.risk_indicators

    # Invalid simulated network header also fails safely to UNKNOWN
    bad_header_res = evaluate_context(
        resource_id="lab-notes",
        request=_make_request(headers={"X-Lab-Network-Zone": "trusted_magic_net"}),
        posture=_make_posture(),
        session=_make_session(),
        now=DAYTIME_UTC,
    )
    assert bad_header_res.network_category == NetworkZone.UNKNOWN
    assert bad_header_res.network_signal_status == ContextSignalStatus.UNKNOWN


def test_stale_device_posture_and_expired_or_aged_session() -> None:
    """Verify stale device assessments, expired sessions, and aged sessions map to STALE."""
    stale_posture_res = evaluate_context(
        resource_id="research-datasets",
        request=_make_request(client_ip="127.0.0.1"),
        posture=_make_posture(
            is_stale=True,
            posture_result=PostureResult.DENY,
            last_assessment=DAYTIME_UTC - timedelta(minutes=25),
        ),
        session=_make_session(),
        now=DAYTIME_UTC,
    )
    assert stale_posture_res.overall_status == ContextSignalStatus.STALE
    assert stale_posture_res.device_signal_status == ContextSignalStatus.STALE
    assert "DEVICE_POSTURE_STALE" in stale_posture_res.risk_indicators

    expired_session_res = evaluate_context(
        resource_id="research-datasets",
        request=_make_request(client_ip="127.0.0.1"),
        posture=_make_posture(),
        session=_make_session(
            issued_at=DAYTIME_UTC - timedelta(minutes=15),
            expires_at=DAYTIME_UTC - timedelta(seconds=1),
        ),
        now=DAYTIME_UTC,
    )
    assert expired_session_res.overall_status == ContextSignalStatus.STALE
    assert expired_session_res.session_status == SessionStatusCategory.EXPIRED
    assert expired_session_res.session_signal_status == ContextSignalStatus.STALE
    assert "SESSION_EXPIRED" in expired_session_res.risk_indicators

    # Session still unexpired but exceeds policy-admin's tighter 300s max session age
    aged_admin_session_res = evaluate_context(
        resource_id="policy-admin",
        request=_make_request(client_ip="127.0.0.1"),
        posture=_make_posture(),
        session=_make_session(
            issued_at=DAYTIME_UTC - timedelta(seconds=400),
            expires_at=DAYTIME_UTC + timedelta(minutes=10),
        ),
        now=DAYTIME_UTC,
    )
    assert aged_admin_session_res.session_signal_status == ContextSignalStatus.STALE
    assert "SESSION_AGE_EXCEEDED" in aged_admin_session_res.risk_indicators


def test_different_resources_enforce_distinct_configurable_context_requirements(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify per-resource context rules and configurable access windows apply dynamically."""
    monkeypatch.setenv("ACCESS_WINDOW_DATASETS_UTC", "[9, 17]")
    get_settings.cache_clear()

    ds_req = get_resource_context_requirements("research-datasets")
    admin_req = get_resource_context_requirements("policy-admin")
    assert ds_req is not None and admin_req is not None
    assert ds_req.permitted_utc_hours == (9, 17)
    assert NetworkZone.APPROVED_VPN in ds_req.allowed_network_zones
    assert NetworkZone.APPROVED_VPN not in admin_req.allowed_network_zones

    vpn_req = _make_request(headers={"X-Lab-Network-Zone": "approved_vpn"})
    res_datasets = evaluate_context(
        resource_id="research-datasets",
        request=vpn_req,
        posture=_make_posture(),
        session=_make_session(),
        now=DAYTIME_UTC,
    )
    res_admin = evaluate_context(
        resource_id="policy-admin",
        request=vpn_req,
        posture=_make_posture(),
        session=_make_session(),
        now=DAYTIME_UTC,
    )
    assert res_datasets.network_signal_status == ContextSignalStatus.NORMAL
    assert res_admin.network_signal_status == ContextSignalStatus.SUSPICIOUS


def test_untrusted_frontend_headers_ignored_and_no_personal_geolocation_stored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify arbitrary frontend security/location headers are ignored and not stored."""
    req = _make_request(
        client_ip="203.0.113.55",
        headers={
            "X-Device-Compliance": "COMPLIANT",
            "X-Risk-Score": "0",
            "X-User-Role": "ADMIN",
            "X-Geo-Location": "37.7749,-122.4194",
            "X-Client-City": "San Francisco",
            "X-Lab-Network-Zone": "campus_lan",
        },
    )

    # In production mode, even X-Lab-Network-Zone is ignored in favor of client IP
    monkeypatch.setenv("ENVIRONMENT", "production")
    get_settings.cache_clear()

    result = evaluate_context(
        resource_id="research-datasets",
        request=req,
        posture=_make_posture(
            compliance_status=ComplianceStatus.NON_COMPLIANT,
            posture_result=PostureResult.DENY,
        ),
        session=_make_session(),
        now=DAYTIME_UTC,
    )

    assert result.network_category == NetworkZone.EXTERNAL_UNTRUSTED
    assert result.device_compliance_status == ComplianceStatus.NON_COMPLIANT.value
    assert set(result.untrusted_client_signals_ignored) >= {
        "x-device-compliance",
        "x-risk-score",
        "x-user-role",
        "x-geo-location",
        "x-client-city",
    }
    serialized = result.model_dump_json()
    assert "37.7749" not in serialized
    assert "San Francisco" not in serialized

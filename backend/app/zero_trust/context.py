"""Context evaluation and deterministic session risk scoring for Zero Trust."""

import ipaddress
from datetime import UTC, datetime, timedelta

from fastapi import Request

from app.authentication.models import UserSession
from app.authentication.service import AuthenticatedPrincipal
from app.config import get_settings
from app.policies.mfa_policy import ResourceSensitivity
from app.schemas.devices import ComplianceStatus, DevicePostureEvaluation, PostureResult
from app.schemas.zero_trust import (
    ContextEvaluationResult,
    ContextSignalStatus,
    DeviceContext,
    EnvironmentContext,
    NetworkZone,
    PdpEvaluationRequest,
    ResourceContext,
    ResourceContextRequirement,
    SessionContext,
    SessionStatusCategory,
    SubjectContext,
)
from app.zero_trust.pdp import DEFAULT_RESOURCE_CATALOGUE, _is_within_utc_window
from app.zero_trust.risk_engine import assess_risk

# Arbitrary frontend headers that must NEVER be trusted for security decisions.
_UNTRUSTED_FRONTEND_HEADERS: tuple[str, ...] = (
    "x-user-role",
    "x-device-compliance",
    "x-risk-score",
    "x-authorized",
    "x-session-age",
    "x-geo-location",
    "x-gps-coords",
    "x-client-city",
    "x-client-country",
)


_LAB_CAMPUS_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)


def resolve_network_zone(request: Request | None) -> NetworkZone:
    """Classify source network into a controlled local lab category without geolocation."""
    if request is None:
        return NetworkZone.UNKNOWN

    settings = get_settings()

    if settings.allow_simulated_network_header and settings.environment != "production":
        simulated = request.headers.get("X-Lab-Network-Zone")
        if simulated is not None:
            normalized = simulated.strip().lower()
            try:
                return NetworkZone(normalized)
            except ValueError:
                return NetworkZone.UNKNOWN

    client_host = request.client.host if request.client else None
    if not client_host:
        return NetworkZone.UNKNOWN

    try:
        ip_obj = ipaddress.ip_address(client_host)
    except ValueError:
        return NetworkZone.UNKNOWN

    if any(ip_obj in net for net in _LAB_CAMPUS_NETWORKS if ip_obj.version == net.version):
        return NetworkZone.CAMPUS_LAN
    return NetworkZone.EXTERNAL_UNTRUSTED


def get_resource_context_requirements(
    resource_id: str,
) -> ResourceContextRequirement | None:
    """Return configurable context requirements tailored to the target resource."""
    settings = get_settings()
    normalized = resource_id.strip().lower()
    base_session_ttl = settings.access_token_expire_minutes * 60

    if normalized == "lab-notes":
        return ResourceContextRequirement(
            resource_id="lab-notes",
            require_compliant_device=True,
            max_posture_age_minutes=settings.device_posture_max_age_minutes,
            max_session_age_seconds=base_session_ttl,
            allowed_network_zones=frozenset(
                {NetworkZone.CAMPUS_LAN, NetworkZone.APPROVED_VPN}
            ),
            suspicious_network_zones=frozenset({NetworkZone.EXTERNAL_UNTRUSTED}),
            permitted_utc_hours=settings.access_window_lab_notes_utc,
        )

    confidential_windows = {
        "research-datasets": settings.access_window_datasets_utc,
        "research-documents": settings.access_window_research_documents_utc,
    }
    if normalized in confidential_windows:
        return ResourceContextRequirement(
            resource_id=normalized,
            require_compliant_device=True,
            max_posture_age_minutes=settings.device_posture_max_age_minutes,
            max_session_age_seconds=base_session_ttl,
            allowed_network_zones=frozenset(
                {NetworkZone.CAMPUS_LAN, NetworkZone.APPROVED_VPN}
            ),
            suspicious_network_zones=frozenset({NetworkZone.EXTERNAL_UNTRUSTED}),
            permitted_utc_hours=confidential_windows[normalized],
        )

    restricted_windows = {
        "policy-admin": settings.access_window_policy_admin_utc,
        "admin-reports": settings.access_window_admin_reports_utc,
        "user-management": settings.access_window_user_management_utc,
    }
    if normalized in restricted_windows:
        return ResourceContextRequirement(
            resource_id=normalized,
            require_compliant_device=True,
            max_posture_age_minutes=min(settings.device_posture_max_age_minutes, 10),
            max_session_age_seconds=min(base_session_ttl, 300),
            allowed_network_zones=frozenset({NetworkZone.CAMPUS_LAN}),
            suspicious_network_zones=frozenset(
                {NetworkZone.APPROVED_VPN, NetworkZone.EXTERNAL_UNTRUSTED}
            ),
            permitted_utc_hours=restricted_windows[normalized],
        )

    return None


def _normalize_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def evaluate_context(
    *,
    resource_id: str,
    request: Request | None,
    posture: DevicePostureEvaluation | None,
    session: UserSession | None,
    now: datetime | None = None,
    requirements: ResourceContextRequirement | None = None,
) -> ContextEvaluationResult:
    """Evaluate device compliance, session age/status, access window, and network category.

    Unavailable signals are always classified as UNKNOWN (never safe/NORMAL), and
    arbitrary frontend headers are explicitly ignored without collecting personal geolocation.
    """
    eval_time = _normalize_utc(now or datetime.now(UTC))
    req = (
        requirements
        if requirements is not None
        else get_resource_context_requirements(resource_id)
    )
    risk_indicators: list[str] = []

    ignored_headers: list[str] = []
    if request is not None:
        for header_name in _UNTRUSTED_FRONTEND_HEADERS:
            if header_name in request.headers:
                ignored_headers.append(header_name)

    # 1. Device compliance signal
    if posture is None:
        device_compliance_status = ComplianceStatus.UNKNOWN.value
        device_signal_status = ContextSignalStatus.UNKNOWN
        device_observed_at = None
        risk_indicators.append("DEVICE_CONTEXT_MISSING")
    else:
        device_compliance_status = posture.compliance_status
        device_observed_at = (
            _normalize_utc(posture.last_assessment) if posture.last_assessment else None
        )
        max_posture_age = req.max_posture_age_minutes if req is not None else 15
        assessment_stale = (
            posture.is_stale
            or device_observed_at is None
            or (eval_time - device_observed_at) > timedelta(minutes=max_posture_age)
            or (eval_time - device_observed_at) < timedelta(0)
        )

        if device_compliance_status == ComplianceStatus.UNKNOWN.value:
            device_signal_status = ContextSignalStatus.UNKNOWN
            risk_indicators.append("DEVICE_COMPLIANCE_UNKNOWN")
        elif device_compliance_status == ComplianceStatus.NON_COMPLIANT.value or (
            posture.posture_result == PostureResult.DENY and not assessment_stale
        ):
            device_signal_status = ContextSignalStatus.SUSPICIOUS
            risk_indicators.append("DEVICE_NON_COMPLIANT_OR_UNTRUSTED")
        elif assessment_stale:
            device_signal_status = ContextSignalStatus.STALE
            risk_indicators.append("DEVICE_POSTURE_STALE")
        else:
            device_signal_status = ContextSignalStatus.NORMAL

    # 2. Session age and status signal
    if session is None:
        session_status = SessionStatusCategory.UNKNOWN
        session_age_seconds: int | None = None
        session_signal_status = ContextSignalStatus.UNKNOWN
        session_observed_at = None
        risk_indicators.append("SESSION_CONTEXT_MISSING")
    else:
        issued_at = _normalize_utc(session.issued_at)
        expires_at = _normalize_utc(session.expires_at)
        session_observed_at = (
            _normalize_utc(session.last_seen_at) if session.last_seen_at else issued_at
        )
        raw_age = int((eval_time - issued_at).total_seconds())
        session_age_seconds = max(0, raw_age)
        total_ttl = (expires_at - issued_at).total_seconds()
        max_session_age = req.max_session_age_seconds if req is not None else 600

        if raw_age < 0:
            session_status = SessionStatusCategory.UNKNOWN
            session_signal_status = ContextSignalStatus.SUSPICIOUS
            risk_indicators.append("SESSION_TIMESTAMP_ANOMALY")
        elif session.is_revoked or session.revoked_at is not None:
            session_status = SessionStatusCategory.REVOKED
            session_signal_status = ContextSignalStatus.SUSPICIOUS
            risk_indicators.append("SESSION_REVOKED")
        elif expires_at <= eval_time:
            session_status = SessionStatusCategory.EXPIRED
            session_signal_status = ContextSignalStatus.STALE
            risk_indicators.append("SESSION_EXPIRED")
        elif session_age_seconds > max_session_age:
            session_status = SessionStatusCategory.ACTIVE
            session_signal_status = ContextSignalStatus.STALE
            risk_indicators.append("SESSION_AGE_EXCEEDED")
        elif total_ttl > 0 and raw_age > (total_ttl * 0.5):
            session_status = SessionStatusCategory.ACTIVE
            session_signal_status = ContextSignalStatus.SUSPICIOUS
            risk_indicators.append("SESSION_AGING")
        else:
            session_status = SessionStatusCategory.ACTIVE
            session_signal_status = ContextSignalStatus.NORMAL

    # 3. Current timestamp and permitted access window
    if req is None:
        permitted_window: tuple[int, int] | None = None
        within_window = False
        window_signal_status = ContextSignalStatus.UNKNOWN
        risk_indicators.append("RESOURCE_WINDOW_UNKNOWN")
    else:
        permitted_window = req.permitted_utc_hours
        within_window = _is_within_utc_window(eval_time, permitted_window)
        if within_window:
            window_signal_status = ContextSignalStatus.NORMAL
        else:
            window_signal_status = ContextSignalStatus.SUSPICIOUS
            risk_indicators.append("OUTSIDE_PERMITTED_ACCESS_WINDOW")

    # 4. Controlled laboratory network category (no personal geolocation)
    network_category = resolve_network_zone(request)
    if network_category == NetworkZone.UNKNOWN:
        network_signal_status = ContextSignalStatus.UNKNOWN
        risk_indicators.append("NETWORK_CATEGORY_UNKNOWN")
    elif req is not None and network_category in req.allowed_network_zones:
        network_signal_status = ContextSignalStatus.NORMAL
    else:
        network_signal_status = ContextSignalStatus.SUSPICIOUS
        risk_indicators.append("UNTRUSTED_OR_RESTRICTED_NETWORK")

    statuses = {
        device_signal_status,
        session_signal_status,
        window_signal_status,
        network_signal_status,
    }
    if ContextSignalStatus.SUSPICIOUS in statuses:
        overall_status = ContextSignalStatus.SUSPICIOUS
    elif ContextSignalStatus.UNKNOWN in statuses:
        overall_status = ContextSignalStatus.UNKNOWN
    elif ContextSignalStatus.STALE in statuses:
        overall_status = ContextSignalStatus.STALE
    else:
        overall_status = ContextSignalStatus.NORMAL

    return ContextEvaluationResult(
        evaluated_at=eval_time,
        resource_id=resource_id,
        overall_status=overall_status,
        device_compliance_status=device_compliance_status,
        device_signal_status=device_signal_status,
        device_observed_at=device_observed_at,
        session_status=session_status,
        session_age_seconds=session_age_seconds,
        session_signal_status=session_signal_status,
        session_observed_at=session_observed_at,
        current_timestamp=eval_time,
        permitted_window_utc=permitted_window,
        within_access_window=within_window,
        window_signal_status=window_signal_status,
        network_category=network_category,
        network_signal_status=network_signal_status,
        network_observed_at=eval_time,
        untrusted_client_signals_ignored=ignored_headers,
        risk_indicators=risk_indicators,
        privacy_minimized=True,
    )


def calculate_session_risk(
    *,
    principal: AuthenticatedPrincipal,
    posture: DevicePostureEvaluation,
    network_zone: NetworkZone,
    resource_sensitivity: ResourceSensitivity | None,
    now: datetime,
    context_eval: ContextEvaluationResult | None = None,
    contextual_anomalies: list[str] | None = None,
) -> int:
    """Compute a deterministic 0-100 risk score via the weighted risk-scoring engine."""
    resolved_eval = context_eval or ContextEvaluationResult(
        evaluated_at=_normalize_utc(now),
        resource_id="unknown",
        overall_status=ContextSignalStatus.NORMAL,
        device_compliance_status=posture.compliance_status,
        device_signal_status=(
            ContextSignalStatus.UNKNOWN
            if posture.compliance_status == ComplianceStatus.UNKNOWN.value
            else (
                ContextSignalStatus.STALE
                if posture.is_stale
                else (
                    ContextSignalStatus.SUSPICIOUS
                    if posture.posture_result == PostureResult.DENY
                    else ContextSignalStatus.NORMAL
                )
            )
        ),
        device_observed_at=posture.last_assessment,
        session_status=SessionStatusCategory.ACTIVE,
        session_age_seconds=0,
        session_signal_status=ContextSignalStatus.NORMAL,
        session_observed_at=_normalize_utc(principal.session.issued_at),
        current_timestamp=_normalize_utc(now),
        permitted_window_utc=(0, 24),
        within_access_window=True,
        window_signal_status=ContextSignalStatus.NORMAL,
        network_category=network_zone,
        network_signal_status=(
            ContextSignalStatus.UNKNOWN
            if network_zone == NetworkZone.UNKNOWN
            else (
                ContextSignalStatus.SUSPICIOUS
                if network_zone == NetworkZone.EXTERNAL_UNTRUSTED
                else ContextSignalStatus.NORMAL
            )
        ),
        network_observed_at=_normalize_utc(now),
    )
    assessment = assess_risk(
        context_eval=resolved_eval,
        posture=posture,
        resource_sensitivity=resource_sensitivity,
        failed_login_attempts=principal.user.failed_login_attempts,
        contextual_anomalies=contextual_anomalies,
        now=_normalize_utc(now),
    )
    return assessment.risk_score


def build_pdp_request(
    *,
    request: Request,
    principal: AuthenticatedPrincipal,
    posture: DevicePostureEvaluation,
    resource_id: str,
    action: str,
    now: datetime | None = None,
) -> PdpEvaluationRequest:
    """Assemble a trusted PdpEvaluationRequest from server-side identity and context."""
    eval_time = _normalize_utc(now or datetime.now(UTC))
    ctx_eval = evaluate_context(
        resource_id=resource_id,
        request=request,
        posture=posture,
        session=principal.session,
        now=eval_time,
    )
    network_zone = ctx_eval.network_category

    resource_meta = DEFAULT_RESOURCE_CATALOGUE.get(resource_id)
    sensitivity = resource_meta[0] if resource_meta is not None else None

    anomalies: list[str] = []
    claimed_role = request.headers.get("X-User-Role")
    if claimed_role and claimed_role.strip().upper() != principal.role_name.upper():
        anomalies.append("client_role_spoof_attempt")

    risk_assessment = assess_risk(
        context_eval=ctx_eval,
        posture=posture,
        resource_sensitivity=sensitivity,
        failed_login_attempts=principal.user.failed_login_attempts,
        session_risk_adjustment=principal.session.risk_adjustment,
        session_risk_reason=principal.session.risk_adjustment_reason,
        contextual_anomalies=anomalies,
        now=eval_time,
    )
    risk_score = risk_assessment.risk_score

    return PdpEvaluationRequest(
        subject=SubjectContext(
            user_id=principal.user.id,
            username=principal.user.username,
            is_active=principal.user.is_active and principal.user.disabled_at is None,
            trusted_role=principal.role_name,
            permissions={(p.resource, p.action) for p in principal.permissions},
            attributes=dict(principal.user.attributes or {}),
            client_claimed_role=claimed_role,
        ),
        device=DeviceContext(
            device_id=posture.device_id,
            registration_status=posture.registration_status,
            compliance_status=posture.compliance_status,
            last_assessment=posture.last_assessment,
            is_stale=posture.is_stale,
            posture_result=posture.posture_result.value,
        ),
        resource=ResourceContext(
            resource_id=resource_id,
            sensitivity=sensitivity,
        ),
        action=action,
        session=SessionContext(
            session_id=principal.session.id,
            is_active=principal.session.is_active_at(eval_time),
            mfa_enabled=principal.user.mfa_enabled,
            mfa_verified=principal.mfa_verified,
            risk_score=risk_score,
        ),
        environment=EnvironmentContext(
            request_timestamp=eval_time,
            network_zone=network_zone,
        ),
        extra_metadata={
            "request_method": request.method,
            "request_path": request.url.path,
            "context_evaluation": ctx_eval.model_dump(mode="json"),
            "risk_assessment": risk_assessment.model_dump(mode="json"),
        },
    )

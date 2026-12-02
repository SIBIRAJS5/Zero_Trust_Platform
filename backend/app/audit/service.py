"""Security audit and explainable Zero Trust decision logging helpers."""

import logging
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.audit.models import AuditEvent, DecisionLog
from app.logging_config import request_id_ctx
from app.schemas.zero_trust import PdpDecision

logger = logging.getLogger(__name__)

_SENSITIVE_KEY_MARKERS: tuple[str, ...] = (
    "password",
    "secret",
    "token",
    "jwt",
    "authorization",
    "bearer",
    "otp",
    "totp",
    "credential",
    "private_key",
    "encryption_key",
    "cookie",
    "provisioning_uri",
    "qr_code",
)

_UNNECESSARY_PII_KEYS: tuple[str, ...] = (
    "email",
    "phone",
    "address",
    "ssn",
    "gps",
    "latitude",
    "longitude",
    "geo_location",
    "client_ip",
    "ip_address",
    "user_agent",
)

_JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?")
_BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{10,}")
_OTPAUTH_PATTERN = re.compile(r"otpauth://[^\s'\"]+", re.IGNORECASE)


def _sanitize_string(text_value: str) -> str:
    cleaned = _OTPAUTH_PATTERN.sub("[REDACTED_MFA_URI]", text_value)
    cleaned = _BEARER_PATTERN.sub("Bearer [REDACTED]", cleaned)
    cleaned = _JWT_PATTERN.sub("[REDACTED_JWT]", cleaned)
    return cleaned


def sanitize_audit_payload(value: Any) -> Any:
    """Recursively redact secrets, complete JWTs, passwords, MFA secrets, and raw PII."""
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        for key, raw_val in value.items():
            key_str = str(key)
            key_lower = key_str.lower()
            if any(marker in key_lower for marker in _SENSITIVE_KEY_MARKERS):
                sanitized[key_str] = "[REDACTED]"
            elif key_lower in _UNNECESSARY_PII_KEYS or any(
                pii in key_lower for pii in ("gps", "geo_location", "client_ip")
            ):
                # Do not store unnecessary sensitive personal information in audit records.
                continue
            else:
                sanitized[key_str] = sanitize_audit_payload(raw_val)
        return sanitized
    if isinstance(value, list | tuple):
        return [sanitize_audit_payload(item) for item in value]
    if isinstance(value, str):
        return _sanitize_string(value)
    if isinstance(value, datetime):
        ts = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
        return ts.isoformat()
    return value


def _current_request_id(explicit_request_id: str | None = None) -> str | None:
    candidate = explicit_request_id or request_id_ctx.get()
    if candidate is None:
        return None
    stripped = str(candidate).strip()
    return stripped[:64] if stripped and stripped != "-" else None


def build_decision_context_summary(
    decision: PdpDecision,
    *,
    context_dict: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a concise, non-sensitive summary of evaluated context for a DecisionLog."""
    ctx = dict(context_dict or {})
    env = decision.evaluated_inputs.get("environment") or {}
    dev = decision.evaluated_inputs.get("device") or {}
    sess = decision.evaluated_inputs.get("session") or {}
    return sanitize_audit_payload(
        {
            "overall_status": ctx.get("overall_status"),
            "device_compliance": dev.get("compliance_status"),
            "device_signal": ctx.get("device_signal_status"),
            "session_status": ctx.get("session_status"),
            "session_active": sess.get("is_active"),
            "mfa_verified": sess.get("mfa_verified"),
            "network_zone": env.get("network_zone") or ctx.get("network_category"),
            "within_access_window": ctx.get("within_access_window"),
            "risk_score": decision.risk_score,
        }
    )


def record_audit_event(
    db: Session,
    *,
    event_type: str,
    actor_user_id: UUID | None,
    resource_type: str,
    resource_id: str | None,
    action: str,
    decision: str,
    reason_code: str,
    details: dict[str, Any] | None = None,
    request_id: str | None = None,
) -> AuditEvent:
    """Persist a sanitized structured security audit event with consistent UTC timestamp."""
    occurred_at = datetime.now(UTC)
    resolved_request_id = _current_request_id(request_id)
    safe_details = sanitize_audit_payload(details or {})

    event_row = AuditEvent(
        occurred_at=occurred_at,
        request_id=resolved_request_id,
        event_type=event_type.strip().upper()[:80],
        actor_user_id=actor_user_id,
        resource_type=resource_type.strip()[:64],
        resource_id=resource_id[:128] if resource_id is not None else None,
        action=action.strip()[:64],
        decision=decision.strip().upper()[:32],
        reason_code=reason_code.strip().upper()[:80],
        details=safe_details,
    )
    db.add(event_row)
    logger.info(
        "Security audit event recorded",
        extra={
            "request_id": resolved_request_id,
            "occurred_at": occurred_at.isoformat(),
            "event_type": event_row.event_type,
            "actor_user_id": str(actor_user_id) if actor_user_id else None,
            "resource_type": event_row.resource_type,
            "resource_id": event_row.resource_id,
            "action": event_row.action,
            "decision": event_row.decision,
            "reason_code": event_row.reason_code,
        },
    )
    return event_row


def record_decision_log(
    db: Session,
    *,
    decision: PdpDecision,
    user_id: UUID | None,
    session_id: UUID | None,
    device_id: UUID | None,
    resource_id: str,
    action: str,
    context_summary: dict[str, Any] | None = None,
    request_id: str | None = None,
) -> DecisionLog:
    """Persist an explainable PDP decision record and matching AuditEvent."""
    resolved_request_id = _current_request_id(request_id)
    evaluated_at = (
        decision.timestamp.replace(tzinfo=UTC)
        if decision.timestamp.tzinfo is None
        else decision.timestamp.astimezone(UTC)
    )
    safe_inputs = sanitize_audit_payload(decision.evaluated_inputs)
    safe_summary = sanitize_audit_payload(
        context_summary
        if context_summary is not None
        else build_decision_context_summary(decision)
    )

    entry = DecisionLog(
        id=decision.decision_id,
        evaluated_at=evaluated_at,
        request_id=resolved_request_id,
        user_id=user_id,
        session_id=session_id,
        device_id=device_id,
        resource_id=resource_id,
        action=action,
        outcome=decision.outcome.value,
        policy_id=decision.policy_id,
        reason_code=decision.reason_code,
        risk_score=decision.risk_score,
        context_summary=safe_summary,
        evaluated_inputs=safe_inputs,
    )
    db.add(entry)
    record_audit_event(
        db,
        event_type="ZERO_TRUST_ACCESS_DECISION",
        actor_user_id=user_id,
        resource_type="protected_resource",
        resource_id=resource_id,
        action=action,
        decision=decision.outcome.value,
        reason_code=decision.reason_code,
        request_id=resolved_request_id,
        details={
            "decision_id": str(decision.decision_id),
            "request_id": resolved_request_id,
            "policy_id": decision.policy_id,
            "risk_score": decision.risk_score,
            "session_id": str(session_id) if session_id else None,
            "device_id": str(device_id) if device_id else None,
            "context_summary": safe_summary,
        },
    )
    return entry

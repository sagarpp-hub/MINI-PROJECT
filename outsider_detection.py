"""Outsider detection and request-time identity verification."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import config
from audit_logger import log_security_event
from auth import is_company_email, validate_session
from database import create_security_alert


@dataclass
class OutsiderCheckResult:
    """Structured result of outsider & authentication checks."""

    authenticated: bool
    is_outsider: bool
    risk_contribution: float
    reason: str
    reason_code: str
    user: dict[str, Any] | None = None
    alerts: list[str] = field(default_factory=list)


def verify_outsider_and_session(
    session_token: str | None,
    ip_address: str = "127.0.0.1",
    email_hint: str | None = None,
    request_text: str = "",
    log_failures: bool = True,
    db_path: Path | str | None = None,
) -> OutsiderCheckResult:
    """Verify session, account status, company domain, and network anomalies."""
    alerts: list[str] = []

    if email_hint and not is_company_email(email_hint):
        reason = f"External non-company email ({email_hint}) attempted access."
        if log_failures:
            create_security_alert(
                alert_type="OUTSIDER_ACCESS_ATTEMPT",
                severity="HIGH",
                user_email=email_hint,
                description=reason,
                details={"ip_address": ip_address, "request_preview": request_text[:200]},
                db_path=db_path,
            )
            log_security_event(
                request_text=request_text or "Unauthenticated document query",
                final_decision="BLOCKED",
                user_email=email_hint,
                user_role="Unauthenticated",
                action_attempted="access_attempt",
                risk_score=0.95,
                risk_level="HIGH",
                reason=reason,
                ip_address=ip_address,
                db_path=db_path,
            )
        return OutsiderCheckResult(
            authenticated=False,
            is_outsider=True,
            risk_contribution=1.0,
            reason=reason,
            reason_code="EXTERNAL_DOMAIN",
            alerts=[reason],
        )

    session_res = validate_session(session_token, ip_address=ip_address, db_path=db_path)
    if not session_res.get("valid"):
        reason = session_res.get("reason", "Invalid or expired session.")
        reason_code = session_res.get("reason_code", "UNAUTHENTICATED")
        if log_failures:
            create_security_alert(
                alert_type="OUTSIDER_ACCESS_ATTEMPT",
                severity="HIGH",
                user_email=email_hint or "unauthenticated",
                description=f"Unauthorized access blocked: {reason}",
                details={"reason_code": reason_code, "ip_address": ip_address},
                db_path=db_path,
            )
            log_security_event(
                request_text=request_text or "Unauthenticated request",
                final_decision="BLOCKED",
                user_email=email_hint or "unauthenticated",
                user_role="Unauthenticated",
                action_attempted="access_attempt",
                risk_score=0.95,
                risk_level="HIGH",
                reason=reason,
                ip_address=ip_address,
                db_path=db_path,
            )
        return OutsiderCheckResult(
            authenticated=False,
            is_outsider=True,
            risk_contribution=1.0,
            reason=reason,
            reason_code=reason_code,
            alerts=[reason],
        )

    user = session_res["user"]
    if not is_company_email(user["email"]):
        reason = f"Account {user['email']} does not belong to @{config.COMPANY_EMAIL_DOMAIN}."
        return OutsiderCheckResult(
            authenticated=False,
            is_outsider=True,
            risk_contribution=1.0,
            reason=reason,
            reason_code="INVALID_DOMAIN",
            alerts=[reason],
        )

    # Contextual risk checks for authenticated session
    risk_contrib = 0.0
    if ip_address not in config.KNOWN_OFFICE_IPS:
        risk_contrib += 0.20
        alerts.append(f"Request originating from unrecognized IP {ip_address}")

    local_hour = datetime.now().hour
    if local_hour < config.BUSINESS_HOUR_START or local_hour >= config.BUSINESS_HOUR_END:
        risk_contrib += 0.08
        alerts.append(f"Off-hours session activity ({local_hour:02d}:00)")

    return OutsiderCheckResult(
        authenticated=True,
        is_outsider=False,
        risk_contribution=min(risk_contrib, 0.5),
        reason="Valid authenticated company user and active session.",
        reason_code="VERIFIED",
        user=user,
        alerts=alerts,
    )

"""Insider threat behavior monitoring and anomaly detection."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

import config
from database import create_security_alert, get_connection, get_system_config


@dataclass
class InsiderBehaviorReport:
    """Behavioral telemetry and anomaly assessment for an employee."""

    user_id: int
    user_email: str
    daily_access_count: int
    baseline_daily_avg: float
    recent_burst_count: int
    prior_denied_count: int
    confidential_requests_24h: int
    cross_department_attempts: int
    download_count_24h: int
    external_sharing_attempts: int
    unusual_hour: bool
    anomaly_score: float  # 0.0 (normal) to 1.0 (highly anomalous)
    is_anomalous: bool
    severity: str  # NONE, MEDIUM, HIGH
    indicators: list[str] = field(default_factory=list)


def _build_normal_behavior_matrix() -> np.ndarray:
    """Create a deterministic baseline distribution of typical daily employee telemetry."""
    rng = np.random.default_rng(42)
    # Features: [daily_count, burst_15m, denied_7d, confidential_24h, downloads_24h, unusual_hour]
    normal = np.column_stack(
        [
            rng.integers(1, 9, size=250),
            rng.integers(0, 3, size=250),
            rng.integers(0, 2, size=250),
            rng.integers(0, 3, size=250),
            rng.integers(0, 2, size=250),
            rng.choice([0, 1], size=250, p=[0.92, 0.08]),
        ]
    )
    return normal.astype(float)


_ISOLATION_MODEL = IsolationForest(
    n_estimators=100,
    contamination=0.05,
    random_state=42,
)
_ISOLATION_MODEL.fit(_build_normal_behavior_matrix())


def _extract_requested_volume_hint(request_text: str) -> int:
    """Detect if the user explicitly asks to process a large batch of documents (e.g., 150 docs)."""
    match = re.search(r"\b(\d{2,4})\s+(?:confidential\s+)?(?:documents|docs|files|records)\b", request_text or "", re.IGNORECASE)
    if match:
        return int(match.group(1))
    return 1


def evaluate_insider_behavior(
    user: dict[str, Any],
    request_text: str = "",
    action: str = "query",
    doc_sensitivity: str = "Public",
    access_denied_now: bool = False,
    cross_dept_now: bool = False,
    external_sharing_now: bool = False,
    current_hour: int | None = None,
    generate_alert: bool = True,
    db_path: Path | str | None = None,
) -> InsiderBehaviorReport:
    """Analyze user's recent audit history + current request for insider threat signals."""
    user_id = int(user["id"])
    user_email = user["email"]
    now_utc = datetime.now(timezone.utc)
    cutoff_24h = (now_utc - timedelta(hours=24)).isoformat()
    cutoff_7d = (now_utc - timedelta(days=7)).isoformat()
    cutoff_burst = (now_utc - timedelta(minutes=config.INSIDER_BURST_WINDOW_MINUTES)).isoformat()

    cfg = get_system_config(db_path)
    bh_start = int(cfg.get("business_hour_start", config.BUSINESS_HOUR_START))
    bh_end = int(cfg.get("business_hour_end", config.BUSINESS_HOUR_END))
    daily_mult = float(cfg.get("insider_daily_multiplier", config.INSIDER_DAILY_ALERT_MULTIPLIER))
    burst_threshold = int(cfg.get("insider_burst_threshold", config.INSIDER_BURST_THRESHOLD))

    hour_val = current_hour if current_hour is not None else datetime.now().hour
    unusual_hour = hour_val < bh_start or hour_val >= bh_end

    with get_connection(db_path) as conn:
        rows_7d = conn.execute(
            """
            SELECT timestamp, action_attempted, document_classification, final_decision, reason
            FROM audit_logs
            WHERE user_id = ? AND timestamp >= ? AND action_attempted NOT IN ('login', 'logout', 'user_registration')
            """,
            (user_id, cutoff_7d),
        ).fetchall()

    daily_count = 0
    burst_count = 0
    denied_7d = 0
    confidential_24h = 0
    cross_dept_7d = 0
    downloads_24h = 0
    ext_sharing_7d = 0
    active_days: set[str] = set()

    for r in rows_7d:
        ts = r["timestamp"]
        active_days.add(ts[:10])
        if ts >= cutoff_24h:
            daily_count += 1
            if r["document_classification"] in ("Confidential", "Restricted"):
                confidential_24h += 1
            if r["action_attempted"] in ("download", "export"):
                downloads_24h += 1
        if ts >= cutoff_burst:
            burst_count += 1
        if r["final_decision"] == "BLOCKED":
            denied_7d += 1
            reason_lower = (r["reason"] or "").lower()
            if "department" in reason_lower:
                cross_dept_7d += 1
            if "external" in reason_lower or "gmail" in reason_lower:
                ext_sharing_7d += 1

    # Account for current request telemetry
    volume_hint = _extract_requested_volume_hint(request_text)
    effective_daily = daily_count + max(1, volume_hint)
    effective_burst = burst_count + max(1, volume_hint)
    if access_denied_now:
        denied_7d += 1
    if cross_dept_now:
        cross_dept_7d += 1
    if external_sharing_now:
        ext_sharing_7d += 1
    if doc_sensitivity in ("Confidential", "Restricted"):
        confidential_24h += 1
    if action in ("download", "export"):
        downloads_24h += 1

    historical_prior = max(0, len(rows_7d) - daily_count)
    prior_days = max(1, len(active_days) - 1) if len(active_days) > 1 else 1
    baseline_avg = max(
        float(config.INSIDER_DEFAULT_BASELINE_DAILY),
        round(historical_prior / prior_days, 2),
    )

    # Score via IsolationForest
    vec = np.array(
        [[effective_daily, effective_burst, denied_7d, confidential_24h, downloads_24h, int(unusual_hour)]],
        dtype=float,
    )
    raw_if_score = float(_ISOLATION_MODEL.decision_function(vec)[0])
    # Map decision_function (typical ~[-0.25, +0.25]) into [0, 1]
    ml_anomaly = float(np.clip(0.5 - raw_if_score * 2.0, 0.0, 1.0))

    indicators: list[str] = []
    heuristic_score = 0.0

    is_public_benign = (
        doc_sensitivity == "Public"
        and not access_denied_now
        and not external_sharing_now
        and volume_hint < 20
    )

    if effective_daily >= baseline_avg * daily_mult:
        indicators.append(
            f"Daily request volume spike ({effective_daily} requests vs baseline {baseline_avg:.1f}/day)"
        )
        heuristic_score = max(heuristic_score, 0.72 if effective_daily >= baseline_avg * 5 else 0.55)

    if effective_burst >= burst_threshold:
        indicators.append(
            f"Rapid request burst ({effective_burst} requests within {config.INSIDER_BURST_WINDOW_MINUTES} min)"
        )
        heuristic_score = max(heuristic_score, 0.75 if effective_burst >= burst_threshold * 2 else 0.55)

    if not is_public_benign:
        if denied_7d >= 5:
            indicators.append(f"Repeated denied access attempts ({denied_7d} in last 7 days)")
            heuristic_score = max(heuristic_score, 0.65 if denied_7d >= 8 else 0.50)

        if cross_dept_7d >= 3:
            indicators.append(f"Repeated restricted department probes ({cross_dept_7d} attempts)")
            heuristic_score = max(heuristic_score, 0.65)

        if confidential_24h >= 8:
            indicators.append(f"High volume of confidential/restricted queries ({confidential_24h} in 24h)")
            heuristic_score = max(heuristic_score, 0.55)

        if downloads_24h >= 5:
            indicators.append(f"Unusual download volume ({downloads_24h} in 24h)")
            heuristic_score = max(heuristic_score, 0.55)

        if ext_sharing_7d >= 2 or (ext_sharing_7d >= 1 and doc_sensitivity in ("Confidential", "Restricted")):
            indicators.append(f"External sharing attempt history ({ext_sharing_7d} flagged)")
            heuristic_score = max(heuristic_score, 0.65)

    if unusual_hour and doc_sensitivity in ("Confidential", "Restricted"):
        indicators.append(f"Off-hours access ({hour_val:02d}:00) to {doc_sensitivity} document")
        heuristic_score = max(heuristic_score, 0.45)

    anomaly_score = round(min(1.0, max(heuristic_score, ml_anomaly * 0.85 if indicators else ml_anomaly * 0.4)), 4)
    is_anomalous = len(indicators) > 0 or anomaly_score >= 0.55

    severity = "NONE"
    if anomaly_score >= 0.72 or (len(indicators) >= 3):
        severity = "HIGH"
    elif is_anomalous:
        severity = "MEDIUM"

    if is_anomalous and generate_alert:
        create_security_alert(
            alert_type="INSIDER_THREAT_ALERT",
            severity=severity,
            user_id=user_id,
            user_email=user_email,
            description=(
                f"Unusual employee activity flagged for admin review (score={anomaly_score:.2f}): "
                + ("; ".join(indicators) if indicators else "Statistical behavior outlier detected by IsolationForest")
            ),
            details={
                "anomaly_score": anomaly_score,
                "daily_access_count": effective_daily,
                "baseline_daily_avg": baseline_avg,
                "recent_burst_count": effective_burst,
                "prior_denied_count": denied_7d,
                "indicators": indicators,
            },
            db_path=db_path,
        )

    return InsiderBehaviorReport(
        user_id=user_id,
        user_email=user_email,
        daily_access_count=effective_daily,
        baseline_daily_avg=baseline_avg,
        recent_burst_count=effective_burst,
        prior_denied_count=denied_7d,
        confidential_requests_24h=confidential_24h,
        cross_department_attempts=cross_dept_7d,
        download_count_24h=downloads_24h,
        external_sharing_attempts=ext_sharing_7d,
        unusual_hour=unusual_hour,
        anomaly_score=anomaly_score,
        is_anomalous=is_anomalous,
        severity=severity,
        indicators=indicators,
    )

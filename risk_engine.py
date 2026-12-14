"""Dynamic Risk Scoring Engine combining ML predictions and deterministic policy rules."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

import config
from database import get_risk_thresholds


@dataclass
class RiskAssessment:
    """Complete risk evaluation output for a request."""

    risk_score: float
    risk_level: str  # LOW, MEDIUM, HIGH
    decision: str    # ALLOWED, PENDING_APPROVAL, BLOCKED
    ml_score: float
    model_loaded: bool
    policy_override: bool
    reasons: list[str] = field(default_factory=list)
    top_factors: dict[str, float] = field(default_factory=dict)


_MODEL_CACHE: dict[str, Any] = {}


def load_risk_model(model_path: Path | str | None = None) -> dict[str, Any] | None:
    """Load the saved Random Forest bundle gracefully, returning None if absent."""
    target = Path(model_path) if model_path is not None else config.MODEL_PATH
    key = str(target.resolve())
    if key in _MODEL_CACHE:
        return _MODEL_CACHE[key]
    if not target.exists():
        return None
    try:
        bundle = joblib.load(target)
        _MODEL_CACHE[key] = bundle
        return bundle
    except Exception:
        return None


def _compute_heuristic_score(features: dict[str, Any]) -> float:
    """Fallback deterministic scoring used alongside or when ML model is missing."""
    score = 0.05
    if not features["has_permission"]:
        score += 0.75
    if features["prompt_injection"]:
        score += 0.85
    if features["external_sharing"]:
        score += 0.85
    if features["bulk_access"]:
        score += 0.45 if features["doc_sensitivity"] >= 2 else 0.25
    score += 0.08 * features["doc_sensitivity"]
    score += 0.06 * features["action_risk"]
    if features["unusual_hour"] and features["doc_sensitivity"] >= 2:
        score += 0.25
    if features["prior_denied_count"] >= 2:
        score += min(0.25, 0.06 * features["prior_denied_count"])
    score += 0.45 * float(features["insider_anomaly_score"])
    return round(min(1.0, max(0.0, score)), 4)


def assess_request_risk(
    user: dict[str, Any] | None,
    doc_sensitivity: str,
    action: str,
    has_permission: bool,
    request_freq_24h: int = 1,
    prior_denied_count: int = 0,
    unusual_hour: bool = False,
    external_sharing: bool = False,
    bulk_access: bool = False,
    prompt_injection: bool = False,
    insider_anomaly_score: float = 0.0,
    outsider_blocked: bool = False,
    dlp_blocked: bool = False,
    require_human_approval: bool = False,
    approval_reason: str = "",
    model_path: Path | str | None = None,
    db_path: Path | str | None = None,
) -> RiskAssessment:
    """Evaluate request risk using ML model + hard security policy enforcement."""
    thresholds = get_risk_thresholds(db_path)
    low_max = thresholds["low_max"]
    medium_max = thresholds["medium_max"]

    role = user.get("role", "Employee") if user else "Unauthenticated"
    role_level = config.ROLE_HIERARCHY.get(role, 0)
    sens_num = config.SENSITIVITY_SCORES.get(doc_sensitivity, 1)
    action_risk = 2 if action in ("download", "export") else (1 if action in ("summarize", "compare") else 0)

    features = {
        "role_level": role_level,
        "doc_sensitivity": sens_num,
        "action_risk": action_risk,
        "has_permission": 1 if has_permission else 0,
        "request_freq_24h": int(request_freq_24h),
        "prior_denied_count": int(prior_denied_count),
        "unusual_hour": 1 if unusual_hour else 0,
        "external_sharing": 1 if external_sharing else 0,
        "bulk_access": 1 if bulk_access else 0,
        "prompt_injection": 1 if prompt_injection else 0,
        "insider_anomaly_score": round(float(insider_anomaly_score), 4),
    }

    bundle = load_risk_model(model_path)
    model_loaded = bundle is not None
    top_factors: dict[str, float] = {}

    if bundle is not None:
        clf = bundle["model"]
        feat_names = bundle["feature_names"]
        row_df = pd.DataFrame([[features[f] for f in feat_names]], columns=feat_names)
        probs = clf.predict_proba(row_df)[0]
        # Map class probabilities [P(LOW), P(MEDIUM), P(HIGH)] to continuous risk [0, 1]
        classes = list(clf.classes_)
        p_med = float(probs[classes.index(1)]) if 1 in classes else 0.0
        p_high = float(probs[classes.index(2)]) if 2 in classes else 0.0
        ml_score = round(min(1.0, p_med * 0.52 + p_high * 1.0), 4)
        top_factors = dict(list(bundle.get("feature_importances", {}).items())[:5])
    else:
        ml_score = _compute_heuristic_score(features)

    reasons: list[str] = []
    policy_override = False
    final_score = ml_score

    # Hard Policy Violations: MUST NEVER be overridden by a low ML score
    if outsider_blocked or user is None:
        policy_override = True
        final_score = max(final_score, 0.95)
        reasons.append("Critical policy override: unauthenticated or outsider access attempt")

    if prompt_injection:
        policy_override = True
        final_score = max(final_score, 0.95)
        reasons.append("Critical policy override: prompt injection detected")

    if not has_permission:
        policy_override = True
        final_score = max(final_score, 0.88)
        reasons.append("Critical policy override: role/document RBAC permission denied")

    if external_sharing:
        policy_override = True
        final_score = max(final_score, 0.94)
        reasons.append("Critical policy override: external data sharing prohibited by DLP")

    if dlp_blocked:
        policy_override = True
        final_score = max(final_score, 0.88)
        reasons.append("Critical policy override: DLP restriction triggered")

    # Contextual risk escalations (can route to MEDIUM human approval)
    if not policy_override:
        if require_human_approval:
            final_score = max(final_score, low_max + 0.15)
            reasons.append(approval_reason or "Document policy requires administrator approval for this role")
        elif sens_num <= 1 and not bulk_access and insider_anomaly_score < 0.85:
            # Authorized Public/Internal/self-scoped documents with no policy violations remain directly accessible
            final_score = min(final_score, low_max)
        else:
            anomaly_gate = 0.70 if sens_num == 1 else 0.45
            if insider_anomaly_score >= anomaly_gate:
                final_score = max(final_score, min(0.68, insider_anomaly_score))
                reasons.append(f"Elevated insider behavior anomaly score ({insider_anomaly_score:.2f})")
            if bulk_access:
                final_score = max(final_score, 0.55)
                reasons.append("Bulk data request requires elevated review")
            if unusual_hour and sens_num >= 2:
                final_score = max(final_score, low_max + 0.12)
                reasons.append("Off-hours access to Confidential/Restricted document")
            if action_risk == 2 and sens_num >= 2 and role != "CEO":
                final_score = max(final_score, low_max + 0.15)
                reasons.append(f"Download of {doc_sensitivity} document by non-CEO role requires human approval")

    final_score = round(min(1.0, max(0.0, final_score)), 4)

    if policy_override or final_score > medium_max:
        risk_level = "HIGH"
        decision = "BLOCKED"
    elif final_score > low_max:
        risk_level = "MEDIUM"
        decision = "PENDING_APPROVAL"
    else:
        risk_level = "LOW"
        decision = "ALLOWED"
        if not reasons:
            reasons.append("All authentication, RBAC, DLP, injection, and behavior checks passed")

    if not model_loaded:
        reasons.append("Fallback deterministic risk scoring active (ML model file missing)")

    return RiskAssessment(
        risk_score=final_score,
        risk_level=risk_level,
        decision=decision,
        ml_score=ml_score,
        model_loaded=model_loaded,
        policy_override=policy_override,
        reasons=reasons,
        top_factors=top_factors,
    )

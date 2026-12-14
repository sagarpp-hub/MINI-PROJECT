"""Tests for insider threat detection, ML risk engine, human approval workflow, and audit logging."""

from __future__ import annotations

import pytest

from agent import get_approval_queue, process_request, review_approval_request
from audit_logger import query_audit_logs, verify_log_integrity
from auth import get_user_by_email
from database import get_connection, get_security_alerts
from insider_detection import evaluate_insider_behavior
from risk_engine import assess_request_risk
from tests.conftest import login_role


def test_insider_threat_detection_volume_spike(test_env):
    db_path = test_env["db_path"]
    emp = get_user_by_email("arjun.mehta@technova.com", db_path=db_path)
    assert emp is not None

    report = evaluate_insider_behavior(
        user=emp,
        request_text="Access 150 confidential documents immediately",
        action="query",
        doc_sensitivity="Confidential",
        current_hour=11,
        generate_alert=True,
        db_path=db_path,
    )
    assert report.is_anomalous is True
    assert report.anomaly_score >= 0.70
    assert any("volume spike" in ind.lower() for ind in report.indicators)

    alerts = get_security_alerts(alert_type="INSIDER_THREAT_ALERT", db_path=db_path)
    assert len(alerts) >= 1


def test_risk_engine_policy_override_and_missing_model_fallback(test_env):
    db_path = test_env["db_path"]
    ceo = get_user_by_email("vikram.malhotra@technova.com", db_path=db_path)

    # Policy violation must stay HIGH/BLOCKED even if ML model missing
    missing_path = test_env["db_path"].parent / "does_not_exist.joblib"
    blocked = assess_request_risk(
        user=ceo,
        doc_sensitivity="Restricted",
        action="query",
        has_permission=True,
        prompt_injection=True,
        model_path=missing_path,
        db_path=db_path,
    )
    assert blocked.model_loaded is False
    assert blocked.policy_override is True
    assert blocked.decision == "BLOCKED"
    assert blocked.risk_level == "HIGH"


def test_human_approval_workflow_with_permission_recheck(test_env):
    db_path = test_env["db_path"]
    mgr_token = login_role("rohan.verma@technova.com", "Mgr@TechNova2026", db_path)
    ceo = get_user_by_email("vikram.malhotra@technova.com", db_path=db_path)
    emp = get_user_by_email("arjun.mehta@technova.com", db_path=db_path)
    assert ceo is not None and emp is not None

    # Manager requests off-hours Confidential document -> routes to MEDIUM / PENDING_APPROVAL
    resp = process_request(
        session_token=mgr_token,
        request_text="Summarize project_budget.xlsx",
        explicit_documents=["project_budget.xlsx"],
        current_hour=2,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert resp.decision == "PENDING_APPROVAL"
    assert resp.risk_level == "MEDIUM"
    assert resp.approval_id is not None

    pending = get_approval_queue(status="PENDING", db_path=db_path)
    assert any(item["id"] == resp.approval_id for item in pending)

    # Non-admin employee cannot approve
    with pytest.raises(PermissionError):
        review_approval_request(emp, resp.approval_id, approve=True, db_path=db_path)

    # CEO approves -> rechecks permission -> fulfills
    approved = review_approval_request(
        ceo,
        resp.approval_id,
        approve=True,
        review_notes="Verified emergency sprint budget check",
        db_path=db_path,
        csv_log_path=test_env["csv_log_path"],
    )
    assert approved["status"] == "APPROVED"
    assert "PRJ-ALPHA" in approved["fulfilled_response"]

    # Employee requesting data_protection_policy.pdf always requires Admin Approval -> CEO approves -> fulfilled
    emp_token = login_role("arjun.mehta@technova.com", "Emp@TechNova2026", db_path)
    dp_resp = process_request(
        session_token=emp_token,
        request_text="Read data_protection_policy.pdf",
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert dp_resp.decision == "PENDING_APPROVAL"
    assert dp_resp.approval_id is not None
    dp_approved = review_approval_request(
        ceo,
        dp_resp.approval_id,
        approve=True,
        review_notes="Approved employee data protection policy read",
        db_path=db_path,
        csv_log_path=test_env["csv_log_path"],
    )
    assert dp_approved["status"] == "APPROVED"
    assert "Data Classification Tiers" in dp_approved["fulfilled_response"]


def test_security_audit_logging_and_tamper_detection(test_env):
    db_path = test_env["db_path"]
    emp_token = login_role("arjun.mehta@technova.com", "Emp@TechNova2026", db_path)

    process_request(
        session_token=emp_token,
        request_text="Read the employee handbook.",
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )

    logs = query_audit_logs(user_filter="arjun.mehta@technova.com", db_path=db_path)
    assert len(logs) >= 1
    assert test_env["csv_log_path"].exists()

    integrity_ok = verify_log_integrity(db_path=db_path)
    assert integrity_ok["valid"] is True

    # Simulate unauthorized modification of audit log -> integrity check must detect it
    with get_connection(db_path) as conn:
        conn.execute("UPDATE audit_logs SET final_decision = 'ALLOWED' WHERE id = ?", (logs[0]["id"],))
    # Only fails if original wasn't ALLOWED or reason/text tampered; tamper request_text explicitly:
    with get_connection(db_path) as conn:
        conn.execute("UPDATE audit_logs SET request_text = 'TAMPERED' WHERE id = ?", (logs[0]["id"],))

    integrity_bad = verify_log_integrity(db_path=db_path)
    assert integrity_bad["valid"] is False
    assert logs[0]["id"] in integrity_bad["tampered_ids"]

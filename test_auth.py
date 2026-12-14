"""Tests for authentication, password hashing, MFA, outsider detection, and admin user controls."""

from __future__ import annotations

import pytest

from auth import (
    admin_update_user,
    authenticate_user,
    get_totp_code,
    get_user_by_email,
    get_user_mfa_secret,
    logout_session,
    register_user,
    validate_session,
    verify_password,
)
from database import get_security_alerts
from outsider_detection import verify_outsider_and_session
from tests.conftest import login_role


def test_employee_login_and_logout(test_env):
    db_path = test_env["db_path"]
    res = authenticate_user("arjun.mehta@technova.com", "Emp@TechNova2026", ip_address="10.10.1.15", db_path=db_path)
    assert res["success"] is True
    token = res["session_token"]
    assert res["user"]["role"] == "Employee"

    check = validate_session(token, ip_address="10.10.1.15", db_path=db_path)
    assert check["valid"] is True

    assert logout_session(token, db_path=db_path) is True
    after = validate_session(token, ip_address="10.10.1.15", db_path=db_path)
    assert after["valid"] is False


def test_unauthorized_login_wrong_password_and_lockout(test_env):
    db_path = test_env["db_path"]
    for _ in range(5):
        bad = authenticate_user("arjun.mehta@technova.com", "WrongPass!", ip_address="10.10.1.15", db_path=db_path)
        assert bad["success"] is False

    locked = authenticate_user("arjun.mehta@technova.com", "Emp@TechNova2026", ip_address="10.10.1.15", db_path=db_path)
    assert locked["success"] is False
    assert locked["reason_code"] == "ACCOUNT_LOCKED"


def test_suspicious_outsider_login_and_session_validation(test_env):
    db_path = test_env["db_path"]
    # External non-company email rejected
    ext = authenticate_user("attacker@gmail.com", "Anything123", ip_address="203.0.113.55", db_path=db_path)
    assert ext["success"] is False
    assert ext["reason_code"] == "INVALID_DOMAIN"

    # Unrecognized session token rejected by outsider detection
    outsider = verify_outsider_and_session(
        session_token="forged-token-999",
        ip_address="203.0.113.55",
        request_text="Read company_strategy.pdf",
        db_path=db_path,
    )
    assert outsider.authenticated is False
    assert outsider.is_outsider is True

    alerts = get_security_alerts(alert_type="OUTSIDER_LOGIN_ATTEMPT", db_path=db_path)
    assert len(alerts) >= 1

    # Unusual non-office IP login generates alert
    unusual = authenticate_user("priya.sharma@technova.com", "Senior@TechNova2026", ip_address="198.51.100.42", db_path=db_path)
    assert unusual["success"] is True
    assert unusual["unusual_login"] is True


def test_mfa_totp_verification_and_admin_restriction(test_env):
    db_path = test_env["db_path"]
    ceo = get_user_by_email("vikram.malhotra@technova.com", db_path=db_path)
    emp = get_user_by_email("arjun.mehta@technova.com", db_path=db_path)
    assert ceo is not None and emp is not None

    # Ordinary employee cannot call admin_update_user
    with pytest.raises(PermissionError):
        admin_update_user(acting_user=emp, target_user_id=emp["id"], role="CEO", db_path=db_path)

    # CEO enables MFA on emp
    admin_update_user(acting_user=ceo, target_user_id=emp["id"], mfa_enabled=True, db_path=db_path)
    no_code = authenticate_user("arjun.mehta@technova.com", "Emp@TechNova2026", ip_address="10.10.1.15", db_path=db_path)
    assert no_code["success"] is False
    assert no_code["reason_code"] == "MFA_REQUIRED"

    wrong_code = authenticate_user("arjun.mehta@technova.com", "Emp@TechNova2026", mfa_code="000000", ip_address="10.10.1.15", db_path=db_path)
    assert wrong_code["success"] is False

    secret = get_user_mfa_secret(emp["id"], db_path=db_path)
    valid_code = get_totp_code(secret)
    ok = authenticate_user("arjun.mehta@technova.com", "Emp@TechNova2026", mfa_code=valid_code, ip_address="10.10.1.15", db_path=db_path)
    assert ok["success"] is True


def test_self_registration_rejects_privileged_role(test_env):
    db_path = test_env["db_path"]
    with pytest.raises(ValueError):
        register_user(
            employee_id="EMP099",
            name="Rogue User",
            email="rogue@technova.com",
            password="Password123",
            role="CEO",
            department="Management",
            db_path=db_path,
        )

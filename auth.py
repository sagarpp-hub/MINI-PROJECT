"""Authentication, password hashing, MFA (TOTP), session management, and user admin."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import config
from audit_logger import log_security_event
from database import create_security_alert, get_connection, init_db, utc_now_iso


PBKDF2_ITERATIONS = 200_000


def hash_password(password: str, salt: str | None = None) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random per-user salt."""
    if not password or len(password) < 6:
        raise ValueError("Password must be at least 6 characters long.")
    salt_hex = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        PBKDF2_ITERATIONS,
    ).hex()
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt_hex}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-SHA256 hash."""
    if not password or not stored_hash:
        return False
    try:
        algorithm, iter_str, salt_hex, expected_digest = stored_hash.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
    except ValueError:
        return False

    actual_digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        iterations,
    ).hex()
    return hmac.compare_digest(actual_digest, expected_digest)


def generate_totp_secret() -> str:
    """Generate a base32-encoded secret for RFC 6238 TOTP MFA."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def get_totp_code(secret: str, timestamp: int | None = None, step: int = 30) -> str:
    """Compute a 6-digit RFC 6238 TOTP code for the given base32 secret."""
    if not secret:
        return ""
    counter = int((timestamp if timestamp is not None else time.time()) // step)
    key = base64.b32decode(secret.upper(), casefold=True)
    msg = struct.pack(">Q", counter)
    hmac_digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = hmac_digest[-1] & 0x0F
    code_int = (struct.unpack(">I", hmac_digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}"


def verify_totp_code(secret: str, code: str, window: int = 1) -> bool:
    """Verify a 6-digit TOTP code allowing +/- `window` 30-second steps."""
    cleaned = (code or "").strip()
    if not secret or len(cleaned) != 6 or not cleaned.isdigit():
        return False
    now = int(time.time())
    for drift in range(-window, window + 1):
        expected = get_totp_code(secret, timestamp=now + drift * 30)
        if hmac.compare_digest(cleaned, expected):
            return True
    return False


def is_company_email(email: str) -> bool:
    """Return True if email belongs to the TechNova company domain."""
    normalized = (email or "").strip().lower()
    if "@" not in normalized:
        return False
    local, domain = normalized.rsplit("@", 1)
    return bool(local) and domain == config.COMPANY_EMAIL_DOMAIN


def _row_to_user_dict(row: Any) -> dict[str, Any]:
    user = dict(row)
    user.pop("password_hash", None)
    try:
        user["assigned_projects"] = json.loads(user.get("assigned_projects") or "[]")
    except Exception:
        user["assigned_projects"] = []
    user["is_active"] = bool(user.get("is_active", 1))
    user["is_admin"] = bool(user.get("is_admin", 0))
    user["mfa_enabled"] = bool(user.get("mfa_enabled", 0))
    return user


def get_user_by_email(email: str, db_path: Path | str | None = None) -> dict[str, Any] | None:
    """Fetch a user record (without password hash) by company email."""
    normalized = (email or "").strip().lower()
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE lower(email) = ?", (normalized,)).fetchone()
        return _row_to_user_dict(row) if row else None


def get_user_by_id(user_id: int, db_path: Path | str | None = None) -> dict[str, Any] | None:
    """Fetch a user record (without password hash) by numeric ID."""
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _row_to_user_dict(row) if row else None


def list_users(db_path: Path | str | None = None) -> list[dict[str, Any]]:
    """Return all registered employees ordered by employee_id."""
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY employee_id ASC").fetchall()
        return [_row_to_user_dict(r) for r in rows]


def register_user(
    employee_id: str,
    name: str,
    email: str,
    password: str,
    role: str = "Employee",
    department: str = "Engineering",
    assigned_projects: list[str] | None = None,
    is_admin: bool = False,
    mfa_enabled: bool = False,
    created_by: str = "self-registration",
    allow_privileged_role: bool = False,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Register a new company user with secure password hashing."""
    normalized_email = (email or "").strip().lower()
    if not is_company_email(normalized_email):
        raise ValueError(
            f"Only official @{config.COMPANY_EMAIL_DOMAIN} company email addresses are permitted."
        )
    if role not in config.ROLES:
        raise ValueError(f"Invalid role '{role}'. Must be one of {config.ROLES}.")
    if not allow_privileged_role and role != "Employee":
        raise ValueError("Self-registration is restricted to the 'Employee' role; privileged roles require Admin creation.")

    pwd_hash = hash_password(password)
    mfa_secret = generate_totp_secret() if mfa_enabled else ""
    now = utc_now_iso()

    with get_connection(db_path) as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE lower(email) = ? OR employee_id = ?",
            (normalized_email, employee_id.strip().upper()),
        ).fetchone()
        if existing:
            raise ValueError("An employee with that email or employee ID already exists.")

        cur = conn.execute(
            """
            INSERT INTO users (
                employee_id, name, email, password_hash, role, department,
                assigned_projects, is_active, is_admin, mfa_enabled, mfa_secret,
                failed_login_attempts, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 0, ?)
            """,
            (
                employee_id.strip().upper(),
                name.strip(),
                normalized_email,
                pwd_hash,
                role,
                department.strip(),
                json.dumps(assigned_projects or []),
                1 if (is_admin or role == "CEO") else 0,
                1 if mfa_enabled else 0,
                mfa_secret,
                now,
            ),
        )
        new_id = int(cur.lastrowid)

    log_security_event(
        request_text=f"User account created: {normalized_email} ({role})",
        final_decision="ALLOWED",
        user_id=new_id,
        employee_id=employee_id.strip().upper(),
        user_email=normalized_email,
        user_role=role,
        action_attempted="user_registration",
        risk_score=0.05,
        risk_level="LOW",
        reason=f"Account registered by {created_by}",
        db_path=db_path,
    )
    user = get_user_by_id(new_id, db_path=db_path)
    assert user is not None
    return user


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        return None


def authenticate_user(
    email: str,
    password: str,
    ip_address: str = "127.0.0.1",
    user_agent: str = "Streamlit-Client",
    mfa_code: str | None = None,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Authenticate a user via email + password (+ MFA if enabled) and create a session."""
    normalized_email = (email or "").strip().lower()
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)

    if not normalized_email or not password:
        log_security_event(
            request_text=f"Login attempt missing credentials for '{normalized_email}'",
            final_decision="BLOCKED",
            user_email=normalized_email,
            user_role="Unauthenticated",
            action_attempted="login",
            risk_score=0.85,
            risk_level="HIGH",
            reason="Missing email or password",
            ip_address=ip_address,
            db_path=db_path,
        )
        return {"success": False, "error": "Company email and password are required.", "reason_code": "MISSING_CREDENTIALS"}

    if not is_company_email(normalized_email):
        create_security_alert(
            alert_type="OUTSIDER_LOGIN_ATTEMPT",
            severity="HIGH",
            user_email=normalized_email,
            description=f"Non-company email login attempted: {normalized_email} from {ip_address}",
            details={"ip_address": ip_address, "email": normalized_email},
            db_path=db_path,
        )
        log_security_event(
            request_text=f"External login attempt by {normalized_email}",
            final_decision="BLOCKED",
            user_email=normalized_email,
            user_role="Unauthenticated",
            action_attempted="login",
            risk_score=0.92,
            risk_level="HIGH",
            reason="Non-company email domain rejected",
            ip_address=ip_address,
            db_path=db_path,
        )
        return {
            "success": False,
            "error": f"Unauthorized domain. Only @{config.COMPANY_EMAIL_DOMAIN} accounts may sign in.",
            "reason_code": "INVALID_DOMAIN",
        }

    deferred_alert: dict[str, Any] | None = None
    deferred_log: dict[str, Any] | None = None
    early_result: dict[str, Any] | None = None

    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE lower(email) = ?", (normalized_email,)).fetchone()
        if not row:
            deferred_alert = {
                "alert_type": "OUTSIDER_LOGIN_ATTEMPT",
                "severity": "HIGH",
                "user_email": normalized_email,
                "description": f"Login attempt for unknown company account: {normalized_email}",
                "details": {"ip_address": ip_address},
            }
            deferred_log = {
                "request_text": f"Login attempt for unknown user {normalized_email}",
                "final_decision": "BLOCKED",
                "user_email": normalized_email,
                "user_role": "Unauthenticated",
                "action_attempted": "login",
                "risk_score": 0.88,
                "risk_level": "HIGH",
                "reason": "Account not found",
                "ip_address": ip_address,
            }
            early_result = {"success": False, "error": "Invalid company email or password.", "reason_code": "UNKNOWN_ACCOUNT"}
        else:
            user_id = int(row["id"])
            emp_id = row["employee_id"]
            role = row["role"]
            locked_until = _parse_iso(row["locked_until"])

            if not bool(row["is_active"]):
                deferred_alert = {
                    "alert_type": "DISABLED_ACCOUNT_LOGIN",
                    "severity": "HIGH",
                    "user_id": user_id,
                    "user_email": normalized_email,
                    "description": f"Deactivated account login attempt: {normalized_email}",
                    "details": {"ip_address": ip_address},
                }
                deferred_log = {
                    "request_text": f"Login attempt on deactivated account {normalized_email}",
                    "final_decision": "BLOCKED",
                    "user_id": user_id,
                    "employee_id": emp_id,
                    "user_email": normalized_email,
                    "user_role": role,
                    "action_attempted": "login",
                    "risk_score": 0.90,
                    "risk_level": "HIGH",
                    "reason": "Account is deactivated",
                    "ip_address": ip_address,
                }
                early_result = {"success": False, "error": "Account is deactivated. Contact Security Admin.", "reason_code": "ACCOUNT_INACTIVE"}
            elif locked_until and locked_until > now_dt:
                deferred_log = {
                    "request_text": f"Login attempt while locked: {normalized_email}",
                    "final_decision": "BLOCKED",
                    "user_id": user_id,
                    "employee_id": emp_id,
                    "user_email": normalized_email,
                    "user_role": role,
                    "action_attempted": "login",
                    "risk_score": 0.85,
                    "risk_level": "HIGH",
                    "reason": f"Account temporarily locked until {row['locked_until']}",
                    "ip_address": ip_address,
                }
                early_result = {
                    "success": False,
                    "error": f"Account temporarily locked due to repeated failed attempts. Try after {row['locked_until']}.",
                    "reason_code": "ACCOUNT_LOCKED",
                }
            elif not verify_password(password, row["password_hash"]):
                attempts = int(row["failed_login_attempts"]) + 1
                lock_ts = None
                if attempts >= config.MAX_FAILED_LOGIN_ATTEMPTS:
                    lock_ts = (now_dt + timedelta(minutes=config.ACCOUNT_LOCKOUT_MINUTES)).isoformat()
                    deferred_alert = {
                        "alert_type": "BRUTE_FORCE_LOCKOUT",
                        "severity": "HIGH",
                        "user_id": user_id,
                        "user_email": normalized_email,
                        "description": f"Account locked after {attempts} failed login attempts from {ip_address}",
                        "details": {"ip_address": ip_address, "attempts": attempts},
                    }
                elif attempts >= 3:
                    deferred_alert = {
                        "alert_type": "FAILED_LOGIN_SPIKE",
                        "severity": "MEDIUM",
                        "user_id": user_id,
                        "user_email": normalized_email,
                        "description": f"{attempts} consecutive failed login attempts for {normalized_email}",
                        "details": {"ip_address": ip_address, "attempts": attempts},
                    }

                conn.execute(
                    "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?",
                    (attempts, lock_ts, user_id),
                )
                deferred_log = {
                    "request_text": f"Failed password login for {normalized_email} (attempt {attempts})",
                    "final_decision": "BLOCKED",
                    "user_id": user_id,
                    "employee_id": emp_id,
                    "user_email": normalized_email,
                    "user_role": role,
                    "action_attempted": "login",
                    "risk_score": 0.75 if attempts >= 3 else 0.55,
                    "risk_level": "HIGH" if attempts >= 3 else "MEDIUM",
                    "reason": "Invalid password",
                    "ip_address": ip_address,
                }
                early_result = {"success": False, "error": "Invalid company email or password.", "reason_code": "INVALID_PASSWORD"}
            elif bool(row["mfa_enabled"]) and mfa_code is None:
                early_result = {
                    "success": False,
                    "mfa_required": True,
                    "user_email": normalized_email,
                    "error": "Multi-factor authentication code required.",
                    "reason_code": "MFA_REQUIRED",
                }
            elif bool(row["mfa_enabled"]) and not verify_totp_code(row["mfa_secret"], mfa_code or ""):
                deferred_alert = {
                    "alert_type": "MFA_FAILURE",
                    "severity": "HIGH",
                    "user_id": user_id,
                    "user_email": normalized_email,
                    "description": f"Invalid MFA verification code entered for {normalized_email}",
                    "details": {"ip_address": ip_address},
                }
                deferred_log = {
                    "request_text": f"Failed MFA verification for {normalized_email}",
                    "final_decision": "BLOCKED",
                    "user_id": user_id,
                    "employee_id": emp_id,
                    "user_email": normalized_email,
                    "user_role": role,
                    "action_attempted": "login_mfa",
                    "risk_score": 0.82,
                    "risk_level": "HIGH",
                    "reason": "Invalid MFA TOTP code",
                    "ip_address": ip_address,
                }
                early_result = {"success": False, "mfa_required": True, "error": "Invalid MFA code.", "reason_code": "INVALID_MFA"}
            else:
                prev_ip = row["last_login_ip"]
                unusual_login = False
                unusual_reasons: list[str] = []
                if ip_address not in config.KNOWN_OFFICE_IPS:
                    unusual_login = True
                    unusual_reasons.append(f"Non-office IP address ({ip_address})")
                if prev_ip and prev_ip != ip_address:
                    unusual_login = True
                    unusual_reasons.append(f"IP changed from {prev_ip} to {ip_address}")

                session_token = secrets.token_urlsafe(32)
                expires_at = (now_dt + timedelta(hours=config.SESSION_DURATION_HOURS)).isoformat()

                conn.execute(
                    """
                    UPDATE users
                    SET failed_login_attempts = 0, locked_until = NULL,
                        last_login_ip = ?, last_login_at = ?
                    WHERE id = ?
                    """,
                    (ip_address, now_dt.isoformat(), user_id),
                )
                conn.execute(
                    """
                    INSERT INTO sessions (session_token, user_id, ip_address, user_agent, mfa_verified, is_active, created_at, expires_at)
                    VALUES (?, ?, ?, ?, 1, 1, ?, ?)
                    """,
                    (session_token, user_id, ip_address, user_agent, now_dt.isoformat(), expires_at),
                )

    if early_result is not None:
        if deferred_alert is not None:
            create_security_alert(db_path=db_path, **deferred_alert)
        if deferred_log is not None:
            log_security_event(db_path=db_path, **deferred_log)
        return early_result

    if unusual_login:
        create_security_alert(
            alert_type="UNUSUAL_LOGIN_ACTIVITY",
            severity="MEDIUM",
            user_id=user_id,
            user_email=normalized_email,
            description=f"Unusual login context for {normalized_email}: {'; '.join(unusual_reasons)}",
            details={"ip_address": ip_address, "reasons": unusual_reasons},
            db_path=db_path,
        )

    log_security_event(
        request_text=f"Successful login for {normalized_email}",
        final_decision="ALLOWED",
        user_id=user_id,
        employee_id=emp_id,
        user_email=normalized_email,
        user_role=role,
        action_attempted="login",
        risk_score=0.38 if unusual_login else 0.05,
        risk_level="MEDIUM" if unusual_login else "LOW",
        reason="; ".join(unusual_reasons) if unusual_login else "Authenticated via password and active company session",
        ip_address=ip_address,
        db_path=db_path,
    )

    user = get_user_by_id(user_id, db_path=db_path)
    return {
        "success": True,
        "session_token": session_token,
        "user": user,
        "unusual_login": unusual_login,
        "unusual_reasons": unusual_reasons,
    }


def validate_session(
    session_token: str | None,
    ip_address: str | None = None,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Validate an active session token and return the authenticated user or failure details."""
    if not session_token:
        return {"valid": False, "reason": "No active session token provided.", "reason_code": "NO_SESSION"}

    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT s.*, u.id AS uid, u.employee_id, u.name, u.email, u.role, u.department,
                   u.assigned_projects, u.is_active AS user_active, u.is_admin, u.mfa_enabled,
                   u.locked_until
            FROM sessions s
            JOIN users u ON s.user_id = u.id
            WHERE s.session_token = ?
            """,
            (session_token,),
        ).fetchone()

        if not row:
            return {"valid": False, "reason": "Session token is unrecognized or invalid.", "reason_code": "INVALID_SESSION"}
        if not bool(row["is_active"]):
            return {"valid": False, "reason": "Session has been logged out or revoked.", "reason_code": "REVOKED_SESSION"}

        expires_at = _parse_iso(row["expires_at"])
        now_dt = datetime.now(timezone.utc).replace(microsecond=0)
        if not expires_at or expires_at <= now_dt:
            conn.execute("UPDATE sessions SET is_active = 0 WHERE session_token = ?", (session_token,))
            return {"valid": False, "reason": "Session has expired. Please sign in again.", "reason_code": "EXPIRED_SESSION"}

        if not bool(row["user_active"]):
            return {"valid": False, "reason": "User account has been deactivated.", "reason_code": "ACCOUNT_INACTIVE"}

        locked_until = _parse_iso(row["locked_until"])
        if locked_until and locked_until > now_dt:
            return {"valid": False, "reason": "User account is currently locked.", "reason_code": "ACCOUNT_LOCKED"}

        if bool(row["mfa_enabled"]) and not bool(row["mfa_verified"]):
            return {"valid": False, "reason": "MFA verification incomplete for session.", "reason_code": "MFA_UNVERIFIED"}

        if ip_address and row["ip_address"] and row["ip_address"] != ip_address:
            return {
                "valid": False,
                "reason": f"Session IP mismatch ({ip_address} vs {row['ip_address']}).",
                "reason_code": "IP_MISMATCH",
            }

        try:
            projects = json.loads(row["assigned_projects"] or "[]")
        except Exception:
            projects = []

        user = {
            "id": int(row["uid"]),
            "employee_id": row["employee_id"],
            "name": row["name"],
            "email": row["email"],
            "role": row["role"],
            "department": row["department"],
            "assigned_projects": projects,
            "is_active": bool(row["user_active"]),
            "is_admin": bool(row["is_admin"]),
            "mfa_enabled": bool(row["mfa_enabled"]),
        }
        return {"valid": True, "user": user, "session_token": session_token}


def logout_session(session_token: str | None, db_path: Path | str | None = None) -> bool:
    """Invalidate an active session and log the logout event."""
    if not session_token:
        return False
    check = validate_session(session_token, db_path=db_path)
    with get_connection(db_path) as conn:
        cur = conn.execute("UPDATE sessions SET is_active = 0 WHERE session_token = ?", (session_token,))
        changed = cur.rowcount > 0

    if changed and check.get("valid"):
        u = check["user"]
        log_security_event(
            request_text=f"User logged out: {u['email']}",
            final_decision="ALLOWED",
            user_id=u["id"],
            employee_id=u["employee_id"],
            user_email=u["email"],
            user_role=u["role"],
            action_attempted="logout",
            risk_score=0.0,
            risk_level="LOW",
            reason="Session closed by user",
            db_path=db_path,
        )
    return changed


def require_admin_user(acting_user: dict[str, Any] | None) -> None:
    """Enforce that only authenticated CEO/Admin users can perform administrative actions."""
    if not acting_user:
        raise PermissionError("Authentication required for administrative action.")
    if not (acting_user.get("is_admin") or acting_user.get("role") == "CEO"):
        raise PermissionError("Administrator privileges required. Ordinary employees cannot perform admin actions.")


def admin_update_user(
    acting_user: dict[str, Any],
    target_user_id: int,
    role: str | None = None,
    department: str | None = None,
    is_active: bool | None = None,
    is_admin: bool | None = None,
    assigned_projects: list[str] | None = None,
    unlock_account: bool = False,
    mfa_enabled: bool | None = None,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Allow an authorized administrator to update user role, department, status, or MFA."""
    require_admin_user(acting_user)
    target = get_user_by_id(target_user_id, db_path=db_path)
    if not target:
        raise ValueError(f"Target user ID {target_user_id} not found.")

    updates: list[str] = []
    params: list[Any] = []

    if role is not None:
        if role not in config.ROLES:
            raise ValueError(f"Invalid role '{role}'.")
        updates.append("role = ?")
        params.append(role)
    if department is not None:
        updates.append("department = ?")
        params.append(department)
    if is_active is not None:
        updates.append("is_active = ?")
        params.append(1 if is_active else 0)
    if is_admin is not None:
        updates.append("is_admin = ?")
        params.append(1 if is_admin else 0)
    if assigned_projects is not None:
        updates.append("assigned_projects = ?")
        params.append(json.dumps(assigned_projects))
    if unlock_account:
        updates.append("failed_login_attempts = 0")
        updates.append("locked_until = NULL")
    if mfa_enabled is not None:
        updates.append("mfa_enabled = ?")
        params.append(1 if mfa_enabled else 0)
        if mfa_enabled:
            with get_connection(db_path) as conn:
                sec = conn.execute("SELECT mfa_secret FROM users WHERE id = ?", (target_user_id,)).fetchone()
                if not sec or not sec["mfa_secret"]:
                    updates.append("mfa_secret = ?")
                    params.append(generate_totp_secret())

    if updates:
        params.append(target_user_id)
        with get_connection(db_path) as conn:
            conn.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", params)
            if is_active is False:
                conn.execute("UPDATE sessions SET is_active = 0 WHERE user_id = ?", (target_user_id,))

    log_security_event(
        request_text=f"Admin updated user {target['email']} (role={role}, active={is_active})",
        final_decision="ALLOWED",
        user_id=acting_user["id"],
        employee_id=acting_user["employee_id"],
        user_email=acting_user["email"],
        user_role=acting_user["role"],
        action_attempted="admin_update_user",
        risk_score=0.1,
        risk_level="LOW",
        reason="Authorized administrator account modification",
        db_path=db_path,
    )
    updated = get_user_by_id(target_user_id, db_path=db_path)
    assert updated is not None
    return updated


def admin_delete_user(
    acting_user: dict[str, Any],
    target_user_id: int,
    db_path: Path | str | None = None,
) -> bool:
    """Allow an authorized administrator to remove a user account (preventing self-delete)."""
    require_admin_user(acting_user)
    if acting_user["id"] == target_user_id:
        raise ValueError("Administrator cannot delete their own active account.")
    target = get_user_by_id(target_user_id, db_path=db_path)
    if not target:
        return False
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (target_user_id,))
    log_security_event(
        request_text=f"Admin deleted user {target['email']}",
        final_decision="ALLOWED",
        user_id=acting_user["id"],
        employee_id=acting_user["employee_id"],
        user_email=acting_user["email"],
        user_role=acting_user["role"],
        action_attempted="admin_delete_user",
        risk_score=0.15,
        risk_level="LOW",
        reason="Authorized administrator user deletion",
        db_path=db_path,
    )
    return True


def seed_demo_users(db_path: Path | str | None = None) -> list[dict[str, Any]]:
    """Seed demonstration accounts for all five roles if they do not already exist."""
    init_db(db_path)
    demo_accounts = [
        {
            "employee_id": "EMP001",
            "name": "Arjun Mehta",
            "email": "arjun.mehta@technova.com",
            "password": "Emp@TechNova2026",
            "role": "Employee",
            "department": "Engineering",
            "assigned_projects": ["PRJ-ALPHA"],
            "is_admin": False,
        },
        {
            "employee_id": "EMP002",
            "name": "Priya Sharma",
            "email": "priya.sharma@technova.com",
            "password": "Senior@TechNova2026",
            "role": "Senior Employee",
            "department": "Engineering",
            "assigned_projects": ["PRJ-ALPHA", "PRJ-BETA"],
            "is_admin": False,
        },
        {
            "employee_id": "EMP003",
            "name": "Neha Kapoor",
            "email": "neha.kapoor@technova.com",
            "password": "Hr@TechNova2026",
            "role": "HR",
            "department": "HR",
            "assigned_projects": [],
            "is_admin": False,
        },
        {
            "employee_id": "EMP004",
            "name": "Rohan Verma",
            "email": "rohan.verma@technova.com",
            "password": "Mgr@TechNova2026",
            "role": "Manager",
            "department": "Engineering",
            "assigned_projects": ["PRJ-ALPHA", "PRJ-BETA"],
            "is_admin": False,
        },
        {
            "employee_id": "EMP005",
            "name": "Vikram Malhotra",
            "email": "vikram.malhotra@technova.com",
            "password": "Ceo@TechNova2026",
            "role": "CEO",
            "department": "Management",
            "assigned_projects": ["PRJ-ALPHA", "PRJ-BETA"],
            "is_admin": True,
        },
        {
            "employee_id": "EMP006",
            "name": "Ananya Iyer",
            "email": "ananya.iyer@technova.com",
            "password": "Sales@TechNova2026",
            "role": "Manager",
            "department": "Sales",
            "assigned_projects": [],
            "is_admin": False,
        },
    ]

    created: list[dict[str, Any]] = []
    for acct in demo_accounts:
        existing = get_user_by_email(acct["email"], db_path=db_path)
        if existing:
            created.append(existing)
            continue
        user = register_user(
            employee_id=acct["employee_id"],
            name=acct["name"],
            email=acct["email"],
            password=acct["password"],
            role=acct["role"],
            department=acct["department"],
            assigned_projects=acct["assigned_projects"],
            is_admin=acct["is_admin"],
            allow_privileged_role=True,
            created_by="system-seed",
            db_path=db_path,
        )
        created.append(user)
    return created


def get_user_mfa_secret(user_id: int, db_path: Path | str | None = None) -> str:
    """Return the user's TOTP secret (for MFA setup display in profile)."""
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT mfa_secret FROM users WHERE id = ?", (user_id,)).fetchone()
        return row["mfa_secret"] if row else ""

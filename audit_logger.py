"""Tamper-evident security audit logging to SQLite and CSV."""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
from typing import Any

import pandas as pd

import config
from database import get_connection, utc_now_iso


CSV_COLUMNS = [
    "id",
    "timestamp",
    "user_id",
    "employee_id",
    "user_email",
    "user_role",
    "request_text",
    "requested_document",
    "action_attempted",
    "document_classification",
    "risk_score",
    "risk_level",
    "security_checks",
    "final_decision",
    "reason",
    "approval_status",
    "ip_address",
    "prev_hash",
    "record_hash",
    "dlp_categories",
    "bulk_extraction",
    "external_sharing",
    "dlp_risk_score",
    "dlp_decision",
    "output_masking_status",
]


def _compute_record_hash(
    prev_hash: str,
    timestamp: str,
    user_id: int | None,
    user_email: str,
    user_role: str,
    request_text: str,
    requested_document: str,
    action_attempted: str,
    document_classification: str,
    risk_score: float,
    risk_level: str,
    final_decision: str,
    reason: str,
) -> str:
    payload = "|".join(
        [
            prev_hash,
            timestamp,
            str(user_id if user_id is not None else ""),
            user_email,
            user_role,
            request_text,
            requested_document,
            action_attempted,
            document_classification,
            f"{risk_score:.4f}",
            risk_level,
            final_decision,
            reason,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _append_csv_row(row_data: dict[str, Any], csv_path: Path | None = None) -> None:
    target = csv_path if csv_path is not None else config.AUDIT_CSV_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    file_exists = target.exists() and target.stat().st_size > 0
    with target.open("a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        if not file_exists:
            writer.writeheader()
        writer.writerow({col: row_data.get(col, "") for col in CSV_COLUMNS})


def log_security_event(
    request_text: str,
    final_decision: str,
    user_id: int | None = None,
    employee_id: str = "",
    user_email: str = "",
    user_role: str = "Unauthenticated",
    requested_document: str = "",
    action_attempted: str = "query",
    document_classification: str = "N/A",
    risk_score: float = 0.0,
    risk_level: str = "LOW",
    security_checks: dict[str, Any] | None = None,
    reason: str = "",
    approval_status: str = "N/A",
    ip_address: str = "127.0.0.1",
    dlp_categories: list[str] | None = None,
    bulk_extraction: bool = False,
    external_sharing: bool = False,
    dlp_risk_score: float = 0.0,
    dlp_decision: str = "ALLOW",
    output_masking_status: str = "NONE",
    db_path: Path | str | None = None,
    csv_path: Path | str | None = None,
) -> int:
    """Append an immutable hash-chained security audit record to SQLite and CSV."""
    from dlp import sanitize_for_logging

    timestamp = utc_now_iso()
    safe_request_text = sanitize_for_logging(request_text)
    safe_reason = sanitize_for_logging(reason)
    checks_json = json.dumps(security_checks or {})
    rounded_risk = round(float(risk_score), 4)
    rounded_dlp_risk = round(float(dlp_risk_score), 2)
    dlp_cat_json = json.dumps(dlp_categories or [])
    bulk_int = 1 if bulk_extraction else 0
    ext_int = 1 if external_sharing else 0

    with get_connection(db_path) as conn:
        last = conn.execute(
            "SELECT record_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = last["record_hash"] if last else "GENESIS"
        record_hash = _compute_record_hash(
            prev_hash=prev_hash,
            timestamp=timestamp,
            user_id=user_id,
            user_email=user_email,
            user_role=user_role,
            request_text=safe_request_text,
            requested_document=requested_document,
            action_attempted=action_attempted,
            document_classification=document_classification,
            risk_score=rounded_risk,
            risk_level=risk_level,
            final_decision=final_decision,
            reason=safe_reason,
        )
        cur = conn.execute(
            """
            INSERT INTO audit_logs (
                timestamp, user_id, employee_id, user_email, user_role,
                request_text, requested_document, action_attempted,
                document_classification, risk_score, risk_level,
                security_checks, final_decision, reason, approval_status,
                ip_address, prev_hash, record_hash,
                dlp_categories, bulk_extraction, external_sharing,
                dlp_risk_score, dlp_decision, output_masking_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                user_id,
                employee_id,
                user_email,
                user_role,
                safe_request_text,
                requested_document,
                action_attempted,
                document_classification,
                rounded_risk,
                risk_level,
                checks_json,
                final_decision,
                safe_reason,
                approval_status,
                ip_address,
                prev_hash,
                record_hash,
                dlp_cat_json,
                bulk_int,
                ext_int,
                rounded_dlp_risk,
                dlp_decision,
                output_masking_status,
            ),
        )
        log_id = int(cur.lastrowid)

    # Only mirror to CSV if default DB is used or an explicit csv_path is provided.
    if db_path is None or csv_path is not None:
        resolved_csv = Path(csv_path) if csv_path is not None else config.AUDIT_CSV_PATH
        _append_csv_row(
            {
                "id": log_id,
                "timestamp": timestamp,
                "user_id": user_id if user_id is not None else "",
                "employee_id": employee_id,
                "user_email": user_email,
                "user_role": user_role,
                "request_text": safe_request_text,
                "requested_document": requested_document,
                "action_attempted": action_attempted,
                "document_classification": document_classification,
                "risk_score": rounded_risk,
                "risk_level": risk_level,
                "security_checks": checks_json,
                "final_decision": final_decision,
                "reason": safe_reason,
                "approval_status": approval_status,
                "ip_address": ip_address,
                "prev_hash": prev_hash,
                "record_hash": record_hash,
                "dlp_categories": dlp_cat_json,
                "bulk_extraction": bulk_int,
                "external_sharing": ext_int,
                "dlp_risk_score": rounded_dlp_risk,
                "dlp_decision": dlp_decision,
                "output_masking_status": output_masking_status,
            },
            csv_path=resolved_csv,
        )

    return log_id


def query_audit_logs(
    search: str = "",
    user_filter: str = "",
    role_filter: str = "",
    risk_level: str = "",
    decision_filter: str = "",
    start_date: str = "",
    end_date: str = "",
    limit: int = 500,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Query audit logs with multi-field filtering."""
    sql = "SELECT * FROM audit_logs WHERE 1=1"
    params: list[Any] = []

    if search:
        sql += " AND (request_text LIKE ? OR requested_document LIKE ? OR reason LIKE ? OR user_email LIKE ?)"
        pattern = f"%{search}%"
        params.extend([pattern, pattern, pattern, pattern])
    if user_filter:
        sql += " AND (user_email LIKE ? OR employee_id LIKE ?)"
        params.extend([f"%{user_filter}%", f"%{user_filter}%"])
    if role_filter and role_filter != "All":
        sql += " AND user_role = ?"
        params.append(role_filter)
    if risk_level and risk_level != "All":
        sql += " AND risk_level = ?"
        params.append(risk_level)
    if decision_filter and decision_filter != "All":
        sql += " AND final_decision = ?"
        params.append(decision_filter)
    if start_date:
        sql += " AND substr(timestamp, 1, 10) >= ?"
        params.append(start_date)
    if end_date:
        sql += " AND substr(timestamp, 1, 10) <= ?"
        params.append(end_date)

    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with get_connection(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            try:
                item["security_checks"] = json.loads(item["security_checks"])
            except Exception:
                item["security_checks"] = {}
            out.append(item)
        return out


def verify_log_integrity(db_path: Path | str | None = None) -> dict[str, Any]:
    """Verify SHA-256 hash chain across all audit log entries."""
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()

    expected_prev = "GENESIS"
    tampered_ids: list[int] = []
    for row in rows:
        if row["prev_hash"] != expected_prev:
            tampered_ids.append(int(row["id"]))
        recomputed = _compute_record_hash(
            prev_hash=row["prev_hash"],
            timestamp=row["timestamp"],
            user_id=row["user_id"],
            user_email=row["user_email"],
            user_role=row["user_role"],
            request_text=row["request_text"],
            requested_document=row["requested_document"],
            action_attempted=row["action_attempted"],
            document_classification=row["document_classification"],
            risk_score=float(row["risk_score"]),
            risk_level=row["risk_level"],
            final_decision=row["final_decision"],
            reason=row["reason"],
        )
        if recomputed != row["record_hash"]:
            if int(row["id"]) not in tampered_ids:
                tampered_ids.append(int(row["id"]))
        expected_prev = row["record_hash"]

    return {
        "valid": len(tampered_ids) == 0,
        "total_records": len(rows),
        "tampered_ids": tampered_ids,
    }


def export_logs_to_csv_bytes(
    logs: list[dict[str, Any]],
) -> bytes:
    """Serialize filtered audit log records to UTF-8 CSV bytes for download."""
    if not logs:
        df = pd.DataFrame(columns=CSV_COLUMNS)
    else:
        normalized = []
        for item in logs:
            copy = dict(item)
            if isinstance(copy.get("security_checks"), dict):
                copy["security_checks"] = json.dumps(copy["security_checks"])
            normalized.append(copy)
        df = pd.DataFrame(normalized)
    return df.to_csv(index=False).encode("utf-8")

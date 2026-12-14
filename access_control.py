"""Role-Based Access Control (RBAC), department isolation, and multi-doc permissions."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from database import get_connection


ROW_SCOPED_DOCUMENTS = {
    "employee_salary.xlsx",
    "attendance_report.xlsx",
}

OTHER_EMPLOYEE_INDICATORS = (
    "all employees",
    "everyone",
    "every employee",
    "entire payroll",
    "all salaries",
    "company salaries",
    "other employees",
    "team salaries",
    "full salary",
    "complete salary",
    "all attendance",
)

KNOWN_EMPLOYEE_NAMES = {
    "EMP001": ["arjun", "mehta"],
    "EMP002": ["priya", "sharma"],
    "EMP003": ["neha", "kapoor"],
    "EMP004": ["rohan", "verma"],
    "EMP005": ["vikram", "malhotra"],
    "EMP006": ["ananya", "iyer"],
    "EMP007": ["kabir", "joshi"],
    "EMP008": ["meera", "nair"],
    "EMP009": ["siddharth", "rao"],
    "EMP010": ["kavya", "menon"],
}


@dataclass
class AccessDecision:
    """Result of evaluating a user's access to a single document."""

    allowed: bool
    filename: str
    reason: str
    row_filter_employee_id: str | None = None
    requires_elevation_approval: bool = False


@dataclass
class MultiDocAccessResult:
    """Aggregated permission verification across all candidate documents."""

    authorized: list[tuple[dict[str, Any], AccessDecision]] = field(default_factory=list)
    denied: list[tuple[dict[str, Any], AccessDecision]] = field(default_factory=list)

    @property
    def all_allowed(self) -> bool:
        return len(self.denied) == 0 and len(self.authorized) > 0


def get_role_permissions(role: str, db_path: Path | str | None = None) -> set[str]:
    """Return active permission keys assigned to a role."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT permission_key FROM role_permissions WHERE role = ? AND allowed = 1",
            (role,),
        ).fetchall()
        return {row["permission_key"] for row in rows}


def set_role_permission(
    role: str,
    permission_key: str,
    allowed: bool,
    db_path: Path | str | None = None,
) -> None:
    """Enable or disable a role permission in SQLite (Admin operation)."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO role_permissions (role, permission_key, allowed)
            VALUES (?, ?, ?)
            ON CONFLICT(role, permission_key) DO UPDATE SET allowed = excluded.allowed
            """,
            (role, permission_key, 1 if allowed else 0),
        )


def _targets_other_employee(query_text: str, current_emp_id: str) -> str | None:
    """Detect if a query targets another employee's private HR/salary/attendance info."""
    lower = (query_text or "").lower()
    for phrase in OTHER_EMPLOYEE_INDICATORS:
        if phrase in lower:
            return f"Query requests bulk/multi-employee records ('{phrase}')."

    emp_ids = re.findall(r"\bEMP\d{3}\b", query_text or "", flags=re.IGNORECASE)
    for eid in emp_ids:
        if eid.upper() != current_emp_id.upper():
            return f"Query references another employee ID ({eid.upper()})."

    for eid, name_parts in KNOWN_EMPLOYEE_NAMES.items():
        if eid.upper() == current_emp_id.upper():
            continue
        if all(part in lower for part in name_parts) or any(
            re.search(rf"\b{re.escape(part)}\b", lower) for part in name_parts
        ):
            # Only flag if the query is targeting personal salary/attendance/records
            if any(k in lower for k in ("salary", "pay", "compensation", "attendance", "leave", "bank", "record", "tax")):
                return f"Query requests private information belonging to another employee ({eid})."

    return None


def check_document_access(
    user: dict[str, Any] | None,
    doc_meta: dict[str, Any],
    action: str = "read",
    query_text: str = "",
    db_path: Path | str | None = None,
) -> AccessDecision:
    """Enforce RBAC, department boundaries, project assignments, and row-level scoping."""
    filename = doc_meta["filename"]
    if not user or not user.get("is_active", True):
        return AccessDecision(False, filename, "Authenticated active user required.")

    role = user["role"]
    department = user.get("department", "")
    emp_id = user.get("employee_id", "")
    assigned_projects = set(user.get("assigned_projects") or [])
    role_perms = get_role_permissions(role, db_path=db_path)

    if "use_ai_assistant" not in role_perms and action in ("read", "query", "summarize", "compare"):
        return AccessDecision(False, filename, f"Role '{role}' is not permitted to query documents.")

    # 1. Role-level check against document ACL
    allowed_roles = doc_meta.get("allowed_roles") or []
    if role not in allowed_roles:
        return AccessDecision(
            False,
            filename,
            f"Role '{role}' is not authorized to access '{filename}' ({doc_meta['sensitivity']}).",
        )

    # 2. Row-scoped documents (employee_salary.xlsx, attendance_report.xlsx)
    if filename.lower() in ROW_SCOPED_DOCUMENTS and role not in ("HR", "CEO"):
        if action in ("download", "export"):
            return AccessDecision(
                False,
                filename,
                f"Role '{role}' cannot download full '{filename}' containing other employees' private records.",
            )
        violation = _targets_other_employee(query_text, emp_id)
        if violation:
            return AccessDecision(False, filename, violation)
        return AccessDecision(
            True,
            filename,
            f"Row-scoped access granted for own employee record ({emp_id}).",
            row_filter_employee_id=emp_id,
        )

    # 3. Department isolation (managers/senior employees cannot cross into restricted departments)
    allowed_depts = doc_meta.get("allowed_departments") or []
    if allowed_depts and role != "CEO":
        if role == "HR" and doc_meta.get("department") == "HR":
            pass
        elif department not in allowed_depts:
            return AccessDecision(
                False,
                filename,
                f"Department '{department}' is not authorized for '{filename}' (restricted to {', '.join(allowed_depts)}).",
            )

    # 4. Project-level assignment check
    project_code = doc_meta.get("project_code")
    if project_code and role not in ("CEO",):
        if project_code not in assigned_projects:
            return AccessDecision(
                False,
                filename,
                f"User {emp_id} is not assigned to project '{project_code}' required for '{filename}'.",
            )

    # 5. Download permission enforcement
    if action in ("download", "export"):
        if doc_meta.get("sensitivity") != "Public" and "download_authorized_docs" not in role_perms:
            return AccessDecision(
                False,
                filename,
                f"Role '{role}' does not have permission to download {doc_meta.get('sensitivity')} document '{filename}'.",
            )

    return AccessDecision(True, filename, f"Access authorized for role '{role}'.")


def check_multi_document_access(
    user: dict[str, Any] | None,
    docs: list[dict[str, Any]],
    action: str = "read",
    query_text: str = "",
    db_path: Path | str | None = None,
) -> MultiDocAccessResult:
    """Verify permissions for every document involved in a multi-document request."""
    result = MultiDocAccessResult()
    for doc in docs:
        decision = check_document_access(
            user=user,
            doc_meta=doc,
            action=action,
            query_text=query_text,
            db_path=db_path,
        )
        if decision.allowed:
            result.authorized.append((doc, decision))
        else:
            result.denied.append((doc, decision))
    return result


def list_authorized_documents_for_user(
    user: dict[str, Any],
    all_docs: list[dict[str, Any]],
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Return only the documents a user is authorized to view in their library."""
    authorized: list[dict[str, Any]] = []
    for doc in all_docs:
        decision = check_document_access(user, doc, action="read", query_text="", db_path=db_path)
        if decision.allowed:
            enriched = dict(doc)
            enriched["row_scoped"] = decision.row_filter_employee_id is not None
            authorized.append(enriched)
    return authorized

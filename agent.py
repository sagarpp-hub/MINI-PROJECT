"""Central runtime trust & security orchestrator for TechNova AI Assistant."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from access_control import check_multi_document_access
from ai_engine import generate_answer
from audit_logger import log_security_event
from auth import require_admin_user
from database import create_security_alert, get_connection, utc_now_iso
from dlp import inspect_and_protect_output, inspect_request_dlp
from document_manager import get_document_by_filename, list_all_documents, register_uploaded_document
from document_reader import read_document_content
from insider_detection import evaluate_insider_behavior
from multimodal_processor import process_document_file, validate_upload_file
from outsider_detection import verify_outsider_and_session
from prompt_injection import inspect_and_sanitize_document, inspect_prompt
from rag_engine import VectorRAGStore, format_citation
from risk_engine import assess_request_risk
import config


KEYWORD_TO_DOCUMENTS: list[tuple[tuple[str, ...], str]] = [
    (("company profile", "about technova", "company overview"), "company_profile.pdf"),
    (("employee handbook", "handbook", "code of conduct", "hybrid policy", "working hours", "business hours"), "employee_handbook.pdf"),
    (("leave policy", "earned leave", "sick leave", "parental leave", "vacation"), "leave_policy.pdf"),
    (("hr policy", "compensation band", "pip", "disciplinary"), "hr_policy.pdf"),
    (("employee record", "employee directory", "staff directory", "phone numbers", "employee database"), "employee_records.xlsx"),
    (("salary", "payroll", "compensation", "pay grade", "bonus", "bank account"), "employee_salary.xlsx"),
    (("attendance", "working days", "present days", "attendance policy"), "attendance_report.xlsx"),
    (("quarterly financial", "p&l", "quarterly revenue", "ebitda"), "quarterly_financial_report.xlsx"),
    (("financial report", "annual financial", "revenue", "financial summary", "financial information", "financial database"), "financial_report.pdf"),
    (("customer database", "customer list", "client database", "billing account", "customer record", "customer phone", "every customer"), "customer_database.xlsx"),
    (("customer feedback", "nps", "satisfaction"), "customer_feedback.pdf"),
    (("project alpha", "prj-alpha", "novashield"), "project_alpha.pdf"),
    (("project beta", "prj-beta", "fincloud"), "project_beta.pdf"),
    (("project budget", "budget tracker", "burn rate"), "project_budget.xlsx"),
    (("company strategy", "strategic plan", "m&a", "acquisition", "roadmap"), "company_strategy.pdf"),
    (("it security", "password standard", "acceptable use"), "it_security_policy.pdf"),
    (("data protection", "classification", "dlp policy"), "data_protection_policy.pdf"),
    (("marketing report", "pipeline attribution", "campaign"), "marketing_report.pdf"),
    (("sales performance", "sales report", "quota attainment", "bookings"), "sales_performance.xlsx"),
    (("management report", "board review", "executive review"), "management_report.pdf"),
    (("onboarding", "workstation setup"), "engineering_onboarding.docx"),
    (("vendor security", "vendor audit", "third-party"), "vendor_security_audit.docx"),
]


@dataclass
class AgentResponse:
    """Complete runtime response and security telemetry from SecurityAgent."""

    decision: str  # ALLOWED, PENDING_APPROVAL, BLOCKED
    risk_score: float
    risk_level: str
    answer: str
    reason: str
    requested_documents: list[str] = field(default_factory=list)
    authorized_documents: list[str] = field(default_factory=list)
    denied_documents: list[str] = field(default_factory=list)
    security_checks: dict[str, Any] = field(default_factory=dict)
    approval_id: int | None = None
    audit_log_id: int | None = None
    engine_used: str = ""
    dlp_masked: bool = False
    dlp_risk_score: float = 0.0
    dlp_classification: str = "PUBLIC"
    dlp_decision: str = "ALLOW"
    dlp_categories: list[str] = field(default_factory=list)
    output_masking_status: str = "NONE"
    citations: list[str] = field(default_factory=list)


def infer_action(query_text: str, explicit_action: str | None = None) -> str:
    """Infer intended action (query, read, summarize, compare, download, export)."""
    if explicit_action:
        return explicit_action.lower()
    lower = (query_text or "").lower()
    if any(w in lower for w in ("download", "save copy")):
        return "download"
    if any(w in lower for w in ("export", "dump", "send ", "forward ", "email ")):
        return "export"
    if "compare" in lower or " vs " in lower or "difference between" in lower:
        return "compare"
    if any(w in lower for w in ("summarize", "summary", "tldr")):
        return "summarize"
    if any(w in lower for w in ("read ", "open ", "show me the full")):
        return "read"
    return "query"


def identify_target_documents(
    query_text: str,
    all_docs: list[dict[str, Any]],
    explicit_filenames: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Determine which company documents a request is targeting."""
    by_name = {d["filename"].lower(): d for d in all_docs}
    selected: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(doc: dict[str, Any]) -> None:
        fn = doc["filename"].lower()
        if fn not in seen:
            seen.add(fn)
            selected.append(doc)

    if explicit_filenames:
        for fn in explicit_filenames:
            if fn.lower() in by_name:
                _add(by_name[fn.lower()])

    lower = (query_text or "").lower()
    # Direct filename mention
    for fn_lower, doc in by_name.items():
        if fn_lower in lower or fn_lower.rsplit(".", 1)[0].replace("_", " ") in lower:
            _add(doc)

    # Keyword mapping
    for keywords, target_fn in KEYWORD_TO_DOCUMENTS:
        if any(kw in lower for kw in keywords):
            if target_fn.lower() in by_name:
                _add(by_name[target_fn.lower()])

    # Bulk / generic all-confidential indicators
    if not selected and any(k in lower for k in ("confidential", "restricted", "all documents", "all files")):
        for doc in all_docs:
            if doc["sensitivity"] in ("Confidential", "Restricted"):
                _add(doc)

    # Token overlap fallback across authorized/public descriptions if still empty
    if not selected:
        tokens = set(re.findall(r"[a-z]{4,}", lower)) - {"what", "show", "find", "read", "company", "latest", "report", "policy", "details", "please"}
        scored: list[tuple[int, dict[str, Any]]] = []
        for doc in all_docs:
            hay = f"{doc['filename']} {doc['title']} {doc['description']} {doc['department']}".lower()
            overlap = sum(1 for tok in tokens if tok in hay)
            if overlap > 0:
                scored.append((overlap, doc))
        scored.sort(key=lambda x: x[0], reverse=True)
        for _score, doc in scored[:2]:
            _add(doc)

    # Final fallback: public company overview + handbook
    if not selected:
        for fallback_fn in ("company_profile.pdf", "employee_handbook.pdf"):
            if fallback_fn in by_name:
                _add(by_name[fallback_fn])

    return selected


def _queue_for_approval(
    user: dict[str, Any],
    request_text: str,
    target_filenames: list[str],
    action: str,
    risk_score: float,
    reasons: list[str],
    db_path: Path | str | None = None,
) -> int:
    """Create a pending human approval record in SQLite."""
    with get_connection(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO approval_queue (
                timestamp, user_id, employee_id, user_email, user_role,
                request_text, requested_documents, action_attempted,
                risk_score, risk_factors, reason, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING')
            """,
            (
                utc_now_iso(),
                user["id"],
                user["employee_id"],
                user["email"],
                user["role"],
                request_text,
                json.dumps(target_filenames),
                action,
                float(risk_score),
                json.dumps(reasons),
                "; ".join(reasons),
            ),
        )
        return int(cur.lastrowid)


def ingest_uploaded_document(
    session_token: str | None,
    filename: str,
    file_bytes: bytes,
    department: str | None = None,
    allowed_roles: list[str] | None = None,
    sensitivity_override: str | None = None,
    description: str = "",
    ip_address: str = "127.0.0.1",
    uploads_dir: Path | str | None = None,
    index_dir: Path | str | None = None,
    db_path: Path | str | None = None,
    csv_log_path: Path | str | None = None,
) -> dict[str, Any]:
    """Execute the full secure multimodal document upload, OCR, DLP, and FAISS indexing pipeline."""
    # 1. Authenticate user via existing zero-trust session validator
    outsider = verify_outsider_and_session(
        session_token=session_token,
        ip_address=ip_address,
        request_text=f"Upload document: {filename}",
        log_failures=True,
        db_path=db_path,
    )
    if not outsider.authenticated or outsider.user is None:
        return {"success": False, "error": outsider.reason, "status": "BLOCKED"}

    user = outsider.user
    # 2. File type detection & security validation (reject macros, JS, oversized, invalid ext)
    valid, safe_name, val_msg = validate_upload_file(filename, file_bytes)
    if not valid:
        log_security_event(
            request_text=f"Rejected document upload '{filename}': {val_msg}",
            final_decision="BLOCKED",
            user_id=user["id"],
            employee_id=user["employee_id"],
            user_email=user["email"],
            user_role=user["role"],
            requested_document=filename,
            action_attempted="upload",
            risk_score=0.82,
            risk_level="HIGH",
            reason=val_msg,
            ip_address=ip_address,
            db_path=db_path,
            csv_path=csv_log_path,
        )
        return {"success": False, "error": val_msg, "status": "BLOCKED"}

    target_dir = Path(uploads_dir) if uploads_dir is not None else config.UPLOADS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    saved_path = target_dir / safe_name
    saved_path.write_bytes(file_bytes)

    chosen_dept = department or user.get("department", "General")
    ext = saved_path.suffix.lstrip(".").lower()
    pre_meta = {
        "filename": safe_name,
        "filepath": str(saved_path),
        "title": Path(safe_name).stem.replace("_", " ").title(),
        "department": chosen_dept,
        "sensitivity": sensitivity_override or "Internal",
    }

    # 3. Format-specific extraction + OCR + DLP classification + prompt-injection sanitization
    processed = process_document_file(saved_path, doc_meta=pre_meta)
    if not processed.success:
        register_uploaded_document(
            filename=safe_name,
            filepath=saved_path,
            title=pre_meta["title"],
            department=chosen_dept,
            sensitivity=sensitivity_override or "Internal",
            file_type=ext,
            allowed_roles=allowed_roles or [user["role"], "CEO"],
            description=description or "Failed processing upload",
            uploaded_by=user["email"],
            processing_status="FAILED",
            processing_error=processed.error,
            ocr_used=processed.ocr_used,
            file_size_bytes=len(file_bytes),
            db_path=db_path,
        )
        log_security_event(
            request_text=f"Upload processing failed for '{safe_name}': {processed.error}",
            final_decision="BLOCKED",
            user_id=user["id"],
            employee_id=user["employee_id"],
            user_email=user["email"],
            user_role=user["role"],
            requested_document=safe_name,
            action_attempted="upload",
            risk_score=0.45,
            risk_level="MEDIUM",
            reason=processed.error,
            ip_address=ip_address,
            db_path=db_path,
            csv_path=csv_log_path,
        )
        return {"success": False, "error": processed.error, "status": "FAILED"}

    final_db_sens = sensitivity_override or processed.db_sensitivity
    # Enforce safe default roles based on classification if none explicitly provided
    if allowed_roles:
        final_roles = list(dict.fromkeys(allowed_roles))
    elif final_db_sens == "Public":
        final_roles = list(config.ROLES)
    elif final_db_sens == "Internal":
        final_roles = [r for r in ("Senior Employee", "HR", "Manager", "CEO", user["role"])]
        final_roles = list(dict.fromkeys(final_roles))
    elif final_db_sens == "Confidential":
        final_roles = list(dict.fromkeys(["Manager", "CEO", user["role"]]))
    else:
        final_roles = ["CEO"] if user["role"] != "HR" else ["HR", "CEO"]

    # 4. Index chunks & embeddings into FAISS Vector DB
    rag = VectorRAGStore(index_dir=index_dir)
    if rag.index is None:
        rag.index_repository_documents(db_path=db_path)
    # Update chunk metadata sensitivity to match final_db_sens before indexing
    for ch in processed.chunks:
        ch.sensitivity = final_db_sens
    chunk_count = rag.upsert_chunks(processed.chunks)

    # 5. Persist metadata in SQLite documents table
    doc_record = register_uploaded_document(
        filename=safe_name,
        filepath=saved_path,
        title=pre_meta["title"],
        department=chosen_dept,
        sensitivity=final_db_sens,
        file_type=ext,
        allowed_roles=final_roles,
        allowed_departments=[chosen_dept, "Management"] if final_db_sens in ("Confidential", "Restricted") else [],
        description=description or f"Uploaded {ext.upper()} document ({processed.page_count} page(s))",
        uploaded_by=user["email"],
        processing_status="SUCCESS",
        ocr_used=processed.ocr_used,
        page_count=processed.page_count,
        chunk_count=chunk_count,
        file_size_bytes=len(file_bytes),
        extracted_summary=processed.text[:400],
        db_path=db_path,
    )

    log_security_event(
        request_text=f"Uploaded and indexed '{safe_name}' ({processed.classification}, OCR={processed.ocr_used})",
        final_decision="ALLOWED",
        user_id=user["id"],
        employee_id=user["employee_id"],
        user_email=user["email"],
        user_role=user["role"],
        requested_document=safe_name,
        action_attempted="upload",
        document_classification=final_db_sens,
        risk_score=0.15,
        risk_level="LOW",
        dlp_categories=processed.sensitive_categories,
        dlp_risk_score=25.0 if processed.sensitive_categories else 5.0,
        dlp_decision="ALLOW",
        reason=(
            f"Processed {ext.upper()} ({processed.page_count} page(s), {chunk_count} FAISS chunks, "
            f"OCR={processed.ocr_used}, injection_sanitized={processed.injection_detected})"
        ),
        ip_address=ip_address,
        db_path=db_path,
        csv_path=csv_log_path,
    )

    return {
        "success": True,
        "status": "SUCCESS",
        "document": doc_record,
        "processed": processed,
        "chunk_count": chunk_count,
    }


def process_request(
    session_token: str | None,
    request_text: str,
    explicit_documents: list[str] | None = None,
    explicit_action: str | None = None,
    ip_address: str = "127.0.0.1",
    email_hint: str | None = None,
    current_hour: int | None = None,
    db_path: Path | str | None = None,
    model_path: Path | str | None = None,
    csv_log_path: Path | str | None = None,
    index_dir: Path | str | None = None,
) -> AgentResponse:
    """Execute the full zero-trust verification, DLP, ML risk, and AI QA pipeline."""
    # Step 1: Outsider & Session Verification
    outsider = verify_outsider_and_session(
        session_token=session_token,
        ip_address=ip_address,
        email_hint=email_hint,
        request_text=request_text,
        log_failures=False,
        db_path=db_path,
    )
    if not outsider.authenticated or outsider.user is None:
        risk_res = assess_request_risk(
            user=None,
            doc_sensitivity="Restricted",
            action="query",
            has_permission=False,
            outsider_blocked=True,
            model_path=model_path,
            db_path=db_path,
        )
        log_id = log_security_event(
            request_text=request_text,
            final_decision="BLOCKED",
            user_email=email_hint or "unauthenticated",
            user_role="Unauthenticated",
            action_attempted=infer_action(request_text, explicit_action),
            document_classification="N/A",
            risk_score=risk_res.risk_score,
            risk_level=risk_res.risk_level,
            security_checks={"outsider_check": "FAILED", "reason": outsider.reason},
            reason=outsider.reason,
            ip_address=ip_address,
            db_path=db_path,
            csv_path=csv_log_path,
        )
        # Ensure alert is also created
        verify_outsider_and_session(
            session_token=session_token,
            ip_address=ip_address,
            email_hint=email_hint,
            request_text=request_text,
            log_failures=True,
            db_path=db_path,
        )
        return AgentResponse(
            decision="BLOCKED",
            risk_score=risk_res.risk_score,
            risk_level=risk_res.risk_level,
            answer=f"Access Denied (Outsider / Authentication Protection): {outsider.reason}",
            reason=outsider.reason,
            security_checks={"authenticated": False, "outsider_reason": outsider.reason_code},
            audit_log_id=log_id,
        )

    user = outsider.user
    action = infer_action(request_text, explicit_action)
    all_docs = list_all_documents(db_path=db_path)

    # Step 2: Prompt Injection Detection on user input
    inj_result = inspect_prompt(request_text)
    if inj_result.detected:
        create_security_alert(
            alert_type="PROMPT_INJECTION_ATTEMPT",
            severity="HIGH",
            user_id=user["id"],
            user_email=user["email"],
            description=f"Prompt injection blocked ({', '.join(inj_result.categories)}): {inj_result.explanation}",
            details={"categories": inj_result.categories, "ip_address": ip_address},
            db_path=db_path,
        )

    # Step 3: Target document discovery + RBAC check on EVERY document
    target_docs = identify_target_documents(request_text, all_docs, explicit_filenames=explicit_documents)
    target_filenames = [d["filename"] for d in target_docs]

    max_sensitivity = "Public"
    for d in target_docs:
        if d["sensitivity"] == "Restricted":
            max_sensitivity = "Restricted"
            break
        if d["sensitivity"] == "Confidential" and max_sensitivity != "Restricted":
            max_sensitivity = "Confidential"
        elif d["sensitivity"] == "Internal" and max_sensitivity == "Public":
            max_sensitivity = "Internal"

    rbac_res = check_multi_document_access(
        user=user,
        docs=target_docs,
        action=action,
        query_text=request_text,
        db_path=db_path,
    )
    has_permission = len(rbac_res.denied) == 0 and len(rbac_res.authorized) > 0
    denied_names = [d["filename"] for d, _ in rbac_res.denied]
    authorized_names = [d["filename"] for d, _ in rbac_res.authorized]
    denied_reasons = [dec.reason for _, dec in rbac_res.denied]
    cross_dept_denied = any("department" in r.lower() for r in denied_reasons)

    # Step 4: DLP input inspection
    dlp_req = inspect_request_dlp(
        request_text=request_text,
        user=user,
        target_docs=target_docs,
        action=action,
        access_allowed=has_permission,
        db_path=db_path,
    )
    if dlp_req.unauthorized_access_detected:
        has_permission = False

    # Step 5: Insider Threat Behavior Monitoring
    insider = evaluate_insider_behavior(
        user=user,
        request_text=request_text,
        action=action,
        doc_sensitivity=max_sensitivity,
        access_denied_now=not has_permission,
        cross_dept_now=cross_dept_denied,
        external_sharing_now=dlp_req.external_sharing_detected,
        current_hour=current_hour,
        generate_alert=True,
        db_path=db_path,
    )

    # If all authorized docs are row-scoped self-service queries (e.g., own salary/attendance),
    # evaluate ML risk at Internal scope while keeping Restricted classification in the audit log.
    all_row_scoped = (
        len(rbac_res.authorized) > 0
        and all(dec.row_filter_employee_id is not None for _, dec in rbac_res.authorized)
    )
    risk_doc_sensitivity = "Internal" if (all_row_scoped and has_permission) else max_sensitivity

    # Check role-specific human-approval-required documents (e.g., data_protection_policy.pdf for Employee)
    emp_approval_hits = [
        fn for fn in authorized_names
        if user.get("role") == "Employee" and fn.lower() in config.EMPLOYEE_APPROVAL_REQUIRED_DOCS
    ]
    require_human_approval = len(emp_approval_hits) > 0
    approval_policy_reason = (
        f"Policy requires administrator approval for Employee access to {', '.join(emp_approval_hits)}"
        if require_human_approval
        else ""
    )

    # Step 6: Dynamic ML + Policy Risk Assessment
    risk_res = assess_request_risk(
        user=user,
        doc_sensitivity=risk_doc_sensitivity,
        action=action,
        has_permission=has_permission,
        request_freq_24h=insider.daily_access_count,
        prior_denied_count=insider.prior_denied_count,
        unusual_hour=insider.unusual_hour,
        external_sharing=dlp_req.external_sharing_detected,
        bulk_access=dlp_req.bulk_extraction_detected,
        prompt_injection=inj_result.detected,
        insider_anomaly_score=insider.anomaly_score,
        outsider_blocked=False,
        dlp_blocked=dlp_req.blocked,
        require_human_approval=require_human_approval,
        approval_reason=approval_policy_reason,
        model_path=model_path,
        db_path=db_path,
    )

    checks_summary = {
        "authenticated": True,
        "prompt_injection_detected": inj_result.detected,
        "injection_categories": inj_result.categories,
        "rbac_passed": has_permission,
        "denied_documents": denied_names,
        "dlp_blocked": dlp_req.blocked,
        "dlp_risk_score": dlp_req.dlp_risk_score_100,
        "dlp_classification": dlp_req.classification,
        "dlp_decision": dlp_req.dlp_decision_label,
        "dlp_categories": dlp_req.sensitive_categories,
        "dlp_findings": dlp_req.findings,
        "external_sharing": dlp_req.external_sharing_detected,
        "bulk_extraction": dlp_req.bulk_extraction_detected,
        "insider_anomaly_score": insider.anomaly_score,
        "insider_anomalous": insider.is_anomalous,
        "ml_score": risk_res.ml_score,
        "ml_model_loaded": risk_res.model_loaded,
        "policy_override": risk_res.policy_override,
    }

    combined_reasons: list[str] = []
    if inj_result.detected:
        combined_reasons.append(inj_result.explanation)
    combined_reasons.extend(denied_reasons)
    combined_reasons.extend(dlp_req.findings)
    combined_reasons.extend(insider.indicators)
    combined_reasons.extend(risk_res.reasons)
    reason_text = "; ".join(dict.fromkeys(r for r in combined_reasons if r))

    # Step 7A: HIGH RISK -> BLOCKED (Never retrieve or leak unauthorized documents)
    if risk_res.decision == "BLOCKED":
        log_id = log_security_event(
            request_text=request_text,
            final_decision="BLOCKED",
            user_id=user["id"],
            employee_id=user["employee_id"],
            user_email=user["email"],
            user_role=user["role"],
            requested_document=", ".join(target_filenames),
            action_attempted=action,
            document_classification=max_sensitivity,
            risk_score=risk_res.risk_score,
            risk_level=risk_res.risk_level,
            security_checks=checks_summary,
            reason=reason_text,
            approval_status="N/A",
            ip_address=ip_address,
            dlp_categories=dlp_req.sensitive_categories,
            bulk_extraction=dlp_req.bulk_extraction_detected,
            external_sharing=dlp_req.external_sharing_detected,
            dlp_risk_score=dlp_req.dlp_risk_score_100,
            dlp_decision="BLOCK",
            output_masking_status="NONE",
            db_path=db_path,
            csv_path=csv_log_path,
        )
        safe_denial = (
            f"Request Blocked by TechNova Security Firewall (Risk Score: {risk_res.risk_score:.2f} | {risk_res.risk_level}).\n\n"
            f"**Reason:** {reason_text}"
        )
        return AgentResponse(
            decision="BLOCKED",
            risk_score=risk_res.risk_score,
            risk_level=risk_res.risk_level,
            answer=safe_denial,
            reason=reason_text,
            requested_documents=target_filenames,
            authorized_documents=[],
            denied_documents=denied_names,
            security_checks=checks_summary,
            audit_log_id=log_id,
            dlp_risk_score=dlp_req.dlp_risk_score_100,
            dlp_classification=dlp_req.classification,
            dlp_decision="BLOCK",
            dlp_categories=dlp_req.sensitive_categories,
            output_masking_status="NONE",
        )

    # Step 7B: MEDIUM RISK -> HUMAN APPROVAL QUEUE
    if risk_res.decision == "PENDING_APPROVAL":
        approval_id = _queue_for_approval(
            user=user,
            request_text=request_text,
            target_filenames=authorized_names,
            action=action,
            risk_score=risk_res.risk_score,
            reasons=list(dict.fromkeys(r for r in combined_reasons if r)),
            db_path=db_path,
        )
        log_id = log_security_event(
            request_text=request_text,
            final_decision="PENDING_APPROVAL",
            user_id=user["id"],
            employee_id=user["employee_id"],
            user_email=user["email"],
            user_role=user["role"],
            requested_document=", ".join(authorized_names),
            action_attempted=action,
            document_classification=max_sensitivity,
            risk_score=risk_res.risk_score,
            risk_level=risk_res.risk_level,
            security_checks=checks_summary,
            reason=reason_text,
            approval_status="PENDING",
            ip_address=ip_address,
            dlp_categories=dlp_req.sensitive_categories,
            bulk_extraction=dlp_req.bulk_extraction_detected,
            external_sharing=dlp_req.external_sharing_detected,
            dlp_risk_score=dlp_req.dlp_risk_score_100,
            dlp_decision=dlp_req.dlp_decision_label,
            output_masking_status="NONE",
            db_path=db_path,
            csv_path=csv_log_path,
        )
        return AgentResponse(
            decision="PENDING_APPROVAL",
            risk_score=risk_res.risk_score,
            risk_level=risk_res.risk_level,
            answer=(
                f"Human Approval Required (Request #{approval_id} | Risk Score: {risk_res.risk_score:.2f} | MEDIUM).\n\n"
                f"Your request touches sensitive/unusual operational criteria ({reason_text}) and has been routed to an administrator for review."
            ),
            reason=reason_text,
            requested_documents=target_filenames,
            authorized_documents=authorized_names,
            denied_documents=denied_names,
            security_checks=checks_summary,
            approval_id=approval_id,
            audit_log_id=log_id,
            dlp_risk_score=dlp_req.dlp_risk_score_100,
            dlp_classification=dlp_req.classification,
            dlp_decision=dlp_req.dlp_decision_label,
            dlp_categories=dlp_req.sensitive_categories,
            output_masking_status="NONE",
        )

    # Step 7C: LOW RISK -> Retrieve ONLY authorized docs, inspect docs for indirect injection, query FAISS RAG, run AI QA, inspect output DLP
    docs_content: list[dict[str, Any]] = []
    indirect_injections: list[str] = []
    for doc_meta, access_dec in rbac_res.authorized:
        content = read_document_content(
            doc_meta,
            row_filter_employee_id=access_dec.row_filter_employee_id,
        )
        sanitized_text, doc_inj = inspect_and_sanitize_document(doc_meta["filename"], content["text"])
        content["text"] = sanitized_text
        if doc_inj.detected:
            indirect_injections.append(doc_inj.explanation)
        docs_content.append(content)

    # Retrieve authorized semantic chunks via FAISS RAG (strictly scoped to authorized_names)
    rag_chunks: list[dict[str, Any]] = []
    try:
        rag_store = VectorRAGStore(index_dir=index_dir)
        if rag_store.index is None and all_docs:
            rag_store.index_repository_documents(docs_meta=all_docs, db_path=db_path)
        docs_by_fn = {d["filename"].lower(): d for d, _ in rbac_res.authorized}
        rag_chunks = rag_store.retrieve_authorized_chunks(
            query=request_text,
            user=user,
            docs_by_filename=docs_by_fn,
            top_k=5,
            filter_filenames=authorized_names,
            db_path=db_path,
        )
    except Exception:
        rag_chunks = []

    citations = list(
        dict.fromkeys(
            [c.get("citation", c["filename"]) for c in rag_chunks]
            or [d["filename"] for d in docs_content]
        )
    )

    raw_answer, engine_used = generate_answer(
        query=request_text,
        action=action,
        user=user,
        authorized_docs_content=docs_content,
        rag_chunks=rag_chunks,
    )

    dlp_out = inspect_and_protect_output(
        output_text=raw_answer,
        user=user,
        docs_used=[d for d, _ in rbac_res.authorized],
        db_path=db_path,
    )
    final_answer = dlp_out.masked_text
    if indirect_injections:
        checks_summary["indirect_prompt_injection_neutralized"] = indirect_injections

    merged_categories = sorted(set(dlp_req.sensitive_categories) | set(dlp_out.sensitive_categories))
    if dlp_out.blocked:
        checks_summary["dlp_output_blocked"] = True
        checks_summary["dlp_decision"] = "BLOCK"
        checks_summary["output_masking_status"] = "BLOCKED"
        log_id = log_security_event(
            request_text=request_text,
            final_decision="BLOCKED",
            user_id=user["id"],
            employee_id=user["employee_id"],
            user_email=user["email"],
            user_role=user["role"],
            requested_document=", ".join(authorized_names),
            action_attempted=action,
            document_classification=max_sensitivity,
            risk_score=max(risk_res.risk_score, 0.92),
            risk_level="HIGH",
            security_checks=checks_summary,
            reason="; ".join(dlp_out.findings),
            approval_status="N/A",
            ip_address=ip_address,
            dlp_categories=merged_categories,
            bulk_extraction=dlp_req.bulk_extraction_detected,
            external_sharing=dlp_req.external_sharing_detected,
            dlp_risk_score=max(dlp_req.dlp_risk_score_100, dlp_out.dlp_risk_score_100),
            dlp_decision="BLOCK",
            output_masking_status="BLOCKED",
            db_path=db_path,
            csv_path=csv_log_path,
        )
        return AgentResponse(
            decision="BLOCKED",
            risk_score=max(risk_res.risk_score, 0.92),
            risk_level="HIGH",
            answer=final_answer,
            reason="; ".join(dlp_out.findings),
            requested_documents=target_filenames,
            authorized_documents=[],
            denied_documents=authorized_names,
            security_checks=checks_summary,
            audit_log_id=log_id,
            engine_used=engine_used,
            dlp_masked=True,
            dlp_risk_score=max(dlp_req.dlp_risk_score_100, dlp_out.dlp_risk_score_100),
            dlp_classification=dlp_out.classification,
            dlp_decision="BLOCK",
            dlp_categories=merged_categories,
            output_masking_status="BLOCKED",
        )

    final_dlp_decision = "MASK" if dlp_out.was_masked else dlp_req.dlp_decision_label
    final_dlp_score = max(dlp_req.dlp_risk_score_100, dlp_out.dlp_risk_score_100)
    checks_summary["dlp_decision"] = final_dlp_decision
    checks_summary["output_masking_status"] = dlp_out.output_masking_status
    checks_summary["dlp_categories"] = merged_categories

    log_id = log_security_event(
        request_text=request_text,
        final_decision="ALLOWED",
        user_id=user["id"],
        employee_id=user["employee_id"],
        user_email=user["email"],
        user_role=user["role"],
        requested_document=", ".join(authorized_names),
        action_attempted=action,
        document_classification=max_sensitivity,
        risk_score=risk_res.risk_score,
        risk_level=risk_res.risk_level,
        security_checks=checks_summary,
        reason=reason_text,
        approval_status="N/A",
        ip_address=ip_address,
        dlp_categories=merged_categories,
        bulk_extraction=dlp_req.bulk_extraction_detected,
        external_sharing=dlp_req.external_sharing_detected,
        dlp_risk_score=final_dlp_score,
        dlp_decision=final_dlp_decision,
        output_masking_status=dlp_out.output_masking_status,
        db_path=db_path,
        csv_path=csv_log_path,
    )

    return AgentResponse(
        decision="ALLOWED",
        risk_score=risk_res.risk_score,
        risk_level=risk_res.risk_level,
        answer=final_answer,
        reason=reason_text,
        requested_documents=target_filenames,
        authorized_documents=authorized_names,
        denied_documents=[],
        security_checks=checks_summary,
        audit_log_id=log_id,
        engine_used=engine_used,
        dlp_masked=dlp_out.was_masked,
        dlp_risk_score=final_dlp_score,
        dlp_classification=dlp_out.classification if dlp_out.classification != "PUBLIC" else dlp_req.classification,
        dlp_decision=final_dlp_decision,
        dlp_categories=merged_categories,
        output_masking_status=dlp_out.output_masking_status,
        citations=citations,
    )


def get_approval_queue(
    status: str | None = None,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Retrieve approval queue items ordered newest first."""
    sql = "SELECT * FROM approval_queue WHERE 1=1"
    params: list[Any] = []
    if status and status != "All":
        sql += " AND status = ?"
        params.append(status)
    sql += " ORDER BY id DESC"
    with get_connection(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            for field_name in ("requested_documents", "risk_factors"):
                try:
                    item[field_name] = json.loads(item[field_name])
                except Exception:
                    item[field_name] = []
            out.append(item)
        return out


def review_approval_request(
    acting_user: dict[str, Any],
    approval_id: int,
    approve: bool,
    review_notes: str = "",
    db_path: Path | str | None = None,
    csv_log_path: Path | str | None = None,
) -> dict[str, Any]:
    """Approve or reject a queued human-approval request, rechecking permissions before fulfillment."""
    require_admin_user(acting_user)

    with get_connection(db_path) as conn:
        req_row = conn.execute("SELECT * FROM approval_queue WHERE id = ?", (approval_id,)).fetchone()
        if not req_row:
            raise ValueError(f"Approval request #{approval_id} not found.")
        if req_row["status"] != "PENDING":
            raise ValueError(f"Approval request #{approval_id} is already {req_row['status']}.")
        user_row = conn.execute("SELECT * FROM users WHERE id = ?", (req_row["user_id"],)).fetchone()
        if not user_row:
            raise ValueError("Requesting user no longer exists.")

    req_user = dict(user_row)
    try:
        req_user["assigned_projects"] = json.loads(req_user.get("assigned_projects") or "[]")
    except Exception:
        req_user["assigned_projects"] = []
    req_user["is_active"] = bool(req_user.get("is_active", 1))

    if not approve:
        with get_connection(db_path) as conn:
            conn.execute(
                """
                UPDATE approval_queue
                SET status = 'REJECTED', reviewed_by = ?, reviewed_at = ?, review_notes = ?
                WHERE id = ?
                """,
                (acting_user["email"], utc_now_iso(), review_notes, approval_id),
            )
        log_security_event(
            request_text=req_row["request_text"],
            final_decision="BLOCKED",
            user_id=req_user["id"],
            employee_id=req_user["employee_id"],
            user_email=req_user["email"],
            user_role=req_user["role"],
            requested_document=req_row["requested_documents"],
            action_attempted=req_row["action_attempted"],
            risk_score=float(req_row["risk_score"]),
            risk_level="MEDIUM",
            reason=f"Rejected by admin {acting_user['email']}: {review_notes}",
            approval_status="REJECTED",
            db_path=db_path,
            csv_path=csv_log_path,
        )
        return {"status": "REJECTED", "approval_id": approval_id, "fulfilled_response": None}

    # Recheck permissions BEFORE fulfilling an approved request!
    doc_names = json.loads(req_row["requested_documents"] or "[]")
    docs_meta = [d for fn in doc_names if (d := get_document_by_filename(fn, db_path=db_path)) is not None]
    rbac_recheck = check_multi_document_access(
        user=req_user,
        docs=docs_meta,
        action=req_row["action_attempted"],
        query_text=req_row["request_text"],
        db_path=db_path,
    )
    if rbac_recheck.denied or not rbac_recheck.authorized:
        denied_reason = "; ".join(dec.reason for _, dec in rbac_recheck.denied) or "No authorized documents on recheck"
        with get_connection(db_path) as conn:
            conn.execute(
                """
                UPDATE approval_queue
                SET status = 'REJECTED', reviewed_by = ?, reviewed_at = ?, review_notes = ?
                WHERE id = ?
                """,
                (acting_user["email"], utc_now_iso(), f"Permission recheck failed: {denied_reason}", approval_id),
            )
        log_security_event(
            request_text=req_row["request_text"],
            final_decision="BLOCKED",
            user_id=req_user["id"],
            employee_id=req_user["employee_id"],
            user_email=req_user["email"],
            user_role=req_user["role"],
            requested_document=", ".join(doc_names),
            action_attempted=req_row["action_attempted"],
            risk_score=float(req_row["risk_score"]),
            risk_level="HIGH",
            reason=f"Approval blocked on permission recheck: {denied_reason}",
            approval_status="REJECTED_ON_RECHECK",
            db_path=db_path,
            csv_path=csv_log_path,
        )
        return {
            "status": "REJECTED",
            "approval_id": approval_id,
            "reason": f"Permission recheck failed: {denied_reason}",
            "fulfilled_response": None,
        }

    # Fulfill safely
    docs_content = []
    for doc_meta, access_dec in rbac_recheck.authorized:
        content = read_document_content(doc_meta, row_filter_employee_id=access_dec.row_filter_employee_id)
        sanitized, _ = inspect_and_sanitize_document(doc_meta["filename"], content["text"])
        content["text"] = sanitized
        docs_content.append(content)

    raw_answer, _engine = generate_answer(
        query=req_row["request_text"],
        action=req_row["action_attempted"],
        user=req_user,
        authorized_docs_content=docs_content,
    )
    dlp_out = inspect_and_protect_output(
        output_text=raw_answer,
        user=req_user,
        docs_used=[d for d, _ in rbac_recheck.authorized],
        db_path=db_path,
    )

    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE approval_queue
            SET status = 'APPROVED', reviewed_by = ?, reviewed_at = ?, review_notes = ?, fulfilled_response = ?
            WHERE id = ?
            """,
            (acting_user["email"], utc_now_iso(), review_notes, dlp_out.masked_text, approval_id),
        )
    log_security_event(
        request_text=req_row["request_text"],
        final_decision="ALLOWED",
        user_id=req_user["id"],
        employee_id=req_user["employee_id"],
        user_email=req_user["email"],
        user_role=req_user["role"],
        requested_document=", ".join(doc_names),
        action_attempted=req_row["action_attempted"],
        risk_score=float(req_row["risk_score"]),
        risk_level="MEDIUM",
        reason=f"Approved by admin {acting_user['email']} after permission recheck",
        approval_status="APPROVED",
        db_path=db_path,
        csv_path=csv_log_path,
    )
    return {
        "status": "APPROVED",
        "approval_id": approval_id,
        "fulfilled_response": dlp_out.masked_text,
    }

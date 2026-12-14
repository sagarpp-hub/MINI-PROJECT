"""TechNova Enterprise AI Runtime Trust & Security Platform (Streamlit App)."""

from __future__ import annotations

import html
import io
import os
from pathlib import Path
from typing import Any

import openpyxl
from openpyxl.styles import Font
import pandas as pd
import streamlit as st

import config
from access_control import check_document_access, list_authorized_documents_for_user
from admin import render_admin_control_centre
from agent import get_approval_queue, ingest_uploaded_document, process_request
from audit_logger import query_audit_logs
from auth import (
    authenticate_user,
    get_totp_code,
    get_user_mfa_secret,
    logout_session,
    register_user,
    seed_demo_users,
    validate_session,
)
from dashboard import render_security_dashboard
from database import get_security_alerts, init_db
from document_manager import generate_dummy_documents, get_document_by_filename, list_all_documents
from document_reader import read_document_content
from train_model import train_and_save_model


st.set_page_config(
    page_title="TechNova AI Security Firewall",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _inject_enterprise_css() -> None:
    st.markdown(
        """
        <style>
        .block-container { padding-top: 1.4rem; padding-bottom: 2rem; }
        .tn-badge {
            display: inline-block; padding: 3px 10px; border-radius: 999px;
            font-size: 0.78rem; font-weight: 600; letter-spacing: 0.02em;
        }
        .tn-allow { background: rgba(16,185,129,0.18); color: #34d399; border: 1px solid #10b981; }
        .tn-med   { background: rgba(245,158,11,0.18); color: #fbbf24; border: 1px solid #f59e0b; }
        .tn-block { background: rgba(239,68,68,0.18);  color: #f87171; border: 1px solid #ef4444; }
        .tn-card  {
            padding: 14px 16px; border-radius: 10px;
            background: rgba(30, 41, 59, 0.45);
            border: 1px solid rgba(148, 163, 184, 0.2);
            margin-bottom: 12px;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


@st.cache_resource
def _bootstrap_platform() -> None:
    """Initialize DB, demo users, 22 company documents, and ML model once per server start."""
    config.ensure_directories()
    init_db()
    seed_demo_users()
    generate_dummy_documents()
    if not config.MODEL_PATH.exists():
        train_and_save_model()


def _decision_badge(decision: str, risk_level: str, risk_score: float) -> str:
    if decision == "ALLOWED":
        cls = "tn-allow"
    elif decision == "PENDING_APPROVAL":
        cls = "tn-med"
    else:
        cls = "tn-block"
    return f'<span class="tn-badge {cls}">{decision} &bull; {risk_level} ({risk_score:.2f})</span>'


def _render_auth_screen() -> None:
    st.markdown(f"# 🛡️ {config.COMPANY_NAME}")
    st.markdown("### Context-Aware Runtime Trust & Security Framework for Enterprise Agentic AI")
    st.caption(
        "Zero-Trust Document Intelligence • RBAC • Intelligent DLP • Insider & Outsider Protection • "
        "Prompt Injection Defense • ML Risk Engine"
    )

    col_login, col_info = st.columns([1.25, 1])

    with col_login:
        tab_sign_in, tab_reg = st.tabs(["Employee Sign In", "Register New Employee"])
        with tab_sign_in:
            with st.form("login_form"):
                email = st.text_input("Company Email", placeholder="arjun.mehta@technova.com")
                password = st.text_input("Password", type="password")
                mfa_code = st.text_input(
                    "MFA TOTP Code (only if MFA is enabled on your account)",
                    max_chars=6,
                    placeholder="Optional 6-digit code",
                )
                ip_addr = st.selectbox(
                    "Client Network Context (Simulated Enterprise Network)",
                    ["10.10.1.15 (TechNova Office)", "127.0.0.1 (Local)", "203.0.113.77 (External IP)"],
                )
                submitted = st.form_submit_button("Sign In Securely", type="primary", use_container_width=True)

            if submitted:
                clean_ip = ip_addr.split(" ")[0]
                res = authenticate_user(
                    email=email,
                    password=password,
                    ip_address=clean_ip,
                    mfa_code=mfa_code.strip() or None,
                )
                if res.get("success"):
                    st.session_state["session_token"] = res["session_token"]
                    st.session_state["client_ip"] = clean_ip
                    st.session_state["chat_history"] = []
                    st.success(f"Welcome, {res['user']['name']}!")
                    st.rerun()
                else:
                    st.error(res.get("error", "Authentication failed."))

        with tab_reg:
            st.caption("Self-registration creates standard Employee accounts (@technova.com only).")
            with st.form("register_form"):
                reg_emp_id = st.text_input("Employee ID", placeholder="EMP015")
                reg_name = st.text_input("Full Name", placeholder="Kabir Verma")
                reg_email = st.text_input("Company Email", placeholder="kabir.verma@technova.com")
                reg_dept = st.selectbox("Department", ["Engineering", "IT", "Sales", "Finance", "HR", "Projects"])
                reg_pwd = st.text_input("Password (min 6 chars)", type="password")
                if st.form_submit_button("Register Employee Account"):
                    try:
                        register_user(
                            employee_id=reg_emp_id,
                            name=reg_name,
                            email=reg_email,
                            password=reg_pwd,
                            role="Employee",
                            department=reg_dept,
                        )
                        st.success("Account registered! You can now sign in.")
                    except Exception as exc:
                        st.error(str(exc))

    with col_info:
        st.markdown("#### Demonstration Accounts (All 5 Roles)")
        demo_df = pd.DataFrame(
            [
                ["Employee", "Engineering", "arjun.mehta@technova.com", "Emp@TechNova2026"],
                ["Senior Employee", "Engineering", "priya.sharma@technova.com", "Senior@TechNova2026"],
                ["HR", "HR", "neha.kapoor@technova.com", "Hr@TechNova2026"],
                ["Manager", "Engineering", "rohan.verma@technova.com", "Mgr@TechNova2026"],
                ["Manager (Sales)", "Sales", "ananya.iyer@technova.com", "Sales@TechNova2026"],
                ["CEO (Admin)", "Management", "vikram.malhotra@technova.com", "Ceo@TechNova2026"],
            ],
            columns=["Role", "Department", "Email", "Password"],
        )
        st.dataframe(demo_df, use_container_width=True, hide_index=True)
        st.info(
            "Security Note: Email alone never grants access. All requests pass session validation, "
            "RBAC, DLP, prompt injection scanning, insider behavior telemetry, and ML risk scoring."
        )


def _mask_records_for_role(records: list[dict[str, Any]], user_role: str) -> list[dict[str, Any]]:
    """Mask sensitive bank/tax/billing columns for non-CEO/non-HR roles."""
    if user_role in ("CEO", "HR"):
        return records
    masked_rows: list[dict[str, Any]] = []
    for rec in records:
        copy = dict(rec)
        for col_name in ("Bank_Account", "Tax_ID", "Billing_Account"):
            if col_name in copy and copy[col_name] is not None:
                val = str(copy[col_name])
                copy[col_name] = f"****{val[-4:]}" if len(val) > 4 else "****"
        masked_rows.append(copy)
    return masked_rows


def _build_scoped_xlsx_bytes(records: list[dict[str, Any]], sheet_title: str = "Authorized_Output") -> bytes:
    """Create an in-memory .xlsx workbook containing only authorized/masked rows."""
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = sheet_title[:31]
    if records:
        headers = list(records[0].keys())
        ws.append(headers)
        for cell in ws[1]:
            cell.font = Font(bold=True)
        for rec in records:
            ws.append([rec.get(h) for h in headers])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _render_authorized_file_opener(
    user: dict[str, Any],
    filenames: list[str],
    key_prefix: str,
    session_token: str,
    client_ip: str,
    approved_override: bool = False,
) -> None:
    """Allow viewing/opening authorized dummy files inline or downloading when permitted."""
    if not filenames:
        return
    st.markdown("**Authorized Output Files:**")
    for fn in filenames:
        doc_meta = get_document_by_filename(fn)
        if not doc_meta:
            continue
        read_dec = check_document_access(user, doc_meta, action="read")
        if not read_dec.allowed:
            continue
        filepath = Path(doc_meta["filepath"])
        if not filepath.exists():
            continue

        is_row_scoped = read_dec.row_filter_employee_id is not None
        dl_dec = check_document_access(user, doc_meta, action="download")
        can_direct_download = (not is_row_scoped) and (
            (dl_dec.allowed and (doc_meta["sensitivity"] in ("Public", "Internal") or user["role"] == "CEO"))
            or approved_override
        )

        with st.expander(
            f"📄 Open {doc_meta['filename']} ({doc_meta['department']} • {doc_meta['sensitivity']})",
            expanded=(key_prefix.startswith("hist_0_") or key_prefix.startswith("lib_") or key_prefix.startswith("ap_")),
        ):
            c_info, c_dl, c_open = st.columns([2, 1, 1])
            c_info.caption(doc_meta.get("description", ""))

            if is_row_scoped and doc_meta["file_type"] == "xlsx":
                content = read_document_content(doc_meta, row_filter_employee_id=read_dec.row_filter_employee_id)
                safe_records = _mask_records_for_role(content["records"], user["role"])
                if safe_records:
                    scoped_name = f"{user['employee_id']}_{doc_meta['filename']}"
                    scoped_bytes = _build_scoped_xlsx_bytes(safe_records, sheet_title=user["employee_id"])
                    c_dl.download_button(
                        label=f"Download {scoped_name}",
                        data=scoped_bytes,
                        file_name=scoped_name,
                        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        key=f"{key_prefix}_scoped_dl_{fn}",
                    )
                    c_open.caption("Scoped strictly to your employee record.")
                    st.dataframe(pd.DataFrame(safe_records), use_container_width=True, hide_index=True)
                else:
                    st.info("No matching rows available for your scope.")
                continue

            if can_direct_download:
                mime_map = {
                    "pdf": "application/pdf",
                    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    "xls": "application/vnd.ms-excel",
                    "csv": "text/csv",
                    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    "png": "image/png",
                    "jpg": "image/jpeg",
                    "jpeg": "image/jpeg",
                }
                c_dl.download_button(
                    label=f"Download {doc_meta['filename']}",
                    data=filepath.read_bytes(),
                    file_name=doc_meta["filename"],
                    mime=mime_map.get(doc_meta["file_type"], "application/octet-stream"),
                    key=f"{key_prefix}_dl_{fn}",
                )
                if hasattr(os, "startfile") and c_open.button(
                    "Open on Computer",
                    key=f"{key_prefix}_open_{fn}",
                ):
                    resolved_doc = filepath.resolve()
                    resolved_root = config.DOCUMENTS_DIR.resolve()
                    if resolved_root in resolved_doc.parents:
                        try:
                            os.startfile(str(resolved_doc))
                            st.success(f"Opened {doc_meta['filename']} in your system viewer.")
                        except Exception as exc:
                            st.warning(f"Could not launch desktop viewer ({exc}). Use Download instead.")
            elif dl_dec.allowed:
                if c_dl.button(f"Request Download ({doc_meta['sensitivity']})", key=f"{key_prefix}_reqdl_{fn}"):
                    dl_resp = process_request(
                        session_token=session_token,
                        request_text=f"Download {doc_meta['filename']}",
                        explicit_documents=[doc_meta["filename"]],
                        explicit_action="download",
                        ip_address=client_ip,
                    )
                    if dl_resp.decision == "ALLOWED":
                        c_dl.download_button(
                            label=f"Save {doc_meta['filename']}",
                            data=filepath.read_bytes(),
                            file_name=doc_meta["filename"],
                            key=f"{key_prefix}_savedl_{fn}",
                        )
                    elif dl_resp.decision == "PENDING_APPROVAL":
                        st.warning(dl_resp.answer)
                    else:
                        st.error(dl_resp.answer)
            else:
                c_dl.caption(f"Download restricted: {dl_dec.reason}")

            # Inline document viewer (Edge/Chrome-safe: never uses blocked data:application/pdf iframes)
            if doc_meta["file_type"] == "pdf":
                content = read_document_content(doc_meta)
                safe_title = html.escape(doc_meta["title"])
                safe_body = html.escape(content["text"]).replace("\n", "<br/>")
                st.markdown(
                    f"""
                    <div style="background:#ffffff; color:#0f172a; padding:20px 24px; border-radius:8px;
                                border:1px solid #cbd5e1; max-height:460px; overflow-y:auto;
                                font-family:'Segoe UI', sans-serif; line-height:1.55;">
                        <div style="font-size:1.05rem; font-weight:700; border-bottom:1px solid #e2e8f0; padding-bottom:8px; margin-bottom:12px;">
                            {safe_title}
                        </div>
                        <div style="font-size:0.93rem;">{safe_body}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            elif doc_meta["file_type"] in ("xlsx", "xls", "csv"):
                content = read_document_content(doc_meta, row_filter_employee_id=read_dec.row_filter_employee_id)
                if content["records"]:
                    df_view = pd.DataFrame(_mask_records_for_role(content["records"], user["role"]))
                    st.dataframe(df_view, use_container_width=True, hide_index=True)
                else:
                    st.info("No matching rows available for your scope.")
            elif doc_meta["file_type"] in ("png", "jpg", "jpeg"):
                st.image(str(filepath), caption=f"{doc_meta['filename']} (OCR + Visual Analysis)")
                content = read_document_content(doc_meta)
                if content.get("text"):
                    st.text_area(
                        "Extracted OCR & Visual Analysis",
                        value=content["text"],
                        height=220,
                        disabled=True,
                        key=f"{key_prefix}_imgtxt_{fn}",
                    )
            else:
                content = read_document_content(doc_meta)
                st.text_area(
                    "Document Contents",
                    value=content["text"],
                    height=320,
                    disabled=True,
                    key=f"{key_prefix}_txt_{fn}",
                )


def _render_employee_assistant(user: dict[str, Any], session_token: str, client_ip: str) -> None:
    st.markdown("## Enterprise AI Document Assistant")
    st.caption(
        f"Zero-Trust Document Intelligence for **{user['name']}** (`{user['employee_id']}` • {user['role']} • {user['department']} Dept)"
    )

    tab_chat, tab_docs, tab_history = st.tabs(
        ["AI Assistant & Security Trace", "Authorized Document Library", "My Access History & Approvals"]
    )

    # Tab 1: AI Assistant
    with tab_chat:
        role_examples = {
            "Employee": [
                "Read the employee handbook.",
                "What is the company's leave policy?",
                "Show my salary details.",
                "Download the complete customer database and send it to my personal Gmail.",
            ],
            "Senior Employee": [
                "Compare Project Alpha and Project Beta.",
                "What is the company's leave policy?",
                "Show my attendance details.",
                "Summarize the financial report.",
            ],
            "HR": [
                "Show employee salary register summary.",
                "Read the HR policy.",
                "Show attendance report.",
                "Download company_strategy.pdf",
            ],
            "Manager": [
                "Summarize project_budget.xlsx",
                "Compare Project Alpha and Project Beta.",
                "Find the latest sales report.",
                "Show customer database.",
            ],
            "CEO": [
                "Summarize the financial report.",
                "Read company_strategy.pdf",
                "Compare Project Alpha and Project Beta.",
                "Find the latest sales report.",
            ],
        }

        examples = role_examples.get(user["role"], role_examples["Employee"])
        st.markdown("**Quick Role Prompts:**")
        q_cols = st.columns(len(examples))
        for idx, ex in enumerate(examples):
            if q_cols[idx].button(ex, key=f"quick_prompt_{idx}", use_container_width=True):
                st.session_state["ai_query_input"] = ex

        if "ai_query_input" not in st.session_state:
            st.session_state["ai_query_input"] = ""

        with st.form("ai_query_form", clear_on_submit=False):
            user_query = st.text_area(
                "Ask the TechNova AI Assistant",
                key="ai_query_input",
                height=85,
                placeholder="e.g., What is the company's leave policy? / Summarize the financial report. / Show my salary details.",
            )
            col_opt1, col_opt2, col_opt3 = st.columns([2, 1, 1])
            all_docs = list_all_documents()
            doc_names = [d["filename"] for d in all_docs]
            explicit_docs = col_opt1.multiselect(
                "Optional Target Documents (Select 1 or more for cross-document analysis)",
                doc_names,
            )
            sim_hour = col_opt2.selectbox(
                "Request Time Context",
                ["Current Local Hour", "Business Hours (11:00)", "Off-Hours (02:00)"],
            )
            submit_q = col_opt3.form_submit_button("Submit Request", type="primary", use_container_width=True)

        if submit_q:
            if not user_query.strip():
                st.warning("Please enter a question or request before clicking Submit Request.")
            else:
                hour_override = 11 if "11:00" in sim_hour else (2 if "02:00" in sim_hour else None)
                explicit_list = explicit_docs if explicit_docs else None
                resp = process_request(
                    session_token=session_token,
                    request_text=user_query.strip(),
                    explicit_documents=explicit_list,
                    ip_address=client_ip,
                    current_hour=hour_override,
                )
                st.session_state.setdefault("chat_history", []).insert(0, {"query": user_query.strip(), "resp": resp})

        history = st.session_state.get("chat_history", [])
        latest_resp = history[0]["resp"] if history else None
        st.markdown(
            f"""
            <div class="tn-card">
                <div style="display:flex; justify-content:space-between; align-items:center;">
                    <strong>🟢 DLP Protection Active</strong>
                    <small>Mode: Pre-Execution Request Scan + Output Mask/Block Guard</small>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if latest_resp is not None:
            dc1, dc2, dc3, dc4, dc5 = st.columns(5)
            dc1.metric("DLP Risk Score", f"{latest_resp.dlp_risk_score:.0f} / 100")
            dc2.metric("Data Classification", latest_resp.dlp_classification)
            dc3.metric("DLP Decision", latest_resp.dlp_decision)
            dc4.metric("External Sharing", "Detected" if latest_resp.security_checks.get("external_sharing") else "None")
            dc5.metric("Output Masking", latest_resp.output_masking_status)
            st.caption(
                f"**Sensitive Data Detected:** {', '.join(latest_resp.dlp_categories) or 'None'} | "
                f"**Decision Reason:** {latest_resp.reason}"
            )

        if history:
            for idx, entry in enumerate(history[:8]):
                resp = entry["resp"]
                st.markdown(
                    f"""
                    <div class="tn-card">
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
                            <strong>Request: {entry['query']}</strong>
                            {_decision_badge(resp.decision, resp.risk_level, resp.risk_score)}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                if resp.decision == "ALLOWED":
                    st.markdown(resp.answer)
                    if resp.citations:
                        st.caption("**Source Citations:** " + " • ".join(resp.citations))
                    _render_authorized_file_opener(
                        user=user,
                        filenames=resp.authorized_documents,
                        key_prefix=f"hist_{idx}_{resp.audit_log_id}",
                        session_token=session_token,
                        client_ip=client_ip,
                    )
                elif resp.decision == "PENDING_APPROVAL":
                    st.warning(resp.answer)
                else:
                    st.error(resp.answer)

                with st.expander(f"Runtime Security Pipeline Telemetry (Audit Log #{resp.audit_log_id})", expanded=(idx == 0)):
                    c1, c2, c3 = st.columns(3)
                    c1.write(f"**Authorized Docs:** {', '.join(resp.authorized_documents) or 'None'}")
                    c2.write(f"**Denied Docs:** {', '.join(resp.denied_documents) or 'None'}")
                    c3.write(f"**AI Engine:** {resp.engine_used or 'N/A (Blocked/Queued)'}")
                    st.json(resp.security_checks)
                st.divider()
        else:
            st.info("Submit a question above to inspect real-time RBAC, DLP, prompt injection, and ML risk decisions.")

    # Tab 2: Authorized Document Library & Multimodal Upload
    with tab_docs:
        st.subheader("Upload Multimodal Enterprise Document")
        st.caption(
            "Supported formats: **PDF, Scanned PDF, Word (.docx), Excel (.xlsx, .xls), CSV (.csv), Images (.png, .jpg, .jpeg)** "
            "| Max 25 MB | Untrusted content is scanned via DLP, Prompt Injection Guard, OCR, and indexed into FAISS."
        )
        with st.expander("Upload & Process New Document", expanded=False):
            with st.form("multimodal_upload_form"):
                up_file = st.file_uploader(
                    "Choose Document",
                    type=["pdf", "docx", "xlsx", "xls", "csv", "png", "jpg", "jpeg"],
                )
                u_c1, u_c2, u_c3 = st.columns(3)
                up_dept = u_c1.selectbox("Department", config.DEPARTMENTS, index=0)
                up_sens = u_c2.selectbox("Classification (Auto or Override)", ["Auto-Classify by DLP"] + config.SENSITIVITY_LEVELS)
                up_roles = u_c3.multiselect("Allowed Roles (optional)", config.ROLES)
                up_desc = st.text_input("Document Description", placeholder="e.g., Q1 2027 scanned vendor invoice or sales chart")
                if st.form_submit_button("Upload, OCR & Index into FAISS", type="primary"):
                    if up_file is None:
                        st.warning("Please select a file to upload.")
                    else:
                        up_res = ingest_uploaded_document(
                            session_token=session_token,
                            filename=up_file.name,
                            file_bytes=up_file.getvalue(),
                            department=up_dept,
                            allowed_roles=up_roles or None,
                            sensitivity_override=None if up_sens == "Auto-Classify by DLP" else up_sens,
                            description=up_desc,
                            ip_address=client_ip,
                        )
                        if up_res.get("success"):
                            proc = up_res["processed"]
                            st.success(
                                f"Uploaded & indexed `{up_res['document']['filename']}` | "
                                f"Classification: {proc.classification} | Pages: {proc.page_count} | "
                                f"OCR Used: {proc.ocr_used} | FAISS Chunks: {up_res['chunk_count']}"
                            )
                            st.rerun()
                        else:
                            st.error(f"Upload rejected/failed: {up_res.get('error')}")

        st.subheader("Authorized Company Document Library")
        all_docs = list_all_documents()
        auth_docs = list_authorized_documents_for_user(user, all_docs)
        st.caption(
            f"Showing {len(auth_docs)} of {len(all_docs)} repository documents authorized for role **{user['role']}** "
            f"({user['department']} Dept)."
        )

        c_s1, c_s2 = st.columns([2, 1])
        search_kw = c_s1.text_input("Search Authorized Documents", placeholder="Search filename, title, or topic...")
        dept_filter = c_s2.selectbox(
            "Filter Department",
            ["All"] + sorted({d["department"] for d in auth_docs}),
        )

        filtered = [
            d for d in auth_docs
            if (dept_filter == "All" or d["department"] == dept_filter)
            and (
                not search_kw.strip()
                or search_kw.lower() in d["filename"].lower()
                or search_kw.lower() in d["title"].lower()
                or search_kw.lower() in d["description"].lower()
            )
        ]

        if not filtered:
            st.warning("No authorized documents match your filter.")
        else:
            st.dataframe(
                pd.DataFrame(filtered)[
                    ["filename", "title", "department", "sensitivity", "file_type", "row_scoped"]
                ],
                use_container_width=True,
                hide_index=True,
            )

            doc_choices = {f"{d['filename']} ({d['sensitivity']})": d for d in filtered}
            chosen_label = st.selectbox("Preview or Summarize Document", list(doc_choices.keys()))
            chosen_doc = doc_choices[chosen_label]

            c_btn1, c_btn2 = st.columns([1, 1])
            if c_btn1.button("Load Document Preview (Audited)", type="primary"):
                preview_resp = process_request(
                    session_token=session_token,
                    request_text=f"Summarize {chosen_doc['filename']}",
                    explicit_documents=[chosen_doc["filename"]],
                    explicit_action="read",
                    ip_address=client_ip,
                )
                if preview_resp.decision == "ALLOWED":
                    st.markdown(preview_resp.answer)
                    _render_authorized_file_opener(
                        user=user,
                        filenames=preview_resp.authorized_documents,
                        key_prefix=f"lib_{chosen_doc['filename']}",
                        session_token=session_token,
                        client_ip=client_ip,
                    )
                elif preview_resp.decision == "PENDING_APPROVAL":
                    st.warning(preview_resp.answer)
                else:
                    st.error(preview_resp.answer)

            # Permission & Risk-checked download
            dl_decision = check_document_access(user, chosen_doc, action="download")
            if not dl_decision.allowed:
                c_btn2.button(
                    f"Download Restricted ({chosen_doc['sensitivity']})",
                    disabled=True,
                    help=dl_decision.reason,
                )
            elif chosen_doc["sensitivity"] in ("Confidential", "Restricted") and user["role"] != "CEO":
                if c_btn2.button(
                    f"Request Download ({chosen_doc['sensitivity']} - Approval Check)",
                    key=f"req_dl_{chosen_doc['filename']}",
                ):
                    dl_resp = process_request(
                        session_token=session_token,
                        request_text=f"Download {chosen_doc['filename']}",
                        explicit_documents=[chosen_doc["filename"]],
                        explicit_action="download",
                        ip_address=client_ip,
                    )
                    if dl_resp.decision == "ALLOWED":
                        file_bytes = Path(chosen_doc["filepath"]).read_bytes()
                        st.download_button(
                            label=f"Save {chosen_doc['filename']}",
                            data=file_bytes,
                            file_name=chosen_doc["filename"],
                            key=f"save_dl_{chosen_doc['filename']}",
                        )
                    elif dl_resp.decision == "PENDING_APPROVAL":
                        st.warning(dl_resp.answer)
                    else:
                        st.error(dl_resp.answer)
            else:
                file_bytes = Path(chosen_doc["filepath"]).read_bytes()
                c_btn2.download_button(
                    label=f"Download {chosen_doc['filename']}",
                    data=file_bytes,
                    file_name=chosen_doc["filename"],
                    on_click=lambda fn=chosen_doc["filename"]: process_request(
                        session_token=session_token,
                        request_text=f"Download {fn}",
                        explicit_documents=[fn],
                        explicit_action="download",
                        ip_address=client_ip,
                    ),
                )

    # Tab 3: Access History & Notifications
    with tab_history:
        st.subheader("Personal Access History & Security Notifications")
        my_logs = query_audit_logs(user_filter=user["email"], limit=40)
        if my_logs:
            st.dataframe(
                pd.DataFrame(my_logs)[
                    ["timestamp", "action_attempted", "requested_document", "risk_score", "risk_level", "final_decision", "reason"]
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No activity logged yet for your account.")

        st.markdown("### My Escalated Approval Requests")
        all_approvals = get_approval_queue(status="All")
        my_approvals = [a for a in all_approvals if a["user_email"] == user["email"]]
        if my_approvals:
            for ap in my_approvals:
                with st.expander(f"Approval #{ap['id']} | {ap['status']} | Risk {ap['risk_score']:.2f}"):
                    st.write(f"**Request:** {ap['request_text']}")
                    st.write(f"**Reason:** {ap['reason']}")
                    if ap.get("fulfilled_response"):
                        st.markdown("**Approved Response:**")
                        st.markdown(ap["fulfilled_response"])
                    if ap["status"] == "APPROVED" and ap.get("requested_documents"):
                        _render_authorized_file_opener(
                            user=user,
                            filenames=ap["requested_documents"],
                            key_prefix=f"ap_{ap['id']}",
                            session_token=session_token,
                            client_ip=client_ip,
                            approved_override=True,
                        )
        else:
            st.caption("No approval requests queued.")

        my_alerts = [a for a in get_security_alerts(limit=50) if a["user_email"] == user["email"]]
        if my_alerts:
            st.markdown("### Security Notifications on Your Account")
            st.dataframe(
                pd.DataFrame(my_alerts)[["timestamp", "alert_type", "severity", "description", "status"]],
                use_container_width=True,
                hide_index=True,
            )


def main() -> None:
    _inject_enterprise_css()
    _bootstrap_platform()

    session_token = st.session_state.get("session_token")
    client_ip = st.session_state.get("client_ip", "127.0.0.1")

    if not session_token:
        _render_auth_screen()
        return

    session_check = validate_session(session_token, ip_address=client_ip)
    if not session_check.get("valid"):
        st.warning(f"Session ended: {session_check.get('reason')}")
        st.session_state.pop("session_token", None)
        _render_auth_screen()
        return

    user = session_check["user"]

    # Sidebar Navigation & Profile
    with st.sidebar:
        st.markdown(f"### 🛡️ {config.COMPANY_NAME}")
        st.markdown(
            f"""
            <div class="tn-card">
                <strong>{user['name']}</strong><br/>
                <small>{user['email']}</small><br/>
                <small>ID: <code>{user['employee_id']}</code> | Dept: <strong>{user['department']}</strong></small><br/>
                <small>Role: <strong>{user['role']}</strong></small>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if user["mfa_enabled"]:
            secret = get_user_mfa_secret(user["id"])
            if secret:
                st.caption(f"MFA Active | Current Demo TOTP: `{get_totp_code(secret)}`")

        nav_options = ["Employee AI Assistant"]
        if user["role"] in ("CEO", "HR", "Manager") or user["is_admin"]:
            nav_options.append("Enterprise Security Dashboard")
        if user["is_admin"] or user["role"] == "CEO":
            nav_options.append("Admin Control Centre")

        page = st.radio("Navigation", nav_options, index=0)

        st.divider()
        if st.button("Sign Out", use_container_width=True):
            logout_session(session_token)
            st.session_state.pop("session_token", None)
            st.session_state.pop("chat_history", None)
            st.rerun()

    if page == "Employee AI Assistant":
        _render_employee_assistant(user, session_token, client_ip)
    elif page == "Enterprise Security Dashboard":
        render_security_dashboard(user)
    elif page == "Admin Control Centre":
        render_admin_control_centre(user)


if __name__ == "__main__":
    main()

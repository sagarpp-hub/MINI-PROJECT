"""Admin Control Centre UI and management workflows (restricted to CEO / Security Admin)."""

from __future__ import annotations

from typing import Any

import pandas as pd
import streamlit as st

import config
from access_control import get_role_permissions, set_role_permission
from agent import get_approval_queue, review_approval_request
from audit_logger import export_logs_to_csv_bytes, query_audit_logs, verify_log_integrity
from auth import (
    admin_delete_user,
    admin_update_user,
    list_users,
    register_user,
    require_admin_user,
)
from database import get_risk_thresholds, get_security_alerts, get_system_config, resolve_security_alert, set_system_config
from document_manager import list_all_documents, update_document_policy
from risk_engine import load_risk_model


def render_admin_control_centre(user: dict[str, Any]) -> None:
    """Render Screen 3: Admin Control Centre with strict backend authorization."""
    try:
        require_admin_user(user)
    except PermissionError as exc:
        st.error(f"Access Denied: {exc}")
        return

    st.markdown("## Administrator Security Control Centre")
    st.caption(
        f"Authenticated Admin Session: **{user['name']}** ({user['email']} | Role: {user['role']})"
    )

    tabs = st.tabs(
        [
            "Approval Queue",
            "Employee & Role Management",
            "Document Permissions",
            "Security Alerts & Insider Review",
            "Audit Logs & Reports",
            "Risk Thresholds & ML Model",
        ]
    )

    # 1. Human Approval Queue
    with tabs[0]:
        st.subheader("Human-in-the-Loop Approval Queue")
        status_filter = st.selectbox("Filter Status", ["PENDING", "APPROVED", "REJECTED", "All"], index=0)
        items = get_approval_queue(status=status_filter)
        if not items:
            st.info(f"No approval requests with status '{status_filter}'.")
        else:
            for item in items:
                with st.expander(
                    f"Request #{item['id']} | {item['user_email']} ({item['user_role']}) | "
                    f"Risk: {item['risk_score']:.2f} | Status: {item['status']}",
                    expanded=(item["status"] == "PENDING"),
                ):
                    st.write(f"**Timestamp:** {item['timestamp']}")
                    st.write(f"**Request:** {item['request_text']}")
                    st.write(f"**Target Documents:** {', '.join(item['requested_documents']) or 'N/A'}")
                    st.write(f"**Action:** {item['action_attempted']}")
                    st.write(f"**Reason for Escalation:** {item['reason']}")
                    if item["status"] == "PENDING":
                        notes = st.text_input(
                            "Admin Review Notes",
                            key=f"notes_{item['id']}",
                            placeholder="Optional justification for audit trail",
                        )
                        c_app, c_rej = st.columns(2)
                        if c_app.button("Approve & Fulfill (Recheck Permissions)", key=f"approve_{item['id']}", type="primary"):
                            res = review_approval_request(user, item["id"], approve=True, review_notes=notes)
                            if res["status"] == "APPROVED":
                                st.success(f"Request #{item['id']} approved and fulfilled.")
                            else:
                                st.warning(f"Request #{item['id']} rejected on permission recheck: {res.get('reason')}")
                            st.rerun()
                        if c_rej.button("Reject Request", key=f"reject_{item['id']}"):
                            review_approval_request(user, item["id"], approve=False, review_notes=notes)
                            st.warning(f"Request #{item['id']} rejected.")
                            st.rerun()
                    else:
                        st.write(f"**Reviewed By:** {item.get('reviewed_by')} at {item.get('reviewed_at')}")
                        if item.get("review_notes"):
                            st.write(f"**Notes:** {item['review_notes']}")
                        if item.get("fulfilled_response"):
                            st.text_area(
                                "Fulfilled Response",
                                value=item["fulfilled_response"],
                                height=140,
                                disabled=True,
                                key=f"resp_{item['id']}",
                            )

    # 2. Employee & Role Management
    with tabs[1]:
        st.subheader("Employee Directory & Role Governance")
        users = list_users()
        df_users = pd.DataFrame(users)[
            ["id", "employee_id", "name", "email", "role", "department", "assigned_projects", "is_active", "is_admin", "mfa_enabled", "failed_login_attempts"]
        ]
        st.dataframe(df_users, use_container_width=True, hide_index=True)

        col_add, col_edit = st.columns(2)
        with col_add:
            st.markdown("### Add New Employee Account")
            with st.form("admin_add_user"):
                new_emp_id = st.text_input("Employee ID", placeholder="EMP011")
                new_name = st.text_input("Full Name", placeholder="Tara Deshmukh")
                new_email = st.text_input("Company Email", placeholder="tara.deshmukh@technova.com")
                new_pwd = st.text_input("Initial Password", type="password")
                new_role = st.selectbox("Role", config.ROLES)
                new_dept = st.selectbox("Department", config.DEPARTMENTS)
                new_projs = st.multiselect("Assigned Projects", ["PRJ-ALPHA", "PRJ-BETA", "PRJ-GAMMA"])
                new_mfa = st.checkbox("Enable TOTP MFA")
                if st.form_submit_button("Create Employee Account"):
                    try:
                        created = register_user(
                            employee_id=new_emp_id,
                            name=new_name,
                            email=new_email,
                            password=new_pwd,
                            role=new_role,
                            department=new_dept,
                            assigned_projects=new_projs,
                            mfa_enabled=new_mfa,
                            allow_privileged_role=True,
                            created_by=user["email"],
                        )
                        st.success(f"Created account for {created['email']} ({created['role']}).")
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))

        with col_edit:
            st.markdown("### Modify or Deactivate Employee")
            target_options = {f"{u['employee_id']} - {u['name']} ({u['email']})": u for u in users}
            selected_label = st.selectbox("Select Employee", list(target_options.keys()))
            sel_u = target_options[selected_label]
            with st.form("admin_modify_user"):
                upd_role = st.selectbox("Role", config.ROLES, index=config.ROLES.index(sel_u["role"]))
                dept_idx = config.DEPARTMENTS.index(sel_u["department"]) if sel_u["department"] in config.DEPARTMENTS else 0
                upd_dept = st.selectbox("Department", config.DEPARTMENTS, index=dept_idx)
                upd_projs = st.multiselect(
                    "Assigned Projects",
                    ["PRJ-ALPHA", "PRJ-BETA", "PRJ-GAMMA"],
                    default=[p for p in sel_u["assigned_projects"] if p in ("PRJ-ALPHA", "PRJ-BETA", "PRJ-GAMMA")],
                )
                upd_active = st.checkbox("Account Active", value=sel_u["is_active"])
                upd_mfa = st.checkbox("MFA Enabled", value=sel_u["mfa_enabled"])
                unlock_now = st.checkbox("Reset Lockout / Failed Attempts")
                c_save, c_del = st.columns(2)
                if c_save.form_submit_button("Save Changes"):
                    admin_update_user(
                        acting_user=user,
                        target_user_id=sel_u["id"],
                        role=upd_role,
                        department=upd_dept,
                        is_active=upd_active,
                        assigned_projects=upd_projs,
                        unlock_account=unlock_now,
                        mfa_enabled=upd_mfa,
                    )
                    st.success(f"Updated {sel_u['email']}.")
                    st.rerun()
                if c_del.form_submit_button("Delete Account"):
                    try:
                        admin_delete_user(acting_user=user, target_user_id=sel_u["id"])
                        st.warning(f"Deleted {sel_u['email']}.")
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))

    # 3. Document Permissions & Classifications
    with tabs[2]:
        st.subheader("Document Classification & ACL Matrix")
        docs = list_all_documents()
        df_docs = pd.DataFrame(docs)[
            ["filename", "department", "sensitivity", "file_type", "allowed_roles", "allowed_departments", "project_code"]
        ]
        st.dataframe(df_docs, use_container_width=True, hide_index=True)

        doc_map = {d["filename"]: d for d in docs}
        sel_doc_name = st.selectbox("Select Document to Configure", list(doc_map.keys()))
        sel_doc = doc_map[sel_doc_name]
        with st.form("doc_acl_form"):
            new_sens = st.selectbox(
                "Sensitivity Classification",
                config.SENSITIVITY_LEVELS,
                index=config.SENSITIVITY_LEVELS.index(sel_doc["sensitivity"]),
            )
            new_roles = st.multiselect("Allowed Roles", config.ROLES, default=sel_doc["allowed_roles"])
            new_depts = st.multiselect(
                "Restricted to Departments (leave empty for all departments matching role)",
                config.DEPARTMENTS,
                default=[d for d in sel_doc["allowed_departments"] if d in config.DEPARTMENTS],
            )
            if st.form_submit_button("Update Document Policy"):
                update_document_policy(
                    filename=sel_doc_name,
                    allowed_roles=new_roles,
                    allowed_departments=new_depts,
                    sensitivity=new_sens,
                )
                st.success(f"Updated access policy for '{sel_doc_name}'.")
                st.rerun()

        st.markdown("### Role-Level Permission Flags")
        sel_role = st.selectbox("Configure Permissions for Role", config.ROLES, key="perm_role_select")
        current_perms = get_role_permissions(sel_role)
        perm_catalog = [
            "view_public_docs",
            "view_own_salary",
            "view_own_attendance",
            "view_department_docs",
            "view_assigned_projects",
            "view_hr_docs",
            "view_employee_records",
            "view_all_salaries",
            "view_all_attendance",
            "view_team_reports",
            "view_authorized_business_reports",
            "view_financial_reports",
            "view_strategic_docs",
            "view_company_wide_reports",
            "download_authorized_docs",
            "use_ai_assistant",
        ]
        chosen_perm = st.selectbox("Permission Key", perm_catalog)
        col_p1, col_p2 = st.columns(2)
        if col_p1.button("Grant Permission"):
            set_role_permission(sel_role, chosen_perm, True)
            st.success(f"Granted '{chosen_perm}' to {sel_role}.")
            st.rerun()
        if col_p2.button("Revoke Permission"):
            set_role_permission(sel_role, chosen_perm, False)
            st.warning(f"Revoked '{chosen_perm}' from {sel_role}.")
            st.rerun()
        st.write(f"**Active Permissions for {sel_role}:** {', '.join(sorted(current_perms))}")

    # 4. Security Alerts & Insider Investigation
    with tabs[3]:
        st.subheader("Security Alerts & Insider Threat Investigation")
        alert_status = st.selectbox("Alert Status", ["OPEN", "RESOLVED", "DISMISSED", "All"], key="adm_alert_status")
        alerts = get_security_alerts(status=None if alert_status == "All" else alert_status, limit=200)
        if not alerts:
            st.success("No matching security alerts.")
        else:
            for al in alerts[:30]:
                with st.expander(f"[{al['severity']}] {al['alert_type']} | {al['user_email'] or 'Unauthenticated'} | {al['status']}"):
                    st.write(f"**Time:** {al['timestamp']}")
                    st.write(f"**Description:** {al['description']}")
                    st.json(al["details"])
                    if al["status"] == "OPEN":
                        b1, b2 = st.columns(2)
                        if b1.button("Mark Resolved", key=f"res_{al['id']}"):
                            resolve_security_alert(al["id"], user["email"], "RESOLVED")
                            st.rerun()
                        if b2.button("Dismiss False Positive", key=f"dis_{al['id']}"):
                            resolve_security_alert(al["id"], user["email"], "DISMISSED")
                            st.rerun()

        st.markdown("### Investigate Specific User Activity History")
        inv_email = st.selectbox("Select User to Audit", [u["email"] for u in users], key="inv_user")
        user_logs = query_audit_logs(user_filter=inv_email, limit=50)
        if user_logs:
            st.dataframe(
                pd.DataFrame(user_logs)[
                    ["timestamp", "action_attempted", "requested_document", "risk_score", "risk_level", "final_decision", "reason"]
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No activity recorded for this user yet.")

    # 5. Audit Logs & Export
    with tabs[4]:
        st.subheader("Persistent Security Audit Logs & Tamper Verification")
        col_f1, col_f2, col_f3, col_f4 = st.columns(4)
        f_search = col_f1.text_input("Search Text / Doc")
        f_user = col_f2.text_input("User Email / ID")
        f_risk = col_f3.selectbox("Risk Level", ["All", "LOW", "MEDIUM", "HIGH"])
        f_dec = col_f4.selectbox("Decision", ["All", "ALLOWED", "PENDING_APPROVAL", "BLOCKED"])

        col_d1, col_d2, col_d3 = st.columns(3)
        f_start = col_d1.text_input("Start Date (YYYY-MM-DD)", "")
        f_end = col_d2.text_input("End Date (YYYY-MM-DD)", "")
        if col_d3.button("Verify Log Hash Chain Integrity"):
            integrity = verify_log_integrity()
            if integrity["valid"]:
                st.success(f"Audit log SHA-256 chain verified intact ({integrity['total_records']} records).")
            else:
                st.error(f"Integrity violation detected at record IDs: {integrity['tampered_ids']}")

        logs = query_audit_logs(
            search=f_search,
            user_filter=f_user,
            risk_level=f_risk,
            decision_filter=f_dec,
            start_date=f_start,
            end_date=f_end,
            limit=300,
        )
        if logs:
            st.dataframe(
                pd.DataFrame(logs)[
                    [
                        "id", "timestamp", "user_email", "user_role", "action_attempted",
                        "requested_document", "document_classification", "dlp_categories",
                        "bulk_extraction", "external_sharing", "dlp_risk_score", "dlp_decision",
                        "output_masking_status", "risk_score", "risk_level", "final_decision",
                        "approval_status", "reason",
                    ]
                ],
                use_container_width=True,
                hide_index=True,
            )
            csv_bytes = export_logs_to_csv_bytes(logs)
            st.download_button(
                "Export Filtered Audit Report (CSV)",
                data=csv_bytes,
                file_name="technova_security_audit_report.csv",
                mime="text/csv",
            )
        else:
            st.info("No audit records match the selected filters.")

    # 6. Risk Thresholds & ML Model Inspection
    with tabs[5]:
        st.subheader("Dynamic Risk Thresholds & ML Classifier Status")
        thresholds = get_risk_thresholds()
        cfg = get_system_config()

        with st.form("risk_config_form"):
            low_max = st.slider("LOW Risk Upper Threshold", 0.10, 0.55, float(thresholds["low_max"]), 0.01)
            med_max = st.slider("MEDIUM Risk Upper Threshold (above triggers BLOCK)", 0.45, 0.90, float(thresholds["medium_max"]), 0.01)
            dlp_low_max = st.slider("DLP LOW Risk Upper Threshold (0-100)", 10.0, 60.0, float(cfg.get("dlp_low_max", 39.0)), 1.0)
            dlp_med_max = st.slider("DLP MEDIUM Risk Upper Threshold (0-100, above triggers BLOCK)", 50.0, 95.0, float(cfg.get("dlp_medium_max", 74.0)), 1.0)
            bh_start = st.number_input("Business Hours Start (24h)", 0, 23, int(cfg.get("business_hour_start", 8)))
            bh_end = st.number_input("Business Hours End (24h)", 1, 24, int(cfg.get("business_hour_end", 20)))
            if st.form_submit_button("Save Security Configuration"):
                if low_max >= med_max or dlp_low_max >= dlp_med_max:
                    st.error("LOW thresholds must be strictly lower than MEDIUM thresholds.")
                else:
                    set_system_config("risk_low_max", str(low_max), user["email"])
                    set_system_config("risk_medium_max", str(med_max), user["email"])
                    set_system_config("dlp_low_max", str(dlp_low_max), user["email"])
                    set_system_config("dlp_medium_max", str(dlp_med_max), user["email"])
                    set_system_config("business_hour_start", str(int(bh_start)), user["email"])
                    set_system_config("business_hour_end", str(int(bh_end)), user["email"])
                    st.success("Risk & DLP thresholds updated and persisted.")
                    st.rerun()

        bundle = load_risk_model()
        if bundle:
            st.markdown("### Trained Random Forest Risk Model Telemetry")
            m = bundle.get("metrics", {})
            c1, c2, c3 = st.columns(3)
            c1.metric("Synthetic Test Accuracy", f"{m.get('synthetic_test_accuracy', 0):.2%}")
            c2.metric("Synthetic Macro F1", f"{m.get('synthetic_macro_f1', 0):.2%}")
            c3.metric("Training Samples", m.get("train_samples", 0))
            st.caption(bundle.get("disclaimer", ""))
            st.markdown("**Top Feature Importances:**")
            st.json(bundle.get("feature_importances", {}))
        else:
            st.warning("ML model file not found (`models/risk_model.joblib`). Deterministic fallback scoring is active. Run `python train_model.py` to train the model.")

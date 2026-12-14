"""Enterprise Security Dashboard backed 100% by live SQLite telemetry."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import streamlit as st

from database import get_connection, get_security_alerts


def load_dashboard_metrics(db_path: Path | str | None = None) -> dict[str, Any]:
    """Compute all enterprise security KPIs and chart dataframes from live DB records."""
    with get_connection(db_path) as conn:
        total_employees = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        active_employees = conn.execute("SELECT COUNT(*) AS c FROM users WHERE is_active = 1").fetchone()["c"]
        total_docs = conn.execute("SELECT COUNT(*) AS c FROM documents").fetchone()["c"]
        pending_approvals = conn.execute(
            "SELECT COUNT(*) AS c FROM approval_queue WHERE status = 'PENDING'"
        ).fetchone()["c"]

        audit_rows = [
            dict(r)
            for r in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC").fetchall()
        ]
        doc_rows = [dict(r) for r in conn.execute("SELECT * FROM documents").fetchall()]
        doc_depts = {r["filename"]: r["department"] for r in doc_rows}

    alerts = get_security_alerts(limit=1000, db_path=db_path)

    df_logs = pd.DataFrame(audit_rows) if audit_rows else pd.DataFrame(
        columns=[
            "id", "timestamp", "user_id", "employee_id", "user_email", "user_role",
            "request_text", "requested_document", "action_attempted",
            "document_classification", "risk_score", "risk_level",
            "security_checks", "final_decision", "reason", "approval_status",
        ]
    )

    # Filter AI/document requests (exclude pure login/logout/admin actions for request KPIs)
    if not df_logs.empty:
        ai_mask = ~df_logs["action_attempted"].isin(["login", "login_mfa", "logout", "user_registration", "admin_update_user", "admin_delete_user"])
        df_ai = df_logs[ai_mask].copy()
    else:
        df_ai = df_logs.copy()

    total_ai_requests = int(len(df_ai))
    allowed_requests = int((df_ai["final_decision"] == "ALLOWED").sum()) if not df_ai.empty else 0
    blocked_requests = int((df_ai["final_decision"] == "BLOCKED").sum()) if not df_ai.empty else 0
    avg_risk = float(df_ai["risk_score"].mean()) if not df_ai.empty else 0.0

    open_alerts = [a for a in alerts if a["status"] == "OPEN"]
    dlp_alerts = [a for a in alerts if "DLP" in a["alert_type"]]
    insider_alerts = [a for a in alerts if "INSIDER" in a["alert_type"]]
    outsider_alerts = [a for a in alerts if "OUTSIDER" in a["alert_type"] or "LOGIN" in a["alert_type"]]

    unauth_doc_attempts = 0
    if not df_ai.empty:
        unauth_doc_attempts = int(
            df_ai.apply(
                lambda r: (r["final_decision"] == "BLOCKED")
                and (
                    "rbac" in str(r["reason"]).lower()
                    or "authorized" in str(r["reason"]).lower()
                    or "department" in str(r["reason"]).lower()
                    or "unauthenticated" in str(r["user_role"]).lower()
                ),
                axis=1,
            ).sum()
        )

    # Map department access counts
    dept_counts: dict[str, int] = {}
    if not df_ai.empty:
        for doc_str in df_ai["requested_document"].fillna(""):
            for fn in [x.strip() for x in str(doc_str).split(",") if x.strip()]:
                dept = doc_depts.get(fn, "Other")
                dept_counts[dept] = dept_counts.get(dept, 0) + 1

    return {
        "total_employees": int(total_employees),
        "active_employees": int(active_employees),
        "total_docs": int(total_docs),
        "total_ai_requests": total_ai_requests,
        "allowed_requests": allowed_requests,
        "blocked_requests": blocked_requests,
        "pending_approvals": int(pending_approvals),
        "suspicious_activities": len(open_alerts),
        "total_alerts": len(alerts),
        "data_leakage_attempts": len(dlp_alerts),
        "unauthorized_doc_attempts": unauth_doc_attempts,
        "insider_threat_alerts": len(insider_alerts),
        "outsider_alerts": len(outsider_alerts),
        "avg_risk_score": round(avg_risk, 3),
        "df_logs": df_logs,
        "df_ai": df_ai,
        "doc_rows": doc_rows,
        "alerts": alerts,
        "dlp_alerts": dlp_alerts,
        "insider_alerts": insider_alerts,
        "dept_counts": dept_counts,
    }


def render_security_dashboard(user: dict[str, Any]) -> None:
    """Render Screen 2: Enterprise Security Dashboard."""
    st.markdown("## Enterprise Security Operations Dashboard")
    st.caption(
        "Real-time telemetry computed directly from TechNova audit logs, DLP engine, "
        "insider behavior monitor, and ML risk assessments."
    )

    metrics = load_dashboard_metrics()
    avg_risk = metrics["avg_risk_score"]
    if avg_risk >= 0.65 or metrics["suspicious_activities"] >= 10:
        posture_label = "CRITICAL ATTENTION"
        posture_color = "#dc2626"
    elif avg_risk >= 0.30 or metrics["suspicious_activities"] >= 3:
        posture_label = "ELEVATED WATCH"
        posture_color = "#d97706"
    else:
        posture_label = "HEALTHY POSTURE"
        posture_color = "#059669"

    st.markdown(
        f"""
        <div style="padding: 12px 18px; border-radius: 10px; border-left: 6px solid {posture_color};
                    background-color: rgba(15, 23, 42, 0.55); margin-bottom: 18px;">
            <strong>Overall Security Posture:</strong>
            <span style="color: {posture_color}; font-weight: 700;">{posture_label}</span>
            &nbsp;|&nbsp; Mean AI Request Risk Score: <strong>{avg_risk:.3f}</strong>
            &nbsp;|&nbsp; Active Employees: <strong>{metrics['active_employees']}/{metrics['total_employees']}</strong>
            &nbsp;|&nbsp; Protected Documents: <strong>{metrics['total_docs']}</strong>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Row 1 KPIs
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Registered Employees", metrics["total_employees"])
    c2.metric("Total AI Requests", metrics["total_ai_requests"])
    c3.metric("Allowed Requests", metrics["allowed_requests"])
    c4.metric("Blocked Requests", metrics["blocked_requests"])
    c5.metric("Pending Approvals", metrics["pending_approvals"])

    # Row 2 Security Threat KPIs
    t1, t2, t3, t4, t5 = st.columns(5)
    t1.metric("Open Security Alerts", metrics["suspicious_activities"])
    t2.metric("DLP Leakage Attempts", metrics["data_leakage_attempts"])
    t3.metric("Unauthorized Doc Probes", metrics["unauthorized_doc_attempts"])
    t4.metric("Insider Threat Alerts", metrics["insider_threat_alerts"])
    t5.metric("Outsider / Login Alerts", metrics["outsider_alerts"])

    st.divider()

    df_ai = metrics["df_ai"]
    df_alerts = pd.DataFrame(metrics["alerts"]) if metrics["alerts"] else pd.DataFrame()

    col_left, col_right = st.columns(2)
    with col_left:
        st.subheader("Requests by User Role")
        if not df_ai.empty:
            role_df = df_ai.groupby(["user_role", "final_decision"]).size().reset_index(name="Count")
            fig_role = px.bar(
                role_df,
                x="user_role",
                y="Count",
                color="final_decision",
                barmode="group",
                color_discrete_map={"ALLOWED": "#10b981", "BLOCKED": "#ef4444", "PENDING_APPROVAL": "#f59e0b"},
                labels={"user_role": "Role", "final_decision": "Decision"},
            )
            fig_role.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=320)
            st.plotly_chart(fig_role, use_container_width=True)
        else:
            st.info("No AI document requests recorded yet.")

    with col_right:
        st.subheader("Allowed vs Blocked vs Pending Requests")
        if not df_ai.empty:
            dec_df = df_ai["final_decision"].value_counts().reset_index()
            dec_df.columns = ["Decision", "Count"]
            fig_dec = px.pie(
                dec_df,
                names="Decision",
                values="Count",
                hole=0.45,
                color="Decision",
                color_discrete_map={"ALLOWED": "#10b981", "BLOCKED": "#ef4444", "PENDING_APPROVAL": "#f59e0b"},
            )
            fig_dec.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=320)
            st.plotly_chart(fig_dec, use_container_width=True)
        else:
            st.info("No request decisions recorded yet.")

    col_l2, col_r2 = st.columns(2)
    with col_l2:
        st.subheader("Risk Level Distribution")
        if not df_ai.empty:
            risk_df = df_ai["risk_level"].value_counts().reindex(["LOW", "MEDIUM", "HIGH"], fill_value=0).reset_index()
            risk_df.columns = ["Risk Level", "Count"]
            fig_risk = px.bar(
                risk_df,
                x="Risk Level",
                y="Count",
                color="Risk Level",
                color_discrete_map={"LOW": "#10b981", "MEDIUM": "#f59e0b", "HIGH": "#ef4444"},
            )
            fig_risk.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=310, showlegend=False)
            st.plotly_chart(fig_risk, use_container_width=True)
        else:
            st.info("No risk score records yet.")

    with col_r2:
        st.subheader("Department-Wise Document Access")
        if metrics["dept_counts"]:
            dept_df = pd.DataFrame(
                [{"Department": k, "Requests": v} for k, v in metrics["dept_counts"].items()]
            ).sort_values("Requests", ascending=False)
            fig_dept = px.bar(dept_df, x="Department", y="Requests", color="Department")
            fig_dept.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=310, showlegend=False)
            st.plotly_chart(fig_dept, use_container_width=True)
        else:
            st.info("No department document accesses recorded yet.")

    col_l3, col_r3 = st.columns(2)
    with col_l3:
        st.subheader("Security Incidents Over Time")
        if not df_alerts.empty:
            df_time = df_alerts.copy()
            df_time["Hour"] = df_time["timestamp"].astype(str).str.slice(0, 13) + ":00"
            time_counts = df_time.groupby(["Hour", "severity"]).size().reset_index(name="Incidents")
            fig_time = px.bar(
                time_counts,
                x="Hour",
                y="Incidents",
                color="severity",
                color_discrete_map={"HIGH": "#ef4444", "MEDIUM": "#f59e0b", "LOW": "#3b82f6"},
            )
            fig_time.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=310)
            st.plotly_chart(fig_time, use_container_width=True)
        else:
            st.info("No security incidents triggered yet.")

    with col_r3:
        st.subheader("Top Suspicious Activities by Alert Type")
        if not df_alerts.empty:
            top_df = df_alerts["alert_type"].value_counts().reset_index()
            top_df.columns = ["Alert Type", "Count"]
            fig_top = px.bar(top_df, x="Count", y="Alert Type", orientation="h", color="Alert Type")
            fig_top.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=310, showlegend=False)
            st.plotly_chart(fig_top, use_container_width=True)
        else:
            st.info("No suspicious activity alerts recorded yet.")

    st.divider()
    st.markdown("## Intelligent Data Loss Prevention (DLP) Analytics")
    st.caption("Live DLP telemetry computed from request inspection, AI output scanning, and persistent audit records.")

    df_ai_logs = metrics["df_ai"]
    total_dlp_checks = int(len(df_ai_logs))
    sensitive_detections = 0
    blocked_leakage = 0
    ext_sharing_count = 0
    bulk_ext_count = 0
    masked_outputs = 0
    high_risk_dlp = 0

    category_counts: dict[str, int] = {}
    if not df_ai_logs.empty:
        for _, row in df_ai_logs.iterrows():
            cats_raw = row.get("dlp_categories", "[]")
            try:
                cats = json.loads(cats_raw) if isinstance(cats_raw, str) else list(cats_raw or [])
            except Exception:
                cats = []
            if cats:
                sensitive_detections += 1
                for c in cats:
                    category_counts[str(c)] = category_counts.get(str(c), 0) + 1
            if str(row.get("dlp_decision", "")) == "BLOCK" or (
                str(row.get("final_decision", "")) == "BLOCKED"
                and (int(row.get("external_sharing", 0) or 0) == 1 or int(row.get("bulk_extraction", 0) or 0) == 1 or float(row.get("dlp_risk_score", 0) or 0) >= 75)
            ):
                blocked_leakage += 1
            if int(row.get("external_sharing", 0) or 0) == 1:
                ext_sharing_count += 1
            if int(row.get("bulk_extraction", 0) or 0) == 1:
                bulk_ext_count += 1
            if str(row.get("output_masking_status", "NONE")) == "MASKED":
                masked_outputs += 1
            if float(row.get("dlp_risk_score", 0) or 0) >= 75:
                high_risk_dlp += 1

    d1, d2, d3, d4, d5, d6, d7 = st.columns(7)
    d1.metric("Total DLP Checks", total_dlp_checks)
    d2.metric("Sensitive Detections", sensitive_detections)
    d3.metric("Blocked Leakage", blocked_leakage)
    d4.metric("External Sharing", ext_sharing_count)
    d5.metric("Bulk Extraction", bulk_ext_count)
    d6.metric("Masked Outputs", masked_outputs)
    d7.metric("High-Risk DLP (>=75)", high_risk_dlp)

    dlp_c1, dlp_c2 = st.columns(2)
    with dlp_c1:
        st.subheader("DLP Incidents Over Time")
        dlp_alert_df = pd.DataFrame(metrics["dlp_alerts"]) if metrics["dlp_alerts"] else pd.DataFrame()
        if not dlp_alert_df.empty:
            dlp_alert_df["Hour"] = dlp_alert_df["timestamp"].astype(str).str.slice(0, 13) + ":00"
            t_df = dlp_alert_df.groupby(["Hour", "severity"]).size().reset_index(name="Incidents")
            fig_dlp_time = px.bar(
                t_df, x="Hour", y="Incidents", color="severity",
                color_discrete_map={"HIGH": "#ef4444", "MEDIUM": "#f59e0b", "LOW": "#3b82f6"},
            )
            fig_dlp_time.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=300)
            st.plotly_chart(fig_dlp_time, use_container_width=True)
        else:
            st.info("No DLP incidents logged yet.")

    with dlp_c2:
        st.subheader("Sensitive Data Categories Detected")
        if category_counts:
            cat_df = pd.DataFrame([{"Category": k, "Count": v} for k, v in category_counts.items()]).sort_values("Count", ascending=False)
            fig_cat = px.bar(cat_df, x="Category", y="Count", color="Category")
            fig_cat.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=300, showlegend=False)
            st.plotly_chart(fig_cat, use_container_width=True)
        else:
            st.info("No sensitive data categories detected yet.")

    dlp_c3, dlp_c4 = st.columns(2)
    with dlp_c3:
        st.subheader("DLP Decisions")
        if not df_ai_logs.empty and "dlp_decision" in df_ai_logs.columns:
            dd_df = df_ai_logs["dlp_decision"].fillna("ALLOW").value_counts().reset_index()
            dd_df.columns = ["DLP Decision", "Count"]
            fig_dd = px.pie(
                dd_df, names="DLP Decision", values="Count", hole=0.45, color="DLP Decision",
                color_discrete_map={"ALLOW": "#10b981", "MASK": "#3b82f6", "REQUIRE_APPROVAL": "#f59e0b", "BLOCK": "#ef4444"},
            )
            fig_dd.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=300)
            st.plotly_chart(fig_dd, use_container_width=True)
        else:
            st.info("No DLP decision records yet.")

    with dlp_c4:
        st.subheader("DLP Risk Distribution (0-100)")
        if not df_ai_logs.empty and "dlp_risk_score" in df_ai_logs.columns:
            def _bucket(s: Any) -> str:
                val = float(s or 0.0)
                if val >= 75:
                    return "75-100 (HIGH)"
                if val >= 40:
                    return "40-74 (MEDIUM)"
                return "0-39 (LOW)"

            buckets = df_ai_logs["dlp_risk_score"].apply(_bucket).value_counts().reindex(
                ["0-39 (LOW)", "40-74 (MEDIUM)", "75-100 (HIGH)"], fill_value=0
            ).reset_index()
            buckets.columns = ["DLP Risk Tier", "Count"]
            fig_dr = px.bar(
                buckets, x="DLP Risk Tier", y="Count", color="DLP Risk Tier",
                color_discrete_map={"0-39 (LOW)": "#10b981", "40-74 (MEDIUM)": "#f59e0b", "75-100 (HIGH)": "#ef4444"},
            )
            fig_dr.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=300, showlegend=False)
            st.plotly_chart(fig_dr, use_container_width=True)
        else:
            st.info("No DLP risk score records yet.")

    st.subheader("User-Wise Suspicious Activities (Blocked / Masked / High DLP)")
    if not df_ai_logs.empty:
        susp = df_ai_logs[
            (df_ai_logs["final_decision"] != "ALLOWED")
            | (df_ai_logs.get("dlp_risk_score", 0).fillna(0).astype(float) >= 40)
            | (df_ai_logs.get("output_masking_status", "NONE") == "MASKED")
        ]
        if not susp.empty:
            u_df = susp.groupby("user_email").size().reset_index(name="Suspicious_Events").sort_values("Suspicious_Events", ascending=False)
            fig_user_susp = px.bar(u_df, x="user_email", y="Suspicious_Events", color="Suspicious_Events")
            fig_user_susp.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=280)
            st.plotly_chart(fig_user_susp, use_container_width=True)
        else:
            st.success("No suspicious user DLP events logged yet.")

    st.divider()
    st.markdown("## Multimodal Document Analytics")
    st.caption("Live document processing, OCR, format distribution, and access violations from SQLite records.")

    df_docs_all = pd.DataFrame(metrics["doc_rows"]) if metrics.get("doc_rows") else pd.DataFrame()
    total_docs_cnt = int(len(df_docs_all))
    uploaded_docs_cnt = int((df_docs_all.get("uploaded_by", pd.Series(dtype=str)) != "system").sum()) if not df_docs_all.empty and "uploaded_by" in df_docs_all.columns else 0
    proc_success_cnt = int((df_docs_all.get("processing_status", "SUCCESS") == "SUCCESS").sum()) if not df_docs_all.empty and "processing_status" in df_docs_all.columns else total_docs_cnt
    proc_failed_cnt = int((df_docs_all.get("processing_status", "SUCCESS") == "FAILED").sum()) if not df_docs_all.empty and "processing_status" in df_docs_all.columns else 0
    ocr_docs_cnt = int((df_docs_all.get("ocr_used", 0) == 1).sum()) if not df_docs_all.empty and "ocr_used" in df_docs_all.columns else 0

    m1, m2, m3, m4, m5, m6 = st.columns(6)
    m1.metric("Total Documents", total_docs_cnt)
    m2.metric("Uploaded Docs", uploaded_docs_cnt)
    m3.metric("Processed OK", proc_success_cnt)
    m4.metric("Failed Processing", proc_failed_cnt)
    m5.metric("OCR Processed", ocr_docs_cnt)
    m6.metric("Access Violations", metrics["unauthorized_doc_attempts"])

    if not df_docs_all.empty:
        da_c1, da_c2, da_c3 = st.columns(3)
        with da_c1:
            st.subheader("Documents by File Type")
            ft_df = df_docs_all["file_type"].str.upper().value_counts().reset_index()
            ft_df.columns = ["Format", "Count"]
            fig_ft = px.pie(ft_df, names="Format", values="Count", hole=0.4)
            fig_ft.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=270)
            st.plotly_chart(fig_ft, use_container_width=True)
        with da_c2:
            st.subheader("Documents by Department")
            dp_df = df_docs_all["department"].value_counts().reset_index()
            dp_df.columns = ["Department", "Count"]
            fig_dp = px.bar(dp_df, x="Department", y="Count", color="Department")
            fig_dp.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=270, showlegend=False)
            st.plotly_chart(fig_dp, use_container_width=True)
        with da_c3:
            st.subheader("Documents by Sensitivity")
            sn_df = df_docs_all["sensitivity"].value_counts().reset_index()
            sn_df.columns = ["Sensitivity", "Count"]
            fig_sn = px.bar(sn_df, x="Sensitivity", y="Count", color="Sensitivity")
            fig_sn.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=270, showlegend=False)
            st.plotly_chart(fig_sn, use_container_width=True)

    # Most accessed documents from audit_logs
    if not df_ai_logs.empty:
        doc_access_counts: dict[str, int] = {}
        for doc_str in df_ai_logs["requested_document"].fillna(""):
            for fn in [x.strip() for x in str(doc_str).split(",") if x.strip()]:
                doc_access_counts[fn] = doc_access_counts.get(fn, 0) + 1
        if doc_access_counts:
            st.subheader("Most Accessed Documents")
            top_docs_df = pd.DataFrame(
                [{"Document": k, "Requests": v} for k, v in doc_access_counts.items()]
            ).sort_values("Requests", ascending=False).head(10)
            fig_top_docs = px.bar(top_docs_df, x="Document", y="Requests", color="Requests")
            fig_top_docs.update_layout(margin=dict(l=10, r=10, t=20, b=10), height=260)
            st.plotly_chart(fig_top_docs, use_container_width=True)

    st.divider()
    tab_dlp, tab_insider, tab_recent = st.tabs(
        ["Recent DLP Incidents", "Insider Threat Alerts", "Recent Security Incidents"]
    )
    with tab_dlp:
        if metrics["dlp_alerts"]:
            st.dataframe(
                pd.DataFrame(metrics["dlp_alerts"])[
                    ["id", "timestamp", "severity", "user_email", "alert_type", "description", "status"]
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.success("No DLP policy violations recorded.")

    with tab_insider:
        if metrics["insider_alerts"]:
            st.dataframe(
                pd.DataFrame(metrics["insider_alerts"])[
                    ["id", "timestamp", "severity", "user_email", "description", "status"]
                ],
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.success("No insider threat anomalies flagged.")

    with tab_recent:
        if not metrics["df_logs"].empty:
            st.dataframe(
                metrics["df_logs"][
                    [
                        "id", "timestamp", "user_email", "user_role", "action_attempted",
                        "requested_document", "risk_score", "risk_level", "final_decision", "reason",
                    ]
                ].head(30),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("Audit log is empty.")

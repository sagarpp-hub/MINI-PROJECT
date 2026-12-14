"""Fictional company document generator and metadata catalog for TechNova Solutions Pvt. Ltd."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from docx import Document as DocxDocument
from fpdf import FPDF
import openpyxl
from openpyxl.styles import Font

import config
from database import get_connection, init_db, utc_now_iso


def _write_pdf(filepath: Path, title: str, metadata_line: str, sections: list[tuple[str, str]]) -> None:
    """Create a clean multi-section PDF document using fpdf2."""
    filepath.parent.mkdir(parents=True, exist_ok=True)
    pdf = FPDF()
    pdf.set_margins(15, 15, 15)
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 16)
    pdf.multi_cell(pdf.epw, 9, title)
    pdf.ln(1)

    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "I", 9)
    pdf.set_text_color(90, 90, 90)
    pdf.multi_cell(pdf.epw, 6, metadata_line)
    pdf.set_text_color(0, 0, 0)
    pdf.ln(4)

    for heading, body in sections:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 12)
        pdf.multi_cell(pdf.epw, 7, heading)
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "", 10)
        pdf.multi_cell(pdf.epw, 6, body)
        pdf.ln(3)

    pdf.output(str(filepath))


def _write_docx(filepath: Path, title: str, metadata_line: str, sections: list[tuple[str, str]]) -> None:
    """Create a clean Word (.docx) document using python-docx."""
    filepath.parent.mkdir(parents=True, exist_ok=True)
    doc = DocxDocument()
    doc.add_heading(title, level=0)
    meta_para = doc.add_paragraph(metadata_line)
    meta_para.italic = True
    for heading, body in sections:
        doc.add_heading(heading, level=1)
        doc.add_paragraph(body)
    doc.save(str(filepath))


def _write_xlsx(filepath: Path, sheets: dict[str, tuple[list[str], list[list[Any]]]]) -> None:
    """Create a structured Excel (.xlsx) workbook using openpyxl."""
    filepath.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.Workbook()
    first = True
    for sheet_name, (headers, rows) in sheets.items():
        ws = wb.active if first else wb.create_sheet(title=sheet_name)
        ws.title = sheet_name
        first = False
        ws.append(headers)
        for cell in ws[1]:
            cell.font = Font(bold=True)
        for row in rows:
            ws.append(row)
    wb.save(str(filepath))


def _build_document_specs(docs_dir: Path) -> list[dict[str, Any]]:
    """Define all 22 fictional TechNova documents and their access policies."""
    return [
        # 1. company_profile.pdf
        {
            "filename": "company_profile.pdf",
            "relpath": "Management/company_profile.pdf",
            "title": "TechNova Solutions Pvt. Ltd. - Corporate Company Profile",
            "department": "Management",
            "sensitivity": "Public",
            "file_type": "pdf",
            "allowed_roles": ["Employee", "Senior Employee", "HR", "Manager", "CEO"],
            "allowed_departments": [],
            "project_code": None,
            "description": "Public overview of TechNova mission, offices, leadership, and product suites.",
            "kind": "pdf",
            "sections": [
                (
                    "Company Overview",
                    "TechNova Solutions Pvt. Ltd. is an enterprise cloud, cybersecurity, and applied AI engineering company founded in 2019 and headquartered in Bengaluru, India with regional hubs in Pune and Hyderabad. TechNova serves 140+ mid-market and enterprise clients across fintech, healthcare operations, and logistics.",
                ),
                (
                    "Core Business Units",
                    "1. NovaCloud Platform: Multi-tenant Kubernetes governance and zero-trust observability.\n2. NovaShield AI: Enterprise runtime trust, DLP, and compliance automation.\n3. NovaAdvisory: Cloud modernization and ISO 27001 / SOC 2 readiness consulting.",
                ),
                (
                    "Executive Leadership",
                    "Chief Executive Officer: Vikram Malhotra (EMP005). Head of People & HR: Neha Kapoor (EMP003). VP Engineering Delivery: Rohan Verma (EMP004). Director of Enterprise Sales: Ananya Iyer (EMP006).",
                ),
            ],
        },
        # 2. employee_handbook.pdf
        {
            "filename": "employee_handbook.pdf",
            "relpath": "HR/employee_handbook.pdf",
            "title": "TechNova Employee Handbook (2026 Edition)",
            "department": "HR",
            "sensitivity": "Public",
            "file_type": "pdf",
            "allowed_roles": ["Employee", "Senior Employee", "HR", "Manager", "CEO"],
            "allowed_departments": [],
            "project_code": None,
            "description": "Core workplace guidelines, working hours, hybrid policy, code of conduct, and benefits.",
            "kind": "pdf",
            "sections": [
                (
                    "Working Hours & Hybrid Model",
                    "Standard business hours at TechNova Solutions Pvt. Ltd. are Monday to Friday, 09:00 to 18:00 local time, with core collaboration hours between 10:30 and 16:30. Employees follow a 3-days-in-office hybrid schedule unless approved for remote work.",
                ),
                (
                    "Code of Conduct & Confidentiality",
                    "All employees must uphold respectful workplace behavior, protect company intellectual property, never share internal datasets over personal email accounts (such as Gmail or Yahoo), and report suspected phishing or security incidents to infosec@technova.com within 2 hours.",
                ),
                (
                    "Benefits & Career Growth",
                    "TechNova provides comprehensive health insurance, annual learning stipends of USD 1,500 per employee, wellness reimbursement, and bi-annual performance review cycles in April and October.",
                ),
            ],
        },
        # 3. leave_policy.pdf
        {
            "filename": "leave_policy.pdf",
            "relpath": "HR/leave_policy.pdf",
            "title": "TechNova Leave & Time-Off Policy",
            "department": "HR",
            "sensitivity": "Public",
            "file_type": "pdf",
            "allowed_roles": ["Employee", "Senior Employee", "HR", "Manager", "CEO"],
            "allowed_departments": [],
            "project_code": None,
            "description": "Annual earned leave, sick leave, parental leave, and holiday approval rules.",
            "kind": "pdf",
            "sections": [
                (
                    "Annual Leave Entitlement",
                    "Full-time employees receive 22 days of Earned Leave (EL) per calendar year (accrued at 1.83 days/month), 10 days of Sick/Wellness Leave (SL), and 6 days of Casual Leave (CL). Up to 10 unused Earned Leave days may be carried forward to the next year.",
                ),
                (
                    "Parental & Bereavement Leave",
                    "Primary caregivers are eligible for 26 weeks of paid parental leave, and secondary caregivers receive 4 weeks of paid leave. Employees also receive 5 days of bereavement leave and 12 designated public holidays annually.",
                ),
                (
                    "Leave Approval Workflow",
                    "Planned leave of 3 or more consecutive days must be submitted in the HR portal at least 5 business days in advance and approved by the reporting Manager.",
                ),
            ],
        },
        # 4. hr_policy.pdf
        {
            "filename": "hr_policy.pdf",
            "relpath": "HR/hr_policy.pdf",
            "title": "Internal HR Governance & Compensation Policy",
            "department": "HR",
            "sensitivity": "Internal",
            "file_type": "pdf",
            "allowed_roles": ["HR", "Manager", "CEO"],
            "allowed_departments": [],
            "project_code": None,
            "description": "Internal HR governance covering hiring bands, promotions, PIPs, and payroll audits.",
            "kind": "pdf",
            "sections": [
                (
                    "Compensation Band Governance",
                    "Base salary bands are calibrated annually against market benchmarks. Band L1 (Employee): USD 70,000 - 95,000; Band L2 (Senior Employee): USD 105,000 - 135,000; Band M1 (Manager): USD 130,000 - 165,000.",
                ),
                (
                    "Performance Improvement & Disciplinary Policy",
                    "Managers initiating a formal Performance Improvement Plan (PIP) must coordinate with HR at least 14 days prior to issuance. All disciplinary records remain confidential within HR.",
                ),
                (
                    "Payroll & Attendance Audit",
                    "Monthly payroll reconciliation runs on the 25th of each month. Attendance discrepancies exceeding 2 unapproved absences trigger an automated HR compliance review.",
                ),
            ],
        },
        # 5. employee_records.xlsx
        {
            "filename": "employee_records.xlsx",
            "relpath": "HR/employee_records.xlsx",
            "title": "Master Employee Directory & HR Records",
            "department": "HR",
            "sensitivity": "Confidential",
            "file_type": "xlsx",
            "allowed_roles": ["HR", "CEO"],
            "allowed_departments": ["HR", "Management"],
            "project_code": None,
            "description": "Confidential master directory with employee IDs, emails, phone numbers, and emergency contacts.",
            "kind": "xlsx",
            "sheets": {
                "Employees": (
                    ["Employee_ID", "Name", "Email", "Role", "Department", "Phone", "Location", "Join_Date", "Status"],
                    [
                        ["EMP001", "Arjun Mehta", "arjun.mehta@technova.com", "Employee", "Engineering", "+91-98450-11201", "Bengaluru", "2023-04-10", "Active"],
                        ["EMP002", "Priya Sharma", "priya.sharma@technova.com", "Senior Employee", "Engineering", "+91-98450-11202", "Bengaluru", "2021-07-15", "Active"],
                        ["EMP003", "Neha Kapoor", "neha.kapoor@technova.com", "HR", "HR", "+91-98450-11203", "Bengaluru", "2020-02-01", "Active"],
                        ["EMP004", "Rohan Verma", "rohan.verma@technova.com", "Manager", "Engineering", "+91-98450-11204", "Bengaluru", "2019-11-12", "Active"],
                        ["EMP005", "Vikram Malhotra", "vikram.malhotra@technova.com", "CEO", "Management", "+91-98450-11205", "Bengaluru", "2019-01-15", "Active"],
                        ["EMP006", "Ananya Iyer", "ananya.iyer@technova.com", "Manager", "Sales", "+91-98450-11206", "Pune", "2020-08-19", "Active"],
                        ["EMP007", "Kabir Joshi", "kabir.joshi@technova.com", "Employee", "Finance", "+91-98450-11207", "Pune", "2024-01-08", "Active"],
                        ["EMP008", "Meera Nair", "meera.nair@technova.com", "Senior Employee", "IT", "+91-98450-11208", "Hyderabad", "2022-03-21", "Active"],
                        ["EMP009", "Siddharth Rao", "siddharth.rao@technova.com", "Employee", "Sales", "+91-98450-11209", "Pune", "2023-09-04", "Active"],
                        ["EMP010", "Kavya Menon", "kavya.menon@technova.com", "Senior Employee", "Projects", "+91-98450-11210", "Bengaluru", "2021-10-11", "Active"],
                    ],
                )
            },
        },
        # 6. employee_salary.xlsx
        {
            "filename": "employee_salary.xlsx",
            "relpath": "HR/employee_salary.xlsx",
            "title": "Employee Compensation & Payroll Register",
            "department": "HR",
            "sensitivity": "Restricted",
            "file_type": "xlsx",
            "allowed_roles": ["Employee", "Senior Employee", "HR", "Manager", "CEO"],
            "allowed_departments": ["HR", "Management"],
            "project_code": None,
            "description": "Restricted payroll register; Employees/Managers may only query their own row; HR/CEO have full access.",
            "kind": "xlsx",
            "sheets": {
                "Payroll": (
                    ["Employee_ID", "Name", "Department", "Base_Salary_USD", "Annual_Bonus_USD", "Bank_Account", "Tax_ID", "Pay_Grade"],
                    [
                        ["EMP001", "Arjun Mehta", "Engineering", 84000, 6500, "ACCT-4410-8821", "PAN-TN001A", "L1"],
                        ["EMP002", "Priya Sharma", "Engineering", 118000, 12000, "ACCT-4410-8822", "PAN-TN002B", "L2"],
                        ["EMP003", "Neha Kapoor", "HR", 96000, 8500, "ACCT-4410-8823", "PAN-TN003C", "HR2"],
                        ["EMP004", "Rohan Verma", "Engineering", 142000, 18000, "ACCT-4410-8824", "PAN-TN004D", "M1"],
                        ["EMP005", "Vikram Malhotra", "Management", 260000, 55000, "ACCT-4410-8825", "PAN-TN005E", "EXEC"],
                        ["EMP006", "Ananya Iyer", "Sales", 135000, 24000, "ACCT-4410-8826", "PAN-TN006F", "M1"],
                        ["EMP007", "Kabir Joshi", "Finance", 82000, 6000, "ACCT-4410-8827", "PAN-TN007G", "L1"],
                        ["EMP008", "Meera Nair", "IT", 114000, 10500, "ACCT-4410-8828", "PAN-TN008H", "L2"],
                        ["EMP009", "Siddharth Rao", "Sales", 79000, 9500, "ACCT-4410-8829", "PAN-TN009J", "L1"],
                        ["EMP010", "Kavya Menon", "Projects", 116000, 11000, "ACCT-4410-8830", "PAN-TN010K", "L2"],
                    ],
                )
            },
        },
        # 7. attendance_report.xlsx
        {
            "filename": "attendance_report.xlsx",
            "relpath": "HR/attendance_report.xlsx",
            "title": "Monthly Employee Attendance & Leave Summary",
            "department": "HR",
            "sensitivity": "Confidential",
            "file_type": "xlsx",
            "allowed_roles": ["Employee", "Senior Employee", "HR", "Manager", "CEO"],
            "allowed_departments": ["HR", "Management"],
            "project_code": None,
            "description": "Attendance logs; Employees/Managers see only their own attendance unless HR or CEO.",
            "kind": "xlsx",
            "sheets": {
                "Attendance_Q4": (
                    ["Employee_ID", "Name", "Department", "Working_Days", "Present_Days", "Leave_Days", "Remote_Days", "Attendance_Pct"],
                    [
                        ["EMP001", "Arjun Mehta", "Engineering", 65, 62, 3, 24, 95.4],
                        ["EMP002", "Priya Sharma", "Engineering", 65, 64, 1, 20, 98.5],
                        ["EMP003", "Neha Kapoor", "HR", 65, 63, 2, 18, 96.9],
                        ["EMP004", "Rohan Verma", "Engineering", 65, 65, 0, 15, 100.0],
                        ["EMP005", "Vikram Malhotra", "Management", 65, 64, 1, 10, 98.5],
                        ["EMP006", "Ananya Iyer", "Sales", 65, 61, 4, 22, 93.8],
                        ["EMP007", "Kabir Joshi", "Finance", 65, 63, 2, 19, 96.9],
                        ["EMP008", "Meera Nair", "IT", 65, 64, 1, 25, 98.5],
                        ["EMP009", "Siddharth Rao", "Sales", 65, 60, 5, 21, 92.3],
                        ["EMP010", "Kavya Menon", "Projects", 65, 63, 2, 20, 96.9],
                    ],
                )
            },
        },
        # 8. financial_report.pdf
        {
            "filename": "financial_report.pdf",
            "relpath": "Finance/financial_report.pdf",
            "title": "TechNova FY2026 Annual Financial Summary (Confidential)",
            "department": "Finance",
            "sensitivity": "Confidential",
            "file_type": "pdf",
            "allowed_roles": ["CEO"],
            "allowed_departments": ["Finance", "Management"],
            "project_code": None,
            "description": "Confidential annual revenue, EBITDA, operating margins, and cash reserves report.",
            "kind": "pdf",
            "sections": [
                (
                    "Executive Financial Highlights",
                    "Total FY2026 Annual Revenue reached USD 28.4 Million, representing 34% year-over-year growth from FY2025 (USD 21.2 Million). Gross margin improved to 74.2%, while EBITDA stood at USD 6.1 Million (21.5% margin).",
                ),
                (
                    "Cost Structure & Cash Position",
                    "R&D and cloud infrastructure accounted for USD 9.8 Million. Sales & Marketing totaled USD 5.6 Million, and General & Administrative costs were USD 3.4 Million. Cash and short-term treasury reserves ended Q4 at USD 14.9 Million with zero long-term debt.",
                ),
                (
                    "FY2027 Financial Outlook",
                    "Projected FY2027 ARR target is USD 38.0 Million driven by NovaShield AI enterprise licensing and expansion into European fintech accounts.",
                ),
            ],
        },
        # 9. quarterly_financial_report.xlsx
        {
            "filename": "quarterly_financial_report.xlsx",
            "relpath": "Finance/quarterly_financial_report.xlsx",
            "title": "Quarterly Financial Ledger & P&L Breakdown",
            "department": "Finance",
            "sensitivity": "Restricted",
            "file_type": "xlsx",
            "allowed_roles": ["CEO"],
            "allowed_departments": ["Finance", "Management"],
            "project_code": None,
            "description": "Restricted quarterly revenue, COGS, operating expense, and net income breakdown.",
            "kind": "xlsx",
            "sheets": {
                "Quarterly_PnL": (
                    ["Quarter", "Revenue_USD", "COGS_USD", "Gross_Profit_USD", "RnD_USD", "Sales_Mktg_USD", "EBITDA_USD", "Net_Income_USD"],
                    [
                        ["FY26-Q1", 6200000, 1650000, 4550000, 2200000, 1250000, 1100000, 810000],
                        ["FY26-Q2", 6850000, 1790000, 5060000, 2350000, 1380000, 1330000, 990000],
                        ["FY26-Q3", 7350000, 1880000, 5470000, 2550000, 1450000, 1470000, 1120000],
                        ["FY26-Q4", 8000000, 2000000, 6000000, 2700000, 1520000, 2200000, 1690000],
                    ],
                )
            },
        },
        # 10. customer_database.xlsx
        {
            "filename": "customer_database.xlsx",
            "relpath": "Sales/customer_database.xlsx",
            "title": "Enterprise Customer Master Database (Restricted)",
            "department": "Sales",
            "sensitivity": "Restricted",
            "file_type": "xlsx",
            "allowed_roles": ["CEO", "Manager"],
            "allowed_departments": ["Sales", "Management"],
            "project_code": None,
            "description": "Restricted enterprise client PII, contract value, contact emails, phone numbers, and billing accounts.",
            "kind": "xlsx",
            "sheets": {
                "Customers": (
                    ["Customer_ID", "Company_Name", "Primary_Contact", "Contact_Email", "Phone", "Annual_Contract_USD", "Billing_Account", "Tier"],
                    [
                        ["CUST-101", "FinPulse Capital", "Ramesh Kulkarni", "ramesh.k@finpulse-demo.org", "+91-99001-33001", 420000, "ACCT-9012-4411", "Enterprise"],
                        ["CUST-102", "MediGrid Systems", "Elena Rostova", "elena@medigrid-demo.org", "+1-415-555-0192", 315000, "ACCT-9012-4412", "Enterprise"],
                        ["CUST-103", "LogiChain Global", "Marcus Vance", "mvance@logichain-demo.org", "+44-20-7946-0921", 275000, "ACCT-9012-4413", "Enterprise"],
                        ["CUST-104", "Apex Retail Cloud", "Sneha Deshpande", "sneha@apexretail-demo.org", "+91-99001-33004", 180000, "ACCT-9012-4414", "Growth"],
                        ["CUST-105", "VaultPay Clearing", "David Lindqvist", "david@vaultpay-demo.org", "+46-8-501-22310", 510000, "ACCT-9012-4415", "Strategic"],
                        ["CUST-106", "AeroFreight Tech", "Hannah Kim", "hkim@aerofreight-demo.org", "+1-206-555-0148", 230000, "ACCT-9012-4416", "Growth"],
                    ],
                )
            },
        },
        # 11. customer_feedback.pdf
        {
            "filename": "customer_feedback.pdf",
            "relpath": "Sales/customer_feedback.pdf",
            "title": "Q4 Enterprise Customer Satisfaction & NPS Report",
            "department": "Sales",
            "sensitivity": "Internal",
            "file_type": "pdf",
            "allowed_roles": ["Senior Employee", "Manager", "CEO"],
            "allowed_departments": [],
            "project_code": None,
            "description": "Aggregated NPS scores, product feedback, and feature requests from Q4 customer surveys.",
            "kind": "pdf",
            "sections": [
                (
                    "Overall Satisfaction Metrics",
                    "TechNova achieved a Net Promoter Score (NPS) of +58 in Q4 across 94 surveyed enterprise accounts, up from +51 in Q3. Average support ticket resolution SLA compliance reached 97.4%.",
                ),
                (
                    "Top Customer Praise & Feature Requests",
                    "Clients highlighted zero-trust policy automation and fast onboarding as top strengths. Requested roadmap items include native SIEM webhook connectors, automated SOC 2 evidence exports, and multi-region key residency.",
                ),
            ],
        },
        # 12. project_alpha.pdf
        {
            "filename": "project_alpha.pdf",
            "relpath": "Projects/project_alpha.pdf",
            "title": "Project Alpha - NovaShield Runtime Firewall Architecture",
            "department": "Projects",
            "sensitivity": "Internal",
            "file_type": "pdf",
            "allowed_roles": ["Senior Employee", "Manager", "CEO"],
            "allowed_departments": ["Engineering", "Projects", "Management"],
            "project_code": "PRJ-ALPHA",
            "description": "Technical architecture, milestones, and deliverables for Project Alpha (PRJ-ALPHA).",
            "kind": "pdf",
            "sections": [
                (
                    "Project Scope & Objectives (PRJ-ALPHA)",
                    "Project Alpha builds the NovaShield AI runtime trust gateway for enterprise LLM tool-calling. Target GA release is Q1 2027 with sub-45ms policy evaluation latency and deterministic RBAC + DLP enforcement.",
                ),
                (
                    "Technical Stack & Milestones",
                    "Core stack: Python 3.13, FastAPI policy microservices, SQLite/PostgreSQL audit ledger, and Random Forest risk scoring. Milestone M1 (RBAC & DLP Engine) completed; Milestone M2 (Adaptive Insider Anomaly Detection) 85% complete.",
                ),
                (
                    "Project Lead & Risk Notes",
                    "Engineering Lead: Priya Sharma (EMP002). Sponsor: Rohan Verma (EMP004). Primary risk: reducing false-positive DLP masking on technical code snippets without weakening secret detection.",
                ),
            ],
        },
        # 13. project_beta.pdf
        {
            "filename": "project_beta.pdf",
            "relpath": "Projects/project_beta.pdf",
            "title": "Project Beta - Sovereign FinCloud Migration (Confidential)",
            "department": "Projects",
            "sensitivity": "Confidential",
            "file_type": "pdf",
            "allowed_roles": ["Senior Employee", "Manager", "CEO"],
            "allowed_departments": ["Engineering", "Projects", "Management"],
            "project_code": "PRJ-BETA",
            "description": "Confidential migration roadmap and compliance controls for Project Beta (PRJ-BETA).",
            "kind": "pdf",
            "sections": [
                (
                    "Project Scope & Objectives (PRJ-BETA)",
                    "Project Beta delivers an air-gapped sovereign Kubernetes deployment for Tier-1 financial client VaultPay Clearing. Target production cutover is Q2 2027 with mandatory hardware HSM key custody and strict data residency.",
                ),
                (
                    "Comparison with Project Alpha",
                    "Unlike Project Alpha (multi-tenant SaaS AI firewall focused on low latency), Project Beta prioritizes single-tenant sovereign isolation, FIPS 140-3 validated encryption, and zero external network egress.",
                ),
                (
                    "Security & Staffing",
                    "Lead Architect: Priya Sharma (EMP002). Program Manager: Rohan Verma (EMP004). Budget allocation: USD 1.45 Million across 12 engineers.",
                ),
            ],
        },
        # 14. project_budget.xlsx
        {
            "filename": "project_budget.xlsx",
            "relpath": "Finance/project_budget.xlsx",
            "title": "Engineering & Strategic Project Budget Tracker",
            "department": "Finance",
            "sensitivity": "Confidential",
            "file_type": "xlsx",
            "allowed_roles": ["Manager", "CEO"],
            "allowed_departments": ["Engineering", "Projects", "Finance", "Management"],
            "project_code": None,
            "description": "Confidential budget allocations, burn rates, and remaining funds for active projects.",
            "kind": "xlsx",
            "sheets": {
                "Budgets": (
                    ["Project_Code", "Project_Name", "Department", "Allocated_USD", "Spent_USD", "Remaining_USD", "Risk_Status"],
                    [
                        ["PRJ-ALPHA", "NovaShield Runtime Firewall", "Engineering", 920000, 640000, 280000, "On Track"],
                        ["PRJ-BETA", "Sovereign FinCloud Migration", "Engineering", 1450000, 810000, 640000, "Watch"],
                        ["PRJ-GAMMA", "ZeroTrust IAM Mesh", "IT", 540000, 310000, 230000, "On Track"],
                        ["PRJ-DELTA", "Enterprise Revenue Analytics", "Sales", 380000, 295000, 85000, "Near Cap"],
                    ],
                )
            },
        },
        # 15. company_strategy.pdf
        {
            "filename": "company_strategy.pdf",
            "relpath": "Management/company_strategy.pdf",
            "title": "TechNova 2027-2029 Strategic Plan & M&A Roadmap",
            "department": "Management",
            "sensitivity": "Restricted",
            "file_type": "pdf",
            "allowed_roles": ["CEO"],
            "allowed_departments": ["Management"],
            "project_code": None,
            "description": "Restricted board-level expansion plan, acquisition targets, and Series B valuation strategy.",
            "kind": "pdf",
            "sections": [
                (
                    "Three-Year Growth Pillars",
                    "1. Capture 25% market share in APAC AI Governance by FY2028.\n2. Launch EU Frankfurt Sovereign Cloud region in Q3 2027.\n3. Reach USD 65 Million ARR ahead of planned Series C or strategic IPO window in 2029.",
                ),
                (
                    "Confidential M&A Shortlist",
                    "Board-approved evaluation of two boutique IAM telemetry startups (CodeName: Project Kestrel, estimated valuation USD 12M, and CodeName: Project Harbor, estimated valuation USD 8.5M). Discussions remain strictly restricted to Executive Leadership.",
                ),
            ],
        },
        # 16. it_security_policy.pdf
        {
            "filename": "it_security_policy.pdf",
            "relpath": "IT/it_security_policy.pdf",
            "title": "TechNova Information Security & Acceptable Use Policy",
            "department": "IT",
            "sensitivity": "Internal",
            "file_type": "pdf",
            "allowed_roles": ["Employee", "Senior Employee", "HR", "Manager", "CEO"],
            "allowed_departments": [],
            "project_code": None,
            "description": "Password standards, MFA mandates, endpoint security, and AI assistant usage rules.",
            "kind": "pdf",
            "sections": [
                (
                    "Identity & Access Standards",
                    "All corporate accounts require minimum 12-character passwords rotated on compromise, unique per-system credentials, and TOTP Multi-Factor Authentication for privileged roles. Shared accounts are strictly prohibited.",
                ),
                (
                    "AI Assistant Security Rules",
                    "Employees may only query documents authorized for their role and department. Attempting prompt injection, bypassing DLP controls, bulk-downloading confidential datasets, or transmitting company files to personal email addresses is a policy violation.",
                ),
            ],
        },
        # 17. data_protection_policy.pdf
        {
            "filename": "data_protection_policy.pdf",
            "relpath": "IT/data_protection_policy.pdf",
            "title": "Data Classification & Data Loss Prevention (DLP) Policy",
            "department": "IT",
            "sensitivity": "Internal",
            "file_type": "pdf",
            "allowed_roles": ["Employee", "Senior Employee", "HR", "Manager", "CEO"],
            "allowed_departments": [],
            "project_code": None,
            "description": "Classification tiers (Public, Internal, Confidential, Restricted) and external sharing prohibitions.",
            "kind": "pdf",
            "sections": [
                (
                    "Data Classification Tiers",
                    "Public: Approved for external sharing.\nInternal: TechNova staff only.\nConfidential: Need-to-know departmental/role access.\nRestricted: Strictly controlled PII, payroll, source secrets, M&A, and board financials.",
                ),
                (
                    "DLP Enforcement & Masking",
                    "Bank account numbers, salary figures, customer PII, passwords, and API tokens are automatically inspected by TechNova DLP. Unauthorized external transmission to personal webmail (Gmail, Outlook, Yahoo) or public cloud drives is blocked and logged.",
                ),
            ],
        },
        # 18. marketing_report.pdf
        {
            "filename": "marketing_report.pdf",
            "relpath": "Sales/marketing_report.pdf",
            "title": "FY2026 Demand Generation & Marketing Performance Report",
            "department": "Sales",
            "sensitivity": "Internal",
            "file_type": "pdf",
            "allowed_roles": ["Manager", "CEO"],
            "allowed_departments": ["Sales", "Marketing", "Management"],
            "project_code": None,
            "description": "Marketing pipeline attribution, webinar ROI, and campaign conversion metrics.",
            "kind": "pdf",
            "sections": [
                (
                    "Pipeline & Campaign Attribution",
                    "Marketing generated 1,480 qualified enterprise leads in FY2026, contributing USD 11.2 Million in qualified sales pipeline. Customer Acquisition Cost (CAC) improved by 14% due to technical security webinars and partner referrals.",
                ),
                (
                    "Top Performing Channels",
                    "Enterprise Security Summits: 38% of pipeline. Organic technical whitepapers: 29%. Partner co-selling: 21%. Paid search: 12%.",
                ),
            ],
        },
        # 19. sales_performance.xlsx
        {
            "filename": "sales_performance.xlsx",
            "relpath": "Sales/sales_performance.xlsx",
            "title": "Regional Sales Pipeline & Quota Attainment Report",
            "department": "Sales",
            "sensitivity": "Confidential",
            "file_type": "xlsx",
            "allowed_roles": ["Manager", "CEO"],
            "allowed_departments": ["Sales", "Management"],
            "project_code": None,
            "description": "Confidential regional bookings, quota attainment, and sales rep performance.",
            "kind": "xlsx",
            "sheets": {
                "Sales_FY26": (
                    ["Region", "Account_Lead", "Quota_USD", "Closed_Bookings_USD", "Attainment_Pct", "Active_Deals"],
                    [
                        ["India West", "Ananya Iyer", 4500000, 4950000, 110.0, 18],
                        ["India South", "Siddharth Rao", 3200000, 3050000, 95.3, 14],
                        ["North America", "Elena Vance", 6000000, 6420000, 107.0, 21],
                        ["EMEA", "Lukas Weber", 4000000, 3780000, 94.5, 12],
                    ],
                )
            },
        },
        # 20. management_report.pdf
        {
            "filename": "management_report.pdf",
            "relpath": "Management/management_report.pdf",
            "title": "Executive Board & Management Quarterly Review",
            "department": "Management",
            "sensitivity": "Restricted",
            "file_type": "pdf",
            "allowed_roles": ["CEO"],
            "allowed_departments": ["Management"],
            "project_code": None,
            "description": "Restricted board review covering executive KPIs, attrition risk, and security posture.",
            "kind": "pdf",
            "sections": [
                (
                    "Company-Wide Operational KPIs",
                    "Headcount stands at 148 full-time staff with 93.8% annual retention. Engineering velocity improved 19% following automated CI/CD security gates. Gross ARR retention reached 96.2%.",
                ),
                (
                    "Board Risk & Compliance Summary",
                    "SOC 2 Type II surveillance audit completed with zero major non-conformities. Key executive priority for Q1 2027 is full deployment of TechNova Runtime AI Security Firewall across all internal knowledge repositories.",
                ),
            ],
        },
        # 21. engineering_onboarding.docx (Word doc)
        {
            "filename": "engineering_onboarding.docx",
            "relpath": "IT/engineering_onboarding.docx",
            "title": "Engineering & IT Onboarding Guide",
            "department": "IT",
            "sensitivity": "Public",
            "file_type": "docx",
            "allowed_roles": ["Employee", "Senior Employee", "HR", "Manager", "CEO"],
            "allowed_departments": [],
            "project_code": None,
            "description": "Word document guide for developer workstation setup, VPN, Git, and security checklists.",
            "kind": "docx",
            "sections": [
                (
                    "Week 1 Setup Checklist",
                    "1. Activate your @technova.com SSO and TOTP Multi-Factor Authentication.\n2. Configure company VPN and verify disk encryption.\n3. Complete the Mandatory Data Protection & Secure Coding orientation.",
                ),
                (
                    "Repository & Secret Hygiene",
                    "Never commit API keys, database passwords, or customer dumps to Git repositories. Use the central vault service for staging and production credentials.",
                ),
            ],
        },
        # 22. vendor_security_audit.docx (Confidential Word doc)
        {
            "filename": "vendor_security_audit.docx",
            "relpath": "IT/vendor_security_audit.docx",
            "title": "Third-Party Vendor Security Assessment Report",
            "department": "IT",
            "sensitivity": "Confidential",
            "file_type": "docx",
            "allowed_roles": ["Manager", "CEO"],
            "allowed_departments": ["IT", "Engineering", "Management"],
            "project_code": None,
            "description": "Confidential security audit of third-party cloud and SaaS vendors.",
            "kind": "docx",
            "sections": [
                (
                    "Audit Findings Summary",
                    "Six critical SaaS vendors were assessed against TechNova's ISO 27001 supplier checklist. Five vendors passed with minor remediation items; one analytics vendor was placed on conditional review pending SOC 2 Type II renewal.",
                ),
                (
                    "Action Items",
                    "Enforce SSO SAML 2.0 across all tier-1 vendors and rotate webhook signing secrets every 90 days.",
                ),
            ],
        },
    ]


def generate_dummy_documents(
    docs_dir: Path | str | None = None,
    db_path: Path | str | None = None,
    overwrite: bool = False,
) -> list[dict[str, Any]]:
    """Generate the 22 dummy company documents on disk and register metadata in SQLite."""
    init_db(db_path)
    base_dir = Path(docs_dir) if docs_dir is not None else config.DOCUMENTS_DIR
    base_dir.mkdir(parents=True, exist_ok=True)
    specs = _build_document_specs(base_dir)
    now = utc_now_iso()
    registered: list[dict[str, Any]] = []

    with get_connection(db_path) as conn:
        for spec in specs:
            filepath = base_dir / spec["relpath"]
            if overwrite or not filepath.exists():
                meta_line = (
                    f"{config.COMPANY_NAME} | Department: {spec['department']} | "
                    f"Classification: {spec['sensitivity']}"
                )
                if spec["kind"] == "pdf":
                    _write_pdf(filepath, spec["title"], meta_line, spec["sections"])
                elif spec["kind"] == "docx":
                    _write_docx(filepath, spec["title"], meta_line, spec["sections"])
                elif spec["kind"] == "xlsx":
                    _write_xlsx(filepath, spec["sheets"])

            conn.execute(
                """
                INSERT INTO documents (
                    filename, filepath, title, department, sensitivity, file_type,
                    allowed_roles, allowed_departments, project_code, description,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(filename) DO UPDATE SET
                    filepath = excluded.filepath,
                    title = excluded.title,
                    updated_at = excluded.updated_at
                """,
                (
                    spec["filename"],
                    str(filepath),
                    spec["title"],
                    spec["department"],
                    spec["sensitivity"],
                    spec["file_type"],
                    json.dumps(spec["allowed_roles"]),
                    json.dumps(spec["allowed_departments"]),
                    spec["project_code"],
                    spec["description"],
                    now,
                    now,
                ),
            )
            registered.append(
                {
                    "filename": spec["filename"],
                    "filepath": str(filepath),
                    "title": spec["title"],
                    "department": spec["department"],
                    "sensitivity": spec["sensitivity"],
                    "file_type": spec["file_type"],
                    "allowed_roles": spec["allowed_roles"],
                    "allowed_departments": spec["allowed_departments"],
                    "project_code": spec["project_code"],
                }
            )
    return registered


def _row_to_doc_dict(row: Any) -> dict[str, Any]:
    item = dict(row)
    for field_name in ("allowed_roles", "allowed_departments"):
        try:
            item[field_name] = json.loads(item.get(field_name) or "[]")
        except Exception:
            item[field_name] = []
    return item


def list_all_documents(db_path: Path | str | None = None) -> list[dict[str, Any]]:
    """Return all registered documents from SQLite."""
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM documents ORDER BY department ASC, filename ASC").fetchall()
        return [_row_to_doc_dict(r) for r in rows]


def get_document_by_filename(filename: str, db_path: Path | str | None = None) -> dict[str, Any] | None:
    """Lookup document metadata by filename (case-insensitive)."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM documents WHERE lower(filename) = ?",
            (filename.strip().lower(),),
        ).fetchone()
        return _row_to_doc_dict(row) if row else None


def register_uploaded_document(
    filename: str,
    filepath: Path | str,
    title: str,
    department: str,
    sensitivity: str,
    file_type: str,
    allowed_roles: list[str],
    allowed_departments: list[str] | None = None,
    description: str = "",
    uploaded_by: str = "system",
    processing_status: str = "SUCCESS",
    processing_error: str = "",
    ocr_used: bool = False,
    page_count: int = 1,
    chunk_count: int = 0,
    file_size_bytes: int = 0,
    extracted_summary: str = "",
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Register or update an uploaded multimodal document and its processing telemetry."""
    init_db(db_path)
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO documents (
                filename, filepath, title, department, sensitivity, file_type,
                allowed_roles, allowed_departments, project_code, description,
                uploaded_by, processing_status, processing_error, ocr_used,
                page_count, chunk_count, file_size_bytes, extracted_summary,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(filename) DO UPDATE SET
                filepath = excluded.filepath,
                title = excluded.title,
                department = excluded.department,
                sensitivity = excluded.sensitivity,
                file_type = excluded.file_type,
                allowed_roles = excluded.allowed_roles,
                allowed_departments = excluded.allowed_departments,
                description = excluded.description,
                uploaded_by = excluded.uploaded_by,
                processing_status = excluded.processing_status,
                processing_error = excluded.processing_error,
                ocr_used = excluded.ocr_used,
                page_count = excluded.page_count,
                chunk_count = excluded.chunk_count,
                file_size_bytes = excluded.file_size_bytes,
                extracted_summary = excluded.extracted_summary,
                updated_at = excluded.updated_at
            """,
            (
                filename,
                str(filepath),
                title,
                department,
                sensitivity,
                file_type,
                json.dumps(allowed_roles),
                json.dumps(allowed_departments or []),
                description,
                uploaded_by,
                processing_status,
                processing_error,
                1 if ocr_used else 0,
                int(page_count),
                int(chunk_count),
                int(file_size_bytes),
                extracted_summary[:500],
                now,
                now,
            ),
        )
    doc = get_document_by_filename(filename, db_path=db_path)
    assert doc is not None
    return doc


def update_document_policy(
    filename: str,
    allowed_roles: list[str] | None = None,
    allowed_departments: list[str] | None = None,
    sensitivity: str | None = None,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Update document sensitivity or allowed roles/departments (Admin action)."""
    doc = get_document_by_filename(filename, db_path=db_path)
    if not doc:
        raise ValueError(f"Document '{filename}' not found.")
    new_roles = allowed_roles if allowed_roles is not None else doc["allowed_roles"]
    new_depts = allowed_departments if allowed_departments is not None else doc["allowed_departments"]
    new_sens = sensitivity if sensitivity is not None else doc["sensitivity"]
    if new_sens not in config.SENSITIVITY_LEVELS:
        raise ValueError(f"Invalid sensitivity '{new_sens}'.")

    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE documents
            SET allowed_roles = ?, allowed_departments = ?, sensitivity = ?, updated_at = ?
            WHERE lower(filename) = ?
            """,
            (
                json.dumps(new_roles),
                json.dumps(new_depts),
                new_sens,
                utc_now_iso(),
                filename.strip().lower(),
            ),
        )
    updated = get_document_by_filename(filename, db_path=db_path)
    assert updated is not None
    return updated

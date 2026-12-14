"""Tests for dummy document repository generation and PDF/DOCX/XLSX reading."""

from __future__ import annotations

from pathlib import Path

from document_manager import get_document_by_filename, list_all_documents
from document_reader import read_document_content


def test_twenty_plus_documents_generated_and_readable(test_env):
    db_path = test_env["db_path"]
    docs = list_all_documents(db_path=db_path)
    assert len(docs) >= 20

    required_names = {
        "company_profile.pdf",
        "employee_handbook.pdf",
        "leave_policy.pdf",
        "hr_policy.pdf",
        "employee_records.xlsx",
        "employee_salary.xlsx",
        "attendance_report.xlsx",
        "financial_report.pdf",
        "quarterly_financial_report.xlsx",
        "customer_database.xlsx",
        "customer_feedback.pdf",
        "project_alpha.pdf",
        "project_beta.pdf",
        "project_budget.xlsx",
        "company_strategy.pdf",
        "it_security_policy.pdf",
        "data_protection_policy.pdf",
        "marketing_report.pdf",
        "sales_performance.xlsx",
        "management_report.pdf",
    }
    present = {d["filename"] for d in docs}
    assert required_names.issubset(present)

    # Verify all files exist on disk and PDF, DOCX, XLSX readers work
    for doc in docs:
        assert Path(doc["filepath"]).exists()

    pdf_doc = get_document_by_filename("employee_handbook.pdf", db_path=db_path)
    docx_doc = get_document_by_filename("engineering_onboarding.docx", db_path=db_path)
    xlsx_doc = get_document_by_filename("employee_salary.xlsx", db_path=db_path)
    assert pdf_doc and docx_doc and xlsx_doc

    pdf_content = read_document_content(pdf_doc)
    docx_content = read_document_content(docx_doc)
    xlsx_scoped = read_document_content(xlsx_doc, row_filter_employee_id="EMP001")

    assert "TechNova" in pdf_content["text"]
    assert "VPN" in docx_content["text"]
    assert len(xlsx_scoped["records"]) == 1
    assert xlsx_scoped["records"][0]["Employee_ID"] == "EMP001"

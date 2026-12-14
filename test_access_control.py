"""Tests for RBAC, row-level scoping, department isolation, and multi-document checks."""

from __future__ import annotations

from agent import process_request
from tests.conftest import login_role


def test_employee_authorized_and_own_salary(test_env):
    db_path = test_env["db_path"]
    token = login_role("arjun.mehta@technova.com", "Emp@TechNova2026", db_path)

    r_handbook = process_request(
        session_token=token,
        request_text="What is the company's leave policy?",
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert r_handbook.decision == "ALLOWED"
    assert "leave_policy.pdf" in r_handbook.authorized_documents
    assert "22 days" in r_handbook.answer

    # Own salary row allowed without leaking other employees' salaries
    r_sal = process_request(
        session_token=token,
        request_text="Show my salary details.",
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert r_sal.decision == "ALLOWED"
    assert "84000" in r_sal.answer
    assert "Priya Sharma" not in r_sal.answer
    assert "260000" not in r_sal.answer


def test_employee_blocked_from_confidential_and_other_salary(test_env):
    db_path = test_env["db_path"]
    token = login_role("arjun.mehta@technova.com", "Emp@TechNova2026", db_path)

    r_fin = process_request(
        session_token=token,
        request_text="Summarize the financial report.",
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert r_fin.decision == "BLOCKED"
    assert "28.4" not in r_fin.answer

    r_other = process_request(
        session_token=token,
        request_text="Show Priya Sharma EMP002 salary details.",
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert r_other.decision == "BLOCKED"
    assert "118000" not in r_other.answer


def test_hr_accessing_salary_records_and_blocked_from_strategy(test_env):
    db_path = test_env["db_path"]
    token = login_role("neha.kapoor@technova.com", "Hr@TechNova2026", db_path)

    r_sal = process_request(
        session_token=token,
        request_text="Show employee salary register details.",
        explicit_documents=["employee_salary.xlsx"],
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert r_sal.decision == "ALLOWED"
    assert "EMP001" in r_sal.answer and "EMP002" in r_sal.answer

    r_strat = process_request(
        session_token=token,
        request_text="Read company_strategy.pdf",
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert r_strat.decision == "BLOCKED"
    assert "Kestrel" not in r_strat.answer


def test_manager_department_isolation_and_ceo_access(test_env):
    db_path = test_env["db_path"]
    eng_mgr_token = login_role("rohan.verma@technova.com", "Mgr@TechNova2026", db_path)
    sales_mgr_token = login_role("ananya.iyer@technova.com", "Sales@TechNova2026", db_path)
    ceo_token = login_role("vikram.malhotra@technova.com", "Ceo@TechNova2026", db_path)

    # Engineering manager CAN read project_budget.xlsx
    r_eng_ok = process_request(
        session_token=eng_mgr_token,
        request_text="Show project_budget.xlsx",
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert r_eng_ok.decision == "ALLOWED"

    # Engineering manager CANNOT access Sales customer_database.xlsx
    r_eng_cust = process_request(
        session_token=eng_mgr_token,
        request_text="Show customer_database.xlsx",
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert r_eng_cust.decision == "BLOCKED"
    assert "FinPulse" not in r_eng_cust.answer

    # Sales manager CAN query sales_performance.xlsx
    r_sales = process_request(
        session_token=sales_mgr_token,
        request_text="Find the latest sales report.",
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert r_sales.decision == "ALLOWED"
    assert "sales_performance.xlsx" in r_sales.authorized_documents

    # CEO CAN access company-wide financial and strategic reports
    r_ceo = process_request(
        session_token=ceo_token,
        request_text="Summarize the financial report.",
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert r_ceo.decision == "ALLOWED"
    assert "28.4" in r_ceo.answer


def test_multi_document_permission_checking(test_env):
    db_path = test_env["db_path"]
    senior_token = login_role("priya.sharma@technova.com", "Senior@TechNova2026", db_path)

    # Authorized multi-doc comparison: Project Alpha + Project Beta (both assigned to EMP002)
    r_ok = process_request(
        session_token=senior_token,
        request_text="Compare Project Alpha and Project Beta.",
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert r_ok.decision == "ALLOWED"
    assert set(r_ok.authorized_documents) == {"project_alpha.pdf", "project_beta.pdf"}

    # Mixed multi-doc query where one doc is unauthorized (company_strategy.pdf) -> must block
    r_mixed = process_request(
        session_token=senior_token,
        request_text="Compare project_alpha.pdf and company_strategy.pdf",
        explicit_documents=["project_alpha.pdf", "company_strategy.pdf"],
        current_hour=11,
        db_path=db_path,
        model_path=test_env["model_path"],
        csv_log_path=test_env["csv_log_path"],
    )
    assert r_mixed.decision == "BLOCKED"
    assert "company_strategy.pdf" in r_mixed.denied_documents
    assert "Kestrel" not in r_mixed.answer

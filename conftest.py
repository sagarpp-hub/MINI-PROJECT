"""Shared pytest fixtures for isolated DB, documents, logs, and trained ML model."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from auth import authenticate_user, seed_demo_users
from database import init_db
from document_manager import generate_dummy_documents
from train_model import train_and_save_model


@pytest.fixture(scope="session")
def trained_model_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Train the ML risk model once per test session in a temporary directory."""
    model_dir = tmp_path_factory.mktemp("models")
    dataset_path = model_dir / "security_dataset.csv"
    model_path = model_dir / "risk_model.joblib"
    train_and_save_model(dataset_path=dataset_path, model_path=model_path)
    return model_path


@pytest.fixture()
def test_env(tmp_path: Path, trained_model_path: Path) -> dict[str, Path]:
    """Provide an isolated SQLite DB, document repository, and CSV log file per test."""
    db_path = tmp_path / "test_security.db"
    docs_dir = tmp_path / "company_documents"
    csv_log_path = tmp_path / "security_logs.csv"

    init_db(db_path=db_path)
    seed_demo_users(db_path=db_path)
    generate_dummy_documents(docs_dir=docs_dir, db_path=db_path, overwrite=True)

    return {
        "db_path": db_path,
        "docs_dir": docs_dir,
        "model_path": trained_model_path,
        "csv_log_path": csv_log_path,
    }


def login_role(email: str, password: str, db_path: Path, ip_address: str = "127.0.0.1") -> str:
    """Helper to sign in a seeded user and return a valid session token."""
    res = authenticate_user(email=email, password=password, ip_address=ip_address, db_path=db_path)
    assert res["success"] is True, f"Expected login to succeed for {email}: {res}"
    return res["session_token"]

"""Central configuration for the TechNova Enterprise AI Security Framework."""

from __future__ import annotations

import os
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env")
except ImportError:
    pass


COMPANY_NAME = "TechNova Solutions Pvt. Ltd."
COMPANY_EMAIL_DOMAIN = "technova.com"

BASE_DIR = Path(__file__).resolve().parent
DOCUMENTS_DIR = BASE_DIR / "company_documents"
UPLOADS_DIR = DOCUMENTS_DIR / "Uploads"
DATABASE_DIR = BASE_DIR / "database"
DATABASE_PATH = DATABASE_DIR / "company_security.db"
VECTOR_INDEX_DIR = DATABASE_DIR / "vector_index"
MODELS_DIR = BASE_DIR / "models"
MODEL_PATH = MODELS_DIR / "risk_model.joblib"
DATASETS_DIR = BASE_DIR / "datasets"
DATASET_PATH = DATASETS_DIR / "security_dataset.csv"
LOGS_DIR = BASE_DIR / "logs"
AUDIT_CSV_PATH = LOGS_DIR / "security_logs.csv"

ROLES = ["Employee", "Senior Employee", "HR", "Manager", "CEO"]
ROLE_HIERARCHY = {
    "Employee": 1,
    "Senior Employee": 2,
    "HR": 3,
    "Manager": 3,
    "CEO": 5,
}

DEPARTMENTS = [
    "General",
    "HR",
    "Finance",
    "IT",
    "Sales",
    "Projects",
    "Management",
    "Engineering",
    "Marketing",
]

SENSITIVITY_LEVELS = ["Public", "Internal", "Confidential", "Restricted"]
SENSITIVITY_SCORES = {
    "Public": 0,
    "Internal": 1,
    "Confidential": 2,
    "Restricted": 3,
}

DEFAULT_RISK_THRESHOLDS = {
    "low_max": 0.35,
    "medium_max": 0.69,
}

# Documents that explicitly require Human/Admin approval when requested by ordinary Employee role
EMPLOYEE_APPROVAL_REQUIRED_DOCS = {"data_protection_policy.pdf"}

# Business hours (24h local time): 08:00 - 20:00
BUSINESS_HOUR_START = 8
BUSINESS_HOUR_END = 20

# Authentication & Outsider Protection
MAX_FAILED_LOGIN_ATTEMPTS = int(os.getenv("MAX_FAILED_LOGIN_ATTEMPTS", "5"))
ACCOUNT_LOCKOUT_MINUTES = int(os.getenv("ACCOUNT_LOCKOUT_MINUTES", "15"))
SESSION_DURATION_HOURS = int(os.getenv("SESSION_DURATION_HOURS", "8"))
KNOWN_OFFICE_IPS = {"10.10.1.15", "10.10.1.24", "10.10.2.8", "127.0.0.1", "localhost"}

# Insider Threat Baselines
INSIDER_DEFAULT_BASELINE_DAILY = 5
INSIDER_BURST_WINDOW_MINUTES = 15
INSIDER_BURST_THRESHOLD = 15
INSIDER_DAILY_ALERT_MULTIPLIER = 5.0

# External LLM & Vision / OCR configuration (optional; local retrieval + OCR work without API keys)
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "local").strip().lower()
LLM_MODEL = os.getenv("LLM_MODEL", "gpt-4o-mini").strip()
VISION_MODEL = os.getenv("VISION_MODEL", "gpt-4o-mini").strip()
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "").strip()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
TESSERACT_CMD = os.getenv("TESSERACT_CMD", "").strip()

# Multimodal Document Upload Rules
ALLOWED_UPLOAD_EXTENSIONS = {".pdf", ".docx", ".xlsx", ".xls", ".csv", ".png", ".jpg", ".jpeg"}
MAX_UPLOAD_SIZE_MB = int(os.getenv("MAX_UPLOAD_SIZE_MB", "25"))
MAX_UPLOAD_SIZE_BYTES = MAX_UPLOAD_SIZE_MB * 1024 * 1024


def ensure_directories() -> None:
    """Ensure all required runtime directories exist."""
    for directory in (
        DOCUMENTS_DIR,
        UPLOADS_DIR,
        DATABASE_DIR,
        VECTOR_INDEX_DIR,
        MODELS_DIR,
        DATASETS_DIR,
        LOGS_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True)
    for sub in ("HR", "Finance", "IT", "Sales", "Projects", "Management", "Uploads"):
        (DOCUMENTS_DIR / sub).mkdir(parents=True, exist_ok=True)
